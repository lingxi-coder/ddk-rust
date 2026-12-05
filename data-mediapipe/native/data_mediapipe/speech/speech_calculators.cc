#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__ANDROID__)
#include <android/trace.h>
#endif

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/ascii.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_join.h"
#include "data_mediapipe/cancellation.h"
#include "data_mediapipe/speech/speech.pb.h"
#include "google/protobuf/util/json_util.h"
#include "mediapipe/framework/calculator_framework.h"
#include "sherpa-onnx/c-api/c-api.h"

namespace data_mediapipe::speech {
namespace {

using mediapipe::CalculatorBase;
using mediapipe::CalculatorContext;
using mediapipe::CalculatorContract;
using mediapipe::MakePacket;
using mediapipe::Timestamp;

constexpr uint32_t kSttSampleRate = 16000;
constexpr size_t kVadWindow = 512;
constexpr size_t kVadBlock = kSttSampleRate / 10;
constexpr int32_t kVadMaxSamples = 15 * kSttSampleRate;
constexpr uint64_t kMicrosPerSecond = 1000000;
constexpr uint64_t kMaxSamplePosition =
    std::numeric_limits<int64_t>::max() / kMicrosPerSecond;
constexpr size_t kPcmHeader = 12;

class SpeechTrace {
 public:
  explicit SpeechTrace([[maybe_unused]] const char* name) {
#if defined(__ANDROID__)
    ATrace_beginSection(name);
#endif
  }

  ~SpeechTrace() {
#if defined(__ANDROID__)
    ATrace_endSection();
#endif
  }
};

template <class T, auto Destroy>
using OwnedSherpa = std::unique_ptr<const T, decltype(Destroy)>;

template <class T, auto Destroy>
class ModelCache {
 public:
  struct Model {
    explicit Model(OwnedSherpa<T, Destroy> loaded) : handle(std::move(loaded)) {}
    OwnedSherpa<T, Destroy> handle;
    std::mutex inference;
    std::mutex frontend;
  };

  std::shared_ptr<Model> Get(std::string key, auto load) {
    std::lock_guard lock(mutex_);
    if (model_ && key_ == key) return model_;
    OwnedSherpa<T, Destroy> loaded(load(), Destroy);
    if (!loaded) return {};
    model_ = std::make_shared<Model>(std::move(loaded));
    key_ = std::move(key);
    return model_;
  }

  void Clear() {
    std::shared_ptr<Model> released;
    {
      std::lock_guard lock(mutex_);
      released = std::move(model_);
      key_.clear();
    }
  }

 private:
  std::mutex mutex_;
  std::string key_;
  std::shared_ptr<Model> model_;
};

using RecognizerCache =
    ModelCache<SherpaOnnxOfflineRecognizer, SherpaOnnxDestroyOfflineRecognizer>;
using TtsCache = ModelCache<SherpaOnnxOfflineTts, SherpaOnnxDestroyOfflineTts>;

RecognizerCache& Recognizers() {
  static RecognizerCache cache;
  return cache;
}

TtsCache& Synthesizers() {
  static TtsCache cache;
  return cache;
}

class SpeechRun {
 public:
  explicit SpeechRun(CalculatorContext* cc)
      : run_(SherpaOnnxSpeechRunCreate(), SherpaOnnxSpeechRunDestroy) {
    auto service = cc->Service(kCancellation);
    if (service.IsAvailable()) {
      cancellation_ = &service.GetObject();
      subscription_.emplace(*cancellation_,
                            [this] { SherpaOnnxSpeechRunCancel(run_.get()); });
    }
  }

  bool Cancelled() const {
    return cancellation_ && cancellation_->requested();
  }

  absl::Status Call(auto function) {
    if (!SherpaOnnxSpeechGuard(
            run_.get(), [](void* arg) {
              (*static_cast<decltype(function)*>(arg))();
            }, &function)) {
      return Cancelled() ? absl::CancelledError("speech run cancelled")
                         : absl::InvalidArgumentError(SherpaOnnxSpeechError());
    }
    return absl::OkStatus();
  }

 private:
  std::unique_ptr<SherpaOnnxSpeechRun, decltype(&SherpaOnnxSpeechRunDestroy)> run_;
  Cancellation* cancellation_ = nullptr;
  std::optional<Cancellation::Subscription> subscription_;
};

using Vad = OwnedSherpa<SherpaOnnxVoiceActivityDetector,
                       SherpaOnnxDestroyVoiceActivityDetector>;

class VadCache {
 public:
  Vad Take(const std::string& key, size_t& generation) {
    std::lock_guard lock(mutex_);
    generation = generation_;
    if (key == key_) return std::move(idle_);
    return Vad(nullptr, SherpaOnnxDestroyVoiceActivityDetector);
  }

  void Put(std::string key, Vad vad, size_t generation) {
    SherpaOnnxVoiceActivityDetectorReset(vad.get());
    std::lock_guard lock(mutex_);
    if (generation == generation_) {
      key_ = std::move(key);
      idle_.swap(vad);
    }
  }

  void Clear() {
    Vad released(nullptr, SherpaOnnxDestroyVoiceActivityDetector);
    {
      std::lock_guard lock(mutex_);
      ++generation_;
      released.swap(idle_);
      key_.clear();
    }
  }

 private:
  std::mutex mutex_;
  Vad idle_{nullptr, SherpaOnnxDestroyVoiceActivityDetector};
  std::string key_;
  size_t generation_ = 0;
};

VadCache& Detectors() {
  static VadCache cache;
  return cache;
}

template <typename UInt>
UInt LoadLittleEndian(std::string_view input) {
  UInt value = 0;
  for (size_t i = 0; i < sizeof(UInt); ++i) {
    value |= static_cast<UInt>(static_cast<uint8_t>(input[i])) << (i * 8);
  }
  return value;
}

template <typename UInt>
void AppendLittleEndian(UInt value, std::string& output) {
  for (size_t i = 0; i < sizeof(UInt); ++i) {
    output.push_back(static_cast<char>(value & 0xff));
    value >>= 8;
  }
}

Timestamp AudioTimestamp(uint64_t sample, uint32_t rate) {
  return Timestamp(static_cast<int64_t>(sample * kMicrosPerSecond / rate));
}

absl::Status RequirePath(const std::string& path, bool directory = false) {
  std::error_code error;
  const bool found = directory ? std::filesystem::is_directory(path, error)
                               : std::filesystem::is_regular_file(path, error);
  if (found) return absl::OkStatus();
  return absl::NotFoundError(
      absl::StrCat("missing speech model resource: ", path));
}

absl::Status AddModelResource(const std::string& path, std::string& key,
                             bool directory = false) {
  ABSL_RETURN_IF_ERROR(RequirePath(path, directory));
  std::error_code error;
  const auto modified = std::filesystem::last_write_time(path, error);
  if (error) {
    return absl::InvalidArgumentError(
        absl::StrCat("cannot read speech model resource metadata: ", path));
  }
  const auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(
      modified.time_since_epoch());
  absl::StrAppend(&key, "|", nanos.count());
  if (!directory) {
    const auto size = std::filesystem::file_size(path, error);
    if (error) {
      return absl::InvalidArgumentError(
          absl::StrCat("cannot read speech model resource size: ", path));
    }
    absl::StrAppend(&key, ":", size);
  }
  return absl::OkStatus();
}

std::string Label(const char* raw) {
  if (raw == nullptr) return {};
  std::string_view value(raw);
  if (value.starts_with("<|") && value.ends_with("|>") && value.size() >= 4) {
    value.remove_prefix(2);
    value.remove_suffix(2);
  }
  return std::string(value);
}

absl::StatusOr<uint64_t> DecodePcm(std::string_view packet,
                                   std::vector<float>& samples) {
  if (packet.size() <= kPcmHeader || packet.size() % 2 != 0) {
    return absl::InvalidArgumentError("malformed mono PCM16 packet");
  }
  if (LoadLittleEndian<uint32_t>(packet) != kSttSampleRate) {
    return absl::InvalidArgumentError(
        "SenseVoice requires mono PCM16 at 16000 Hz");
  }
  const uint64_t start = LoadLittleEndian<uint64_t>(packet.substr(4));
  packet.remove_prefix(kPcmHeader);
  const size_t count = packet.size() / 2;
  if (count > static_cast<size_t>(std::numeric_limits<int32_t>::max()) ||
      start > kMaxSamplePosition ||
      count > kMaxSamplePosition - start) {
    return absl::InvalidArgumentError(
        "PCM sample position exceeds supported range");
  }
  samples.resize(count);
  for (size_t i = 0; i < packet.size(); i += 2) {
    const auto sample =
        std::bit_cast<int16_t>(LoadLittleEndian<uint16_t>(packet.substr(i, 2)));
    samples[i / 2] = static_cast<float>(sample) / 32768.0f;
  }
  return start;
}

class DataMediaPipeSenseVoiceCalculator final : public CalculatorBase {
 public:
  ~DataMediaPipeSenseVoiceCalculator() override {
    if (vad_) Detectors().Put(std::move(vad_key_), std::move(vad_), vad_generation_);
  }

  static absl::Status GetContract(CalculatorContract* cc) {
    cc->UseService(kCancellation).Optional();
    cc->Inputs().Tag("AUDIO").Set<std::string>();
    cc->InputSidePackets().Tag("MODEL").Set<std::string>();
    cc->Outputs().Tag("TRANSCRIPT").Set<std::string>();
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext* cc) override {
    run_.emplace(cc);
    SenseVoiceOptions options;
    ABSL_RETURN_IF_ERROR(google::protobuf::util::JsonStringToMessage(
        cc->InputSidePackets().Tag("MODEL").Get<std::string>(), &options));
    SenseVoiceOptions model_options = options;
    model_options.clear_vad_model();
    std::string model_key = model_options.SerializeAsString();
    ABSL_RETURN_IF_ERROR(AddModelResource(options.model(), model_key));
    ABSL_RETURN_IF_ERROR(AddModelResource(options.tokens(), model_key));
    if (options.threads() < 1 || options.threads() > 16) {
      return absl::InvalidArgumentError(
          "SenseVoice threads must be between 1 and 16");
    }
    if (!options.vad_model().empty()) {
      vad_key_ = options.vad_model();
      ABSL_RETURN_IF_ERROR(AddModelResource(options.vad_model(), vad_key_));
      vad_ = Detectors().Take(vad_key_, vad_generation_);
      if (!vad_) {
        ABSL_RETURN_IF_ERROR(OpenVad(options.vad_model()));
      }
    }

    SherpaOnnxOfflineRecognizerConfig config{};
    config.feat_config.sample_rate = kSttSampleRate;
    config.feat_config.feature_dim = 80;
    config.model_config.provider = "cpu";
    config.model_config.num_threads = options.threads();
    config.model_config.tokens = options.tokens().c_str();
    config.model_config.sense_voice.model = options.model().c_str();
    config.model_config.sense_voice.language =
        options.language().empty() ? "auto" : options.language().c_str();
    config.model_config.sense_voice.use_itn = 1;
    config.decoding_method = "greedy_search";
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      recognizer_ = Recognizers().Get(std::move(model_key), [&config] {
        return SherpaOnnxCreateOfflineRecognizer(&config);
      });
    }));
    if (!recognizer_) {
      return absl::InvalidArgumentError(
          "cannot initialize SenseVoice recognizer");
    }
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    ABSL_ASSIGN_OR_RETURN(
        const uint64_t start,
        DecodePcm(cc->Inputs().Tag("AUDIO").Get<std::string>(), samples_));
    if (cc->InputTimestamp() != AudioTimestamp(start, kSttSampleRate)) {
      return absl::InvalidArgumentError(
          "PCM timestamp does not match its sample position");
    }
    if (!received_audio_) {
      first_sample_ = start;
      next_sample_ = start;
      received_audio_ = true;
    }
    if (start != next_sample_) {
      return absl::InvalidArgumentError(
          "SenseVoice input PCM has a sample gap or overlap");
    }
    next_sample_ += samples_.size();
    if (!vad_)
      return Recognize(start, samples_.data(), samples_.size(),
                       cc);

    ABSL_RETURN_IF_ERROR(run_->Call([&] { FeedVad(samples_); }));
    return DrainVad(cc);
  }

  absl::Status Close(CalculatorContext* cc) override {
    if (!vad_ || !received_audio_ || !cc->GraphStatus().ok() ||
        run_->Cancelled()) {
      return absl::OkStatus();
    }
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      if (pending_count_ > 0) {
        SherpaOnnxVoiceActivityDetectorAcceptWaveform(
            vad_.get(), pending_.data(), static_cast<int32_t>(pending_count_));
      }
      SherpaOnnxVoiceActivityDetectorFlush(vad_.get());
    }));
    return DrainVad(cc);
  }

 private:
  absl::Status OpenVad(const std::string& path) {
    SherpaOnnxVadModelConfig config{};
    config.sample_rate = kSttSampleRate;
    config.num_threads = 1;
    config.provider = "cpu";
    config.silero_vad = {
        path.c_str(), 0.5f, 0.35f, 0.2f, kVadWindow, 15.0f};
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      vad_.reset(SherpaOnnxCreateVoiceActivityDetector(&config, 16.0f));
    }));
    if (!vad_) return absl::InvalidArgumentError("cannot initialize Silero VAD");
    SherpaOnnxSpeechVadSetHardLimit(vad_.get(), kVadMaxSamples);
    return absl::OkStatus();
  }

  void FeedVad(std::span<const float> samples) {
    // Sherpa updates segment boundaries once per call. Use consistent
    // 100 ms blocks so a file and fragmented live PCM give the same segments.
    if (pending_count_ > 0) {
      const size_t needed =
          std::min(kVadBlock - pending_count_, samples.size());
      std::copy_n(samples.begin(), needed, pending_.begin() + pending_count_);
      pending_count_ += needed;
      samples = samples.subspan(needed);
      if (pending_count_ < kVadBlock) return;
      SherpaOnnxVoiceActivityDetectorAcceptWaveform(vad_.get(), pending_.data(),
                                                    kVadBlock);
    }
    while (samples.size() >= kVadBlock) {
      SherpaOnnxVoiceActivityDetectorAcceptWaveform(vad_.get(), samples.data(),
                                                    kVadBlock);
      samples = samples.subspan(kVadBlock);
    }
    std::copy(samples.begin(), samples.end(), pending_.begin());
    pending_count_ = samples.size();
  }

  absl::Status DrainVad(CalculatorContext* cc) {
    while (!SherpaOnnxVoiceActivityDetectorEmpty(vad_.get())) {
      int64_t position = 0;
      const float* samples = nullptr;
      const auto count = SherpaOnnxSpeechVadFront(vad_.get(), &position, &samples);
      if (position >= 0 && count > 0) {
        const uint64_t start = first_sample_ + position;
        const uint64_t end = std::min<uint64_t>(next_sample_, start + count);
        if (end > start) {
          ABSL_RETURN_IF_ERROR(Recognize(start, samples, end - start, cc));
        }
      }
      SherpaOnnxVoiceActivityDetectorPop(vad_.get());
    }
    return absl::OkStatus();
  }

  absl::Status Recognize(uint64_t start, const float* samples, size_t size,
                         CalculatorContext* cc) {
    SpeechTrace trace("SpeechSenseVoice");
    OwnedSherpa<SherpaOnnxOfflineRecognizerResult,
                SherpaOnnxDestroyOfflineRecognizerResult>
        result(nullptr, SherpaOnnxDestroyOfflineRecognizerResult);
    {
      std::lock_guard lock(recognizer_->inference);
      ABSL_RETURN_IF_ERROR(run_->Call([&] {
        const auto* recognizer = recognizer_->handle.get();
        const OwnedSherpa<SherpaOnnxOfflineStream, SherpaOnnxDestroyOfflineStream>
            stream(SherpaOnnxCreateOfflineStream(recognizer),
                   SherpaOnnxDestroyOfflineStream);
        if (!stream) return;
        // The frontend needs at least one window, even for a short tail left
        // after a hard cut. The transcript end still uses the actual length.
        std::array<float, kVadWindow> padded{};
        const float* input = samples;
        size_t count = size;
        if (size < padded.size()) {
          std::copy_n(samples, size, padded.begin());
          input = padded.data();
          count = padded.size();
        }
        SherpaOnnxAcceptWaveformOffline(stream.get(), kSttSampleRate, input,
                                        static_cast<int32_t>(count));
        SherpaOnnxDecodeOfflineStream(recognizer, stream.get());
        result.reset(SherpaOnnxGetOfflineStreamResult(stream.get()));
      }));
    }
    if (!result)
      return absl::InternalError("SenseVoice did not return a result");
    Transcript transcript;
    if (result->text != nullptr) transcript.set_text(result->text);
    transcript.set_is_final(true);
    if (auto language = Label(result->lang); !language.empty()) {
      transcript.set_language(std::move(language));
    }
    if (auto emotion = Label(result->emotion); !emotion.empty()) {
      transcript.set_emotion(std::move(emotion));
    }
    if (auto event = Label(result->event); !event.empty()) {
      transcript.set_audio_event(std::move(event));
    }
    const uint64_t end = start + size;
    transcript.set_start_seconds(static_cast<double>(start) / kSttSampleRate);
    transcript.set_end_seconds(static_cast<double>(end) / kSttSampleRate);
    std::string json;
    ABSL_RETURN_IF_ERROR(
        google::protobuf::util::MessageToJsonString(transcript, &json));
    cc->Outputs()
        .Tag("TRANSCRIPT")
        .AddPacket(MakePacket<std::string>(std::move(json))
                       .At(AudioTimestamp(end, kSttSampleRate)));
    return absl::OkStatus();
  }

  std::shared_ptr<RecognizerCache::Model> recognizer_;
  Vad vad_{nullptr, SherpaOnnxDestroyVoiceActivityDetector};
  std::string vad_key_;
  size_t vad_generation_ = 0;
  std::vector<float> samples_;
  std::optional<SpeechRun> run_;
  bool received_audio_ = false;
  std::array<float, kVadBlock> pending_;
  size_t pending_count_ = 0;
  uint64_t first_sample_ = 0;
  uint64_t next_sample_ = 0;
};
REGISTER_CALCULATOR(DataMediaPipeSenseVoiceCalculator);

absl::Status ValidateTtsText(std::string_view text) {
  if (text.size() > 1024 || text.find('\0') != std::string_view::npos) {
    return absl::InvalidArgumentError(
        "send a TTS phrase of at most 1024 UTF-8 bytes");
  }
  return absl::OkStatus();
}

struct TtsBatch {
  std::shared_ptr<TtsCache::Model> model;
  std::vector<int64_t> tokens;
  int32_t speaker;
  float speed;
};

class DataMediaPipeTtsPrepareCalculator final : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->UseService(kCancellation).Optional();
    cc->Inputs().Tag("TEXT").Set<std::string>();
    cc->InputSidePackets().Tag("MODEL").Set<std::string>();
    cc->Outputs().Tag("BATCH").Set<TtsBatch>();
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext* cc) override {
    SpeechTrace trace("SpeechLoadTts");
    run_.emplace(cc);
    TtsOptions options;
    ABSL_RETURN_IF_ERROR(google::protobuf::util::JsonStringToMessage(
        cc->InputSidePackets().Tag("MODEL").Get<std::string>(), &options));
    matcha_ = !options.vocoder().empty();
    if (options.voices().empty() != matcha_) {
      return absl::InvalidArgumentError("TTS requires Kokoro voices or a Matcha vocoder");
    }
    TtsOptions model_options = options;
    model_options.clear_speed();
    model_options.clear_speaker_id();
    std::string model_key = model_options.SerializeAsString();
    const auto& model_resource = matcha_ ? options.vocoder() : options.voices();
    for (const auto* path : {&options.model(), &model_resource, &options.tokens()}) {
      ABSL_RETURN_IF_ERROR(AddModelResource(*path, model_key));
    }
    if (!options.data_dir().empty()) {
      ABSL_RETURN_IF_ERROR(AddModelResource(options.data_dir(), model_key, true));
    }
    for (const auto& lexicon : options.lexicons()) {
      ABSL_RETURN_IF_ERROR(AddModelResource(lexicon, model_key));
    }
    for (const auto& fst : options.rule_fsts()) {
      ABSL_RETURN_IF_ERROR(AddModelResource(fst, model_key));
    }
    if (options.threads() < 1 || options.threads() > 16 ||
        !std::isfinite(options.speed()) || options.speed() < 0.5f ||
        options.speed() > 2.0f || options.speaker_id() < 0) {
      return absl::InvalidArgumentError(
          "invalid TTS threads, speed or speaker ID");
    }
    const std::string lexicons = absl::StrJoin(options.lexicons(), ",");
    const std::string rules = absl::StrJoin(options.rule_fsts(), ",");
    SherpaOnnxOfflineTtsConfig config{};
    config.model.provider = "cpu";
    config.model.num_threads = options.threads();
    if (matcha_) {
      config.model.matcha.acoustic_model = options.model().c_str();
      config.model.matcha.vocoder = options.vocoder().c_str();
      config.model.matcha.tokens = options.tokens().c_str();
      config.model.matcha.lexicon = lexicons.c_str();
    } else {
      config.model.kokoro.model = options.model().c_str();
      config.model.kokoro.voices = options.voices().c_str();
      config.model.kokoro.tokens = options.tokens().c_str();
      config.model.kokoro.data_dir = options.data_dir().c_str();
      config.model.kokoro.length_scale = 1.0f;
      config.model.kokoro.lexicon = lexicons.c_str();
    }
    config.rule_fsts = rules.c_str();
    config.max_num_sentences = 1;
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      tts_ = Synthesizers().Get(std::move(model_key), [&] {
        return SherpaOnnxCreateOfflineTts(&config);
      });
    }));
    if (!tts_)
      return absl::InvalidArgumentError("cannot initialize the TTS synthesizer");
    speaker_ = options.speaker_id();
    speed_ = options.speed();
    if (speaker_ >= std::max(1, SherpaOnnxOfflineTtsNumSpeakers(tts_->handle.get()))) {
      return absl::InvalidArgumentError(
          "TTS speaker ID exceeds the model's voice list");
    }
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    SpeechTrace trace("SpeechTtsPrepare");
    const auto& text = cc->Inputs().Tag("TEXT").Get<std::string>();
    ABSL_RETURN_IF_ERROR(ValidateTtsText(text));
    if (absl::StripAsciiWhitespace(text).empty()) return absl::OkStatus();
    int32_t batches = 0;
    auto emit = [&](const int64_t* tokens, int32_t count) {
      cc->Outputs().Tag("BATCH").AddPacket(
          MakePacket<TtsBatch>(TtsBatch{
              tts_, {tokens, tokens + count}, speaker_, speed_})
              .At(Timestamp(next_batch_++)));
    };
    std::lock_guard lock(tts_->frontend);
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      // Matcha is fast enough to keep chunks short throughout a stream.
      const int max_words = matcha_ || next_batch_ == 0 ? 8 : 20;
      batches = SherpaOnnxSpeechTtsPrepare(
          tts_->handle.get(), text.c_str(), max_words,
          [](const int64_t* data, int32_t count, void* context) {
            (*static_cast<decltype(emit)*>(context))(data, count);
          }, &emit);
    }));
    if (batches == 0) return absl::InvalidArgumentError("TTS text has no speakable content");
    return absl::OkStatus();
  }

 private:
  std::optional<SpeechRun> run_;
  std::shared_ptr<TtsCache::Model> tts_;
  int32_t speaker_ = 0;
  float speed_ = 1.0f;
  int64_t next_batch_ = 0;
  bool matcha_ = false;
};
REGISTER_CALCULATOR(DataMediaPipeTtsPrepareCalculator);
using DataMediaPipeKokoroPrepareCalculator = DataMediaPipeTtsPrepareCalculator;
REGISTER_CALCULATOR(DataMediaPipeKokoroPrepareCalculator);

class DataMediaPipeTtsCalculator final : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->UseService(kCancellation).Optional();
    cc->Inputs().Tag("BATCH").Set<TtsBatch>();
    cc->Outputs().Tag("AUDIO").Set<std::string>();
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext* cc) override {
    run_.emplace(cc);
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    SpeechTrace trace("SpeechTtsInference");
    const auto& batch = cc->Inputs().Tag("BATCH").Get<TtsBatch>();
    int32_t synthesized = 0;
    absl::Status status;
    auto emit = [&](const float* samples, int32_t count, int32_t rate) {
      SpeechTrace trace("SpeechTtsPcm");
      status = EmitAudio(cc, samples, count, rate);
    };
    std::lock_guard lock(batch.model->inference);
    ABSL_RETURN_IF_ERROR(run_->Call([&] {
      synthesized = SherpaOnnxSpeechTtsRun(
          batch.model->handle.get(), batch.tokens.data(), batch.tokens.size(),
          batch.speaker, batch.speed,
          [](const float* samples, int32_t count, int32_t rate, void* context) {
            (*static_cast<decltype(emit)*>(context))(samples, count, rate);
          }, &emit);
    }));
    if (!synthesized) return absl::InternalError("TTS returned no playable audio");
    return status;
  }

 private:
  absl::Status EmitAudio(CalculatorContext* cc, const float* samples,
                          int32_t length, int32_t rate) {
    if (rate < 8000 || rate > 192000) {
      return absl::InternalError("TTS returned an unsupported sample rate");
    }
    if ((rate_ != 0 && rate_ != rate) ||
        static_cast<uint64_t>(length) > kMaxSamplePosition - next_sample_) {
      return absl::InternalError("invalid TTS audio timeline");
    }
    rate_ = rate;
    const int32_t block_size = rate_ / 20;
    for (int32_t offset = 0; offset < length;) {
      const int32_t count = std::min(block_size, length - offset);
      std::string pcm;
      pcm.reserve(kPcmHeader + count * 2);
      AppendLittleEndian(static_cast<uint32_t>(rate_), pcm);
      AppendLittleEndian(next_sample_, pcm);
      for (int32_t i = 0; i < count; ++i) {
        const float sample = samples[offset + i];
        if (!std::isfinite(sample))
          return absl::InternalError("TTS PCM is non-finite");
        const float clamped = std::clamp(sample, -1.0f, 32767.0f / 32768.0f);
        const auto value =
            static_cast<int16_t>(std::lround(clamped * 32768.0f));
        AppendLittleEndian(static_cast<uint16_t>(value), pcm);
      }
      cc->Outputs().Tag("AUDIO").AddPacket(
          MakePacket<std::string>(std::move(pcm))
              .At(AudioTimestamp(next_sample_, rate_)));
      offset += count;
      next_sample_ += count;
    }
    return absl::OkStatus();
  }

  std::optional<SpeechRun> run_;
  int32_t rate_ = 0;
  uint64_t next_sample_ = 0;
};
REGISTER_CALCULATOR(DataMediaPipeTtsCalculator);
using DataMediaPipeKokoroCalculator = DataMediaPipeTtsCalculator;
REGISTER_CALCULATOR(DataMediaPipeKokoroCalculator);

}  // namespace
extern "C" __attribute__((visibility("default"))) void
data_mediapipe_trim_speech_models() {
  Detectors().Clear();
  Recognizers().Clear();
  Synthesizers().Clear();
}

}  // namespace data_mediapipe::speech
