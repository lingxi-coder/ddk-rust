// SPDX-License-Identifier: Apache-2.0
#include "data_mediapipe/codec/h264_backend.h"

#if defined(__ANDROID__) && !MEDIAPIPE_DISABLE_GPU
#include <jni.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "data_media_codec_native/annex_b.h"
#include "mediapipe/framework/port/android_trace_section.h"
#include "mediapipe/gpu/gl_base.h"
#include "mediapipe/gpu/gl_texture_buffer.h"
#include "mediapipe/gpu/gpu_service.h"
#include "mediapipe/gpu/gpu_shared_data_internal.h"
#include "mediapipe/java/com/google/mediapipe/framework/jni/graph.h"
#include "mediapipe/java/com/google/mediapipe/framework/jni/jni_util.h"

namespace mediapipe {
namespace {

constexpr int kMaxAccessUnitBytes = 4 * 1024 * 1024;
constexpr GLenum kExternalTexture = 0x8D65;
using Parser = std::unique_ptr<DdkH264Parser, decltype(&ddk_h264_delete)>;
using namespace std::chrono_literals;
enum class DecoderResult : jint { kFallback = -1, kWaiting = 0, kReady = 1 };

struct JavaMethods {
  jclass bridge = nullptr;
  jmethodID current_context = nullptr;
  jmethodID create_encoder = nullptr;
  jmethodID offer = nullptr;
  jmethodID close_encoder = nullptr;
  jmethodID request_keyframe = nullptr;
  jmethodID create_decoder = nullptr;
  jmethodID configure = nullptr;
  jmethodID queue = nullptr;
  jmethodID drain = nullptr;
  jmethodID last_rendered_pts = nullptr;
  jmethodID signal_end = nullptr;
  jmethodID flush = nullptr;
  jmethodID close_decoder = nullptr;
  jmethodID release_texture = nullptr;
};
JavaMethods methods;
std::once_flag register_once;

absl::Status JavaStatus(JNIEnv* env, const char* step) {
  if (!env->ExceptionCheck()) return absl::OkStatus();
  jthrowable exception = env->ExceptionOccurred();
  env->ExceptionClear();
  jclass cls = env->GetObjectClass(exception);
  jmethodID to_string = env->GetMethodID(cls, "toString", "()Ljava/lang/String;");
  auto description = static_cast<jstring>(env->CallObjectMethod(exception, to_string));
  std::string message = android::JStringToStdString(env, description);
  env->DeleteLocalRef(description);
  env->DeleteLocalRef(cls);
  env->DeleteLocalRef(exception);
  return absl::InternalError(absl::StrCat(step, " failed: ", message));
}

std::shared_ptr<const void> Own(DdkH264Bytes bytes) {
  return {bytes.owner, [](const void* owner) {
            ddk_h264_release_bytes(const_cast<void*>(owner));
          }};
}

void ReleaseRetainedAccessUnit(void* owner) {
  delete static_cast<H264AccessUnit*>(owner);
}

class AndroidH264Backend final : public H264Backend {
 public:
  AndroidH264Backend(bool encode, const H264CodecOptions& options,
                     std::shared_ptr<GlContext> gl_context,
                     std::shared_ptr<H264Results> results)
      : encode_(encode),
        enabled_(options.start_enabled()),
        options_(options),
        gl_context_(std::move(gl_context)),
        results_(std::move(results)),
        parser_(ddk_h264_new(), ddk_h264_delete) {}

  absl::Status Start() {
    if (encode_) return absl::OkStatus();
    // Capture the share context before launching the worker. Closing a node on
    // this GL executor must be able to join that worker without waiting on itself.
    ABSL_RETURN_IF_ERROR(gl_context_->Run([this]() -> absl::Status {
      auto* env = java::GetJNIEnv();
      auto local = env->CallStaticObjectMethod(methods.bridge, methods.current_context);
      ABSL_RETURN_IF_ERROR(JavaStatus(env, "Sharing the AVC decoder EGL context"));
      decoder_context_ = env->NewGlobalRef(local);
      env->DeleteLocalRef(local);
      return JavaStatus(env, "Retaining the AVC decoder EGL context");
    }));
    decoder_thread_ = std::thread([this] { Decode(); });
    return absl::OkStatus();
  }

  ~AndroidH264Backend() override { (void)Close(false); }

  absl::Status Submit(const Packet& input) override {
    if (encode_) return Encode(input);
    AndroidTraceSection trace(AndroidTraceSection::Enabled()
        ? absl::StrCat("DG AVC decoder submit ", input.Timestamp().Value()).c_str() : nullptr);
    std::lock_guard lock(mutex_);
    bool discontinuity = std::exchange(next_input_discontinuity_, false);
    const auto& unit = input.Get<H264AccessUnit>();
    // An encoded queue overflow invalidates inter frames until the next IDR.
    if (encoded_.size() == 4 || unit.discontinuity) {
      for (const auto& discarded : encoded_) results_->Complete(discarded.packet.Timestamp());
      encoded_.clear();
      discontinuity = true;
      if (!unit.idr) results_->RequestKeyframe();
    }
    encoded_.push_back({input, discontinuity});
    changed_.notify_one();
    return absl::OkStatus();
  }

  void OnInputDropped() override {
    if (encode_) return;
    std::lock_guard lock(mutex_);
    next_input_discontinuity_ = true;
    results_->RequestKeyframe();
  }

  absl::Status Control(H264Control command) override {
    switch (command) {
      case H264Control::kStop:
        enabled_ = false;
        ABSL_RETURN_IF_ERROR(CloseEncoder(false));
        results_->DropBefore(Timestamp::Done());
        break;
      case H264Control::kStart:
        enabled_ = true;
        break;
      case H264Control::kRequestIdr:
        if (codec_) {
          auto* env = java::GetJNIEnv();
          env->CallStaticVoidMethod(methods.bridge, methods.request_keyframe, codec_);
          return JavaStatus(env, "AVC keyframe request");
        }
        break;
    }
    return absl::OkStatus();
  }

  absl::Status Close(bool drain) override {
    if (encode_) return CloseEncoder(drain);
    if (decoder_thread_.joinable()) {
      {
        std::lock_guard lock(mutex_);
        closing_ = true;
        drain_ = drain;
        abort_decode_.store(!drain, std::memory_order_relaxed);
        changed_.notify_one();
      }
      decoder_thread_.join();
    }
    if (decoder_context_) {
      java::GetJNIEnv()->DeleteGlobalRef(std::exchange(decoder_context_, nullptr));
    }
    return absl::OkStatus();
  }

  bool Encoded(const uint8_t* bytes, size_t size, Timestamp timestamp, bool config) {
    if (config) {
      ddk_h264_configure(parser_.get(), bytes, size);
      return false;
    }
    AndroidTraceSection trace(AndroidTraceSection::Enabled()
        ? absl::StrCat("DG AVC encoded ", timestamp.Value()).c_str() : nullptr);
    DdkH264Bytes unit{};
    bool idr = false;
    if (ddk_h264_normalize(parser_.get(), bytes, size, encoder_needs_idr_, &unit, &idr)) {
      encoder_needs_idr_ = false;
      results_->Complete(timestamp, MakePacket<H264AccessUnit>(H264AccessUnit{
          Own(unit), {reinterpret_cast<const char*>(unit.data), unit.size}, idr, false}));
    } else {
      results_->Complete(timestamp);
    }
    return encoder_needs_idr_;
  }

  bool Decoded(JNIEnv* env, jobject frame, int name, int width, int height,
               Timestamp timestamp, jfloatArray transform) {
    const int64_t pts = timestamp.Value();
    if (pts < first_valid_pts_.load() || pts <= last_latched_.load()) return false;
    AndroidTraceSection trace(AndroidTraceSection::Enabled()
        ? absl::StrCat("DG AVC decoded OES ", pts).c_str() : nullptr);
    std::array<float, 16> matrix;
    env->GetFloatArrayRegion(transform, 0, matrix.size(), matrix.data());
    if (env->ExceptionCheck()) return false;
    auto producer = GlContext::CreateSyncTokenForCurrentExternalContext(gl_context_);
    if (!producer) {
      results_->Fail(absl::InternalError("Could not synchronize the decoder's OES texture"));
      return false;
    }
    jobject texture = env->NewGlobalRef(frame);
    auto wrapped = GlTextureBuffer::Wrap(
        kExternalTexture, name, width, height, GpuBufferFormat::kRGBA32, gl_context_,
        [texture](GlSyncToken fence) {
          auto* env = java::GetJNIEnv();
          auto* token = new GlSyncToken(std::move(fence));
          env->CallStaticVoidMethod(methods.bridge, methods.release_texture, texture,
                                    reinterpret_cast<jlong>(token));
          env->DeleteGlobalRef(texture);
        });
    wrapped->SetTextureTransform(matrix);
    wrapped->Updated(std::move(producer));
    // SurfaceTexture may coalesce queued buffers before it latches. Advance
    // past those timestamps using the PTS of the frame actually acquired.
    results_->DropBefore(timestamp);
    results_->Complete(timestamp, MakePacket<GpuBuffer>(GpuBuffer(std::move(wrapped))));
    last_latched_.store(pts);
    changed_.notify_one();
    return true;
  }

  void Drop(Timestamp timestamp) { results_->Complete(timestamp); }
  void Fail(absl::Status status) { results_->Fail(std::move(status)); }

 private:
  absl::Status Encode(const Packet& input) {
    const Timestamp timestamp = input.Timestamp();
    if (!enabled_) {
      Drop(timestamp);
      return absl::OkStatus();
    }
    AndroidTraceSection trace(AndroidTraceSection::Enabled()
        ? absl::StrCat("DG AVC encoder submit ", timestamp.Value()).c_str() : nullptr);
    const auto& gpu_buffer = input.Get<GpuBuffer>();
    auto texture = gpu_buffer.internal_storage<GlTextureBuffer>();
    if (!texture) {
      return absl::InvalidArgumentError("AVC encoding requires a shared GL texture");
    }
    if (!codec_) {
      int width = options_.width();
      int height = options_.height();
      if (options_.orient_to_input() &&
          (gpu_buffer.width() < gpu_buffer.height()) != (width < height)) {
        std::swap(width, height);
      }
      ABSL_RETURN_IF_ERROR(gl_context_->Run([&]() -> absl::Status {
        auto* env = java::GetJNIEnv();
        jobject local = env->CallStaticObjectMethod(methods.bridge, methods.create_encoder,
            reinterpret_cast<jlong>(this), width, height, options_.fps(),
            options_.bit_rate(), options_.keyframe_interval_seconds(),
            static_cast<jboolean>(options_.require_hardware()));
        ABSL_RETURN_IF_ERROR(JavaStatus(env, "Opening the AVC encoder"));
        codec_ = env->NewGlobalRef(local);
        env->DeleteLocalRef(local);
        return absl::OkStatus();
      }));
    }
    if (results_->TakeEncoderRecovery()) {
      ABSL_RETURN_IF_ERROR(Control(H264Control::kRequestIdr));
    }

    std::array<float, 16> matrix{};
    bool external = texture->target() == kExternalTexture;
    if (external) {
      ABSL_RETURN_IF_ERROR(gl_context_->Run([&]() -> absl::Status {
        auto view = gpu_buffer.GetReadView<GlTextureView>(0);
        if (view.texture_transform() == nullptr) {
          return absl::InvalidArgumentError("AVC OES input is missing its transform");
        }
        matrix = *view.texture_transform();
        return absl::OkStatus();
      }));
    }
    auto* env = java::GetJNIEnv();
    jfloatArray transform = nullptr;
    if (external) {
      transform = env->NewFloatArray(matrix.size());
      env->SetFloatArrayRegion(transform, 0, matrix.size(), matrix.data());
    }
    // GraphTextureFrame takes ownership of this GL lease. Its renderer waits
    // on the producer fence, and inserts a consumer fence before eglSwapBuffers.
    auto* lease = new GlTextureBufferSharedPtr(std::move(texture));
    env->CallStaticVoidMethod(methods.bridge, methods.offer, codec_,
        reinterpret_cast<jlong>(lease), static_cast<jlong>(timestamp.Value()), transform);
    if (transform) env->DeleteLocalRef(transform);
    return JavaStatus(env, "Submitting an AVC input texture");
  }

  absl::Status CloseEncoder(bool drain) {
    if (!codec_) return absl::OkStatus();
    auto* env = java::GetJNIEnv();
    env->CallStaticVoidMethod(methods.bridge, methods.close_encoder, codec_,
                              static_cast<jboolean>(drain));
    env->DeleteGlobalRef(std::exchange(codec_, nullptr));
    parser_.reset(ddk_h264_new());
    encoder_needs_idr_ = true;
    return JavaStatus(env, "Closing the AVC encoder");
  }

  void Decode() {
    auto* env = java::GetJNIEnv();
    auto status = DecodePackets(env);
    if (codec_) {
      env->CallVoidMethod(codec_, methods.close_decoder);
      auto close_status = JavaStatus(env, "Closing the AVC decoder");
      status.Update(close_status);
      env->DeleteGlobalRef(std::exchange(codec_, nullptr));
    }
    if (!status.ok()) Fail(std::move(status));
  }

  absl::StatusOr<DecoderResult> DrainDecoder(JNIEnv* env, const char* step) {
    // Several releases in one callback can replace the previous image before
    // SurfaceTexture latches it. Keep one release in flight per shared OES texture.
    const auto released = env->CallLongMethod(codec_, methods.last_rendered_pts);
    ABSL_RETURN_IF_ERROR(JavaStatus(env, step));
    if (released >= first_valid_pts_.load() && released > last_latched_.load()) {
      return DecoderResult::kWaiting;
    }
    const auto result = static_cast<DecoderResult>(env->CallIntMethod(codec_, methods.drain));
    ABSL_RETURN_IF_ERROR(JavaStatus(env, step));
    return result;
  }

  absl::Status DrainDecoderAtEnd(JNIEnv* env, int64_t last_queued) {
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    bool eos_sent = false;
    bool eos_seen = false;
    while (std::chrono::steady_clock::now() < deadline) {
      if (last_latched_.load() >= last_queued) return absl::OkStatus();
      if (!eos_seen) {
        ABSL_ASSIGN_OR_RETURN(auto result, DrainDecoder(env, "Draining the AVC decoder"));
        if (result == DecoderResult::kFallback) return absl::OkStatus();
        eos_seen = result == DecoderResult::kReady;
      }
      if (eos_seen) {
        auto last_rendered = env->CallLongMethod(codec_, methods.last_rendered_pts);
        ABSL_RETURN_IF_ERROR(JavaStatus(env, "Waiting for the last AVC Surface frame"));
        if (last_latched_.load() >= last_rendered) return absl::OkStatus();
      }
      if (!eos_sent) {
        const auto result = static_cast<DecoderResult>(env->CallIntMethod(
            codec_, methods.signal_end, static_cast<jlong>(last_queued + 1)));
        ABSL_RETURN_IF_ERROR(JavaStatus(env, "Ending the AVC stream"));
        if (result == DecoderResult::kFallback) return absl::OkStatus();
        eos_sent = result == DecoderResult::kReady;
      }
      std::unique_lock lock(mutex_);
      changed_.wait_for(lock, 2ms);
    }
    return absl::DeadlineExceededError("Timed out draining the AVC decoder");
  }

  absl::Status DecodePackets(JNIEnv* env) {
    bool needs_idr = true;
    bool needs_reconfigure = false;
    int64_t last_queued = -1;
    int64_t last_progress = -1;
    auto stalled_at = std::chrono::steady_clock::now() + 300ms;
    auto recover = [&] {
      first_valid_pts_.store(Timestamp::Done().Value());
      if (last_queued >= 0) results_->DropBefore(Timestamp(last_queued).NextAllowedInStream());
      needs_idr = true;
      needs_reconfigure = true;
      last_queued = -1;
      if (!abort_decode_.load(std::memory_order_relaxed)) results_->RequestKeyframe();
    };
    for (;;) {
      Packet input;
      bool drain = false;
      {
        std::unique_lock lock(mutex_);
        const auto observed = last_latched_.load();
        const auto ready = [this, observed] {
          return closing_ || !encoded_.empty() || last_latched_.load() != observed;
        };
        if (codec_ && last_queued > observed) {
          changed_.wait_for(lock, 2ms, ready);
        } else {
          changed_.wait(lock, ready);
        }
        if (closing_ && (!drain_ || encoded_.empty())) {
          if (!drain_ || !codec_ || last_queued < 0) return absl::OkStatus();
          drain = true;
        } else if (!encoded_.empty()) {
          needs_idr |= encoded_.front().discontinuity;
          input = std::move(encoded_.front().packet);
          encoded_.pop_front();
        }
      }

      if (drain) return DrainDecoderAtEnd(env, last_queued);

      if (codec_) {
        ABSL_ASSIGN_OR_RETURN(auto result, DrainDecoder(env, "Draining an AVC decoded frame"));
        if (result == DecoderResult::kFallback) recover();
      }
      const auto last_latched = last_latched_.load();
      if (last_latched != last_progress) {
        last_progress = last_latched;
        stalled_at = std::chrono::steady_clock::now() + 300ms;
      }
      if (last_queued > last_latched && std::chrono::steady_clock::now() >= stalled_at) {
        results_->DropBefore(Timestamp(last_queued).NextAllowedInStream());
        results_->RequestKeyframe();
        needs_idr = true;
        last_queued = -1;
      }
      if (input.IsEmpty()) continue;

      const auto& unit = input.Get<H264AccessUnit>();
      const Timestamp timestamp = input.Timestamp();
      needs_idr |= unit.discontinuity;
      if (unit.Size() == 0 || unit.Size() > kMaxAccessUnitBytes ||
          (needs_idr && !unit.idr)) {
        Drop(timestamp);
        continue;
      }

      if (unit.idr) {
        const auto parameters = unit.Configuration();
        ddk_h264_configure(parser_.get(),
            reinterpret_cast<const uint8_t*>(parameters.data()), parameters.size());
        const uint64_t generation = ddk_h264_config_generation(parser_.get());
        bool reconfigure = !codec_ || needs_reconfigure || generation != decoder_generation_;
        if (reconfigure || needs_idr) {
          first_valid_pts_.store(timestamp.Value());
          results_->DropBefore(timestamp);
        }
        if (!reconfigure && needs_idr) {
          reconfigure = !env->CallBooleanMethod(codec_, methods.flush);
          ABSL_RETURN_IF_ERROR(JavaStatus(env, "Flushing AVC when recovering an IDR"));
        }
        if (reconfigure) {
          DdkH264DecoderConfig config{};
          if (!ddk_h264_decoder_config(parser_.get(), &config)) {
            results_->RequestKeyframe();
            needs_idr = true;
            Drop(timestamp);
            continue;
          }
          const auto sps_owner = Own(config.sps);
          const auto pps_owner = Own(config.pps);
          const std::string_view sps(reinterpret_cast<const char*>(config.sps.data), config.sps.size);
          const std::string_view pps(reinterpret_cast<const char*>(config.pps.data), config.pps.size);
          ABSL_RETURN_IF_ERROR(ConfigureDecoder(env, config.width, config.height, sps, pps,
                                                unit.fragments != nullptr));
          decoder_generation_ = generation;
          needs_reconfigure = false;
        }
        needs_idr = false;
      }
      if (!codec_) {
        Drop(timestamp);
        continue;
      }

      jobject bytes = unit.fragments ? nullptr : env->NewDirectByteBuffer(
          const_cast<char*>(unit.bytes.data()), unit.bytes.size());
      const auto fragmented = reinterpret_cast<jlong>(unit.fragments);
      ABSL_RETURN_IF_ERROR(JavaStatus(env, "Wrapping an AVC input buffer"));
      const auto deadline = std::chrono::steady_clock::now() + 120ms;
      auto queued = DecoderResult::kWaiting;
      auto status = absl::OkStatus();
      do {
        queued = static_cast<DecoderResult>(env->CallIntMethod(codec_, methods.queue, bytes,
            static_cast<jint>(unit.Size()), fragmented, static_cast<jlong>(timestamp.Value())));
        status = JavaStatus(env, "Submitting AVC compressed data");
        if (!status.ok() || queued != DecoderResult::kWaiting) break;
        auto output = DrainDecoder(env, "Draining the AVC decoder input queue");
        if (!output.ok()) {
          status = output.status();
          break;
        }
        if (*output == DecoderResult::kFallback) {
          queued = DecoderResult::kFallback;
          break;
        }
        std::this_thread::sleep_for(1ms);
      } while (!abort_decode_.load(std::memory_order_relaxed) &&
               std::chrono::steady_clock::now() < deadline);
      if (bytes) env->DeleteLocalRef(bytes);
      ABSL_RETURN_IF_ERROR(status);
      if (queued == DecoderResult::kReady) {
        if (last_queued <= last_latched) stalled_at = std::chrono::steady_clock::now() + 300ms;
        last_queued = timestamp.Value();
      } else {
        Drop(timestamp);
        if (queued == DecoderResult::kFallback) {
          recover();
        } else {
          needs_idr = true;
          if (!abort_decode_.load(std::memory_order_relaxed)) results_->RequestKeyframe();
        }
      }
    }
  }

  absl::Status ConfigureDecoder(JNIEnv* env, int width, int height,
                                std::string_view sps, std::string_view pps, bool fragmented) {
    if (!codec_) {
      auto local = env->CallStaticObjectMethod(methods.bridge, methods.create_decoder,
          reinterpret_cast<jlong>(this), decoder_context_);
      ABSL_RETURN_IF_ERROR(JavaStatus(env, "Opening an AVC decoder Surface"));
      codec_ = env->NewGlobalRef(local);
      env->DeleteLocalRef(local);
      ABSL_RETURN_IF_ERROR(JavaStatus(env, "Retaining the AVC decoder Surface"));
    }
    auto sps_java = env->NewByteArray(sps.size());
    env->SetByteArrayRegion(sps_java, 0, sps.size(), reinterpret_cast<const jbyte*>(sps.data()));
    auto pps_java = env->NewByteArray(pps.size());
    env->SetByteArrayRegion(pps_java, 0, pps.size(), reinterpret_cast<const jbyte*>(pps.data()));
    env->CallVoidMethod(codec_, methods.configure, width, height, sps_java, pps_java,
                         static_cast<jboolean>(options_.require_hardware()),
                         static_cast<jboolean>(fragmented));
    env->DeleteLocalRef(sps_java);
    env->DeleteLocalRef(pps_java);
    return JavaStatus(env, "Configuring the AVC decoder");
  }

  const bool encode_;
  bool enabled_;
  const H264CodecOptions options_;
  const std::shared_ptr<GlContext> gl_context_;
  std::shared_ptr<H264Results> results_;
  Parser parser_;
  jobject codec_ = nullptr;
  jobject decoder_context_ = nullptr;
  bool encoder_needs_idr_ = true;
  std::mutex mutex_;
  std::condition_variable changed_;
  struct DecodeInput {
    Packet packet;
    bool discontinuity;
  };
  std::deque<DecodeInput> encoded_;
  bool next_input_discontinuity_ = false;
  bool closing_ = false;
  bool drain_ = false;
  uint64_t decoder_generation_ = 0;
  std::atomic<bool> abort_decode_{false};
  std::atomic<int64_t> first_valid_pts_{-1};
  std::atomic<int64_t> last_latched_{-1};
  std::thread decoder_thread_;
};

}  // namespace

absl::Status DeclareH264PlatformResources(CalculatorContract* contract) {
  contract->UseService(kGpuService).Optional();
  return absl::OkStatus();
}

absl::StatusOr<std::unique_ptr<H264Backend>> CreateH264PlatformBackend(
    CalculatorContext* context, bool encode, const H264CodecOptions& options,
    std::shared_ptr<H264Results> results) {
  auto gpu = context->Service(kGpuService);
  if (!methods.bridge || !gpu.IsAvailable()) {
    return absl::FailedPreconditionError(
        "Initialize H264GraphCodec and share the graph's EGL context before starting");
  }
  auto backend = std::make_unique<AndroidH264Backend>(encode, options,
      gpu.GetObject().gl_context(context), std::move(results));
  ABSL_RETURN_IF_ERROR(backend->Start());
  return backend;
}

#define H264_JNI(name) Java_org_lingxi_datagraph_mediapipe_H264GraphCodec_##name

extern "C" JNIEXPORT void JNICALL H264_JNI(initialize)(JNIEnv* env, jclass cls) {
  std::call_once(register_once, [&] {
    java::SetJavaVM(env);
    methods.bridge = static_cast<jclass>(env->NewGlobalRef(cls));
    const char* encoder = "Lorg/lingxi/datagraph/mediapipe/MediaPipeAvcEncoder;";
    const char* decoder = "Lorg/lingxi/datagraph/mediapipe/H264GraphCodec$Decoder;";
    methods.current_context = env->GetStaticMethodID(cls, "currentContext",
        "()Ljavax/microedition/khronos/egl/EGLContext;");
    methods.create_encoder = env->GetStaticMethodID(cls, "createEncoder",
        absl::StrCat("(JIIIIIZ)", encoder).c_str());
    methods.offer = env->GetStaticMethodID(cls, "offer", absl::StrCat("(", encoder, "JJ[F)V").c_str());
    methods.close_encoder = env->GetStaticMethodID(cls, "closeEncoder",
        absl::StrCat("(", encoder, "Z)V").c_str());
    methods.request_keyframe = env->GetStaticMethodID(cls, "requestKeyframe",
        absl::StrCat("(", encoder, ")V").c_str());
    methods.create_decoder = env->GetStaticMethodID(cls, "createDecoder",
        absl::StrCat("(JLjavax/microedition/khronos/egl/EGLContext;)", decoder).c_str());
    methods.release_texture = env->GetStaticMethodID(cls, "releaseTexture",
        "(Lcom/google/mediapipe/framework/TextureFrame;J)V");
    jclass decoder_cls =
        env->FindClass("org/lingxi/datagraph/mediapipe/H264GraphCodec$Decoder");
    methods.configure = env->GetMethodID(decoder_cls, "configure", "(II[B[BZZ)V");
    methods.queue = env->GetMethodID(decoder_cls, "queue", "(Ljava/nio/ByteBuffer;IJJ)I");
    methods.drain = env->GetMethodID(decoder_cls, "drain", "()I");
    methods.last_rendered_pts = env->GetMethodID(decoder_cls, "lastRenderedPts", "()J");
    methods.signal_end = env->GetMethodID(decoder_cls, "signalEnd", "(J)I");
    methods.flush = env->GetMethodID(decoder_cls, "flush", "()Z");
    methods.close_decoder = env->GetMethodID(decoder_cls, "close", "()V");
    env->DeleteLocalRef(decoder_cls);
  });
}

extern "C" JNIEXPORT jlong JNICALL H264_JNI(nativeCreateAccessUnit)(
    JNIEnv* env, jclass, jlong graph, jobject bytes, jint size, jboolean idr, jboolean gap) {
  const auto* data = static_cast<const char*>(env->GetDirectBufferAddress(bytes));
  if (!data || size <= 0 || size > kMaxAccessUnitBytes ||
      size > env->GetDirectBufferCapacity(bytes)) {
    android::ThrowIfError(env, absl::InvalidArgumentError("Invalid H.264 direct buffer"));
    return 0;
  }
  AndroidTraceSection trace(absl::StrCat("DG AVC graph compressed copy ", size).c_str());
  return reinterpret_cast<android::Graph*>(graph)->WrapPacketIntoContext(
      MakePacket<H264AccessUnit>(H264AccessUnit::Copy({data, static_cast<size_t>(size)}, idr, gap)));
}

extern "C" JNIEXPORT jlong JNICALL H264_JNI(nativeAdoptAccessUnit)(
    JNIEnv* env, jclass, jlong graph, jlong data, jint size, jlong owner,
    jlong release_address, jboolean idr, jboolean gap) {
  auto release = reinterpret_cast<void (*)(void*)>(release_address);
  if (!owner || !release) {
    android::ThrowIfError(env, absl::InvalidArgumentError("Missing H.264 buffer owner"));
    return 0;
  }
  std::shared_ptr<const void> storage(reinterpret_cast<void*>(owner),
      [release](void* allocation) { release(allocation); });
  if (!data || size <= 0 || size > kMaxAccessUnitBytes || !graph) {
    android::ThrowIfError(env, absl::InvalidArgumentError("Invalid owned H.264 access unit"));
    return 0;
  }
  return reinterpret_cast<android::Graph*>(graph)->WrapPacketIntoContext(
      MakePacket<H264AccessUnit>(H264AccessUnit{std::move(storage),
          {reinterpret_cast<const char*>(data), static_cast<size_t>(size)},
          idr != JNI_FALSE, gap != JNI_FALSE}));
}

extern "C" JNIEXPORT jlong JNICALL H264_JNI(nativeAdoptFragmentedAccessUnit)(
    JNIEnv* env, jclass, jlong graph, jint size, jlong owner, jlong release_address,
    jlong writer_address, jlong config, jint config_size, jboolean idr, jboolean gap) {
  auto release = reinterpret_cast<void (*)(void*)>(release_address);
  if (!owner || !release) {
    android::ThrowIfError(env, absl::InvalidArgumentError("Missing H.264 fragment owner"));
    return 0;
  }
  std::shared_ptr<const void> storage(reinterpret_cast<void*>(owner),
      [release](void* allocation) { release(allocation); });
  auto write = reinterpret_cast<H264FragmentedData::Writer>(writer_address);
  if (!graph || !write || size <= 0 || size > kMaxAccessUnitBytes || config_size < 0 ||
      config_size > size || (config_size > 0 && !config)) {
    android::ThrowIfError(env, absl::InvalidArgumentError("Invalid fragmented H.264 access unit"));
    return 0;
  }
  std::string_view parameter_sets;
  if (config_size > 0) parameter_sets = {reinterpret_cast<const char*>(config),
                                        static_cast<size_t>(config_size)};
  auto fragments = std::make_shared<H264FragmentedData>(std::move(storage), parameter_sets,
                                                        size, write);
  return reinterpret_cast<android::Graph*>(graph)->WrapPacketIntoContext(
      MakePacket<H264AccessUnit>(H264AccessUnit{fragments, {}, idr != JNI_FALSE,
                                                gap != JNI_FALSE, fragments.get()}));
}

extern "C" JNIEXPORT jint JNICALL H264_JNI(nativeWriteAccessUnit)(
    JNIEnv* env, jclass, jlong source, jobject destination, jint offset) {
  // The calling native worker keeps the packet alive across this synchronous callback.
  const auto* fragments = reinterpret_cast<const H264FragmentedData*>(source);
  auto* data = static_cast<uint8_t*>(env->GetDirectBufferAddress(destination));
  const auto capacity = env->GetDirectBufferCapacity(destination);
  if (!fragments || !data || offset < 0 || offset > capacity ||
      fragments->size > static_cast<size_t>(capacity - offset)) return 0;
  return fragments->Write(data + offset) ? static_cast<jint>(fragments->size) : 0;
}

extern "C" JNIEXPORT jlong JNICALL H264_JNI(nativeCreateControl)(
    JNIEnv*, jclass, jlong graph, jint command) {
  return reinterpret_cast<android::Graph*>(graph)->WrapPacketIntoContext(MakePacket<int>(command));
}

extern "C" JNIEXPORT jobject JNICALL H264_JNI(nativeBytes)(
    JNIEnv* env, jclass, jlong handle) {
  const Packet packet = android::Graph::GetPacketFromHandle(handle);
  if (android::ThrowIfError(env, packet.ValidateAsType<H264AccessUnit>())) return nullptr;
  const auto bytes = packet.Get<H264AccessUnit>().Read();
  if (bytes.empty()) {
    android::ThrowIfError(env, absl::InternalError("Could not read H.264 access unit"));
    return nullptr;
  }
  return env->NewDirectByteBuffer(const_cast<char*>(bytes.data()), bytes.size());
}

extern "C" JNIEXPORT void JNICALL H264_JNI(nativeRetainAccessUnit)(
    JNIEnv* env, jclass, jlong handle, jlongArray result) {
  const Packet packet = android::Graph::GetPacketFromHandle(handle);
  if (android::ThrowIfError(env, packet.ValidateAsType<H264AccessUnit>())) return;
  auto owner = std::make_unique<H264AccessUnit>(packet.Get<H264AccessUnit>());
  const auto bytes = owner->Read();
  if (bytes.empty()) {
    android::ThrowIfError(env, absl::InternalError("Could not retain H.264 access unit"));
    return;
  }
  const jlong metadata[] = {reinterpret_cast<jlong>(bytes.data()),
      static_cast<jlong>(bytes.size()), reinterpret_cast<jlong>(owner.get()),
      reinterpret_cast<jlong>(&ReleaseRetainedAccessUnit), owner->idr};
  env->SetLongArrayRegion(result, 0, std::size(metadata), metadata);
  if (!env->ExceptionCheck()) owner.release();
}

extern "C" JNIEXPORT jboolean JNICALL H264_JNI(encoderOutput)(
    JNIEnv* env, jclass, jlong owner, jobject buffer, jint offset, jint size,
    jlong timestamp, jboolean config) {
  const auto* bytes = static_cast<const uint8_t*>(env->GetDirectBufferAddress(buffer));
  auto* backend = reinterpret_cast<AndroidH264Backend*>(owner);
  if (!bytes || offset < 0 || size <= 0 || size > kMaxAccessUnitBytes ||
      static_cast<int64_t>(offset) + size > env->GetDirectBufferCapacity(buffer)) {
    if (!config) backend->Drop(Timestamp(timestamp));
    return JNI_TRUE;
  }
  return backend->Encoded(bytes + offset, size, Timestamp(timestamp), config);
}

extern "C" JNIEXPORT jboolean JNICALL H264_JNI(decoderOutput)(
    JNIEnv* env, jclass, jlong owner, jobject frame, jint name, jint width, jint height,
    jlong timestamp, jfloatArray transform) {
  return reinterpret_cast<AndroidH264Backend*>(owner)->Decoded(
      env, frame, name, width, height, Timestamp(timestamp), transform);
}

extern "C" JNIEXPORT void JNICALL H264_JNI(dropped)(
    JNIEnv*, jclass, jlong owner, jlong timestamp) {
  reinterpret_cast<AndroidH264Backend*>(owner)->Drop(Timestamp(timestamp));
}

extern "C" JNIEXPORT void JNICALL H264_JNI(failed)(
    JNIEnv* env, jclass, jlong owner, jstring message) {
  reinterpret_cast<AndroidH264Backend*>(owner)->Fail(
      absl::InternalError(android::JStringToStdString(env, message)));
}

#undef H264_JNI
}  // namespace mediapipe
#endif  // defined(__ANDROID__) && !MEDIAPIPE_DISABLE_GPU
