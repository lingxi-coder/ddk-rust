// SPDX-License-Identifier: Apache-2.0
#include "data_mediapipe/codec/h264_backend.h"

#include <memory>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "mediapipe/framework/subgraph.h"
#include "mediapipe/framework/tool/status_util.h"
#include "mediapipe/gpu/gpu_buffer.h"
#if defined(__ANDROID__) && !MEDIAPIPE_DISABLE_GPU
#include "mediapipe/gpu/gl_context_options.pb.h"
#endif

namespace mediapipe {
namespace {

class H264SubmitCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    if (cc->Inputs().HasTag("VIDEO")) {
      cc->Inputs().Tag("VIDEO").Set<GpuBuffer>();
    } else {
      cc->Inputs().Tag("H264").Set<H264AccessUnit>();
    }
    if (cc->Inputs().HasTag("CONTROL")) cc->Inputs().Tag("CONTROL").Set<int>();
    cc->OutputSidePackets().Tag("RESULTS").Set<std::shared_ptr<H264Results>>();
    cc->UseService(kH264BackendService).Optional();
    return DeclareH264PlatformResources(cc);
  }

  absl::Status Open(CalculatorContext* cc) override {
    encode_ = cc->Inputs().HasTag("VIDEO");
    const auto& options = cc->Options<H264CodecOptions>();
    if (encode_ && (options.width() <= 0 || options.height() <= 0 ||
                    options.fps() <= 0 || options.bit_rate() <= 0 ||
                    options.keyframe_interval_seconds() <= 0)) {
      return absl::InvalidArgumentError("Invalid H.264 encoder dimensions or rate");
    }
    results_ = std::make_shared<H264Results>(encode_);
    auto factory = cc->Service(kH264BackendService);
    ABSL_ASSIGN_OR_RETURN(backend_, factory.IsAvailable()
        ? factory.GetObject()(encode_, options, results_)
        : CreateH264PlatformBackend(cc, encode_, options, results_));
    cc->OutputSidePackets().Tag("RESULTS").Set(
        MakePacket<std::shared_ptr<H264Results>>(results_));
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    if (cc->Inputs().HasTag("CONTROL") && !cc->Inputs().Tag("CONTROL").IsEmpty()) {
      int control = cc->Inputs().Tag("CONTROL").Get<int>();
      if (control < static_cast<int>(H264Control::kStop) ||
          control > static_cast<int>(H264Control::kRequestIdr)) {
        return absl::InvalidArgumentError("Unknown H.264 encoder command");
      }
      ABSL_RETURN_IF_ERROR(backend_->Control(static_cast<H264Control>(control)));
    }
    auto& input = cc->Inputs().Tag(encode_ ? "VIDEO" : "H264");
    if (input.IsEmpty()) return absl::OkStatus();
    const bool recovery_idr = !encode_ && input.Get<H264AccessUnit>().idr
        && input.Get<H264AccessUnit>().discontinuity;
    if (!results_->Admit(input.Value().Timestamp(), recovery_idr)) {
      backend_->OnInputDropped();
      return absl::OkStatus();
    }
    return backend_->Submit(input.Value());
  }

  absl::Status Close(CalculatorContext* cc) override {
    if (!backend_) return absl::OkStatus();
    auto status = backend_->Close(cc->GraphStatus().ok());
    results_->Finish();
    return status;
  }

 private:
  bool encode_ = false;
  std::shared_ptr<H264Results> results_;
  std::unique_ptr<H264Backend> backend_;
};
REGISTER_CALCULATOR(H264SubmitCalculator);

class H264ResultSourceCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->InputSidePackets().Tag("RESULTS").Set<std::shared_ptr<H264Results>>();
    if (cc->Outputs().HasTag("H264")) {
      cc->Outputs().Tag("H264").Set<H264AccessUnit>();
    } else {
      cc->Outputs().Tag("VIDEO").Set<GpuBuffer>();
    }
    if (cc->Outputs().HasTag("KEYFRAME_REQUEST")) {
      cc->Outputs().Tag("KEYFRAME_REQUEST").Set<bool>();
    }
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext* cc) override {
    results_ = cc->InputSidePackets().Tag("RESULTS").Get<std::shared_ptr<H264Results>>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    auto batch = results_->Wait();
    ABSL_RETURN_IF_ERROR(batch.status);
    auto& output = cc->Outputs().Tag(cc->Outputs().HasTag("H264") ? "H264" : "VIDEO");
    for (auto& packet : batch.packets) output.AddPacket(std::move(packet));
    if (batch.bound > output.NextTimestampBound()) {
      output.SetNextTimestampBound(batch.bound);
    }
    if (batch.request_keyframe && cc->Outputs().HasTag("KEYFRAME_REQUEST")) {
      auto& feedback = cc->Outputs().Tag("KEYFRAME_REQUEST");
      feedback.AddPacket(MakePacket<bool>(true).At(feedback.NextTimestampBound().IsRangeValue()
          ? feedback.NextTimestampBound() : Timestamp(0)));
    }
    return batch.done ? tool::StatusStop() : absl::OkStatus();
  }

 private:
  std::shared_ptr<H264Results> results_;
};
REGISTER_CALCULATOR(H264ResultSourceCalculator);

CalculatorGraphConfig MakeCodecGraph(bool encode, const H264CodecOptions& options,
                                     bool has_control, bool has_feedback = false) {
  CalculatorGraphConfig config;
  const char* input = encode ? "VIDEO:input" : "H264:input";
  const char* output = encode ? "H264:output" : "VIDEO:output";
  config.add_input_stream(input);
  config.add_output_stream(output);
  auto* submit = config.add_node();
  submit->set_calculator("H264SubmitCalculator");
  submit->add_input_stream(input);
  submit->add_output_side_packet("RESULTS:results");
  *submit->mutable_options()->MutableExtension(H264CodecOptions::ext) = options;
#if defined(__ANDROID__) && !MEDIAPIPE_DISABLE_GPU
  // MediaPipe schedules GPU-service calculators on their GL context's executor.
  // Keep codec submission off the context used for synchronous inference.
  submit->mutable_options()->MutableExtension(GlContextOptions::ext)
      ->set_gl_context_name("h264_codec");
#endif
  if (has_control) {
    config.add_input_stream("CONTROL:control");
    submit->add_input_stream("CONTROL:control");
    submit->mutable_input_stream_handler()->set_input_stream_handler(
        "ImmediateInputStreamHandler");
  }
  auto* source = config.add_node();
  source->set_calculator("H264ResultSourceCalculator");
  source->add_input_side_packet("RESULTS:results");
  source->add_output_stream(output);
  if (has_feedback) {
    config.add_output_stream("KEYFRAME_REQUEST:keyframe_request");
    source->add_output_stream("KEYFRAME_REQUEST:keyframe_request");
  }
  return config;
}

class H264EncodeCalculator : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(SubgraphContext* sc) override {
    const auto& node = sc->OriginalNode();
    bool has_control = false;
    for (const auto& stream : node.input_stream()) {
      if (stream.rfind("CONTROL:", 0) == 0) has_control = true;
    }
    return MakeCodecGraph(true, GetOptions<H264CodecOptions>(node), has_control);
  }
};
REGISTER_MEDIAPIPE_GRAPH(H264EncodeCalculator);

class H264DecodeCalculator : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(SubgraphContext* sc) override {
    const auto& node = sc->OriginalNode();
    bool has_feedback = false;
    for (const auto& stream : node.output_stream()) {
      if (stream.rfind("KEYFRAME_REQUEST:", 0) == 0) has_feedback = true;
    }
    return MakeCodecGraph(false, GetOptions<H264CodecOptions>(node), false, has_feedback);
  }
};
REGISTER_MEDIAPIPE_GRAPH(H264DecodeCalculator);

}  // namespace
}  // namespace mediapipe
