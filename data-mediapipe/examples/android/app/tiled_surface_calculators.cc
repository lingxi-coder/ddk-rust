// SPDX-License-Identifier: Apache-2.0

#include <memory>
#include <utility>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "mediapipe/framework/api2/node.h"
#include "mediapipe/framework/api2/packet.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/tiling_types.h"
#include "mediapipe/framework/port/android_trace_section.h"
#include "mediapipe/framework/port/ret_check.h"
#include "mediapipe/gpu/gpu_buffer.h"
#include "mediapipe/util/render_data.pb.h"
#include "detection_preparation_pacer.h"
#include "tiled_preview_annotations.h"

namespace mediapipe {
namespace {

using api2::Input;
using api2::Output;
using api2::SideInput;
using api2::SideOutput;
using FrameSize = std::pair<int, int>;

// The renderer can open before the detector has published its stream headers.
class PreviewAnnotationStoreCalculator : public api2::Node {
 public:
  static constexpr SideOutput<std::shared_ptr<TiledPreviewAnnotations>> kStore{
      "ANNOTATIONS"};
  MEDIAPIPE_NODE_CONTRACT(kStore);

  absl::Status Open(CalculatorContext* cc) override {
    kStore(cc).Set(std::make_shared<TiledPreviewAnnotations>());
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext*) override { return absl::OkStatus(); }
};

MEDIAPIPE_REGISTER_NODE(PreviewAnnotationStoreCalculator);

// Stores each completed detection frame. The packet outputs also serve the
// overlay path that composites into an intermediate video texture.
class LatestDetectionAnnotationsCalculator : public api2::Node {
 public:
  static constexpr Input<GpuBuffer>::Optional kPreview{"PREVIEW"};
  static constexpr Input<FrameSize> kSize{"FRAME_SIZE"};
  static constexpr Input<RenderData> kCells{"CELLS"};
  static constexpr Input<RenderData> kTracks{"TRACKS"};
  static constexpr Output<RenderData>::Optional kPreviewCells{"CELLS"};
  static constexpr Output<RenderData>::Optional kPreviewTracks{"TRACKS"};
  static constexpr SideInput<std::shared_ptr<TiledPreviewAnnotations>>::Optional
      kSharedAnnotations{"ANNOTATIONS"};
  MEDIAPIPE_NODE_CONTRACT(kPreview, kSize, kCells, kTracks, kPreviewCells,
                          kPreviewTracks, kSharedAnnotations);

  static absl::Status UpdateContract(CalculatorContract* cc) {
    // Only the preview input advances the outputs. Detector timestamps may
    // arrive later through the independent detector sync set.
    cc->SetTimestampOffset(TimestampDiff::Unset());
    return absl::OkStatus();
  }

  absl::Status Open(CalculatorContext* cc) override {
    annotations_ = kSharedAnnotations(cc).IsConnected()
                       ? kSharedAnnotations(cc).Get()
                       : std::make_shared<TiledPreviewAnnotations>();
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    const Timestamp timestamp = cc->InputTimestamp();
    if (!kSize(cc).IsEmpty()) {
      annotations_->Update(*kSize(cc), timestamp, kCells(cc), kTracks(cc));
    }
    if (kPreview(cc).IsConnected() && !kPreview(cc).IsEmpty()) {
      const GpuBuffer& frame = *kPreview(cc);
      auto annotations =
          annotations_->ForFrame(frame.width(), frame.height(), timestamp);
      if (!annotations.cells.IsEmpty()) {
        kPreviewCells(cc).Send(annotations.cells.At(timestamp));
      } else {
        kPreviewCells(cc).Send(RenderData());
      }
      if (!annotations.tracks.IsEmpty()) {
        kPreviewTracks(cc).Send(annotations.tracks.At(timestamp));
      } else {
        kPreviewTracks(cc).Send(RenderData());
      }
    }
    return absl::OkStatus();
  }

 private:
  std::shared_ptr<TiledPreviewAnnotations> annotations_;
};

MEDIAPIPE_REGISTER_NODE(LatestDetectionAnnotationsCalculator);

// The Android YOLO presets emit at most one batch per camera frame. Restore
// the camera timestamp so its prepared tensor and frame metadata can be queued
// together. The tensor packet retains the existing GPU buffer.
class PreparedTileFrameCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Tag("BATCH_INFO").Set<TensorBatchInfo>();
    cc->Inputs().Tag("TENSORS").SetAny();
    cc->Outputs().Tag("BATCH_INFO").Set<TensorBatchInfo>();
    cc->Outputs().Tag("TENSORS").SetSameAs(&cc->Inputs().Tag("TENSORS"));
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    const auto& input_info = cc->Inputs().Tag("BATCH_INFO");
    RET_CHECK(!input_info.IsEmpty());
    const auto& info = input_info.Get<TensorBatchInfo>();
    RET_CHECK(info.total_batches == 0 || info.total_batches == 1)
        << "The Android camera detector expects one batch per frame";
    const Timestamp timestamp(info.source_frame_timestamp);
    const Packet& tensors = cc->Inputs().Tag("TENSORS").Value();
    RET_CHECK_EQ(tensors.IsEmpty(), info.total_batches == 0);
    const AndroidTraceSection prepared_trace(
        AndroidTraceSection::Enabled()
            ? absl::StrCat("DG tiles prepared ", timestamp.Value()).c_str()
            : nullptr);
    cc->Outputs().Tag("BATCH_INFO").AddPacket(input_info.Value().At(timestamp));
    auto& output = cc->Outputs().Tag("TENSORS");
    if (tensors.IsEmpty()) {
      output.SetNextTimestampBound(timestamp.NextAllowedInStream());
    } else {
      output.AddPacket(tensors.At(timestamp));
    }
    return absl::OkStatus();
  }
};

REGISTER_CALCULATOR(PreparedTileFrameCalculator);

class DetectionPreparationGateCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Tag("FRAME").SetAny();
    cc->Inputs().Tag("SELECTED").Set<TensorBatchInfo>();
    cc->Inputs().Tag("FINISHED").Set<bool>();
    cc->Outputs().Tag("FRAME").SetSameAs(&cc->Inputs().Tag("FRAME"));
    cc->SetInputStreamHandler("ImmediateInputStreamHandler");
    cc->SetTimestampOffset(TimestampDiff::Unset());
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    const auto now = DetectionPreparationPacer::Clock::now();
    const Packet& selected = cc->Inputs().Tag("SELECTED").Value();
    if (!selected.IsEmpty()) {
      pacer_.Selected(selected.Timestamp(),
                      selected.Get<TensorBatchInfo>().total_batches != 0, now);
    }
    const Packet& finished = cc->Inputs().Tag("FINISHED").Value();
    if (!finished.IsEmpty()) {
      pacer_.Released(finished.Timestamp(), now);
    }
    const Packet& frame = cc->Inputs().Tag("FRAME").Value();
    if (frame.IsEmpty()) {
      return absl::OkStatus();
    }
    auto& output = cc->Outputs().Tag("FRAME");
    if (pacer_.Admit(frame.Timestamp(), now)) {
      output.AddPacket(frame);
    } else {
      const AndroidTraceSection skipped(
          AndroidTraceSection::Enabled()
              ? absl::StrCat("DG GPU preparation skipped ",
                             frame.Timestamp().Value()).c_str()
              : nullptr);
      output.SetNextTimestampBound(frame.Timestamp().NextAllowedInStream());
    }
    return absl::OkStatus();
  }

 private:
  DetectionPreparationPacer pacer_;
};

REGISTER_CALCULATOR(DetectionPreparationGateCalculator);

// A GPU frame releases its slot as soon as its output can take the one
// post-processing slot. The prepared-frame limiter then selects its newest
// available frame. A frame without tiles skips GPU inference.
class DetectionPipelineCreditCalculator : public CalculatorBase {
 public:
  static absl::Status GetContract(CalculatorContract* cc) {
    cc->Inputs().Tag("GPU_OUTPUT").SetAny();
    if (cc->Inputs().HasTag("DROPPED")) cc->Inputs().Tag("DROPPED").Set<bool>();
    cc->Inputs().Tag("BATCH_INFO").Set<TensorBatchInfo>();
    cc->Inputs().Tag("RESULT").SetAny();
    cc->Outputs().Tag("FINISHED").Set<bool>();
    cc->SetInputStreamHandler("ImmediateInputStreamHandler");
    cc->SetTimestampOffset(TimestampDiff::Unset());
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    const auto& result = cc->Inputs().Tag("RESULT");
    if (!result.IsEmpty()) {
      latest_result_ = result.Value().Timestamp();
    }
    const auto& gpu_output = cc->Inputs().Tag("GPU_OUTPUT");
    const auto& info = cc->Inputs().Tag("BATCH_INFO");
    const bool dropped = cc->Inputs().HasTag("DROPPED") &&
                         !cc->Inputs().Tag("DROPPED").IsEmpty();
    if (!gpu_output.IsEmpty() || dropped ||
        (!info.IsEmpty() && info.Get<TensorBatchInfo>().total_batches == 0)) {
      RET_CHECK_EQ(gpu_finished_, Timestamp::Unset());
      gpu_finished_ = cc->InputTimestamp();
    }
    if (gpu_finished_ != Timestamp::Unset() &&
        latest_result_ >= post_processing_) {
      post_processing_ = std::exchange(gpu_finished_, Timestamp::Unset());
      const AndroidTraceSection credit_trace(
          AndroidTraceSection::Enabled()
              ? absl::StrCat("DG GPU credit ", post_processing_.Value()).c_str()
              : nullptr);
      cc->Outputs().Tag("FINISHED").AddPacket(
          MakePacket<bool>(true).At(post_processing_));
    }
    return absl::OkStatus();
  }

 private:
  Timestamp latest_result_ = Timestamp::Unset();
  Timestamp post_processing_ = Timestamp::Unset();
  Timestamp gpu_finished_ = Timestamp::Unset();
};

REGISTER_CALCULATOR(DetectionPipelineCreditCalculator);

}  // namespace
}  // namespace mediapipe
