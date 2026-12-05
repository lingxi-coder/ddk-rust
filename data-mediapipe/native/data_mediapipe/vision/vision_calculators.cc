// SPDX-License-Identifier: Apache-2.0

#include <cmath>
#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "data_mediapipe/vision/vision_graph_options.pb.h"
#include "mediapipe/calculators/tensor/streaming_tiles_to_tensor_batch_calculator.pb.h"
#include "mediapipe/calculators/util/tile_spec_to_tile_plan_calculator.pb.h"
#include "mediapipe/framework/api2/builder.h"
#include "mediapipe/framework/api2/node.h"
#include "mediapipe/framework/api2/packet.h"
#include "mediapipe/framework/formats/detection.pb.h"
#include "mediapipe/framework/formats/image_frame.h"
#include "mediapipe/framework/formats/inference_metadata.pb.h"
#include "mediapipe/framework/formats/rect.pb.h"
#include "mediapipe/framework/subgraph.h"
#include "mediapipe/gpu/gpu_buffer.h"
#include "mediapipe/util/tflite/tflite_model_loader.h"
#include "tflite/schema/schema_generated.h"

namespace mediapipe {
namespace {

using api2::Input;
using api2::OneOf;
using api2::Output;
using api2::Packet;
using api2::SideOutput;
using FrameSize = std::pair<int, int>;
using Detections = std::vector<Detection>;
using Tiles = std::vector<NormalizedRect>;

bool HasPrecompiledNpuModel(const InferenceCalculatorOptions& options) {
  const auto& litert = options.delegate().litert();
  return litert.sequential_fallback() && litert.npu().has_precompiled_model_path();
}

// Loads the model once and publishes both model metadata and source geometry.
class DataGraphModelTilesCalculator : public api2::Node {
 public:
  static constexpr Input<OneOf<ImageFrame, GpuBuffer>> kFrame{"IMAGE"};
  static constexpr Input<Tiles>::Optional kGrid{"GRID"};
  static constexpr SideOutput<TfLiteModelPtr> kModel{"MODEL"};
  static constexpr SideOutput<InferenceMetadata> kMetadata{"METADATA"};
  static constexpr Output<Tiles> kTiles{"TILES"};
  static constexpr Output<FrameSize> kFrameSize{"FRAME_SIZE"};
  static constexpr Output<bool> kRefresh{"REFRESH"};
  MEDIAPIPE_NODE_CONTRACT(kFrame, kGrid, kModel, kMetadata, kTiles, kFrameSize,
                         kRefresh);

  absl::Status Open(CalculatorContext* cc) override {
    const auto& options = cc->Options<DataGraphVisionOptions>();
    overlap_ = options.adaptive_overlap();
    if (!std::isfinite(overlap_) || overlap_ < 0 || overlap_ >= 1) {
      return absl::InvalidArgumentError(
          "Adaptive tile overlap must be in [0, 1).");
    }
    if (options.inference().model_path().empty()) {
      return absl::InvalidArgumentError(
          "Set inference.model_path to a TFLite model.");
    }
    const auto& inference = options.inference();
    const bool use_aot = HasPrecompiledNpuModel(inference);
    auto load = [&](const std::string& path) {
      return TfLiteModelLoader::LoadFromPath(cc->GetResources(), path,
                                             inference.try_mmap_model());
    };
    auto model_result = load(use_aot ? inference.delegate().litert().npu()
                                           .precompiled_model_path()
                                     : inference.model_path());
    const bool aot_loaded = use_aot && model_result.ok();
    if (use_aot && !aot_loaded) model_result = load(inference.model_path());
    ABSL_ASSIGN_OR_RETURN(auto model, std::move(model_result));
    const auto* subgraphs = model.Get()->GetModel()->subgraphs();
    if (subgraphs == nullptr || subgraphs->size() == 0) {
      return absl::InvalidArgumentError(
          "Detection model is missing a subgraph.");
    }
    const auto* graph = subgraphs->Get(0);
    if (graph->inputs() == nullptr || graph->inputs()->size() != 1 ||
        graph->tensors() == nullptr) {
      return absl::InvalidArgumentError(
          "Detection model requires one image input.");
    }
    const int input = graph->inputs()->Get(0);
    if (input < 0 || static_cast<std::size_t>(input) >= graph->tensors()->size()) {
      return absl::InvalidArgumentError(
          "Detection image tensor index is invalid.");
    }
    const auto* tensor = graph->tensors()->Get(input);
    const auto* shape = tensor->shape();
    if (tensor->type() != tflite::TensorType_FLOAT32 || shape == nullptr ||
        shape->size() != 4 || shape->Get(0) <= 0 || shape->Get(1) <= 0 ||
        shape->Get(2) <= 0 || shape->Get(3) != 3) {
      return absl::InvalidArgumentError("Expected static FLOAT32 NHWC RGB input.");
    }
    if (const auto* signature = tensor->shape_signature();
        signature != nullptr && signature->size() != 0) {
      if (signature->size() != shape->size()) {
        return absl::InvalidArgumentError(
            "Invalid detection image shape signature.");
      }
      for (std::size_t i = 0; i < signature->size(); ++i) {
        if (signature->Get(i) != shape->Get(i)) {
          return absl::InvalidArgumentError(
              "Expected a fixed detection image shape.");
        }
      }
    }
    if (options.expected_batch_size() != 0 &&
        options.expected_batch_size() != shape->Get(0)) {
      return absl::InvalidArgumentError(
          "Detection model batch does not match the preset.");
    }

    const int height = shape->Get(1);
    const int width = shape->Get(2);
    model_aspect_ = static_cast<double>(width) / height;
    InferenceMetadata metadata;
    metadata.set_batch_capacity(shape->Get(0));
    metadata.set_input_height(height);
    metadata.set_input_width(width);
    metadata.set_input_channels(3);
    kMetadata(cc).Set(std::move(metadata));
    if (!use_aot || aot_loaded) {
      kModel(cc).Set(std::move(model));
    } else {
      // The portable file supplied geometry. Let LiteRT open it only if its
      // portable runner is selected.
      kModel(cc).Set(TfLiteModelPtr());
    }
    return absl::OkStatus();
  }

  absl::Status Process(CalculatorContext* cc) override {
    if (kFrame(cc).IsEmpty()) {
      return absl::OkStatus();
    }
    const FrameSize size = kFrame(cc).Visit(
        [](const ImageFrame& frame) {
          return FrameSize(frame.Width(), frame.Height());
        },
        [](const GpuBuffer& frame) {
          return FrameSize(frame.width(), frame.height());
        });
    if (size.first <= 0 || size.second <= 0) {
      return absl::InvalidArgumentError(
          "Detection frame dimensions must be positive.");
    }
    kFrameSize(cc).Send(size);
    if (kGrid(cc).IsConnected()) {
      if (kGrid(cc).IsEmpty()) {
        return absl::InvalidArgumentError(
            "Tile grid is missing at the frame timestamp.");
      }
      kTiles(cc).Send(kGrid(cc));
      kRefresh(cc).Send(!kGrid(cc)->empty());
      return absl::OkStatus();
    }

    if (size != frame_size_) {
      frame_size_ = size;
      const bool split_x = static_cast<double>(size.first) / size.second >=
                           model_aspect_;
      const int axis_pixels = split_x ? size.first : size.second;
      const int cell_pixels = std::lround(axis_pixels / (2.0 - overlap_));
      const float extent = static_cast<float>(cell_pixels) / axis_pixels;
      Tiles tiles;
      tiles.reserve(2);
      for (float center : {extent / 2, 1 - extent / 2}) {
        auto& tile = tiles.emplace_back();
        tile.set_x_center(split_x ? center : 0.5f);
        tile.set_y_center(split_x ? 0.5f : center);
        tile.set_width(split_x ? extent : 1.0f);
        tile.set_height(split_x ? 1.0f : extent);
      }
      adaptive_tiles_ = api2::MakePacket<Tiles>(std::move(tiles));
    }
    kTiles(cc).Send(adaptive_tiles_.At(cc->InputTimestamp()));
    kRefresh(cc).Send(true);
    return absl::OkStatus();
  }

 private:
  double overlap_ = 0.15;
  double model_aspect_ = 1.0;
  FrameSize frame_size_;
  Packet<Tiles> adaptive_tiles_;
};

// The SSD decoder emits one row of detections. The accumulator consumes rows.
class DataGraphSsdDetectionBatchCalculator : public api2::Node {
 public:
  static constexpr Input<Detections> kDetections{"DETECTIONS"};
  static constexpr Output<std::vector<Detections>> kBatch{"DETECTIONS"};
  MEDIAPIPE_NODE_CONTRACT(kDetections, kBatch);

  absl::Status Process(CalculatorContext* cc) override {
    std::vector<Detections> batch;
    auto detections = kDetections(cc).Consume();
    if (detections.ok()) {
      batch.emplace_back(std::move(**detections));
    } else {
      batch.emplace_back(*kDetections(cc));
    }
    kBatch(cc).Send(std::move(batch));
    return absl::OkStatus();
  }
};

class DataGraphTrackIdCalculator : public api2::Node {
 public:
  static constexpr Input<Detections> kIn{"DETECTIONS"};
  static constexpr Output<Detections> kOut{"TRACKS"};
  MEDIAPIPE_NODE_CONTRACT(kIn, kOut);

  absl::Status Process(CalculatorContext* cc) override {
    auto consumed = kIn(cc).Consume();
    Detections tracks = consumed.ok() ? std::move(**consumed) : *kIn(cc);
    for (auto& track : tracks) {
      if (track.has_detection_id()) {
        track.set_track_id(std::to_string(track.detection_id()));
      }
    }
    kOut(cc).Send(std::move(tracks));
    return absl::OkStatus();
  }
};

MEDIAPIPE_REGISTER_NODE(DataGraphModelTilesCalculator);
MEDIAPIPE_REGISTER_NODE(DataGraphSsdDetectionBatchCalculator);
MEDIAPIPE_REGISTER_NODE(DataGraphTrackIdCalculator);

}  // namespace

class DataGraphPrepareTiles : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(SubgraphContext* sc) override {
    const auto& options = sc->Options<DataGraphVisionOptions>();
    api2::builder::Graph graph;
    auto image = graph.In("IMAGE");
    auto& geometry = graph.AddNode("DataGraphModelTilesCalculator");
    geometry.GetOptions<DataGraphVisionOptions>() = options;
    image >> geometry.In("IMAGE");
    if (options.has_tile_grid()) {
      auto& grid = graph.AddNode("TileGridCalculator");
      grid.GetOptions<TileGridCalculatorOptions>() = options.tile_grid();
      image >> grid.In("TICK");
      grid.Out("TILES") >> geometry.In("GRID");
    }

    auto& plan = graph.AddNode("TileSpecToTilePlanCalculator");
    plan.GetOptions<TileSpecToTilePlanCalculatorOptions>()
        .set_max_cached_tile_plans(2);
    geometry.Out("TILES") >> plan.In("TILES");

    auto& batch = graph.AddNode("StreamingTilesToTensorBatchCalculator");
    auto& batching = batch.GetOptions<StreamingTilesToTensorBatchCalculatorOptions>();
    batching.set_max_cached_tile_matrices(2);
    batching.set_max_gpu_tensor_buffers(2);
    batching.set_output_range_min(options.output_range_min());
    batching.set_output_range_max(options.output_range_max());
    batching.set_enable_gpu_zero_copy(options.gpu_input());
    batching.set_prefer_ahwb(
        options.inference().delegate().litert().zero_copy_npu_io());
    image >> batch.In(options.gpu_input() ? "IMAGE_GPU" : "IMAGE");
    plan.Out("TILE_PLAN") >> batch.In("TILE_PLAN");
    geometry.SideOut("METADATA") >> batch.SideIn("METADATA");

    geometry.SideOut("MODEL") >> graph.SideOut("MODEL");
    geometry.Out("TILES") >> graph.Out("TILES");
    geometry.Out("FRAME_SIZE") >> graph.Out("FRAME_SIZE");
    geometry.Out("REFRESH") >> graph.Out("REFRESH");
    batch.Out("TENSORS") >> graph.Out("TENSORS");
    batch.Out("BATCH_INFO") >> graph.Out("BATCH_INFO");
    return graph.GetConfig();
  }
};

class DataGraphBoxTracking : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(SubgraphContext* sc) override {
    const auto& options = sc->Options<DataGraphVisionOptions>();
    api2::builder::Graph graph;
    auto& tracker = graph.AddNode(options.gpu_input() ? "ObjectTrackingSubgraphGpu"
                                                     : "ObjectTrackingSubgraphCpu");
    graph.In("IMAGE") >> tracker.In("VIDEO");
    graph.In("DETECTIONS") >> tracker.In("DETECTIONS");
    tracker.Out("DETECTIONS") >> graph.Out("DETECTIONS");
    return graph.GetConfig();
  }
};

class DataGraphYoloInference : public Subgraph {
 public:
  absl::StatusOr<CalculatorGraphConfig> GetConfig(SubgraphContext* sc) override {
    auto options = sc->Options<DataGraphVisionOptions>().inference();
    const bool use_aot = HasPrecompiledNpuModel(options);
    if (!use_aot) options.clear_model_path();
    if (!options.has_delegate()) {
      options.mutable_delegate()->mutable_litert()->mutable_cpu()->set_num_threads(2);
    }
    api2::builder::Graph graph;
    auto& inference = graph.AddNode("InferenceCalculatorLiteRt");
    inference.GetOptions<InferenceCalculatorOptions>() = std::move(options);
    graph.SideIn("MODEL") >> inference.SideIn(use_aot ? "NPU_MODEL" : "MODEL");
    graph.In("TENSORS") >> inference.In("TENSORS");
    inference.Out("TENSORS") >> graph.Out("TENSORS");
    inference.Out("DROPPED") >> graph.Out("DROPPED");
    return graph.GetConfig();
  }
};

REGISTER_MEDIAPIPE_GRAPH(DataGraphPrepareTiles);
REGISTER_MEDIAPIPE_GRAPH(DataGraphBoxTracking);
REGISTER_MEDIAPIPE_GRAPH(DataGraphYoloInference);

}  // namespace mediapipe
