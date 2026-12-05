// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "data_mediapipe/vision/vision_graph_options.pb.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/detection.pb.h"
#include "mediapipe/framework/formats/image_frame.h"
#include "mediapipe/framework/formats/rect.pb.h"
#include "mediapipe/framework/formats/tiling_types.h"
#include "mediapipe/framework/port/file_helpers.h"
#include "mediapipe/framework/port/gtest.h"
#include "mediapipe/framework/port/parse_text_proto.h"
#include "mediapipe/framework/port/status_matchers.h"
#include "mediapipe/util/tiling_matrix_utils.h"

namespace mediapipe {
namespace {

constexpr char kDirectory[] = "data_mediapipe/vision/";
constexpr int kWidth = 96;
constexpr int kHeight = 64;
using Detections = std::vector<Detection>;

Packet FrameAt(Timestamp timestamp, int width = kWidth, int height = kHeight) {
  auto frame = std::make_unique<ImageFrame>(ImageFormat::SRGB, width, height);
  for (int y = 0; y < height; ++y) {
    auto* row = frame->MutablePixelData() + y * frame->WidthStep();
    for (int x = 0; x < width; ++x) {
      const uint8_t level = ((x / 8 + y / 8) % 2 == 0) ? 20 : 180;
      row[3 * x] = level;
      row[3 * x + 1] = level;
      row[3 * x + 2] = level;
    }
  }
  return Adopt(frame.release()).At(timestamp);
}

Detection Box(float xmin, float width) {
  Detection detection;
  detection.add_label_id(1);
  detection.add_score(0.95);
  auto& location = *detection.mutable_location_data();
  location.set_format(LocationData::RELATIVE_BOUNDING_BOX);
  auto& box = *location.mutable_relative_bounding_box();
  box.set_xmin(xmin);
  box.set_ymin(0.3f);
  box.set_width(width);
  box.set_height(0.3f);
  return detection;
}

absl::StatusOr<CalculatorGraphConfig> LoadPreset(const std::string& name) {
  std::string text;
  auto status = file::GetContents(absl::StrCat(kDirectory, name, ".pbtxt"), &text);
  if (!status.ok()) return status;
  CalculatorGraphConfig config;
  if (!ParseTextProto(text, &config)) {
    return absl::InvalidArgumentError(absl::StrCat("Cannot parse vision preset ", name));
  }
  return config;
}

absl::Status CollectPackets(CalculatorGraph& graph, const std::string& stream,
                            std::vector<Packet>& packets) {
  return graph.ObserveOutputStream(stream, [&packets](const Packet& packet) {
    packets.push_back(packet);
    return absl::OkStatus();
  });
}

class VisionPresetTest : public ::testing::TestWithParam<std::string> {};

TEST_P(VisionPresetTest, EmitsOnePacketPerSourceFrame) {
  const std::string name = GetParam();
  const bool tiled = name.find("/sahi_") != std::string::npos;
  const bool tracks = name.find("tracker") != std::string::npos ||
                      name.find("botsort") != std::string::npos;
  MP_ASSERT_OK_AND_ASSIGN(auto config, LoadPreset(name));
  if (name.find("/yolo26/") != std::string::npos) {
    const char* model = std::getenv(
        tiled ? "DATA_GRAPH_YOLO26_BATCH2" : "DATA_GRAPH_YOLO26_BATCH1");
    if (!model) GTEST_SKIP() << "Set the YOLO26 model paths to run inference.";
    DataGraphVisionOptions options;
    options.mutable_inference()->set_model_path(model);
    config.mutable_graph_options(0)->PackFrom(options);
  }

  std::vector<Packet> output, tiles, rois, track_packets;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(CollectPackets(graph, "detections", output));
  MP_ASSERT_OK(CollectPackets(graph, "tiles", tiles));
  MP_ASSERT_OK(CollectPackets(graph, "observed_rois", rois));
  if (tracks) {
    MP_ASSERT_OK(CollectPackets(graph, "tracks", track_packets));
  }
  MP_ASSERT_OK(graph.StartRun({}));
  for (int t : {1000, 34333, 67666}) {
    const bool portrait = t == 67666;
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "image", FrameAt(Timestamp(t), portrait ? kHeight : kWidth,
                         portrait ? kWidth : kHeight)));
  }
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());

  ASSERT_EQ(output.size(), 3);
  ASSERT_EQ(tiles.size(), 3);
  ASSERT_EQ(rois.size(), 3);
  ASSERT_EQ(track_packets.size(), tracks ? 3 : 0);
  int index = 0;
  for (int timestamp : {1000, 34333, 67666}) {
    EXPECT_EQ(output[index].Timestamp(), Timestamp(timestamp));
    EXPECT_EQ(tiles[index].Timestamp(), Timestamp(timestamp));
    EXPECT_EQ(tiles[index].Get<std::vector<NormalizedRect>>().size(),
              tiled ? 2 : 1);
    EXPECT_EQ(rois[index].Timestamp(), Timestamp(timestamp));
    const auto& observed = rois[index].Get<std::vector<TilePixelRoi>>();
    ASSERT_EQ(observed.size(), tiled ? 2 : 1);
    const bool portrait = timestamp == 67666;
    if (!tiled || portrait) {
      EXPECT_EQ(observed.front().width, portrait ? kHeight : kWidth);
    }
    if (!tiled || !portrait) {
      EXPECT_EQ(observed.front().height, portrait ? kWidth : kHeight);
    }
    if (tracks) {
      EXPECT_EQ(track_packets[index].Timestamp(), Timestamp(timestamp));
    }
    ++index;
  }
}

INSTANTIATE_TEST_SUITE_P(
    AllDetectors, VisionPresetTest,
    testing::Values(
        "presets/ssd_lite/detect", "presets/ssd_lite/detect_botsort",
        "presets/ssd_lite/detect_boxtracker", "presets/ssd_lite/sahi_detect",
        "presets/ssd_lite/sahi_detect_botsort",
        "presets/ssd_lite/sahi_detect_boxtracker", "presets/yolo26/detect",
        "presets/yolo26/detect_botsort", "presets/yolo26/detect_boxtracker",
        "presets/yolo26/sahi_detect", "presets/yolo26/sahi_detect_botsort",
        "presets/yolo26/sahi_detect_boxtracker"));

TEST(VisionGraphs, PreparesThreeTilesInTwoBatches) {
  const char* model = std::getenv("DATA_GRAPH_YOLO26_BATCH2");
  if (!model) GTEST_SKIP() << "Set the batch-2 YOLO26 model path.";
  MP_ASSERT_OK_AND_ASSIGN(auto config, LoadPreset("sahi_prepare"));
  DataGraphVisionOptions options;
  options.mutable_inference()->set_model_path(model);
  options.mutable_tile_grid()->set_cols(3);
  options.mutable_tile_grid()->set_overlap_fraction(0.15f);
  config.mutable_graph_options(0)->PackFrom(options);

  std::vector<Packet> info, tiles;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(CollectPackets(graph, "batch_info", info));
  MP_ASSERT_OK(CollectPackets(graph, "tiles", tiles));
  MP_ASSERT_OK(graph.StartRun({}));
  MP_ASSERT_OK(graph.AddPacketToInputStream("image", FrameAt(Timestamp(1000))));
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
  ASSERT_EQ(info.size(), 2);
  ASSERT_EQ(tiles.size(), 1);
  int valid_count = 2;
  for (const auto& packet : info) {
    const auto& batch = packet.Get<TensorBatchInfo>();
    EXPECT_EQ(batch.source_frame_timestamp, 1000);
    EXPECT_EQ(batch.total_batches, 2);
    EXPECT_EQ(batch.valid_count, valid_count--);
  }
  EXPECT_EQ(tiles.front().Get<std::vector<NormalizedRect>>().size(), 3);
}

TEST(VisionGraphs, MergeIgnoresPaddingAndTracksAcrossOverlappingTiles) {
  MP_ASSERT_OK_AND_ASSIGN(auto config, LoadPreset("sahi_merge"));
  config.add_input_stream("FRAME_SIZE:frame_size");
  config.add_input_stream("REFRESH:refresh");
  config.add_output_stream("TRACKS:tracks");
  auto& tracker = *config.add_node();
  tracker.set_calculator("DataGraphTrackBotsort");
  tracker.add_input_stream("DETECTIONS:detections");
  tracker.add_input_stream("OBSERVED_ROIS:observed_rois");
  tracker.add_input_stream("FRAME_SIZE:frame_size");
  tracker.add_input_stream("REFRESH:refresh");
  tracker.add_output_stream("TRACKS:tracks");
  std::vector<Packet> output, rois, tracks;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(CollectPackets(graph, "detections", output));
  MP_ASSERT_OK(CollectPackets(graph, "observed_rois", rois));
  MP_ASSERT_OK(CollectPackets(graph, "tracks", tracks));
  MP_ASSERT_OK(graph.StartRun({}));

  auto send_batch = [&](int frame, int ordinal, std::vector<TilePixelRoi> regions,
                        std::vector<Detections> detections) {
    auto geometry = std::make_shared<TileBatchGeometry>();
    geometry->effective_pixel_rois = regions;
    for (const auto& region : regions) {
      geometry->tile_to_image_matrices.push_back(
          TileToImageMatrix(region, /*frame_width=*/100, /*frame_height=*/100));
    }
    TensorBatchInfo info;
    info.source_frame_timestamp = frame;
    info.batch_index = ordinal;
    info.total_batches = 2;
    info.valid_count = regions.size();
    info.geometry = geometry;
    const Timestamp timestamp(frame + ordinal);
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "batch_info", MakePacket<TensorBatchInfo>(std::move(info)).At(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "batch_detections",
        MakePacket<std::vector<Detections>>(std::move(detections)).At(timestamp)));
  };

  for (int t : {1000, 34333}) {
    const Timestamp timestamp(t);
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "frame_size", MakePacket<std::pair<int, int>>(100, 100).At(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "refresh", MakePacket<bool>(true).At(timestamp)));
  }
  send_batch(1000, 0, {{0, 0, 60, 100}, {40, 0, 60, 100}},
             {{Box(0.75f, 1.0f / 6)}, {Box(1.0f / 12, 1.0f / 6)}});
  send_batch(1000, 1, {{25, 0, 50, 100}},
             {{Box(0.4f, 0.2f)}, {Box(0.0f, 1.0f)}});
  send_batch(34333, 0, {{0, 0, 60, 100}, {40, 0, 60, 100}},
             {{}, {Box(0.07f / 0.6f, 1.0f / 6)}});
  send_batch(34333, 1, {{25, 0, 50, 100}}, {{}, {Box(0.0f, 1.0f)}});
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
  ASSERT_EQ(output.size(), 2);
  ASSERT_EQ(rois.size(), 2);
  ASSERT_EQ(tracks.size(), 2);
  std::string id;
  int index = 0;
  for (int t : {1000, 34333}) {
    EXPECT_EQ(output[index].Timestamp(), Timestamp(t));
    const auto& detections = output[index].Get<Detections>();
    ASSERT_EQ(detections.size(), 1);
    EXPECT_NEAR(detections.front().location_data().relative_bounding_box().xmin(),
                t == 1000 ? 0.45f : 0.47f, 1e-6);
    EXPECT_EQ(rois[index].Get<std::vector<TilePixelRoi>>().size(), 3);
    const auto& tracked = tracks[index].Get<Detections>();
    ASSERT_EQ(tracked.size(), 1);
    EXPECT_TRUE(tracked.front().has_track_id());
    if (id.empty()) id = tracked.front().track_id();
    EXPECT_EQ(tracked.front().track_id(), id);
    ++index;
  }
}

TEST(VisionGraphs, BotsortKeepsIdentityThroughAPredictionFrame) {
  MP_ASSERT_OK_AND_ASSIGN(auto config, LoadPreset("track_botsort"));
  std::vector<Packet> output;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(CollectPackets(graph, "tracks", output));
  MP_ASSERT_OK(graph.StartRun({}));
  for (int t : {1000, 34333, 67666}) {
    const bool refresh = t != 34333;
    const Timestamp timestamp(t);
    auto detection = Box(0.35f, 0.2f);
    detection.set_score(0, 0.65f);
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "frame_size", MakePacket<std::pair<int, int>>(kWidth, kHeight).At(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "refresh", MakePacket<bool>(refresh).At(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "observed_rois", MakePacket<std::vector<TilePixelRoi>>(
            refresh ? std::vector<TilePixelRoi>{{0, 0, kWidth, kHeight}}
                    : std::vector<TilePixelRoi>{}).At(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "detections", MakePacket<Detections>(
            refresh ? Detections{std::move(detection)} : Detections{}).At(timestamp)));
  }
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
  ASSERT_EQ(output.size(), 3);
  std::string id;
  int index = 0;
  for (int t : {1000, 34333, 67666}) {
    const auto& packet = output[index++];
    EXPECT_EQ(packet.Timestamp(), Timestamp(t));
    const auto& tracks = packet.Get<Detections>();
    ASSERT_EQ(tracks.size(), 1);
    EXPECT_TRUE(tracks.front().has_track_id());
    if (id.empty()) id = tracks.front().track_id();
    EXPECT_EQ(tracks.front().track_id(), id);
  }
}

TEST(VisionGraphs, BoxTrackerEmptyFramesHaveAnOutput) {
  MP_ASSERT_OK_AND_ASSIGN(auto config, LoadPreset("track_boxtracker"));
  std::vector<Packet> output;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(CollectPackets(graph, "tracks", output));
  MP_ASSERT_OK(graph.StartRun({}));
  for (int t : {1000, 34333, 67666}) {
    const Timestamp timestamp(t);
    MP_ASSERT_OK(graph.AddPacketToInputStream("image", FrameAt(timestamp)));
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "detections", MakePacket<Detections>().At(timestamp)));
  }
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
  ASSERT_EQ(output.size(), 3);
  int index = 0;
  for (int t : {1000, 34333, 67666}) {
    const auto& packet = output[index++];
    EXPECT_EQ(packet.Timestamp(), Timestamp(t));
    EXPECT_TRUE(packet.Get<Detections>().empty());
  }
}

}  // namespace
}  // namespace mediapipe
