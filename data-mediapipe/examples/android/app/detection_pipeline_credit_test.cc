// SPDX-License-Identifier: Apache-2.0

#include <chrono>
#include <vector>

#include "absl/status/status.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/formats/tiling_types.h"
#include "mediapipe/framework/port/gmock.h"
#include "mediapipe/framework/port/gtest.h"
#include "mediapipe/framework/port/parse_text_proto.h"
#include "mediapipe/framework/port/status_matchers.h"
#include "detection_preparation_pacer.h"

namespace mediapipe {
namespace {

using namespace std::chrono_literals;

TEST(DetectionPreparationPacerTest, PreparesBeforeCreditWithoutReplacingPending) {
  DetectionPreparationPacer pacer;
  const DetectionPreparationPacer::Clock::time_point start;
  EXPECT_TRUE(pacer.Admit(Timestamp(0), start));
  pacer.Selected(Timestamp(0), true, start + 1ms);
  EXPECT_TRUE(pacer.Admit(Timestamp(33'333), start + 33ms));

  pacer.Released(Timestamp(0), start + 57ms);
  pacer.Selected(Timestamp(33'333), true, start + 57ms);
  EXPECT_FALSE(pacer.Admit(Timestamp(66'666), start + 66ms));
  EXPECT_TRUE(pacer.Admit(Timestamp(99'999), start + 99ms));
  EXPECT_FALSE(pacer.Admit(Timestamp(105'000), start + 105ms));

  pacer.Released(Timestamp(33'333), start + 113ms);
  pacer.Selected(Timestamp(99'999), true, start + 113ms);
  EXPECT_TRUE(pacer.Admit(Timestamp(139'999), start + 139ms));
}

TEST(DetectionPreparationPacerTest, RefreshesPendingWhenThereIsTimeToCrop) {
  DetectionPreparationPacer pacer;
  const DetectionPreparationPacer::Clock::time_point start;
  EXPECT_TRUE(pacer.Admit(Timestamp(0), start));
  pacer.Selected(Timestamp(0), true, start);
  EXPECT_TRUE(pacer.Admit(Timestamp(33'333), start + 33ms));
  pacer.Released(Timestamp(0), start + 64ms);
  pacer.Selected(Timestamp(33'333), true, start + 64ms);
  EXPECT_FALSE(pacer.Admit(Timestamp(66'666), start + 66ms));
  EXPECT_TRUE(pacer.Admit(Timestamp(99'999), start + 100ms));
  EXPECT_TRUE(pacer.Admit(Timestamp(119'999), start + 120ms));
}

TEST(DetectionPreparationPacerTest, RecoversWhenAnAdmittedFrameNeverArrives) {
  DetectionPreparationPacer pacer;
  const DetectionPreparationPacer::Clock::time_point start;
  EXPECT_TRUE(pacer.Admit(Timestamp(0), start));
  EXPECT_FALSE(pacer.Admit(Timestamp(33'333), start + 33ms));
  EXPECT_FALSE(pacer.Admit(Timestamp(66'666), start + 66ms));
  EXPECT_TRUE(pacer.Admit(Timestamp(133'332), start + 133ms));
}

TEST(DetectionPreparationPacerTest, AcceptsCreditBeforeSelectionForAnEmptyBatch) {
  DetectionPreparationPacer pacer;
  const DetectionPreparationPacer::Clock::time_point start;
  EXPECT_TRUE(pacer.Admit(Timestamp(0), start));
  pacer.Released(Timestamp(0), start + 1ms);
  pacer.Selected(Timestamp(0), false, start + 2ms);
  EXPECT_TRUE(pacer.Admit(Timestamp(33'333), start + 33ms));
}

TEST(DetectionPreparationGateTest, DropsBeforeTilingAndResumesOnSelection) {
  const auto config = ParseTextProtoOrDie<CalculatorGraphConfig>(R"pb(
    input_stream: "camera"
    input_stream: "selected"
    input_stream: "credit"
    output_stream: "admitted"
    node {
      calculator: "DetectionPreparationGateCalculator"
      input_stream: "FRAME:camera"
      input_stream: "SELECTED:selected"
      input_stream: "FINISHED:credit"
      output_stream: "FRAME:admitted"
    }
  )pb");
  CalculatorGraph graph;
  std::vector<int> accepted;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(graph.ObserveOutputStream("admitted", [&](const Packet& packet) {
    accepted.push_back(packet.Get<int>());
    return absl::OkStatus();
  }));
  MP_ASSERT_OK(graph.StartRun({}));
  const auto camera = [&](int timestamp) {
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "camera", MakePacket<int>(timestamp).At(Timestamp(timestamp))));
    MP_ASSERT_OK(graph.WaitUntilIdle());
  };
  camera(0);
  camera(33'333);
  EXPECT_THAT(accepted, testing::ElementsAre(0));

  TensorBatchInfo empty_batch;
  empty_batch.total_batches = 0;
  MP_ASSERT_OK(graph.AddPacketToInputStream(
      "credit", MakePacket<bool>(true).At(Timestamp(0))));
  MP_ASSERT_OK(graph.AddPacketToInputStream(
      "selected", MakePacket<TensorBatchInfo>(empty_batch).At(Timestamp(0))));
  MP_ASSERT_OK(graph.WaitUntilIdle());
  camera(66'666);
  EXPECT_THAT(accepted, testing::ElementsAre(0, 66'666));
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
}

TEST(DetectionPipelineCreditTest, SelectsTheLatestPreparedFrameWithMatchingCells) {
  const auto config = ParseTextProtoOrDie<CalculatorGraphConfig>(R"pb(
    input_stream: "prepared"
    input_stream: "cells"
    input_stream: "gpu_output"
    input_stream: "result"
    output_stream: "selected"
    output_stream: "selected_cells"
    node {
      calculator: "FlowLimiterCalculator"
      input_stream: "prepared"
      input_stream: "cells"
      input_stream: "FINISHED:credit"
      input_stream_info { tag_index: "FINISHED" back_edge: true }
      output_stream: "selected"
      output_stream: "selected_cells"
      options {
        [mediapipe.FlowLimiterCalculatorOptions.ext] {
          max_in_flight: 1
          max_in_queue: 1
        }
      }
    }
    node {
      calculator: "DetectionPipelineCreditCalculator"
      input_stream: "GPU_OUTPUT:gpu_output"
      input_stream: "BATCH_INFO:selected"
      input_stream: "RESULT:result"
      output_stream: "FINISHED:credit"
    }
  )pb");
  std::vector<int> batches;
  std::vector<int> cells;
  CalculatorGraph graph;
  MP_ASSERT_OK(graph.Initialize(config));
  MP_ASSERT_OK(graph.ObserveOutputStream("selected", [&](const Packet& packet) {
    batches.push_back(packet.Get<TensorBatchInfo>().source_frame_timestamp);
    return absl::OkStatus();
  }));
  MP_ASSERT_OK(graph.ObserveOutputStream("selected_cells", [&](const Packet& packet) {
    cells.push_back(packet.Get<int>());
    return absl::OkStatus();
  }));
  MP_ASSERT_OK(graph.StartRun({}));

  const auto prepare = [&](int frame, int total_batches = 1) {
    TensorBatchInfo info;
    info.source_frame_timestamp = frame;
    info.total_batches = total_batches;
    MP_ASSERT_OK(graph.AddPacketToInputStream(
        "prepared", MakePacket<TensorBatchInfo>(info).At(Timestamp(frame))));
    MP_ASSERT_OK(graph.AddPacketToInputStream("cells", MakePacket<int>(frame).At(Timestamp(frame))));
    MP_ASSERT_OK(graph.WaitUntilIdle());
  };
  const auto finish = [&](const char* stream, int frame) {
    MP_ASSERT_OK(graph.AddPacketToInputStream(stream, MakePacket<bool>(true).At(Timestamp(frame))));
    MP_ASSERT_OK(graph.WaitUntilIdle());
  };

  prepare(1);
  prepare(2);
  prepare(3);
  EXPECT_THAT(batches, testing::ElementsAre(1));
  finish("gpu_output", 1);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3));
  prepare(4);
  prepare(5);
  finish("gpu_output", 3);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3));
  finish("result", 1);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3, 5));

  // Simulate the result callback reaching the credit calculator first.
  prepare(6, 0);
  finish("result", 3);
  finish("result", 5);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3, 5));
  finish("gpu_output", 5);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3, 5, 6));
  prepare(7);
  EXPECT_THAT(batches, testing::ElementsAre(1, 3, 5, 6, 7));
  EXPECT_EQ(cells, batches);

  finish("result", 6);
  finish("gpu_output", 7);
  finish("result", 7);
  MP_ASSERT_OK(graph.CloseAllInputStreams());
  MP_ASSERT_OK(graph.WaitUntilDone());
}

}  // namespace
}  // namespace mediapipe
