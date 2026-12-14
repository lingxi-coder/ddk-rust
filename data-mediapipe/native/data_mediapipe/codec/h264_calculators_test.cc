// SPDX-License-Identifier: Apache-2.0
#include "data_mediapipe/codec/h264_backend.h"

#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <thread>

#include "gtest/gtest.h"
#include "mediapipe/framework/port/parse_text_proto.h"
#include "mediapipe/gpu/gpu_buffer.h"

namespace mediapipe {
namespace {

using namespace std::chrono_literals;

class AsyncTestCodec final : public H264Backend {
 public:
  AsyncTestCodec(bool encode, std::shared_ptr<H264Results> results)
      : encode_(encode), results_(std::move(results)) {}

  absl::Status Submit(const Packet& input) override {
    const Timestamp pts = input.Timestamp();
    output_ = std::async(std::launch::async, [this, pts] {
      std::this_thread::sleep_for(5ms);
      if (encode_) {
        results_->Complete(pts, MakePacket<H264AccessUnit>(
            H264AccessUnit::Copy("annex-b-test-picture", true)));
      } else {
        results_->Complete(pts, MakePacket<GpuBuffer>());
      }
    });
    return absl::OkStatus();
  }

  absl::Status Control(H264Control) override { return absl::OkStatus(); }

  absl::Status Close(bool) override {
    if (output_.valid()) output_.wait();
    return absl::OkStatus();
  }

 private:
  const bool encode_;
  std::shared_ptr<H264Results> results_;
  std::future<void> output_;
};

TEST(H264Calculators, TwoIndependentPbtxtLoopsEmitBeforeAnotherInput) {
  CalculatorGraph graph;
  ASSERT_TRUE(graph.Initialize(ParseTextProtoOrDie<CalculatorGraphConfig>(R"pb(
    input_stream: "first"
    input_stream: "second"
    input_stream: "command"
    output_stream: "first_decoded"
    output_stream: "second_decoded"
    node {
      calculator: "H264EncodeCalculator"
      input_stream: "VIDEO:first"
      input_stream: "CONTROL:command"
      output_stream: "H264:first_encoded"
    }
    node {
      calculator: "H264DecodeCalculator"
      input_stream: "H264:first_encoded"
      output_stream: "VIDEO:first_decoded"
    }
    node {
      calculator: "H264EncodeCalculator"
      input_stream: "VIDEO:second"
      output_stream: "H264:second_encoded"
    }
    node {
      calculator: "H264DecodeCalculator"
      input_stream: "H264:second_encoded"
      output_stream: "VIDEO:second_decoded"
    }
  )pb")).ok());
  ASSERT_TRUE(graph.SetServiceObject(kH264BackendService,
      std::make_shared<H264BackendFactory>(
          [](bool encode, const H264CodecOptions&, std::shared_ptr<H264Results> results)
              -> absl::StatusOr<std::unique_ptr<H264Backend>> {
            return std::make_unique<AsyncTestCodec>(encode, std::move(results));
          })).ok());
  std::promise<Timestamp> first;
  std::promise<Timestamp> second;
  ASSERT_TRUE(graph.ObserveOutputStream("first_decoded", [&](const Packet& packet) {
    first.set_value(packet.Timestamp());
    return absl::OkStatus();
  }).ok());
  ASSERT_TRUE(graph.ObserveOutputStream("second_decoded", [&](const Packet& packet) {
    second.set_value(packet.Timestamp());
    return absl::OkStatus();
  }).ok());
  ASSERT_TRUE(graph.StartRun({}).ok());
  auto first_output = first.get_future();
  auto second_output = second.get_future();
  EXPECT_TRUE(graph.AddPacketToInputStream("first", MakePacket<GpuBuffer>().At(Timestamp(41))).ok());
  EXPECT_TRUE(graph.AddPacketToInputStream("second", MakePacket<GpuBuffer>().At(Timestamp(82))).ok());
  const bool received_both = first_output.wait_for(2s) == std::future_status::ready &&
                             second_output.wait_for(2s) == std::future_status::ready;
  if (received_both) {
    EXPECT_EQ(first_output.get(), Timestamp(41));
    EXPECT_EQ(second_output.get(), Timestamp(82));
    EXPECT_TRUE(graph.CloseInputStream("first").ok());
    EXPECT_TRUE(graph.CloseInputStream("second").ok());
    EXPECT_TRUE(graph.CloseInputStream("command").ok());
  } else {
    graph.Cancel();
  }
  EXPECT_EQ(graph.WaitUntilDone().ok(), received_both);
  EXPECT_TRUE(received_both);
}

TEST(H264Calculators, EncoderDrainsOneFrameOnImmediateClose) {
  std::promise<Timestamp> output;
  auto received = output.get_future();
  CalculatorGraph graph;
  ASSERT_TRUE(graph.Initialize(ParseTextProtoOrDie<CalculatorGraphConfig>(R"pb(
    input_stream: "video"
    output_stream: "encoded"
    node {
      calculator: "H264EncodeCalculator"
      input_stream: "VIDEO:video"
      output_stream: "H264:encoded"
    }
  )pb")).ok());
  ASSERT_TRUE(graph.SetServiceObject(kH264BackendService,
      std::make_shared<H264BackendFactory>(
          [](bool encode, const H264CodecOptions&, std::shared_ptr<H264Results> results)
              -> absl::StatusOr<std::unique_ptr<H264Backend>> {
            return std::make_unique<AsyncTestCodec>(encode, std::move(results));
          })).ok());
  ASSERT_TRUE(graph.ObserveOutputStream("encoded", [&](const Packet& packet) {
    EXPECT_TRUE(packet.Get<H264AccessUnit>().idr);
    output.set_value(packet.Timestamp());
    return absl::OkStatus();
  }).ok());
  ASSERT_TRUE(graph.StartRun({}).ok());
  ASSERT_TRUE(graph.AddPacketToInputStream("video", MakePacket<GpuBuffer>().At(Timestamp(7))).ok());
  ASSERT_TRUE(graph.CloseInputStream("video").ok());
  ASSERT_TRUE(graph.WaitUntilDone().ok());
  ASSERT_EQ(received.wait_for(0s), std::future_status::ready);
  EXPECT_EQ(received.get(), Timestamp(7));
}

TEST(H264Calculators, CancellingDecoderReleasesBackendWithoutClosingInput) {
  std::promise<void> opened;
  auto ready = opened.get_future();
  std::weak_ptr<H264Results> pending;
  {
    CalculatorGraph graph;
    ASSERT_TRUE(graph.Initialize(ParseTextProtoOrDie<CalculatorGraphConfig>(R"pb(
      input_stream: "encoded"
      output_stream: "video"
      node {
        calculator: "H264DecodeCalculator"
        input_stream: "H264:encoded"
        output_stream: "VIDEO:video"
      }
    )pb")).ok());
    ASSERT_TRUE(graph.SetServiceObject(kH264BackendService,
        std::make_shared<H264BackendFactory>(
            [&](bool encode, const H264CodecOptions&, std::shared_ptr<H264Results> results)
                -> absl::StatusOr<std::unique_ptr<H264Backend>> {
              pending = results;
              opened.set_value();
              return std::make_unique<AsyncTestCodec>(encode, std::move(results));
            })).ok());
    ASSERT_TRUE(graph.StartRun({}).ok());
    EXPECT_EQ(ready.wait_for(2s), std::future_status::ready);
    graph.Cancel();
    EXPECT_FALSE(graph.WaitUntilDone().ok());
  }
  EXPECT_TRUE(pending.expired());
}

TEST(H264Calculators, OutputBoundsRetainAnOutstandingPicture) {
  H264Results results;
  ASSERT_TRUE(results.Admit(Timestamp(7)));
  ASSERT_TRUE(results.Admit(Timestamp(9)));
  results.Complete(Timestamp(9), MakePacket<int>(2));
  auto batch = results.Wait();
  EXPECT_TRUE(batch.packets.empty());
  EXPECT_EQ(batch.bound, Timestamp(7));
  results.Complete(Timestamp(7));
  results.Finish();
  batch = results.Wait();
  ASSERT_EQ(batch.packets.size(), 1);
  EXPECT_EQ(batch.packets.front().Timestamp(), Timestamp(9));
  EXPECT_EQ(batch.bound, Timestamp(10));
  EXPECT_TRUE(batch.done);
}

TEST(H264Calculators, OutputBoundAdvancesPastOverloadedInput) {
  H264Results results;
  for (int pts = 1; pts <= 16; ++pts) ASSERT_TRUE(results.Admit(Timestamp(pts)));
  EXPECT_FALSE(results.Admit(Timestamp(17)));
  results.DropBefore(Timestamp(17));
  EXPECT_EQ(results.Wait().bound, Timestamp(18));
  EXPECT_TRUE(results.Admit(Timestamp(18)));
}

TEST(H264Calculators, AFullDecoderQueueCanAdmitAnIdrAndRetireMissingResults) {
  H264Results results;
  for (int pts = 1; pts <= 16; ++pts) ASSERT_TRUE(results.Admit(Timestamp(pts)));
  ASSERT_TRUE(results.Admit(Timestamp(17), /*recovery_idr=*/true));
  results.Complete(Timestamp(17), MakePacket<GpuBuffer>());
  results.Complete(Timestamp(1), MakePacket<GpuBuffer>());  // Late callback.
  const auto deadline = std::chrono::steady_clock::now() + 1s;
  bool requested_keyframe = false;
  while (std::chrono::steady_clock::now() < deadline) {
    auto batch = results.Wait();
    requested_keyframe |= batch.request_keyframe;
    if (!batch.packets.empty()) {
      EXPECT_TRUE(requested_keyframe);
      ASSERT_EQ(batch.packets.size(), 1);
      EXPECT_EQ(batch.packets[0].Timestamp(), Timestamp(17));
      EXPECT_EQ(batch.bound, Timestamp(18));
      return;
    }
  }
  FAIL() << "The decoder did not advance past the missing results";
}

TEST(H264Calculators, MissingEncoderResultDropsDependentOutputThroughIdr) {
  H264Results results(/*encode=*/true);
  for (int pts = 1; pts <= 3; ++pts) ASSERT_TRUE(results.Admit(Timestamp(pts)));
  results.Complete(Timestamp(2), MakePacket<H264AccessUnit>(H264AccessUnit::Copy("delta", false)));
  results.Complete(Timestamp(3), MakePacket<H264AccessUnit>(H264AccessUnit::Copy("idr", true)));
  const auto deadline = std::chrono::steady_clock::now() + 1s;
  while (std::chrono::steady_clock::now() < deadline) {
    auto batch = results.Wait();
    if (!batch.packets.empty()) {
      ASSERT_EQ(batch.packets.size(), 1);
      EXPECT_EQ(batch.packets[0].Timestamp(), Timestamp(3));
      EXPECT_TRUE(results.TakeEncoderRecovery());
      return;
    }
  }
  FAIL() << "A missing output timestamp trapped the recovering IDR";
}

}  // namespace
}  // namespace mediapipe
