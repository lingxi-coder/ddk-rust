// SPDX-License-Identifier: Apache-2.0
#ifndef DATA_MEDIAPIPE_CODEC_H264_BACKEND_H_
#define DATA_MEDIAPIPE_CODEC_H264_BACKEND_H_

#include <condition_variable>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "data_mediapipe/codec/h264_access_unit.h"
#include "data_mediapipe/codec/h264_codec_options.pb.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/graph_service.h"

namespace mediapipe {

// Results cross from the codec's worker to the graph's result source. A
// pending timestamp reserves its place until the backend produces or drops it.
class H264Results {
 public:
  explicit H264Results(bool encode = false) : encode_(encode) {}

  struct Batch {
    std::vector<Packet> packets;
    Timestamp bound = Timestamp::Unset();
    bool done = false;
    bool request_keyframe = false;
    absl::Status status;
  };

  bool Admit(Timestamp timestamp, bool recovery_idr = false);
  void Complete(Timestamp timestamp, Packet packet = {});
  void DropBefore(Timestamp timestamp);
  void RequestKeyframe();
  bool TakeEncoderRecovery();
  void Fail(absl::Status status);
  void Finish();
  Batch Wait();

 private:
  struct Pending {
    bool ready = false;
    Packet packet;
    std::chrono::steady_clock::time_point expires_at;
  };

  std::mutex mutex_;
  std::condition_variable updated_;
  std::map<Timestamp, Pending> pending_;
  Timestamp input_bound_ = Timestamp::Unset();
  bool changed_ = false;
  bool done_ = false;
  const bool encode_;
  bool request_keyframe_ = false;
  bool encoder_recovery_ = false;
  bool needs_output_idr_ = false;
  absl::Status status_;
};

class H264Backend {
 public:
  virtual ~H264Backend() = default;
  virtual absl::Status Submit(const Packet& input) = 0;
  virtual void OnInputDropped() {}
  virtual absl::Status Control(H264Control command) = 0;
  virtual absl::Status Close(bool drain) = 0;
};

using H264BackendFactory = std::function<absl::StatusOr<std::unique_ptr<H264Backend>>(
    bool encode, const H264CodecOptions&, std::shared_ptr<H264Results>)>;
inline constexpr GraphService<H264BackendFactory> kH264BackendService(
    "org.lingxi.mediapipe.h264_backend");

absl::Status DeclareH264PlatformResources(CalculatorContract* contract);
absl::StatusOr<std::unique_ptr<H264Backend>> CreateH264PlatformBackend(
    CalculatorContext* context, bool encode, const H264CodecOptions& options,
    std::shared_ptr<H264Results> results);

}  // namespace mediapipe
#endif  // DATA_MEDIAPIPE_CODEC_H264_BACKEND_H_
