// SPDX-License-Identifier: Apache-2.0
#include "data_mediapipe/codec/h264_backend.h"

#include <chrono>
#include <utility>

namespace mediapipe {
namespace {
using SteadyClock = std::chrono::steady_clock;
constexpr auto kResultTimeout = std::chrono::milliseconds(300);
constexpr auto kSchedulerInterval = std::chrono::milliseconds(25);
constexpr size_t kResultCapacity = 16;
}  // namespace

bool H264Results::Admit(Timestamp timestamp, bool recovery_idr) {
  std::lock_guard lock(mutex_);
  if (done_ || !status_.ok() || timestamp < input_bound_) return false;
  input_bound_ = timestamp.NextAllowedInStream();
  // Limit both work in the codec and completed results awaiting graph delivery.
  if (pending_.size() == kResultCapacity && recovery_idr) {
    // An IDR can restart the decoder even with a full result queue.
    pending_.erase(pending_.begin());
  }
  const bool admitted = pending_.size() < kResultCapacity;
  if (admitted) {
    pending_.try_emplace(timestamp, Pending{false, {}, SteadyClock::now() + kResultTimeout});
  }
  changed_ = true;
  updated_.notify_one();
  return admitted;
}

void H264Results::Complete(Timestamp timestamp, Packet packet) {
  std::lock_guard lock(mutex_);
  const auto found = pending_.find(timestamp);
  if (found == pending_.end() || found->second.ready) return;
  found->second.ready = true;
  found->second.packet = std::move(packet);
  changed_ = true;
  updated_.notify_one();
}

void H264Results::RequestKeyframe() {
  std::lock_guard lock(mutex_);
  if (request_keyframe_) return;
  request_keyframe_ = true;
  changed_ = true;
  updated_.notify_one();
}

bool H264Results::TakeEncoderRecovery() {
  std::lock_guard lock(mutex_);
  return std::exchange(encoder_recovery_, false);
}

void H264Results::DropBefore(Timestamp timestamp) {
  std::lock_guard lock(mutex_);
  for (auto next = pending_.begin(); next != pending_.end() && next->first < timestamp; ++next) {
    next->second.ready = true;
  }
  changed_ = true;
  updated_.notify_one();
}

void H264Results::Fail(absl::Status status) {
  std::lock_guard lock(mutex_);
  if (status_.ok()) status_ = std::move(status);
  changed_ = true;
  updated_.notify_one();
}

void H264Results::Finish() {
  std::lock_guard lock(mutex_);
  for (auto& [timestamp, pending] : pending_) pending.ready = true;
  done_ = true;
  changed_ = true;
  updated_.notify_one();
}

H264Results::Batch H264Results::Wait() {
  std::unique_lock lock(mutex_);
  // A source calculator has to return to the scheduler periodically so graph
  // cancellation and other calculators can progress even with one executor.
  updated_.wait_for(lock, kSchedulerInterval, [this] { return changed_; });
  changed_ = false;
  Batch batch;
  batch.done = done_;
  batch.status = status_;
  auto next = pending_.begin();
  const auto now = SteadyClock::now();
  while (next != pending_.end()) {
    if (!next->second.ready) {
      if (next->second.expires_at > now) break;
      if (encode_) {
        encoder_recovery_ = true;
        needs_output_idr_ = true;
      } else {
        request_keyframe_ = true;
      }
    }
    if (!next->second.packet.IsEmpty()) {
      auto& packet = next->second.packet;
      if (!needs_output_idr_ || packet.Get<H264AccessUnit>().idr) {
        needs_output_idr_ = false;
        batch.packets.push_back(std::move(packet).At(next->first));
      }
    }
    next = pending_.erase(next);
  }
  batch.bound = next == pending_.end() ? input_bound_ : next->first;
  batch.request_keyframe = std::exchange(request_keyframe_, false);
  return batch;
}

#if !defined(__ANDROID__) || MEDIAPIPE_DISABLE_GPU
absl::Status DeclareH264PlatformResources(CalculatorContract*) {
  return absl::OkStatus();
}

absl::StatusOr<std::unique_ptr<H264Backend>> CreateH264PlatformBackend(
    CalculatorContext*, bool, const H264CodecOptions&,
    std::shared_ptr<H264Results>) {
  return absl::UnimplementedError("No native H.264 GPU backend for this platform");
}
#endif

}  // namespace mediapipe
