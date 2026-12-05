// SPDX-License-Identifier: Apache-2.0

#ifndef DATA_GRAPH_EXAMPLES_ANDROID_DETECTION_PREPARATION_PACER_H_
#define DATA_GRAPH_EXAMPLES_ANDROID_DETECTION_PREPARATION_PACER_H_

#include <algorithm>
#include <chrono>

#include "mediapipe/framework/timestamp.h"

namespace mediapipe {

// Coordinates the one pending tensor with the detector's GPU credit. Camera
// packets are either admitted immediately or released by the caller.
class DetectionPreparationPacer {
 public:
  using Clock = std::chrono::steady_clock;

  void Selected(Timestamp frame, bool runs_inference, Clock::time_point now) {
    selected_ = frame;
    selected_at_ = now;
    selected_runs_inference_ = runs_inference;
  }

  void Released(Timestamp frame, Clock::time_point now) {
    released_ = frame;
    if (frame != selected_ || !selected_runs_inference_) {
      return;
    }
    const auto sample = now - selected_at_;
    // Follow a faster GPU immediately so a late prediction never persists.
    if (estimated_runtime_ == Clock::duration::zero() ||
        sample < estimated_runtime_) {
      estimated_runtime_ = sample;
    } else {
      estimated_runtime_ += (sample - estimated_runtime_) / 4;
    }
  }

  bool Admit(Timestamp frame, Clock::time_point now) {
    using namespace std::chrono_literals;
    if (previous_frame_ != Timestamp::Unset()) {
      const auto interval =
          std::chrono::microseconds((frame - previous_frame_).Value());
      if (interval >= 8ms && interval <= 100ms) {
        camera_interval_ = interval;
      }
    }
    previous_frame_ = frame;

    constexpr auto kPreparationLead = 4ms;
    const auto time_until_credit = selected_ > released_ && selected_runs_inference_
                                       ? estimated_runtime_ - (now - selected_at_)
                                       : Clock::duration::zero();
    // A preparation may have been dropped by the upstream limiter or never
    // selected. Recover after several frame intervals without holding OES.
    if (admitted_ > selected_ && now < pending_deadline_) {
      const auto age =
          std::chrono::microseconds((frame - admitted_).Value());
      // A new camera frame can replace the pending one when a full camera
      // slot has passed and there is still time to finish the new crop.
      if (age < camera_interval_ || time_until_credit <= kPreparationLead) {
        return false;
      }
    }
    // Admit this frame if waiting for the next camera frame could miss GPU
    // credit. Leave headroom for crop dispatch and cross-context sync.
    if (time_until_credit > camera_interval_ + kPreparationLead) {
      return false;
    }
    admitted_ = frame;
    pending_deadline_ =
        now + std::max(camera_interval_ * 3, estimated_runtime_ * 2);
    return true;
  }

 private:
  Timestamp previous_frame_ = Timestamp::Unset();
  Timestamp admitted_ = Timestamp::Unset();
  Timestamp selected_ = Timestamp::Unset();
  Timestamp released_ = Timestamp::Unset();
  Clock::time_point pending_deadline_{};
  Clock::time_point selected_at_{};
  Clock::duration camera_interval_ = std::chrono::microseconds(33'333);
  Clock::duration estimated_runtime_{};
  bool selected_runs_inference_ = false;
};

}  // namespace mediapipe

#endif  // DATA_GRAPH_EXAMPLES_ANDROID_DETECTION_PREPARATION_PACER_H_
