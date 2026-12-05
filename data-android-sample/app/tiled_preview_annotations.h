// Copyright 2026 The MediaPipe Authors.
// SPDX-License-Identifier: Apache-2.0

#ifndef DATA_GRAPH_ANDROID_TILED_PREVIEW_ANNOTATIONS_H_
#define DATA_GRAPH_ANDROID_TILED_PREVIEW_ANNOTATIONS_H_

#include <cstdint>
#include <mutex>
#include <utility>

#include "mediapipe/framework/api2/packet.h"
#include "mediapipe/framework/timestamp.h"
#include "mediapipe/util/render_data.pb.h"

namespace mediapipe {

// Holds the detector's latest completed annotations for the independent preview.
class TiledPreviewAnnotations {
 public:
  void Update(std::pair<int, int> size, Timestamp timestamp,
              api2::Packet<RenderData> cells, api2::Packet<RenderData> tracks) {
    std::lock_guard lock(mutex_);
    size_ = size;
    timestamp_ = timestamp;
    std::swap(cells_, cells);
    std::swap(tracks_, tracks);
  }

  struct Frame {
    api2::Packet<RenderData> cells;
    api2::Packet<RenderData> tracks;
  };

  Frame ForFrame(int width, int height, Timestamp timestamp) const {
    std::lock_guard lock(mutex_);
    if (size_ != std::pair(width, height) || timestamp < timestamp_) return {};
    constexpr int64_t kMaxTrackAgeUs = 300000;
    return {cells_, timestamp.Value() - timestamp_.Value() <= kMaxTrackAgeUs
                        ? tracks_
                        : api2::Packet<RenderData>()};
  }

 private:
  mutable std::mutex mutex_;
  std::pair<int, int> size_;
  Timestamp timestamp_ = Timestamp::Unset();
  api2::Packet<RenderData> cells_;
  api2::Packet<RenderData> tracks_;
};

}  // namespace mediapipe

#endif  // DATA_GRAPH_ANDROID_TILED_PREVIEW_ANNOTATIONS_H_
