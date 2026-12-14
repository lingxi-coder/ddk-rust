// SPDX-License-Identifier: Apache-2.0
#ifndef DATA_MEDIAPIPE_CODEC_H264_ACCESS_UNIT_H_
#define DATA_MEDIAPIPE_CODEC_H264_ACCESS_UNIT_H_

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace mediapipe {

struct H264FragmentedData {
  using Writer = bool (*)(const void*, uint8_t*, size_t);

  H264FragmentedData(std::shared_ptr<const void> owner, std::string_view config,
                     size_t size, Writer writer)
      : config(config), size(size), owner_(std::move(owner)), writer_(writer) {}

  bool Write(uint8_t* destination) const {
    return writer_(owner_.get(), destination, size);
  }

  std::string_view Read() const {
    // The Surface decoder writes directly to the codec. Only consumers of the
    // contiguous packet API need this shared materialization.
    std::call_once(flattened_once_, [this] {
      flattened_.resize(size);
      if (!Write(reinterpret_cast<uint8_t*>(flattened_.data()))) flattened_.clear();
    });
    return flattened_;
  }

  const std::string_view config;
  const size_t size;

 private:
  const std::shared_ptr<const void> owner_;
  const Writer writer_;
  mutable std::once_flag flattened_once_;
  mutable std::string flattened_;
};

// One Annex B picture. IDRs carry their parameter sets. The owning reference
// keeps the view valid through asynchronous calculator and transport queues.
struct H264AccessUnit {
  std::shared_ptr<const void> storage;
  std::string_view bytes;
  bool idr = false;
  bool discontinuity = false;
  const H264FragmentedData* fragments = nullptr;

  size_t Size() const { return fragments ? fragments->size : bytes.size(); }
  std::string_view Configuration() const { return fragments ? fragments->config : bytes; }
  std::string_view Read() const { return fragments ? fragments->Read() : bytes; }

  static H264AccessUnit Copy(std::string_view bytes, bool idr,
                            bool discontinuity = false) {
    auto storage = std::make_shared<const std::string>(bytes);
    return {storage, *storage, idr, discontinuity};
  }
};

enum class H264Control : int { kStop = 0, kStart = 1, kRequestIdr = 2 };

}  // namespace mediapipe
#endif  // DATA_MEDIAPIPE_CODEC_H264_ACCESS_UNIT_H_
