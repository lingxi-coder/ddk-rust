#ifndef DATA_MEDIAPIPE_CANCELLATION_H_
#define DATA_MEDIAPIPE_CANCELLATION_H_

#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <utility>

#include "mediapipe/framework/graph_service.h"

namespace data_mediapipe {

class Cancellation {
 public:
  bool requested() const { return requested_.load(std::memory_order_acquire); }

  void Request() {
    std::lock_guard lock(mutex_);
    if (requested_.exchange(true, std::memory_order_acq_rel)) return;
    for (auto& [_, callback] : callbacks_) callback();
  }

  class Subscription {
   public:
    Subscription() = default;
    Subscription(Cancellation& owner, std::function<void()> callback)
        : owner_(&owner) {
      std::lock_guard lock(owner.mutex_);
      if (owner.requested()) {
        callback();
      } else {
        owner.callbacks_.emplace(this, std::move(callback));
      }
    }

    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;

    ~Subscription() {
      if (!owner_) return;
      std::lock_guard lock(owner_->mutex_);
      owner_->callbacks_.erase(this);
    }

   private:
    Cancellation* owner_ = nullptr;
  };

 private:
  std::atomic<bool> requested_{false};
  std::mutex mutex_;
  std::map<const Subscription*, std::function<void()>> callbacks_;
};

inline constexpr mediapipe::GraphService<Cancellation> kCancellation(
    "data_mediapipe_cancellation");

}  // namespace data_mediapipe

#endif
