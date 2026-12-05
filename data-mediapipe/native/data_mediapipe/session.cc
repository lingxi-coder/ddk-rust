#include "data_mediapipe/session.h"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "data_mediapipe/cancellation.h"
#include "data_mediapipe/packets.h"
#include "google/protobuf/util/json_util.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/output_stream_poller.h"
#include "mediapipe/framework/port/parse_text_proto.h"

namespace {

using data_mediapipe::OutputPacket;
using data_mediapipe::PacketType;
using data_mediapipe::SessionBindings;
using data_mediapipe::WirePacket;
using mediapipe::CalculatorGraph;
using mediapipe::CalculatorGraphConfig;
using mediapipe::Packet;
using mediapipe::Timestamp;

std::string_view View(DataMediaPipeSlice slice) {
  if (slice.size == 0) return {};
  return {reinterpret_cast<const char*>(slice.data), slice.size};
}

void ReturnBuffer(std::string_view text, DataMediaPipeBuffer* buffer) {
  if (text.empty()) return;
  auto data = std::make_unique_for_overwrite<uint8_t[]>(text.size());
  std::copy(text.begin(), text.end(), data.get());
  *buffer = {data.release(), text.size()};
}

int32_t ReturnStatus(absl::Status status, DataMediaPipeBuffer* error) {
  if (status.ok()) return DM_OK;
  ReturnBuffer(status.ToString(), error);
  return DM_FAILED;
}

PacketType TypeOf(const WirePacket& packet) {
  switch (packet.payload_case()) {
    case WirePacket::kText:
      return data_mediapipe::TEXT;
    case WirePacket::kFlag:
      return data_mediapipe::BOOL;
    case WirePacket::kInteger:
      return data_mediapipe::INT32;
    case WirePacket::kSingle:
      return data_mediapipe::FLOAT32;
    case WirePacket::kBytes:
      return data_mediapipe::BYTES;
    case WirePacket::kJson:
      return data_mediapipe::JSON;
    case WirePacket::PAYLOAD_NOT_SET:
      return data_mediapipe::PACKET_TYPE_UNSPECIFIED;
  }
  return data_mediapipe::PACKET_TYPE_UNSPECIFIED;
}

bool ValidType(PacketType type) {
  return data_mediapipe::PacketType_IsValid(type) &&
         type != data_mediapipe::PACKET_TYPE_UNSPECIFIED;
}

struct InputPort {
  PacketType type;
  Timestamp next = Timestamp::PreStream();
  bool has_packet = false;
  bool closed = false;
};

struct OutputPort {
  std::string name;
  PacketType type;
  mediapipe::OutputStreamPoller poller;
};

struct QueuedOutput {
  // Bytes retain their native payload until the consumer chooses a wire format.
  const OutputPort* bytes_port = nullptr;
  Packet bytes;
  std::string json;
};

}  // namespace

struct DataMediaPipePreparedPacket {
  PacketType type;
  Packet packet;
};

struct DataMediaPipeOwnedBytes {
  Packet packet;
};

struct DataMediaPipeSession {
  DataMediaPipeSession(int output_capacity, size_t max_packet_bytes,
                       DataMediaPipeNotify notify, void* context)
      : output_capacity_(output_capacity),
        max_packet_bytes_(max_packet_bytes),
        notify_(notify),
        context_(context) {}

  ~DataMediaPipeSession() {
    if (!started_) return;
    Cancel({});
    if (completion_.joinable()) {
      completion_.join();
    } else {
      // A thread failed to start after StartRun().
      JoinReaders();
      graph_.WaitUntilDone().IgnoreError();
    }
  }

  absl::Status Start(CalculatorGraphConfig config,
                     const SessionBindings& bindings, int input_capacity) {
    ABSL_RETURN_IF_ERROR(graph_.SetServiceObject(data_mediapipe::kCancellation,
                                                 cancellation_));
    ABSL_RETURN_IF_ERROR(graph_.SetInputStreamUnthrottledCallback(
        [this] { notify_(context_); }));
    ABSL_RETURN_IF_ERROR(graph_.SetErrorCallback([this](const absl::Status&) {
      {
        std::lock_guard lock(events_mutex_);
        graph_failed_ = true;
      }
      Changed();
    }));
    ABSL_RETURN_IF_ERROR(graph_.Initialize(std::move(config)));
    graph_.SetGraphInputStreamAddMode(
        CalculatorGraph::GraphInputStreamAddMode::ADD_IF_NOT_FULL);

    for (const auto& executor : graph_.Config().executor()) {
      if (executor.type() == "ApplicationThreadExecutor") {
        return absl::InvalidArgumentError(
            "MediaPipe sessions require a background graph executor");
      }
    }
    for (const auto& [name, type] : bindings.inputs()) {
      if (!graph_.HasInputStream(name) || !ValidType(type)) {
        return absl::InvalidArgumentError(
            absl::StrCat("invalid MediaPipe input binding '", name, "'"));
      }
      inputs_.emplace(name, InputPort{type});
      ABSL_RETURN_IF_ERROR(
          graph_.SetInputStreamMaxQueueSize(name, input_capacity));
    }
    remaining_inputs_ = inputs_.size();

    for (const auto& [name, type] : bindings.outputs()) {
      if (!ValidType(type)) {
        return absl::InvalidArgumentError(
            absl::StrCat("invalid MediaPipe output binding '", name, "'"));
      }
      ABSL_ASSIGN_OR_RETURN(auto poller, graph_.AddOutputStreamPoller(name));
      poller.SetMaxQueueSize(output_capacity_);
      outputs_.push_back({name, type, std::move(poller)});
    }

    std::map<std::string, Packet> side_packets;
    for (const auto& [name, wire] : bindings.side_packets()) {
      ABSL_ASSIGN_OR_RETURN(Packet packet, data_mediapipe::ReadPacket(wire));
      side_packets.emplace(name, std::move(packet));
    }
    ABSL_RETURN_IF_ERROR(graph_.StartRun(side_packets));
    started_ = true;
    // Unbound ports are empty. Close them up front so they cannot stall
    // timestamp synchronization on the host's bound ports.
    for (const auto& tagged_name : graph_.Config().input_stream()) {
      const std::string name = tagged_name.substr(tagged_name.rfind(':') + 1);
      if (!inputs_.contains(name)) {
        ABSL_RETURN_IF_ERROR(graph_.CloseInputStream(name));
      }
    }
    if (remaining_inputs_ == 0) MarkInputsClosed();

    readers_.reserve(outputs_.size());
    for (auto& output : outputs_) {
      readers_.emplace_back([this, &output] { ReadOutput(output); });
    }
    completion_ = std::thread([this] { Complete(); });
    return absl::OkStatus();
  }

  absl::StatusOr<DataMediaPipePreparedPacket> PrepareBytes(
      int64_t raw_timestamp, std::string_view prefix,
      std::string_view data) const {
    if (prefix.size() > max_packet_bytes_ ||
        data.size() > max_packet_bytes_ - prefix.size()) {
      return absl::ResourceExhaustedError(
          "MediaPipe input packet exceeds max_packet_bytes");
    }
    const auto timestamp = Timestamp::CreateNoErrorChecking(raw_timestamp);
    if (!timestamp.IsAllowedInStream()) {
      return absl::InvalidArgumentError("invalid MediaPipe packet timestamp");
    }
    std::string bytes;
    bytes.reserve(prefix.size() + data.size());
    bytes.append(prefix);
    bytes.append(data);
    return DataMediaPipePreparedPacket{
        data_mediapipe::BYTES, mediapipe::MakePacket<std::string>(std::move(bytes))
                                 .At(timestamp)};
  }

  absl::StatusOr<DataMediaPipePreparedPacket> Prepare(
      int32_t format, int64_t raw_timestamp, std::string_view payload) const {
    if (payload.size() > max_packet_bytes_) {
      return absl::ResourceExhaustedError(
          "MediaPipe input packet exceeds max_packet_bytes");
    }
    if (format == 1) {
      const auto timestamp = Timestamp::CreateNoErrorChecking(raw_timestamp);
      if (!timestamp.IsAllowedInStream()) {
        return absl::InvalidArgumentError("invalid MediaPipe packet timestamp");
      }
      return DataMediaPipePreparedPacket{
          data_mediapipe::BYTES,
          mediapipe::MakePacket<std::string>(payload).At(timestamp)};
    }
    if (format != 0) {
      return absl::InvalidArgumentError("invalid MediaPipe packet format");
    }
    WirePacket wire;
    ABSL_RETURN_IF_ERROR(
        google::protobuf::util::JsonStringToMessage(payload, &wire));
    const auto timestamp = Timestamp::CreateNoErrorChecking(wire.timestamp());
    if (!wire.has_timestamp() || !timestamp.IsAllowedInStream()) {
      return absl::InvalidArgumentError("invalid MediaPipe packet timestamp");
    }
    ABSL_ASSIGN_OR_RETURN(auto packet, data_mediapipe::ReadPacket(wire));
    return DataMediaPipePreparedPacket{TypeOf(wire),
                                      std::move(packet).At(timestamp)};
  }

  int32_t TrySend(std::string_view name, const DataMediaPipePreparedPacket& packet,
                  DataMediaPipeBuffer* error) {
    std::lock_guard lock(input_mutex_);
    const auto it = inputs_.find(name);
    const absl::Status ready = CheckInput(it, name);
    if (!ready.ok()) return ReturnStatus(ready, error);
    InputPort& input = it->second;
    const Timestamp timestamp = packet.packet.Timestamp();
    if (timestamp < input.next ||
        (timestamp == Timestamp::PostStream() && input.has_packet)) {
      return ReturnStatus(absl::InvalidArgumentError(absl::StrCat(
                              "input stream '", name,
                              "' requires strictly increasing MediaPipe "
                              "timestamps at or beyond its timestamp bound")),
                          error);
    }
    if (packet.type != input.type) {
      return ReturnStatus(
          absl::InvalidArgumentError(
              absl::StrCat("invalid packet type on input stream '", name, "'")),
          error);
    }
    const absl::Status added =
        graph_.AddPacketToInputStream(it->first, packet.packet);
    if (absl::IsUnavailable(added) && !graph_.HasError()) return DM_WOULD_BLOCK;
    if (added.ok()) {
      input.next = timestamp.NextAllowedInStream();
      input.has_packet = true;
    }
    return ReturnStatus(added, error);
  }

  absl::Status AdvanceBound(std::string_view name, int64_t raw_timestamp) {
    std::lock_guard lock(input_mutex_);
    const auto it = inputs_.find(name);
    ABSL_RETURN_IF_ERROR(CheckInput(it, name));
    const Timestamp bound = Timestamp::CreateNoErrorChecking(raw_timestamp);
    if (!bound.IsAllowedInStream() || bound < it->second.next) {
      return absl::InvalidArgumentError(
          absl::StrCat("invalid timestamp bound on input stream '", name, "'"));
    }
    if (bound == it->second.next) return absl::OkStatus();
    ABSL_RETURN_IF_ERROR(graph_.SetInputStreamTimestampBound(it->first, bound));
    it->second.next = bound;
    // A bound can invalidate a sender even while downstream queues stay full.
    notify_(context_);
    return absl::OkStatus();
  }

  absl::Status CloseInput(std::string_view name) {
    std::lock_guard lock(input_mutex_);
    const auto it = inputs_.find(name);
    if (it != inputs_.end() && it->second.closed) return absl::OkStatus();
    ABSL_RETURN_IF_ERROR(CheckInput(it, name));
    ABSL_RETURN_IF_ERROR(graph_.CloseInputStream(it->first));
    it->second.closed = true;
    if (--remaining_inputs_ == 0) {
      MarkInputsClosed();
    } else {
      notify_(context_);
    }
    return absl::OkStatus();
  }

  absl::Status FinishInputs() {
    std::lock_guard lock(input_mutex_);
    if (remaining_inputs_ == 0) return absl::OkStatus();
    ABSL_RETURN_IF_ERROR(CheckAcceptingInputs());
    ABSL_RETURN_IF_ERROR(graph_.CloseAllInputStreams());
    for (auto& [name, port] : inputs_) port.closed = true;
    remaining_inputs_ = 0;
    MarkInputsClosed();
    return absl::OkStatus();
  }

  int32_t Poll(DataMediaPipeBuffer* payload,
               DataMediaPipeSlice* byte_stream = nullptr,
               int64_t* byte_timestamp = nullptr,
               DataMediaPipeSlice* bytes = nullptr,
               DataMediaPipeOwnedBytes** owner = nullptr) {
    QueuedOutput output;
    int32_t result;
    {
      std::lock_guard lock(events_mutex_);
      if (packets_.empty()) {
        result = terminal_;
        output.json = failure_;
      } else {
        output = std::move(packets_.front());
        packets_.pop_front();
        result = DM_PACKET;
      }
    }
    if (result == DM_PACKET) {
      // One pop frees one reader slot. Complete() joins all readers before
      // waiting on this condition variable.
      events_changed_.notify_one();
    }
    if (const auto* source = output.bytes_port; source != nullptr) {
      if (byte_stream != nullptr) {
        *byte_stream = {reinterpret_cast<const uint8_t*>(source->name.data()),
                        source->name.size()};
        *byte_timestamp = output.bytes.Timestamp().Value();
        if (owner != nullptr) {
          auto packet = std::make_unique<DataMediaPipeOwnedBytes>(
              DataMediaPipeOwnedBytes{std::move(output.bytes)});
          const auto& data = packet->packet.Get<std::string>();
          *bytes = {reinterpret_cast<const uint8_t*>(data.data()), data.size()};
          *owner = packet.release();
        } else {
          ReturnBuffer(output.bytes.Get<std::string>(), payload);
        }
        return DM_BYTES_PACKET;
      }
      const auto status = EncodeOutput(*source, output.bytes, &output.json);
      if (!status.ok()) {
        const auto failure = absl::StrCat("output stream '", source->name, "': ", status);
        Cancel(failure, /*replace_completion=*/true);
        ReturnBuffer(failure, payload);
        return DM_FAILED;
      }
    }
    ReturnBuffer(output.json, payload);
    return result;
  }

  void Cancel(std::string_view failure, bool replace_completion = false) {
    cancellation_->Request();
    std::lock_guard input_lock(input_mutex_);
    bool running;
    {
      std::lock_guard event_lock(events_mutex_);
      running = terminal_ == DM_PENDING;
      if ((!running && !(replace_completion && terminal_ == DM_COMPLETED)) ||
          (!failure.empty() && graph_failed_)) {
        return;
      }
      terminal_ = failure.empty() ? DM_CANCELLED : DM_FAILED;
      failure_ = failure;
      packets_.clear();
    }
    Changed();
    if (running) graph_.Cancel();
  }

 private:
  using Inputs = std::map<std::string, InputPort, std::less<>>;

  absl::Status CheckAcceptingInputs() {
    std::lock_guard lock(events_mutex_);
    if (!accepting_inputs_ || terminal_ != DM_PENDING) {
      return absl::FailedPreconditionError(
          "MediaPipe session is no longer accepting input");
    }
    if (graph_failed_) {
      return absl::FailedPreconditionError(
          "MediaPipe graph failed; read the session's terminal event");
    }
    return absl::OkStatus();
  }

  absl::Status CheckInput(Inputs::iterator it, std::string_view name) {
    if (it == inputs_.end()) {
      return absl::InvalidArgumentError(
          absl::StrCat("unknown MediaPipe input stream '", name, "'"));
    }
    if (it->second.closed) {
      return absl::FailedPreconditionError(
          absl::StrCat("MediaPipe input stream '", name, "' is closed"));
    }
    return CheckAcceptingInputs();
  }

  void MarkInputsClosed() {
    {
      std::lock_guard lock(events_mutex_);
      inputs_closed_ = true;
    }
    Changed();
  }

  void Changed() {
    events_changed_.notify_all();
    notify_(context_);
  }

  absl::Status EncodeOutput(const OutputPort& output, const Packet& packet,
                            std::string* json) const {
    OutputPacket event;
    event.set_stream(output.name);
    ABSL_RETURN_IF_ERROR(data_mediapipe::WritePacket(packet, output.type,
                                                     event.mutable_packet()));
    ABSL_RETURN_IF_ERROR(
        google::protobuf::util::MessageToJsonString(event, json));
    if (json->size() > max_packet_bytes_) {
      return absl::ResourceExhaustedError(
          "MediaPipe output packet exceeds max_packet_bytes");
    }
    return absl::OkStatus();
  }

  void ReadOutput(OutputPort& output) {
    Packet packet;
    while (output.poller.Next(&packet)) {
      QueuedOutput event;
      absl::Status status;
      const bool is_bytes = output.type == data_mediapipe::BYTES;
      if (is_bytes || output.type == data_mediapipe::TEXT ||
          output.type == data_mediapipe::JSON) {
        // Skip copying oversized strings into a protobuf and escaping them.
        // EncodeOutput still checks the exact serialized size.
        status = packet.ValidateAsType<std::string>();
        if (status.ok() && packet.Get<std::string>().size() > max_packet_bytes_) {
          status = absl::ResourceExhaustedError(
              "MediaPipe output packet exceeds max_packet_bytes");
        }
      }
      if (is_bytes) {
        event.bytes_port = &output;
        event.bytes = std::move(packet);
      } else if (status.ok()) {
        status = EncodeOutput(output, packet, &event.json);
      }
      if (!status.ok()) {
        Cancel(absl::StrCat("output stream '", output.name, "': ", status));
        return;
      }
      bool queue_was_empty;
      {
        std::unique_lock lock(events_mutex_);
        events_changed_.wait(lock, [this] {
          return terminal_ != DM_PENDING || packets_.size() < output_capacity_;
        });
        if (terminal_ != DM_PENDING) return;
        queue_was_empty = packets_.empty();
        packets_.push_back(std::move(event));
      }
      if (queue_was_empty) notify_(context_);
    }
  }

  void JoinReaders() {
    for (auto& reader : readers_) reader.join();
  }

  void Complete() {
    // WaitUntilDone tears down MediaPipe queue bookkeeping. All pollers must
    // stop consuming graph queues before that happens.
    JoinReaders();
    {
      std::unique_lock lock(events_mutex_);
      events_changed_.wait(lock, [this] {
        return inputs_closed_ || graph_failed_ || terminal_ != DM_PENDING;
      });
    }
    {
      std::lock_guard lock(input_mutex_);
      accepting_inputs_ = false;
    }
    const absl::Status status = graph_.WaitUntilDone();
    {
      std::lock_guard lock(events_mutex_);
      if (terminal_ == DM_PENDING) {
        terminal_ = status.ok() ? DM_COMPLETED : DM_FAILED;
        if (!status.ok()) failure_ = status.ToString();
      }
    }
    Changed();
  }

  const size_t output_capacity_;
  const size_t max_packet_bytes_;
  const DataMediaPipeNotify notify_;
  void* const context_;

  // Never hold events_mutex_ while calling MediaPipe: it can invoke the
  // error callback synchronously. External graph-input mutations serialize.
  std::mutex input_mutex_;
  Inputs inputs_;
  size_t remaining_inputs_ = 0;
  bool started_ = false;
  bool accepting_inputs_ = true;

  std::mutex events_mutex_;
  std::condition_variable events_changed_;
  std::deque<QueuedOutput> packets_;
  int32_t terminal_ = DM_PENDING;
  std::string failure_;
  bool inputs_closed_ = false;
  bool graph_failed_ = false;

  const std::shared_ptr<data_mediapipe::Cancellation> cancellation_ =
      std::make_shared<data_mediapipe::Cancellation>();
  CalculatorGraph graph_;
  std::vector<OutputPort> outputs_;
  std::vector<std::thread> readers_;
  std::thread completion_;
};

namespace {

int32_t OpenSession(DataMediaPipeSlice pbtxt, DataMediaPipeSlice bindings_json,
                    int32_t input_capacity, int32_t output_capacity,
                    size_t max_packet_bytes, DataMediaPipeNotify notify,
                    void* context, DataMediaPipeSession** result,
                    DataMediaPipeBuffer* error) {
  if (input_capacity < 1 || output_capacity < 1 || max_packet_bytes == 0 ||
      notify == nullptr) {
    return ReturnStatus(absl::InvalidArgumentError("invalid session options"),
                        error);
  }
  CalculatorGraphConfig config;
  if (!mediapipe::ParseTextProto(std::string(View(pbtxt)), &config)) {
    return ReturnStatus(
        absl::InvalidArgumentError("invalid MediaPipe graph pbtxt"), error);
  }
  SessionBindings bindings;
  const absl::Status parsed = google::protobuf::util::JsonStringToMessage(
      View(bindings_json), &bindings);
  if (!parsed.ok()) return ReturnStatus(parsed, error);

  auto session = std::make_unique<DataMediaPipeSession>(
      output_capacity, max_packet_bytes, notify, context);
  try {
    const absl::Status status =
        session->Start(std::move(config), bindings, input_capacity);
    if (!status.ok()) return ReturnStatus(status, error);
  } catch (const std::system_error& failure) {
    return ReturnStatus(absl::ResourceExhaustedError(failure.what()), error);
  }
  *result = session.release();
  return DM_OK;
}

const DataMediaPipeApiV1 kApi{
    OpenSession,
    [](DataMediaPipeSession* session, DataMediaPipeSlice stream,
       DataMediaPipeSlice packet, DataMediaPipeBuffer* error) {
      const auto prepared = session->Prepare(0, 0, View(packet));
      if (!prepared.ok()) return ReturnStatus(prepared.status(), error);
      return session->TrySend(View(stream), *prepared, error);
    },
    [](DataMediaPipeSession* session, DataMediaPipeSlice stream,
       int64_t timestamp, DataMediaPipeBuffer* error) {
      return ReturnStatus(session->AdvanceBound(View(stream), timestamp),
                          error);
    },
    [](DataMediaPipeSession* session, DataMediaPipeSlice stream,
       DataMediaPipeBuffer* error) {
      return ReturnStatus(session->CloseInput(View(stream)), error);
    },
    [](DataMediaPipeSession* session, DataMediaPipeBuffer* error) {
      return ReturnStatus(session->FinishInputs(), error);
    },
    [](DataMediaPipeSession* session, DataMediaPipeBuffer* payload) {
      return session->Poll(payload);
    },
    [](DataMediaPipeSession* session, DataMediaPipeSlice failure) {
      session->Cancel(View(failure));
    },
    [](DataMediaPipeSession* session) { delete session; },
    [](DataMediaPipeBuffer buffer) { delete[] buffer.data; },
};

const DataMediaPipePacketApiV1 kPacketApi{
    [](DataMediaPipeSession* session, int32_t format, int64_t timestamp,
       DataMediaPipeSlice payload, DataMediaPipePreparedPacket** packet,
       DataMediaPipeBuffer* error) {
      auto prepared = session->Prepare(format, timestamp, View(payload));
      if (!prepared.ok()) return ReturnStatus(prepared.status(), error);
      *packet = new DataMediaPipePreparedPacket(std::move(*prepared));
      return static_cast<int32_t>(DM_OK);
    },
    [](DataMediaPipeSession* session, DataMediaPipeSlice stream,
       const DataMediaPipePreparedPacket* packet, DataMediaPipeBuffer* error) {
      return session->TrySend(View(stream), *packet, error);
    },
    [](DataMediaPipePreparedPacket* packet) { delete packet; },
    [](DataMediaPipeSession* session, DataMediaPipeBuffer* payload,
       DataMediaPipeSlice* stream, int64_t* timestamp) {
      return session->Poll(payload, stream, timestamp);
    },
};

const DataMediaPipeBufferApiV1 kBufferApi{
    OpenSession,
    [](DataMediaPipeSession*) -> int32_t { return 1; },
    [](DataMediaPipeSession* session, int64_t timestamp, DataMediaPipeSlice prefix,
       DataMediaPipeSlice data, DataMediaPipePreparedPacket** packet,
       DataMediaPipeBuffer* error) {
      auto prepared = session->PrepareBytes(timestamp, View(prefix), View(data));
      if (!prepared.ok()) return ReturnStatus(prepared.status(), error);
      *packet = new DataMediaPipePreparedPacket(std::move(*prepared));
      return static_cast<int32_t>(DM_OK);
    },
    [](DataMediaPipeSession* session, DataMediaPipeBuffer* payload,
       DataMediaPipeSlice* stream, int64_t* timestamp, DataMediaPipeSlice* bytes,
       DataMediaPipeOwnedBytes** owner) {
      return session->Poll(payload, stream, timestamp, bytes, owner);
    },
    [](DataMediaPipeOwnedBytes* owner) { delete owner; },
};

}  // namespace

#if defined(_WIN32)
#define DM_EXPORT __declspec(dllexport)
#else
#define DM_EXPORT __attribute__((visibility("default")))
#endif

extern "C" DM_EXPORT const DataMediaPipeApiV1* data_mediapipe_session_api_v1() {
  return &kApi;
}

extern "C" DM_EXPORT const DataMediaPipePacketApiV1* data_mediapipe_packet_api_v1() {
  return &kPacketApi;
}

extern "C" DM_EXPORT const DataMediaPipeBufferApiV1*
data_mediapipe_buffer_api_v1() {
  return &kBufferApi;
}
