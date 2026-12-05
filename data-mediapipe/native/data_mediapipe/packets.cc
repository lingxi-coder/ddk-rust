// Copyright 2019 The MediaPipe Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Packet conversions previously defined in the Data MediaPipe runner.

#include "data_mediapipe/packets.h"

#include <cmath>
#include <cstdint>
#include <string>

#include "absl/status/status_macros.h"

namespace data_mediapipe {

using mediapipe::MakePacket;
using mediapipe::Packet;

absl::StatusOr<Packet> ReadPacket(const WirePacket& input) {
  switch (input.payload_case()) {
    case WirePacket::kText:
      return MakePacket<std::string>(input.text());
    case WirePacket::kFlag:
      return MakePacket<bool>(input.flag());
    case WirePacket::kInteger:
      return MakePacket<int32_t>(input.integer());
    case WirePacket::kSingle:
      if (!std::isfinite(input.single())) {
        return absl::InvalidArgumentError("float packets must be finite");
      }
      return MakePacket<float>(input.single());
    case WirePacket::kBytes:
      return MakePacket<std::string>(input.bytes());
    case WirePacket::kJson:
      return MakePacket<std::string>(input.json());
    case WirePacket::PAYLOAD_NOT_SET:
      return absl::InvalidArgumentError("packet payload is missing");
  }
  return absl::InvalidArgumentError("unknown packet payload");
}

absl::Status WritePacket(const Packet& packet, PacketType type,
                         WirePacket* output) {
  output->set_timestamp(packet.Timestamp().Value());
  switch (type) {
    case TEXT:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<std::string>());
      output->set_text(packet.Get<std::string>());
      break;
    case BOOL:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<bool>());
      output->set_flag(packet.Get<bool>());
      break;
    case INT32:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<int32_t>());
      output->set_integer(packet.Get<int32_t>());
      break;
    case FLOAT32:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<float>());
      if (!std::isfinite(packet.Get<float>())) {
        return absl::InvalidArgumentError("float packets must be finite");
      }
      output->set_single(packet.Get<float>());
      break;
    case BYTES:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<std::string>());
      output->set_bytes(packet.Get<std::string>());
      break;
    case JSON:
      ABSL_RETURN_IF_ERROR(packet.ValidateAsType<std::string>());
      output->set_json(packet.Get<std::string>());
      break;
    default:
      return absl::InvalidArgumentError("unsupported output packet type");
  }
  return absl::OkStatus();
}

}  // namespace data_mediapipe
