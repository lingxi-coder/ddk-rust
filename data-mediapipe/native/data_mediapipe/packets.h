#ifndef DATA_MEDIAPIPE_PACKETS_H_
#define DATA_MEDIAPIPE_PACKETS_H_

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "data_mediapipe/runner.pb.h"
#include "mediapipe/framework/packet.h"

namespace data_mediapipe {

absl::StatusOr<mediapipe::Packet> ReadPacket(const WirePacket& input);

absl::Status WritePacket(const mediapipe::Packet& packet, PacketType type,
                         WirePacket* output);

}  // namespace data_mediapipe

#endif  // DATA_MEDIAPIPE_PACKETS_H_
