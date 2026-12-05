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
// Based on MediaPipe's desktop hello_world.cc. Adapted to run a host-supplied
// graph and exchange typed packets with the Data Graph node.

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "data_mediapipe/packets.h"
#include "google/protobuf/util/json_util.h"
#include "mediapipe/framework/calculator_framework.h"
#include "mediapipe/framework/port/file_helpers.h"
#include "mediapipe/framework/port/parse_text_proto.h"

namespace data_mediapipe {
namespace {

using mediapipe::Packet;
using mediapipe::Timestamp;

struct InputPacket {
  const std::string* stream;
  Packet packet;
};

absl::StatusOr<std::vector<InputPacket>> PrepareInputs(
    const RunRequest& request, mediapipe::CalculatorGraph& graph) {
  std::vector<InputPacket> inputs;
  for (const auto& [stream, batch] : request.inputs()) {
    if (!graph.HasInputStream(stream)) {
      return absl::InvalidArgumentError(
          absl::StrCat("unknown MediaPipe input stream '", stream, "'"));
    }
    Timestamp previous = Timestamp::Unset();
    for (const auto& wire : batch.packets()) {
      const Timestamp timestamp =
          Timestamp::CreateNoErrorChecking(wire.timestamp());
      if (!wire.has_timestamp() || !timestamp.IsAllowedInStream() ||
          timestamp <= previous) {
        return absl::InvalidArgumentError(absl::StrCat(
            "input stream '", stream,
            "' requires strictly increasing MediaPipe timestamps"));
      }
      ABSL_ASSIGN_OR_RETURN(Packet packet, ReadPacket(wire));
      inputs.push_back({&stream, std::move(packet).At(timestamp)});
      previous = timestamp;
    }
  }
  // Feed streams in timestamp order to avoid filling one input queue before
  // the graph can receive packets from its other inputs.
  std::sort(inputs.begin(), inputs.end(),
            [](const InputPacket& a, const InputPacket& b) {
              return a.packet.Timestamp() < b.packet.Timestamp();
            });
  return inputs;
}

absl::Status RunGraph(const mediapipe::CalculatorGraphConfig& config,
                      const RunRequest& request, RunResponse* response) {
  mediapipe::CalculatorGraph graph;
  ABSL_RETURN_IF_ERROR(graph.Initialize(config));
  ABSL_ASSIGN_OR_RETURN(auto inputs, PrepareInputs(request, graph));

  auto& outputs = *response->mutable_outputs();
  for (const auto& [stream, type] : request.outputs()) {
    if (!PacketType_IsValid(type) || type == PACKET_TYPE_UNSPECIFIED) {
      return absl::InvalidArgumentError(
          absl::StrCat("invalid packet type for output stream '", stream, "'"));
    }
    outputs[stream];
  }
  for (const auto& [stream, type] : request.outputs()) {
    auto* batch = &outputs.at(stream);
    ABSL_RETURN_IF_ERROR(graph.ObserveOutputStream(
        stream, [stream, type, batch](const Packet& packet) {
          const absl::Status status =
              WritePacket(packet, type, batch->add_packets());
          if (!status.ok()) {
            return absl::Status(status.code(),
                                absl::StrCat("output stream '", stream,
                                             "': ", status.message()));
          }
          return status;
        }));
  }

  ABSL_RETURN_IF_ERROR(graph.StartRun({}));
  absl::Status status = absl::OkStatus();
  for (auto& input : inputs) {
    status =
        graph.AddPacketToInputStream(*input.stream, std::move(input.packet));
    if (!status.ok()) {
      break;
    }
  }
  if (status.ok()) {
    status = graph.CloseAllInputStreams();
  }
  if (!status.ok()) {
    graph.Cancel();
  }
  const absl::Status completion = graph.WaitUntilDone();
  ABSL_RETURN_IF_ERROR(status);
  return completion;
}

absl::Status Run(const char* config_path) {
  const std::string input{std::istreambuf_iterator<char>(std::cin),
                          std::istreambuf_iterator<char>()};
  RunRequest request;
  ABSL_RETURN_IF_ERROR(
      google::protobuf::util::JsonStringToMessage(input, &request));

  std::string graph_text;
  ABSL_RETURN_IF_ERROR(mediapipe::file::GetContents(config_path, &graph_text));
  mediapipe::CalculatorGraphConfig config;
  if (!mediapipe::ParseTextProto(graph_text, &config)) {
    return absl::InvalidArgumentError(
        absl::StrCat("invalid MediaPipe graph config: ", config_path));
  }

  RunResponse response;
  ABSL_RETURN_IF_ERROR(RunGraph(config, request, &response));
  std::string json;
  ABSL_RETURN_IF_ERROR(
      google::protobuf::util::MessageToJsonString(response, &json));
  std::cout << json << '\n';
  return absl::OkStatus();
}

}  // namespace
}  // namespace data_mediapipe

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "Usage: data-mediapipe runner GRAPH.pbtxt\n";
    return EXIT_FAILURE;
  }
  const absl::Status status = data_mediapipe::Run(argv[1]);
  if (!status.ok()) {
    std::cerr << status << '\n';
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
