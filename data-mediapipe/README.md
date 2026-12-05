# Data MediaPipe

`MediaPipeNode` runs a native MediaPipe `CalculatorGraph` inside one
[Data Graph](../data-graph) node. It builds against the project's sibling
`mediapipe/` checkout. The host supplies a graph configuration and binds
MediaPipe streams to Data Graph state channels.

## Build and run

From this project's directory, build the native runner with the MediaPipe
checkout's Bazel configuration.

```sh
adapter_root="$(pwd -P)"
(
  cd ../mediapipe
  bazelisk build -c opt --define MEDIAPIPE_DISABLE_GPU=1 \
    --package_path="%workspace%:$adapter_root/native" //data_mediapipe:runner
)
runner="$(cd ../mediapipe && pwd -P)/bazel-bin/data_mediapipe/runner"
cargo run --locked --example mediapipe_node -- "$runner"
```

The build produces `runner` and `libdata_mediapipe_session.so`. The Rust
constructor locates the library next to the runner path, or accepts a
library path directly via `MediaPipeNode::from_library`. The library runs the
graph in the host process.

The example uses MediaPipe's `PassThroughCalculator` and
`PacketPresenceCalculator`. Link the additional calculators or subgraphs
used by your `.pbtxt` in the [native Bazel targets](native/data_mediapipe/BUILD.bazel).

## State channels

Each input and output channel contains an array of timestamped packets. Input
timestamps are microseconds and must strictly increase within each stream.
An empty input array closes that stream without sending any packets.

```json
[
  { "timestamp": 1000, "value": "first packet" },
  { "timestamp": 2000, "value": "second packet" }
]
```

Bind a stream using `PacketType::Text`, `Bool`, `Int32`,
`Float32`, `Json`, or `Bytes`. Use a base64 string for a `Bytes`
packet. The session hands the decoded bytes to the calculator as a native
`std::string`. Each Data Graph invocation opens an independent graph,
feeds a finite batch, and returns the collected output packets.

```rust
let node = MediaPipeNode::new("mediapipe", runner, "examples/presence.pbtxt")
    .input("in", "input", PacketType::Text)
    .output("out", "output", PacketType::Text)
    .output("present", "present", PacketType::Bool);
```

The [example](examples/mediapipe_node.rs) registers the node with
`DataGraph::builder()`.

## Direct session API

Direct calls use MediaPipe stream names from the pbtxt. A finite input can
contain one packet or a batch.

| Input | Output | API |
| --- | --- | --- |
| Finite | Collected | `node.run_once(batch).await?` |
| Finite | Streaming | `node.stream_once(batch).await?` and `recv().await` |
| Streaming | Collected | `node.open_session().await?.split()`, then `send()` and `collect()` |
| Streaming | Streaming | `node.open_session().await?`, then `send()` and `recv()` |

```rust
use data_mediapipe::{SessionEvent, TimedPacket};

let mut session = node.open_session().await?;
let input = session.input().clone();
input.send("in", &TimedPacket {
    timestamp: 1000,
    value: serde_json::json!("first packet"),
}).await?;

// With the example graph, output is available before the input closes.
assert!(matches!(session.recv().await, Some(SessionEvent::Packet { .. })));
input.finish_inputs()?;
while let Some(event) = session.recv().await {
    println!("{event:?}");
}
```

`close_input(port)` closes one port, and `finish_inputs()` closes all graph
inputs and drains remaining output. Use `advance_bound(port, next_timestamp)`
when a sparse port has no data before a known timestamp. Ports without host
bindings are closed as empty at startup. Native source calculators follow
their own lifecycle. Use `cancel()` to stop a live graph.

`send()` waits for capacity and `try_send()` can return `SendStatus::Full`.
Continue draining output while producing input to let the graph advance under
backpressure. A terminal event is `Completed`, `Cancelled`, or `Failed`.
Dropping the receiver cancels an active session. `SessionLimits` sets the
input throttling threshold, output buffer capacity, packet size limit, and
collected output limits. Internal graph queues follow MediaPipe's scheduler.

## Android camera sample

The [Android sample](../data-android-sample/README.md) starts a live MediaPipe
session from a Data Graph node. It uses CameraX and renders annotated frames
to a `SurfaceView`.

The [vision graphs](native/data_mediapipe/vision/README.md) provide native
MediaPipe presets for full-frame and SAHI detection, BoT-SORT, and BoxTracker.

## Offline speech nodes

`speech::SttNode` and `speech::TtsNode` use the same session methods. The
[Android speech sample](examples/speech/README.md) demonstrates SenseVoiceSmall
transcription with emotion and Kokoro playback through AudioTrack.

## Tests

```sh
cargo test --locked
DATA_MEDIAPIPE_RUNNER="$runner" cargo test --locked --test native -- --ignored
```

The legacy command-line runner follows the graph lifecycle in
[MediaPipe's C++ Hello World](https://github.com/google-ai-edge/mediapipe/blob/d82af658d4f449242a74972bf8e968e8162570ba/mediapipe/examples/desktop/hello_world/hello_world.cc).
It is licensed under Apache-2.0 with the MediaPipe copyright retained.
