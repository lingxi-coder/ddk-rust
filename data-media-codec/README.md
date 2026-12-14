# Data Media Codec

`data-media-codec` contains the video bitstream code shared by media pipelines.
Its Android library supplies a Surface encoder and a Surface decoder.

MediaPipe graphs can connect `H264EncodeCalculator` and
`H264DecodeCalculator` directly. Both nodes use the same Annex B picture
type and accept graph timestamps in microseconds. An Android host loads
the MediaPipe JNI library, calls `H264GraphCodec.initialize()`, and shares
its EGL context with the graph. The codec nodes use the same Surface
backends as direct callers. [MediaPipe loopback](../data-mediapipe/native/data_mediapipe/codec/h264_loopback.pbtxt)

The Android nodes submit work on a shared EGL context dedicated to the codec.
Close the graph's input streams and wait for it to finish to drain pending codec output.

| Component | Responsibility |
| --- | --- |
| Android `AvcSurfaceEncoder` | Owns `MediaCodec`, its input surface and the thread that drains compressed output. Output buffers are borrowed for the duration of the callback. A callback can request a keyframe. |
| Android `AvcSurfaceDecoder` | Consumes H.264 access units into the platform decoder's input buffers and renders directly to the provided Surface. The caller supplies SPS/PPS and owns the Surface. |
| Rust `h264::AnnexB` | Accepts H.264 Annex B or four-byte length-prefixed access units. Caches SPS and PPS, prepends them to IDRs, and lets callers wait for a decoder restart point after a gap. |

The MediaPipe Android adapter returns its GPU texture lease after drawing into
the encoder Surface. The decoder publishes a leased OES texture from its output
Surface. The graphics path keeps uncompressed pixels on the GPU. Compressed
bytes still cross the codec, graph and WebRTC queues.

```sh
cargo +1.95.0 test --locked --manifest-path data-media-codec/Cargo.toml
```
