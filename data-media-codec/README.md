# Data Media Codec

`data-media-codec` contains the video bitstream code shared by media pipelines.
Its Android library supplies a Surface encoder and a Surface decoder.

| Component | Responsibility |
| --- | --- |
| Android `AvcSurfaceEncoder` | Owns `MediaCodec`, its input surface and the thread that drains compressed output. Output buffers are borrowed for the duration of the callback. A callback can request a keyframe. |
| Android `AvcSurfaceDecoder` | Consumes H.264 access units into the platform decoder's input buffers and renders directly to the provided Surface. The caller supplies SPS/PPS and owns the Surface. |
| Rust `h264::AnnexB` | Accepts H.264 Annex B or four-byte length-prefixed access units. Caches SPS and PPS, prepends them to IDRs, and lets callers wait for a decoder restart point after a gap. |

The [MediaPipe adapter](../data-mediapipe/android) owns texture synchronization and
rendering. It returns the texture lease after drawing into the encoder surface.
The [Android WebRTC sample](../data-android-sample/browser/README.md) owns the bounded
send queue, and `data-webrtc` sends the encoded access units as RTP. The receiving
browser decodes the negotiated WebRTC track and renders its `MediaStream` in
the video element.

```sh
cargo +1.95.0 test --locked --manifest-path data-media-codec/Cargo.toml
```
