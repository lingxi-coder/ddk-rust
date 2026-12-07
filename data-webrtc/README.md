# Data WebRTC

`data-webrtc` embeds the existing LingXi WebRTC transport in a Rust 1.95
application. `RtcSession` carries VP8 or H.264 video, Opus audio and ordered binary
DataChannel messages. The host supplies encoded frames, ICE servers and a
Tokio runtime. `VideoDirection` lets a peer send, receive, or do both.

- Create each side with `RtcSession::with_config`. Set `answerer: true` on the
  peer that receives the SDP offer. `SessionConfig::data_only` enables the
  standard `lingxi-agent` DataChannel without media tracks.
- Exchange the strings from `offer()` and `answer()` with your signaling
  service. Each string includes the ICE candidates gathered before publication.
  The offerer calls `apply_answer()`. The answerer publishes its answer before
  calling `wait_ready()`.
- Once ready, send encoded video with `send_video(source, bytes, duration)`,
  Opus with `send_opus(bytes, at)`, or arbitrary data with `send_bytes(bytes)`.
  Use `take_video_packet`, `take_audio_packet` or `receive()` on the other end.
- Set `SessionConfig::video_codec` to `VideoCodec::H264` for Constrained
  Baseline, level 3.1, packetization mode 1. Pass Annex B access units with SPS
  and PPS preceding each IDR. Set `screen_track: false` to send only the camera track.
- Call `close()` to release the peer's sockets and background tasks.

[Data WebRTC Firebase](../data-webrtc-firebase) implements signaling against
an external Firebase project. See [NOTICE.md](NOTICE.md) for transport source
provenance.

```sh
cargo test --manifest-path data-webrtc/Cargo.toml --locked
```
