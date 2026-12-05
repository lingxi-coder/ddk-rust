# Offline speech with Data MediaPipe

`SttNode` takes timestamped mono PCM16 at 16 kHz and emits structured
`Transcript` packets. SenseVoiceSmall INT8 runs locally after Silero VAD
closes a segment, including the remaining speech when the input closes.
Transcripts include text, segment times and the model's language, emotion and
audio-event labels when present. SenseVoiceSmall emits segment-final results.
Continuous speech is cut at 15 seconds even when Silero detects no pause.

`TtsNode` accepts committed text phrases and emits mono PCM16 blocks with a
sample rate and sample offset. The graph schedules each normalized Sherpa TTS
batch as a separate inference. Audio can reach the recipient while the rest of
the phrase is still being synthesized. Submit streamed text as it becomes
speakable, and send the final text tail before closing the input.

Both nodes can be registered as Data Graph nodes for finite state-channel
invocations. Their direct `run_once()`, `stream_once()` and `open_session()`
methods use the same MediaPipe session implementation. In a live session,
use `Pcm16::send()` or `Pcm16::send_le_bytes()` and `recv_shared()` for binary
audio. A shared byte packet owns its native storage independently of the
session. Use `Transcript::from_packet()` for transcript packets. For a
long recording, `SttNode::run_blocks()` consumes owned PCM blocks as the graph
has capacity and collects final transcripts. SenseVoice with VAD also chunks
large PCM blocks internally.

For finite Data Graph workflows, set `with_audio_directory()` on each speech
node that exchanges file-backed audio. STT reads an `AudioFile` descriptor
from its audio channel. TTS writes the mono PCM16 LE samples into the same
host-managed directory and returns an `AudioFile` descriptor. The application
owns the lifetime of files referenced by persisted graph state.

## Model configuration

The sample uses [SenseVoiceSmall INT8 and Silero VAD](https://k2-fsa.github.io/sherpa/onnx/sense-voice/pretrained.html)
with [sherpa-onnx v2.0.3](https://github.com/k2-fsa/sherpa-onnx/releases/tag/v2.0.3).
Android defaults to [Matcha zh-en with Vocos](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/matcha-icefall-zh-en.html),
a single-voice Mandarin and English model with 16 kHz PCM. The sample also
supports [Kokoro v1.1 INT8](https://k2-fsa.github.io/sherpa/onnx/tts/pretrained_models/kokoro.html).
The asset preparation script verifies the model bundle hashes. The build uses
pinned Sherpa source with [lazy VAD snapshots](sherpa-vad.patch) and
[speech run integration](sherpa-speech.patch) for hard VAD boundaries,
individual TTS batches, and recoverable model errors. The [Matcha patch](sherpa-matcha.patch)
reuses Sherpa's text and acoustic processing with cancellation for both the
acoustic model and the vocoder. It loads the vocoder alongside the pronunciation
dictionaries and uses the same ONNX session for metadata and inference.

`SenseVoiceModel`, `MatchaModel`, and `KokoroModel` hold separate model configurations.
Each new run pins its configuration in a `model` side packet. The speech
library retains one loaded recognizer, one synthesizer and one idle VAD.
Active runs keep their own audio timeline and VAD state. Cancelled runs request
termination of their current ONNX Runtime call. Switch model bundles by passing their
paths through these options. To switch backend families, use that node's
`from_model_graph()` with a pbtxt and a native session library that registers
the new calculator.

| Node | Input port | Output port |
| --- | --- | --- |
| `SttNode` | `audio` (`Bytes`) | `transcript` (`Json`) |
| `TtsNode` | `text` (`Text`) | `audio` (`Bytes`) |

The `Bytes` contract carries a little-endian `u32` sample rate, a
little-endian `u64` start sample and the PCM16 sample values in order.

## Rust audio providers

Enable `audio-providers` on `data-mediapipe` and the model features you use
on the `data-audio` dependency. Pass the provider instance to the speech node.

```toml
[dependencies]
data-audio = { path = "../data-audio", default-features = false, features = ["stt", "tts"] }
data-mediapipe = { path = "../data-mediapipe", features = ["audio-providers"] }
```

```rust
use std::sync::Arc;
use data_audio::{DeepgramStt, OpenAiTts, SttOptions, TtsRequest};
use data_mediapipe::speech::{SttNode, SttProviderInput, TtsNode};

let stt = SttNode::from_provider(
    "transcribe", Arc::new(DeepgramStt::from_env()?),
    SttOptions::default(), SttProviderInput::Stream,
);
let tts = TtsNode::from_provider(
    "speak", Arc::new(OpenAiTts::from_env()?),
    TtsRequest { voice: "alloy".into(), ..Default::default() },
);
```

`run_once` uses the provider's batch method. `open_session` and `stream_once`
use its streaming method when selected. Use `SttProviderInput::Batch` for a
recognizer that reads a whole recording. The batch STT adapter accepts
contiguous mono PCM16 and caps its recording at `SessionLimits::max_collected_bytes`.
TTS sends a separate synthesis request for each committed phrase. The provider
determines when it can emit results and how quickly it can stop an in-flight
inference. `Transcript` carries model metadata when available. SenseVoice emits
emotion and audio-event labels. Data Audio providers can supply word timings,
speakers, and confidence in `metadata`.

## Android sample

Install JDK 21, Bazelisk, CMake, Ninja, Android Platform and Build Tools 35,
NDK r28, and Python 3 for the provisioning checksum manifest.
Keep this project and `mediapipe` as siblings. The sample targets an arm64
Android device and uses its own package `org.lingxi.datagraph.speech`.

From the `data-mediapipe` directory, run the following with your device's ADB
serial in `device`.

```sh
rustup target add aarch64-linux-android --toolchain 1.95.0
bash examples/speech/prepare-assets.sh android
bash examples/speech/android/build.sh
adb -s "$device" install --no-streaming -r -g target/speech-android/data-graph-speech.apk
bash examples/speech/android/provision.sh "$device"
adb -s "$device" shell am start -n org.lingxi.datagraph.speech/.MainActivity
```

The test APK requests microphone access for live recording. It has no Android
Internet permission. Provisioning checks the model files in app-private
storage. The sample opens both staged models before activating their version.
The build keeps native symbols in `target/speech-android/symbols/`.
Pass `kokoro` after the serial to `provision.sh` to select the Kokoro model.

Use **运行离线验证** for the deterministic fixture, or start the same test
from ADB.

```sh
adb -s "$device" shell am start -W -S -n org.lingxi.datagraph.speech/.MainActivity \
  --ez speech_smoke true
adb -s "$device" logcat -s DataGraphSpeech
```

The test compares SenseVoice batch and streaming results, including emotion,
on the shipped Chinese WAV fixture. It repeats the batch with a silent tail
that takes the input over the single-packet limit. It checks one-shot TTS
PCM and waits for the Android `AudioTrack` playback head to advance before
submitting the second phrase. `SPEECH_SMOKE_PASS` records the played frame count.

The foreground device check records for 65 seconds and pauses graph submission
for 600 ms while recording continues. It requires uninterrupted playback for
a cold Mandarin phrase and a longer warm Mandarin and English phrase, then
repeats playback after cancelling five in-flight sessions.

```sh
adb -s "$device" shell am start -W -S -n org.lingxi.datagraph.speech/.MainActivity \
  --ez speech_perf true --ei capture_seconds 65 --ei capture_stall_ms 600
adb -s "$device" logcat -s DataGraphSpeech
```

`SPEECH_CAPTURE` reports frames read and submitted, ring overruns and hardware
timestamp continuity. `SPEECH_TTS_PERF` records the first advancing playback-head
position, the playback time, the played frames, and `AudioTrack` underruns.
