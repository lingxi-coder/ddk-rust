# Data Audio

Rust audio processing and speech inference for Data Graph. The library provides interchangeable
STT and TTS models, PCM/WAV handling, DSP, desktop capture and playback, and realtime audio
message adapters.

## Upstream

The complete upstream audio package, tests, test fixtures and benchmark were imported from
[ADK-Rust at fa30cd6e](https://github.com/zavora-ai/adk-rust/tree/fa30cd6e3ff788f26bfee27dc318189d9487b2df/adk-audio).
The source layout and Cargo feature names follow that release. [LICENSE](LICENSE) is the
original Apache-2.0 license and retains the upstream copyright.

The Whisper regression tests and benchmark read the original podcast WAV from the local fixtures.
[Upstream WAV](https://github.com/zavora-ai/adk-rust/blob/fa30cd6e3ff788f26bfee27dc318189d9487b2df/docs/podcast/ep2-segments/03-james-semver.wav) · [Test fixtures](tests/fixtures)

- The standalone crate owns the provider traits, models, audio pipelines and device adapters.
- The upstream Muse HTTP and WebSocket ASR clients live in
  [the Muse transport module](src/providers/stt/muse_transport). They expose price and usage to
  the host. The ONNX environment helper comes from the same revision of ADK Core.
- [The optional ADK tool adapter](integrations/adk/Cargo.toml) owns the original tool wrappers
  and their schema and budget tests. Its dependency on ADK Core is pinned independently.
- The upstream voice loop calls STT and TTS with the caller's VAD. Applications can route
  transcripts to their own Agent and submit its text for synthesis.

## Installation

Rust 1.95 and edition 2024.

```toml
[dependencies]
data-audio = { path = "../data-audio" }
```

## Feature flags

| Feature | Enables | Key dependencies |
|---------|---------|------------------|
| `tts` (default) | Cloud TTS providers: ElevenLabs, OpenAI, Gemini, Cartesia | `reqwest`, `base64` |
| `stt` (default) | Cloud STT providers: OpenAI Whisper API, Deepgram, AssemblyAI, Gemini | `reqwest`, `tokio-tungstenite` |
| `muse` | `MuseStt`: Meta Muse file and realtime transcription | `reqwest`, `tokio-tungstenite` |
| `fx` | DSP processors: normalizer, resampler, noise suppressor, compressor, trimmer, pitch shifter | none |
| `mlx` | On-device Whisper STT on Apple Silicon Metal GPU (`MlxSttProvider`) and MLX model loading (`MlxTtsProvider`); needs `cmake` and Xcode's Metal toolchain on Apple Silicon | `tokenizers`, `hf-hub`, `mlx-rs` (Apple Silicon) |
| `onnx` | ONNX Runtime local inference; `ort` downloads the onnxruntime binary at build time | `ort`, `tokenizers`, `hf-hub` |
| `onnx-cuda` | `OnnxExecutionProvider::Cuda` (implies `onnx`); downloads the CUDA build of onnxruntime | `ort` (`cuda`) |
| `onnx-coreml` | `OnnxExecutionProvider::CoreMl` (implies `onnx`); links only on Apple targets | `ort` (`coreml`) |
| `kokoro` | Kokoro-82M ONNX TTS with the espeak-ng phonemizer (implies `onnx`) | `espeak-rs`, `ndarray`; needs a system espeak-ng |
| `chatterbox` | Chatterbox ONNX TTS (implies `onnx`) | |
| `whisper-onnx`, `distil-whisper`, `moonshine` | ONNX STT backends (imply `onnx`) | |
| `qwen3-tts` | Qwen3-TTS on Candle (0.6B and 1.7B) | `qwen_tts`, `candle-core`, `hf-hub` |
| `all-onnx` | `onnx`, `kokoro`, `chatterbox`, `whisper-onnx`, `distil-whisper`, `moonshine`, `qwen3-tts` | |
| `livekit` | `RealtimeBridge` between `adk-realtime` audio and pipelines | `base64` |
| `desktop-audio` | Microphone capture, speaker playback, and VAD turn-taking | `cpal` |
| `music` | Adds `reqwest` for `MusicProvider` implementations | `reqwest` |
| `all` | Every feature except `desktop-audio`, `onnx-cuda`, and `onnx-coreml` | |

## Core types

### AudioFrame and codecs

`AudioFrame` is the PCM16 little-endian buffer used throughout the crate. `encode` and `decode`
convert frames to and from `Pcm16` and `Wav`; `Opus`, `Mp3`, `Flac`, and `Ogg` are defined but not
implemented — check `AudioFormat::supports_encode()` and `supports_decode()`.

```rust
use data_audio::{AudioFormat, AudioFrame, decode, encode, merge_frames};

fn main() -> data_audio::AudioResult<()> {
    // 100 ms of 16 kHz mono silence: 1,600 samples, 3,200 bytes.
    let frame = AudioFrame::new(vec![0u8; 3_200], 16_000, 1);
    assert_eq!(frame.duration_ms, 100);
    assert_eq!(frame.samples().len(), 1_600);

    let silence = AudioFrame::silence(16_000, 1, 500);
    let merged = merge_frames(&[frame, silence]);
    assert_eq!(merged.duration_ms, 600);

    let wav = encode(&merged, AudioFormat::Wav)?;
    let decoded = decode(&wav, AudioFormat::Wav)?;
    assert_eq!(decoded.duration_ms, 600);
    Ok(())
}
```

## Cloud providers

### TTS

Every TTS provider implements `TtsProvider` with `synthesize` and `synthesize_stream`.

| Provider | Default model | Environment variable |
|----------|---------------|----------------------|
| `ElevenLabsTts` | `eleven_multilingual_v2` | `ELEVENLABS_API_KEY` |
| `OpenAiTts` | `tts-1`; `hd()` selects `tts-1-hd` | `OPENAI_API_KEY` |
| `GeminiTts` | `gemini-3.8-flash-tts` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |
| `CartesiaTts` | `sonic-3.5` | `CARTESIA_API_KEY` |

```rust
use data_audio::{OpenAiTts, TtsProvider, TtsRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tts = OpenAiTts::from_env()?;
    let request = TtsRequest {
        text: "Hello from ADK Audio!".into(),
        voice: "alloy".into(),
        speed: 1.0,
        ..Default::default()
    };
    let frame = tts.synthesize(&request).await?;
    println!("generated {} ms of audio", frame.duration_ms);
    Ok(())
}
```

`TtsRequest` also takes `language`, `pitch`, `emotion` (`Neutral`, `Happy`, `Sad`, `Angry`,
`Whisper`, `Excited`, `Calm`), and `output_format`. Each provider also accepts a `CloudTtsConfig`
with the API key and an optional base URL.

### STT

Every STT provider implements `SttProvider` with `transcribe`. `transcribe_stream` yields typed
`TranscriptEvent`s; a provider without streaming support returns `AudioError::Stt` from it (the
trait's default) rather than an empty stream, and dropping a returned stream stops the provider's
work for it.

| Event | Meaning |
|-------|---------|
| `Started { session_id }` | The provider accepted the session |
| `SpeechStarted { turn_id, offset_ms }` | Speech began |
| `Partial { turn_id, text }` | The current hypothesis for the turn, in full; replace, do not append |
| `Final { turn_id, transcript }` | Text the provider will not revise |
| `SpeechEnded { turn_id, offset_ms }` | Speech stopped |
| `Speaker { label, offset_ms }` | The speaker changed (diarization) |
| `Progress { processed_ms }` | Audio processed so far |
| `Usage { audio_ms }` | The audio the session is billed for |

| Provider | Default model | `transcribe_stream` | Environment variable |
|----------|---------------|---------------------|----------------------|
| `WhisperApiStt` | `whisper-1` | `AudioError::Stt` (not yet implemented) | `OPENAI_API_KEY` |
| `DeepgramStt` | `nova-3`, with diarization | WebSocket streaming: `Partial` for interim results, `Final` per finalized segment, `SpeechStarted`/`SpeechEnded` from voice activity, `Usage` from the closing metadata; dropping the stream closes the socket | `DEEPGRAM_API_KEY` |
| `AssemblyAiStt` | asynchronous jobs | `AudioError::Stt` (not yet implemented) | `ASSEMBLYAI_API_KEY` |
| `MuseStt` (`muse`) | `muse-voice-transcribe-1.0` | Realtime WebSocket: `Partial` per cumulative transcript, one `Final` per turn, `SpeechStarted`/`SpeechEnded`, `Speaker` with diarization, `Progress`, `Usage`; the 60-minute session limit ends the stream with `model.muse.session_limit` | `META_API_KEY` or `MODEL_API_KEY` |
| `GeminiStt` | `gemini-3.8-flash` | `AudioError::Stt`; use the Gemini Live API through `adk-realtime` for live audio | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |

```rust
use data_audio::{AudioFrame, SttOptions, SttProvider, WhisperApiStt};

async fn transcribe(audio: &AudioFrame) -> data_audio::AudioResult<String> {
    let stt = WhisperApiStt::from_env()?;
    let options = SttOptions::default().with_language("en").with_word_timestamps(true);
    let transcript = stt.transcribe(audio, &options).await?;
    Ok(transcript.text)
}
```

```rust
use std::pin::Pin;

use data_audio::{AudioFrame, DeepgramStt, SttOptions, SttProvider, TranscriptEvent};
use futures::{Stream, StreamExt};

async fn live(audio: Pin<Box<dyn Stream<Item = AudioFrame> + Send>>) -> data_audio::AudioResult<()> {
    let stt = DeepgramStt::from_env()?;
    let mut events = stt.transcribe_stream(audio, &SttOptions::default()).await?;
    while let Some(event) = events.next().await {
        match event? {
            TranscriptEvent::Partial { text, .. } => tracing::debug!(partial = %text),
            TranscriptEvent::Final { transcript, .. } => tracing::info!(text = %transcript.text),
            _ => {}
        }
    }
    Ok(())
}
```

A `Transcript` carries `text`, per-`Word` timestamps and confidence, `Speaker` diarization, overall
`confidence`, and `language_detected`.

## Local inference

Models download from Hugging Face Hub into `LocalModelRegistry`'s cache
(`<cache dir>/data-audio/models` by default; `LocalModelRegistry::new(dir)` sets another).

### ONNX TTS

Needs the `onnx` feature.

```rust,ignore
use data_audio::{OnnxTtsProvider, TtsProvider};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tts = OnnxTtsProvider::default_kokoro().await?;
    println!("{} voices", tts.voice_catalog().len());
    Ok(())
}
```

`OnnxTtsProvider::new(OnnxModelConfig, &registry)` loads another model. The provider is generic
over a `Preprocessor`: `TokenizerPreprocessor` uses a Hugging Face `tokenizer.json`, and
`KokoroPreprocessor` (`kokoro` feature) runs the espeak-ng phonemizer. Execution providers are
`OnnxExecutionProvider::Cpu`, `Cuda`, `CoreMl`, and `DirectMl`; `auto_detect()` picks `CoreMl` on
macOS and `Cpu` elsewhere. `Cuda` needs the `onnx-cuda` feature and `CoreMl` needs `onnx-coreml`.
A provider whose feature is off, and `DirectMl`, logs a warning and the session runs on the CPU.

### ONNX STT

| Backend | Feature | Sizes |
|---------|---------|-------|
| `SttBackend::Whisper` | `whisper-onnx` | `WhisperModelSize::{Tiny, Base, Small, Medium, LargeV3Turbo}` |
| `SttBackend::DistilWhisper` | `distil-whisper` | `DistilWhisperVariant::{DistilSmallEn, DistilMediumEn, DistilLargeV3}` |
| `SttBackend::Moonshine` | `moonshine` | `MoonshineVariant::{Tiny, Base}` |

The example needs the `whisper-onnx` feature.

```rust,ignore
use data_audio::{LocalModelRegistry, OnnxSttConfig, OnnxSttProvider, SttBackend, WhisperModelSize};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = OnnxSttConfig::builder()
        .stt_backend(SttBackend::Whisper)
        .model_size(WhisperModelSize::Base)
        .language("en")
        .build()?;
    let stt = OnnxSttProvider::new(config, &LocalModelRegistry::default()).await?;
    // `OnnxSttProvider::default_whisper()` loads the default Whisper model.
    let _ = stt;
    Ok(())
}
```

### MLX

On Apple Silicon (`aarch64-apple-darwin`), `MlxSttProvider` runs on-device Whisper speech-to-text on
Metal GPU via `mlx-rs`: greedy decoding in 30-second windows up to `MlxSttConfig::max_duration_secs`
(600 s by default), with automatic mono downmixing and 16 kHz resampling on a dedicated worker
thread so the async runtime never blocks. On other targets, `--features mlx` compiles (load-only)
and `MlxSttProvider::transcribe` returns `AudioError::Stt` stating Apple Silicon is required.

- **Checkpoints:** unquantized safetensors (`weights.safetensors` or `model.safetensors`),
  including the default `mlx-community/whisper-large-v3-turbo` and `mlx-community/whisper-*-fp16`;
  `.npz`-only and quantized (`-4bit`/`-8bit`) checkpoints return `AudioError::Stt`.
- **Tokenizer:** uses `tokenizer.json` in the model directory when present, otherwise downloads
  only `tokenizer.json` from the matching `openai/whisper-*` repository based on `config.json`
  `n_vocab`.
- **Language:** `.en` checkpoints (`n_vocab < 51865`) ignore `SttOptions::language`; multilingual
  checkpoints default to `"en"` when `language` is `None`.
- **Silence:** a 30-second window whose RMS level is below about -80 dBFS is skipped and yields
  no text, so audio that is silent throughout returns an empty transcript.
- **Limits:** audio longer than `max_duration_secs` returns `AudioError::Stt`. The worker
  reserves buffers for at most 600 s of audio up front; a higher limit grows them with the audio
  submitted. A request whose caller drops it stops at the next 30-second window.
- **Streaming and TTS:** `MlxSttProvider::transcribe_stream` returns `AudioError::Stt` (call
  `transcribe` with buffered audio), and `MlxTtsProvider` inference is not implemented
  (`synthesize` returns `AudioError::Tts`).
- **Build requirements on Apple Silicon (`--features mlx` and `--features all`):** `cmake` and
  Xcode's Metal toolchain. The `mlx-sys` build fetches MLX from GitHub, so it needs network
  access, and writes `mlx.metallib` (about 175 MB) under `~/.mlx/lib/`.

The example needs the `mlx` feature (and Apple Silicon to run inference).

```rust,ignore
use data_audio::{AudioFormat, MlxSttProvider, SttOptions, SttProvider, decode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stt = MlxSttProvider::default_whisper().await?;
    let audio = decode(&std::fs::read("note.wav")?, AudioFormat::Wav)?;
    let transcript = stt.transcribe(&audio, &SttOptions::default()).await?;
    println!("{}", transcript.text);
    Ok(())
}
```

### Qwen3-TTS

Candle-based TTS for 10 languages with predefined speakers. On macOS it runs on Metal when the
build's `candle-core` has Metal support, and on the CPU otherwise; elsewhere on the CPU. Needs the
`qwen3-tts` feature.

```rust,ignore
use data_audio::{Qwen3TtsNativeProvider, Qwen3TtsVariant, TtsProvider, TtsRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tts = Qwen3TtsNativeProvider::new(Qwen3TtsVariant::Small).await?; // 0.6B
    let request = TtsRequest {
        text: "Hello!".into(),
        voice: "vivian".into(), // or "lang:zh", or "vivian:zh"
        ..Default::default()
    };
    let frame = tts.synthesize(&request).await?;
    println!("{} ms", frame.duration_ms);
    Ok(())
}
```

Variants: `Small` (0.6B) and `Large` (1.7B). Speakers: `vivian`, `serena`, `dylan`, `eric`,
`ryan`, `aiden` (English), `uncle_fu` (Chinese), `ono_anna` (Japanese), `sohee` (Korean).

### Chatterbox

`ChatterboxTtsProvider::load(ChatterboxConfig::default())` loads
`onnx-community/chatterbox-ONNX`; `ChatterboxVariant` selects `Fp32`, `Fp16`, `Q4`, or `Q4F16`.

## DSP processors

Behind the `fx` feature; each implements `AudioProcessor`.

| Processor | Description |
|-----------|-------------|
| `LoudnessNormalizer` | EBU R128 loudness normalization, -23 LUFS by default (`with_target`) |
| `Resampler` | Sample rate conversion |
| `NoiseSuppressor` | Noise reduction below a sample threshold |
| `DynamicRangeCompressor` | Dynamic range compression |
| `SilenceTrimmer` | Leading and trailing silence removal |
| `PitchShifter` | Pitch adjustment by a factor |

`FxChain` runs processors in series:

```rust
use data_audio::{AudioFrame, AudioProcessor, FxChain, LoudnessNormalizer, Resampler};

#[tokio::main]
async fn main() -> data_audio::AudioResult<()> {
    let chain = FxChain::new().push(LoudnessNormalizer::with_target(-16.0)).push(Resampler::new(24_000));
    let output = chain.process(&AudioFrame::silence(16_000, 1, 200)).await?;
    assert_eq!(output.sample_rate, 24_000);
    Ok(())
}
```

## Mixer

```rust
use data_audio::{AudioFrame, Mixer};

fn main() -> data_audio::AudioResult<()> {
    let mut mixer = Mixer::new(24_000);
    mixer.add_track("narration", 1.0);
    mixer.add_track("music", 0.3);
    mixer.push_frame("narration", AudioFrame::silence(24_000, 1, 100));
    mixer.push_frame("music", AudioFrame::silence(24_000, 1, 100));
    let mixed = mixer.mix()?;
    println!("{} ms", mixed.duration_ms);
    Ok(())
}
```

## Pipelines

`AudioPipelineBuilder` composes providers and audio processors. Each `build_*` method returns
a `PipelineHandle` with `input_tx` and `output_rx` channels, shared `metrics`, and `shutdown()`.

| Builder method | Flow | Required components |
|----------------|------|---------------------|
| `build_tts()` | Text → TTS → audio | `tts` |
| `build_stt()` | Audio → STT → transcript | `stt` |
| `build_voice_loop()` | Audio → VAD → STT → TTS → audio | `tts`, `stt`, `vad` |
| `build_transform()` | Audio → `FxChain` → audio | `pre_fx` (optional) |
| `build_music()` | Text → music provider → audio | `music` |

```rust
use std::sync::Arc;

use data_audio::{AudioPipelineBuilder, OpenAiTts, PipelineInput, PipelineOutput};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut handle = AudioPipelineBuilder::new()
        .tts(Arc::new(OpenAiTts::from_env()?))
        .buffer_size(64) // channel buffer, 32 by default
        .build_tts()?;

    handle.input_tx.send(PipelineInput::Text("Hello there.".into())).await?;
    if let Some(output) = handle.output_rx.recv().await {
        match output {
            PipelineOutput::Audio(frame) => println!("{} ms of audio", frame.duration_ms),
            PipelineOutput::Transcript(transcript) => println!("{}", transcript.text),
            PipelineOutput::SpeechText(text) => println!("{text}"),
            PipelineOutput::Metrics(metrics) => println!("{metrics:?}"),
        }
    }
    handle.shutdown();
    Ok(())
}
```

`PipelineMetrics` records `tts_latency_ms`, `stt_latency_ms`, `total_audio_ms`,
and `vad_speech_ratio`. `pipeline::presets` has `ivr_pipeline(tts, stt, vad)`,
`podcast_pipeline(tts)`, `transcription_pipeline(stt)`, and `enhance_pipeline()`.

### SentenceChunker

`SentenceChunker` buffers LLM tokens and emits complete sentences at `.`, `!`, `?`, `;`, and
newline boundaries, which shortens the time to the first audio in a voice agent:

```rust
use data_audio::SentenceChunker;

fn main() {
    let mut chunker = SentenceChunker::new();
    assert_eq!(chunker.push("Hello world. How are "), vec!["Hello world."]);
    assert_eq!(chunker.push("you? Fine."), vec!["How are you?", "Fine."]);
    assert_eq!(chunker.flush(), None);
}
```

## Optional ADK integration

The adapter package exposes these ADK tools.

| Tool | Description | Arguments |
|------|-------------|-----------|
| `SpeakTool` | Synthesize text to speech | `{text, voice?, emotion?}` |
| `TranscribeTool` | Transcribe audio to text | `{audio_data (base64), sample_rate?, language?}` |
| `ApplyFxTool` | Apply a named FX chain | `{audio_data (base64), chain, sample_rate?}` |
| `GenerateMusicTool` | Generate music from a prompt | `{prompt, duration_secs, genre?}` |

```rust
use std::sync::Arc;

use data_audio::{OpenAiTts, WhisperApiStt};
use data_audio_adk::{SpeakTool, TranscribeTool};
use adk_core::Tool;

fn main() -> data_audio::AudioResult<()> {
    let speak = SpeakTool::new(Arc::new(OpenAiTts::from_env()?), "alloy");
    let transcribe = TranscribeTool::new(Arc::new(WhisperApiStt::from_env()?));
    println!("{} and {}", speak.name(), transcribe.name());
    Ok(())
}
```

### Metering

`SttProvider::billing` and `TtsProvider::billing` name the vendor and model a cloud provider's
calls are billed under; local models return `None`. `TranscribeTool` and `SpeakTool` meter each
billed call against the run the tool call belongs to, in `audioMillis` and `characters`, through
`adk_core::meter_usage`. The host can use AudioBilling to apply its own budget and rate. Cloud prices may be unknown.

## VAD and music

`VadProcessor` (`is_speech`, `segment`) and `MusicProvider` are traits; the crate ships no
implementation of either, so the voice agent pipeline and `GenerateMusicTool` take one from the
application.

## Desktop audio

Behind `desktop-audio`: `AudioCapture` records from an input device, `AudioPlayback` plays frames
on an output device, and `VadTurnManager` turns a `VadProcessor`'s decisions into
`VoiceActivityEvent`s. `AudioCapture::list_input_devices()` and
`AudioPlayback::list_output_devices()` enumerate devices. On Linux the build needs ALSA headers
(`libasound2-dev`).

## Realtime bridge

Behind `livekit`, `RealtimeBridge` converts between `adk-realtime` base64 PCM16 audio streams and
pipeline inputs and outputs:

```rust,ignore
use std::pin::Pin;

use data_audio::{AudioResult, PipelineInput, PipelineOutput, RealtimeBridge};
use futures::Stream;

fn bridge(
    audio_deltas: Pin<Box<dyn Stream<Item = String> + Send>>,
    pipeline_output: Pin<Box<dyn Stream<Item = PipelineOutput> + Send>>,
) -> (
    Pin<Box<dyn Stream<Item = AudioResult<PipelineInput>> + Send>>,
    Pin<Box<dyn Stream<Item = String> + Send>>,
) {
    let bridge = RealtimeBridge::new(24_000, 1); // 24 kHz mono
    (bridge.from_realtime(audio_deltas), bridge.to_realtime(pipeline_output))
}
```

## Errors

Operations return `AudioResult<T>`, an alias for `Result<T, AudioError>`:

| Variant | Description |
|---------|-------------|
| `Tts { provider, message }` | TTS provider error |
| `Stt { provider, message }` | STT provider error |
| `Music(String)` | Music generation error |
| `Fx(String)` | Audio processing error |
| `PipelineClosed(String)` | Pipeline misconfigured or shut down |
| `Vad(String)` | Voice activity detection error |
| `Codec(String)` | Encode or decode error |
| `ModelDownload { model_id, message }` | Model download or registry error |
| `Io(std::io::Error)` | I/O error |
| `Network(reqwest::Error)` | HTTP error (`tts`, `stt`, or `music`) |
| `Device(String)` | Audio device error (`desktop-audio`) |

## Data Graph nodes

Enable `data-mediapipe/audio-providers` and supply a Data Audio model to
`SttNode::from_provider` or `TtsNode::from_provider`. The nodes use the same
state channels and session API as the Android MediaPipe speech sample. See
[the speech sample](../data-mediapipe/examples/speech/README.md#rust-audio-providers).

## Development

```sh
cargo test --locked
cargo test --locked --features muse,fx,livekit,desktop-audio
cargo test --manifest-path integrations/adk/Cargo.toml
```

Select hardware features for the target, such as `onnx-coreml` for macOS or
`onnx-cuda` for a CUDA host. The upstream live model tests remain opt-in and download
the model weights identified in each test.

## License

Apache-2.0
