//! Speech nodes built on the same batch and live MediaPipe session API.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use data_graph::{Node, NodeContext, NodeOutput, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    MediaPipeInput, MediaPipeNode, MediaPipeOutput, MediaPipeSession, PacketType, SessionLimits,
    SessionPacket, TimedPacket, node_error,
};

mod audio_file;
pub use audio_file::AudioFile;
#[cfg(feature = "audio-providers")]
mod provider;
#[cfg(feature = "audio-providers")]
pub use provider::SttProviderInput;

const STT: &str = include_str!("../native/data_mediapipe/speech/stt.pbtxt");
const TTS: &str = include_str!("../native/data_mediapipe/speech/tts.pbtxt");
const PCM_HEADER_LEN: usize = 12;
const ASR_BATCH_SAMPLES: usize = 16_000;

/// Mono signed PCM16. The start position counts samples from the session's
/// audio origin. Each block owns its samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pcm16 {
    pub sample_rate_hz: u32,
    pub start_sample: u64,
    pub samples: Vec<i16>,
}

impl Pcm16 {
    pub fn to_packet(&self) -> std::result::Result<TimedPacket, String> {
        let (timestamp, bytes) = encode_pcm(self.sample_rate_hz, self.start_sample, &self.samples)?;
        Ok(TimedPacket {
            timestamp,
            value: Value::String(STANDARD.encode(bytes)),
        })
    }

    /// Send PCM using the session's native byte transport.
    pub async fn send(&self, input: &MediaPipeInput, stream: &str) -> Result<()> {
        input
            .send_pcm(
                stream,
                self.sample_rate_hz,
                self.start_sample,
                &self.samples,
            )
            .await
    }

    pub fn from_packet(packet: TimedPacket) -> std::result::Result<Self, String> {
        let encoded = packet.value.as_str().ok_or("invalid PCM packet")?;
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|error| error.to_string())?;
        Self::from_bytes(&bytes)
    }

    pub fn from_session_packet(
        packet: SessionPacket<impl AsRef<[u8]>>,
    ) -> std::result::Result<Self, String> {
        match packet {
            SessionPacket::Bytes { bytes, .. } => Self::from_bytes(bytes.as_ref()),
            SessionPacket::Value(packet) => Self::from_packet(packet),
        }
    }

    fn from_bytes(bytes: &[u8]) -> std::result::Result<Self, String> {
        let view = Pcm16View::from_bytes(bytes)?;
        let samples = view
            .samples_le
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
            .collect();
        Ok(Self {
            sample_rate_hz: view.sample_rate_hz,
            start_sample: view.start_sample,
            samples,
        })
    }

    /// Send samples already stored as little-endian PCM16 without building an
    /// intermediate PCM envelope in the caller.
    pub async fn send_le_bytes(
        input: &MediaPipeInput,
        stream: &str,
        rate: u32,
        start: u64,
        samples_le: &[u8],
    ) -> Result<()> {
        if !samples_le.len().is_multiple_of(2) {
            return Err(input.error("PCM samples must be an even byte count"));
        }
        let timestamp =
            pcm_timestamp(rate, start, samples_le.len() / 2).map_err(|error| input.error(error))?;
        let mut header = [0; PCM_HEADER_LEN];
        header[..4].copy_from_slice(&rate.to_le_bytes());
        header[4..].copy_from_slice(&start.to_le_bytes());
        input
            .send_bytes_parts(stream, timestamp, &header, samples_le)
            .await
    }
}

/// A borrowed view of the binary PCM payload.
pub struct Pcm16View<'a> {
    pub sample_rate_hz: u32,
    pub start_sample: u64,
    pub samples_le: &'a [u8],
}

impl<'a> Pcm16View<'a> {
    pub fn from_bytes(bytes: &'a [u8]) -> std::result::Result<Self, String> {
        if bytes.len() <= PCM_HEADER_LEN || !bytes.len().is_multiple_of(2) {
            return Err("invalid PCM payload length".into());
        }
        let sample_rate_hz = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if sample_rate_hz == 0 {
            return Err("invalid PCM sample rate".into());
        }
        Ok(Self {
            sample_rate_hz,
            start_sample: u64::from_le_bytes(bytes[4..PCM_HEADER_LEN].try_into().unwrap()),
            samples_le: &bytes[PCM_HEADER_LEN..],
        })
    }
}

/// Release cached idle speech models while active graphs keep their handles.
pub fn trim_model_cache(library: &Path) -> std::result::Result<(), String> {
    crate::native::trim_speech_models(library)
}

fn pcm_timestamp(rate: u32, start: u64, sample_count: usize) -> std::result::Result<i64, String> {
    if rate == 0 || sample_count == 0 {
        return Err("a PCM packet requires a sample rate and samples".into());
    }
    let timestamp = u128::from(start) * 1_000_000 / u128::from(rate);
    i64::try_from(timestamp).map_err(|_| "PCM timestamp exceeds i64".into())
}

fn encode_pcm(
    rate: u32,
    start: u64,
    samples: &[i16],
) -> std::result::Result<(i64, Vec<u8>), String> {
    let timestamp = pcm_timestamp(rate, start, samples.len())?;
    let mut bytes = Vec::with_capacity(PCM_HEADER_LEN + samples.len() * 2);
    bytes.extend_from_slice(&rate.to_le_bytes());
    bytes.extend_from_slice(&start.to_le_bytes());
    bytes.extend(samples.iter().flat_map(|sample| sample.to_le_bytes()));
    Ok((timestamp, bytes))
}

impl MediaPipeInput {
    async fn send_pcm(&self, stream: &str, rate: u32, start: u64, samples: &[i16]) -> Result<()> {
        #[cfg(target_endian = "little")]
        {
            // SAFETY: i16 PCM is contiguous with no padding, and the byte view
            // cannot outlive the borrowed sample slice.
            let samples_le = unsafe {
                std::slice::from_raw_parts(samples.as_ptr().cast(), std::mem::size_of_val(samples))
            };
            Pcm16::send_le_bytes(self, stream, rate, start, samples_le).await
        }
        #[cfg(target_endian = "big")]
        {
            let (timestamp, bytes) =
                encode_pcm(rate, start, samples).map_err(|error| self.error(error))?;
            self.send_bytes(stream, timestamp, &bytes).await
        }
    }
}

/// Model metadata is optional so a replacement recognizer can expose just
/// the fields it actually predicts.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Transcript {
    #[serde(default)]
    pub text: String,
    pub is_final: bool,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub emotion: Option<String>,
    #[serde(default)]
    pub audio_event: Option<String>,
    #[serde(default)]
    pub start_seconds: f64,
    #[serde(default)]
    pub end_seconds: f64,
    /// Provider details such as word timings, speaker labels, or confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl Transcript {
    pub fn from_packet(packet: TimedPacket) -> std::result::Result<Self, serde_json::Error> {
        serde_json::from_value(packet.value)
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SenseVoiceModel {
    pub model: PathBuf,
    pub tokens: PathBuf,
    /// Use Silero to segment continuous PCM. Without it, each input packet
    /// is decoded as a complete utterance.
    pub vad_model: Option<PathBuf>,
    pub language: Option<String>,
    pub threads: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KokoroModel {
    pub model: PathBuf,
    pub voices: PathBuf,
    pub tokens: PathBuf,
    pub data_dir: PathBuf,
    pub lexicons: Vec<PathBuf>,
    pub rule_fsts: Vec<PathBuf>,
    pub speaker_id: i32,
    pub speed: f32,
    pub threads: u32,
}

/// Matcha acoustic and vocoder resources for an offline TTS graph.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchaModel {
    pub model: PathBuf,
    pub vocoder: PathBuf,
    pub tokens: PathBuf,
    pub lexicons: Vec<PathBuf>,
    pub rule_fsts: Vec<PathBuf>,
    pub speaker_id: i32,
    pub speed: f32,
    pub threads: u32,
}

enum SpeechBackend {
    MediaPipe(MediaPipeNode),
    #[cfg(feature = "audio-providers")]
    Provider {
        name: String,
        model: Box<provider::Provider>,
        limits: SessionLimits,
        input: (&'static str, PacketType),
    },
}

impl SpeechBackend {
    fn name(&self) -> &str {
        match self {
            Self::MediaPipe(graph) => graph.name(),
            #[cfg(feature = "audio-providers")]
            Self::Provider { name, .. } => name,
        }
    }

    fn error(&self, message: impl Into<String>) -> data_graph::GraphError {
        node_error(self.name(), message)
    }

    fn limits(&self) -> SessionLimits {
        match self {
            Self::MediaPipe(graph) => graph.limits,
            #[cfg(feature = "audio-providers")]
            Self::Provider { limits, .. } => *limits,
        }
    }

    fn with_session_limits(self, limits: SessionLimits) -> Self {
        match self {
            Self::MediaPipe(graph) => Self::MediaPipe(graph.with_session_limits(limits)),
            #[cfg(feature = "audio-providers")]
            Self::Provider {
                name, model, input, ..
            } => Self::Provider {
                name,
                model,
                input,
                limits,
            },
        }
    }

    fn with_input_progress_notifications(self) -> Self {
        match self {
            Self::MediaPipe(graph) => Self::MediaPipe(graph.with_input_progress_notifications()),
            #[cfg(feature = "audio-providers")]
            graph => graph,
        }
    }

    async fn open_session(&self, _batch: bool) -> Result<MediaPipeSession> {
        match self {
            Self::MediaPipe(graph) => graph.open_session().await,
            #[cfg(feature = "audio-providers")]
            Self::Provider {
                name,
                model,
                limits,
                ..
            } => model.open(name, *limits, _batch),
        }
    }

    async fn stream_once(
        &self,
        inputs: crate::PacketBatch,
        _batch: bool,
    ) -> Result<MediaPipeOutput> {
        match self {
            Self::MediaPipe(graph) => graph.stream_once(inputs).await,
            #[cfg(feature = "audio-providers")]
            Self::Provider {
                name,
                limits,
                input,
                ..
            } => {
                let types = [(input.0.to_owned(), input.1)].into();
                let batch = crate::session::FiniteBatch::prepare(
                    name,
                    &types,
                    inputs,
                    limits.max_packet_bytes,
                )?;
                let (input, output) = self.open_session(_batch).await?.split();
                tokio::spawn(batch.feed(input));
                Ok(output)
            }
        }
    }

    fn state_inputs(&self, ctx: &NodeContext) -> Result<crate::PacketBatch> {
        match self {
            Self::MediaPipe(graph) => graph.state_inputs(ctx),
            #[cfg(feature = "audio-providers")]
            Self::Provider { input, .. } => {
                let channel = input.0;
                let value = ctx
                    .get(channel)
                    .ok_or_else(|| self.error(format!("missing input channel '{channel}'")))?;
                let packets = Vec::<TimedPacket>::deserialize(value).map_err(|e| {
                    self.error(format!("invalid packets on input channel '{channel}': {e}"))
                })?;
                Ok([(channel.to_owned(), packets)].into())
            }
        }
    }

    fn state_outputs(&self, packets: crate::PacketBatch) -> Result<NodeOutput> {
        match self {
            Self::MediaPipe(graph) => graph.state_outputs(packets),
            #[cfg(feature = "audio-providers")]
            Self::Provider { .. } => {
                let mut output = NodeOutput::new();
                for (channel, packets) in packets {
                    let value =
                        serde_json::to_value(packets).map_err(|e| self.error(e.to_string()))?;
                    output.updates.insert(channel, value);
                }
                Ok(output)
            }
        }
    }
}

pub struct SttNode {
    graph: SpeechBackend,
    chunk_batch_audio: bool,
    audio_directory: Option<PathBuf>,
}

impl SttNode {
    pub fn sense_voice(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        model: SenseVoiceModel,
    ) -> Result<Self> {
        let name = name.into();
        let chunk_batch_audio = model.vad_model.is_some();
        let model =
            serde_json::to_value(model).map_err(|error| node_error(&name, error.to_string()))?;
        let mut node = Self::from_model_graph(name, library, STT, model);
        node.chunk_batch_audio = chunk_batch_audio;
        node.graph = node.graph.with_input_progress_notifications();
        Ok(node)
    }

    /// Replace the backend with any graph exposing the same ports and
    /// transcript schema. Model settings are pinned to the run's side packet.
    pub fn from_model_graph(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        graph: impl Into<String>,
        model: Value,
    ) -> Self {
        Self {
            graph: SpeechBackend::MediaPipe(
                MediaPipeNode::from_pbtxt(name, library, graph)
                    .side_packet("model", PacketType::Json, model)
                    .input("audio", "audio", PacketType::Bytes)
                    .output("transcript", "transcript", PacketType::Json),
            ),
            chunk_batch_audio: false,
            audio_directory: None,
        }
    }

    /// Construct a node backed by any Data Audio speech recognizer.
    #[cfg(feature = "audio-providers")]
    pub fn from_provider(
        name: impl Into<String>,
        model: std::sync::Arc<dyn data_audio::SttProvider>,
        options: data_audio::SttOptions,
        input: SttProviderInput,
    ) -> Self {
        Self {
            graph: SpeechBackend::Provider {
                name: name.into(),
                model: Box::new(provider::Provider::Stt {
                    model,
                    options,
                    input,
                }),
                limits: SessionLimits::default(),
                input: ("audio", PacketType::Bytes),
            },
            chunk_batch_audio: true,
            audio_directory: None,
        }
    }

    /// Accept a host-owned PCM file descriptor on the audio state channel.
    /// Inline packets remain valid for existing state workflows.
    pub fn with_audio_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.audio_directory = Some(directory.into());
        self
    }

    pub fn with_session_limits(mut self, limits: SessionLimits) -> Self {
        self.graph = self.graph.with_session_limits(limits);
        self
    }

    pub async fn open_session(&self) -> Result<MediaPipeSession> {
        self.graph.open_session(false).await
    }

    pub async fn stream_once(&self, audio: &[Pcm16]) -> Result<MediaPipeOutput> {
        self.stream_recording(audio, false).await
    }

    async fn stream_recording(&self, audio: &[Pcm16], batch: bool) -> Result<MediaPipeOutput> {
        let mut last = None;
        for block in audio {
            let timestamp = pcm_timestamp(
                block.sample_rate_hz,
                block.start_sample,
                block.samples.len(),
            )
            .map_err(|error| self.graph.error(error))?;
            if last.is_some_and(|previous| previous >= timestamp) {
                return Err(self
                    .graph
                    .error("audio requires strictly increasing MediaPipe timestamps"));
            }
            last = Some(timestamp);
        }
        self.stream_blocks_for(audio.to_vec().into_iter(), batch)
            .await
    }

    pub async fn run_once(&self, audio: &[Pcm16]) -> Result<Vec<Transcript>> {
        self.transcripts(self.stream_recording(audio, true).await?)
            .await
    }

    /// Feed owned blocks as the graph has capacity. The iterator should yield
    /// promptly. For blocking readers, drive a live session from a worker.
    pub async fn stream_blocks<I>(&self, audio: I) -> Result<MediaPipeOutput>
    where
        I: IntoIterator<Item = Pcm16>,
        I::IntoIter: Send + 'static,
    {
        self.stream_blocks_for(audio.into_iter(), false).await
    }

    async fn stream_blocks_for(
        &self,
        audio: impl Iterator<Item = Pcm16> + Send + 'static,
        batch: bool,
    ) -> Result<MediaPipeOutput> {
        let (input, output) = self.graph.open_session(batch).await?.split();
        let chunk_batch_audio = self.chunk_batch_audio;
        let max_packet_bytes = self.graph.limits().max_packet_bytes;
        tokio::spawn(async move {
            let feed = async {
                for block in audio {
                    if chunk_batch_audio && !block.samples.is_empty() {
                        let max_samples = max_packet_bytes.saturating_sub(PCM_HEADER_LEN) / 2;
                        let chunk_size = max_samples.clamp(1, ASR_BATCH_SAMPLES);
                        let mut start = block.start_sample;
                        for samples in block.samples.chunks(chunk_size) {
                            input
                                .send_pcm("audio", block.sample_rate_hz, start, samples)
                                .await?;
                            start = start
                                .checked_add(samples.len() as u64)
                                .ok_or_else(|| input.error("PCM sample position exceeds u64"))?;
                        }
                    } else {
                        block.send(&input, "audio").await?;
                    }
                }
                input.finish_inputs()
            };
            if let Err(error) = feed.await {
                input.fail(&error);
            }
        });
        Ok(output)
    }

    pub async fn run_blocks<I>(&self, audio: I) -> Result<Vec<Transcript>>
    where
        I: IntoIterator<Item = Pcm16>,
        I::IntoIter: Send + 'static,
    {
        self.transcripts(self.stream_blocks(audio).await?).await
    }

    async fn transcripts(&self, output: MediaPipeOutput) -> Result<Vec<Transcript>> {
        let mut batch = output.collect().await?;
        batch
            .remove("transcript")
            .unwrap_or_default()
            .into_iter()
            .map(Transcript::from_packet)
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| self.graph.error(error.to_string()))
    }
}

pub struct TtsNode {
    graph: SpeechBackend,
    audio_directory: Option<PathBuf>,
}

impl TtsNode {
    pub fn kokoro(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        model: KokoroModel,
    ) -> Result<Self> {
        Self::sherpa(name, library, model)
    }

    pub fn matcha(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        model: MatchaModel,
    ) -> Result<Self> {
        Self::sherpa(name, library, model)
    }

    fn sherpa(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        model: impl Serialize,
    ) -> Result<Self> {
        let name = name.into();
        let model =
            serde_json::to_value(model).map_err(|error| node_error(&name, error.to_string()))?;
        let mut node = Self::from_model_graph(name, library, TTS, model);
        node.graph = node.graph.with_input_progress_notifications();
        Ok(node)
    }

    /// Replace only the synthesizer graph and model parameters. The PCM
    /// packet contract and the host playback code are shared.
    pub fn from_model_graph(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        graph: impl Into<String>,
        model: Value,
    ) -> Self {
        Self {
            graph: SpeechBackend::MediaPipe(
                MediaPipeNode::from_pbtxt(name, library, graph)
                    .side_packet("model", PacketType::Json, model)
                    .input("text", "text", PacketType::Text)
                    .output("audio", "audio", PacketType::Bytes),
            ),
            audio_directory: None,
        }
    }

    /// Construct a node backed by any Data Audio speech synthesizer.
    #[cfg(feature = "audio-providers")]
    pub fn from_provider(
        name: impl Into<String>,
        model: std::sync::Arc<dyn data_audio::TtsProvider>,
        request: data_audio::TtsRequest,
    ) -> Self {
        Self {
            graph: SpeechBackend::Provider {
                name: name.into(),
                model: Box::new(provider::Provider::Tts { model, request }),
                limits: SessionLimits::default(),
                input: ("text", PacketType::Text),
            },
            audio_directory: None,
        }
    }

    /// Write audio directly to a host directory for Data Graph invocations.
    /// The audio state channel receives a PCM file descriptor or null.
    pub fn with_audio_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.audio_directory = Some(directory.into());
        self
    }

    pub fn with_session_limits(mut self, limits: SessionLimits) -> Self {
        self.graph = self.graph.with_session_limits(limits);
        self
    }

    pub async fn open_session(&self) -> Result<MediaPipeSession> {
        self.graph.open_session(false).await
    }

    /// Each input packet commits one phrase. Use successive timestamps for
    /// separate phrases and send the final text tail before finishing input.
    pub async fn stream_once(&self, phrases: Vec<TimedPacket>) -> Result<MediaPipeOutput> {
        self.graph
            .stream_once([("text".into(), phrases)].into(), false)
            .await
    }

    pub async fn run_once(&self, phrases: Vec<TimedPacket>) -> Result<Vec<Pcm16>> {
        let mut batch = self
            .graph
            .stream_once([("text".into(), phrases)].into(), true)
            .await?
            .collect_raw()
            .await?;
        batch
            .remove("audio")
            .unwrap_or_default()
            .into_iter()
            .map(Pcm16::from_session_packet)
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| self.graph.error(error))
    }
}

#[async_trait]
impl Node for SttNode {
    fn name(&self) -> &str {
        self.graph.name()
    }

    fn description(&self) -> &str {
        "Transcribe speech using the configured model"
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        if let (Some(directory), Some(value)) = (&self.audio_directory, ctx.get("audio"))
            && value.is_object()
        {
            let file = AudioFile::deserialize(value)
                .map_err(|error| self.graph.error(error.to_string()))?;
            let (input, output) = self.graph.open_session(true).await?.split();
            let (_, packets) = tokio::try_join!(
                file.send(
                    self.graph.name(),
                    self.graph.limits(),
                    &input,
                    directory,
                    self.chunk_batch_audio
                ),
                output.collect()
            )?;
            return self.graph.state_outputs(packets);
        }
        let mut inputs = self.graph.state_inputs(ctx)?;
        if !self.chunk_batch_audio {
            return self.graph.state_outputs(
                self.graph
                    .stream_once(inputs, true)
                    .await?
                    .collect()
                    .await?,
            );
        }
        let audio = inputs
            .remove("audio")
            .unwrap_or_default()
            .into_iter()
            .map(|packet| {
                let timestamp = packet.timestamp;
                let pcm = Pcm16::from_packet(packet).map_err(|error| self.graph.error(error))?;
                let expected =
                    pcm_timestamp(pcm.sample_rate_hz, pcm.start_sample, pcm.samples.len())
                        .map_err(|error| self.graph.error(error))?;
                if timestamp != expected {
                    return Err(self
                        .graph
                        .error("PCM timestamp does not match its sample position"));
                }
                Ok(pcm)
            })
            .collect::<Result<Vec<_>>>()?;
        let output = self
            .stream_blocks_for(audio.into_iter(), true)
            .await?
            .collect()
            .await?;
        self.graph.state_outputs(output)
    }
}

#[async_trait]
impl Node for TtsNode {
    fn name(&self) -> &str {
        self.graph.name()
    }

    fn description(&self) -> &str {
        "Synthesize speech using the configured model"
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        let inputs = self.graph.state_inputs(ctx)?;
        let output = self
            .graph
            .stream_once(inputs, self.audio_directory.is_none())
            .await?;
        if let Some(directory) = &self.audio_directory {
            let audio = audio_file::write(self.graph.name(), output, directory).await?;
            let mut output = NodeOutput::new();
            let value =
                serde_json::to_value(audio).map_err(|error| self.graph.error(error.to_string()))?;
            output.updates.insert("audio".to_owned(), value);
            return Ok(output);
        }
        self.graph.state_outputs(output.collect().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcm_packet_retains_samples_and_position() {
        let block = Pcm16 {
            sample_rate_hz: 16_000,
            start_sample: 1600,
            samples: vec![i16::MIN, -1, 0, 1, i16::MAX],
        };
        let packet = block.to_packet().unwrap();
        assert_eq!(packet.timestamp, 100_000);
        assert_eq!(Pcm16::from_packet(packet).unwrap(), block);
    }
}
