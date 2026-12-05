use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use data_audio::{AudioFrame, SttOptions, SttProvider, TranscriptEvent, TtsProvider, TtsRequest};
use data_graph::Result;
use futures::{StreamExt, stream};

use super::{PCM_HEADER_LEN, Pcm16View, Transcript, pcm_timestamp};
use crate::session::provider::{Packet, ProviderInput, ProviderOutput, ProviderSession};
use crate::{MediaPipeSession, PacketBytes, PacketType, SessionLimits, SessionPacket, TimedPacket};

/// Selects the STT provider method used by live and finite-stream sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SttProviderInput {
    /// Collect a bounded, contiguous recording, then call `transcribe`.
    Batch,
    /// Send PCM to `transcribe_stream` as it arrives. Result timing is provider-specific.
    Stream,
}

pub(super) enum Provider {
    Stt {
        model: Arc<dyn SttProvider>,
        options: SttOptions,
        input: SttProviderInput,
    },
    Tts {
        model: Arc<dyn TtsProvider>,
        request: TtsRequest,
    },
}

impl Provider {
    pub(super) fn open(
        &self,
        name: &str,
        limits: SessionLimits,
        batch: bool,
    ) -> Result<MediaPipeSession> {
        limits.validate(name)?;
        let (provider, input, output) = match self {
            Self::Stt {
                model,
                options,
                input,
            } => {
                let model = model.clone();
                let options = options.clone();
                let use_batch = batch || *input == SttProviderInput::Batch;
                let provider = ProviderSession::new(
                    "audio",
                    PacketType::Bytes,
                    limits,
                    validate_pcm,
                    move |input, output| async move {
                        if use_batch {
                            batch_stt(
                                model.as_ref(),
                                options,
                                input,
                                output,
                                limits.max_collected_bytes,
                            )
                            .await
                        } else {
                            live_stt(model.as_ref(), options, input, output).await
                        }
                    },
                );
                (provider, ("audio", PacketType::Bytes), "transcript")
            }
            Self::Tts { model, request } => {
                let model = model.clone();
                let request = request.clone();
                let provider = ProviderSession::new(
                    "text",
                    PacketType::Text,
                    limits,
                    validate_text,
                    move |input, output| async move {
                        synthesize(
                            model.as_ref(),
                            request,
                            input,
                            output,
                            limits.max_packet_bytes,
                            batch,
                        )
                        .await
                    },
                );
                (provider, ("text", PacketType::Text), "audio")
            }
        };
        Ok(MediaPipeSession::from_provider(
            name.into(),
            provider,
            input,
            output,
            limits,
        ))
    }
}

type WorkerResult<T = ()> = std::result::Result<T, String>;

fn validate_pcm(packet: &Packet) -> WorkerResult {
    let SessionPacket::Bytes { timestamp, bytes } = packet else {
        return Err("expected a PCM bytes packet".into());
    };
    let pcm = Pcm16View::from_bytes(bytes.as_ref())?;
    if pcm_timestamp(
        pcm.sample_rate_hz,
        pcm.start_sample,
        pcm.samples_le.len() / 2,
    )? != *timestamp
    {
        return Err("PCM timestamp does not match its sample position".into());
    }
    Ok(())
}

fn validate_text(packet: &Packet) -> WorkerResult {
    if let SessionPacket::Value(packet) = packet
        && packet.value.is_string()
    {
        return Ok(());
    }
    Err("expected a text packet".into())
}

#[derive(Default)]
struct AudioTimeline {
    rate: u32,
    start: u64,
    next: u64,
    error: Option<String>,
}

impl AudioTimeline {
    fn read(&mut self, packet: Packet) -> WorkerResult<AudioFrame> {
        let SessionPacket::Bytes { bytes, .. } = packet else {
            return Err("expected a PCM bytes packet".into());
        };
        let pcm = Pcm16View::from_bytes(bytes.as_ref())?;
        if self.rate == 0 {
            self.rate = pcm.sample_rate_hz;
            self.start = pcm.start_sample;
            self.next = self.start;
        }
        if self.rate != pcm.sample_rate_hz || self.next != pcm.start_sample {
            return Err("speech provider input has a sample gap or changed rate".into());
        }
        self.next = self
            .next
            .checked_add((pcm.samples_le.len() / 2) as u64)
            .ok_or("PCM sample position exceeds u64")?;
        Ok(AudioFrame::new(
            Bytes::from_owner(bytes).slice(PCM_HEADER_LEN..),
            self.rate,
            1,
        ))
    }

    fn origin_seconds(&self) -> f64 {
        self.start as f64 / f64::from(self.rate.max(1))
    }
}

async fn batch_stt(
    model: &dyn SttProvider,
    options: SttOptions,
    mut input: ProviderInput,
    output: ProviderOutput,
    max_bytes: usize,
) -> WorkerResult {
    let mut timeline = AudioTimeline::default();
    let mut samples = Vec::new();
    while let Some(packet) = input.recv().await {
        let frame = timeline.read(packet)?;
        if samples.len().saturating_add(frame.data.len()) > max_bytes {
            return Err("recording exceeds the batch STT byte limit".into());
        }
        samples.extend_from_slice(&frame.data);
    }
    if samples.is_empty() {
        return Ok(());
    }
    let audio = AudioFrame::new(samples, timeline.rate, 1);
    let result = model
        .transcribe(&audio, &options)
        .await
        .map_err(|e| e.to_string())?;
    let position = pcm_timestamp(timeline.rate, timeline.start, 1)?;
    let start = timeline.origin_seconds();
    let end = timeline.next as f64 / f64::from(timeline.rate);
    publish(&output, position, result, true, start, Some((start, end))).await
}

async fn live_stt(
    model: &dyn SttProvider,
    options: SttOptions,
    input: ProviderInput,
    output: ProviderOutput,
) -> WorkerResult {
    let timeline = Arc::new(Mutex::new(AudioTimeline::default()));
    let frames = stream::unfold(
        (input, timeline.clone()),
        |(mut input, timeline)| async move {
            let packet = input.recv().await?;
            let frame = {
                let mut clock = timeline.lock().unwrap();
                match clock.read(packet) {
                    Ok(frame) => frame,
                    Err(e) => {
                        clock.error = Some(e);
                        return None;
                    }
                }
            };
            Some((frame, (input, timeline)))
        },
    );
    let mut events = model
        .transcribe_stream(Box::pin(frames), &options)
        .await
        .map_err(|e| e.to_string())?;
    let mut turns = BTreeMap::new();
    let mut timestamp = 0_i64;
    while let Some(event) = events.next().await {
        let origin = {
            let timeline = timeline.lock().unwrap();
            if let Some(error) = &timeline.error {
                return Err(error.clone());
            }
            timeline.origin_seconds()
        };
        match event.map_err(|e| e.to_string())? {
            TranscriptEvent::SpeechStarted {
                turn_id,
                offset_ms: Some(start),
            } => {
                let start = origin + start as f64 / 1_000.0;
                turns.insert(turn_id, (start, start));
            }
            TranscriptEvent::SpeechEnded {
                turn_id,
                offset_ms: Some(end),
            } => {
                let end = origin + end as f64 / 1_000.0;
                turns
                    .entry(turn_id)
                    .and_modify(|bounds| bounds.1 = end)
                    .or_insert((end, end));
            }
            TranscriptEvent::Partial { turn_id, text } => {
                let result = data_audio::Transcript {
                    text,
                    ..Default::default()
                };
                publish(
                    &output,
                    timestamp,
                    result,
                    false,
                    origin,
                    turns.get(&turn_id).copied(),
                )
                .await?;
                timestamp = timestamp
                    .checked_add(1)
                    .ok_or("transcript timestamp exceeds i64")?;
            }
            TranscriptEvent::Final {
                turn_id,
                transcript,
            } => {
                publish(
                    &output,
                    timestamp,
                    transcript,
                    true,
                    origin,
                    turns.remove(&turn_id),
                )
                .await?;
                timestamp = timestamp
                    .checked_add(1)
                    .ok_or("transcript timestamp exceeds i64")?;
            }
            _ => {}
        }
    }
    match timeline.lock().unwrap().error.take() {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn publish(
    output: &ProviderOutput,
    timestamp: i64,
    result: data_audio::Transcript,
    is_final: bool,
    origin: f64,
    bounds: Option<(f64, f64)>,
) -> WorkerResult {
    let word_bounds = result
        .words
        .first()
        .zip(result.words.last())
        .map(|(first, last)| {
            (
                origin + f64::from(first.start_ms) / 1_000.0,
                origin + f64::from(last.end_ms) / 1_000.0,
            )
        });
    let (start_seconds, end_seconds) = word_bounds.or(bounds).unwrap_or_default();
    let metadata = (!result.words.is_empty()
        || !result.speakers.is_empty()
        || result.confidence != 0.0)
        .then(|| {
            serde_json::json!({
                "words": result.words,
                "speakers": result.speakers,
                "confidence": result.confidence,
            })
        });
    let transcript = Transcript {
        text: result.text,
        is_final,
        language: result.language_detected,
        emotion: None,
        audio_event: None,
        start_seconds,
        end_seconds,
        metadata,
    };
    let value = serde_json::to_value(transcript).map_err(|e| e.to_string())?;
    output
        .send(Packet::Value(TimedPacket { timestamp, value }))
        .await
}

async fn synthesize(
    model: &dyn TtsProvider,
    mut request: TtsRequest,
    mut input: ProviderInput,
    output: ProviderOutput,
    max_bytes: usize,
    batch: bool,
) -> WorkerResult {
    let max_samples = max_bytes.saturating_sub(PCM_HEADER_LEN) / 2;
    if max_samples == 0 {
        return Err("TTS packet limit cannot hold a PCM sample".into());
    }
    let mut rate = 0;
    let mut start = 0_u64;
    request.output_format = data_audio::AudioFormat::Pcm16;
    while let Some(packet) = input.recv().await {
        let Packet::Value(packet) = packet else {
            return Err("expected a text packet".into());
        };
        request.text = packet.value.as_str().ok_or("expected text")?.to_owned();
        let mut frames = if batch {
            let frame = model
                .synthesize(&request)
                .await
                .map_err(|e| e.to_string())?;
            stream::once(async move { Ok(frame) }).boxed()
        } else {
            model
                .synthesize_stream(&request)
                .await
                .map_err(|e| e.to_string())?
        };
        let mut carry = None;
        while let Some(frame) = frames.next().await {
            let frame = frame.map_err(|e| e.to_string())?;
            if frame.data.is_empty() {
                continue;
            }
            if frame.channels != 1 || frame.sample_rate == 0 {
                return Err("TTS provider must return mono PCM16".into());
            }
            if rate == 0 {
                rate = frame.sample_rate;
            }
            if rate != frame.sample_rate {
                return Err("TTS provider changed the sample rate".into());
            }

            // HTTP chunks from a PCM provider may end in the middle of a sample.
            let mut samples = frame.data.as_ref();
            if let Some(first) = carry.take() {
                send_pcm(&output, rate, &mut start, &[first, samples[0]]).await?;
                samples = &samples[1..];
            }
            let (aligned, tail) = samples.split_at(samples.len() & !1);
            carry = tail.first().copied();
            for chunk in aligned.chunks(max_samples * 2) {
                send_pcm(&output, rate, &mut start, chunk).await?;
            }
        }
        if carry.is_some() {
            return Err("TTS provider ended with an incomplete PCM sample".into());
        }
    }
    Ok(())
}

async fn send_pcm(
    output: &ProviderOutput,
    rate: u32,
    start: &mut u64,
    samples: &[u8],
) -> WorkerResult {
    let timestamp = pcm_timestamp(rate, *start, samples.len() / 2)?;
    let mut bytes = Vec::with_capacity(PCM_HEADER_LEN + samples.len());
    bytes.extend_from_slice(&rate.to_le_bytes());
    bytes.extend_from_slice(&start.to_le_bytes());
    bytes.extend_from_slice(samples);
    output
        .send(Packet::Bytes {
            timestamp,
            bytes: PacketBytes::from_vec(bytes),
        })
        .await?;
    *start = start
        .checked_add((samples.len() / 2) as u64)
        .ok_or("PCM sample position exceeds u64")?;
    Ok(())
}
