use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use data_graph::Result;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{ASR_BATCH_SAMPLES, Pcm16, Pcm16View};
use crate::{
    MediaPipeInput, MediaPipeOutput, SessionEvent, SessionLimits, SessionPacket, node_error,
};

static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A finite mono PCM16 little-endian recording in a host-owned audio directory.
/// Both nodes resolve the filename against the directory configured by the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioFile {
    pub file_name: String,
    pub sample_rate_hz: u32,
    pub start_sample: u64,
    pub frames: u64,
}

impl AudioFile {
    pub(crate) async fn send(
        &self,
        name: &str,
        limits: SessionLimits,
        input: &MediaPipeInput,
        directory: &Path,
        chunk: bool,
    ) -> Result<()> {
        let mut components = Path::new(&self.file_name).components();
        if self.frames == 0
            || self.sample_rate_hz == 0
            || !matches!(components.next(), Some(Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(node_error(name, "invalid PCM file descriptor"));
        }
        let root = tokio::fs::canonicalize(directory)
            .await
            .map_err(|error| node_error(name, error.to_string()))?;
        let path = tokio::fs::canonicalize(root.join(&self.file_name))
            .await
            .map_err(|error| node_error(name, error.to_string()))?;
        if !path.starts_with(&root) {
            return Err(node_error(
                name,
                "PCM file is outside the configured audio directory",
            ));
        }
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|error| node_error(name, error.to_string()))?;
        let metadata = file
            .metadata()
            .await
            .map_err(|error| node_error(name, error.to_string()))?;
        let byte_len = self
            .frames
            .checked_mul(2)
            .ok_or_else(|| node_error(name, "PCM file length exceeds u64"))?;
        if !metadata.is_file() || metadata.len() != byte_len {
            return Err(node_error(
                name,
                "PCM file length does not match its descriptor",
            ));
        }

        let max_samples = limits
            .max_packet_bytes
            .saturating_sub(super::PCM_HEADER_LEN)
            / 2;
        if max_samples == 0 || (!chunk && self.frames > max_samples as u64) {
            return Err(node_error(
                name,
                "PCM file exceeds the model's input packet limit",
            ));
        }
        let chunk_frames = if chunk {
            ASR_BATCH_SAMPLES.min(max_samples) as u64
        } else {
            self.frames
        };
        let mut pcm = vec![0; (self.frames.min(chunk_frames) * 2) as usize];
        let mut sent = 0;
        while sent < self.frames {
            let count = (self.frames - sent).min(chunk_frames);
            let start = self
                .start_sample
                .checked_add(sent)
                .ok_or_else(|| node_error(name, "PCM file sample position exceeds u64"))?;
            let bytes = &mut pcm[..(count * 2) as usize];
            file.read_exact(bytes)
                .await
                .map_err(|error| node_error(name, error.to_string()))?;
            Pcm16::send_le_bytes(input, "audio", self.sample_rate_hz, start, bytes).await?;
            sent += count;
        }
        input.finish_inputs()
    }
}

struct IncompleteAudio(PathBuf);

impl Drop for IncompleteAudio {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) async fn write(
    node: &str,
    mut output: MediaPipeOutput,
    directory: &Path,
) -> Result<Option<AudioFile>> {
    tokio::fs::create_dir_all(directory)
        .await
        .map_err(|error| node_error(node, error.to_string()))?;
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| node_error(node, error.to_string()))?
        .as_nanos();
    let sequence = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = format!("speech-{}-{epoch}-{sequence}.pcm", std::process::id());
    let partial_path = directory.join(format!(".{name}.partial"));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial_path)
        .await
        .map_err(|error| node_error(node, error.to_string()))?;
    let partial = IncompleteAudio(partial_path);
    let mut artifact: Option<AudioFile> = None;

    loop {
        match output.recv_shared().await {
            Some(SessionEvent::Packet { stream, packet }) if stream == "audio" => {
                let decoded;
                let bytes = match &packet {
                    SessionPacket::Bytes { bytes, .. } => bytes.as_ref(),
                    SessionPacket::Value(packet) => {
                        use base64::Engine;
                        decoded = base64::engine::general_purpose::STANDARD
                            .decode(
                                packet
                                    .value
                                    .as_str()
                                    .ok_or_else(|| node_error(node, "invalid PCM"))?,
                            )
                            .map_err(|error| node_error(node, error.to_string()))?;
                        &decoded
                    }
                };
                let pcm = Pcm16View::from_bytes(bytes).map_err(|error| node_error(node, error))?;
                let entry = artifact.get_or_insert_with(|| AudioFile {
                    file_name: name.clone(),
                    sample_rate_hz: pcm.sample_rate_hz,
                    start_sample: pcm.start_sample,
                    frames: 0,
                });
                if entry.sample_rate_hz != pcm.sample_rate_hz
                    || entry.start_sample.checked_add(entry.frames) != Some(pcm.start_sample)
                {
                    return Err(node_error(
                        node,
                        "TTS audio file has a sample gap or changed rate",
                    ));
                }
                file.write_all(pcm.samples_le)
                    .await
                    .map_err(|error| node_error(node, error.to_string()))?;
                entry.frames = entry
                    .frames
                    .checked_add((pcm.samples_le.len() / 2) as u64)
                    .ok_or_else(|| node_error(node, "TTS audio file frame count exceeds u64"))?;
            }
            Some(SessionEvent::Completed) => break,
            Some(SessionEvent::Failed(error)) => return Err(error),
            Some(SessionEvent::Cancelled) => {
                return Err(node_error(node, "TTS audio file cancelled"));
            }
            _ => return Err(node_error(node, "unexpected TTS audio file output")),
        }
    }
    if artifact.is_some() {
        file.sync_all()
            .await
            .map_err(|error| node_error(node, error.to_string()))?;
        drop(file);
        tokio::fs::rename(&partial.0, directory.join(name))
            .await
            .map_err(|error| node_error(node, error.to_string()))?;
    }
    Ok(artifact)
}
