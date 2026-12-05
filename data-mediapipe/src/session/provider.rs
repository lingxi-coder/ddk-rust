//! Bounded packet transport for Rust speech providers.

use std::future::Future;
use std::sync::{Arc, Mutex};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};

use super::{PacketBytes, PacketType, SessionLimits, SessionPacket, WirePacket};

pub(crate) type Packet = SessionPacket<PacketBytes>;
type WorkerResult = Result<(), String>;

pub(crate) struct ProviderInput {
    packets: mpsc::Receiver<Packet>,
    ready: Arc<Notify>,
}

impl ProviderInput {
    pub(crate) async fn recv(&mut self) -> Option<Packet> {
        let packet = self.packets.recv().await;
        self.ready.notify_waiters();
        packet
    }
}

impl Drop for ProviderInput {
    fn drop(&mut self) {
        self.packets.close();
        self.ready.notify_waiters();
    }
}

pub(crate) struct ProviderOutput {
    packets: mpsc::Sender<(Packet, usize)>,
    limit: usize,
}

impl ProviderOutput {
    pub(crate) async fn send(&self, packet: Packet) -> WorkerResult {
        let size = match &packet {
            Packet::Bytes { bytes, .. } => bytes.as_ref().len(),
            Packet::Value(packet) => serde_json::to_vec(packet).map_err(|e| e.to_string())?.len(),
        };
        if size > self.limit {
            return Err("speech provider output exceeds max_packet_bytes".into());
        }
        self.packets
            .send((packet, size))
            .await
            .map_err(|_| "speech output closed".into())
    }
}

#[derive(Clone)]
pub(crate) enum Terminal {
    Completed,
    Cancelled,
    Failed(String),
}

struct Ingress {
    sender: Option<mpsc::Sender<Packet>>,
    last: Option<i64>,
    bound: Option<i64>,
}

pub(crate) struct ProviderSession {
    ingress: Mutex<Ingress>,
    output: tokio::sync::Mutex<mpsc::Receiver<(Packet, usize)>>,
    worker: tokio::sync::Mutex<Option<JoinHandle<WorkerResult>>>,
    abort: AbortHandle,
    stopped: watch::Sender<Option<Terminal>>,
    ready: Arc<Notify>,
    input_name: &'static str,
    input_kind: PacketType,
    limit: usize,
    validate: fn(&Packet) -> WorkerResult,
}

impl ProviderSession {
    pub(crate) fn new<F>(
        input_name: &'static str,
        input_kind: PacketType,
        limits: SessionLimits,
        validate: fn(&Packet) -> WorkerResult,
        run: impl FnOnce(ProviderInput, ProviderOutput) -> F,
    ) -> Self
    where
        F: Future<Output = WorkerResult> + Send + 'static,
    {
        let ready = Arc::new(Notify::new());
        let (input_tx, input_rx) = mpsc::channel(limits.input_queue_capacity);
        let (output_tx, output_rx) = mpsc::channel(limits.output_queue_capacity);
        let worker = tokio::spawn(run(
            ProviderInput {
                packets: input_rx,
                ready: ready.clone(),
            },
            ProviderOutput {
                packets: output_tx,
                limit: limits.max_packet_bytes,
            },
        ));
        let abort = worker.abort_handle();
        Self {
            ingress: Mutex::new(Ingress {
                sender: Some(input_tx),
                last: None,
                bound: None,
            }),
            output: tokio::sync::Mutex::new(output_rx),
            worker: tokio::sync::Mutex::new(Some(worker)),
            abort,
            stopped: watch::Sender::new(None),
            ready,
            input_name,
            input_kind,
            limit: limits.max_packet_bytes,
            validate,
        }
    }

    pub(crate) fn decode(&self, encoded: &[u8]) -> Result<Packet, String> {
        let wire: WirePacket = serde_json::from_slice(encoded).map_err(|e| e.to_string())?;
        let packet = wire.into_timed()?;
        let packet = if self.input_kind == PacketType::Bytes {
            let bytes = STANDARD
                .decode(packet.value.as_str().ok_or("expected PCM bytes")?)
                .map_err(|e| e.to_string())?;
            Packet::Bytes {
                timestamp: packet.timestamp,
                bytes: PacketBytes::from_vec(bytes),
            }
        } else {
            Packet::Value(packet)
        };
        (self.validate)(&packet)?;
        Ok(packet)
    }

    pub(crate) fn bytes(
        &self,
        timestamp: i64,
        prefix: &[u8],
        data: &[u8],
    ) -> Result<Packet, String> {
        if prefix.len().saturating_add(data.len()) > self.limit {
            return Err("speech provider input exceeds max_packet_bytes".into());
        }
        let bytes = PacketBytes::from_vec([prefix, data].concat());
        let packet = Packet::Bytes { timestamp, bytes };
        (self.validate)(&packet)?;
        Ok(packet)
    }

    pub(crate) fn notification(&self) -> &Notify {
        &self.ready
    }

    fn check_port(&self, stream: &str) -> WorkerResult {
        if stream != self.input_name {
            return Err(format!("unknown speech input '{stream}'"));
        }
        Ok(())
    }

    pub(crate) fn try_send(
        &self,
        stream: &str,
        packet: &mut Option<Packet>,
    ) -> Result<bool, String> {
        self.check_port(stream)?;
        let mut ingress = self.ingress.lock().unwrap();
        let sender = ingress.sender.as_ref().ok_or("speech input is closed")?;
        let timestamp = match packet.as_ref().expect("packet still pending") {
            Packet::Bytes { timestamp, .. } => *timestamp,
            Packet::Value(packet) => packet.timestamp,
        };
        if ingress.last.is_some_and(|last| timestamp <= last)
            || ingress.bound.is_some_and(|bound| timestamp < bound)
        {
            return Err("speech input requires increasing timestamps within its bounds".into());
        }
        match sender.try_reserve() {
            Ok(permit) => permit.send(packet.take().expect("packet still pending")),
            Err(mpsc::error::TrySendError::Full(_)) => return Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err("speech input is closed".into());
            }
        }
        ingress.last = Some(timestamp);
        Ok(true)
    }

    pub(crate) fn advance_bound(&self, stream: &str, bound: i64) -> WorkerResult {
        self.check_port(stream)?;
        let mut ingress = self.ingress.lock().unwrap();
        if ingress.sender.is_none()
            || ingress.bound.is_some_and(|previous| bound < previous)
            || ingress.last.is_some_and(|last| bound <= last)
        {
            return Err("invalid speech input timestamp bound".into());
        }
        ingress.bound = Some(bound);
        Ok(())
    }

    pub(crate) fn close(&self, stream: Option<&str>) -> WorkerResult {
        if let Some(stream) = stream {
            self.check_port(stream)?;
        }
        self.ingress.lock().unwrap().sender.take();
        self.ready.notify_waiters();
        Ok(())
    }

    pub(crate) fn cancel(&self, error: Option<&str>) {
        self.stopped.send_if_modified(|stop| {
            if stop.is_some() {
                return false;
            }
            *stop = Some(error.map_or(Terminal::Cancelled, |error| Terminal::Failed(error.into())));
            true
        });
        let _ = self.close(None);
        self.abort.abort();
    }

    pub(crate) async fn recv(&self) -> Result<(Packet, usize), Terminal> {
        let mut stopped = self.stopped.subscribe();
        let mut packets = self.output.lock().await;
        if let Some(terminal) = stopped.borrow().clone() {
            packets.close();
            return Err(terminal);
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => {
                packets.close();
                return Err(stopped.borrow().clone().unwrap_or(Terminal::Cancelled));
            }
            packet = packets.recv() => {
                if let Some(packet) = packet {
                    return Ok(packet);
                }
            }
        }
        let result = match self.worker.lock().await.take() {
            Some(worker) => match worker.await {
                Ok(Ok(())) => Terminal::Completed,
                Ok(Err(error)) => Terminal::Failed(error),
                Err(error) => Terminal::Failed(format!("speech provider task failed: {error}")),
            },
            None => Terminal::Completed,
        };
        Err(stopped.borrow().clone().unwrap_or(result))
    }
}

impl Drop for ProviderSession {
    fn drop(&mut self) {
        self.abort.abort();
    }
}
