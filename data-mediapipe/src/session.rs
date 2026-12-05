use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use data_graph::{GraphError, Result};
use serde_json::Value;

use crate::native::{Event, NativeSession};
use crate::{PacketBatch, PacketBytes, PacketType, Payload, TimedPacket, WirePacket, node_error};

#[cfg(feature = "audio-providers")]
pub(crate) mod provider;
#[cfg(feature = "audio-providers")]
use provider::{ProviderSession, Terminal};

/// Limits for one graph session. Queue capacities count packets.
#[derive(Clone, Copy, Debug)]
pub struct SessionLimits {
    /// MediaPipe input throttling threshold. MediaPipe manages its own
    /// internal queues, including deadlock recovery for synchronized streams.
    pub input_queue_capacity: usize,
    pub output_queue_capacity: usize,
    /// Maximum encoded size of an individual packet crossing the native API.
    pub max_packet_bytes: usize,
    /// Maximum number of packets retained by a collected result.
    pub max_collected_packets: usize,
    /// Maximum total encoded packet bytes retained by a collected result.
    pub max_collected_bytes: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            input_queue_capacity: 32,
            output_queue_capacity: 32,
            max_packet_bytes: 4 * 1024 * 1024,
            max_collected_packets: 4096,
            max_collected_bytes: 32 * 1024 * 1024,
        }
    }
}

impl SessionLimits {
    pub(crate) fn validate(&self, node: &str) -> Result<(i32, i32)> {
        let input = i32::try_from(self.input_queue_capacity).ok();
        let output = i32::try_from(self.output_queue_capacity).ok();
        match (input, output) {
            (Some(input), Some(output))
                if input > 0
                    && output > 0
                    && self.max_packet_bytes > 0
                    && self.max_collected_packets > 0
                    && self.max_collected_bytes > 0 =>
            {
                Ok((input, output))
            }
            _ => Err(node_error(node, "invalid MediaPipe session limits")),
        }
    }
}

struct Session {
    node: String,
    transport: Transport,
    input_types: BTreeMap<String, PacketType>,
    outputs: Vec<String>,
    limits: SessionLimits,
}

enum Transport {
    Native(NativeSession),
    #[cfg(feature = "audio-providers")]
    Provider(Box<ProviderSession>),
}

impl Session {
    fn error(&self, message: impl Into<String>) -> GraphError {
        node_error(&self.node, message)
    }

    fn native(&self) -> &NativeSession {
        match &self.transport {
            Transport::Native(native) => native,
            #[cfg(feature = "audio-providers")]
            Transport::Provider(_) => unreachable!("provider sessions use their own transport"),
        }
    }

    #[cfg(feature = "audio-providers")]
    fn provider(&self) -> Option<&ProviderSession> {
        match &self.transport {
            Transport::Provider(provider) => Some(provider),
            Transport::Native(_) => None,
        }
    }

    fn cancel(&self, error: Option<&str>) {
        match &self.transport {
            Transport::Native(native) => native.cancel(error),
            #[cfg(feature = "audio-providers")]
            Transport::Provider(provider) => provider.cancel(error),
        }
    }
}

/// Result of trying to submit a packet without waiting for graph capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendStatus {
    Sent,
    Full,
}

/// A packet or the terminal outcome of a graph run.
#[derive(Debug)]
pub enum SessionEvent<P = TimedPacket> {
    Packet { stream: String, packet: P },
    Completed,
    Cancelled,
    Failed(GraphError),
}

impl<P> SessionEvent<P> {
    fn map_packet<T>(self, map: impl FnOnce(P) -> T) -> SessionEvent<T> {
        match self {
            Self::Packet { stream, packet } => SessionEvent::Packet {
                stream,
                packet: map(packet),
            },
            Self::Completed => SessionEvent::Completed,
            Self::Cancelled => SessionEvent::Cancelled,
            Self::Failed(error) => SessionEvent::Failed(error),
        }
    }
}

/// Native bytes or a packet carried by the JSON session protocol. Libraries
/// with only the original session ABI return `Value` for all packet types.
#[derive(Debug)]
pub enum SessionPacket<B = Vec<u8>> {
    Value(TimedPacket),
    Bytes { timestamp: i64, bytes: B },
}

impl<B: AsRef<[u8]>> SessionPacket<B> {
    fn into_value(self) -> TimedPacket {
        match self {
            Self::Value(packet) => packet,
            Self::Bytes { timestamp, bytes } => TimedPacket {
                timestamp,
                value: Value::String(STANDARD.encode(bytes)),
            },
        }
    }
}

impl SessionPacket<PacketBytes> {
    fn into_owned(self) -> SessionPacket {
        match self {
            Self::Value(value) => SessionPacket::Value(value),
            Self::Bytes { timestamp, bytes } => SessionPacket::Bytes {
                timestamp,
                bytes: bytes.into_vec(),
            },
        }
    }
}

/// Independent input and output handles for one graph or speech provider run.
pub struct MediaPipeSession {
    input: MediaPipeInput,
    output: MediaPipeOutput,
}

impl MediaPipeSession {
    pub(crate) fn new(
        node: String,
        native: NativeSession,
        input_types: BTreeMap<String, PacketType>,
        outputs: Vec<String>,
        limits: SessionLimits,
    ) -> Self {
        Self::from_session(Session {
            node,
            transport: Transport::Native(native),
            input_types,
            outputs,
            limits,
        })
    }

    #[cfg(feature = "audio-providers")]
    pub(crate) fn from_provider(
        name: String,
        provider: ProviderSession,
        input: (&str, PacketType),
        output: &str,
        limits: SessionLimits,
    ) -> Self {
        Self::from_session(Session {
            node: name,
            transport: Transport::Provider(Box::new(provider)),
            input_types: [(input.0.to_owned(), input.1)].into(),
            outputs: vec![output.to_owned()],
            limits,
        })
    }

    fn from_session(session: Session) -> Self {
        let session = Arc::new(session);
        Self {
            input: MediaPipeInput {
                session: session.clone(),
            },
            output: MediaPipeOutput {
                session,
                ended: false,
            },
        }
    }

    pub fn input(&self) -> &MediaPipeInput {
        &self.input
    }

    /// Move the halves to separate tasks to drive input and output concurrently.
    pub fn split(self) -> (MediaPipeInput, MediaPipeOutput) {
        (self.input, self.output)
    }

    pub async fn recv(&mut self) -> Option<SessionEvent> {
        self.output.recv().await
    }

    pub async fn recv_raw(&mut self) -> Option<SessionEvent<SessionPacket>> {
        self.output.recv_raw().await
    }

    /// Receive byte packets with independently owned native storage.
    pub async fn recv_shared(&mut self) -> Option<SessionEvent<SessionPacket<PacketBytes>>> {
        self.output.recv_shared().await
    }

    /// Collect outputs until the run completes. Close the inputs first or
    /// continue supplying them through a separate input handle.
    pub async fn collect(self) -> Result<PacketBatch> {
        self.output.collect().await
    }
}

/// Cloneable producer for a graph session. Use graph stream names and
/// serialize sends to the same port in timestamp order.
#[derive(Clone)]
pub struct MediaPipeInput {
    session: Arc<Session>,
}

impl MediaPipeInput {
    pub(crate) fn error(&self, message: impl Into<String>) -> GraphError {
        self.session.error(message)
    }

    /// Wait for graph capacity and then submit the packet. The output
    /// consumer can drain concurrently to keep the graph moving.
    pub async fn send(&self, stream: &str, packet: &TimedPacket) -> Result<()> {
        let encoded = self.encode(stream, packet)?;
        self.send_encoded(stream, &encoded).await
    }

    /// Send a Bytes packet without Base64 when the native library supports it.
    pub async fn send_bytes(&self, stream: &str, timestamp: i64, bytes: &[u8]) -> Result<()> {
        if self.session.input_types.get(stream) != Some(&PacketType::Bytes) {
            return Err(self
                .session
                .error(format!("'{stream}' is not a Bytes input")));
        }
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            return self
                .send_provider_bytes(provider, stream, timestamp, &[], bytes)
                .await;
        }
        let native = self.session.native();
        if let Some(packet) = native
            .prepare(Some(timestamp), bytes)
            .map_err(|error| self.session.error(error))?
        {
            return self.wait_to_send(move || packet.try_send(stream)).await;
        }
        self.send(
            stream,
            &TimedPacket {
                timestamp,
                value: Value::String(STANDARD.encode(bytes)),
            },
        )
        .await
    }

    /// Send two slices as a single byte packet. Shared native transport
    /// copies them directly into the graph packet.
    pub async fn send_bytes_parts(
        &self,
        stream: &str,
        timestamp: i64,
        prefix: &[u8],
        bytes: &[u8],
    ) -> Result<()> {
        if self.session.input_types.get(stream) != Some(&PacketType::Bytes) {
            return Err(self
                .session
                .error(format!("'{stream}' is not a Bytes input")));
        }
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            return self
                .send_provider_bytes(provider, stream, timestamp, prefix, bytes)
                .await;
        }
        if let Some(packet) = self
            .session
            .native()
            .prepare_bytes(timestamp, prefix, bytes)
            .map_err(|error| self.session.error(error))?
        {
            return self.wait_to_send(move || packet.try_send(stream)).await;
        }
        if prefix.len().saturating_add(bytes.len()) > self.session.limits.max_packet_bytes {
            return Err(self
                .session
                .error("MediaPipe input packet exceeds max_packet_bytes"));
        }
        let bytes = [prefix, bytes].concat();
        self.send_bytes(stream, timestamp, &bytes).await
    }

    /// Return `Full` if MediaPipe cannot accept the packet now. The packet
    /// remains available to retry and the stream timestamp does not advance.
    pub fn try_send(&self, stream: &str, packet: &TimedPacket) -> Result<SendStatus> {
        let encoded = self.encode(stream, packet)?;
        if self.try_send_encoded(stream, &encoded)? {
            Ok(SendStatus::Sent)
        } else {
            Ok(SendStatus::Full)
        }
    }

    /// Declare that future packets on this port have timestamps at or beyond
    /// `next_timestamp`. This can unblock sparse, synchronized inputs.
    pub fn advance_bound(&self, stream: &str, next_timestamp: i64) -> Result<()> {
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            return provider
                .advance_bound(stream, next_timestamp)
                .map_err(|e| self.session.error(e));
        }
        self.session
            .native()
            .advance_bound(stream, next_timestamp)
            .map_err(|message| self.session.error(message))
    }

    /// Close a single graph input and allow other ports to continue sending.
    pub fn close_input(&self, stream: &str) -> Result<()> {
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            return provider
                .close(Some(stream))
                .map_err(|e| self.session.error(e));
        }
        self.session
            .native()
            .close_input(stream)
            .map_err(|message| self.session.error(message))
    }

    /// Close all graph inputs and let the graph drain its remaining work.
    pub fn finish_inputs(&self) -> Result<()> {
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            return provider.close(None).map_err(|e| self.session.error(e));
        }
        self.session
            .native()
            .finish_inputs()
            .map_err(|message| self.session.error(message))
    }

    /// Stop accepting input and discard queued output. An in-flight native
    /// calculator may take longer to return from its current call.
    pub fn cancel(&self) {
        self.session.cancel(None);
    }

    pub(crate) fn fail(&self, error: &GraphError) {
        self.session.cancel(Some(&error.to_string()));
    }

    fn encode(&self, stream: &str, packet: &TimedPacket) -> Result<Vec<u8>> {
        let kind = self
            .session
            .input_types
            .get(stream)
            .copied()
            .ok_or_else(|| {
                self.session
                    .error(format!("unknown MediaPipe input stream '{stream}'"))
            })?;
        encode(
            &self.session.node,
            stream,
            kind,
            packet.clone(),
            self.session.limits.max_packet_bytes,
        )
    }

    fn try_send_encoded(&self, stream: &str, packet: &[u8]) -> Result<bool> {
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            let packet = provider.decode(packet).map_err(|e| self.session.error(e))?;
            return provider
                .try_send(stream, &mut Some(packet))
                .map_err(|e| self.session.error(e));
        }
        self.session
            .native()
            .try_send(stream, packet)
            .map_err(|message| self.session.error(message))
    }

    async fn send_encoded(&self, stream: &str, packet: &[u8]) -> Result<()> {
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            let mut packet = Some(provider.decode(packet).map_err(|e| self.session.error(e))?);
            return self
                .wait_to_send(|| provider.try_send(stream, &mut packet))
                .await;
        }
        let native = self.session.native();
        if let Some(prepared) = native
            .prepare(None, packet)
            .map_err(|error| self.session.error(error))?
        {
            self.wait_to_send(move || prepared.try_send(stream)).await
        } else {
            self.wait_to_send(|| native.try_send(stream, packet)).await
        }
    }

    #[cfg(feature = "audio-providers")]
    async fn send_provider_bytes(
        &self,
        provider: &ProviderSession,
        stream: &str,
        timestamp: i64,
        prefix: &[u8],
        bytes: &[u8],
    ) -> Result<()> {
        let mut packet = Some(
            provider
                .bytes(timestamp, prefix, bytes)
                .map_err(|e| self.session.error(e))?,
        );
        self.wait_to_send(|| provider.try_send(stream, &mut packet))
            .await
    }

    async fn wait_to_send(
        &self,
        mut send: impl FnMut() -> std::result::Result<bool, String>,
    ) -> Result<()> {
        let (notification, has_input_progress) = match &self.session.transport {
            Transport::Native(native) => (native.notification(), native.has_input_progress()),
            #[cfg(feature = "audio-providers")]
            Transport::Provider(provider) => (provider.notification(), true),
        };
        loop {
            let changed = notification.notified();
            if send().map_err(|error| self.session.error(error))? {
                return Ok(());
            }
            if has_input_progress {
                changed.await;
            } else {
                // Older libraries and custom executors may consume inputs
                // without signalling. Preserve progress with a retry timer.
                tokio::select! {
                    _ = changed => {},
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {},
                }
            }
        }
    }
}

/// The single consumer for a graph session's selected output ports.
pub struct MediaPipeOutput {
    session: Arc<Session>,
    ended: bool,
}

impl MediaPipeOutput {
    /// Receive a packet as it is emitted by the running graph. Each output
    /// stream preserves packet order. Separate streams can interleave.
    /// Returns one terminal event, then `None` on subsequent calls.
    pub async fn recv(&mut self) -> Option<SessionEvent> {
        self.recv_event(false)
            .await
            .map(|(event, _)| event.map_packet(SessionPacket::into_value))
    }

    /// Receive native Bytes payloads without converting them to Base64.
    pub async fn recv_raw(&mut self) -> Option<SessionEvent<SessionPacket>> {
        self.recv_shared()
            .await
            .map(|event| event.map_packet(SessionPacket::into_owned))
    }

    /// Receive bytes without copying the native byte payload across the ABI.
    pub async fn recv_shared(&mut self) -> Option<SessionEvent<SessionPacket<PacketBytes>>> {
        self.recv_event(true).await.map(|(event, _)| event)
    }

    /// Drain the remaining output and group it by graph stream name.
    pub async fn collect(self) -> Result<PacketBatch> {
        self.collect_packets(false, SessionPacket::into_value).await
    }

    pub(crate) async fn collect_raw(
        self,
    ) -> Result<BTreeMap<String, Vec<SessionPacket<PacketBytes>>>> {
        self.collect_packets(true, |packet| packet).await
    }

    async fn collect_packets<P>(
        mut self,
        raw: bool,
        convert: impl Fn(SessionPacket<PacketBytes>) -> P,
    ) -> Result<BTreeMap<String, Vec<P>>> {
        let mut outputs: BTreeMap<_, Vec<_>> = self
            .session
            .outputs
            .iter()
            .map(|name| (name.clone(), Vec::new()))
            .collect();
        let mut count = 0;
        let mut bytes = 0_usize;
        while let Some((event, encoded_bytes)) = self.recv_event(raw).await {
            match event {
                SessionEvent::Packet { stream, packet } => {
                    count += 1;
                    bytes = bytes.saturating_add(encoded_bytes);
                    if count > self.session.limits.max_collected_packets
                        || bytes > self.session.limits.max_collected_bytes
                    {
                        return Err(self
                            .session
                            .error("MediaPipe collected output limit exceeded"));
                    }
                    outputs
                        .get_mut(&stream)
                        .ok_or_else(|| self.session.error(format!("unexpected output '{stream}'")))?
                        .push(convert(packet));
                }
                SessionEvent::Completed => return Ok(outputs),
                SessionEvent::Cancelled => {
                    return Err(self.session.error("MediaPipe session cancelled"));
                }
                SessionEvent::Failed(error) => return Err(error),
            }
        }
        Err(self
            .session
            .error("MediaPipe terminal event already received"))
    }

    async fn recv_event(
        &mut self,
        raw: bool,
    ) -> Option<(SessionEvent<SessionPacket<PacketBytes>>, usize)> {
        if self.ended {
            return None;
        }
        #[cfg(feature = "audio-providers")]
        if let Some(provider) = self.session.provider() {
            match provider.recv().await {
                Ok((packet, size)) => {
                    return Some((
                        SessionEvent::Packet {
                            stream: self.session.outputs[0].clone(),
                            packet,
                        },
                        size,
                    ));
                }
                Err(terminal) => {
                    self.ended = true;
                    let event = match terminal {
                        Terminal::Completed => SessionEvent::Completed,
                        Terminal::Cancelled => SessionEvent::Cancelled,
                        Terminal::Failed(error) => SessionEvent::Failed(self.session.error(error)),
                    };
                    return Some((event, 0));
                }
            }
        }
        let native = self.session.native();
        let event = loop {
            let changed = native.notification().notified();
            match native.poll(raw) {
                Ok(Event::Pending) => changed.await,
                Ok(Event::Packet(event, size)) => {
                    let packet = match event.packet.into_timed() {
                        Ok(packet) => packet,
                        Err(error) => {
                            native.cancel(Some(&error));
                            break SessionEvent::Failed(self.session.error(error));
                        }
                    };
                    return Some((
                        SessionEvent::Packet {
                            stream: event.stream,
                            packet: SessionPacket::Value(packet),
                        },
                        size,
                    ));
                }
                Ok(Event::Bytes {
                    stream,
                    timestamp,
                    bytes,
                }) => {
                    let size = bytes.as_ref().len();
                    return Some((
                        SessionEvent::Packet {
                            stream,
                            packet: SessionPacket::Bytes { timestamp, bytes },
                        },
                        size,
                    ));
                }
                Ok(Event::Completed) => break SessionEvent::Completed,
                Ok(Event::Cancelled) => break SessionEvent::Cancelled,
                Ok(Event::Failed(error)) => break SessionEvent::Failed(self.session.error(error)),
                Err(error) => {
                    native.cancel(Some(&error));
                    break SessionEvent::Failed(self.session.error(error));
                }
            }
        };
        self.ended = true;
        Some((event, 0))
    }
}

impl Drop for MediaPipeOutput {
    fn drop(&mut self) {
        if !self.ended {
            self.session.cancel(None);
        }
    }
}

fn encode(
    node: &str,
    stream: &str,
    kind: PacketType,
    packet: TimedPacket,
    max_packet_bytes: usize,
) -> Result<Vec<u8>> {
    let TimedPacket { timestamp, value } = packet;
    let payload = Payload::from_value(kind, value).ok_or_else(|| {
        node_error(
            node,
            format!("input stream '{stream}' has an invalid {kind:?} packet at {timestamp}"),
        )
    })?;
    let packet = WirePacket {
        timestamp: timestamp.to_string(),
        payload,
    };
    let encoded =
        serde_json::to_vec(&packet).map_err(|error| node_error(node, error.to_string()))?;
    if encoded.len() > max_packet_bytes {
        return Err(node_error(
            node,
            format!("input stream '{stream}' exceeds max_packet_bytes"),
        ));
    }
    Ok(encoded)
}

struct BatchPacket {
    port: usize,
    timestamp: i64,
    last_on_port: bool,
    encoded: Vec<u8>,
}

pub(crate) struct FiniteBatch {
    ports: Vec<(String, bool)>,
    packets: Vec<BatchPacket>,
}

impl FiniteBatch {
    pub(crate) fn prepare(
        node: &str,
        input_types: &BTreeMap<String, PacketType>,
        mut batch: PacketBatch,
        max_packet_bytes: usize,
    ) -> Result<Self> {
        let mut ports = Vec::with_capacity(input_types.len());
        let mut packets = Vec::new();
        for (stream, &kind) in input_types {
            let mut input = batch
                .remove(stream)
                .unwrap_or_default()
                .into_iter()
                .peekable();
            let port = ports.len();
            ports.push((stream.clone(), input.peek().is_none()));
            while let Some(packet) = input.next() {
                let next_timestamp = input.peek().map(|next| next.timestamp);
                if next_timestamp.is_some_and(|next| next <= packet.timestamp) {
                    return Err(node_error(
                        node,
                        format!(
                            "input stream '{stream}' requires strictly increasing MediaPipe timestamps"
                        ),
                    ));
                }
                packets.push(BatchPacket {
                    port,
                    timestamp: packet.timestamp,
                    last_on_port: next_timestamp.is_none(),
                    encoded: encode(node, stream, kind, packet, max_packet_bytes)?,
                });
            }
        }
        if let Some(stream) = batch.keys().next() {
            return Err(node_error(
                node,
                format!("unknown MediaPipe input stream '{stream}'"),
            ));
        }
        if ports.len() > 1 {
            packets.sort_unstable_by_key(|packet| (packet.timestamp, packet.port));
        }
        Ok(Self { ports, packets })
    }

    pub(crate) async fn feed(self, input: MediaPipeInput) {
        if let Err(error) = self.send_all(&input).await {
            input.fail(&error);
        }
    }

    async fn send_all(self, input: &MediaPipeInput) -> Result<()> {
        for (stream, empty) in &self.ports {
            if *empty {
                input.close_input(stream)?;
            }
        }
        for packet in self.packets {
            let stream = &self.ports[packet.port].0;
            input.send_encoded(stream, &packet.encoded).await?;
            if packet.last_on_port {
                input.close_input(stream)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn text(timestamp: i64, value: &str) -> TimedPacket {
        TimedPacket {
            timestamp,
            value: json!(value),
        }
    }

    #[test]
    fn finite_batch_keeps_single_port_packet_order_and_payload() {
        let kinds = [("in".into(), PacketType::Text)].into();
        let inputs = [(
            "in".into(),
            vec![text(5, "first"), text(7, "字幕 with \"quotes\"")],
        )]
        .into();
        let batch = FiniteBatch::prepare("node", &kinds, inputs, 256).unwrap();

        assert_eq!(batch.packets.len(), 2);
        assert_eq!(batch.packets[0].timestamp, 5);
        assert!(!batch.packets[0].last_on_port);
        let last = &batch.packets[1];
        assert!(last.last_on_port);
        let wire: WirePacket = serde_json::from_slice(&last.encoded).unwrap();
        assert_eq!(wire.into_timed().unwrap(), text(7, "字幕 with \"quotes\""));
    }

    #[test]
    fn finite_batch_orders_equal_timestamps_by_port_and_rejects_repeats_on_one_port() {
        let kinds = [
            ("a".into(), PacketType::Text),
            ("b".into(), PacketType::Text),
        ]
        .into();
        let inputs = [
            ("a".into(), vec![text(5, "a5"), text(6, "a6")]),
            ("b".into(), vec![text(4, "b4"), text(5, "b5")]),
        ]
        .into();
        let batch = FiniteBatch::prepare("node", &kinds, inputs, 256).unwrap();
        let order: Vec<_> = batch
            .packets
            .iter()
            .map(|packet| (packet.timestamp, packet.port))
            .collect();
        assert_eq!(order, [(4, 1), (5, 0), (5, 1), (6, 0)]);

        let inputs = [("a".into(), vec![text(5, "first"), text(5, "repeat")])].into();
        let error = FiniteBatch::prepare("node", &kinds, inputs, 256)
            .err()
            .expect("repeated timestamps on a port must fail");
        assert!(
            error
                .to_string()
                .contains("input stream 'a' requires strictly increasing MediaPipe timestamps")
        );
    }
}
