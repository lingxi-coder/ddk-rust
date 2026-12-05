//! Native MediaPipe graphs as Data Graph nodes.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use data_graph::{GraphError, Node, NodeContext, NodeOutput, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod native;
mod session;
pub mod speech;

pub use native::PacketBytes;
use native::{NativeLibrary, NativeSession};
use session::FiniteBatch;
pub use session::{
    MediaPipeInput, MediaPipeOutput, MediaPipeSession, SendStatus, SessionEvent, SessionLimits,
    SessionPacket,
};

/// Packet representation at the boundary between Data Graph and MediaPipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PacketType {
    /// A UTF-8 string, carried as MediaPipe's std::string.
    Text,
    /// A native bool packet.
    Bool,
    /// A native int32_t packet.
    Int32,
    /// A finite native float packet.
    Float32,
    /// A base64 JSON string, carried as native bytes in a std::string.
    Bytes,
    /// A structured JSON value, carried as UTF-8 JSON in a std::string.
    Json,
}

/// One packet in a graph session or a Data Graph state channel. Timestamps
/// use microseconds and must strictly increase within each input stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimedPacket {
    pub timestamp: i64,
    pub value: Value,
}

/// A finite set of packets grouped by MediaPipe stream name.
pub type PacketBatch = BTreeMap<String, Vec<TimedPacket>>;

#[derive(Debug)]
struct StreamBinding {
    channel: String,
    packet_type: PacketType,
}

#[derive(Debug)]
enum GraphConfig {
    File(PathBuf),
    Inline(Arc<str>),
}

/// Runs a native MediaPipe CalculatorGraph with batch or streaming input and
/// output.
///
/// Direct session methods use graph stream names. When installed as a Data
/// Graph node, it reads and publishes a finite batch on each bound channel.
#[derive(Debug)]
pub struct MediaPipeNode {
    name: String,
    library: PathBuf,
    native_library: Arc<OnceLock<Arc<NativeLibrary>>>,
    config: GraphConfig,
    inputs: BTreeMap<String, StreamBinding>,
    outputs: BTreeMap<String, StreamBinding>,
    side_packets: BTreeMap<String, (PacketType, Value)>,
    limits: SessionLimits,
    watch_input_progress: bool,
}

impl MediaPipeNode {
    /// Creates a node using the native session library next to the runner
    /// executable. The runner's Bazel target builds both artifacts.
    pub fn new(
        name: impl Into<String>,
        runner: impl Into<PathBuf>,
        config: impl Into<PathBuf>,
    ) -> Self {
        let library = runner.into().with_file_name("libdata_mediapipe_session.so");
        Self::from_library(name, library, config)
    }

    /// Creates a node from a trusted native session library and a pbtxt file.
    pub fn from_library(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        config: impl Into<PathBuf>,
    ) -> Self {
        Self::with_graph(name, library, GraphConfig::File(config.into()))
    }

    /// Creates a node with inline text protobuf and a trusted native library.
    pub fn from_pbtxt(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        pbtxt: impl Into<String>,
    ) -> Self {
        Self::with_graph(name, library, GraphConfig::Inline(Arc::from(pbtxt.into())))
    }

    fn with_graph(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        config: GraphConfig,
    ) -> Self {
        Self {
            name: name.into(),
            library: library.into(),
            native_library: Arc::default(),
            config,
            inputs: BTreeMap::new(),
            outputs: BTreeMap::new(),
            side_packets: BTreeMap::new(),
            limits: SessionLimits::default(),
            watch_input_progress: false,
        }
    }

    /// Request readiness events from older native libraries when the graph
    /// supplies an explicit thread count and uses the built-in executor.
    /// Current native libraries signal input readiness automatically.
    pub fn with_input_progress_notifications(mut self) -> Self {
        self.watch_input_progress = true;
        self
    }

    /// Supplies an immutable input side packet for each run of this graph.
    pub fn side_packet(mut self, name: &str, kind: PacketType, value: Value) -> Self {
        self.side_packets.insert(name.to_owned(), (kind, value));
        self
    }

    pub fn with_session_limits(mut self, limits: SessionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Reads packets from a state channel and sends them to a graph input stream.
    pub fn input(mut self, stream: &str, channel: &str, packet_type: PacketType) -> Self {
        self.inputs.insert(
            stream.into(),
            StreamBinding {
                channel: channel.into(),
                packet_type,
            },
        );
        self
    }

    /// Writes a graph output stream's packets to a state channel.
    pub fn output(mut self, stream: &str, channel: &str, packet_type: PacketType) -> Self {
        self.outputs.insert(
            stream.into(),
            StreamBinding {
                channel: channel.into(),
                packet_type,
            },
        );
        self
    }

    fn error(&self, message: impl Into<String>) -> GraphError {
        node_error(&self.name, message)
    }

    fn input_types(&self) -> BTreeMap<String, PacketType> {
        self.inputs
            .iter()
            .map(|(stream, binding)| (stream.clone(), binding.packet_type))
            .collect()
    }

    /// Start a graph and return independent input and output handles.
    pub async fn open_session(&self) -> Result<MediaPipeSession> {
        self.open_session_with_inputs(self.input_types()).await
    }

    async fn open_session_with_inputs(
        &self,
        inputs: BTreeMap<String, PacketType>,
    ) -> Result<MediaPipeSession> {
        let (input_capacity, output_capacity) = self.limits.validate(&self.name)?;
        let outputs: BTreeMap<_, _> = self
            .outputs
            .iter()
            .map(|(stream, binding)| (stream, binding.packet_type))
            .collect();
        let side_packets = self
            .side_packets
            .iter()
            .map(|(name, (kind, value))| {
                let payload = Payload::from_value(*kind, value.clone())
                    .ok_or_else(|| self.error(format!("invalid {kind:?} side packet '{name}'")))?;
                Ok((name, payload))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut bindings = serde_json::json!({
            "inputs": inputs,
            "outputs": outputs,
        });
        if !side_packets.is_empty() {
            bindings["sidePackets"] = serde_json::json!(side_packets);
        }
        let bindings =
            serde_json::to_vec(&bindings).map_err(|error| self.error(error.to_string()))?;
        let (config, configuration_name) = match &self.config {
            GraphConfig::File(path) => {
                (GraphConfig::File(path.clone()), path.display().to_string())
            }
            GraphConfig::Inline(pbtxt) => (
                GraphConfig::Inline(Arc::clone(pbtxt)),
                "inline graph".into(),
            ),
        };
        let library = self.library.clone();
        let native_library = Arc::clone(&self.native_library);
        let max_packet_bytes = self.limits.max_packet_bytes;
        let watch_input_progress = self.watch_input_progress;
        let native = tokio::task::spawn_blocking(move || {
            let graph = match &config {
                GraphConfig::File(path) => Cow::Owned(
                    std::fs::read(path)
                        .map_err(|error| format!("cannot read '{}': {error}", path.display()))?,
                ),
                GraphConfig::Inline(pbtxt) => Cow::Borrowed(pbtxt.as_bytes()),
            };
            let library = if let Some(library) = native_library.get() {
                Arc::clone(library)
            } else {
                let path = std::path::absolute(library).map_err(|error| error.to_string())?;
                let library = Arc::new(NativeLibrary::load(&path)?);
                Arc::clone(native_library.get_or_init(|| library))
            };
            NativeSession::open(
                library,
                &graph,
                &bindings,
                input_capacity,
                output_capacity,
                max_packet_bytes,
                watch_input_progress,
            )
        })
        .await
        .map_err(|error| self.error(format!("cannot start MediaPipe session: {error}")))?
        .map_err(|error| {
            self.error(format!(
                "cannot open '{}' using '{}': {error}",
                configuration_name,
                self.library.display()
            ))
        })?;
        Ok(MediaPipeSession::new(
            self.name.clone(),
            native,
            inputs,
            outputs.into_keys().cloned().collect(),
            self.limits,
        ))
    }

    /// Supply a finite batch and receive results as the graph emits them.
    /// The input ports close automatically once their packets have been sent.
    pub async fn stream_once(&self, inputs: PacketBatch) -> Result<MediaPipeOutput> {
        let input_types = self.input_types();
        let batch = FiniteBatch::prepare(
            &self.name,
            &input_types,
            inputs,
            self.limits.max_packet_bytes,
        )?;
        let (input, output) = self.open_session_with_inputs(input_types).await?.split();
        tokio::spawn(batch.feed(input));
        Ok(output)
    }

    /// Supply a finite batch and collect the complete result.
    pub async fn run_once(&self, inputs: PacketBatch) -> Result<PacketBatch> {
        self.stream_once(inputs).await?.collect().await
    }

    fn state_inputs(&self, ctx: &NodeContext) -> Result<PacketBatch> {
        let mut channels = BTreeSet::new();
        for binding in self.outputs.values() {
            if !channels.insert(&binding.channel) {
                return Err(self.error(format!(
                    "multiple output streams write to channel '{}'",
                    binding.channel
                )));
            }
        }
        let mut inputs = PacketBatch::new();
        for (stream, binding) in &self.inputs {
            let value = ctx.get(&binding.channel).ok_or_else(|| {
                self.error(format!("missing input channel '{}'", binding.channel))
            })?;
            let packets = Vec::<TimedPacket>::deserialize(value).map_err(|error| {
                self.error(format!(
                    "invalid packets on input channel '{}': {error}",
                    binding.channel
                ))
            })?;
            inputs.insert(stream.clone(), packets);
        }

        Ok(inputs)
    }

    fn state_outputs(&self, results: PacketBatch) -> Result<NodeOutput> {
        let mut output = NodeOutput::new();
        for (stream, packets) in results {
            let channel = &self.outputs[&stream].channel;
            let value =
                serde_json::to_value(packets).map_err(|error| self.error(error.to_string()))?;
            output.updates.insert(channel.clone(), value);
        }
        Ok(output)
    }
}

fn node_error(node: &str, message: impl Into<String>) -> GraphError {
    GraphError::NodeExecutionFailed {
        node: node.to_owned(),
        message: message.into(),
    }
}

#[async_trait]
impl Node for MediaPipeNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        "Run a native MediaPipe CalculatorGraph"
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.state_outputs(self.run_once(self.state_inputs(ctx)?).await?)
    }
}

#[derive(Serialize, Deserialize)]
struct WirePacket {
    // Protobuf JSON's decimal representation preserves the full int64 range.
    timestamp: String,
    #[serde(flatten)]
    payload: Payload,
}

impl WirePacket {
    fn into_timed(self) -> std::result::Result<TimedPacket, String> {
        let timestamp = self
            .timestamp
            .parse()
            .map_err(|error| format!("invalid MediaPipe packet timestamp: {error}"))?;
        Ok(TimedPacket {
            timestamp,
            value: self.payload.into_value()?,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Payload {
    Text(String),
    Flag(bool),
    Integer(i32),
    Single(f32),
    Bytes(String),
    Json(String),
}

impl Payload {
    fn from_value(packet_type: PacketType, value: Value) -> Option<Self> {
        match (packet_type, value) {
            (PacketType::Text, Value::String(text)) => Some(Self::Text(text)),
            (PacketType::Bytes, Value::String(bytes)) => Some(Self::Bytes(bytes)),
            (PacketType::Json, value) => serde_json::to_string(&value).ok().map(Self::Json),
            (PacketType::Bool, Value::Bool(flag)) => Some(Self::Flag(flag)),
            (PacketType::Int32, Value::Number(number)) => {
                let integer = i32::try_from(number.as_i64()?).ok()?;
                Some(Self::Integer(integer))
            }
            (PacketType::Float32, Value::Number(number)) => {
                let single = number.as_f64()? as f32;
                single.is_finite().then_some(Self::Single(single))
            }
            _ => None,
        }
    }

    fn into_value(self) -> std::result::Result<Value, String> {
        Ok(match self {
            Self::Text(text) | Self::Bytes(text) => Value::from(text),
            Self::Flag(flag) => Value::from(flag),
            Self::Integer(integer) => Value::from(integer),
            Self::Single(single) => Value::from(single),
            Self::Json(json) => serde_json::from_str(&json)
                .map_err(|error| format!("invalid MediaPipe JSON packet: {error}"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_packets_match_protobuf_json() {
        for (kind, value, field) in [
            (PacketType::Text, json!("한글"), "text"),
            (PacketType::Bool, json!(false), "flag"),
            (PacketType::Int32, json!(0), "integer"),
            (PacketType::Float32, json!(1.25), "single"),
            (PacketType::Bytes, json!("AP/+"), "bytes"),
        ] {
            let timestamp = "9007199254740993";
            let packet = WirePacket {
                timestamp: timestamp.into(),
                payload: Payload::from_value(kind, value.clone()).unwrap(),
            };
            let wire = serde_json::to_value(packet).unwrap();
            assert_eq!(wire, json!({"timestamp": timestamp, field: value}));
            let decoded: WirePacket = serde_json::from_value(wire).unwrap();
            assert_eq!(decoded.timestamp, timestamp);
            assert_eq!(decoded.payload.into_value().unwrap(), value);
        }
    }

    #[test]
    fn structured_packet_uses_a_native_json_string() {
        let value = json!({"text": "你好", "emotion": "neutral"});
        let payload = Payload::from_value(PacketType::Json, value.clone()).unwrap();
        let wire = serde_json::to_value(payload).unwrap();
        assert!(wire["json"].is_string());
        let decoded: Payload = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded.into_value().unwrap(), value);
    }
}
