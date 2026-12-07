//! PP-OCRv5 through a native MediaPipe graph.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use data_graph::{Node, NodeContext, NodeOutput, Result};
use data_mediapipe::{MediaPipeNode, MediaPipeSession, PacketType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const GRAPH: &str = include_str!("../native/data_ocr/image_file.pbtxt");

/// Bounds relative to the upright image, with the origin at its top left.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Bounds {
    pub left: f32,
    pub top: f32,
    pub width: f32,
    pub height: f32,
}

/// One detected text region and its mean character confidence in `0..=1`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct TextRegion {
    pub text: String,
    pub confidence: f32,
    pub bounds: Bounds,
}

/// OCR results in reading order.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct OcrResult {
    pub text: String,
    pub regions: Vec<TextRegion>,
}

/// Data Graph node for JPEG and PNG packets. Native camera and texture streams
/// can feed `DataGraphPpOcr` directly inside their MediaPipe graph.
#[derive(Debug)]
pub struct OcrNode {
    inner: MediaPipeNode,
}

impl OcrNode {
    /// Creates an OCR node using prepared models and a dictionary in `models`.
    /// The host supplies trusted paths and a native session library that links
    /// the OCR calculators.
    pub fn new(
        name: impl Into<String>,
        library: impl Into<PathBuf>,
        models: &Path,
    ) -> Result<Self> {
        let name = name.into();
        let file = |filename: &str| {
            let path = models.join(filename);
            path.to_str()
                .map(|value| Value::String(value.into()))
                .ok_or_else(|| data_graph::GraphError::NodeExecutionFailed {
                    node: name.clone(),
                    message: format!("OCR asset path is not UTF-8: {}", path.display()),
                })
        };
        let detector = file("ppocr_det_nhwc.tflite")?;
        let recognizer = file("ppocr_rec_nhwc.tflite")?;
        let dictionary = file("ppocrv5_dict.txt")?;
        let inner = MediaPipeNode::from_pbtxt(name, library, GRAPH)
            .side_packet("detector_path", PacketType::Text, detector)
            .side_packet("recognizer_path", PacketType::Text, recognizer)
            .side_packet("dictionary_path", PacketType::Text, dictionary)
            .input("encoded_image", "image", PacketType::Bytes)
            .output("ocr_json", "ocr", PacketType::Json);
        Ok(Self { inner })
    }

    /// Bind the channel containing timed packets with base64 JPEG or PNG values.
    pub fn input(mut self, channel: &str) -> Self {
        self.inner = self
            .inner
            .input("encoded_image", channel, PacketType::Bytes);
        self
    }

    /// Bind the channel that receives timed [`OcrResult`] values.
    pub fn output(mut self, channel: &str) -> Self {
        self.inner = self.inner.output("ocr_json", channel, PacketType::Json);
        self
    }

    /// Keeps one native graph and its compiled models alive across images.
    pub async fn open_session(&self) -> Result<MediaPipeSession> {
        self.inner.open_session().await
    }
}

#[async_trait]
impl Node for OcrNode {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn description(&self) -> &str {
        "Recognize text with MediaPipe PP-OCRv5"
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.inner.execute(ctx).await
    }
}
