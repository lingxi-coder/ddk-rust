use std::path::Path;

use data_graph::{DataGraph, END, ExecutionConfig, START};
use data_mediapipe::{MediaPipeNode, PacketType};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runner = std::env::args_os()
        .nth(1)
        .ok_or("pass the native MediaPipe runner path")?;
    let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/presence.pbtxt");
    let node = MediaPipeNode::new("mediapipe", runner, config)
        .input("in", "input", PacketType::Text)
        .output("out", "output", PacketType::Text)
        .output("present", "present", PacketType::Bool);
    let graph = DataGraph::builder("packet-presence")
        .channels(&["input", "output", "present"])
        .node(node)
        .edge(START, "mediapipe")
        .edge("mediapipe", END)
        .build()?;
    let state = graph
        .invoke(
            [("input".into(), json!([{"timestamp": 20, "value": "hello"}]))].into(),
            ExecutionConfig::new("example"),
        )
        .await?;
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}
