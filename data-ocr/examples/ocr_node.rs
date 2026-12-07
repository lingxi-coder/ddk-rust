use std::{env, fs, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use data_graph::{DataGraph, END, ExecutionConfig, START};
use data_ocr::{OcrNode, OcrResult};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [library, models, image] = args.as_slice() else {
        return Err("usage: ocr_node NATIVE_LIBRARY MODELS_DIR JPEG_OR_PNG".into());
    };
    let graph = DataGraph::builder("ocr")
        .channels(&["image", "ocr"])
        .node(OcrNode::new("read_text", library, Path::new(models))?)
        .edge(START, "read_text")
        .edge("read_text", END)
        .build()?;
    let image = STANDARD.encode(fs::read(image)?);
    let state = graph
        .invoke(
            [("image".into(), json!([{"timestamp": 0, "value": image}]))].into(),
            ExecutionConfig::default(),
        )
        .await?;
    let result: OcrResult = serde_json::from_value(state["ocr"][0]["value"].clone())?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
