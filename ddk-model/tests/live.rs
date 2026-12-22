//! `LlmClientModel` with a real model, over each protocol its server speaks.
//!
//! ```sh
//! export LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit
//! cargo test --test live -- --ignored --test-threads=1
//! ```
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ddk_core::history::{ProviderOrigin, mark_origin};
use ddk_core::{
    ChoiceOption, Content, Decider, Effort, FinishReason, FunctionResponseData,
    GenerateContentConfig, Llm, LlmRequest, LlmResponse, Part,
};
use ddk_model::LlmClientModel;
use ddk_model::client::LlmClientBuilder;
use ddk_model::client::protocol::Region;
use ddk_model::client::reasoning::ReasoningSelection;
use futures::TryStreamExt;
use serde_json::json;

/// A picture whose left half is red and whose right half is blue.
const RED_AND_BLUE: &str = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAIAAAAlC+aJAAAAU0lEQVR42u3PMQ0AAAgDMCRMA\
                            v5VIQUJXHxNaqA1yav0vCoBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA\
                            QEBAQEBAQEBAQEBgcsCgyGA8UNexHIAAAAASUVORK5CYII=";

fn model(protocol: &str) -> LlmClientModel {
    let setting = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (server, name) = (setting("LIVE_MODEL_URL"), setting("LIVE_MODEL"));
    if protocol == "open_ai_chat" {
        return LlmClientModel::openai_compatible(&format!("{server}/v1"), &name).unwrap();
    }
    // llm-client adds the version for Anthropic's protocol, which also wants an output limit.
    let version = if protocol == "anthropic_messages" { "" } else { "/v1" };
    let profile = json!({
        "provider_id": "local", "profile_name": "local", "protocol": protocol,
        "base_url": format!("{server}{version}"), "auth": "none",
        "models": [{
            "display_model": name, "request_model": name, "billing_model": name,
            "metadata": { "applicationOutputTokens": 8_000 }
        }],
    });
    let client = LlmClientBuilder::new(&[serde_json::from_value(profile).unwrap()])
        .unwrap()
        .with_region(Region::International)
        .build()
        .unwrap();
    LlmClientModel::new(client, name).unwrap()
}

/// A number the model cannot know.
fn secret() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    format!("{:06}", now.as_micros() % 1_000_000)
}

/// A PDF page that says `text`.
fn pdf(text: &str) -> Vec<u8> {
    let page = format!("BT /F1 24 Tf 72 700 Td ({text}) Tj ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
         /Resources << /Font << /F1 5 0 R >> >> >>",
        &format!("<< /Length {} >>\nstream\n{page}\nendstream", page.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ];
    let (mut file, mut table) = ("%PDF-1.4\n".to_owned(), String::new());
    for (index, object) in objects.iter().enumerate() {
        table += &format!("{:010} 00000 n \n", file.len());
        file += &format!("{} 0 obj\n{object}\nendobj\n", index + 1);
    }
    let (start, size) = (file.len(), objects.len() + 1);
    file += &format!("xref\n0 {size}\n0000000000 65535 f \n{table}");
    file += &format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n");
    file.into_bytes()
}

fn says(text: &str) -> Content {
    Content::new("user").with_text(text)
}

fn thinks(effort: Effort) -> GenerateContentConfig {
    GenerateContentConfig { effort: Some(effort), ..Default::default() }
}

/// Streams the answer to `request`, checks that its pieces add up, and returns all of it.
async fn answer(model: &LlmClientModel, request: LlmRequest) -> LlmResponse {
    let mut responses: Vec<_> =
        model.generate_content(request, true).await.unwrap().try_collect().await.unwrap();
    let whole = responses.pop().unwrap();
    assert!(!whole.partial && responses.iter().all(|piece| piece.partial));
    let joined = |of: fn(&Part) -> Option<&str>, all: &[LlmResponse]| -> String {
        let parts = all.iter().flat_map(|one| &one.content.as_ref().unwrap().parts);
        parts.filter_map(of).collect()
    };
    let last = std::slice::from_ref(&whole);
    for of in [Part::text as fn(&Part) -> Option<&str>, thought] {
        assert_eq!(joined(of, &responses), joined(of, last));
    }
    let usage = whole.usage_metadata.as_ref().expect("the server counts tokens");
    assert!(usage.prompt_token_count > 0 && usage.candidates_token_count > 0, "{usage:?}");
    whole
}

fn thought(part: &Part) -> Option<&str> {
    match part {
        Part::Thinking { thinking, .. } => Some(thinking),
        _ => None,
    }
}

fn text(response: &LlmResponse) -> String {
    response.content.as_ref().unwrap().parts.iter().filter_map(Part::text).collect()
}

async fn converse(protocol: &str) {
    let model = model(protocol);

    // It thinks, calls a tool, and answers from what the tool returned.
    let mut request =
        LlmRequest::new(model.name(), vec![says("What is the access code of room 12?")])
            .with_config(thinks(Effort::Low));
    let declaration = json!({
        "name": "access_code",
        "description": "Looks up the access code of a room.",
        "parameters": {
            "type": "object",
            "properties": { "room": { "type": "integer" } },
            "required": ["room"]
        }
    });
    request.tools.insert("access_code".to_owned(), declaration);
    let called = answer(&model, request.clone()).await;
    let mut turn = called.content.unwrap();
    assert!(turn.parts.iter().any(|part| thought(part).is_some()), "no thinking: {turn:?}");
    let calls: Vec<_> = turn
        .parts
        .iter()
        .filter_map(|part| match part {
            Part::FunctionCall { name, args, id, .. } => Some((name.as_str(), args, id.clone())),
            _ => None,
        })
        .collect();
    let [("access_code", args, Some(id))] = &calls[..] else { panic!("{turn:?}") };
    assert_eq!(**args, json!({ "room": 12 }));
    let code = secret();
    let result = Part::FunctionResponse {
        function_response: FunctionResponseData::new("access_code", json!({ "code": code })),
        id: Some(id.clone()),
        annotations: None,
    };
    // As the runner marks an agent's own turns.
    mark_origin(&mut turn, Some(&ProviderOrigin::new("local", model.name())));
    let mut results = Content::new("function");
    results.parts.push(result);
    request.contents.extend([turn, results]);
    let told = answer(&model, request).await;
    assert!(text(&told).contains(&code), "{code} is missing: {told:?}");
    assert_eq!(told.finish_reason, Some(FinishReason::Stop));

    // It answers in the form it is given.
    let options = [
        ChoiceOption::new("billing", "Invoices, refunds and payment problems"),
        ChoiceOption::new("technical", "Errors, outages and how-to questions"),
    ];
    let decider = Decider::new(Arc::new(model.clone()));
    let decision = decider.decide_among(&options, "I was charged twice.").await.unwrap();
    assert_eq!(decision.choice, "billing", "{decision:?}");

    // It thinks as it is set to, unless a request asks for an effort.
    let quiet = model.clone().with_reasoning(ReasoningSelection::Disabled).unwrap();
    for (config, thinks) in [(Default::default(), false), (thinks(Effort::High), true)] {
        let question = says("What is 17 times 23?");
        let request = LlmRequest::new(quiet.name(), vec![question]).with_config(config);
        let told = answer(&quiet, request).await;
        assert!(text(&told).contains("391"), "{told:?}");
        let thoughts = told.content.iter().flat_map(|turn| &turn.parts).filter_map(thought);
        assert_eq!(thoughts.count() > 0, thinks, "{told:?}");
    }

    // It stops where it is told to.
    let short = GenerateContentConfig { max_output_tokens: Some(16), ..thinks(Effort::Low) };
    let count = says("Count from one to one hundred, in words.");
    let cut = answer(&model, LlmRequest::new(model.name(), vec![count]).with_config(short)).await;
    assert_eq!(cut.finish_reason, Some(FinishReason::MaxTokens), "{cut:?}");
}

/// It reads a picture and a document.
async fn read(protocol: &str) {
    let model = model(protocol);
    let code = secret();
    let mut question = says(
        "Which colour is the left half of the picture, and which number is in the document? \
         Answer with the colour and the number alone.",
    );
    let file = |mime_type: &str, data| Part::InlineData {
        mime_type: mime_type.to_owned(),
        data,
        uri: None,
        annotations: None,
    };
    question.parts.push(file("image/png", STANDARD.decode(RED_AND_BLUE).unwrap()));
    question.parts.push(file("application/pdf", pdf(&format!("Number {code}"))));
    let request = LlmRequest::new(model.name(), vec![question]).with_config(thinks(Effort::Low));
    let answer = text(&answer(&model, request).await);
    assert!(answer.to_lowercase().contains("red") && answer.contains(&code), "{code}: {answer}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn chat_completions() {
    converse("open_ai_chat").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn chat_completions_with_files() {
    read("open_ai_chat").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn anthropic_messages() {
    converse("anthropic_messages").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn anthropic_messages_with_files() {
    read("anthropic_messages").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn openai_responses() {
    converse("open_ai_responses").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn openai_responses_with_files() {
    read("open_ai_responses").await;
}
