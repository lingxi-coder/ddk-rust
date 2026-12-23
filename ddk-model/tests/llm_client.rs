//! `LlmClientModel` against a scripted transport: what is sent, and what an agent gets back.
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ddk_core::history::{ProviderOrigin, mark_origin};
use ddk_core::intra_compaction::COMPACTION_REQUEST_KEY;
use ddk_core::{
    BudgetTracker, Content, ContextLimits, DataLocality, Effort, ErrorCategory, FinishReason,
    FunctionResponseData, GenerateContentConfig, InlineDataPart, Llm, LlmRequest, LlmResponse,
    ModelCallScope, Part, RunBudget, ToolResultStatus,
};
use ddk_model::client::hosted_search::SearchResultEntry;
use ddk_model::client::protocol::{
    AuthStrategy, JsonPayload, LlmError, ProviderProfile, Region, Secret, WebSearchConfig,
};
use ddk_model::client::reasoning::ReasoningSelection;
use ddk_model::client::{
    HttpRequest, LlmClientBuilder, RequestOptions, StreamResponse, Transport, builtin_providers,
};
use ddk_model::{LlmClientModel, RetryPolicy, WebSearchResults};
use futures::{StreamExt, TryStreamExt, stream};
use serde_json::{Value, json};
use tokio::time::Instant;

enum Reply {
    /// A whole streamed answer.
    Answer(String),
    /// The start of an answer, then a lost connection.
    Broken(String),
    /// The start of an answer, then nothing; sets the flag when the body is dropped.
    Silent(String, Arc<AtomicBool>),
    /// No answer at all; sets the flag when nobody waits for it any more.
    Nothing(Arc<AtomicBool>),
    /// An error status with these headers and this body.
    Status(u16, Vec<(&'static str, &'static str)>, Value),
}

#[derive(Default)]
struct Scripted {
    replies: Mutex<VecDeque<Reply>>,
    bodies: Mutex<Vec<Value>>,
}

struct SetOnDrop(Arc<AtomicBool>);
impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Transport for Scripted {
    async fn send(&self, request: HttpRequest) -> Result<StreamResponse, LlmError> {
        self.bodies.lock().unwrap().push(serde_json::from_slice(&request.body).unwrap());
        let reply = self.replies.lock().unwrap().pop_front().expect("no scripted reply left");
        let events = vec![("content-type".to_owned(), "text/event-stream".to_owned())];
        Ok(match reply {
            Reply::Answer(body) => StreamResponse {
                status: 200,
                headers: events,
                body: stream::iter([Ok(Bytes::from(body))]).boxed(),
            },
            Reply::Broken(body) => StreamResponse {
                status: 200,
                headers: events,
                body: stream::iter([
                    Ok(Bytes::from(body)),
                    Err(LlmError::Transport { message: "connection reset".into() }),
                ])
                .boxed(),
            },
            Reply::Silent(body, dropped) => {
                let held = SetOnDrop(dropped);
                StreamResponse {
                    status: 200,
                    headers: events,
                    body: stream::iter([Ok(Bytes::from(body))])
                        .chain(stream::once(async move {
                            let _held = held;
                            std::future::pending().await
                        }))
                        .boxed(),
                }
            }
            Reply::Nothing(dropped) => {
                let _held = SetOnDrop(dropped);
                std::future::pending().await
            }
            Reply::Status(status, headers, body) => StreamResponse {
                status,
                headers: headers
                    .into_iter()
                    .chain([("content-type", "application/json")])
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
                body: stream::iter([Ok(Bytes::from(body.to_string()))]).boxed(),
            },
        })
    }
}

fn profile(provider: &str, protocol: &str, base_url: &str) -> ProviderProfile {
    serde_json::from_value(json!({
        "provider_id": provider, "profile_name": provider, "protocol": protocol,
        "base_url": base_url, "auth": "none",
        "models": [{
            "display_model": "m", "request_model": "m-1", "billing_model": "m-1",
            "metadata": {"contextWindowTokens": 200_000, "applicationOutputTokens": 8_000}
        }]
    }))
    .unwrap()
}

fn model(replies: impl IntoIterator<Item = Reply>) -> (LlmClientModel, Arc<Scripted>) {
    served(profile("anthropic", "anthropic_messages", "https://api.anthropic.com"), replies)
}

/// The first model of `profile`, which answers with `replies`.
fn served(
    profile: ProviderProfile,
    replies: impl IntoIterator<Item = Reply>,
) -> (LlmClientModel, Arc<Scripted>) {
    let http = Arc::new(Scripted::default());
    http.replies.lock().unwrap().extend(replies);
    let region = profile.regions.first().copied().unwrap_or(Region::International);
    let model = profile.models[0].display_model.clone();
    let client = LlmClientBuilder::with_transport(http.clone(), &[profile])
        .with_region(region)
        .build()
        .unwrap();
    (LlmClientModel::new(client, model).unwrap(), http)
}

fn sse(events: impl IntoIterator<Item = Value>) -> String {
    events
        .into_iter()
        .map(|event| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap()))
        .collect()
}

fn start() -> Value {
    json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant",
        "model":"m-1","content":[],"stop_reason":null,"stop_sequence":null,
        "usage":{"input_tokens":5,"cache_read_input_tokens":70,"cache_creation_input_tokens":25,
            "output_tokens":1}}})
}

fn block(index: usize, block: Value, deltas: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let mut events =
        vec![json!({"type":"content_block_start","index":index,"content_block":block})];
    events.extend(
        deltas
            .into_iter()
            .map(|delta| json!({"type":"content_block_delta","index":index,"delta":delta})),
    );
    events.push(json!({"type":"content_block_stop","index":index}));
    events
}

fn text_block(index: usize, pieces: &[&str]) -> Vec<Value> {
    let deltas = pieces.iter().map(|text| json!({"type":"text_delta","text":text}));
    block(index, json!({"type":"text","text":""}), deltas)
}

fn end(reason: &str) -> Vec<Value> {
    vec![
        json!({"type":"message_delta","delta":{"stop_reason":reason,"stop_sequence":null},
            "usage":{"output_tokens":9}}),
        json!({"type":"message_stop"}),
    ]
}

fn says(pieces: &[&str]) -> String {
    sse([start()].into_iter().chain(text_block(0, pieces)).chain(end("end_turn")))
}

/// Sealed reasoning, a sentence, and two tool calls.
fn calls_two_tools() -> String {
    let call = |index, id, city| {
        let input = json!({"city": city}).to_string();
        block(
            index,
            json!({"type":"tool_use","id":id,"name":"weather","input":{}}),
            [json!({"type":"input_json_delta","partial_json":input})],
        )
    };
    sse([start()]
        .into_iter()
        .chain(block(0, json!({"type":"redacted_thinking","data":"SEALED"}), []))
        .chain(text_block(1, &["Let me look."]))
        .chain(call(2, "toolu_1", "Paris"))
        .chain(call(3, "toolu_2", "Rome"))
        .chain(end("tool_use")))
}

/// A whole answer of the Chat Completions API that says `delta`.
fn chat_says(delta: Value) -> Reply {
    let finish = if delta.get("tool_calls").is_some() { "tool_calls" } else { "stop" };
    let said = json!({"choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
    Reply::Answer(format!("data: {said}\n\ndata: [DONE]\n\n"))
}

fn ask(contents: Vec<Content>) -> LlmRequest {
    LlmRequest::new("m", contents)
}

fn hello() -> LlmRequest {
    ask(vec![Content::new("user").with_text("hello")])
}

fn with_effort(mut request: LlmRequest, effort: Effort) -> LlmRequest {
    request.config = Some(GenerateContentConfig { effort: Some(effort), ..Default::default() });
    request
}

async fn all(model: &LlmClientModel, request: LlmRequest, stream: bool) -> Vec<LlmResponse> {
    model.generate_content(request, stream).await.unwrap().try_collect().await.unwrap()
}

async fn fails(model: &LlmClientModel, request: LlmRequest, stream: bool) -> ddk_core::AdkError {
    match model.generate_content(request, stream).await {
        Err(error) => error,
        Ok(answer) => answer.try_collect::<Vec<_>>().await.expect_err("the call succeeds"),
    }
}

fn texts(responses: &[LlmResponse]) -> Vec<&str> {
    let parts = responses.iter().flat_map(|response| &response.content.as_ref().unwrap().parts);
    parts.filter_map(|part| part.text()).collect()
}

fn call_id(part: &Part) -> Option<&str> {
    match part {
        Part::FunctionCall { id, .. } => id.as_deref(),
        _ => None,
    }
}

fn answer_to(id: &str, response: Value) -> Part {
    Part::FunctionResponse {
        function_response: FunctionResponseData::new("weather", response),
        id: Some(id.to_owned()),
        annotations: None,
    }
}

/// Runs the tool round and returns the history up to the tool's answers.
async fn after_tools(model: &LlmClientModel) -> Vec<Content> {
    let mut turn = all(model, hello(), true).await.pop().unwrap().content.unwrap();
    // As the runner marks an agent's own turns.
    mark_origin(&mut turn, Some(&ProviderOrigin::new("anthropic", "m-1")));
    let mut failed = answer_to("toolu_2", json!("no such city"));
    failed.set_tool_result_status(ToolResultStatus::Failed, None);
    let mut answers = Content::new("function");
    answers.parts = vec![answer_to("toolu_1", json!({"sky": "clear"})), failed];
    vec![Content::new("user").with_text("hello"), turn, answers]
}

#[tokio::test]
async fn a_streamed_answer_ends_with_the_whole_of_it() {
    let (model, http) = model([Reply::Answer(says(&["Good ", "morning"]))]);
    let mut request = ask(vec![
        Content::new("system").with_text("Be brief."),
        Content::new("user").with_text("hello"),
    ]);
    request.config = Some(GenerateContentConfig {
        top_p: Some(0.9),
        max_output_tokens: Some(100),
        stop_sequences: vec!["END".into()],
        ..GenerateContentConfig::default()
    });
    let responses = all(&model, request, true).await;
    assert_eq!(texts(&responses), ["Good ", "morning", "Good morning"]);
    let (last, deltas) = responses.split_last().unwrap();
    assert!(deltas.iter().all(|delta| delta.partial && !delta.turn_complete));
    assert!(!last.partial && last.turn_complete);
    assert_eq!(last.finish_reason, Some(FinishReason::Stop));
    assert_eq!((last.model.as_deref(), last.provider.as_deref()), (Some("m-1"), Some("anthropic")));
    assert_eq!(last.provider_metadata.as_ref().unwrap()["content_complete"], true);
    let usage = last.usage_metadata.as_ref().unwrap();
    assert_eq!((usage.prompt_token_count, usage.candidates_token_count), (100, 9));
    assert_eq!(usage.cache_read_input_token_count, Some(70));
    assert_eq!(usage.cache_creation_input_token_count, Some(25));

    let sent = &http.bodies.lock().unwrap()[0];
    assert_eq!(sent["model"], "m-1");
    assert_eq!(sent["system"][0]["text"], "Be brief.");
    assert_eq!(sent["messages"].as_array().unwrap().len(), 1);
    assert_eq!((&sent["top_p"], &sent["max_tokens"]), (&json!(0.9), &json!(100)));
    assert_eq!(sent["stop_sequences"], json!(["END"]));
    assert_eq!(sent["cache_control"]["type"], "ephemeral");
}

#[tokio::test]
async fn without_streaming_only_the_whole_answer_arrives() {
    let (model, _) = model([Reply::Answer(says(&["Good ", "morning"]))]);
    let responses = all(&model, hello(), false).await;
    assert_eq!(texts(&responses), ["Good morning"]);
}

#[tokio::test]
async fn sealed_reasoning_returns_unchanged_with_the_tool_answers() {
    let (model, http) = model([Reply::Answer(calls_two_tools()), Reply::Answer(says(&["ok"]))]);
    let history = after_tools(&model).await;
    let calls: Vec<_> = history[1].parts.iter().filter_map(call_id).collect();
    assert_eq!(calls, ["toolu_1", "toolu_2"]);
    all(&model, ask(history), true).await;

    let sent = &http.bodies.lock().unwrap()[1]["messages"];
    assert_eq!(sent[1]["content"][0], json!({"type":"redacted_thinking","data":"SEALED"}));
    assert_eq!(sent[1]["content"].as_array().unwrap().len(), 4);
    let answers = sent[2]["content"].as_array().unwrap();
    assert_eq!(answers[0]["tool_use_id"], "toolu_1");
    assert_eq!(answers[0]["content"], r#"{"sky":"clear"}"#);
    assert!(answers[0].get("is_error").is_none());
    assert_eq!(
        (&answers[1]["content"], &answers[1]["is_error"]),
        (&json!("no such city"), &json!(true))
    );
}

#[tokio::test]
async fn tool_answers_are_sent_in_the_order_of_the_calls() {
    let (model, http) = model([Reply::Answer(calls_two_tools()), Reply::Answer(says(&["ok"]))]);
    let mut history = after_tools(&model).await;
    // The second call was done first, as the session has it, and the person has said more since.
    let mut first = history.pop().unwrap();
    let second = Content { role: first.role.clone(), parts: vec![first.parts.pop().unwrap()] };
    history.extend([second, Content::new("user").with_text("and?"), first]);
    all(&model, ask(history), true).await;
    let sent = &http.bodies.lock().unwrap()[1]["messages"];
    let answers = sent[2]["content"].as_array().unwrap();
    let ids: Vec<_> = answers.iter().map(|block| block["tool_use_id"].as_str()).collect();
    assert_eq!(ids, [Some("toolu_1"), Some("toolu_2"), None]);
    assert_eq!((&answers[2]["text"], sent.as_array().unwrap().len()), (&json!("and?"), 3));
}

#[tokio::test]
async fn a_turn_changed_after_the_model_wrote_it_is_sent_as_changed() {
    let ok = || Reply::Answer(says(&["ok"]));
    let (model, http) = model([Reply::Answer(calls_two_tools()), ok(), ok(), ok()]);
    let history = after_tools(&model).await;

    // One call removed and the other's input changed: the reasoning still returns.
    let mut cut = history.clone();
    cut[1].parts.retain(|part| call_id(part) != Some("toolu_2"));
    cut[2].parts.truncate(1);
    for part in &mut cut[1].parts {
        if let Part::FunctionCall { args, .. } = part {
            *args = json!({"city": "Lyon"});
        }
    }
    all(&model, ask(cut), true).await;
    // The agent gave the second call another ID: it goes by that one in both places.
    let mut renamed = history.clone();
    for part in renamed.iter_mut().flat_map(|content| &mut content.parts) {
        if let Part::FunctionCall { id, .. } | Part::FunctionResponse { id, .. } = part
            && id.as_deref() == Some("toolu_2")
        {
            *id = Some("toolu_2_2".into());
        }
    }
    all(&model, ask(renamed), true).await;
    // Text rewritten, by a hook for example: the change is sent, in the text's place.
    let mut rewritten = history;
    for part in &mut rewritten[1].parts {
        if let Part::Text { text } = part {
            *text = "[removed]".into();
        }
    }
    all(&model, ask(rewritten), true).await;

    let sent = http.bodies.lock().unwrap();
    let turn = sent[1]["messages"][1]["content"].as_array().unwrap();
    assert_eq!(turn.len(), 3);
    assert_eq!(turn[0]["data"], "SEALED");
    assert_eq!(turn[2]["input"], json!({"city": "Lyon"}));
    let turn = sent[2]["messages"][1]["content"].as_array().unwrap();
    assert_eq!((turn.len(), &turn[0]["data"]), (4, &json!("SEALED")));
    assert_eq!((&turn[2]["id"], &turn[3]["id"]), (&json!("toolu_1"), &json!("toolu_2_2")));
    assert_eq!(sent[2]["messages"][2]["content"][1]["tool_use_id"], "toolu_2_2");
    let turn = sent[3]["messages"][1]["content"].as_array().unwrap();
    assert_eq!(turn.len(), 4);
    assert_eq!((&turn[0]["data"], &turn[1]["text"]), (&json!("SEALED"), &json!("[removed]")));
    assert_eq!((&turn[2]["id"], &turn[3]["id"]), (&json!("toolu_1"), &json!("toolu_2")));
}

#[tokio::test]
async fn another_models_sealed_reasoning_is_left_out() {
    let (model, http) = model([Reply::Answer(calls_two_tools()), Reply::Answer(says(&["ok"]))]);
    let mut history = after_tools(&model).await;
    mark_origin(&mut history[1], Some(&ProviderOrigin::new("anthropic", "another-model")));
    all(&model, ask(history), true).await;
    let sent = http.bodies.lock().unwrap()[1].to_string();
    assert!(!sent.contains("SEALED") && sent.contains("Let me look.") && sent.contains("toolu_1"));
}

#[tokio::test]
async fn thinking_without_a_signature_does_not_block_the_conversation() {
    let (model, http) = model([Reply::Answer(says(&["ok"]))]);
    let thinking = Part::Thinking { thinking: "Hm".into(), signature: None };
    let turn = |parts| Content { role: "model".into(), parts };
    let history = vec![
        Content::new("user").with_text("one"),
        turn(vec![thinking.clone(), Part::Text { text: "two".into() }]),
        Content::new("user").with_text("three"),
        turn(vec![thinking]),
        Content::new("user").with_text("four"),
    ];
    all(&model, ask(history), true).await;
    let sent = http.bodies.lock().unwrap()[0]["messages"].to_string();
    assert!(!sent.contains("thinking") && sent.contains("two") && sent.contains("four"), "{sent}");
}

/// Anthropic's answer to thinking that it produced after another conversation.
fn refused() -> Reply {
    let message = "messages.1.content.0: Invalid `signature` in `thinking` block. The block is \
                   bound to a different conversation. Remove the block, or set \
                   `thinking.block_binding.prefix_mismatch_behavior` to \"drop_block\".";
    let error = json!({"type":"invalid_request_error","message":message});
    Reply::Status(400, vec![], json!({"type":"error","error":error}))
}

/// A turn of the model that starts with a thought its provider has signed.
fn thought(signature: &str, text: &str) -> Content {
    let thinking = Part::Thinking { thinking: "Hm".into(), signature: Some(signature.into()) };
    let mut turn = Content::new("model").with_text(text);
    turn.parts.insert(0, thinking);
    mark_origin(&mut turn, Some(&ProviderOrigin::new("anthropic", "m-1")));
    turn
}

#[tokio::test(start_paused = true)]
async fn thinking_the_provider_refuses_stays_out_of_the_conversation() {
    let ok = || Reply::Answer(says(&["ok"]));
    let (model, http) = model([refused(), ok(), ok()]);
    let model = model.with_retry(RetryPolicy::none());
    let user = |text| Content::new("user").with_text(text);
    let mut history = vec![user("one"), thought("old", "two"), user("three")];
    let started = Instant::now();
    assert_eq!(texts(&all(&model, ask(history.clone()), true).await), ["ok", "ok"]);
    // What the model thinks from then on is about the conversation as it is now.
    history.extend([thought("new", "four"), user("five")]);
    all(&model.clone(), ask(history), true).await;
    assert_eq!(started.elapsed(), Duration::ZERO);

    let bodies = http.bodies.lock().unwrap();
    let sent = |body: &Value, what: &str| body["messages"].to_string().contains(what);
    let thoughts: Vec<_> =
        bodies.iter().map(|body| (sent(body, "\"old\""), sent(body, "\"new\""))).collect();
    assert_eq!(thoughts, [(true, false), (false, false), (false, true)]);
    assert!(bodies.iter().all(|body| sent(body, "two")));
}

#[tokio::test]
async fn a_turn_goes_back_whole_or_without_its_thoughts_and_the_blank_text_between_them() {
    let empty = json!({"type":"thinking","thinking":"","signature":""});
    let nothing = json!({"type":"thinking_delta","thinking":""});
    let signature = json!({"type":"signature_delta","signature":"sealed"});
    let redacted = json!({"type":"redacted_thinking","data":"redacted"});
    let call = json!({"type":"tool_use","id":"toolu_1","name":"weather","input":{}});
    let turn = sse([start()]
        .into_iter()
        .chain(block(0, empty, [nothing, signature]))
        .chain(text_block(1, &["\n\n"]))
        .chain(block(2, redacted.clone(), []))
        .chain(block(3, call.clone(), []))
        .chain(end("tool_use")));
    let ok = || Reply::Answer(says(&["ok"]));
    let (model, http) = model([Reply::Answer(turn), ok(), refused(), ok()]);
    let mut whole = after_tools(&model).await;
    whole[2].parts.truncate(1);
    // As the runner leaves a turn once what the model thought about is summed up.
    let mut summed_up = whole.clone();
    summed_up[1].parts.retain(|part| !matches!(part, Part::Thinking { .. }));
    all(&model, ask(summed_up), true).await;
    all(&model, ask(whole), true).await;

    let bodies = http.bodies.lock().unwrap();
    let sent: Vec<_> = bodies[1..].iter().map(|body| &body["messages"][1]["content"]).collect();
    let sealed = json!({"type":"thinking","thinking":"","signature":"sealed"});
    let blank = json!({"type":"text","text":"\n\n"});
    let without = json!([call]);
    assert_eq!(sent, [&without, &json!([sealed, blank, redacted, call]), &without]);
}

#[tokio::test]
async fn a_model_thinks_as_it_is_set_to_unless_a_request_asks_for_an_effort() {
    use ReasoningSelection::{Disabled, Level, TokenBudget};
    let anything = json!({});
    let budget = json!({"modes": ["enabled", "disabled"], "effort": {"support": "unsupported"},
        "budget": {"support": "supported", "min_tokens": 1024}});
    let on = |tokens: u32| json!({"type": "enabled", "budget_tokens": tokens});
    let adaptive = json!({"type": "adaptive"});
    let with = |features: &Value, replies: Vec<Reply>| {
        let mut one = profile("anthropic", "anthropic_messages", "https://api.anthropic.com");
        one.models[0].info.features = serde_json::from_value(features.clone()).unwrap();
        served(one, replies)
    };
    for (features, own, effort, thinking, level) in [
        (&anything, Disabled, None, json!({"type": "disabled"}), Value::Null),
        (&anything, Level("xhigh".into()), None, adaptive.clone(), json!("xhigh")),
        (&anything, Disabled, Some(Effort::Low), adaptive, json!("low")),
        // This model has no efforts, so its own setting holds.
        (&budget, TokenBudget(2048), Some(Effort::Low), on(2048), Value::Null),
    ] {
        let (model, http) = with(features, vec![Reply::Answer(says(&["ok"]))]);
        let model = model.with_reasoning(own.clone()).unwrap();
        let mut request = hello();
        request.config = Some(GenerateContentConfig { effort, ..Default::default() });
        all(&model, request, true).await;
        let sent = &http.bodies.lock().unwrap()[0];
        let sent = (&sent["thinking"], &sent["output_config"]["effort"]);
        assert_eq!(sent, (&thinking, &level), "{own:?} and {effort:?}");
    }
    for own in [Level("high".into()), TokenBudget(100)] {
        let error = with(&budget, vec![]).0.with_reasoning(own).unwrap_err();
        assert!(error.message.contains("m-1"), "{error}");
    }
}

#[tokio::test]
async fn openai_hands_out_the_reasoning_itself_where_a_model_has_any() {
    let done = json!({"type":"response.completed","response":{"id":"resp_1","model":"m-1",
        "status":"completed","output":[]}});
    let all_of_it = (json!(false), json!(["reasoning.encrypted_content"]));
    let default = (Value::Null, Value::Null);
    for (reasoning, sent) in
        [("supported", all_of_it), ("unsupported", default.clone()), ("unknown", default)]
    {
        let mut one = profile("openai", "open_ai_responses", "https://api.openai.com/v1");
        one.models[0].capability_support =
            Some(serde_json::from_value(json!({"reasoning": reasoning})).unwrap());
        let (model, http) = served(one, [Reply::Answer(sse([done.clone()]))]);
        all(&model, hello(), true).await;
        let body = &http.bodies.lock().unwrap()[0];
        assert_eq!((body["store"].clone(), body["include"].clone()), sent, "{reasoning}");
    }
}

#[tokio::test]
async fn deepseek_and_kimi_get_their_reasoning_back() {
    for name in ["deepseek", "kimi"] {
        let mut one = builtin_providers().unwrap().into_iter();
        let mut one = one.find(|one| one.profile_name == name).unwrap();
        one.auth = AuthStrategy::None;
        let call = json!({"index":0,"id":"call_1","type":"function",
            "function":{"name":"weather","arguments":"{\"city\":\"Paris\"}"}});
        let (model, http) = served(
            one,
            [
                chat_says(json!({"reasoning_content": "Look it up.", "tool_calls": [call]})),
                chat_says(json!({"content": "Clear."})),
            ],
        );
        let turn = all(&model, hello(), true).await.pop().unwrap().content.unwrap();
        let mut answer = Content::new("function");
        answer.parts.push(answer_to("call_1", json!({"sky": "clear"})));
        all(&model, ask(vec![Content::new("user").with_text("hello"), turn, answer]), true).await;
        let sent = &http.bodies.lock().unwrap()[1]["messages"][1];
        assert_eq!(sent["reasoning_content"], "Look it up.", "{name}: {sent}");
    }
}

#[tokio::test]
async fn calls_a_server_sends_without_an_id_get_one_each() {
    let call = |index, city| {
        let arguments = json!({"city": city}).to_string();
        json!({"index":index,"type":"function",
            "function":{"name":"weather","arguments":arguments}})
    };
    let (model, http) = served(
        profile("local", "open_ai_chat", "http://localhost:8080/v1"),
        [
            chat_says(json!({"tool_calls": [call(0, "Paris"), call(1, "Rome")]})),
            chat_says(json!({"content": "Clear, and rain."})),
        ],
    );
    let turn = all(&model, hello(), true).await.pop().unwrap().content.unwrap();
    let ids: Vec<_> = turn.parts.iter().filter_map(call_id).map(str::to_owned).collect();
    assert!(ids.len() == 2 && ids[0] != ids[1] && !ids.contains(&String::new()), "{ids:?}");
    let mut answers = Content::new("function");
    answers.parts = vec![answer_to(&ids[1], json!("rain")), answer_to(&ids[0], json!("clear"))];
    all(&model, ask(vec![Content::new("user").with_text("hello"), turn, answers]), true).await;

    let sent = &http.bodies.lock().unwrap()[1]["messages"];
    for (at, sky) in ["clear", "rain"].into_iter().enumerate() {
        assert_eq!(sent[1]["tool_calls"][at]["id"], ids[at]);
        let answer = &sent[2 + at];
        assert_eq!((&answer["tool_call_id"], &answer["content"]), (&json!(ids[at]), &json!(sky)));
    }
}

fn overloaded() -> Reply {
    let body = json!({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}});
    Reply::Status(529, vec![], body)
}

#[tokio::test(start_paused = true)]
async fn a_failing_provider_is_asked_again_and_the_caller_sees_one_answer() {
    let (model, http) =
        model([overloaded(), Reply::Broken(sse([start()])), Reply::Answer(says(&["ok"]))]);
    let started = Instant::now();
    assert_eq!(texts(&all(&model, hello(), true).await), ["ok", "ok"]);
    assert_eq!(started.elapsed(), Duration::from_millis(500 + 1000));
    assert_eq!(http.bodies.lock().unwrap().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn an_answer_the_caller_already_has_part_of_is_not_asked_for_again() {
    let begun = || {
        let open = json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}});
        let delta = json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Good "}});
        Reply::Broken(sse([start(), open, delta]))
    };
    let (streaming, http) = model([begun()]);
    let mut answer = streaming.generate_content(hello(), true).await.unwrap();
    assert_eq!(texts(&[answer.next().await.unwrap().unwrap()]), ["Good "]);
    let error = answer.next().await.unwrap().unwrap_err();
    assert_eq!(error.category, ErrorCategory::Unavailable);
    assert!(answer.next().await.is_none());
    assert_eq!(http.bodies.lock().unwrap().len(), 1);

    // Nothing was shown to a caller that waits for the whole answer.
    let (waiting, _) = model([begun(), Reply::Answer(says(&["ok"]))]);
    assert_eq!(texts(&all(&waiting, hello(), false).await), ["ok"]);
}

#[tokio::test(start_paused = true)]
async fn an_error_keeps_what_the_provider_said() {
    let limited = json!({"type":"error","error":{"type":"rate_limit_error","message":"slow down"}});
    let (model, http) = model([Reply::Status(429, vec![("retry-after", "120")], limited)]);
    let error = fails(&model, hello(), true).await;
    assert_eq!(error.category, ErrorCategory::RateLimited);
    assert_eq!(error.retry.retry_after_ms, Some(120_000));
    assert!(error.is_retryable() && error.message.contains("slow down"), "{error}");
    // Two minutes is longer than the policy waits, so the caller decides.
    assert_eq!(http.bodies.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_conversation_that_is_too_long_is_recognized() {
    let body = json!({"type":"error","error":{"type":"invalid_request_error",
        "message":"prompt is too long: 210000 tokens > 200000 maximum"}});
    let (model, http) = model([Reply::Status(400, vec![], body)]);
    let error = fails(&model, hello(), true).await;
    assert!(ddk_core::intra_compaction::is_context_limit_error(&error), "{error}");
    assert!(!error.is_retryable());
    assert_eq!(http.bodies.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn dropping_the_answer_ends_the_request() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (model, _) = model([Reply::Silent(
        says(&["Good "]).split("event: message_delta").next().unwrap().to_owned(),
        dropped.clone(),
    )]);
    let mut answer = model.generate_content(hello(), true).await.unwrap();
    answer.next().await.unwrap().unwrap();
    assert!(!dropped.load(Ordering::SeqCst));
    drop(answer);
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn giving_up_on_an_answer_ends_the_request() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (model, http) = model([Reply::Nothing(dropped.clone())]);
    let mut answer = model.generate_content(hello(), true).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), answer.next()).await.unwrap_err();
    assert_eq!(http.bodies.lock().unwrap().len(), 1);
    assert!(!dropped.load(Ordering::SeqCst));
    drop(answer);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(dropped.load(Ordering::SeqCst));
}

#[test]
fn a_call_takes_little_of_its_callers_stack() {
    let (model, _) = model([Reply::Answer(says(&["Good ", "day."]))]);
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    // An agent has used most of its thread's stack when it calls a model.
    let caller = std::thread::Builder::new().stack_size(300 * 1024);
    let call = move || runtime.block_on(all(&model, hello(), false));
    let answer = caller.spawn(call).unwrap().join().unwrap();
    assert_eq!(texts(&answer), ["Good day."]);
}

#[tokio::test]
async fn files_reach_the_model_beside_the_text() {
    let (model, http) = model([Reply::Answer(says(&["ok"]))]);
    let inline = |mime_type: &str, data: &[u8]| Part::InlineData {
        mime_type: mime_type.into(),
        data: data.to_vec(),
        uri: None,
        annotations: None,
    };
    let mut user = Content::new("user").with_text("Compare these.");
    user.parts.extend([
        inline("image/png", &[1, 2, 3]),
        inline("text/csv", b"a,b"),
        inline("application/zip", &[0xff, 0xfe]),
        Part::FileData {
            mime_type: "image/jpeg".into(),
            file_uri: "https://example.com/a.jpg".into(),
            annotations: None,
        },
    ]);
    let mut call = Content::new("model");
    call.parts.push(Part::FunctionCall {
        name: "render".into(),
        args: json!({}),
        id: Some("toolu_9".into()),
        thought_signature: None,
    });
    let mut result = Content::new("function");
    let picture = InlineDataPart {
        mime_type: "image/png".into(),
        data: vec![4],
        uri: None,
        annotations: None,
    };
    result.parts.push(Part::FunctionResponse {
        function_response: FunctionResponseData::with_multimodal(
            "render",
            json!({"done": true}),
            vec![picture],
            vec![],
        ),
        id: Some("toolu_9".into()),
        annotations: None,
    });
    all(&model, ask(vec![user, call, result]), true).await;

    let sent = &http.bodies.lock().unwrap()[0]["messages"];
    let user = &sent[0]["content"];
    assert_eq!(user[1]["source"], json!({"type":"base64","media_type":"image/png","data":"AQID"}));
    assert_eq!(user[2]["text"], "<attachment mime_type=\"text/csv\">\na,b\n</attachment>");
    assert_eq!(
        user[3]["text"],
        "<attachment mime_type=\"application/zip\" bytes=\"2\" omitted=\"true\" />"
    );
    assert_eq!(user[4]["source"], json!({"type":"url","url":"https://example.com/a.jpg"}));
    let result = &sent[2]["content"][0]["content"];
    assert_eq!(result[0], json!({"type":"text","text":"{\"done\":true}"}));
    assert_eq!(result[1]["source"]["data"], "BA==");
}

#[tokio::test]
async fn a_tool_that_only_returns_a_file_sends_no_blank_text() {
    let (model, http) = model([Reply::Answer(says(&["ok"]))]);
    let mut call = Content::new("model");
    call.parts.push(Part::FunctionCall {
        name: "Read".into(),
        args: json!({}),
        id: Some("toolu_9".into()),
        thought_signature: None,
    });
    let picture = InlineDataPart {
        mime_type: "image/png".into(),
        data: vec![4],
        uri: None,
        annotations: None,
    };
    let mut result = Content::new("function");
    result.parts.push(Part::FunctionResponse {
        function_response: FunctionResponseData::with_multimodal(
            "Read",
            json!(""),
            vec![picture],
            vec![],
        ),
        id: Some("toolu_9".into()),
        annotations: None,
    });
    all(&model, ask(vec![Content::new("user").with_text("Look."), call, result]), true).await;
    let sent = &http.bodies.lock().unwrap()[0]["messages"][2]["content"][0]["content"];
    assert_eq!(sent.as_array().unwrap().len(), 1);
    assert_eq!(sent[0]["type"], "image");
}

#[tokio::test]
async fn a_response_schema_is_sent_closed_and_effort_as_the_provider_spells_it() {
    let (model, http) = model([Reply::Answer(says(&["{\"items\":[]}"]))]);
    let mut request = hello();
    request.config = Some(GenerateContentConfig {
        effort: Some(Effort::High),
        response_schema: Some(json!({"type":"object","required":["items"],"properties":{
            "items":{"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"type":"string"}}}}
        }})),
        ..GenerateContentConfig::default()
    });
    all(&model, request, false).await;
    let sent = &http.bodies.lock().unwrap()[0];
    // A model that does not think on its own has to be told to.
    assert_eq!(sent["thinking"], json!({"type": "adaptive"}));
    assert_eq!(sent["output_config"]["effort"], "high");
    let schema = &sent["output_config"]["format"]["schema"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["items"]["items"]["additionalProperties"], false);
}

#[tokio::test]
async fn an_effort_reaches_only_a_model_that_has_it() {
    let levels = |levels: Value| json!({"effort": {"support": "supported", "levels": levels}});
    let some = levels(json!(["none", "low", "high", "max"]));
    let few = levels(json!(["low", "medium", "xhigh"]));
    let none = json!({"effort": {"support": "unsupported", "levels": []}});
    for (features, effort, sent) in [
        (&some, Effort::Low, json!("low")),
        // Another level is not what was asked for: the provider's own default applies.
        (&some, Effort::Medium, Value::Null),
        (&few, Effort::High, Value::Null),
        (&none, Effort::High, Value::Null),
        (&json!({}), Effort::Medium, json!("medium")),
    ] {
        let mut profile = profile("local", "open_ai_chat", "http://localhost:8080/v1");
        profile.models[0].info.features = serde_json::from_value(features.clone()).unwrap();
        let (model, http) = served(profile, [chat_says(json!({"content": "hi"}))]);
        all(&model, with_effort(hello(), effort), true).await;
        let bodies = http.bodies.lock().unwrap();
        assert_eq!(bodies[0]["reasoning_effort"], sent, "{effort} of {features}");
    }
}

#[tokio::test]
async fn a_summary_is_written_with_less_thought() {
    use ReasoningSelection::{Automatic, Level};
    let levels = |levels: Value| json!({"effort": {"support": "supported", "levels": levels}});
    let some = levels(json!(["none", "minimal", "medium", "high", "max"]));
    let all_levels = levels(json!(["none", "low", "medium", "high", "xhigh", "max"]));
    let level = |level: &str| Level(level.to_owned());
    for (features, own, effort, sent) in [
        (&all_levels, Automatic, Some(Effort::High), json!("low")),
        (&all_levels, level("xhigh"), None, json!("low")),
        (&all_levels, level("low"), None, json!("low")),
        (&some, level("max"), None, json!("medium")),
        // There is none below it but those that LingXi does not lower to.
        (&some, level("medium"), None, json!("medium")),
        (&some, level("minimal"), None, json!("minimal")),
        (&all_levels, Automatic, None, Value::Null),
    ] {
        let mut profile = profile("local", "open_ai_chat", "http://localhost:8080/v1");
        profile.models[0].info.features = serde_json::from_value(features.clone()).unwrap();
        let (model, http) = served(profile, [chat_says(json!({"content": "hi"}))]);
        let model = model.with_reasoning(own.clone()).unwrap();
        let mut request = hello();
        let mut config = GenerateContentConfig { effort, ..Default::default() };
        config.extensions.insert(COMPACTION_REQUEST_KEY.to_owned(), json!(true));
        request.config = Some(config);
        all(&model, request, true).await;
        let sent_level = &http.bodies.lock().unwrap()[0]["reasoning_effort"];
        assert_eq!(sent_level, &sent, "{own:?} and {effort:?}");
    }
}

#[test]
fn how_much_a_model_takes_in_is_what_its_connection_says() {
    let of = |metadata: Value| {
        let mut one = profile("local", "open_ai_chat", "http://localhost:8080/v1");
        one.models[0].metadata = serde_json::from_value(metadata).unwrap();
        served(one, []).0
    };
    let limits = |window: u64, hard: u64, budget: u64| {
        let mut limits = ContextLimits::of_window(Some(window));
        limits.window_is_set = true;
        limits.hard_input = Some(hard);
        limits.input_budget = Some(budget);
        limits
    };
    assert_eq!(of(json!({})).context_limits(), ContextLimits::default());
    let window = json!({"contextWindowTokens": 200_000});
    assert_eq!(of(window.clone()).context_limits(), limits(200_000, 200_000, 200_000));
    // A server that was started with less.
    let less = of(window).with_context_window(50_000);
    assert_eq!(less.context_limits(), limits(50_000, 50_000, 50_000));

    // The answer has to fit in as well.
    let shared = json!({"contextWindowTokens": 200_000, "applicationOutputTokens": 8_000,
        "context": {"sharedWindow": true}});
    let mut expected = limits(200_000, 192_000, 192_000);
    expected.output_reserve = 8_000;
    assert_eq!(of(shared).context_limits(), expected);

    // Less than the window, and less still while the model thinks.
    let thinking = json!({"contextWindowTokens": 200_000, "maxInputTokens": 150_000,
        "context": {"thinkingMaxInputTokens": 100_000}});
    let mut expected = limits(200_000, 100_000, 100_000);
    expected.max_input = Some(100_000);
    let thinks = of(thinking);
    assert_eq!(thinks.context_limits(), expected);
    let thoughtless = thinks.with_reasoning(ReasoningSelection::Disabled).unwrap();
    assert_eq!(thoughtless.context_limits().input_budget, Some(150_000));

    // More is possible, but not recommended.
    let recommended = json!({"contextWindowTokens": 200_000, "context": {"recommendation":
        {"inputTokens": 120_000, "source": "its documentation", "verifiedAt": "2026-12-01"}}});
    assert_eq!(of(recommended).context_limits(), limits(200_000, 200_000, 120_000));
}

#[test]
fn a_listed_model_stays_below_a_higher_price() {
    let mut builder = LlmClientBuilder::new(&[]).unwrap().with_region(Region::International);
    builder.add_builtin_profile("gemini").unwrap();
    let model = LlmClientModel::new(builder.build().unwrap(), "gemini-2.5-pro").unwrap();
    let limits = model.context_limits();
    assert_eq!((limits.window, limits.window_is_set), (Some(1_048_576), false));
    assert_eq!((limits.hard_input, limits.input_budget), (Some(1_048_576), Some(200_000)));
    assert_eq!(limits.claude, None);
}

#[test]
fn claude_models_of_anthropic_itself_are_named() {
    let claude = |provider: &str, asked: &str, sent: &str| {
        let mut one = profile(provider, "anthropic_messages", "https://api.anthropic.com");
        one.models[0].display_model = asked.to_owned();
        one.models[0].request_model = sent.to_owned();
        served(one, []).0.context_limits().claude
    };
    let named = |name: &str| Some(name.to_owned());
    assert_eq!(claude("anthropic", "sonnet", "claude-sonnet-4-5"), named("claude-sonnet-4-5"));
    let long = named("claude-sonnet-4-5[1m]");
    assert_eq!(claude("anthropic", "sonnet[1M]", "claude-sonnet-4-5"), long);
    assert_eq!(claude("anthropic", "sonnet[1m]", "claude-sonnet-4-5[1m]"), long);
    assert_eq!(claude("another", "sonnet", "claude-sonnet-4-5"), None);
}

#[tokio::test]
async fn a_setting_llm_client_lacks_is_refused_before_anything_is_sent() {
    let (model, http) = model([]);
    let mut request = hello();
    request.config = Some(GenerateContentConfig {
        top_k: Some(5),
        seed: Some(1),
        ..GenerateContentConfig::default()
    });
    let error = fails(&model, request, true).await;
    assert_eq!(error.category, ErrorCategory::Unsupported);
    assert!(error.message.contains("top_k, seed"), "{error}");
    assert!(http.bodies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_openai_model_gets_the_same_conversation_in_its_own_form() {
    let chunk = |delta: Value, finish: Value| {
        format!(
            "data: {}\n\n",
            json!({"id":"c1","object":"chat.completion.chunk","created":1,"model":"m-1",
                "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
        )
    };
    let usage = json!({"id":"c1","object":"chat.completion.chunk","created":1,"model":"m-1",
        "choices":[],"usage":{"prompt_tokens":100,"completion_tokens":9,"total_tokens":109,
            "prompt_tokens_details":{"cached_tokens":70}}});
    let body = [
        chunk(json!({"role":"assistant","content":"Good "}), Value::Null),
        chunk(json!({"content":"morning"}), Value::Null),
        chunk(json!({}), json!("stop")),
        format!("data: {usage}\n\ndata: [DONE]\n\n"),
    ]
    .concat();
    let local = profile("local", "open_ai_chat", "http://localhost:8080/v1");
    let (model, http) = served(local, [Reply::Answer(body)]);
    assert_eq!(model.data_locality(), DataLocality::Loopback);
    assert_eq!(model.context_window(), Some(200_000));
    assert_eq!(model.clone().with_context_window(32_768).context_window(), Some(32_768));

    let mut call = Content::new("model");
    call.parts.push(Part::FunctionCall {
        name: "weather".into(),
        args: json!({"city": "Paris"}),
        id: Some("call_1".into()),
        thought_signature: None,
    });
    let mut answer = Content::new("function");
    answer.parts.push(answer_to("call_1", json!({"sky": "clear"})));
    let mut request = ask(vec![Content::new("user").with_text("hello"), call, answer]);
    request.tools.insert(
        "weather".to_owned(),
        json!({"name": "weather", "description": "Weather for a city",
            "parameters": {"type":"object","properties":{"city":{"type":"string"}}}}),
    );
    let responses = all(&model, request, true).await;
    let last = responses.last().unwrap();
    assert_eq!(texts(std::slice::from_ref(last)), ["Good morning"]);
    let usage = last.usage_metadata.as_ref().unwrap();
    assert_eq!((usage.prompt_token_count, usage.cache_read_input_token_count), (100, Some(70)));

    let sent = &http.bodies.lock().unwrap()[0];
    assert_eq!(sent["tools"][0]["function"]["name"], "weather");
    assert_eq!(sent["messages"][1]["tool_calls"][0]["id"], "call_1");
    assert_eq!(sent["messages"][2]["role"], "tool");
    assert_eq!(sent["messages"][2]["content"], r#"{"sky":"clear"}"#);
    assert!(sent.get("cache_control").is_none());
}

#[tokio::test]
async fn a_reasoning_summary_is_kept_and_its_item_goes_back_unchanged() {
    let reasoning = json!({"id":"rs_1","type":"reasoning","status":"completed",
        "summary":[{"type":"summary_text","text":"It is about Paris."},
            {"type":"summary_text","text":"I look the weather up."}],
        "encrypted_content":"sealed"});
    let call = json!({"id":"fc_1","type":"function_call","status":"completed","call_id":"call_1",
        "name":"weather","arguments":r#"{"city":"Paris"}"#});
    let started = |kind: &str, response: Value| json!({"type": kind, "response": response});
    let delta = |part: usize, text: &str| {
        json!({"type":"response.reasoning_summary_text.delta","item_id":"rs_1","output_index":0,
            "summary_index":part,"delta":text})
    };
    let replies = [
        sse([
            started("response.created", json!({"id":"resp_1","model":"m-1","output":[]})),
            json!({"type":"response.output_item.added","output_index":0,
                "item":{"id":"rs_1","type":"reasoning","summary":[]}}),
            delta(0, "It is about Paris."),
            delta(1, "I look the weather up."),
            json!({"type":"response.output_item.done","output_index":0,"item":reasoning}),
            json!({"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1",
                "type":"function_call","call_id":"call_1","name":"weather","arguments":""}}),
            json!({"type":"response.output_item.done","output_index":1,"item":call}),
            started(
                "response.completed",
                json!({"id":"resp_1","model":"m-1",
                "status":"completed","output":[reasoning, call],
                "usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}),
            ),
        ]),
        sse([started(
            "response.completed",
            json!({"id":"resp_2","model":"m-1",
            "status":"completed","output":[]}),
        )]),
    ];
    let openai = profile("openai", "open_ai_responses", "https://api.openai.com/v1");
    let (model, http) = served(openai, replies.map(Reply::Answer));

    let mut turn = all(&model, hello(), true).await.pop().unwrap().content.unwrap();
    let [Part::Thinking { thinking, signature: None }, Part::FunctionCall { .. }, ..] =
        &turn.parts[..]
    else {
        panic!("{turn:?}")
    };
    assert_eq!(thinking, "It is about Paris.\n\nI look the weather up.");
    mark_origin(&mut turn, Some(&ProviderOrigin::new("openai", "m-1")));
    let mut answer = Content::new("function");
    answer.parts.push(answer_to("call_1", json!({"sky": "clear"})));
    all(&model, ask(vec![Content::new("user").with_text("hello"), turn, answer]), true).await;
    let bodies = http.bodies.lock().unwrap();
    let sent = bodies[1]["input"].as_array().unwrap();
    let items: Vec<_> = sent.iter().filter(|item| item["type"] == "reasoning").collect();
    assert_eq!(items.len(), 1, "{sent:?}");
    assert_eq!(items[0]["encrypted_content"], "sealed");
    assert_eq!(items[0]["summary"], reasoning["summary"]);
}

#[tokio::test]
async fn an_openai_compatible_server_is_asked_what_an_answer_took() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = BufReader::new(stream.try_clone().unwrap());
        let (mut line, mut length) = (String::new(), 0);
        while line != "\r\n" {
            line.clear();
            request.read_line(&mut line).unwrap();
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        request.read_exact(&mut body).unwrap();
        let said = json!({"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}]});
        let usage = json!({"choices":[],
            "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}});
        let answer = format!("data: {said}\n\ndata: {usage}\n\ndata: [DONE]\n\n");
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close";
        write!(stream, "{head}\r\n\r\n{answer}").unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()
    });
    let model = LlmClientModel::openai_compatible(&format!("http://{address}/v1"), "m").unwrap();
    let answer = all(&model, hello(), true).await.pop().unwrap();
    assert_eq!(server.join().unwrap()["stream_options"], json!({"include_usage": true}));
    assert_eq!(answer.usage_metadata.unwrap().total_token_count, 4);

    let error = LlmClientModel::openai_compatible("127.0.0.1:8000/v1", "m").unwrap_err();
    assert!(error.message.contains("'127.0.0.1:8000/v1'"), "{error}");
}

#[tokio::test]
async fn retries_can_be_turned_off() {
    let (model, http) = model([overloaded()]);
    let error = fails(&model.with_retry(RetryPolicy::none()), hello(), true).await;
    assert_eq!(error.category, ErrorCategory::Unavailable);
    assert_eq!(http.bodies.lock().unwrap().len(), 1);
}

#[test]
fn an_unknown_model_is_refused_at_once() {
    let client = LlmClientBuilder::with_transport(
        Arc::new(Scripted::default()),
        &[profile("local", "open_ai_chat", "http://localhost:8080/v1")],
    )
    .with_region(Region::International)
    .build()
    .unwrap();
    let error = LlmClientModel::new(client, "nope").unwrap_err();
    assert_eq!(error.category, ErrorCategory::NotFound);
}

/// Anthropic with a connection that says how it searches the web.
fn searching(replies: impl IntoIterator<Item = Reply>) -> (LlmClientModel, Arc<Scripted>) {
    let mut profile = profile("anthropic", "anthropic_messages", "https://api.anthropic.com");
    profile.extra["web_search"] = json!("anthropic");
    served(profile, replies)
}

fn within(allowed: &[&str], blocked: &[&str]) -> WebSearchConfig {
    let domains = |names: &[&str]| names.iter().map(|name| JsonPayload::string(name)).collect();
    WebSearchConfig {
        allowed_domains: domains(allowed),
        blocked_domains: domains(blocked),
        ..Default::default()
    }
}

/// The texts and the addresses in what a search found, in their order.
fn found(results: &WebSearchResults) -> Vec<String> {
    let texts = results.entries.iter().flat_map(|entry| match entry {
        SearchResultEntry::Text(text) => vec![text.string_at("").unwrap()],
        SearchResultEntry::Hit(hit) => {
            let pages = 0..hit.array_len("/content").unwrap();
            pages.map(|at| hit.string_at(&format!("/content/{at}/url")).unwrap()).collect()
        }
    });
    texts.collect()
}

#[tokio::test]
async fn the_provider_searches_the_web() {
    let answer = json!({"id":"msg_1","type":"message","role":"assistant","model":"m-1",
        "content":[
            {"type":"text","text":"I will look."},
            {"type":"server_tool_use","id":"srvtoolu_1","name":"web_search",
                "input":{"query":"rust"}},
            {"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[
                {"type":"web_search_result","title":"Rust","url":"https://rust-lang.org/",
                    "encrypted_content":"x"}]},
            {"type":"text","text":"Found it."}],
        "stop_reason":"end_turn","stop_sequence":null,
        "usage":{"input_tokens":20,"output_tokens":7,
            "server_tool_use":{"web_search_requests":1}}});
    let (model, http) = searching([Reply::Status(200, vec![], answer)]);
    let limits = within(&["rust-lang.org"], &[]);
    assert!(model.searches_web(&limits));

    let budget = Arc::new(BudgetTracker::new(RunBudget::default()));
    let scope = ModelCallScope::new().with_budget(budget.clone());
    let results = scope.within(model.search_web("rust", &limits)).await.unwrap();
    assert_eq!(found(&results), ["I will look.", "https://rust-lang.org/", "Found it."]);
    assert_eq!((results.searches, results.input_tokens, results.output_tokens), (1, 20, 7));
    assert_eq!(budget.usage().total_tokens, 27);

    let body = &http.bodies.lock().unwrap()[0];
    assert_eq!(
        body["messages"][0]["content"][0]["text"],
        "Perform a web search for the query: rust"
    );
    let search = &body["tools"][0];
    assert_eq!((&search["name"], &search["max_uses"]), (&json!("web_search"), &json!(8)));
    assert_eq!(search["allowed_domains"], json!(["rust-lang.org"]));
}

#[tokio::test]
async fn deepseek_searches_without_a_model() {
    let hit = |url: &str| {
        json!({"rerank_score":1.0,"title":"t","url":url,"snippet":"","summary":"","content":"",
            "site_name":null,"site_icon":null,"date":null,"authority":0})
    };
    let hits = json!({"results":[hit("https://docs.rs/serde"), hit("https://docs.rs.evil.com/"),
        hit("https://www.docs.rs/a"), hit("ftp://docs.rs/b")]});
    let mut deepseek = profile("deepseek", "open_ai_chat", "https://api.deepseek.com");
    deepseek.auth = AuthStrategy::Bearer;
    let (model, http) = served(deepseek, [Reply::Status(200, vec![], hits)]);
    let key = RequestOptions { credential: Some(Secret::new("key".into())), ..Default::default() };
    let model = model.with_options(key);
    let limits = within(&["docs.rs"], &[]);
    assert!(model.searches_web(&limits));
    let results = model.search_web("serde", &limits).await.unwrap();
    // The service takes the domain as a hint only.
    assert_eq!(found(&results), ["https://docs.rs/serde", "https://www.docs.rs/a"]);
    assert_eq!(results.searches, 1);
    assert_eq!(http.bodies.lock().unwrap()[0]["query"], "serde site:docs.rs");
}

#[tokio::test(start_paused = true)]
async fn a_failed_search_is_tried_again_and_then_told() {
    let failures = || {
        Reply::Status(
            529,
            vec![],
            json!({"type":"error","error":{
        "type":"overloaded_error","message":"Overloaded"}}),
        )
    };
    let (model, http) = searching((0..4).map(|_| failures()));
    let error = model.search_web("rust", &WebSearchConfig::default()).await.unwrap_err();
    assert_eq!(error.category, ErrorCategory::Unavailable);
    assert_eq!(http.bodies.lock().unwrap().len(), 4);
}

#[test]
fn a_model_without_a_search_says_so() {
    let local = profile("local", "open_ai_chat", "http://localhost:8080/v1");
    let (model, _) = served(local, []);
    assert!(!model.searches_web(&WebSearchConfig::default()));
}
