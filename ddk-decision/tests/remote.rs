//! `RemoteDecisions` against a scripted transport: both providers' protocols.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ddk_decision::client::protocol::LlmError;
use ddk_decision::client::transport::{HttpRequest, StreamResponse, Transport};
use ddk_decision::{
    Answer, DecisionCall, DecisionError, DecisionProtocol, DecisionService, Image, Input, Question,
    RemoteDecisions, Response,
};
use futures::StreamExt;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use DecisionProtocol::{OpenAiDecisions, TypeSafeSystemOne};

/// Answers every request with one body, or never when there is none.
struct Provider {
    status: u16,
    answer: Option<Value>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Provider {
    fn new(status: u16, answer: Option<Value>) -> Arc<Self> {
        Arc::new(Self { status, answer, requests: Mutex::new(Vec::new()) })
    }

    fn sent(&self) -> Value {
        serde_json::from_slice(&self.requests.lock().unwrap()[0].body).unwrap()
    }
}

#[async_trait]
impl Transport for Provider {
    async fn send(&self, request: HttpRequest) -> Result<StreamResponse, LlmError> {
        self.requests.lock().unwrap().push(request);
        let Some(answer) = &self.answer else { return std::future::pending().await };
        let bytes = serde_json::to_vec(answer).unwrap().into();
        Ok(StreamResponse {
            status: self.status,
            headers: vec![],
            body: futures::stream::iter([Ok(bytes)]).boxed(),
        })
    }
}

fn input() -> Input {
    Input {
        state: json!({"ticket": "refund"}),
        images: vec![],
        questions: BTreeMap::from([
            ("binary".into(), Question::Binary { instructions: "Refund requested?".into() }),
            (
                "choice".into(),
                Question::Choice {
                    instructions: "Choose department".into(),
                    options: BTreeMap::from([
                        ("a".into(), "Billing".into()),
                        ("b".into(), "Other".into()),
                    ]),
                },
            ),
            (
                "score".into(),
                Question::Score {
                    instructions: "Urgency".into(),
                    levels: vec!["Low".into(), "High".into()],
                },
            ),
        ]),
    }
}

fn openai() -> Value {
    json!({"model":"actual","usage":{"input_tokens":12},"answers":[
        {"name":"binary","type":"predicate","probability":0.8},
        {"name":"choice","type":"choice","choice":"a","confidence":0.7,"probabilities":[
            {"value":"b","probability":0.2},{"value":"a","probability":0.8}]},
        {"name":"score","type":"score","score":0.4,"probabilities":[
            {"value":1,"label":"High","probability":0.4},{"value":0,"label":"Low","probability":0.6}]}
    ]})
}

fn typesafe() -> Value {
    json!({"model":"actual","answers":{
        "binary":{"type":"noul","noul":0.8},
        "choice":{"type":"choice","choice":"a","probabilities":{"a":0.7,"b":0.3}},
        "score":{"type":"score","score":0.5,"probabilities":{"0":0.5,"1":0.5}}
    }})
}

fn service(provider: &Arc<Provider>, protocol: DecisionProtocol) -> RemoteDecisions {
    RemoteDecisions::new(
        provider.clone(),
        protocol,
        "http://localhost:8000/v1/decisions",
        "test-model",
    )
}

fn call() -> DecisionCall {
    DecisionCall { timeout: Duration::from_secs(1), cancellation: CancellationToken::new() }
}

/// What the service makes of `answer`, and what it sent.
async fn ask(
    protocol: DecisionProtocol,
    input: Input,
    answer: Value,
) -> (Result<Response, DecisionError>, Value) {
    let provider = Provider::new(200, Some(answer));
    let result = service(&provider, protocol).evaluate(input, call()).await;
    (result, provider.sent())
}

#[tokio::test]
async fn openai_gets_its_own_form_and_keeps_every_statistic() {
    let provider = Provider::new(200, Some(openai()));
    let service = service(&provider, OpenAiDecisions).with_credential("secret");
    let response = service.evaluate(input(), call()).await.unwrap();
    assert_eq!(response.actual_model.as_deref(), Some("actual"));
    assert_eq!((response.usage.input_tokens, response.usage.output_tokens), (Some(12), None));
    assert_eq!(
        response.answers["choice"],
        Answer::Choice {
            option: "a".into(),
            probabilities: Some(BTreeMap::from([("a".into(), 0.8), ("b".into(), 0.2)])),
            confidence: Some(0.7),
        }
    );
    // Levels arrive in any order and are kept from zero up.
    assert_eq!(
        response.answers["score"],
        Answer::Score { value: 0.4, probabilities: Some(vec![0.6, 0.4]), confidence: None }
    );

    let sent = provider.sent();
    assert_eq!(sent["model"], "test-model");
    assert_eq!(
        sent["input"],
        json!([{"role":"user","content":[{"type":"input_json","data":{"ticket":"refund"}}]}])
    );
    assert_eq!(sent["questions"][0]["type"], "predicate");
    assert_eq!(sent["questions"][1]["choices"][0], json!({"value":"a","description":"Billing"}));
    assert_eq!(sent["questions"][2]["levels"][0]["label"], "Low");
    let requests = provider.requests.lock().unwrap();
    assert!(requests[0].url.ends_with("/v1/decisions"));
    let authorization = requests[0].headers.iter().find(|(name, _)| name == "authorization");
    assert_eq!(authorization.unwrap().1, "Bearer secret");
}

#[tokio::test]
async fn typesafe_gets_its_own_form() {
    let (response, sent) = ask(TypeSafeSystemOne, input(), typesafe()).await;
    assert_eq!(
        response.unwrap().answers["score"],
        Answer::Score { value: 0.5, probabilities: Some(vec![0.5, 0.5]), confidence: None }
    );
    assert_eq!(sent["state"], json!({"ticket": "refund"}));
    assert_eq!(sent["questions"]["binary"]["type"], "noul");
    assert_eq!(sent["questions"]["choice"]["criteria"]["a"], "Billing");
}

#[tokio::test]
async fn evidence_keeps_its_shape_and_pictures_go_the_providers_way() {
    let sent = async |protocol, state: Value, images: Vec<Image>| {
        ask(protocol, Input { state, images, ..input() }, Value::Null).await.1
    };
    let picture = || vec![Image { data_url: "data:image/png;base64,aGVsbG8=".into() }];
    assert_eq!(sent(OpenAiDecisions, json!("Plain"), vec![]).await["input"], json!("Plain"));
    assert_eq!(
        sent(OpenAiDecisions, json!(true), vec![]).await["input"][0]["content"],
        json!([{"type":"input_text","text":"true"}])
    );
    assert_eq!(
        sent(OpenAiDecisions, json!("Plain"), picture()).await["input"][0]["content"],
        json!([
            {"type":"input_text","text":"Plain"},
            {"type":"input_image","image_url":"data:image/png;base64,aGVsbG8="}
        ])
    );
    let sent = sent(TypeSafeSystemOne, json!("Plain"), picture()).await;
    let reference = sent["state"]["images"][0].as_str().unwrap();
    assert_eq!(sent["state"]["evidence"], "Plain");
    assert_eq!(
        sent["assets"][reference],
        json!({"type":"image","format":"png","data_base64":"aGVsbG8="})
    );
}

#[tokio::test]
async fn answers_that_do_not_fit_the_questions_are_rejected() {
    let changes: [fn(&mut Value); 6] = [
        |raw| raw["answers"][0]["probability"] = json!(1.2),
        |raw| raw["answers"][0]["type"] = json!("choice"),
        |raw| raw["answers"][1]["choice"] = json!("invented"),
        |raw| raw["answers"][1]["confidence"] = json!("high"),
        |raw| raw["answers"][2]["probabilities"][0]["value"] = json!(2),
        |raw| {
            let twice = raw["answers"][0].clone();
            raw["answers"].as_array_mut().unwrap().push(twice);
        },
    ];
    for change in changes {
        let mut raw = openai();
        change(&mut raw);
        let (result, _) = ask(OpenAiDecisions, input(), raw.clone()).await;
        assert!(matches!(result, Err(DecisionError::Invalid(_))), "{raw}");
    }
}

#[tokio::test]
async fn a_refusal_leaves_the_other_answers_standing() {
    let mut raw = openai();
    raw["answers"][0] = json!({"name":"binary","type":"refusal","reason":"unclear"});
    let answers = ask(OpenAiDecisions, input(), raw).await.0.unwrap().answers;
    assert_eq!(answers["binary"], Answer::Refused { reason: Some("unclear".into()) });
    assert!(matches!(answers["choice"], Answer::Choice { .. }));
}

#[tokio::test(start_paused = true)]
async fn a_call_is_sent_once_and_ends_at_its_limits() {
    let provider = Provider::new(200, None);
    let service = service(&provider, OpenAiDecisions);
    assert_eq!(service.evaluate(input(), call()).await, Err(DecisionError::Timeout));
    assert_eq!(provider.requests.lock().unwrap().len(), 1);

    let running = call();
    let (result, ()) = tokio::join!(service.evaluate(input(), running.clone()), async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        running.cancellation.cancel();
    });
    assert_eq!(result, Err(DecisionError::Cancelled));

    // Cancelled beforehand: nothing is sent.
    assert_eq!(service.evaluate(input(), running).await, Err(DecisionError::Cancelled));
    assert_eq!(provider.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_failure_reports_the_status_and_not_the_body() {
    let provider = Provider::new(500, Some(json!({"error":{"message":"private evidence"}})));
    let service = service(&provider, OpenAiDecisions);
    let Err(DecisionError::Service(message)) = service.evaluate(input(), call()).await else {
        panic!("the failure is reported")
    };
    assert!(message.contains("500") && !message.contains("private evidence"), "{message}");
    assert_eq!(provider.requests.lock().unwrap().len(), 1);
}
