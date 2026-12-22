use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use lingxi_llm_client::RequestOptions;
use lingxi_llm_client::protocol::{LlmError, Secret};
use lingxi_llm_client::providers::openai::decisions::{
    CreateRequest, Decisions, NativeDecisionError,
};
use lingxi_llm_client::providers::typesafe::{SystemOne, SystemOneRequest};
use lingxi_llm_client::transport::Transport;
use serde_json::{Value, json};

use crate::{
    Answer, DecisionCall, DecisionError, DecisionService, Image, Input, Question, Response, Usage,
};

/// The protocol a decision endpoint speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionProtocol {
    /// OpenAI's `POST /v1/decisions`.
    OpenAiDecisions,
    /// TypeSafe's System One.
    TypeSafeSystemOne,
}

/// A model behind a provider's dedicated decision endpoint.
///
/// A call is sent once: a failed one is not repeated, because the provider may have billed it.
///
/// ```no_run
/// use std::sync::Arc;
///
/// use ddk_decision::client::transport::HttpTransport;
/// use ddk_decision::{DecisionProtocol, RemoteDecisions};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let service = RemoteDecisions::new(
///     Arc::new(HttpTransport::new()?),
///     DecisionProtocol::OpenAiDecisions,
///     "https://api.openai.com/v1/decisions",
///     "decision-model",
/// )
/// .with_credential(std::env::var("OPENAI_API_KEY")?);
/// # Ok(())
/// # }
/// ```
pub struct RemoteDecisions {
    transport: Arc<dyn Transport>,
    protocol: DecisionProtocol,
    endpoint: String,
    model: String,
    credential: Option<Secret<String>>,
}

impl RemoteDecisions {
    /// Asks `model` at `endpoint`, the complete URL of the decision resource.
    pub fn new(
        transport: Arc<dyn Transport>,
        protocol: DecisionProtocol,
        endpoint: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            protocol,
            endpoint: endpoint.into(),
            model: model.into(),
            credential: None,
        }
    }

    /// Sends `credential` as the bearer token.
    #[must_use]
    pub fn with_credential(mut self, credential: impl Into<String>) -> Self {
        self.credential = Some(Secret::new(credential.into()));
        self
    }

    async fn ask(&self, input: &Input, call: &DecisionCall) -> Result<Value, NativeDecisionError> {
        let options = RequestOptions {
            credential: self.credential.clone(),
            total_timeout: Some(call.timeout),
            ..RequestOptions::default()
        };
        let model = self.model.clone();
        let transport = self.transport.as_ref();
        match self.protocol {
            DecisionProtocol::OpenAiDecisions => {
                let questions = input.questions.iter().map(|(name, q)| openai::question(name, q));
                let request = CreateRequest {
                    model,
                    input: openai::evidence(input),
                    questions: questions.collect(),
                };
                Decisions::new(transport, &self.endpoint).create(&request, &options).await
            }
            DecisionProtocol::TypeSafeSystemOne => {
                let (state, assets) = typesafe::evidence(input);
                let questions =
                    input.questions.iter().map(|(name, q)| (name.clone(), typesafe::question(q)));
                let request =
                    SystemOneRequest { model, state, questions: questions.collect(), assets };
                SystemOne::new(transport, &self.endpoint).evaluate(&request, &options).await
            }
        }
    }
}

#[async_trait]
impl DecisionService for RemoteDecisions {
    async fn evaluate(&self, input: Input, call: DecisionCall) -> Result<Response, DecisionError> {
        input.validate()?;
        let started = Instant::now();
        let raw = tokio::select! {
            biased;
            () = call.cancellation.cancelled() => return Err(DecisionError::Cancelled),
            result = tokio::time::timeout(call.timeout, self.ask(&input, &call)) => {
                result.map_err(|_| DecisionError::Timeout)?.map_err(failure)?
            }
        };
        let mut response = decode(&input, self.protocol, &raw).ok_or_else(|| {
            DecisionError::Invalid("the provider's answers cannot be read".to_owned())
        })?;
        response.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        response.validate_for(&input.questions)?;
        Ok(response)
    }
}

fn failure(error: NativeDecisionError) -> DecisionError {
    match error {
        NativeDecisionError::Transport(LlmError::TransportTimeout { .. }) => DecisionError::Timeout,
        other => DecisionError::Service(other.to_string()),
    }
}

/// Reads the provider's answers, or `None` when they do not have the protocol's form.
fn decode(input: &Input, protocol: DecisionProtocol, raw: &Value) -> Option<Response> {
    let openai = protocol == DecisionProtocol::OpenAiDecisions;
    let mut rows = BTreeMap::new();
    if openai {
        for row in raw["answers"].as_array()? {
            // Two answers to one question leave it open which one counts.
            if rows.insert(row["name"].as_str()?, row).is_some() {
                return None;
            }
        }
    } else {
        rows = raw["answers"].as_object()?.iter().map(|(name, row)| (name.as_str(), row)).collect();
    }
    if rows.keys().copied().ne(input.questions.keys().map(String::as_str)) {
        return None;
    }
    let mut answers = BTreeMap::new();
    for (name, question) in &input.questions {
        let row = rows[name.as_str()];
        let kind = match question {
            Question::Binary { .. } if openai => "predicate",
            Question::Binary { .. } => "noul",
            Question::Choice { .. } => "choice",
            Question::Score { .. } => "score",
        };
        let confidence = present(&row["confidence"]).map(Value::as_f64);
        let confidence = match confidence {
            Some(None) => return None,
            Some(value) => value,
            None => None,
        };
        let probabilities = present(&row["probabilities"]);
        let answer = match question {
            _ if row["type"] == "refusal" => {
                Answer::Refused { reason: row["reason"].as_str().map(str::to_owned) }
            }
            _ if row["type"] != kind => return None,
            Question::Binary { .. } => Answer::Binary {
                probability: row[if openai { "probability" } else { "noul" }].as_f64()?,
            },
            Question::Choice { .. } => Answer::Choice {
                option: row["choice"].as_str()?.to_owned(),
                probabilities: match probabilities {
                    Some(all) => {
                        Some(distribution(all, openai, |value| value.as_str().map(str::to_owned))?)
                    }
                    None => None,
                },
                confidence,
            },
            Question::Score { .. } => Answer::Score {
                value: row["score"].as_f64()?,
                probabilities: match probabilities {
                    Some(all) => Some(levels(distribution(all, openai, level)?)?),
                    None => None,
                },
                confidence,
            },
        };
        answers.insert(name.clone(), answer);
    }
    Some(Response {
        answers,
        usage: Usage {
            input_tokens: raw["usage"]["input_tokens"].as_u64(),
            output_tokens: raw["usage"]["output_tokens"].as_u64(),
        },
        actual_model: raw["model"].as_str().map(str::to_owned),
        elapsed_ms: 0,
    })
}

fn present(value: &Value) -> Option<&Value> {
    (!value.is_null()).then_some(value)
}

/// OpenAI lists `{value, probability}` rows; TypeSafe maps each value to its probability.
fn distribution<K: Ord>(
    all: &Value,
    rows: bool,
    key: impl Fn(&Value) -> Option<K>,
) -> Option<BTreeMap<K, f64>> {
    let mut found = BTreeMap::new();
    let mut add = |value: &Value, probability: &Value| {
        found.insert(key(value)?, probability.as_f64()?).is_none().then_some(())
    };
    if rows {
        for row in all.as_array()? {
            add(&row["value"], &row["probability"])?;
        }
    } else {
        for (value, probability) in all.as_object()? {
            add(&json!(value), probability)?;
        }
    }
    Some(found)
}

/// A rubric level: a number, or the number as an object's key.
fn level(value: &Value) -> Option<u64> {
    match value {
        Value::String(text) => text.parse().ok().filter(|level: &u64| level.to_string() == *text),
        other => other.as_u64(),
    }
}

/// The probabilities by level, when no level is missing.
fn levels(all: BTreeMap<u64, f64>) -> Option<Vec<f64>> {
    all.keys().copied().eq(0..all.len() as u64).then(|| all.into_values().collect())
}

mod openai {
    use super::*;

    pub(super) fn question(name: &str, question: &Question) -> Value {
        match question {
            Question::Binary { instructions } => {
                json!({"type": "predicate", "name": name, "instructions": instructions})
            }
            Question::Choice { instructions, options } => {
                let choices: Vec<_> = options
                    .iter()
                    .map(|(value, description)| json!({"value": value, "description": description}))
                    .collect();
                json!({"type": "choice", "name": name, "instructions": instructions,
                    "choices": choices})
            }
            Question::Score { instructions, levels } => {
                let levels: Vec<_> = levels
                    .iter()
                    .map(|level| json!({"label": level, "description": level}))
                    .collect();
                json!({"type": "score", "name": name, "instructions": instructions,
                    "levels": levels})
            }
        }
    }

    pub(super) fn evidence(input: &Input) -> Value {
        if input.images.is_empty() && input.state.is_string() {
            return input.state.clone();
        }
        let evidence = match &input.state {
            Value::String(text) => json!({"type": "input_text", "text": text}),
            Value::Object(_) | Value::Array(_) => {
                json!({"type": "input_json", "data": input.state})
            }
            other => json!({"type": "input_text", "text": other.to_string()}),
        };
        let images = input
            .images
            .iter()
            .map(|image| json!({"type": "input_image", "image_url": image.data_url}));
        let content: Vec<_> = std::iter::once(evidence).chain(images).collect();
        json!([{"role": "user", "content": content}])
    }
}

mod typesafe {
    use super::*;

    pub(super) fn question(question: &Question) -> Value {
        match question {
            Question::Binary { instructions } => {
                json!({"type": "noul", "instructions": instructions})
            }
            Question::Choice { instructions, options } => {
                json!({"type": "choice", "instructions": instructions, "criteria": options})
            }
            Question::Score { instructions, levels } => {
                json!({"type": "score", "instructions": instructions, "criteria": levels})
            }
        }
    }

    /// The state, which refers to each image by the key it has among the assets.
    pub(super) fn evidence(input: &Input) -> (Value, BTreeMap<String, Value>) {
        if input.images.is_empty() {
            return (input.state.clone(), BTreeMap::new());
        }
        let assets: Vec<_> = input
            .images
            .iter()
            .map(|image| (uuid::Uuid::new_v4().to_string(), asset(image)))
            .collect();
        let references: Vec<_> = assets.iter().map(|(reference, _)| reference).collect();
        let state = json!({"evidence": input.state, "images": references});
        (state, assets.into_iter().collect())
    }

    fn asset(image: &Image) -> Value {
        let (kind, data) = image.data_url.split_once(',').unwrap_or_default();
        let format = if kind.contains("image/png") { "png" } else { "jpeg" };
        json!({"type": "image", "format": format, "data_base64": data})
    }
}
