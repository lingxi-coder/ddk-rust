//! The model of an agent, as the engine asks it for a summary.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use compaction::prompt_too_long_token_gap;
use ddk_core::history::for_model;
use ddk_core::intra_compaction::{COMPACTION_REQUEST_KEY, is_context_limit_error};
use ddk_core::{
    AdkError, Content, ErrorCategory, GenerateContentConfig, HistoryCompactionRequest, Llm,
    LlmRequest, Part, ToolDeclarations, generate_metered,
};
use futures::StreamExt;
use llm_runtime::LlmError;
use sidequery::{SideQueryClient, SideQueryError, SideQueryRequest, SideQueryResponse};

use crate::convert::History;

/// The status with which a provider turns down a request with too many bytes.
const REQUEST_TOO_LARGE: u16 = 413;

/// Sends the conversation as the agent does, with the instructions for the summary after it, so
/// that a provider reads from its cache what it has read before.
pub(crate) struct ModelClient {
    model: Arc<dyn Llm>,
    preamble: Vec<Content>,
    tools: ToolDeclarations,
    config: GenerateContentConfig,
    history: Arc<History>,
    /// The last error, of which the engine knows only the kind.
    failure: Mutex<Option<AdkError>>,
}

impl ModelClient {
    pub(crate) fn new(
        model: Arc<dyn Llm>,
        request: &HistoryCompactionRequest<'_>,
        history: Arc<History>,
    ) -> Self {
        let mut config = request.config.cloned().unwrap_or_default();
        // The answer is a text, as long as it has to be.
        config.response_schema = None;
        config.stop_sequences.clear();
        config.max_output_tokens = None;
        config.extensions.insert(COMPACTION_REQUEST_KEY.to_owned(), true.into());
        Self {
            model,
            preamble: request.preamble.to_vec(),
            tools: request.tools.cloned().unwrap_or_default(),
            config,
            history,
            failure: Mutex::default(),
        }
    }

    /// Takes the error with which the model failed last.
    pub(crate) fn failure(&self) -> Option<AdkError> {
        self.failure.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    async fn ask(&self, request: &SideQueryRequest) -> ddk_core::Result<String> {
        let asked = request.messages.iter().map(|message| self.history.content(message));
        let contents = for_model(self.preamble.iter().cloned().chain(asked).collect());
        let mut request = LlmRequest::new(self.model.name(), contents);
        request.tools.clone_from(&self.tools);
        request.config = Some(self.config.clone());
        let mut answers = generate_metered(self.model.as_ref(), request, false).await?;
        let mut texts = Vec::new();
        while let Some(answer) = answers.next().await {
            let answer = answer?;
            if let Some(code) = answer.error_code {
                return Err(AdkError::model(answer.error_message.unwrap_or(code)));
            }
            let parts = answer.content.into_iter().flat_map(|content| content.parts);
            texts.extend(parts.filter_map(|part| match part {
                Part::Text { text } => Some(text),
                _ => None,
            }));
        }
        // What a model says before it writes the summary is no part of it.
        let summary = texts.iter().rfind(|text| text.contains("<summary>")).or(texts.last());
        Ok(summary.map(|text| text.trim().to_owned()).unwrap_or_default())
    }
}

#[async_trait]
impl SideQueryClient for ModelClient {
    async fn query(&self, request: SideQueryRequest) -> Result<SideQueryResponse, SideQueryError> {
        if let Some(attempts) = &request.api_attempts_left {
            attempts.reserve().ok_or(LlmError::ApiAttemptsExhausted)?.commit();
        }
        let text = self.ask(&request).await.map_err(|error| {
            let known = classified(&error);
            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
            known
        })?;
        Ok(SideQueryResponse {
            text: Some(text.into()),
            structured: None,
            tool_calls: Vec::new(),
            // Counted for the run already.
            usage: cost::Usage::default(),
            stop_reason: None,
            retry_count: 0,
        })
    }
}

/// `error` as far as the engine tells errors apart: a conversation that is too long, and media
/// that the model does not take.
fn classified(error: &AdkError) -> LlmError {
    let message = error.message.clone();
    if is_context_limit_error(error) {
        LlmError::ContextOverflow { token_gap: prompt_too_long_token_gap(&message) }
    } else if error.details.upstream_status_code == Some(REQUEST_TOO_LARGE) {
        LlmError::RequestTooLarge
    } else if error.category == ErrorCategory::Unsupported {
        LlmError::UnsupportedCapability { capability: "vision".to_owned() }
    } else if error.category == ErrorCategory::InvalidInput {
        LlmError::InvalidRequest { message }
    } else {
        LlmError::Transport { message }
    }
}

#[cfg(test)]
mod tests {
    use ddk_core::{CompactionTrigger, ErrorComponent, LlmResponse, LlmResponseStream};
    use lingxi_core::types::{ConversationMessage, MessageId};
    use llm_runtime::ApiAttemptsLeft;
    use serde_json::json;
    use sidequery::QuerySource;

    use super::*;

    /// Says its texts, each in an answer of its own, and keeps what it was asked.
    #[derive(Default)]
    struct Model {
        says: Vec<&'static str>,
        asked: Mutex<Option<LlmRequest>>,
    }

    #[async_trait]
    impl Llm for Model {
        fn name(&self) -> &str {
            "model"
        }

        async fn generate_content(
            &self,
            asked: LlmRequest,
            _stream: bool,
        ) -> ddk_core::Result<LlmResponseStream> {
            *self.asked.lock().unwrap() = Some(asked);
            let answers = self.says.iter().map(|text| {
                let content = Some(Content::new("model").with_text(*text));
                Ok(LlmResponse { content, ..Default::default() })
            });
            Ok(Box::pin(futures::stream::iter(answers.collect::<Vec<_>>())))
        }
    }

    /// The engine's request for a summary of `history`.
    fn asks(history: &History, attempts: &ApiAttemptsLeft) -> SideQueryRequest {
        let prompt = ConversationMessage::user(MessageId::new(), "Summarize.".to_owned());
        SideQueryRequest {
            api_attempts_left: Some(attempts.clone()),
            model: "model".to_owned(),
            model_source: None,
            profile: None,
            system_prompt: None,
            typed_attachment_ids: Default::default(),
            task_deliveries: Default::default(),
            messages: history.messages().iter().cloned().chain([prompt]).collect(),
            tools: Vec::new(),
            max_tokens: Some(20_000),
            effort: None,
            query_source: QuerySource::Compaction,
        }
    }

    #[tokio::test]
    async fn the_model_is_asked_as_by_its_agent() {
        let says = |role: &str, text: &str| Content::new(role).with_text(text);
        let talk = [says("user", "Hi."), says("model", "Hello.")];
        let preamble = [says("system", "Be brief.")];
        let mut tools = ToolDeclarations::default();
        tools.insert("lookup".to_owned(), json!({"name": "lookup"}));
        let config = GenerateContentConfig {
            temperature: Some(0.5),
            max_output_tokens: Some(100),
            response_schema: Some(json!({"type": "object"})),
            stop_sequences: vec!["END".to_owned()],
            ..Default::default()
        };
        let request = HistoryCompactionRequest::new(&talk, CompactionTrigger::BeforeModelCall)
            .with_preamble(&preamble)
            .with_tools(&tools)
            .with_config(Some(&config));
        let model = Arc::new(Model { says: vec!["<summary>\nAll.\n"], ..Model::default() });
        let history = Arc::new(History::new(&talk));
        let client = ModelClient::new(model.clone(), &request, history.clone());
        let attempts = ApiAttemptsLeft::new(1);
        client.query(asks(&history, &attempts)).await.unwrap();

        let asked = model.asked.lock().unwrap().take().unwrap();
        let [system, user, answer, prompt] = &asked.contents[..] else { panic!("{asked:?}") };
        assert_eq!([system, user, answer], [&preamble[0], &talk[0], &talk[1]]);
        assert_eq!(*prompt, says("user", "Summarize."));
        assert!(asked.tools.contains_key("lookup"));
        // How the agent answers is not how a summary is written.
        let used = asked.config.unwrap();
        assert_eq!((used.temperature, used.max_output_tokens), (Some(0.5), None));
        assert!(used.response_schema.is_none() && used.stop_sequences.is_empty());
        assert!(used.extensions.contains_key(COMPACTION_REQUEST_KEY));

        let again = client.query(asks(&history, &attempts)).await.unwrap_err();
        assert!(again.to_string().contains("attempt"), "{again}");
        assert!(model.asked.lock().unwrap().is_none(), "the engine's limit holds");
    }

    #[tokio::test]
    async fn the_summary_is_the_text_that_has_it() {
        let written = "<summary>\nAll.\n</summary>";
        let answers = [
            (vec!["I will write it now.", written, "Anything else?"], written),
            (vec!["They met.", " They talked. "], "They talked."),
            (vec![], ""),
        ];
        for (says, expected) in answers {
            let model = Arc::new(Model { says, ..Model::default() });
            let request = HistoryCompactionRequest::new(&[], CompactionTrigger::Requested);
            let history = Arc::new(History::new(&[]));
            let client = ModelClient::new(model, &request, history.clone());
            let answer = client.query(asks(&history, &ApiAttemptsLeft::new(1))).await.unwrap();
            assert_eq!(answer.text.unwrap().string_at(""), Some(expected));
        }
    }

    #[test]
    fn the_engine_learns_what_kind_of_error_it_is() {
        let error = |category, message: &str| {
            AdkError::new(ErrorComponent::Model, category, "model.api_error", message)
        };
        let too_long = "prompt is too long: 210 tokens > 200 maximum";
        let known = classified(&error(ErrorCategory::InvalidInput, too_long));
        assert!(matches!(known, LlmError::ContextOverflow { token_gap: 10 }), "{known:?}");
        let mut too_large = error(ErrorCategory::InvalidInput, "request_too_large");
        too_large.details.upstream_status_code = Some(413);
        assert!(matches!(classified(&too_large), LlmError::RequestTooLarge));
        let pictures = error(ErrorCategory::Unsupported, "no images");
        assert!(matches!(classified(&pictures), LlmError::UnsupportedCapability { .. }));
        let refused = error(ErrorCategory::InvalidInput, "image exceeds 5 MB maximum");
        assert!(matches!(classified(&refused), LlmError::InvalidRequest { message }
            if message == "image exceeds 5 MB maximum"));
        let gone = error(ErrorCategory::Unavailable, "overloaded");
        assert!(matches!(classified(&gone), LlmError::Transport { .. }));
    }
}
