// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! The places where ADK-Rust's guardrails screen messages, answers and tool calls.
//!
//! DDK has no guardrails, so everything passes. The places are kept so that the agent loop
//! can be compared with its source.

use ddk_core::{CitationMetadata, Content, Event, GroundingSource, Result};

/// The guardrails of an agent's messages: none.
pub struct GuardrailSet;

impl GuardrailSet {
    pub fn new() -> Self {
        Self
    }
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// What a guardrail set is screening.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Phase {
    /// A user message.
    Input,
    /// What the agent produces.
    Output,
}

/// What an agent knows about a final answer's grounding: the sources its run retrieved and
/// the answer's citations.
#[derive(Clone, Copy)]
#[expect(dead_code, reason = "only output guardrails read the evidence")]
pub(crate) struct Grounding<'a> {
    pub(crate) retrieved: &'a [GroundingSource],
    pub(crate) citations: Option<&'a CitationMetadata>,
}

/// Content a guardrail set let through, with the low-severity failures it passed.
pub(crate) struct Screened {
    pub(crate) content: Content,
    pub(crate) warnings: Warnings,
}

impl Screened {
    pub(crate) fn unscreened(content: Content) -> Self {
        Self { content, warnings: Warnings::default() }
    }
}

/// The low-severity failures of the output guardrails that screened one event.
#[derive(Default)]
pub(crate) struct Warnings {}

impl Warnings {
    /// Adds the warnings of another screening of the same event.
    pub(crate) fn extend(&mut self, other: Warnings) {
        let _ = other;
    }

    /// Records the failures on `event`, under `GUARDRAIL_WARNINGS_KEY`, so the client and the
    /// session see what the guardrails flagged but passed.
    pub(crate) fn record_on(&self, event: &mut Event) {
        let _ = event;
    }
}

pub(crate) async fn enforce_guardrails(
    _guardrails: &GuardrailSet,
    content: &Content,
    _phase: Phase,
) -> Result<Screened> {
    Ok(Screened::unscreened(content.clone()))
}

pub(crate) async fn screen_model_output(
    _guardrails: &GuardrailSet,
    content: Content,
    _preamble: bool,
    _grounding: Grounding<'_>,
) -> Result<Screened> {
    Ok(Screened::unscreened(content))
}

/// The guardrails of an agent's tool calls: none.
pub struct ToolGuardrailSet;

impl ToolGuardrailSet {
    pub fn new() -> Self {
        Self
    }
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Outcome of screening a tool call.
pub(crate) enum ToolScreening {
    /// The call may proceed with these arguments.
    Allow(serde_json::Value),
    /// The call is refused, with a reason to report back to the model.
    #[expect(dead_code, reason = "nothing refuses a call without guardrails")]
    Deny(String),
}

pub(crate) async fn screen_tool_call(
    _guardrails: &ToolGuardrailSet,
    _tool_name: &str,
    args: &serde_json::Value,
) -> ToolScreening {
    ToolScreening::Allow(args.clone())
}

/// Presents a tool guardrail set to the governed execution path as its screen.
pub(crate) struct GuardrailScreen<'a>(pub(crate) &'a ToolGuardrailSet);

#[async_trait::async_trait]
impl ddk_core::ToolCallScreen for GuardrailScreen<'_> {
    async fn screen(
        &self,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String> {
        match screen_tool_call(self.0, tool_name, args).await {
            ToolScreening::Allow(args) => Ok(args),
            ToolScreening::Deny(reason) => Err(reason),
        }
    }
}

pub(crate) async fn screen_tool_result(
    _guardrails: &ToolGuardrailSet,
    _tool_name: &str,
    _args: &serde_json::Value,
    _executed: bool,
    content: Content,
) -> (Content, Vec<String>) {
    (content, Vec::new())
}
