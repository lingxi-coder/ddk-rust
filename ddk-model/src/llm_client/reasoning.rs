//! How a model thinks, and which of its earlier thinking it gets back. Each provider has rules of
//! its own for both; llm-client knows which settings each model takes.
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, PoisonError};

use lingxi_llm_client::protocol::{
    BudgetSupport, CapabilitySupport, ChatRequest, ContentBlock, EffortSupport, InferenceFeatures,
    LlmError, LlmErrorKind, ModelCapability, ModelProfile, ProtocolFamily, ProviderProfile,
    ReasoningEffort, ThinkingConfig, ThinkingMode,
};
use lingxi_llm_client::reasoning::{
    ReasoningControlSpec, ReasoningSelection, ReasoningTarget, apply_reasoning_selection,
    reasoning_control_spec,
};

use super::replay::{is_blank, seal};

/// A connection a call may use, and its name for the model.
pub(super) type Way<'a> = (&'a ProviderProfile, &'a str);

fn listed<'a>((connection, model): Way<'a>) -> Option<&'a ModelProfile> {
    connection.models.iter().find(|one| one.request_model == model)
}

fn reasons(way: Way<'_>) -> CapabilitySupport {
    listed(way).map_or(CapabilitySupport::Unknown, |one| {
        one.capability_support_for(ModelCapability::Reasoning)
    })
}

/// The setting that makes the model think as `asked`; `None` leaves it to the provider.
///
/// # Errors
///
/// Says why when the model has no such setting. Another one is not what was asked for.
pub(super) fn setting(
    way: Way<'_>,
    asked: &ReasoningSelection,
) -> Result<Option<ThinkingConfig>, String> {
    let (connection, model) = way;
    let mut features = listed(way)
        .map(|one| one.info.features.on_connection(&connection.info.features))
        .unwrap_or_default();
    let unknown = CapabilitySupport::Unknown;
    if connection.inference.reasoning.is_none()
        && features.thinking == unknown
        && reasons(way) == unknown
        && reasoning_control_spec(target(way, &features)) == ReasoningControlSpec::default()
    {
        // Nobody has said how this model thinks, as with one on this computer.
        let known = std::mem::replace(&mut features, any_setting());
        features.overlay(&known);
    }
    if let ReasoningSelection::TokenBudget(_) = asked
        && features.budget.support == CapabilitySupport::Supported
    {
        // llm-client offers a budget only within two stated bounds. One that nobody states, as
        // the upper one of Claude models, excludes nothing.
        features.budget.min_tokens.get_or_insert(1);
        features.budget.max_tokens.get_or_insert(u32::MAX);
    }
    let mut request = ChatRequest::new(model);
    apply_reasoning_selection(&mut request, target(way, &features), asked.clone())?;
    let mut setting = request.thinking;
    // Over Anthropic's protocol a level alone does not make every model think.
    if let (Some(setting), ReasoningSelection::Level(_)) = (&mut setting, asked)
        && connection.protocol.is_anthropic_family()
        && features.supports_mode(ThinkingMode::Adaptive) == CapabilitySupport::Supported
    {
        setting.mode = Some(ThinkingMode::Adaptive);
    }
    Ok(setting)
}

fn target<'a>(
    (connection, model): Way<'a>,
    features: &'a InferenceFeatures,
) -> ReasoningTarget<'a> {
    ReasoningTarget {
        profile_name: Some(&connection.profile_name),
        protocol: &connection.protocol,
        base_url: &connection.base_url,
        model,
        features,
        inference: &connection.inference,
    }
}

/// All that a protocol can say of thinking.
fn any_setting() -> InferenceFeatures {
    InferenceFeatures {
        modes: Some(vec![ThinkingMode::Disabled, ThinkingMode::Enabled, ThinkingMode::Adaptive]),
        budget: BudgetSupport { support: CapabilitySupport::Supported, ..BudgetSupport::default() },
        effort: EffortSupport {
            levels: Some(ReasoningEffort::ALL.to_vec()),
            ..EffortSupport::default()
        },
        ..InferenceFeatures::default()
    }
}

/// The setting for a call that may use each of `ways`: what it says is said to all of them.
pub(super) fn shared<'a>(
    ways: impl Iterator<Item = Way<'a>>,
    asked: &ReasoningSelection,
) -> Option<ThinkingConfig> {
    ways.map(|way| match setting(way, asked) {
        Ok(setting) => setting.unwrap_or_default(),
        Err(reason) => {
            tracing::debug!(%reason, "the provider's own default applies");
            ThinkingConfig::default()
        }
    })
    .reduce(|one, other| ThinkingConfig {
        mode: one.mode.filter(|_| one.mode == other.mode),
        budget: one.budget.filter(|_| one.budget == other.budget),
        effort: one.effort.filter(|_| one.effort == other.effort),
    })
    .filter(|setting| *setting != ThinkingConfig::default())
}

/// How the model thinks about a summary, when it thinks as `asked` at other times: at the lowest
/// effort below it that all `ways` have. Any setting other than an effort stays, as in LingXi's
/// `compact_effort`.
pub(super) fn for_summary<'a, W: Iterator<Item = Way<'a>>>(
    ways: impl Fn() -> W,
    asked: &ReasoningSelection,
) -> ReasoningSelection {
    const LEVELS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
    let rank = match asked {
        ReasoningSelection::Level(asked) => LEVELS.iter().position(|level| level == asked),
        _ => None,
    };
    LEVELS[..rank.unwrap_or(0)]
        .iter()
        .map(|level| ReasoningSelection::Level((*level).to_owned()))
        .find(|level| ways().all(|way| setting(way, level).is_ok()))
        .unwrap_or_else(|| asked.clone())
}

/// Whether the provider keeps the model's reasoning on its servers and hands out a reference to
/// it, which leads nowhere once the provider has deleted its copy.
pub(super) fn is_kept_away(way: Way<'_>) -> bool {
    let (connection, _) = way;
    connection.protocol == ProtocolFamily::OpenAiResponses
        && matches!(connection.provider_id.as_str(), "openai" | "xai")
        && connection.extra["body"]["store"].is_null()
        && reasons(way) == CapabilitySupport::Supported
}

/// Asks for the reasoning itself, sealed, so that a conversation can go on at any time.
pub(super) fn ask_for_all(chat: &mut ChatRequest) {
    let controls = &mut chat.controls.responses;
    controls.store = Some(false);
    controls.include.push("reasoning.encrypted_content".to_owned());
}

/// Whether the connection takes thinking back only with its signature, as Anthropic's protocol
/// does.
pub(super) fn wants_signatures((connection, _): Way<'_>) -> bool {
    connection.protocol.is_anthropic_family()
        && connection.extra["supports_unsigned_thinking"] != true
}

/// Leaves out thinking without a signature: that of an answer that broke off, or of a server
/// that signs none. One such block would have every later call refused.
pub(super) fn leave_out_unsigned(chat: &mut ChatRequest) {
    leave_out(chat, |block| {
        matches!(block, ContentBlock::Thinking { .. }) && seal(block).is_none()
    });
}

/// Takes the blocks that are `unwanted` out of the history. Blank text stays only beside sealed
/// reasoning, which is tied to it: Anthropic refuses it elsewhere. A message that says nothing
/// more goes too. Returns whether there were any `unwanted` blocks.
fn leave_out(chat: &mut ChatRequest, mut unwanted: impl FnMut(&ContentBlock) -> bool) -> bool {
    let mut found = false;
    chat.messages.retain_mut(|message| {
        let before = message.content.len();
        message.content.retain(|block| !unwanted(block));
        found |= message.content.len() < before;
        if !message.content.iter().any(|block| seal(block).is_some()) {
            message.content.retain(|block| !is_blank(block));
        }
        !message.content.is_empty()
    });
    found
}

/// The thinking a provider has refused to take back.
///
/// Newer Claude models tie their thinking to all that came before it. When the instructions, the
/// tools or the earlier history change, as they do once a conversation is summarized, the
/// provider refuses that thinking in every later call. It has to stay out then: one block put
/// back would make those after it invalid too.
#[derive(Clone, Default)]
pub(super) struct Refused(Arc<Mutex<HashSet<u64>>>);

impl Refused {
    /// More than this many are forgotten. Each costs one refused call to learn again.
    const LIMIT: usize = 100_000;

    /// Leaves out what was refused before.
    pub(super) fn leave_out(&self, chat: &mut ChatRequest) {
        let refused = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !refused.is_empty() {
            leave_out(chat, |block| seal(block).is_some_and(|seal| refused.contains(&hash(seal))));
        }
    }

    /// Leaves out all thinking when `error` refuses some of it, and remembers it. Returns whether
    /// `chat` can be sent again.
    pub(super) fn learn(&self, error: &LlmError, chat: &mut ChatRequest) -> bool {
        if !refuses_thinking(error) {
            return false;
        }
        let mut refused = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if refused.len() > Self::LIMIT {
            refused.clear();
        }
        leave_out(chat, |block| {
            let seal = seal(block);
            refused.extend(seal.map(hash));
            seal.is_some()
        })
    }
}

fn hash(seal: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    seal.hash(&mut hasher);
    hasher.finish()
}

/// Only its words tell this refusal from other invalid requests.
fn refuses_thinking(error: &LlmError) -> bool {
    if error.kind() != LlmErrorKind::InvalidRequest {
        return false;
    }
    let message = error.to_string().to_lowercase().replace('`', "");
    let says = |words: &str| message.contains(words);
    says("bound to a different conversation")
        || says("not created in this conversation")
        || says("thinking_signature")
        || says("signature in thinking block")
        || says("invalid data in redacted_thinking block")
        || says("thinking.signature") && says("field required")
        || (says("thinking block") || says("redacted_thinking"))
            && (says("cannot be modified") || says("invalid signature"))
}
