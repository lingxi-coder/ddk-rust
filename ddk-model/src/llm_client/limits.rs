//! How much a model takes in, as LingXi works it out (`llm-runtime/src/service/capabilities.rs` and
//! `orchestrator/src/provider_adapter.rs`).
use std::time::{SystemTime, UNIX_EPOCH};

use ddk_core::ContextLimits;
use lingxi_llm_client::client::context::{ContextRequest, resolve_context};
use lingxi_llm_client::client::{ClientSnapshot, resolve_output_budget};
use lingxi_llm_client::protocol::{ContextWindowSource, PricingContext, ProviderProfile};
use lingxi_llm_client::reasoning::ReasoningSelection;
use lingxi_llm_client::{CodecContext, RequestMode, ResolvedRoute};

use super::{LlmClientModel, is_anthropics_own, listed};

/// The limits of `asked` on `route`; `None` when the client's configuration contradicts itself.
pub(super) fn of(
    asked: &LlmClientModel,
    client: &ClientSnapshot,
    route: &ResolvedRoute,
) -> Option<ContextLimits> {
    let connection = client.profile(&route.profile_name)?;
    let mut model = listed(client, route)?.clone();
    if let Some(window) = asked.context_window {
        model.metadata.context_window_tokens = Some(window);
        model.metadata.context_window_source = ContextWindowSource::Explicit;
    }
    let encoded = CodecContext::for_model(connection, &model, RequestMode::Complete);
    let output = resolve_output_budget(encoded.profile(), &model.request_model, None);
    let request = ContextRequest {
        thinking: Some(asked.reasoning != ReasoningSelection::Disabled),
        ..ContextRequest::default()
    };
    // Prices can differ by the time of day.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|since| since.as_secs());
    let prices = PricingContext { unix_seconds: now, ..PricingContext::default() };
    let output = output.ok().and_then(|budget| budget.value);
    let found = resolve_context(connection, &model, &request, output, &prices).ok()?;

    let mut limits = ContextLimits::of_window(found.context_window_tokens);
    limits.window_is_set = limits.window.is_some()
        && !matches!(
            found.context_window_source,
            ContextWindowSource::Catalog | ContextWindowSource::Observation
        );
    limits.max_input = found.max_input_tokens;
    limits.hard_input = found.hard_input_limit;
    limits.input_budget = found.effective_input_budget;
    if found.shared_window == Some(true) {
        limits.output_reserve = found.output_reserve_tokens.unwrap_or(0);
    }
    limits.claude = claude(connection, &asked.model, found.request_model);
    Some(limits)
}

/// The name that decides what Claude Code allows a model of Anthropic's own service. Whoever asks
/// for `…[1m]` means the long window, also where the provider's name does not say so.
fn claude(connection: &ProviderProfile, asked: &str, sent: String) -> Option<String> {
    let is_long = |name: &str| name.to_lowercase().contains("[1m]");
    let sent = if is_long(asked) && !is_long(&sent) { format!("{sent}[1m]") } else { sent };
    is_anthropics_own(connection).then_some(sent)
}
