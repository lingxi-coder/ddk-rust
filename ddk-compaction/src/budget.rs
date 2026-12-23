//! How long a conversation may get, as LingXi's orchestrator works it out from the limits of the
//! model's connection (`orchestrator/src/provider_adapter.rs`, `RouteCompactBudget`).

use compaction::context_window::{context_window_for_model, max_output_tokens_for_model};
use compaction::thresholds::{
    AutoCompactWindowSource, MAX_OUTPUT_TOKENS_FOR_SUMMARY, native_threshold_for_input_budget,
    native_warning_for_input_budgets, resolve_auto_compact_window, threshold_for_input_budget,
};
use ddk_core::intra_compaction::{DEFAULT_CONTEXT_WINDOW_FRACTION, DEFAULT_TOKEN_THRESHOLD};
use ddk_core::{ContextLimits, IntraCompactionConfig};
use llm_runtime::model::context_window::is_claude_family;

/// The input tokens a model has room for.
pub(crate) struct Budget {
    /// What the provider allows or the application set.
    provider: Option<u64>,
    /// What Claude Code allows for a Claude model that Anthropic serves itself.
    native: Option<Native>,
    /// The tokens at which the application wants to compact.
    pinned: Option<u64>,
    /// Beyond which the provider turns a request down.
    hard: Option<u64>,
    source: AutoCompactWindowSource,
}

struct Native {
    /// Of the window that is used before a conversation is compacted.
    selected: u64,
    /// Of the whole window.
    actual: u64,
}

impl Budget {
    pub(crate) fn new(model: &str, limits: &ContextLimits, config: &IntraCompactionConfig) -> Self {
        let claude = limits.claude.as_deref().filter(|name| is_claude_family(name));
        let mut configured =
            resolve_auto_compact_window(claude.unwrap_or(model), &[], None, config.enabled);
        // LingXi knows the models of its catalog by name. Here the model tells its window.
        if configured.source == AutoCompactWindowSource::UnknownModel && limits.window.is_some() {
            configured.source = AutoCompactWindowSource::Auto;
        }
        let source = configured.source;
        let set =
            matches!(source, AutoCompactWindowSource::Env | AutoCompactWindowSource::Settings);
        let provider = if set && claude.is_none() {
            let budget = configured.configured.saturating_sub(limits.output_reserve);
            [Some(budget), limits.input_budget, limits.hard_input].into_iter().flatten().min()
        } else {
            limits.input_budget
        };
        let native = claude.map(|name| {
            let actual = match limits.window {
                Some(window) if limits.window_is_set => window,
                _ => context_window_for_model(name, &[]),
            };
            let window = match source {
                AutoCompactWindowSource::Auto | AutoCompactWindowSource::UnknownModel => actual,
                _ => actual.min(configured.configured),
            };
            Native {
                selected: native_budget(name, window, limits),
                actual: native_budget(name, actual, limits),
            }
        });
        // The fraction counts only where the application chose one.
        let share = Some(config.context_window_fraction)
            .filter(|share| *share != DEFAULT_CONTEXT_WINDOW_FRACTION && limits.window.is_some())
            .map(|_| config.threshold_for(limits.window));
        let hard = [limits.hard_input.or(limits.window), native.as_ref().map(|it| it.actual)];
        let hard = hard.into_iter().flatten().min();
        Self { provider, native, pinned: config.token_threshold.or(share), hard, source }
    }

    /// The tokens at which the conversation is compacted.
    pub(crate) fn threshold(&self) -> u64 {
        let provider = self.provider.map(threshold_for_input_budget);
        let native =
            self.native.as_ref().map(|native| native_threshold_for_input_budget(native.selected));
        let known = provider.into_iter().chain(native).min();
        match self.pinned {
            Some(limit) => provider.map_or(limit, |ceiling| ceiling.min(limit)),
            // LingXi waits for the provider to turn a request down when it knows no limit.
            None => known.unwrap_or(DEFAULT_TOKEN_THRESHOLD),
        }
    }

    /// Whether the provider will turn down a request of so many tokens.
    pub(crate) fn is_exceeded_by(&self, tokens: u64) -> bool {
        self.native.as_ref().is_some_and(|native| {
            native_warning_for_input_budgets(tokens, native.selected, native.actual, true)
                .is_at_blocking_limit
        })
    }

    /// Whether the model takes in a request of so many tokens, as far as its limits are known.
    pub(crate) fn holds(&self, tokens: u64) -> bool {
        self.hard.is_none_or(|most| tokens <= most)
    }

    /// Whether the last answer and its tool results stay as they are when the conversation is
    /// compacted. Otherwise the summary stands for all of it.
    pub(crate) fn keeps_last_round(&self) -> bool {
        self.source != AutoCompactWindowSource::Auto
    }
}

fn native_budget(model: &str, window: u64, limits: &ContextLimits) -> u64 {
    let reserve = max_output_tokens_for_model(model).min(MAX_OUTPUT_TOKENS_FOR_SUMMARY);
    let budget = window.saturating_sub(reserve);
    limits.max_input.map_or(budget, |most| budget.min(most))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(limits: &ContextLimits, config: &IntraCompactionConfig) -> Budget {
        Budget::new("some-model", limits, config)
    }

    #[test]
    fn a_known_window_leaves_room_for_the_answer() {
        let automatic = IntraCompactionConfig::default();
        for (window, threshold) in [(8_000, 7_200), (73_713, 66_342), (1_000_000, 987_000)] {
            let budget = budget(&ContextLimits::of_window(Some(window)), &automatic);
            assert_eq!(budget.threshold(), threshold);
            assert!(!budget.keeps_last_round());
            assert!(!budget.is_exceeded_by(u64::MAX), "only an estimate");
            assert!(budget.holds(window) && !budget.holds(window + 1));
        }
    }

    #[test]
    fn an_unknown_window_is_taken_to_be_small() {
        let budget = budget(&ContextLimits::default(), &IntraCompactionConfig::default());
        assert_eq!(budget.threshold(), DEFAULT_TOKEN_THRESHOLD);
        assert!(budget.keeps_last_round());
    }

    #[test]
    fn the_application_can_ask_for_less() {
        let window = ContextLimits::of_window(Some(100_000));
        let at = IntraCompactionConfig::at_tokens;
        assert_eq!(budget(&window, &at(50_000)).threshold(), 50_000);
        assert_eq!(budget(&window, &at(500_000)).threshold(), 90_000, "not more than fits");
        assert_eq!(budget(&ContextLimits::default(), &at(5)).threshold(), 5);
        let half = IntraCompactionConfig::at_window_fraction(0.5);
        assert_eq!(budget(&window, &half).threshold(), 50_000);
        assert_eq!(budget(&ContextLimits::default(), &half).threshold(), DEFAULT_TOKEN_THRESHOLD);
    }

    #[test]
    fn a_claude_model_has_the_limits_of_claude_code() {
        let config = IntraCompactionConfig::default();
        let mut limits = ContextLimits::of_window(Some(200_000));
        limits.claude = Some("claude-haiku-4-5".to_owned());
        let budget = budget(&limits, &config);
        // 200,000 without 20,000 for the summary and 13,000 to spare.
        assert_eq!(budget.threshold(), 167_000);
        assert!(!budget.is_exceeded_by(176_999));
        assert!(budget.is_exceeded_by(177_000));
        assert!(budget.holds(180_000) && !budget.holds(180_001));

        // The provider takes fewer tokens as input than fit into the window.
        limits.max_input = Some(150_000);
        assert_eq!(Budget::new("claude", &limits, &config).threshold(), 137_000);
        limits.max_input = None;

        // A server with a window of its own.
        limits.window = Some(50_000);
        limits.input_budget = limits.window;
        limits.window_is_set = true;
        assert_eq!(Budget::new("claude", &limits, &config).threshold(), 17_000);
    }

    #[test]
    fn a_newer_claude_model_leaves_most_of_a_long_window_alone() {
        for model in ["claude-opus-5-5", "claude-opus-5-6", "claude-sonnet-5-6"] {
            let mut limits = ContextLimits::of_window(Some(1_000_000));
            limits.claude = Some(model.to_owned());
            let budget = budget(&limits, &IntraCompactionConfig::default());
            // Claude Code uses 400,000 of it.
            assert_eq!(budget.threshold(), 367_000, "{model}");
            assert!(budget.keeps_last_round());
            assert!(!budget.is_exceeded_by(500_000));
        }
    }
}
