// Reduced from LingXi `harness-runtime/crates/core/src/host/orchestrator.rs`: only the direction of
// a partial summary.
//! The direction of a partial summary.

/// Public handle to the orchestrator that slash commands operate against.
///
/// Summarize direction — oracle `xer`'s second parameter, defaulting `"from"`.
///
/// The two options differ in which HALF of the conversation survives verbatim,
/// and therefore where the summary sits:
///
/// | Direction | Summarized | Retained | Summary sits |
/// |---|---|---|---|
/// | [`Self::From`] | messages AFTER the chosen point | a HEAD | at the END |
/// | [`Self::UpTo`] | messages BEFORE the chosen point | a TAIL | at the START |
///
/// 🚨 The mapping is the opposite of the intuitive reading of the labels, and
/// the prompt bodies are what settle it: `SUMMARIZE_FROM_PROMPT` says the
/// earlier messages "are being kept intact", `SUMMARIZE_UP_TO_PROMPT` says the
/// summary "will be placed at the start of a continuing session".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummarizeDirection {
    /// `"from"` — "Summarize from here". Everything from the chosen message on
    /// is summarized; earlier messages are kept verbatim BEFORE the summary.
    From,
    /// `"up_to"` — "Summarize up to here". Everything before the chosen message
    /// is summarized; that message and everything after it are kept verbatim
    /// AFTER the summary.
    UpTo,
}

impl SummarizeDirection {
    /// The wire spelling (`"from"` / `"up_to"`) used by the picker option and
    /// the persisted boundary metadata.
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::UpTo => "up_to",
        }
    }
}
