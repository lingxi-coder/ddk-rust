// Modified from ADK-Rust (fa30cd6e) for Data Audio.

//! Pricing metadata that a host can use to meter an audio call.
//!
//! A cloud provider reports the vendor and model its calls are billed under
//! ([`SttProvider::billing`](crate::SttProvider::billing),
//! [`TtsProvider::billing`](crate::TtsProvider::billing)). Local models return `None`.
//!
//! | Call | Unit |
//! |------|------|
//! | Transcription | [`UsageUnit::AudioMillis`] of the audio sent |
//! | Synthesis | [`UsageUnit::Characters`] of the text sent |
//!
//! `rate: None` identifies a billed provider whose per-unit price is unknown. The host
//! decides how to handle unknown prices and enforce budgets.
//!
//! # Example
//!
//! ```
//! use data_audio::{AudioBilling, UnitRate, UsageUnit, UsageVector};
//!
//! // $0.18 per audio hour, billed in whole seconds rounded down.
//! let billing = AudioBilling::new("muse", "muse-voice-transcribe-1.0").with_rate(
//!     UnitRate::new(UsageUnit::AudioMillis, 180_000, 3_600_000).rounded_down_to(1_000),
//! );
//! let usage = UsageVector::new().with(UsageUnit::AudioMillis, 90_000);
//! assert_eq!(billing.estimate_cost_micro_usd(&usage), Some(4_500));
//! ```

use crate::usage::{UnitRate, UsageVector};

#[cfg(doc)]
use crate::usage::UsageUnit;

/// The vendor and model an audio provider's calls are billed under, and their price when
/// known.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AudioBilling {
    /// The spend key vendor, such as `deepgram` or `openai`.
    pub vendor: String,
    /// The model billed, named in budget errors and logs.
    pub model: String,
    /// The price per unit, or `None` when unknown.
    pub rate: Option<UnitRate>,
}

impl AudioBilling {
    /// Calls to `model` billed by `vendor`, at an unknown price.
    pub fn new(vendor: impl Into<String>, model: impl Into<String>) -> Self {
        Self { vendor: vendor.into(), model: model.into(), rate: None }
    }

    /// Prices every call at `rate`.
    pub fn with_rate(mut self, rate: UnitRate) -> Self {
        self.rate = Some(rate);
        self
    }

    /// Estimates the price of `units` when the provider supplies a rate.
    pub fn estimate_cost_micro_usd(&self, units: &UsageVector) -> Option<u64> {
        self.rate.map(|rate| rate.cost_micro_usd(units.get(rate.unit)))
    }
}
