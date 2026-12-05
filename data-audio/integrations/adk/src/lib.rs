//! ADK tool adapters for Data Audio. The audio library has no dependency on this crate.

mod tools;

pub use tools::{ApplyFxTool, GenerateMusicTool, SpeakTool, TranscribeTool};

fn meter(
    billing: data_audio::AudioBilling,
    unit: data_audio::UsageUnit,
    amount: u64,
) -> (adk_core::UsageCall, adk_core::MeteredUsage) {
    let units = data_audio::UsageVector::new().with(unit, amount);
    let cost = billing.estimate_cost_micro_usd(&units);
    let adk_unit = match unit {
        data_audio::UsageUnit::AudioMillis => adk_core::UsageUnit::AudioMillis,
        data_audio::UsageUnit::Characters => adk_core::UsageUnit::Characters,
        _ => unreachable!("only audio transcription and synthesis are metered here"),
    };
    let call = adk_core::UsageCall::new(billing.vendor, billing.model);
    let usage = adk_core::MeteredUsage::new(adk_core::UsageVector::new().with(adk_unit, amount));
    match cost {
        Some(cost) => (call.with_max_cost_micro_usd(cost), usage.with_cost_micro_usd(cost)),
        None => (call, usage),
    }
}
