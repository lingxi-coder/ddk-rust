// Reduced from LingXi `harness-runtime/crates/core/src/host/instruction_announcements.rs`: only what the tools here use.
//! Pure .286 instructions announcement payloads and model rendering.
//! Oracle: src_183727495.js H_o / FFn / O_o / Z4e / W4e / X4e,
//! src_179372957.js ARe / W5n; attachment projection uses Yi / ol.

/// Native file Read and automatic recall share the same age warning. Each
/// caller supplies its own envelope and the age of the bytes it actually read.
#[must_use]
pub fn memory_age_warning(age_days: u64) -> Option<String> {
    (age_days > 1).then(|| {
        format!(
            "This memory is {age_days} days old. Memories are point-in-time \
             observations, not live state \u{2014} claims about code behavior or \
             file:line citations may be outdated. Verify against current code \
             before asserting as fact."
        )
    })
}
