// Reduced from LingXi `harness-runtime/crates/sidequery/src/provider_side_query.rs`: only the
// marker of a manual compaction of an SDK history.
//! Which messages of a manual compaction an SDK selected.

tokio::task_local! {
    static SDK_MANUAL_SOURCES: Option<std::collections::HashSet<lingxi_core::types::MessageId>>;
}

/// Bind the source shapes of the selected SDK history for this command alone.
/// Ordinary, reactive and concurrent requests do not inherit this scope.
pub async fn with_sdk_manual_sources<F: std::future::Future>(
    sources: Option<std::collections::HashSet<lingxi_core::types::MessageId>>,
    future: F,
) -> F::Output {
    SDK_MANUAL_SOURCES.scope(sources, future).await
}

/// True only for a manual SDK fork with explicit source information.
#[must_use]
pub fn has_sdk_manual_sources() -> bool {
    SDK_MANUAL_SOURCES
        .try_with(Option::is_some)
        .unwrap_or(false)
}
