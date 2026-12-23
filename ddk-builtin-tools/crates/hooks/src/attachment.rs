// Reduced from LingXi `harness-runtime/crates/hooks/src/attachment.rs`: only what the tools here use.
//! Per-hook-run transcript `attachment` records.
//!
//! claude-code persists exactly ONE `attachment` transcript line for every
//! hook run. The attachment payload's `type` discriminates the outcome; this
//! module builds the three run-outcome payloads the port was missing —
//! `hook_success`, `hook_non_blocking_error`, `hook_cancelled` — with
//! claude's EXACT key ORDER and conditional-field presence.
//!
//! # Oracle evidence
//!
//! Key ORDER is byte-locked against BOTH sources:
//!
//! * **Real 2.1.220 transcripts** (`~/.claude/projects/**/*.jsonl`, 26 048
//!   hook attachment records mined): every one of the 25 901 `hook_success`
//!   records has the key tuple
//!   `(type, hookName, toolUseID, hookEvent, content, stdout, stderr,
//!   exitCode, command, durationMs)`; `hook_non_blocking_error` has
//!   `(type, hookName, toolUseID, hookEvent, stderr, stdout, exitCode,
//!   command, durationMs)`; `hook_cancelled` has
//!   `(type, hookName, toolUseID, hookEvent, command, durationMs, timedOut,
//!   timeoutMs)`.
//! * **The 2.1.220 binary** (`~/.local/share/claude/versions/2.1.220`), the
//!   command-hook runner at BIN off **237798900–237806040**:
//!   - exit-0 success — `Va({type:"hook_success",hookName:f,toolUseID:r,
//!     hookEvent:p,content:Ae,stdout:Ce.stdout,stderr:Ce.stderr,
//!     exitCode:Ce.status,command:ee,durationMs:Ee})`
//!   - non-blocking error — `Va({type:"hook_non_blocking_error",hookName:f,
//!     toolUseID:r,hookEvent:p,stderr:…,stdout:…,exitCode:…,command:ee,
//!     durationMs:Ee})`
//!   - aborted — `Va({type:"hook_cancelled",hookName:f,toolUseID:r,
//!     hookEvent:p,command:ee,durationMs:Ee,timedOut:!o?.aborted,
//!     timeoutMs:re})`
//!
//! `command` is `ee = qq(hook)` (BIN off **230279724**): the hook's
//! `statusMessage` when set, else `iSe(hook)` (BIN off **230279432**) — the
//! per-arm rendering `command [args…]` / `prompt` / `url` /
//! `server/tool` / `"callback"` / `"function"`.
//!
//! Conditional presence (keys must be ABSENT, never `null`):
//! * `command` / `durationMs` on `hook_non_blocking_error` are omitted by the
//!   HTTP and `mcp_tool` arms (BIN off 237799357 / 237800962), which yield the
//!   payload without them.
//! * `timedOut` / `timeoutMs` on `hook_cancelled` travel as a PAIR: the
//!   command / HTTP / `mcp_tool` cancel arms emit both, the prompt / agent
//!   early-return arm (BIN off 237798423) and the `PostToolUse` re-yield
//!   (BIN off 234725805) emit NEITHER — hence [`CancellationTimeout`] models
//!   them as one optional unit rather than two independent options.
use std::future::Future;
use std::pin::Pin;

/// Generation lease carried by tool-scoped hook dispatches. The host wraps
/// externally visible hook publications in this lease so reset/drop can
/// reject or cancel stale appends without coupling `hooks` to the orchestrator.
pub trait HookPublicationGuard: Send + Sync {
    /// Whether the executor generation that issued this guard is still active.
    fn is_current(&self) -> bool;

    /// Return the generation cancellation signal for host-level admission.
    /// `None` is valid for publications that do not belong to an autonomous
    /// W1 generation.
    fn generation_cancellation_token(&self) -> Option<lingxi_core::host::CancellationToken>;

    /// Run one side effect only while its owning executor generation remains
    /// current. The publication future is dropped when the generation resets.
    fn publish_if_current<'a>(
        &'a self,
        publication: Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// Admit one mutation while the generation is current, then let it finish
    /// under the lease. Use this for durable writes that may delegate to
    /// uncancellable blocking I/O; dropping their await does not stop the
    /// underlying operation.
    fn commit_if_current<'a>(
        &'a self,
        mutation: Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Linearize a future's first poll with generation retirement without keeping
/// the commit lease while an already-entered operation waits for completion.
/// Retirement drains admitted commits, so either this first poll finishes
/// before retirement returns or a retired generation never polls the future.
pub async fn run_with_first_poll_admission<F>(
    guard: &dyn HookPublicationGuard,
    future: F,
) -> Option<F::Output>
where
    F: Future + Send,
    F::Output: Send,
{
    let mut future = Box::pin(future);
    let mut first_poll = None;
    let admitted = guard
        .commit_if_current(Box::pin(std::future::poll_fn(|context| {
            first_poll = Some(future.as_mut().poll(context));
            std::task::Poll::Ready(())
        })))
        .await;
    if !admitted {
        return None;
    }
    match first_poll.expect("an admitted first poll ran under its commit lease") {
        std::task::Poll::Ready(output) => Some(output),
        std::task::Poll::Pending => Some(future.await),
    }
}
