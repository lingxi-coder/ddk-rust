// Reduced from LingXi `harness-runtime/crates/tasks/src/handlers/monitor.rs`: only what the tools here use.
//! Shell stdout event monitor (`monitor_ws`).

use crate::handlers::{NoopStatusSink, TaskStatusSink};
use crate::id::TaskType;
use crate::output_manager::TaskOutputManager;
use crate::state::TaskStatus;
use crate::task_trait::{Task, TaskContext, TaskError, TaskHandle, TaskSpawnInput};
use async_trait::async_trait;
use lingxi_core::host::{
    BackgroundTaskHandle, ProcessCommand, ProcessRunner, RuntimeSpawner, Sandbox,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use mobile_linux_api::{ProcessError, ProcessStreamSink};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

const HANDLER_NAME: &str = "monitor_ws";
const BYPASS_REASON: &str = "monitor_task";
/// Audit reason when the command arrived ALREADY wrapped by the tool's
/// `shouldUseSandbox` decision — the construction is a bypass, the command is
/// not. Distinguishing the two is what keeps the audit log honest.
const CONFINED_REASON: &str = "monitor_task_sandbox_wrapped";
const BATCH_WINDOW: Duration = Duration::from_millis(200);
const TOKEN_CAPACITY: f64 = 10.0;
const TOKEN_REFILL_SECS: f64 = 2.0;
const HIGH_VOLUME_STOP: Duration = Duration::from_secs(30);
/// Oracle `aEe*3` — how long since the LAST SUPPRESSED event the high-volume
/// window is forgiven. Keyed on the last suppression, not the last batch: a
/// monitor that keeps emitting at a sustainable rate must not have its window
/// reset by its own well-behaved traffic.
const HIGH_VOLUME_FORGIVE: Duration = Duration::from_secs(6);
/// Upper bound on how long the worker waits for `TaskRegistry::spawn` to publish
/// its registry row before giving up. Registration normally lands microseconds
/// after `spawn` returns; a wait this long means the spawn future was dropped
/// (turn/session teardown), so the worker exits instead of busy-polling forever.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(5);
/// Oracle `cFe` — per-line cap, measured AFTER trimming.
const MAX_EVENT_CHARS: usize = 500;
/// Oracle `SHn` — cap on the joined batch.
const MAX_BATCH_CHARS: usize = 3000;
/// Oracle `Umn`'s per-line suffix. The batch suffix is NOT the same string —
/// it carries a leading newline (`\n...(truncated)`), because it is appended
/// after a `\n`-joined block rather than mid-line.
const TRUNCATION_SUFFIX: &str = "...(truncated)";
/// Oracle marker delivered on a monitor's timeout, before the kill. The dash is
/// U+2014 EM DASH with one ASCII space either side.
const TIMEOUT_MARKER: &str = "[Monitor timed out \u{2014} re-arm if needed.]";

/// 2.1.286 `l7()`: bounded Monitor rollout, enabled by default.
pub fn bounded_monitors_enabled() -> bool {
    telemetry::flag_bool("tengu_breezy_crescent", true)
}

/// 2.1.270 `Vye()`: ten minutes for single-shot print, thirty otherwise.
pub fn bounded_monitor_timeout_ms() -> u64 {
    if lingxi_core::host::session_flags::is_single_shot_print_session() {
        600_000
    } else {
        1_800_000
    }
}

/// Upstream `Lt(ms, {hideTrailingZeros:true})` formatting.
pub fn monitor_duration(ms: u64) -> String {
    let text = lingxi_core::host::shell_support::format_duration_ms(ms);
    let mut parts: Vec<_> = text.split(' ').collect();
    while parts.len() > 1 && parts.last().is_some_and(|part| part.starts_with('0')) {
        parts.pop();
    }
    parts.join(" ")
}

/// Apply Native `TextEncoder` semantics at the OS process-command boundary.
/// Source monitor input remains a UJP everywhere before this helper.
fn process_command_text(source: &Utf16JsonProjection) -> String {
    let units = source
        .string_units("")
        .expect("monitor command is a root-string projection");
    String::from_utf16_lossy(&units)
}

fn timeout_notice(timeout_ms: u64, events: usize, bounded: bool) -> String {
    if !bounded {
        return TIMEOUT_MARKER.into();
    }
    let duration = monitor_duration(timeout_ms);
    if events == 0 {
        format!("[Monitor expired after {duration} with no events delivered. Re-arm it if you still need the watch — and widen the filter if silence was unexpected.]")
    } else {
        let noun = if events == 1 { "event" } else { "events" };
        format!("[Monitor expired after {duration} with {events} {noun} delivered. Re-arm it if you still need the watch.]")
    }
}

/// Truncate to `limit` UTF-16 code units, returning `None` when nothing needed
/// cutting.
///
/// The oracle measures with JS `String.length` and cuts with `slice`, both of
/// which count UTF-16 code units — an emoji is 2. Counting `char`s instead
/// would let a line of astral text through at twice the intended size. The cut
/// lands on a whole `char`, which is also what the oracle's slice achieves for
/// any well-formed input.
fn truncate_utf16(value: &str, limit: usize) -> Option<String> {
    let total: usize = value.chars().map(char::len_utf16).sum();
    if total <= limit {
        return None;
    }
    let mut out = String::new();
    let mut used = 0usize;
    for c in value.chars() {
        let width = c.len_utf16();
        if used + width > limit {
            break;
        }
        used += width;
        out.push(c);
    }
    Some(out)
}

struct WorkerCancel {
    handle: BackgroundTaskHandle,
    flush_handle: Option<BackgroundTaskHandle>,
    runtime: Arc<dyn RuntimeSpawner>,
}

struct BatchState {
    pending: Vec<String>,
    flush_scheduled: bool,
    tokens: f64,
    last_refill: Instant,
    /// Oracle `E` — when an event was last SUPPRESSED. Drives the high-volume
    /// window's forgiveness.
    last_suppressed: Option<Instant>,
    high_volume_since: Option<Instant>,
    suppressed: usize,
    delivered: usize,
    stop_reason: Option<String>,
}

impl Default for BatchState {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            flush_scheduled: false,
            tokens: TOKEN_CAPACITY,
            last_refill: Instant::now(),
            last_suppressed: None,
            high_volume_since: None,
            suppressed: 0,
            delivered: 0,
            stop_reason: None,
        }
    }
}

/// What one flush tick decided to do with the batched output — the PURE result
/// of the token-bucket / suppression / high-volume-stop logic (no I/O), so it is
/// unit-testable in isolation.
#[derive(Debug, PartialEq, Eq)]
enum FlushOutcome {
    /// Deliver this event to the model via `notify_monitor_event`.
    ///
    /// `notice` is the housekeeping suppression line. The oracle sends it as
    /// its OWN `GM` call BEFORE the batch (`R6t`: two calls, notice first), not
    /// merged into the batch string — the two carry different
    /// `isHousekeeping` flags, so merging them would attach the
    /// PushNotification nudge to a housekeeping line.
    Deliver {
        notice: Option<String>,
        event: String,
    },
    /// Deliver this stop message to the model, THEN cancel the task (the oracle
    /// `cvo` delivers via `dY(...)` before `killTask()` → terminal status Killed).
    Stop(String),
    /// Rate-limited with nothing to report this tick.
    Nothing,
}

impl BatchState {
    /// Pure token-bucket + suppression decision for one flush tick (mirrors the
    /// oracle `cvo` onData body). Refills the bucket, drains `pending`, and
    /// returns what to deliver. Caller has already confirmed `pending` is
    /// non-empty and the task is not cancelled.
    fn flush_decision(&mut self, now: Instant) -> FlushOutcome {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed / TOKEN_REFILL_SECS).min(TOKEN_CAPACITY);
        self.last_refill = now;
        // Oracle `C=o.join("\n"); if(C.length>SHn) C=C.slice(0,SHn)+"\n...(truncated)"`.
        let batch = truncate_utf16(&self.pending.join("\n"), MAX_BATCH_CHARS).map_or_else(
            || self.pending.join("\n"),
            |cut| format!("{cut}\n{TRUNCATION_SUFFIX}"),
        );
        self.pending.clear();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.delivered += 1;
            // Oracle `if(p>0){ if(GM(notice), p=0, E!==void 0 && now-E > aEe*3) _=void 0 }`.
            // That head is a COMMA EXPRESSION: the notice is emitted and the
            // count zeroed UNCONDITIONALLY, and only the window reset is
            // guarded — by time since the last SUPPRESSION, not since the last
            // batch. Reading it as three statements inverts the reset.
            let notice = if self.suppressed > 0 {
                let suppressed = std::mem::take(&mut self.suppressed);
                if self
                    .last_suppressed
                    .is_some_and(|last| now.duration_since(last) > HIGH_VOLUME_FORGIVE)
                {
                    self.high_volume_since = None;
                }
                Some(format!(
                    "[{suppressed} events suppressed — output rate too high. Consider using TaskStop to restart this monitor with a more selective filter.]"
                ))
            } else {
                None
            };
            FlushOutcome::Deliver {
                notice,
                event: batch,
            }
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            self.last_suppressed = Some(now);
            let started = *self.high_volume_since.get_or_insert(now);
            let window = now.duration_since(started);
            if window > HIGH_VOLUME_STOP {
                // Oracle stop message, DELIVERED before the kill. `${s}` is
                // `Math.round((now - windowStart) / 1000)`.
                let secs = window.as_secs_f64().round() as u64;
                let stop = format!(
                    "[Monitor stopped — too much output ({} events suppressed over {secs}s). Restart with a more selective source.]",
                    self.suppressed
                );
                self.stop_reason = Some(stop.clone());
                FlushOutcome::Stop(stop)
            } else {
                FlushOutcome::Nothing
            }
        }
    }
}

#[derive(Clone)]
struct MonitorStreamSink {
    task_id: String,
    output_file: PathBuf,
    output_manager: Arc<TaskOutputManager>,
    status_sink: Arc<dyn TaskStatusSink>,
    cancel: CancellationToken,
    batch: Arc<Mutex<BatchState>>,
    flush_notify: Arc<Notify>,
    /// Bytes seen on STDOUT (claude-code `pipedStdoutBytes`). Counted from the
    /// SPOOLED form — line plus its newline — because that is the raw chunk
    /// upstream measures; counting the stripped line would read a stream of
    /// bare newlines as no output at all. Stderr is deliberately not counted.
    stdout_bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl MonitorStreamSink {
    /// Oracle `if(I.length>cFe) I=I.slice(0,cFe)+"...(truncated)"`, applied to
    /// the ALREADY-TRIMMED line.
    fn truncate_line(line: &str) -> String {
        truncate_utf16(line, MAX_EVENT_CHARS).map_or_else(
            || line.to_string(),
            |cut| format!("{cut}{TRUNCATION_SUFFIX}"),
        )
    }

    async fn flush(&self) {
        let now = Instant::now();
        let outcome = {
            let mut state = self.batch.lock().await;
            state.flush_scheduled = false;
            if state.pending.is_empty() || self.cancel.is_cancelled() {
                state.pending.clear();
                return;
            }
            state.flush_decision(now)
        };
        match outcome {
            FlushOutcome::Deliver { notice, event } => {
                // Two separate notifications, housekeeping notice FIRST.
                if let Some(notice) = notice {
                    self.status_sink
                        .notify_monitor_event(
                            &self.task_id,
                            Utf16JsonProjection::from(notice.as_str()),
                            true,
                        )
                        .await;
                }
                self.status_sink
                    .notify_monitor_event(
                        &self.task_id,
                        Utf16JsonProjection::from(event.as_str()),
                        false,
                    )
                    .await;
            }
            // High-volume auto-stop: deliver the stop message to the model FIRST,
            // then cancel — the terminal status becomes Killed (epilogue).
            FlushOutcome::Stop(event) => {
                self.status_sink
                    .notify_monitor_event(
                        &self.task_id,
                        Utf16JsonProjection::from(event.as_str()),
                        false,
                    )
                    .await;
                self.cancel.cancel();
            }
            FlushOutcome::Nothing => {}
        }
    }

    async fn stop_reason(&self) -> Option<String> {
        self.batch.lock().await.stop_reason.clone()
    }
}

#[async_trait]
impl ProcessStreamSink for MonitorStreamSink {
    async fn stdout_line(&self, line: String) -> Result<(), ProcessError> {
        let mut spool = line.clone();
        spool.push('\n');
        self.stdout_bytes
            .fetch_add(spool.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.output_manager
            .append(&self.output_file, &spool)
            .await
            .map_err(|e| ProcessError::Io(e.to_string()))?;
        // Oracle `let I=r.slice(0,C).trim(); … if(I){…o.push(I)}` — TRIM
        // FIRST, then drop an empty line, then measure. Trimming after the
        // measurement would truncate a short payload padded with trailing
        // whitespace.
        let trimmed = line.trim();
        if trimmed.is_empty() {
            // Still spooled to the output file above; just not an event.
            return Ok(());
        }
        let mut state = self.batch.lock().await;
        // No pending cap: the oracle bounds the batch by CHARACTERS (`SHn`), not
        // by line count, and counting an over-cap line as "suppressed" fed the
        // high-volume auto-stop with events the model was never rate-limited
        // out of.
        state
            .pending
            .push(MonitorStreamSink::truncate_line(trimmed));
        // Oracle `if(o.length>0&&!d) d=t(p)` — schedule only once something is
        // actually queued.
        let notify = !state.flush_scheduled;
        state.flush_scheduled = true;
        drop(state);
        if notify {
            self.flush_notify.notify_one();
        }
        Ok(())
    }

    async fn stderr_chunk(&self, chunk: Vec<u8>) -> Result<(), ProcessError> {
        self.output_manager
            .append(&self.output_file, &String::from_utf8_lossy(&chunk))
            .await
            .map_err(|e| ProcessError::Io(e.to_string()))
    }
}
/// Real handler for the public Monitor tool.
pub struct MonitorHandler {
    process: Arc<dyn ProcessRunner>,
    sandbox: Arc<dyn Sandbox>,
    output_manager: Arc<TaskOutputManager>,
    status_sink: Arc<dyn TaskStatusSink>,
    workers: Arc<Mutex<HashMap<String, WorkerCancel>>>,
}

impl MonitorHandler {
    /// Construct a monitor handler.
    #[must_use]
    pub fn new(
        process: Arc<dyn ProcessRunner>,
        sandbox: Arc<dyn Sandbox>,
        output_manager: Arc<TaskOutputManager>,
    ) -> Self {
        Self {
            process,
            sandbox,
            output_manager,
            status_sink: Arc::new(NoopStatusSink),
            workers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attach the registry-backed lifecycle sink.
    #[must_use]
    pub fn with_status_sink(mut self, sink: Arc<dyn TaskStatusSink>) -> Self {
        self.status_sink = sink;
        self
    }

    fn classify(result: &Result<mobile_linux_api::ProcessOutput, ProcessError>) -> TaskStatus {
        match result {
            Ok(output) if output.exit_code == 0 => TaskStatus::Completed,
            Ok(_) => TaskStatus::Failed,
            Err(ProcessError::Timeout) => TaskStatus::Killed,
            Err(_) => TaskStatus::Failed,
        }
    }

    /// Terminal status for a finished monitor worker. A cancellation — whether an
    /// explicit `kill()` or the high-volume auto-stop — goes through the oracle's
    /// `killTask()`, which sets the status to Killed (NOT Failed, even though the
    /// cancelled `run_streaming` resolves to an `Err`). Only a natural end is
    /// classified from the process result.
    /// Whether the timeout marker is owed (claude-code's timeout handler:
    /// `if(A.isKilled())return; GM(marker); JF(...)`).
    ///
    /// Three terms, each load-bearing:
    /// - `had_deadline`: a PERSISTENT monitor arms no timer upstream, so it can
    ///   never produce this marker. It still meets the process runner's own
    ///   default deadline here, which is why the flag is needed rather than
    ///   just looking at the error.
    /// - the error really is a timeout, not a failure or a stop.
    /// - not already cancelled — the oracle's `isKilled()` early return. A
    ///   monitor stopped by the high-volume rule already said why.
    fn timeout_marker_due(
        had_deadline: bool,
        result: &Result<mobile_linux_api::ProcessOutput, ProcessError>,

        cancelled: bool,
    ) -> bool {
        had_deadline && matches!(result, Err(ProcessError::Timeout)) && !cancelled
    }

    fn terminal_status(
        cancelled: bool,
        result: &Result<mobile_linux_api::ProcessOutput, ProcessError>,
    ) -> TaskStatus {
        if cancelled {
            TaskStatus::Killed
        } else {
            Self::classify(result)
        }
    }
}

impl MonitorHandler {
    async fn spawn_websocket(
        &self,
        source: crate::task_trait::WebSocketMonitorInput,
        ctx: TaskContext,
    ) -> Result<TaskHandle, TaskError> {
        use lingxi_core::host::http::MonitorWebSocketFrame;
        let task_id = crate::id::generate_task_id(TaskType::Monitor);
        let output_file = self
            .output_manager
            .allocate(&task_id)
            .await
            .map_err(|e| TaskError::Io(e.to_string()))?;
        let cancel = CancellationToken::new();
        let sink = Arc::new(MonitorStreamSink {
            task_id: task_id.clone(),
            output_file,
            output_manager: self.output_manager.clone(),
            status_sink: self.status_sink.clone(),
            cancel: cancel.clone(),
            batch: Arc::new(Mutex::new(BatchState::default())),
            flush_notify: Arc::new(Notify::new()),
            stdout_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        });
        let worker_id = task_id.clone();
        let worker_cancel = cancel.clone();
        let workers = self.workers.clone();
        let status = self.status_sink.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let future = async move {
            if ready_rx.await.is_err() {
                workers.lock().await.remove(&worker_id);
                return;
            }
            let reg = source.registration;
            let bounded = bounded_monitors_enabled();
            let timed = !reg.task.persistent && reg.task.timeout_ms != 0;
            let deadline = tokio::time::sleep(Duration::from_millis(if timed {
                reg.task.timeout_ms
            } else {
                3_600_000
            }));
            tokio::pin!(deadline);
            let result = tokio::select! {
                biased;
                _ = worker_cancel.cancelled() => None,
                _ = &mut deadline, if timed => {
                    if bounded { sink.flush().await; }
                    // Read the counter first: a guard created inside the argument
                    // list lives until the end of the statement, i.e. across the
                    // `notify_monitor_event` await, blocking the flush worker.
                    let delivered = sink.batch.lock().await.delivered;
                    status.notify_monitor_event(
                        &worker_id,
                        Utf16JsonProjection::from(timeout_notice(reg.task.timeout_ms, delivered, bounded).as_str()),
                        true,
                    ).await;
                    None
                },
                result = source.http.monitor_websocket(reg.url, reg.protocols) => Some(result),
            };
            if let Some(result) = result {
                match result {
                    Err(error) => {
                        let event = match error {
                            lingxi_core::host::HttpError::Status { status, .. } => {
                                format!("[WebSocket upgrade rejected: HTTP {status}]")
                            }
                            other => format!("[WebSocket error: {other}]"),
                        };
                        status
                            .notify_monitor_event(
                                &worker_id,
                                Utf16JsonProjection::from(event.as_str()),
                                true,
                            )
                            .await;
                        status
                            .notify_monitor_event(
                                &worker_id,
                                "[WebSocket closed: 1006]".into(),
                                true,
                            )
                            .await;
                    }
                    Ok(mut socket) => {
                        let mut flush = tokio::time::interval(BATCH_WINDOW);
                        loop {
                            tokio::select! {
                                biased;
                                _ = worker_cancel.cancelled() => break,
                                _ = &mut deadline, if timed => {
                                    if bounded { sink.flush().await; }
                                    if worker_cancel.is_cancelled() { break; }
                                    let delivered = sink.batch.lock().await.delivered;
                                    status.notify_monitor_event(
                                        &worker_id,
                                        Utf16JsonProjection::from(timeout_notice(reg.task.timeout_ms, delivered, bounded).as_str()),
                                        true,
                                    ).await;
                                    break;
                                },
                                _ = flush.tick() => sink.flush().await,
                                frame = socket.recv() => match frame {
                                    Some(Ok(MonitorWebSocketFrame::Text(text))) => {
                                        let _ = sink.stdout_line(text).await;
                                    },
                                    Some(Ok(MonitorWebSocketFrame::Oversized(size))) => {
                                        status.notify_monitor_event(&worker_id, format!("[Dropped {size}-byte frame (exceeds 1048576); closing]").into(), true).await;
                                        break;
                                    },
                                    Some(Ok(MonitorWebSocketFrame::Binary(size))) => {
                                        let _ = sink.stdout_line(format!("[binary frame, {size} bytes]")).await;
                                    },
                                    Some(Ok(MonitorWebSocketFrame::Closed(code, reason))) => {
                                        sink.flush().await;
                                        let reason = if reason.is_empty() { reason } else { format!(" {reason}") };
                                        status.notify_monitor_event(&worker_id, format!("[WebSocket closed: {code}{reason}]").into(), true).await;
                                        break;
                                    },
                                    Some(Err(error)) => {
                                        status.notify_monitor_event(&worker_id, format!("[WebSocket error: {error}]").into(), true).await;
                                        status.notify_monitor_event(&worker_id, "[WebSocket closed: 1006]".into(), true).await;
                                        break;
                                    },
                                    None => break,
                                },
                            }
                        }
                    }
                }
            }
            sink.flush().await;
            // The close/timeout event is the whole notification; no second generic completion.
            if let Some(registry) = status.task_registry() {
                let _ = registry.publish_task_stopped(&worker_id).await;
            } else {
                status.set_status(&worker_id, TaskStatus::Killed).await;
            }
            workers.lock().await.remove(&worker_id);
        };
        let mut workers = self.workers.lock().await;
        let handle = ctx
            .runtime
            .spawn(&format!("{HANDLER_NAME}:ws:{task_id}"), Box::pin(future))
            .await
            .map_err(|error| TaskError::Internal(error.to_string()))?;
        workers.insert(
            task_id.clone(),
            WorkerCancel {
                handle,
                flush_handle: None,
                runtime: ctx.runtime,
            },
        );
        Ok(
            TaskHandle::new(task_id, Some(Arc::new(move || cancel.cancel()))).with_activation(
                move || {
                    let _ = ready_tx.send(());
                },
            ),
        )
    }
}

#[async_trait]
impl Task for MonitorHandler {
    fn name(&self) -> &str {
        HANDLER_NAME
    }

    fn task_type(&self) -> TaskType {
        TaskType::Monitor
    }

    async fn spawn(
        &self,
        input: TaskSpawnInput,
        ctx: TaskContext,
    ) -> Result<TaskHandle, TaskError> {
        if let TaskSpawnInput::MonitorWs(source) = input {
            return self.spawn_websocket(source, ctx).await;
        }
        let TaskSpawnInput::Monitor {
            command,
            source_description: _,
            spawn_command,
            execution,
            timeout,
            cwd,
            tool_use_id: _,
            creator_teammate_name: _,
            creator_team_name: _,
            creator_agent_id: _,
        } = input
        else {
            return Err(TaskError::Internal(
                "monitor handler received a non-Monitor input".into(),
            ));
        };
        // 2.1.263 command monitors are local_bash tasks; Monitor remains
        // the internal handler key so TaskStop cancels the streaming worker.
        let task_id = crate::id::generate_task_id(TaskType::LocalBash);
        let output_file = self
            .output_manager
            .allocate(&task_id)
            .await
            .map_err(|e| TaskError::Io(e.to_string()))?;
        // Session-length monitors have no deadline and owe no timeout marker.
        let had_deadline = timeout.is_some();
        let timeout_ms = timeout.map_or(0, |duration| duration.as_millis() as u64);
        let bounded = bounded_monitors_enabled();
        // MON-09: the Monitor TOOL made the `shouldUseSandbox` decision and, when
        // it said confine, handed us the wrapped command. The bypass below is
        // then only about how the `SandboxedCommand` is CONSTRUCTED — the
        // confinement already lives in the string, exactly as it does on the
        // Bash tool's sandboxed path.
        let confined = spawn_command.is_some();
        // Native constructs the final shell argv from a JS string with
        // `TextEncoder`, which replaces lone UTF-16 surrogates with U+FFFD.
        // Keep the source projection in task state/notifications and perform
        // this encoding only at the process-command boundary.
        let command_for_os = process_command_text(&command);
        let to_spawn =
            spawn_command.unwrap_or_else(|| format!("{}{command_for_os}", execution.preamble));
        let sandboxed = self.sandbox.bypass_with_audit(
            ProcessCommand {
                command: "bash".into(),
                args: vec!["-c".into(), to_spawn],
                cwd,
                env: HashMap::new(),
                timeout,
                stdin: None,
            },
            if confined {
                CONFINED_REASON
            } else {
                BYPASS_REASON
            },
        );
        let cancel = CancellationToken::new();
        let sink = Arc::new(MonitorStreamSink {
            task_id: task_id.clone(),
            output_file,
            output_manager: self.output_manager.clone(),
            status_sink: self.status_sink.clone(),
            cancel: cancel.clone(),
            batch: Arc::new(Mutex::new(BatchState::default())),
            flush_notify: Arc::new(Notify::new()),
            stdout_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        });
        // One batching worker per monitor. A per-batch RuntimeSpawner task would
        // retain a completed JoinHandle every 200ms for the lifetime of the
        // session; this single worker is cancelled on every exit path.
        let flush_sink = sink.clone();
        let flush_runtime = ctx.runtime.clone();
        let flush_cancel = CancellationToken::new();
        let flush_worker_cancel = flush_cancel.clone();
        let flush_handle = ctx
            .runtime
            .spawn(
                &format!("{HANDLER_NAME}:flush:{task_id}"),
                Box::pin(async move {
                    loop {
                        tokio::select! {
                            () = flush_worker_cancel.cancelled() => break,
                            () = flush_sink.flush_notify.notified() => {
                                flush_runtime.sleep(BATCH_WINDOW).await;
                                flush_sink.flush().await;
                            }
                        }
                    }
                }),
            )
            .await
            .map_err(|e| TaskError::Internal(e.to_string()))?;
        let process = self.process.clone();
        let status_sink = self.status_sink.clone();
        let workers = self.workers.clone();
        let worker_id = task_id.clone();
        let worker_sink = sink.clone();
        let worker_cancel = cancel.clone();
        let runtime = ctx.runtime.clone();
        let worker_runtime = ctx.runtime.clone();
        let worker_flush_handle = flush_handle.clone();
        let worker = Box::pin(async move {
            let _execution_guard = execution.guard;
            // `TaskRegistry::spawn` can only insert the handler-generated id
            // after this method returns. Wait for that publication so an
            // `echo ready` monitor cannot finish before its event/status has a
            // registry row to update — but BOUND the wait and honor cancellation
            // so a dropped `TaskRegistry::spawn` future (turn/session teardown)
            // cannot leave this detached worker busy-polling the registry every
            // 1ms forever.
            let registered = {
                let wait = async {
                    while !status_sink.is_registered(&worker_id).await {
                        runtime.sleep(Duration::from_millis(1)).await;
                    }
                };
                tokio::select! {
                    () = wait => true,
                    () = worker_cancel.cancelled() => false,
                    () = runtime.sleep(REGISTRATION_TIMEOUT) => false,
                }
            };
            if !registered {
                // Never published (cancelled or timed out). Tear down the paired
                // flush worker, drop our map entry, and exit. The monitored
                // command was never started, so nothing runs unwatched.
                flush_cancel.cancel();
                let _ = worker_runtime.cancel(&worker_flush_handle).await;
                workers.lock().await.remove(&worker_id);
                return;
            }
            status_sink
                .set_status(&worker_id, TaskStatus::Running)
                .await;
            let stream_sink: Arc<dyn ProcessStreamSink> = worker_sink.clone();
            let result = tokio::select! {
                result = process.run_streaming_status(&sandboxed, stream_sink) => result,
                () = worker_cancel.cancelled() => {
                    Err(ProcessError::Io(worker_sink.stop_reason().await.unwrap_or_else(|| "monitor cancelled".into())))
                }
            };
            worker_sink.flush().await;
            if MonitorHandler::timeout_marker_due(
                had_deadline,
                &result,
                worker_cancel.is_cancelled(),
            ) {
                let delivered = worker_sink.batch.lock().await.delivered;
                status_sink
                    .notify_monitor_event(
                        &worker_id,
                        timeout_notice(timeout_ms, delivered, bounded).into(),
                        true,
                    )
                    .await;
                worker_cancel.cancel();
            }
            // Before the terminal status, so the drain that reads the row can
            // already see it (same ordering rule as the exit code).
            status_sink
                .set_monitor_stdout_bytes(
                    &worker_id,
                    worker_sink
                        .stdout_bytes
                        .load(std::sync::atomic::Ordering::Relaxed),
                )
                .await;
            if let Ok(output) = &result {
                status_sink
                    .set_exit_code(&worker_id, output.exit_code)
                    .await;
            }
            let status = MonitorHandler::terminal_status(worker_cancel.is_cancelled(), &result);
            status_sink.set_status(&worker_id, status).await;
            flush_cancel.cancel();
            let _ = worker_runtime.cancel(&worker_flush_handle).await;
            workers.lock().await.remove(&worker_id);
        });
        let mut workers = self.workers.lock().await;
        let handle = match ctx
            .runtime
            .spawn(&format!("{HANDLER_NAME}:{task_id}"), worker)
            .await
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = ctx.runtime.cancel(&flush_handle).await;
                return Err(TaskError::Internal(error.to_string()));
            }
        };
        workers.insert(
            task_id.clone(),
            WorkerCancel {
                handle,
                flush_handle: Some(flush_handle),
                runtime: ctx.runtime.clone(),
            },
        );
        drop(workers);

        let cleanup_cancel = cancel;
        let cleanup: Arc<dyn Fn() + Send + Sync> = Arc::new(move || cleanup_cancel.cancel());
        Ok(TaskHandle::new(task_id, Some(cleanup)))
    }

    async fn kill(&self, task_id: &str, _ctx: TaskContext) -> Result<(), TaskError> {
        // Drop the map guard before awaiting cancellation. The main worker's
        // epilogue removes this same entry, so retaining the guard across
        // `RuntimeSpawner::cancel` can deadlock while cancel waits for the
        // worker future to finish.
        let worker = { self.workers.lock().await.remove(task_id) };
        if let Some(worker) = worker {
            let main_result = worker.runtime.cancel(&worker.handle).await;
            let flush_result = if let Some(flush_handle) = worker.flush_handle {
                worker.runtime.cancel(&flush_handle).await
            } else {
                Ok(())
            };
            if let Err(error) = main_result.or(flush_result) {
                return Err(TaskError::Io(error.to_string()));
            }
        }
        if !self.status_sink.is_terminal(task_id).await {
            self.status_sink
                .set_status(task_id, TaskStatus::Killed)
                .await;
        }
        Ok(())
    }
}
