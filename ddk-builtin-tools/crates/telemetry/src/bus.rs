//! `AnalyticsBus` — facade between event emitters and pluggable sinks.
//!
//! See spec §26.3. Engine code calls [`AnalyticsBus::log_event`] on a single
//! process-wide bus. Events submitted before a sink is attached are buffered
//! in a bounded queue and drained when the sink shows up.

use crate::killswitch::Killswitch;
use crate::otel::runtime::mirror_analytics_event;
use crate::sink::{AnalyticsSink, LogEventMetadata};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

/// Single-sink event bus with a bounded pre-attach buffer.
///
/// Construction is cheap (`new` / `default`); the heavy work happens in
/// [`Self::attach_sink`], which drains the buffer in order.
pub struct AnalyticsBus {
    state: Mutex<BusState>,
    killswitch: Killswitch,
}

#[derive(Default)]
struct BusState {
    sink: Option<Arc<dyn AnalyticsSink>>,
    pending: VecDeque<QueuedEvent>,
    draining: bool,
    default_sink: bool,
}

struct QueuedEvent {
    name: String,
    metadata: LogEventMetadata,
}

// If the caller is cancelled inside a sink, the next log or attachment
// resumes the queue. Never retry a possibly delivered in-flight event.
struct DrainGuard<'a> {
    bus: &'a AnalyticsBus,
    active: bool,
}

impl Drop for DrainGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.bus.state().draining = false;
        }
    }
}

impl AnalyticsBus {
    /// Construct an empty bus with no sink attached and a 1000-event buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BusState::default()),
            killswitch: Killswitch::new(),
        }
    }

    /// Construct an instance that drops every event before OTEL mirroring,
    /// sink delivery or buffering. Other buses retain their own telemetry state.
    #[must_use]
    pub fn disabled() -> Self {
        let bus = Self::new();
        bus.killswitch.activate();
        bus
    }

    /// Synchronous log. If no sink is attached, the event is buffered (oldest
    /// evicted at capacity). When the killswitch is active the event is
    /// silently dropped.
    ///
    /// The event is also dropped when the traffic-mode privacy gate has
    /// telemetry disabled (CC `F$e()` — `DISABLE_TELEMETRY` / `DO_NOT_TRACK` /
    /// non-essential-traffic). Gating here means every current and future sink
    /// inherits the suppression, matching CC where `F$e()` silences all
    /// `tengu_*` telemetry egress.
    pub async fn log_event(&self, name: &str, metadata: LogEventMetadata) {
        self.log_event_lazy(name, || metadata).await;
    }

    /// Build metadata only when the existing privacy and killswitch gates admit
    /// an event. Disabled events still clear the pre-attach queue, so enabling
    /// telemetry later cannot replay data accumulated while it was disabled.
    pub async fn log_event_lazy<F>(&self, name: &str, build: F)
    where
        F: FnOnce() -> LogEventMetadata + Send,
    {
        if self.disabled_now() {
            self.state().pending.clear();
            return;
        }
        if !self.has_consumer() {
            return;
        }
        let metadata = build();
        mirror_analytics_event(name, &metadata);
        let sink = {
            let mut state = self.state();
            if state.sink.is_none() || state.draining || !state.pending.is_empty() {
                if state.pending.len() >= 1000 {
                    state.pending.pop_front();
                }
                state.pending.push_back(QueuedEvent {
                    name: name.into(),
                    metadata,
                });
                if state.sink.is_none() || state.draining {
                    return;
                }
                state.draining = true;
                None
            } else {
                state.sink.clone().map(|sink| (sink, metadata))
            }
        };
        if let Some((sink, metadata)) = sink {
            sink.log_event(name, metadata).await;
        } else {
            self.drain().await;
        }
    }

    /// Attach an internal analytics sink and drain pending events in FIFO order.
    /// Network sinks must also enforce their export policy; this bus preserves
    /// internal capture independently of the default-off OTel master switch.
    /// Privacy vetoes discard pending events so opting back in cannot replay them.
    pub async fn attach_sink(&self, sink: Arc<dyn AnalyticsSink>) {
        {
            let mut state = self.state();
            state.default_sink = false;
            state.sink = Some(sink);
            if state.draining || state.pending.is_empty() {
                return;
            }
            state.draining = true;
        }
        self.drain().await;
    }

    fn state(&self) -> MutexGuard<'_, BusState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn has_consumer(&self) -> bool {
        let default_sink = self.state().default_sink;
        !default_sink
            || tracing::enabled!(target: "telemetry::sinks::noop", tracing::Level::DEBUG)
            || crate::otel::runtime::has_analytics_consumer()
    }

    /// Whether starting a multi-event operation would currently record anything.
    /// Export policy is checked again for each event, including its terminal event.
    #[must_use]
    pub fn is_recording(&self) -> bool {
        !self.disabled_now() && self.has_consumer()
    }

    fn disabled_now(&self) -> bool {
        self.killswitch.is_active() || lingxi_core::host::traffic_mode::is_telemetry_disabled()
    }

    // Keep arrivals queued until the last buffered callback finishes. Switching
    // back to direct delivery and observing an empty queue must be atomic.
    async fn drain(&self) {
        let mut guard = DrainGuard {
            bus: self,
            active: true,
        };
        loop {
            let (sink, event) = {
                let mut state = self.state();
                if self.disabled_now() {
                    state.pending.clear();
                }
                let Some(event) = state.pending.pop_front() else {
                    state.draining = false;
                    guard.active = false;
                    return;
                };
                (state.sink.clone().expect("drain requires a sink"), event)
            };
            sink.log_event(&event.name, event.metadata).await;
        }
    }

    /// Borrow the killswitch so callers can activate it from outside.
    #[must_use]
    pub fn killswitch(&self) -> &Killswitch {
        &self.killswitch
    }
}

impl Default for AnalyticsBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Policy applied when the pre-attach event buffer overflows.
///
/// v3 §26.3 mandates the bus expose its overflow behaviour to platform
/// init code so operators can choose between losing oldest events,
/// losing newest, or blocking. Only `DropOldest` is implemented. The enum is
/// `#[non_exhaustive]` so adding `DropNewest`/`Block` later is
/// non-breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OverflowPolicy {
    /// When the buffer is full, evict the oldest queued event to make room.
    DropOldest,
}

impl AnalyticsBus {
    /// Return the overflow policy in effect for this bus.
    #[must_use]
    pub fn overflow_policy(&self) -> OverflowPolicy {
        OverflowPolicy::DropOldest
    }

    /// Construct a bus with a [`crate::sinks::NoOpSink`] attached synchronously.
    ///
    /// Use this when the platform has no opinion about telemetry sinks and
    /// wants the "never buffer" guarantee. The bus's existing
    /// [`Self::new`] keeps the "no sink attached, buffer up to 1000 events"
    /// semantics for boot-strap windows where the sink choice depends on
    /// settings loaded later.
    #[must_use]
    pub fn with_default_sink() -> Self {
        use crate::sinks::NoOpSink;
        Self {
            state: Mutex::new(BusState {
                sink: Some(Arc::new(NoOpSink)),
                default_sink: true,
                ..BusState::default()
            }),
            killswitch: Killswitch::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::LogEventMetadata;
    use crate::sinks::InMemorySink;
    use crate::TEST_POLICY_LOCK as ENV_LOCK;

    /// `DISABLE_TELEMETRY` is process-global; serialize the gate cases. No other
    /// test in this crate's unit-test binary drives the bus (the sink tests call
    /// sinks directly), so the window where the var is set is confined here.
    fn clear() {
        for v in [
            "DISABLE_TELEMETRY",
            "DO_NOT_TRACK",
            "LINGXI_DISABLE_NONESSENTIAL_TRAFFIC",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        ] {
            std::env::remove_var(v);
        }
    }

    #[derive(Default)]
    struct SlowSink {
        release: tokio::sync::Notify,
        events: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl AnalyticsSink for SlowSink {
        async fn log_event(&self, name: &str, _: LogEventMetadata) {
            if name == "first" {
                self.release.notified().await;
            }
            self.events.lock().unwrap().push(name.to_owned());
        }

        async fn log_event_async(&self, name: &str, metadata: LogEventMetadata) {
            self.log_event(name, metadata).await;
        }

        fn name(&self) -> &str {
            "slow"
        }
    }

    #[tokio::test]
    async fn arrivals_during_attachment_wait_in_fifo_without_holding_state_lock() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let bus = AnalyticsBus::new();
        for name in ["first", "second"] {
            bus.log_event(name, LogEventMetadata::default()).await;
        }
        let sink = Arc::new(SlowSink::default());
        let attach = bus.attach_sink(sink.clone());
        tokio::pin!(attach);
        tokio::select! {
            biased;
            _ = &mut attach => panic!("first event must still be blocked"),
            _ = std::future::ready(()) => {}
        }
        assert!(bus.state.try_lock().is_ok());
        bus.log_event("third", LogEventMetadata::default()).await;
        assert!(sink.events.lock().unwrap().is_empty());
        sink.release.notify_one();
        attach.await;
        assert_eq!(*sink.events.lock().unwrap(), ["first", "second", "third"]);
        assert!(bus.state().pending.is_empty());
    }

    #[tokio::test]
    async fn cancelled_attachment_resumes_remaining_events_on_next_log() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let bus = AnalyticsBus::new();
        for name in ["first", "second"] {
            bus.log_event(name, LogEventMetadata::default()).await;
        }
        let sink = Arc::new(SlowSink::default());
        tokio::select! {
            biased;
            _ = bus.attach_sink(sink.clone()) => panic!("expected blocked callback"),
            _ = std::future::ready(()) => {}
        }
        bus.log_event("third", LogEventMetadata::default()).await;
        assert_eq!(*sink.events.lock().unwrap(), ["second", "third"]);
    }

    #[tokio::test]
    async fn default_sink_never_replays_old_events() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let bus = AnalyticsBus::with_default_sink();
        assert!(!bus.is_recording());
        bus.log_event_lazy("skipped", || panic!("no exporter or debug consumer"))
            .await;
        bus.log_event("discarded", LogEventMetadata::default())
            .await;
        assert!(bus.state().pending.is_empty());
        let sink = Arc::new(InMemorySink::new());
        bus.attach_sink(sink.clone()).await;
        assert!(sink.events().await.is_empty());
    }

    #[tokio::test]
    async fn lazy_metadata_is_skipped_and_pending_cleared_when_disabled() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        for killswitch in [false, true] {
            let bus = AnalyticsBus::new();
            bus.log_event("buffered", LogEventMetadata::default()).await;
            assert_eq!(bus.state().pending.len(), 1);
            if killswitch {
                bus.killswitch().activate();
            } else {
                std::env::set_var("DO_NOT_TRACK", "1");
            }
            bus.log_event_lazy("disabled", || panic!("disabled metadata must not be built"))
                .await;
            assert!(bus.state().pending.is_empty());
            clear();
            let sink = Arc::new(InMemorySink::new());
            bus.attach_sink(sink.clone()).await;
            assert!(sink.events().await.is_empty());
        }
    }

    #[tokio::test]
    async fn lazy_metadata_builds_once_and_preserves_fifo_delivery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let bus = AnalyticsBus::new();
        let builds = AtomicUsize::new(0);
        for name in ["first", "second"] {
            bus.log_event_lazy(name, || {
                builds.fetch_add(1, Ordering::Relaxed);
                LogEventMetadata::default()
            })
            .await;
        }
        let sink = Arc::new(InMemorySink::new());
        bus.attach_sink(sink.clone()).await;
        bus.log_event_lazy("third", || {
            builds.fetch_add(1, Ordering::Relaxed);
            LogEventMetadata::default()
        })
        .await;
        assert_eq!(builds.load(Ordering::Relaxed), 3);
        let events = sink.events().await;
        assert_eq!(
            events
                .iter()
                .map(|event| event.name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second", "third"]
        );
    }

    #[tokio::test]
    async fn disabled_bus_drops_before_buffer_and_sink_without_disabling_main() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let side = AnalyticsBus::disabled();
        let main = AnalyticsBus::new();
        assert!(side.killswitch().is_active());
        assert!(!main.killswitch().is_active());

        side.log_event("side_private_event", LogEventMetadata::default())
            .await;
        assert!(side.state().pending.is_empty());
        let side_sink = Arc::new(InMemorySink::new());
        side.attach_sink(side_sink.clone()).await;
        side.log_event("side_private_event", LogEventMetadata::default())
            .await;
        assert!(side_sink.events().await.is_empty());
        assert!(side.state().pending.is_empty());

        let main_sink = Arc::new(InMemorySink::new());
        main.attach_sink(main_sink.clone()).await;
        main.log_event("main_event", LogEventMetadata::default())
            .await;
        assert_eq!(main_sink.events().await.len(), 1);
    }

    #[tokio::test]
    async fn privacy_veto_discards_pending_events_before_sink_attach() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        clear();
        let bus = AnalyticsBus::new();
        bus.log_event("before_opt_out", LogEventMetadata::default())
            .await;
        assert_eq!(bus.state().pending.len(), 1);
        std::env::set_var("DO_NOT_TRACK", "1");
        let sink = Arc::new(InMemorySink::new());
        bus.attach_sink(sink.clone()).await;
        clear();
        bus.attach_sink(sink.clone()).await;
        assert!(bus.state().pending.is_empty());
        assert!(sink.events().await.is_empty());
    }

    /// With telemetry enabled (clean env) events reach the sink; once the
    /// privacy gate disables telemetry (CC `F$e()`), `log_event` drops them
    /// before they can reach any sink.
    #[tokio::test]
    async fn privacy_gate_suppresses_events() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear();

        let sink = Arc::new(InMemorySink::new());
        let bus = AnalyticsBus::new();
        bus.attach_sink(sink.clone()).await;

        // Clean env ⇒ telemetry enabled ⇒ event delivered.
        bus.log_event("tengu_test_event", LogEventMetadata::default())
            .await;
        assert_eq!(sink.events().await.len(), 1, "delivered when enabled");

        // DO_NOT_TRACK ⇒ F$e()==true ⇒ suppressed.
        std::env::set_var("DO_NOT_TRACK", "1");
        bus.log_event("tengu_test_event", LogEventMetadata::default())
            .await;
        assert_eq!(
            sink.events().await.len(),
            1,
            "no new event under DO_NOT_TRACK"
        );

        clear();
    }
}
