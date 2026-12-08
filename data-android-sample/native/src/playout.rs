use std::collections::VecDeque;
use std::time::{Duration, Instant};

const WINDOW: usize = 90;
const MIN_SAMPLES: usize = 16;
const MAX_HOLD_US: i64 = 65_000;
const MAX_CATCH_UP_SPACING: Duration = Duration::from_millis(20);

#[derive(Default)]
pub(super) struct PlayoutClock {
    origin: Option<Instant>,
    previous_pts: Option<i64>,
    transit_us: VecDeque<i64>,
}

pub(super) struct Presentation {
    arrived: Instant,
    target: Instant,
    source_interval: Duration,
}

impl Presentation {
    pub(super) fn ready_at(&self, previous: Option<Instant>, following: Option<&Self>) -> Instant {
        let mut target = self.target;
        if let Some(next) = following {
            // A complete successor lets the head leave up to one source frame early.
            // Keep the gap to the successor's regular target within 1.5 source intervals
            // when the head's own target permits it.
            let earliest = self
                .target
                .checked_sub(self.source_interval)
                .unwrap_or(self.arrived);
            let gap = next.source_interval * 3 / 2;
            let bridge = next.target.checked_sub(gap).unwrap_or(self.arrived);
            target = target.min(earliest.max(bridge).max(next.arrived));
        }
        let spacing = (self.source_interval / 2).min(MAX_CATCH_UP_SPACING);
        let earliest = previous.map_or(target, |at| at + spacing);
        let latest = self.arrived + Duration::from_micros(MAX_HOLD_US as u64);
        target.max(earliest).min(latest)
    }
}

impl PlayoutClock {
    /// Align complete access units to the sender's RTP cadence before MediaCodec
    /// takes ownership. A fresh recovery IDR is always eligible immediately.
    pub(super) fn observe(&mut self, now: Instant, pts_us: i64, reset: bool) -> Presentation {
        if reset {
            self.origin = None;
            self.previous_pts = None;
            self.transit_us.clear();
        }
        let origin = *self.origin.get_or_insert(now);
        let arrival_us = i64::try_from(now.duration_since(origin).as_micros()).unwrap_or(i64::MAX);
        let transit_us = arrival_us.saturating_sub(pts_us);
        if self.transit_us.len() == WINDOW {
            self.transit_us.pop_front();
        }
        self.transit_us.push_back(transit_us);

        let mut hold_us = 0;
        let count = self.transit_us.len();
        if count >= MIN_SAMPLES {
            // The lower percentile tracks the path and clock offset. The upper
            // percentile absorbs bursts while isolated stalls stay out of the target.
            let mut sorted = [0; WINDOW];
            for (slot, value) in sorted.iter_mut().zip(&self.transit_us) {
                *slot = *value;
            }
            sorted[..count].sort_unstable();
            let earliest = sorted[(count - 1) * 5 / 100];
            let target = sorted[(count - 1) * 95 / 100].min(earliest.saturating_add(MAX_HOLD_US));
            hold_us = target.saturating_sub(transit_us).clamp(0, MAX_HOLD_US);
        }

        let interval_us = self
            .previous_pts
            .replace(pts_us)
            .map_or(0, |last| pts_us.saturating_sub(last).max(0));
        Presentation {
            arrived: now,
            target: now + Duration::from_micros(hold_us as u64),
            source_interval: Duration::from_micros(interval_us as u64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_stream_adds_no_playout_delay() {
        let start = Instant::now();
        let mut clock = PlayoutClock::default();
        let mut previous = None;
        for frame in 0..120 {
            let pts = frame * 33_333;
            let arrival = start + Duration::from_micros(pts as u64);
            let ready = clock.observe(arrival, pts, false).ready_at(previous, None);
            assert_eq!(ready, arrival);
            previous = Some(ready);
        }
    }

    #[test]
    fn jitter_holds_early_packets_with_a_bound_and_recovery_starts_immediately() {
        let start = Instant::now();
        let mut clock = PlayoutClock::default();
        for frame in 0..20 {
            let pts = frame * 33_333;
            let jitter = if frame > 15 { 18_000 } else { 0 };
            let arrival = start + Duration::from_micros((pts + jitter) as u64);
            clock.observe(arrival, pts, false);
        }
        let pts = 20 * 33_333;
        let now = start + Duration::from_micros(pts as u64);
        let early = clock.observe(now, pts, false);
        assert_eq!(early.ready_at(None, None), now + Duration::from_millis(18));
        assert_eq!(
            early.ready_at(Some(now + Duration::from_secs(2)), None),
            now + Duration::from_micros(MAX_HOLD_US as u64)
        );
        let recovery = clock.observe(now, pts, true);
        assert_eq!(recovery.ready_at(Some(now), None), now);
    }

    #[test]
    fn paces_repeated_bursts_in_rtp_order() {
        let start = Instant::now();
        let mut clock = PlayoutClock::default();
        let mut previous = None;
        for frame in 0..150 {
            let pts = frame * 33_333;
            let jitter = [0, 60_000, 30_000][(frame % 3) as usize];
            let arrival = start + Duration::from_micros((pts + jitter) as u64);
            let ready = clock.observe(arrival, pts, false).ready_at(previous, None);
            assert!(
                ready >= arrival && ready <= arrival + Duration::from_micros(MAX_HOLD_US as u64)
            );
            if frame >= WINDOW as i64 {
                let interval = ready - previous.unwrap();
                assert!(
                    (Duration::from_millis(32)..=Duration::from_millis(35)).contains(&interval)
                );
            }
            previous = Some(ready);
        }
    }

    #[test]
    fn a_buffered_successor_bridges_the_next_gap_without_delaying_the_head() {
        let now = Instant::now();
        let interval = Duration::from_millis(34);
        let head = Presentation {
            arrived: now,
            target: now + Duration::from_millis(45),
            source_interval: interval,
        };
        let mut next = Presentation {
            arrived: now + Duration::from_millis(12),
            target: now + Duration::from_millis(76),
            source_interval: interval,
        };
        assert_eq!(head.ready_at(None, None), head.target);
        assert_eq!(
            head.ready_at(None, Some(&next)),
            now + Duration::from_millis(25)
        );
        assert_eq!(
            head.ready_at(Some(now + Duration::from_millis(20)), Some(&next)),
            now + Duration::from_millis(37)
        );
        next.target = now + Duration::from_millis(101);
        assert_eq!(head.ready_at(None, Some(&next)), head.target);
    }
}
