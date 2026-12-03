//! Bounded, in-memory data for the professional-mode detail and admin pages.

use crate::Failure;
use etd_contract::{
    InstanceId, LogLine,
    v1::{InstanceExited, TrafficStats},
};
use std::{
    collections::VecDeque,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

/// A single visible log stream. Host logs are independent of any instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogTarget {
    Host,
    Instance(InstanceId),
}

impl LogTarget {
    /// The log stream has no suppression flag. Read only the saved key rows
    /// on this target's host-reported configuration.
    pub fn has_saved_key_rows(&self, store: &crate::StateStore) -> bool {
        let Self::Instance(id) = self else {
            return false;
        };
        let Some(spec) = store
            .instance(id)
            .and_then(|e| e.desired.as_ref()?.spec.as_ref())
        else {
            return false;
        };
        spec.secure_mode
            .as_ref()
            .is_some_and(|mode| mode.key_source.is_some())
            || spec
                .managed_credentials
                .as_ref()
                .is_some_and(|list| !list.values.is_empty())
    }
}

/// Maximum retained lines (including the initial tail).
pub const LOG_LIMIT: usize = 500;

/// Host-redacted log lines, held only while the corresponding page is watched.
#[derive(Clone, PartialEq)]
pub struct LogBuffer {
    pub target: LogTarget,
    pub lines: VecDeque<LogLine>,
    pub error: Option<Failure>,
}

// Logs must not leak into diagnostics that format a StateStore.
impl fmt::Debug for LogBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogBuffer")
            .field("target", &self.target)
            .field("line_count", &self.lines.len())
            .field("failed", &self.error.is_some())
            .finish()
    }
}

impl LogBuffer {
    pub(crate) fn new(target: LogTarget) -> Self {
        Self {
            target,
            lines: VecDeque::new(),
            error: None,
        }
    }

    pub(crate) fn push(&mut self, line: LogLine) {
        let matches_target = match &self.target {
            LogTarget::Host => line.instance_id.is_empty(),
            LogTarget::Instance(id) => line.instance_id == id.0,
        };
        if !matches_target {
            return;
        }
        if self.lines.len() == LOG_LIMIT {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        self.error = None;
    }
}

/// Maximum instance exits retained for the current host session.
pub const SESSION_EXIT_LIMIT: usize = 200;

/// An exit event and its event-stream timestamp, not a snapshot observation.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionExitEntry {
    pub at_unix_ms: i64,
    pub exited: InstanceExited,
}

impl fmt::Debug for SessionExitEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionExitEntry").finish_non_exhaustive()
    }
}

/// Bounded, in-memory exit history, shared cheaply with view snapshots.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SessionExitHistory(Arc<VecDeque<SessionExitEntry>>);

impl fmt::Debug for SessionExitHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionExitHistory")
            .field("entry_count", &self.0.len())
            .finish()
    }
}

impl SessionExitHistory {
    /// Accepted exit events in stream order (oldest first).
    pub fn entries(&self) -> &VecDeque<SessionExitEntry> {
        &self.0
    }

    pub(crate) fn push(&mut self, at_unix_ms: i64, exited: InstanceExited) {
        let entries = Arc::make_mut(&mut self.0);
        if entries.len() == SESSION_EXIT_LIMIT {
            entries.pop_front();
        }
        entries.push_back(SessionExitEntry { at_unix_ms, exited });
    }
}

/// Distinguishes no request, in-flight, successful empty result and failure.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum LoadState<T> {
    #[default]
    Idle,
    Loading,
    Loaded(T),
    Failed(Failure),
}

/// A measured interval in bytes/second, with a chart timestamp. When the
/// host clock is missing or moves backwards, the chart time advances by
/// the local monotonic elapsed time instead.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThroughputSample {
    pub at_unix_ms: i64,
    pub rx_bytes_per_second: f64,
    pub tx_bytes_per_second: f64,
    /// Do not draw a line from the preceding sample to this one.
    pub gap_before: bool,
    received_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    epoch: u64,
    host_at: i64,
    chart_at: i64,
    received_at: Instant,
    rx: u64,
    tx: u64,
}

/// Five minutes of samples for a single watched instance/epoch. Missing or
/// invalid samples break the sequence rather than inventing zero traffic.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThroughputSeries {
    pub samples: VecDeque<ThroughputSample>,
    previous: Option<Observation>,
    baseline_valid: bool,
    gap_pending: bool,
    warned_clock_fallback: bool,
}

const WINDOW: Duration = Duration::from_secs(300);
const MAX_SAMPLES: usize = 300;

impl ThroughputSeries {
    /// Clears history and the baseline at a discontinuity.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// A failed query invalidates the rate baseline, not recent history.
    /// Keep the last counters only to detect a reset across the gap.
    pub fn gap(&mut self, now: Instant) {
        self.baseline_valid = false;
        self.gap_pending = true;
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        while self.samples.len() > MAX_SAMPLES
            || self
                .samples
                .front()
                .is_some_and(|s| now.saturating_duration_since(s.received_at) > WINDOW)
        {
            self.samples.pop_front();
        }
    }

    /// Consumes a cumulative query and its local monotonic receipt time.
    /// The explicit time input lets tests drive clock fallback without sleeping.
    pub fn observe(&mut self, epoch: u64, at_unix_ms: i64, now: Instant, stats: &TrafficStats) {
        self.prune(now);
        let previous = self.previous;
        let mut next = Observation {
            epoch,
            host_at: at_unix_ms,
            chart_at: at_unix_ms,
            received_at: now,
            rx: stats.rx_bytes,
            tx: stats.tx_bytes,
        };
        let Some(old) = previous else {
            self.previous = Some(next);
            self.baseline_valid = true;
            return;
        };
        if old.epoch != epoch || next.rx < old.rx || next.tx < old.tx {
            self.samples.clear();
            self.previous = Some(next);
            self.baseline_valid = true;
            self.gap_pending = false;
            return;
        }
        let elapsed = now.saturating_duration_since(old.received_at);
        if next.chart_at <= old.chart_at {
            let elapsed_ms = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
            next.chart_at = old.chart_at.saturating_add(elapsed_ms.max(1));
        }
        self.previous = Some(next);
        if !std::mem::replace(&mut self.baseline_valid, true) {
            return;
        }
        let host_dt = at_unix_ms.saturating_sub(old.host_at);
        let dt = if host_dt > 0 {
            Duration::from_millis(host_dt as u64)
        } else {
            if !self.warned_clock_fallback {
                tracing::debug!(
                    "traffic query clock did not advance; measuring with the local monotonic clock"
                );
                self.warned_clock_fallback = true;
            }
            elapsed
        };
        if dt.is_zero() || dt > WINDOW || elapsed > WINDOW {
            self.gap_pending = true;
            return;
        }
        self.samples.push_back(ThroughputSample {
            at_unix_ms: next.chart_at,
            rx_bytes_per_second: (next.rx - old.rx) as f64 / dt.as_secs_f64(),
            tx_bytes_per_second: (next.tx - old.tx) as f64 / dt.as_secs_f64(),
            gap_before: std::mem::take(&mut self.gap_pending),
            received_at: now,
        });
        self.prune(now);
    }
}
