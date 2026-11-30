//! Bounded, in-memory data for the professional-mode detail and admin pages.

use crate::Failure;
use etd_contract::{InstanceId, LogLine, v1::TrafficStats};
use std::{collections::VecDeque, fmt};

/// A single visible log stream. Host logs are independent of any instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogTarget {
    Host,
    Instance(InstanceId),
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

/// Distinguishes no request, in-flight, successful empty result and failure.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum LoadState<T> {
    #[default]
    Idle,
    Loading,
    Loaded(T),
    Failed(Failure),
}

/// A measured interval ending at the host's query timestamp, in bytes/second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThroughputSample {
    pub at_unix_ms: i64,
    pub rx_bytes_per_second: f64,
    pub tx_bytes_per_second: f64,
}

/// Five minutes of samples for a single watched instance/epoch. Missing or
/// invalid samples break the sequence rather than inventing zero traffic.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThroughputSeries {
    pub samples: VecDeque<ThroughputSample>,
    previous: Option<(u64, i64, u64, u64)>,
}

const WINDOW_MS: i64 = 300_000;
const MAX_SAMPLES: usize = 300;

impl ThroughputSeries {
    /// Clears history and the baseline at a discontinuity.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Consumes a successful cumulative query in the current generation.
    pub fn observe(&mut self, epoch: u64, at_unix_ms: i64, stats: &TrafficStats) {
        let next = (epoch, at_unix_ms, stats.rx_bytes, stats.tx_bytes);
        let Some((old_epoch, old_at, rx, tx)) = self.previous.replace(next) else {
            return;
        };
        let dt = at_unix_ms.saturating_sub(old_at);
        if old_epoch != epoch
            || dt <= 0
            || dt > WINDOW_MS
            || stats.rx_bytes < rx
            || stats.tx_bytes < tx
        {
            self.samples.clear();
            return;
        }
        let seconds = dt as f64 / 1000.0;
        self.samples.push_back(ThroughputSample {
            at_unix_ms,
            rx_bytes_per_second: (stats.rx_bytes - rx) as f64 / seconds,
            tx_bytes_per_second: (stats.tx_bytes - tx) as f64 / seconds,
        });
        while self.samples.len() > MAX_SAMPLES
            || self
                .samples
                .front()
                .is_some_and(|s| at_unix_ms.saturating_sub(s.at_unix_ms) > WINDOW_MS)
        {
            self.samples.pop_front();
        }
    }
}
