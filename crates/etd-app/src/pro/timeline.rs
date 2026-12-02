//! Redacted Batch E timeline. Cursors are independent of host events and logs.
use crate::{Failure, HostLink, StateStore, SyncState, pro::telemetry::LoadState};
use etd_contract::{
    HostPhase, InstanceId, InstanceState, Role, VERSION_MAJOR, capability,
    v1::{
        CoreSupport, GapReason, KernelCursor, KernelTimelineItem, TimelineKind,
        kernel_timeline_item,
    },
};
use std::collections::VecDeque;

pub const TIMELINE_LIMIT: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineUnavailable {
    HostNotReady,
    OlderHost,
    Role,
    HostUnsupported,
    NotRunning,
    CatalogPending,
    CatalogFailed,
    CatalogUnavailable,
    CoreUnsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TimelineGuard {
    pub instance: InstanceId,
    pub epoch: u64,
    pub generation: u64,
    pub stream_id: String,
    pub role: Role,
    pub core_version: String,
}

impl TimelineGuard {
    pub(crate) fn capture(
        store: &StateStore,
        instance: &InstanceId,
    ) -> Result<Self, TimelineUnavailable> {
        use TimelineUnavailable as Why;
        if matches!(store.link, HostLink::UpgradeRequired { .. }) {
            return Err(Why::OlderHost);
        }
        let n = store.negotiated.as_ref().ok_or(Why::HostNotReady)?;
        if store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || store.unverified_host.is_some()
            || store.session_host_exited
            || store.phase != HostPhase::Serving
            || n.stream_id.is_empty()
            || store
                .cursor
                .as_ref()
                .is_none_or(|cursor| cursor.stream_id != n.stream_id)
        {
            return Err(Why::HostNotReady);
        }
        if n.major != VERSION_MAJOR || n.minor < 2 {
            return Err(Why::OlderHost);
        }
        if !matches!(n.role, Role::Viewer | Role::Control | Role::Admin) {
            return Err(Why::Role);
        }
        if !n.has_capability(capability::EVENTS_KERNEL) {
            return Err(Why::HostUnsupported);
        }
        let entry = store.instance(instance).ok_or(Why::NotRunning)?;
        let status = entry.status.as_ref().ok_or(Why::NotRunning)?;
        if status.epoch == 0
            || status.core_version.is_empty()
            || !entry.management_available()
            || !matches!(
                status.state(),
                InstanceState::ReadyBasic | InstanceState::ReadyFull
            )
        {
            return Err(Why::NotRunning);
        }
        if !n.has_capability(capability::ADMIN_CORES) {
            return Err(Why::CatalogUnavailable);
        }
        let catalog = match &store.cores {
            LoadState::Idle | LoadState::Loading => return Err(Why::CatalogPending),
            LoadState::Failed(_) => return Err(Why::CatalogFailed),
            LoadState::Loaded(catalog) => catalog,
        };
        let mut cores = catalog
            .cores
            .iter()
            .filter(|core| core.version == status.core_version);
        let core = cores.next().ok_or(Why::CoreUnsupported)?;
        if cores.next().is_some()
            || core.support() != CoreSupport::Profiled
            || !core
                .operation_capabilities
                .iter()
                .any(|cap| cap == capability::EVENTS_KERNEL)
        {
            return Err(Why::CoreUnsupported);
        }
        Ok(Self {
            instance: instance.clone(),
            epoch: status.epoch,
            generation: store.connection_generation.ok_or(Why::HostNotReady)?,
            stream_id: n.stream_id.clone(),
            role: n.role,
            core_version: status.core_version.clone(),
        })
    }
}

pub fn timeline_available(
    store: &StateStore,
    instance: &InstanceId,
) -> Result<(), TimelineUnavailable> {
    TimelineGuard::capture(store, instance).map(|_| ())
}

#[derive(Debug, Clone, PartialEq)]
pub enum TimelineEntry {
    Item(KernelTimelineItem),
    /// The host no longer recognizes our old namespace; history may be lost.
    CursorReset,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TimelineFailure {
    InvalidItem,
    Ended,
    Request(Failure),
}

#[derive(Debug, Clone, PartialEq)]
pub struct KernelTimeline {
    pub instance: InstanceId,
    pub cursor: Option<KernelCursor>,
    pub entries: VecDeque<TimelineEntry>,
    /// Some oldest local entries or initial retained history were omitted.
    pub truncated: bool,
    pub connected: bool,
    pub error: Option<TimelineFailure>,
}
impl KernelTimeline {
    pub(crate) fn new(instance: InstanceId) -> Self {
        Self {
            instance,
            cursor: None,
            entries: VecDeque::new(),
            truncated: false,
            connected: false,
            error: None,
        }
    }
    fn push(&mut self, entry: TimelineEntry) {
        if self.entries.len() == TIMELINE_LIMIT {
            self.entries.pop_front();
            self.truncated = true;
        }
        self.entries.push_back(entry);
    }

    pub(crate) fn reset_cursor(&mut self) {
        self.cursor = None;
        self.push(TimelineEntry::CursorReset);
    }

    /// Returns false on a duplicate; malformed namespaces or missing gaps
    /// fail closed rather than silently advancing or skipping a cursor.
    pub(crate) fn accept(
        &mut self,
        guard: &TimelineGuard,
        item: KernelTimelineItem,
    ) -> Result<bool, TimelineFailure> {
        use kernel_timeline_item::Payload;
        let cursor = item.cursor.as_ref().ok_or(TimelineFailure::InvalidItem)?;
        if self.instance != guard.instance
            || cursor.instance_id != guard.instance.0
            || cursor.stream_id != guard.stream_id
            || cursor.epoch != guard.epoch
            || cursor
                .stream_id
                .len()
                .saturating_add(cursor.instance_id.len())
                > 200
        {
            return Err(TimelineFailure::InvalidItem);
        }
        let gap = match item.payload.as_ref().ok_or(TimelineFailure::InvalidItem)? {
            Payload::Event(event) => {
                let peer_kind = matches!(
                    event.kind(),
                    TimelineKind::PeerUp
                        | TimelineKind::PeerDown
                        | TimelineKind::ConnectionUp
                        | TimelineKind::ConnectionDown
                );
                if event.kind() == TimelineKind::Unspecified
                    || peer_kind != event.peer_id.is_some()
                    || cursor.seq == 0
                {
                    return Err(TimelineFailure::InvalidItem);
                }
                None
            }
            Payload::Gap(gap) if gap.reason() != GapReason::Unspecified => Some(gap.reason()),
            _ => return Err(TimelineFailure::InvalidItem),
        };
        let old = self.cursor.as_ref();
        if let Some(old) = old {
            if old.instance_id != cursor.instance_id {
                return Err(TimelineFailure::InvalidItem);
            }
            if old.stream_id != cursor.stream_id || old.epoch != cursor.epoch {
                let expected = if old.stream_id != cursor.stream_id {
                    GapReason::HostRestart
                } else {
                    GapReason::NewEpoch
                };
                if gap != Some(expected) {
                    return Err(TimelineFailure::InvalidItem);
                }
            } else {
                if cursor.seq <= old.seq {
                    return Ok(false);
                }
                if matches!(gap, Some(GapReason::HostRestart | GapReason::NewEpoch))
                    || (gap != Some(GapReason::Retention)
                        && old.seq.checked_add(1) != Some(cursor.seq))
                {
                    return Err(TimelineFailure::InvalidItem);
                }
            }
        } else {
            if matches!(gap, Some(GapReason::HostRestart | GapReason::NewEpoch))
                || (gap == Some(GapReason::UpstreamRollover) && cursor.seq == 0)
            {
                return Err(TimelineFailure::InvalidItem);
            }
            if cursor.seq > 1 && gap != Some(GapReason::Retention) {
                self.truncated = true;
            }
        }
        self.cursor = Some(cursor.clone());
        self.push(TimelineEntry::Item(item));
        self.connected = true;
        self.error = None;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::v1::{KernelTimelineEvent, TimelineGap, kernel_timeline_item::Payload};
    fn fixture() -> TimelineGuard {
        TimelineGuard {
            instance: InstanceId("one".into()),
            epoch: 4,
            generation: 1,
            stream_id: "stream-a".into(),
            role: Role::Viewer,
            core_version: "running".into(),
        }
    }
    fn item(guard: &TimelineGuard, seq: u64, payload: Payload) -> KernelTimelineItem {
        KernelTimelineItem {
            cursor: Some(KernelCursor {
                stream_id: guard.stream_id.clone(),
                instance_id: guard.instance.0.clone(),
                epoch: guard.epoch,
                seq,
            }),
            payload: Some(payload),
        }
    }
    fn event(guard: &TimelineGuard, seq: u64) -> KernelTimelineItem {
        item(
            guard,
            seq,
            Payload::Event(KernelTimelineEvent {
                kind: TimelineKind::PeerUp as i32,
                peer_id: Some(7),
                at_unix_ms: 1,
            }),
        )
    }
    fn gap(guard: &TimelineGuard, seq: u64, reason: GapReason) -> KernelTimelineItem {
        item(
            guard,
            seq,
            Payload::Gap(TimelineGap {
                reason: reason as i32,
            }),
        )
    }
    #[test]
    fn timeline_requires_ordered_namespace_gaps_and_bounds_history() {
        let mut guard = fixture();
        let mut timeline = KernelTimeline::new(guard.instance.clone());
        assert_eq!(timeline.accept(&guard, event(&guard, 3)), Ok(true));
        assert!(timeline.truncated);
        assert_eq!(timeline.accept(&guard, event(&guard, 3)), Ok(false));
        assert_eq!(
            timeline.accept(&guard, event(&guard, 5)),
            Err(TimelineFailure::InvalidItem)
        );
        assert_eq!(
            timeline.accept(&guard, gap(&guard, 7, GapReason::Retention)),
            Ok(true)
        );
        assert_eq!(
            timeline.accept(&guard, gap(&guard, 8, GapReason::UpstreamRollover)),
            Ok(true)
        );
        guard.epoch += 1;
        assert_eq!(
            timeline.accept(&guard, event(&guard, 1)),
            Err(TimelineFailure::InvalidItem)
        );
        assert_eq!(
            timeline.accept(&guard, gap(&guard, 0, GapReason::NewEpoch)),
            Ok(true)
        );
        assert_eq!(timeline.accept(&guard, event(&guard, 1)), Ok(true));
        guard.stream_id = "stream-b".into();
        assert_eq!(
            timeline.accept(&guard, gap(&guard, 0, GapReason::HostRestart)),
            Ok(true)
        );
        for seq in 1..=1030 {
            assert_eq!(timeline.accept(&guard, event(&guard, seq)), Ok(true));
        }
        assert_eq!(timeline.entries.len(), TIMELINE_LIMIT);
        timeline.reset_cursor();
        assert!(timeline.cursor.is_none());
        assert_eq!(timeline.entries.back(), Some(&TimelineEntry::CursorReset));
        assert_eq!(timeline.accept(&guard, event(&guard, 3)), Ok(true));
        let mut other = event(&guard, 4);
        other.cursor.as_mut().unwrap().instance_id = "other".into();
        assert_eq!(
            timeline.accept(&guard, other),
            Err(TimelineFailure::InvalidItem)
        );
    }
}
