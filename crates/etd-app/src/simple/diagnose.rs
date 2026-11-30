//! Read-only connection diagnosis from a single published state snapshot.
//! No host calls, network probes, actions, or user-facing strings.
use super::vm::{
    MembersState, SimpleBanner, SimplePhase, SimpleVm, can_control, is_ready, privileged_host,
};
use crate::{Failure, HostLink, InstanceCondition, StateStore, SyncState, pro::vm::cleanup_count};
use etd_contract::{HostMode, HostPhase, InstanceId, v1::Node};
use std::{net::Ipv4Addr, time::Duration};

/// A result's meaning, separate from the localized row title and conclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Confirmed,
    Unconfirmed,
    Blocked,
    Hint,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosisCheck {
    HostAvailable,
    HostUnavailable,
    PermissionGranted,
    PermissionDenied,
    HostNotServing,
    RoomRunning,
    RoomNotRunning,
    NodesUnavailable,
    RemoteConnectionObserved,
    ServerReachabilityUnknown,
    NoConfiguredServers,
    MembersVisible(usize),
    NoMembers { invite_hint: bool },
    FirewallHint,
    Cleanup(usize),
}

impl DiagnosisCheck {
    pub fn status(&self) -> CheckStatus {
        use CheckStatus::*;
        use DiagnosisCheck::*;
        match self {
            HostAvailable | PermissionGranted | RoomRunning | MembersVisible(_) | Cleanup(0) => {
                Confirmed
            }
            HostUnavailable | PermissionDenied | HostNotServing | RoomNotRunning
            | NodesUnavailable => Blocked,
            RemoteConnectionObserved
            | ServerReachabilityUnknown
            | NoMembers { .. }
            | Cleanup(_) => Unconfirmed,
            FirewallHint => Hint,
            NoConfiguredServers => Skipped,
        }
    }
}

/// The ordered results stop at the first blocker. Only a verified report can
/// expose its cleanup count, and a relevant blocker may link to it directly.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DiagnosisReport {
    pub checks: Vec<DiagnosisCheck>,
    /// Existing lobby diagnostic for the final blocking row, when present.
    pub blocker_banner: Option<SimpleBanner>,
    /// A failed management query is different from a successful empty list.
    pub node_failure: Option<Failure>,
    /// Only for a diagnostic-only host or a quarantined selected room.
    pub blocker_cleanup: Option<usize>,
}

impl DiagnosisReport {
    pub fn blocked(&self) -> bool {
        self.checks
            .last()
            .is_some_and(|check| check.status() == CheckStatus::Blocked)
    }

    pub fn has_unconfirmed(&self) -> bool {
        self.checks
            .iter()
            .any(|check| check.status() == CheckStatus::Unconfirmed)
    }
}

/// Same criterion as the simple lobby: other nodes with a virtual IPv4.
pub fn other_member_ipv4(node: &Node) -> Option<Ipv4Addr> {
    if node.is_self {
        return None;
    }
    node.ipv4_cidr.split('/').next()?.parse().ok()
}

/// Evaluate exactly the selected room. The supplied elapsed time belongs to
/// the existing successful-empty-members observation for that room; None
/// means no such observation. Do not start a clock or a poll here.
pub fn diagnose(
    store: &StateStore,
    selected: Option<&InstanceId>,
    host: Option<HostMode>,
    empty_members_for: Option<Duration>,
) -> DiagnosisReport {
    use DiagnosisCheck::*;
    let vm = SimpleVm::derive(store, selected, host);
    let mut report = DiagnosisReport::default();
    let entry = selected.and_then(|id| store.instance(id));
    let current_host = store.negotiated.as_ref().map(|n| n.host_mode);
    let active_room = entry.is_some_and(|e| is_ready(e.condition()));
    // The actual privileged host of an already active room remains valid
    // even if the next join will choose another host form.
    if store.link != HostLink::Connected
        || store.sync != SyncState::Synced
        || store.unverified_host.is_some()
        || store.session_host_exited
        || !current_host.is_some_and(privileged_host)
        || (!active_room && host.is_some_and(|wanted| current_host != Some(wanted)))
    {
        report.checks.push(HostUnavailable);
        report.blocker_banner = vm.banner;
        return report;
    }
    report.checks.push(HostAvailable);
    if store.phase != HostPhase::Serving {
        report.checks.push(HostNotServing);
        report.blocker_banner = vm.banner;
        if store.phase == HostPhase::DiagnosticOnly {
            let count = cleanup_count(store);
            report.blocker_cleanup = (count > 0).then_some(count);
        }
        return report;
    }
    if !can_control(store) {
        report.checks.push(PermissionDenied);
        report.blocker_banner = vm.banner;
        return report;
    }
    report.checks.push(PermissionGranted);
    if !active_room || vm.phase != SimplePhase::Connected {
        report.checks.push(RoomNotRunning);
        report.blocker_banner = vm.banner;
        if entry.is_some_and(|entry| entry.condition() == InstanceCondition::Quarantined) {
            let count = cleanup_count(store);
            report.blocker_cleanup = (count > 0).then_some(count);
        }
        return report;
    }
    report.checks.push(RoomRunning);

    let nodes = match vm.members {
        MembersState::Ready(nodes) => nodes,
        MembersState::Failed(failure) => {
            report.checks.push(NodesUnavailable);
            report.node_failure = Some(failure);
            return report;
        }
        _ => {
            report.checks.push(NodesUnavailable);
            return report;
        }
    };
    let remote_connection = nodes.iter().any(|node| {
        !node.is_self
            && node
                .tunnels
                .iter()
                .any(|protocol| !protocol.trim().is_empty())
    });
    let no_servers = entry
        .and_then(|entry| entry.desired.as_ref()?.spec.as_ref())
        .is_some_and(|spec| spec.peers.is_empty());
    // The node list contains protocol names, not relay URLs or server identities.
    // Even a visible tunnel cannot prove a configured server is reachable.
    report.checks.push(if remote_connection {
        RemoteConnectionObserved
    } else if no_servers {
        NoConfiguredServers
    } else {
        ServerReachabilityUnknown
    });

    let count = nodes.iter().filter_map(other_member_ipv4).count();
    if count > 0 {
        report.checks.push(MembersVisible(count));
        report.checks.push(FirewallHint);
    } else {
        report.checks.push(NoMembers {
            invite_hint: empty_members_for
                .is_some_and(|elapsed| elapsed >= Duration::from_secs(15)),
        });
    }
    report.checks.push(Cleanup(cleanup_count(store)));
    report
}
