//! Read-only diagnosis: evidence, ordering, and the first-blocker boundary.
mod common;

use common::{STREAM, id, snapshot, view};
use etd_app::{
    Failure, HostLink, StateStore, SyncState, WatchedInstance,
    reducer::{apply_connection, apply_snapshot},
    simple::diagnose::{CheckStatus, DiagnosisCheck as C, DiagnosisReport, diagnose},
};
use etd_client::{CallError, ConnectionState};
use etd_contract::{
    Desired, HostMode, HostPhase, InstanceId, InstanceState, Negotiated, QueryKind, Role,
    capability,
    v1::{Candidate, Conflict, InstanceReclaim, ManagementAccess, Node, ReclaimStatus},
};
use std::time::Duration;

fn ready() -> (StateStore, InstanceId) {
    let mut store = StateStore::default();
    apply_connection(
        &mut store,
        ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 1,
            capabilities: vec![capability::QUERY_NODES.into()],
            role: Role::Control,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: String::new(),
            stream_id: STREAM.into(),
        })),
    );
    let mut instance = view(1, Desired::Running, InstanceState::ReadyFull);
    instance.status.as_mut().unwrap().management = ManagementAccess::Available as i32;
    instance
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .peers = vec!["tcp://relay.example:11010".into()];
    apply_snapshot(&mut store, snapshot(1, 0, vec![instance]));
    let id = InstanceId(id(1));
    let mut watched = WatchedInstance::new(id.clone());
    watched.nodes = Some(vec![Node {
        is_self: true,
        ipv4_cidr: "10.0.0.1/24".into(),
        tunnels: vec!["tcp".into()],
        ..Default::default()
    }]);
    store.watched = Some(watched);
    (store, id)
}

fn run(store: &StateStore, id: &InstanceId, elapsed: Option<Duration>) -> DiagnosisReport {
    diagnose(store, Some(id), Some(HostMode::Service), elapsed)
}

fn assert_stop(report: &DiagnosisReport, checks: &[C]) {
    assert_eq!(report.checks, checks);
    assert!(report.blocked());
    assert_eq!(checks.last().unwrap().status(), CheckStatus::Blocked);
}

#[test]
fn cannot_reuse_stale_or_unverified_host_data() {
    let (store, id) = ready();
    for variant in 0..6 {
        let mut store = store.clone();
        match variant {
            0 => store.link = HostLink::NoHost,
            1 => store.link = HostLink::Reconnecting { attempt: 1 },
            2 => store.sync = SyncState::Stale,
            3 => store.unverified_host = Some("identity not verified".into()),
            4 => store.session_host_exited = true,
            _ => store.negotiated.as_mut().unwrap().host_mode = HostMode::User,
        }
        store.reclaim.candidates.push(Candidate::default());
        let report = run(&store, &id, None);
        assert_stop(&report, &[C::HostUnavailable]);
        assert_eq!(report.blocker_cleanup, None);
    }
}

#[test]
fn role_and_host_phase_stop_before_room_check() {
    let (mut store, id) = ready();
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    assert_stop(
        &run(&store, &id, None),
        &[C::HostAvailable, C::PermissionDenied],
    );
    store.negotiated.as_mut().unwrap().role = Role::Admin;
    store.phase = HostPhase::DiagnosticOnly;
    store.reclaim.candidates.push(Candidate::default());
    let report = run(&store, &id, None);
    assert_stop(&report, &[C::HostAvailable, C::HostNotServing]);
    assert_eq!(report.blocker_cleanup, Some(1));
    store.phase = HostPhase::SelfCheck;
    assert_eq!(run(&store, &id, None).blocker_cleanup, None);
}

#[test]
fn missing_stopped_or_quarantined_room_blocks_before_nodes() {
    let (mut store, id) = ready();
    let missing = InstanceId("gone".into());
    assert_stop(
        &run(&store, &missing, None),
        &[C::HostAvailable, C::PermissionGranted, C::RoomNotRunning],
    );
    let entry = store.instances.get_mut(&id).unwrap();
    entry.status.as_mut().unwrap().state = InstanceState::Stopped as i32;
    entry.desired.as_mut().unwrap().desired = Desired::Stopped as i32;
    assert_stop(
        &run(&store, &id, None),
        &[C::HostAvailable, C::PermissionGranted, C::RoomNotRunning],
    );
    store
        .instances
        .get_mut(&id)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .state = InstanceState::Quarantined as i32;
    store.reclaim.instances.push(InstanceReclaim {
        status: ReclaimStatus::Quarantined as i32,
        ..Default::default()
    });
    let report = run(&store, &id, None);
    assert_stop(
        &report,
        &[C::HostAvailable, C::PermissionGranted, C::RoomNotRunning],
    );
    assert_eq!(report.blocker_cleanup, Some(1));
}

#[test]
fn missing_failed_or_mismatched_node_list_is_not_an_empty_room() {
    let (store, id) = ready();
    for variant in 0..6 {
        let mut store = store.clone();
        match variant {
            0 => store.watched = None,
            1 => store.watched.as_mut().unwrap().id = InstanceId("other".into()),
            2 => store.watched.as_mut().unwrap().nodes = None,
            3 => store.watched.as_mut().unwrap().errors.push((
                QueryKind::Nodes,
                Failure::Call(CallError::Unavailable("not available".into())),
            )),
            4 => {
                store
                    .instances
                    .get_mut(&id)
                    .unwrap()
                    .status
                    .as_mut()
                    .unwrap()
                    .management = ManagementAccess::DenyAll as i32
            }
            _ => store.negotiated.as_mut().unwrap().capabilities.clear(),
        }
        let report = run(&store, &id, Some(Duration::from_secs(15)));
        assert_stop(
            &report,
            &[
                C::HostAvailable,
                C::PermissionGranted,
                C::RoomRunning,
                C::NodesUnavailable,
            ],
        );
        assert_eq!(report.node_failure.is_some(), variant == 3);
    }
}

#[test]
fn empty_room_is_unconfirmed_not_failed_and_invite_hint_uses_existing_clock() {
    let (store, id) = ready();
    let before = run(&store, &id, Some(Duration::from_secs(14)));
    assert_eq!(
        before.checks,
        [
            C::HostAvailable,
            C::PermissionGranted,
            C::RoomRunning,
            C::ServerReachabilityUnknown,
            C::NoMembers { invite_hint: false },
            C::Cleanup(0),
        ]
    );
    assert!(!before.blocked() && before.has_unconfirmed());
    let after = run(&store, &id, Some(Duration::from_secs(15)));
    assert!(after.checks.contains(&C::NoMembers { invite_hint: true }));
    assert!(!after.checks.contains(&C::FirewallHint));
    assert!(
        run(&store, &id, None)
            .checks
            .contains(&C::NoMembers { invite_hint: false })
    );
}

#[test]
fn tunnels_are_evidence_not_server_identity_and_members_use_virtual_ipv4() {
    let (mut store, id) = ready();
    store
        .watched
        .as_mut()
        .unwrap()
        .nodes
        .as_mut()
        .unwrap()
        .extend([
            Node {
                peer_id: 2,
                tunnels: vec!["tcp".into()],
                ..Default::default()
            },
            Node {
                peer_id: 3,
                ipv4_cidr: "10.0.0.2/24".into(),
                ..Default::default()
            },
            Node {
                peer_id: 4,
                ipv4_cidr: "not-an-ip".into(),
                ipv6_cidr: "fd00::1/64".into(),
                ..Default::default()
            },
        ]);
    assert_eq!(
        run(&store, &id, Some(Duration::from_secs(15))).checks,
        [
            C::HostAvailable,
            C::PermissionGranted,
            C::RoomRunning,
            C::RemoteConnectionObserved,
            C::MembersVisible(1),
            C::FirewallHint,
            C::Cleanup(0),
        ]
    );
    for node in store.watched.as_mut().unwrap().nodes.as_mut().unwrap() {
        node.tunnels.clear();
    }
    store
        .instances
        .get_mut(&id)
        .unwrap()
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .peers
        .clear();
    assert_eq!(run(&store, &id, None).checks[3], C::NoConfiguredServers);
}

#[test]
fn cleanup_uses_only_candidates_and_quarantined_generations() {
    let (mut store, id) = ready();
    store.reclaim.candidates.push(Candidate::default());
    store.reclaim.conflicts.push(Conflict::default());
    store.reclaim.instances.extend([
        InstanceReclaim {
            status: ReclaimStatus::Quarantined as i32,
            ..Default::default()
        },
        InstanceReclaim {
            status: ReclaimStatus::AwaitingConfirmation as i32,
            ..Default::default()
        },
    ]);
    let report = run(&store, &id, None);
    assert_eq!(report.checks.last(), Some(&C::Cleanup(2)));
    assert_eq!(report.blocker_cleanup, None);
}
