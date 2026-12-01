//! Straight-line simple-mode state table, selection and tray behavior.
mod common;

use common::{STREAM, id, snapshot, state_event, view};
use etd_app::{
    Failure, HostLink, LaunchFailure, LaunchFailureKind, Operation, OperationKind, OperationStatus,
    StateStore, SyncState, TrayIndicator, UserCommand, WatchedInstance,
    launcher_session::HostChoice,
    reducer::{apply_connection, apply_event, apply_snapshot},
    simple::{
        SimpleView, online_preset,
        tray_model::{COPY_IP_ID, DISCONNECT_ID, SimpleTrayModel},
        vm::{
            MembersState, SimpleAction as A, SimpleBanner as B, SimpleJoinFailure,
            SimplePhase as P, SimplePick, SimpleVm, advanced_setting_count, pick_simple_instance,
            quit_disconnect, simple_host_mode,
        },
    },
};
use etd_client::{CallError, ConnectionState};
use etd_contract::{
    Desired, HostMode, HostPhase, InstanceId, InstanceState, Negotiated, QueryKind, RequestId,
    Role, capability,
    v1::{ManagementAccess, Node, StringList},
};

fn store_for(mode: HostMode, instances: &[(u32, Desired, InstanceState)]) -> StateStore {
    let mut store = StateStore::default();
    apply_connection(
        &mut store,
        ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 1,
            capabilities: vec![capability::QUERY_NODES.into()],
            role: Role::Control,
            host_mode: mode,
            host_phase: HostPhase::Serving,
            host_build: String::new(),
            stream_id: STREAM.into(),
        })),
    );
    apply_snapshot(
        &mut store,
        snapshot(
            1,
            0,
            instances
                .iter()
                .map(|(n, wanted, state)| view(*n, *wanted, *state))
                .collect(),
        ),
    );
    store
}

fn selected() -> InstanceId {
    InstanceId(id(1))
}

fn vm(store: &StateStore) -> SimpleVm {
    SimpleVm::derive(store, Some(&selected()), Some(HostMode::Service))
}

#[test]
fn installed_service_does_not_hide_the_active_elevated_room() {
    let mut store = store_for(
        HostMode::ElevatedSession,
        &[(1, Desired::Running, InstanceState::ReadyFull)],
    );
    let selected = selected();
    let next_host = simple_host_mode(&store, true, Some(HostChoice::ElevatedSession));
    assert_eq!(next_host, Some(HostMode::Service));
    let model = SimpleVm::derive(&store, Some(&selected), next_host);
    assert_eq!((model.phase, model.action), (P::Connected, A::Disconnect));
    store.simple_join_failure = Some((selected.clone(), SimpleJoinFailure::RoomAlreadyActive));
    let model = SimpleVm::derive(&store, Some(&selected), next_host);
    assert_eq!(
        (model.phase, model.action, model.banner),
        (
            P::Connected,
            A::Disconnect,
            Some(B::JoinNotApplied(SimpleJoinFailure::RoomAlreadyActive))
        )
    );
    store.simple_join_failure = None;
    store.link = HostLink::Reconnecting { attempt: 1 };
    let tray = SimpleTrayModel::derive(&store, Some(&selected));
    assert_eq!(
        (tray.phase, tray.indicator),
        (P::Connecting, TrayIndicator::Connecting)
    );
    assert!(tray.ip.is_none() && !tray.can_disconnect);
}

#[test]
fn rejected_join_does_not_hide_backoff_and_clears_when_the_room_changes_state() {
    let mut store = store_for(
        HostMode::Service,
        &[
            (1, Desired::Running, InstanceState::Backoff),
            (2, Desired::Running, InstanceState::ReadyFull),
        ],
    );
    let selected = selected();
    store.simple_join_failure = Some((selected.clone(), SimpleJoinFailure::RoomAlreadyActive));
    assert!(matches!(vm(&store).banner, Some(B::Backoff { .. })));
    apply_event(&mut store, state_event(1, 2, InstanceState::Stopped));
    assert!(store.simple_join_failure.is_some());
    apply_event(&mut store, state_event(2, 1, InstanceState::ReadyFull));
    assert!(store.simple_join_failure.is_none());
    assert_eq!(vm(&store).action, A::Disconnect);
    store.simple_join_failure = Some((selected, SimpleJoinFailure::RoomAlreadyActive));
    apply_snapshot(
        &mut store,
        snapshot(
            2,
            2,
            vec![view(1, Desired::Stopped, InstanceState::Stopped)],
        ),
    );
    assert!(store.simple_join_failure.is_none());
}

#[test]
fn every_instance_condition_has_a_distinct_safe_action() {
    use InstanceState::*;
    for (state, desired, phase, action, banner) in [
        (Stopped, Desired::Stopped, P::Lobby, A::Connect, None),
        (
            Stopped,
            Desired::Running,
            P::Connecting,
            A::None,
            Some(B::Starting),
        ),
        (
            Starting,
            Desired::Running,
            P::Connecting,
            A::None,
            Some(B::Starting),
        ),
        (
            ReadyBasic,
            Desired::Running,
            P::Connected,
            A::Disconnect,
            Some(B::ManagementUnavailable),
        ),
        (
            ReadyFull,
            Desired::Running,
            P::Connected,
            A::Disconnect,
            None,
        ),
        (
            ReadyFull,
            Desired::Stopped,
            P::Disconnecting,
            A::None,
            Some(B::Stopping),
        ),
        (
            Stopping,
            Desired::Stopped,
            P::Disconnecting,
            A::None,
            Some(B::Stopping),
        ),
        (
            Reclaiming,
            Desired::Stopped,
            P::Disconnecting,
            A::None,
            Some(B::Reclaiming),
        ),
        (
            Backoff,
            Desired::Running,
            P::Connecting,
            A::Disconnect,
            Some(B::Backoff {
                next_restart_unix_ms: 0,
            }),
        ),
        (
            GaveUp,
            Desired::Running,
            P::GaveUp,
            A::RetryStart,
            Some(B::GaveUp),
        ),
        (
            Quarantined,
            Desired::Running,
            P::Failed,
            A::RetryReclaim,
            Some(B::Quarantined),
        ),
        (
            CutUnconfirmed,
            Desired::Stopped,
            P::Failed,
            A::RetryConfirmStop,
            Some(B::CutUnconfirmed),
        ),
        (
            Waiting,
            Desired::Running,
            P::Connecting,
            A::Disconnect,
            Some(B::Waiting),
        ),
        (
            Unspecified,
            Desired::Running,
            P::Connecting,
            A::None,
            Some(B::UnknownInstance),
        ),
    ] {
        let store = store_for(HostMode::Service, &[(1, desired, state)]);
        let model = vm(&store);
        assert_eq!(
            (model.phase, model.action, model.banner),
            (phase, action, banner),
            "{state:?}"
        );
    }
}

#[test]
fn host_states_disable_unsafe_mutations_and_keep_last_known_card() {
    let mut store = store_for(
        HostMode::Service,
        &[(1, Desired::Running, InstanceState::ReadyFull)],
    );
    store.link = HostLink::Reconnecting { attempt: 1 };
    let m = vm(&store);
    assert_eq!(
        (m.phase, m.action, m.banner),
        (P::Connected, A::None, Some(B::HostReconnecting))
    );
    assert!(!m.can_stop_other_networks);
    store.session_host_exited = true;
    assert_eq!(
        (vm(&store).action, vm(&store).banner),
        (A::Connect, Some(B::SessionExited))
    );
    store.session_host_exited = false;
    store.unverified_host = Some("details".into());
    assert_eq!(
        (vm(&store).action, vm(&store).banner),
        (A::None, Some(B::HostUnverified))
    );
    store.unverified_host = None;
    store.link = HostLink::UpgradeRequired {
        host_major: 2,
        host_minor: 0,
    };
    assert_eq!(
        (vm(&store).action, vm(&store).banner),
        (A::None, Some(B::UpgradeRequired))
    );
    store.link = HostLink::LaunchFailed(LaunchFailure {
        mode: Some(HostMode::Service),
        kind: LaunchFailureKind::Timeout,
        message: "details".into(),
    });
    assert!(matches!(vm(&store).banner, Some(B::LaunchFailed(_))));
    store.link = HostLink::Connected;
    store.sync = SyncState::Stale;
    assert_eq!(
        (vm(&store).action, vm(&store).banner),
        (A::None, Some(B::HostPending))
    );
    store.sync = SyncState::Synced;
    for (phase, banner) in [
        (HostPhase::SelfCheck, B::HostSelfCheck),
        (HostPhase::DiagnosticOnly, B::HostDiagnostic),
        (HostPhase::ShuttingDown, B::HostShuttingDown),
        (HostPhase::Unspecified, B::UnknownHostPhase),
    ] {
        store.phase = phase;
        assert_eq!(
            (vm(&store).action, vm(&store).banner),
            (A::None, Some(banner))
        );
    }
    store.phase = HostPhase::Serving;
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    assert_eq!(
        (vm(&store).action, vm(&store).banner),
        (A::None, Some(B::PermissionDenied))
    );
}

#[test]
fn lobby_without_host_only_connects_after_privilege_choice() {
    let mut store = StateStore::default();
    for link in [HostLink::Idle, HostLink::NoHost, HostLink::Closed] {
        store.link = link;
        let no_choice = SimpleVm::derive(&store, None, None);
        assert_eq!(
            (no_choice.phase, no_choice.action, no_choice.banner),
            (P::Lobby, A::None, Some(B::ChooseHost))
        );
        let choice = SimpleVm::derive(&store, None, Some(HostMode::ElevatedSession));
        assert_eq!(
            (choice.phase, choice.action, choice.banner),
            (P::Lobby, A::Connect, None)
        );
    }
    for link in [HostLink::Launching(HostMode::Service), HostLink::Connecting] {
        store.link = link;
        let model = vm(&store);
        assert_eq!(
            (model.phase, model.action, model.banner),
            (P::Connecting, A::None, Some(B::HostPending))
        );
    }
}

#[test]
fn pending_and_failed_apply_use_the_same_request_for_an_unconfirmed_retry() {
    let mut store = store_for(HostMode::Service, &[]);
    let instance = selected();
    store.simple_connecting = Some(instance.clone());
    assert_eq!(
        (vm(&store).phase, vm(&store).action),
        (P::Connecting, A::None)
    );
    assert_eq!(
        SimpleTrayModel::derive(&store, Some(&instance)).indicator,
        TrayIndicator::Connecting
    );
    store.simple_connecting = None;
    let request_id = RequestId("request".into());
    store.operations.push(Operation {
        request_id: request_id.clone(),
        instance: Some(instance),
        kind: OperationKind::Apply,
        status: OperationStatus::Queued,
    });
    assert_eq!(
        (vm(&store).phase, vm(&store).action),
        (P::Connecting, A::None)
    );
    let failure = Failure::Call(CallError::Unavailable("details".into()));
    store.operations[0].status = OperationStatus::Unconfirmed(failure.clone());
    assert_eq!(
        (vm(&store).phase, vm(&store).action, vm(&store).banner),
        (
            P::Failed,
            A::RetryOperation(request_id),
            Some(B::OperationUnconfirmed(failure.clone()))
        )
    );
    store.operations[0].status = OperationStatus::Failed(failure.clone());
    assert_eq!(
        (vm(&store).phase, vm(&store).action, vm(&store).banner),
        (P::Failed, A::Connect, Some(B::OperationFailed(failure)))
    );
}

#[test]
fn pick_and_host_choice_do_not_modify_other_networks() {
    let empty = StateStore::default();
    assert_eq!(pick_simple_instance(&empty, None), SimplePick::None);
    assert_eq!(simple_host_mode(&empty, false, None), None);
    assert_eq!(
        simple_host_mode(&empty, false, Some(HostChoice::ElevatedSession)),
        Some(HostMode::ElevatedSession)
    );
    assert_eq!(
        simple_host_mode(&empty, true, Some(HostChoice::ElevatedSession)),
        Some(HostMode::Service)
    );
    let one = store_for(
        HostMode::Service,
        &[(1, Desired::Running, InstanceState::ReadyFull)],
    );
    assert_eq!(
        pick_simple_instance(&one, None),
        SimplePick::Selected(selected())
    );
    let two = store_for(
        HostMode::Service,
        &[
            (1, Desired::Running, InstanceState::ReadyFull),
            (2, Desired::Running, InstanceState::ReadyBasic),
        ],
    );
    assert_eq!(
        pick_simple_instance(&two, None),
        SimplePick::Choose(vec![selected(), InstanceId(id(2))])
    );
    assert_eq!(
        pick_simple_instance(&two, Some(&selected())),
        SimplePick::Selected(selected())
    );
    assert_eq!(vm(&two).other_running, [InstanceId(id(2))]);
    assert!(vm(&two).can_stop_other_networks);
    assert_eq!(quit_disconnect(&two, Some(&selected()), false), None);
    assert_eq!(
        quit_disconnect(&two, Some(&selected()), true),
        Some(UserCommand::DisconnectSimpleOnExit(selected()))
    );

    let user = store_for(
        HostMode::User,
        &[(1, Desired::Running, InstanceState::ReadyFull)],
    );
    assert_eq!(simple_host_mode(&user, false, None), None);
    assert_eq!(
        (vm(&user).action, vm(&user).banner),
        (A::None, Some(B::HostSwitchBlocked))
    );
}

#[test]
fn members_and_copy_ip_are_scoped_and_do_not_turn_missing_data_into_empty() {
    let instance = selected();
    let mut store = store_for(
        HostMode::Service,
        &[(1, Desired::Running, InstanceState::ReadyFull)],
    );
    let status = store
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap();
    status.addresses = vec!["fd00::1/64".into(), "10.1.2.3/24".into()];
    status.management = ManagementAccess::Pending as i32;
    assert_eq!(vm(&store).members, MembersState::Pending);
    store.negotiated.as_mut().unwrap().capabilities.clear();
    assert_eq!(vm(&store).members, MembersState::Unsupported);
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .push(capability::QUERY_NODES.into());
    store
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .management = ManagementAccess::LifecycleOnly as i32;
    assert_eq!(vm(&store).members, MembersState::Unavailable);
    store
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .management = ManagementAccess::Available as i32;
    assert_eq!(vm(&store).members, MembersState::Loading);
    let mut watched = WatchedInstance::new(InstanceId(id(2)));
    watched.nodes = Some(vec![Node::default()]);
    store.watched = Some(watched);
    assert_eq!(vm(&store).members, MembersState::Loading);
    store.watched.as_mut().unwrap().id = instance.clone();
    assert_eq!(
        vm(&store).members,
        MembersState::Ready(vec![Node::default()])
    );
    let failure = Failure::Call(CallError::Unavailable("details".into()));
    store
        .watched
        .as_mut()
        .unwrap()
        .errors
        .push((QueryKind::Nodes, failure.clone()));
    assert_eq!(vm(&store).members, MembersState::Failed(failure));
    let tray = SimpleTrayModel::derive(&store, Some(&instance));
    assert_eq!(tray.indicator, TrayIndicator::Connected);
    assert_eq!(tray.ip.as_deref(), Some("10.1.2.3"));
    let menu = tray.menu("status", Some("ip"), "disconnect", "open", "quit");
    assert!(menu.items.iter().any(|i| i.id == COPY_IP_ID && i.enabled));
    assert!(
        menu.items
            .iter()
            .any(|i| i.id == DISCONNECT_ID && i.enabled)
    );
    store.sync = SyncState::Stale;
    let tray = SimpleTrayModel::derive(&store, Some(&instance));
    assert!(tray.ip.is_none());
    assert!(!tray.can_disconnect);
    store.sync = SyncState::Synced;
    store
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .state = InstanceState::Stopped as i32;
    assert!(
        SimpleTrayModel::derive(&store, Some(&instance))
            .ip
            .is_none()
    );
}

#[test]
fn advanced_count_excludes_visible_fields_and_counts_presence() {
    let mut spec = online_preset();
    assert_eq!(advanced_setting_count(&spec), 0);
    let mut form = SimpleView::from_spec(&spec);
    form.room_name = "changed".into();
    form.latency_first = true;
    form.disable_p2p = true;
    form.private_mode = true;
    (spec, _) = form.merge(&spec, None);
    assert_eq!(advanced_setting_count(&spec), 0);
    spec.mtu = 1300;
    spec.proxy_cidrs.push("10.0.0.0/8".into());
    spec.stun_servers = Some(StringList { values: Vec::new() });
    spec.flags.as_mut().unwrap().disable_upnp = true;
    assert_eq!(advanced_setting_count(&spec), 4);
}
