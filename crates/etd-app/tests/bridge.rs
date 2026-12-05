//! The background runtime against fake host, launcher and profile store,
//! driven only through the UI's two channels and the exit gate.
mod common;

use common::*;
use etd_app::bridge::{ApplyDraft, SecretFreeSpec};
use etd_app::{
    AppBridge, AppRuntime, AppServices, BridgeConfig, ExitDeadlines, ExitGate, ExitPhase,
    ExitReport, Failure, HostClientFactory, HostLink, HostTarget, InstanceCondition, LaunchError,
    LaunchFailureKind, LocalFailure, OperationKind, OperationStatus, Profile, ProfileError, Secret,
    SecretInput, StateStore, SyncState, UserCommand,
    simple::{
        SimpleView, online_preset,
        room::{RoomDraft, RoomSwitch},
        vm::{SimpleJoinFailure, confirm_stop_other_networks, quit_disconnect},
    },
    ui_prefs::{UiPreferences, UiPreferencesStore},
};
use etd_client::{CallError, ConnectionState, HostClient};
use etd_contract::v1::{
    DesiredChanged, ErrorDetail, LeaseRelease, Node, NodeList, StringList, query_response,
};
use etd_contract::{
    Desired, ErrorCode, HostMode, InstanceId, InstanceState, NetworkSpec, QueryKind, QueryResponse,
    Role, capability,
};
use etd_testkit::fakes::host::{FakeHostClient, HostCall, MutationReply};
use etd_testkit::fakes::launcher::{FakeHostLauncher, LauncherCall};
use etd_testkit::fakes::profiles::FakeProfileStore;
use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

struct Factory {
    host: Arc<FakeHostClient>,
    targets: Mutex<Vec<HostTarget>>,
}

impl HostClientFactory for Factory {
    fn connect(&self, target: &HostTarget) -> Arc<dyn HostClient> {
        self.targets.lock().unwrap().push(target.clone());
        self.host.clone()
    }
}

struct App {
    host: Arc<FakeHostClient>,
    factory: Arc<Factory>,
    launcher: Arc<FakeHostLauncher>,
    profiles: Arc<FakeProfileStore>,
    bridge: AppBridge,
    runtime: Option<AppRuntime>,
    last: StateStore,
}

fn config() -> BridgeConfig {
    BridgeConfig {
        retry_min: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        call_timeout: Duration::from_millis(500),
        recovery_attempts: 3,
        query_interval: Duration::from_millis(10),
        relaunch_after: 2,
        drain_timeout: Duration::from_millis(500),
        release_timeout: Duration::from_millis(300),
        shutdown_timeout: Duration::from_millis(500),
    }
}

impl App {
    fn start(mode: HostMode) -> Self {
        Self::with(mode, Arc::new(FakeProfileStore::default()))
    }

    fn with(mode: HostMode, profiles: Arc<FakeProfileStore>) -> Self {
        Self::with_config(mode, profiles, config())
    }

    fn with_config(mode: HostMode, profiles: Arc<FakeProfileStore>, config: BridgeConfig) -> Self {
        let host = Arc::new(FakeHostClient::new(mode));
        let factory = Arc::new(Factory {
            host: host.clone(),
            targets: Mutex::default(),
        });
        let launcher = Arc::new(FakeHostLauncher::default());
        let services = AppServices {
            clients: factory.clone(),
            launcher: launcher.clone(),
            profiles: profiles.clone(),
        };
        let (bridge, runtime) = AppRuntime::start(services, config).unwrap();
        Self {
            host,
            factory,
            launcher,
            profiles,
            bridge,
            runtime: Some(runtime),
            last: StateStore::default(),
        }
    }

    /// Connected to a host holding these instances.
    fn connected(mode: HostMode, instances: &[(u32, Desired, InstanceState)]) -> Self {
        let mut app = Self::start(mode);
        app.host.set_snapshot(snapshot(
            1,
            0,
            instances
                .iter()
                .map(|(n, wanted, state)| view(*n, *wanted, *state))
                .collect(),
        ));
        app.connect(mode);
        app
    }

    fn connect(&mut self, mode: HostMode) {
        self.send(UserCommand::Connect(mode));
        self.wait("connected and subscribed", |app, s| {
            s.link == HostLink::Connected
                && s.sync == SyncState::Synced
                && app.host.subscriber_count() == 1
        });
    }

    fn send(&self, command: UserCommand) {
        self.bridge.commands.try_send(command).unwrap();
    }

    #[track_caller]
    fn wait(&mut self, what: &str, done: impl Fn(&Self, &StateStore) -> bool) -> StateStore {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(state) = self.bridge.states.try_recv() {
                self.last = state;
            }
            if done(self, &self.last) {
                return self.last.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {:#?}\ncalls: {:#?}",
                self.last,
                self.host.calls()
            );
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[track_caller]
    fn wait_condition(&mut self, n: u32, condition: InstanceCondition) -> StateStore {
        self.wait(&format!("instance {n} {condition:?}"), |_, s| {
            s.instance(&InstanceId(id(n)))
                .is_some_and(|e| e.condition() == condition)
        })
    }

    /// Waits until the `index`-th operation has a status `done` accepts.
    #[track_caller]
    fn wait_operation(
        &mut self,
        index: usize,
        what: &str,
        done: impl Fn(&OperationStatus) -> bool,
    ) -> StateStore {
        self.wait(what, |_, s| {
            s.operations.get(index).is_some_and(|op| done(&op.status))
        })
    }

    fn exit(&mut self) -> ExitReport {
        let mut runtime = self.runtime.take().unwrap();
        let quit = std::cell::Cell::new(false);
        let report = block_on(ExitGate::new(ExitDeadlines::default()).run(
            &mut runtime,
            LeaseRelease::StopInstances,
            || quit.set(true),
        ))
        .unwrap();
        assert!(quit.get());
        report
    }

    fn snapshots(&self) -> usize {
        self.host
            .calls()
            .iter()
            .filter(|c| **c == HostCall::Snapshot)
            .count()
    }
}

/// The gate must not need tokio, so the tests do not give it one.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Wake, Waker};
    struct Unpark(thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => thread::park(),
        }
    }
}

fn accepted(status: &OperationStatus) -> bool {
    matches!(status, OperationStatus::Accepted(_))
}

fn failed(status: &OperationStatus) -> bool {
    status.is_failed()
}

fn unconfirmed(status: &OperationStatus) -> bool {
    matches!(status, OperationStatus::Unconfirmed(_))
}

fn stop(n: u32) -> UserCommand {
    UserCommand::SetDesired {
        instance: InstanceId(id(n)),
        desired: Desired::Stopped,
    }
}

fn start(n: u32) -> UserCommand {
    UserCommand::SetDesired {
        instance: InstanceId(id(n)),
        desired: Desired::Running,
    }
}

fn expected_revision(call: &HostCall) -> u64 {
    match call {
        HostCall::SetDesired(r) => r.header.as_ref().unwrap().expected_revision,
        HostCall::Apply(r) => r.header.as_ref().unwrap().expected_revision,
        other => panic!("{other:?}"),
    }
}

fn lost() -> CallError {
    CallError::Unavailable("connection reset".into())
}

const RUNNING: (u32, Desired, InstanceState) = (1, Desired::Running, InstanceState::ReadyFull);

#[test]
fn simple_join_launches_chosen_host_and_applies_preset_once_then_quit_stops_that_room() {
    let mut app = App::start(HostMode::Service);
    app.host.set_snapshot(snapshot(
        1,
        0,
        vec![view(1, Desired::Running, InstanceState::ReadyFull)],
    ));
    let instance = InstanceId(id(2));
    let view = SimpleView::new_room("room".into(), "computer".into());
    let password = uuid::Uuid::new_v4().to_string();
    let command = UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: instance.clone(),
        view: view.clone(),
        password: Some(Secret::new(password.clone())),
    };
    assert!(!format!("{command:?}").contains(&password));
    app.send(command.clone());
    app.send(command); // duplicate while connecting must not launch/apply again
    app.wait_operation(0, "joined", accepted);
    assert_eq!(
        app.launcher.calls(),
        [LauncherCall::Ensure(HostMode::Service)]
    );
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("expected one apply");
    };
    assert_eq!(request.instance_id, instance.0);
    assert_eq!(request.desired(), Desired::Running);
    assert!(request.understood_config_capabilities.is_empty());
    let mut sent = request.spec.clone().unwrap();
    assert!(sent.network_secret.as_deref() == Some(password.as_str()));
    sent.network_secret = None;
    let (expected, _) = view.create_spec(None);
    assert_eq!(sent, expected);
    assert_eq!(sent.ipv4, online_preset().ipv4);
    app.wait("secret-free profile saved", |app, _| {
        !app.profiles.profiles().is_empty()
    });
    assert!(
        app.profiles
            .profiles()
            .iter()
            .all(|p| p.spec.network_secret.is_none())
    );

    // The window may have missed the accepted Apply state. The actor checks
    // its actual queue and service mode, then orders the stop after Apply.
    app.send(quit_disconnect(&StateStore::default(), Some(&instance), true).unwrap());
    let report = app.exit();
    assert!(report.errors().next().is_none());
    let calls = app.host.mutations();
    assert!(
        matches!(calls.as_slice(), [HostCall::Apply(_), HostCall::SetDesired(stop)]
        if stop.instance_id == instance.0 && stop.desired() == Desired::Stopped)
    );
}

#[test]
fn simple_join_preserves_latest_snapshot_including_contract_1_1_rows() {
    let mut app = App::start(HostMode::Service);
    let mut existing = view(1, Desired::Stopped, InstanceState::Stopped);
    let spec = existing.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.display_name = "custom label".into();
    spec.proxy_cidrs.push("10.0.0.0/8".into());
    spec.mtu = 1300;
    let mut form = SimpleView::from_spec(spec);
    form.hostname = "computer".into();
    // These hidden rows were changed after the simple form was populated.
    // Presence (including an empty list) must survive the actual actor Apply.
    spec.stun_servers = Some(StringList::default());
    spec.manual_routes = Some(StringList {
        values: vec!["192.0.2.0/24".into()],
    });
    spec.ipv6_cidr = Some("fd00::2/64".into());
    spec.flags
        .get_or_insert_with(Default::default)
        .multi_thread_count = Some(2);
    app.host.set_snapshot(snapshot(
        1,
        0,
        vec![
            existing,
            view(2, Desired::Running, InstanceState::ReadyFull),
        ],
    ));
    app.connect(HostMode::Service);
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(1)),
        view: form.clone(),
        password: None,
    });
    app.wait_operation(0, "edited", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("expected one apply");
    };
    let spec = request.spec.as_ref().unwrap();
    assert_eq!(spec.display_name, "custom label");
    assert_eq!(spec.proxy_cidrs, ["10.0.0.0/8"]);
    assert_eq!(spec.mtu, 1300);
    assert_eq!(spec.hostname, "computer");
    assert!(spec.network_secret.is_none());
    assert!(
        spec.stun_servers
            .as_ref()
            .is_some_and(|row| row.values.is_empty())
    );
    assert_eq!(
        spec.manual_routes.as_ref().unwrap().values,
        ["192.0.2.0/24"]
    );
    assert_eq!(spec.ipv6_cidr.as_deref(), Some("fd00::2/64"));
    assert_eq!(spec.flags.as_ref().unwrap().multi_thread_count, Some(2));
    assert_eq!(
        request.understood_config_capabilities,
        [
            capability::CONFIG_IPV6_CIDR,
            capability::CONFIG_STUN_SERVERS,
            capability::CONFIG_MULTI_THREAD_COUNT,
            capability::CONFIG_MANUAL_ROUTES,
        ]
    );
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(2)),
        view: form,
        password: None,
    });
    app.wait("active room join not applied", |_, s| {
        s.simple_join_failure == Some((InstanceId(id(2)), SimpleJoinFailure::RoomAlreadyActive))
    });
    assert!(matches!(
        app.host.mutations().as_slice(),
        [HostCall::Apply(_)]
    ));
    app.exit();
}

fn app_with_passwordless_room() -> App {
    let mut app = App::start(HostMode::Service);
    let mut open = view(1, Desired::Stopped, InstanceState::Stopped);
    open.desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .network_secret_set = false;
    app.host.set_snapshot(snapshot(
        1,
        0,
        vec![open, view(2, Desired::Running, InstanceState::ReadyFull)],
    ));
    app.connect(HostMode::Service);
    app
}

fn same_room_join(app: &App) -> UserCommand {
    let selected = InstanceId(id(1));
    let spec = app
        .last
        .instance(&selected)
        .unwrap()
        .desired
        .as_ref()
        .unwrap()
        .spec
        .as_ref()
        .unwrap();
    let mut view = SimpleView::from_spec(spec);
    view.hostname = "updated local name".into();
    let command = (RoomDraft {
        view,
        password: Secret::new(""),
    })
    .into_connect(HostMode::Service, &app.last, Some(&selected));
    assert!(
        matches!(&command, UserCommand::ConnectSimple { instance, .. } if instance == &selected)
    );
    command
}

fn change_room(app: &mut App, update: impl FnOnce(&mut NetworkSpec)) {
    let mut changed = app
        .last
        .instance(&InstanceId(id(1)))
        .unwrap()
        .desired
        .clone()
        .unwrap();
    update(changed.spec.as_mut().unwrap());
    app.host
        .emit(etd_contract::v1::event::Payload::DesiredChanged(
            DesiredChanged {
                instance: Some(changed),
                revision: 2,
                ..Default::default()
            },
        ));
    app.wait("actor sees room change", |_, s| s.revision == 2);
}

fn assert_stale_join_refused(update: impl FnOnce(&mut NetworkSpec)) {
    let mut app = app_with_passwordless_room();
    let command = same_room_join(&app);
    change_room(&mut app, update);
    app.send(command);
    app.wait("identity refused", |_, s| {
        s.simple_join_failure == Some((InstanceId(id(1)), SimpleJoinFailure::RoomIdentityChanged))
    });
    assert!(app.host.mutations().is_empty());
    assert!(app.profiles.profiles().is_empty());
    app.exit();
}

#[test]
fn simple_join_refuses_when_the_actor_has_a_different_room_than_the_ui_snapshot() {
    assert_stale_join_refused(|spec| spec.network_name = "room changed elsewhere".into());
}

#[test]
fn explicitly_passwordless_join_refuses_a_room_that_now_has_a_password() {
    assert_stale_join_refused(|spec| spec.network_secret_set = true);
}

fn assert_queued_join_refused(update: impl FnOnce(&mut NetworkSpec)) {
    let mut app = app_with_passwordless_room();
    let command = same_room_join(&app);
    app.host.script(MutationReply::Hang);
    app.send(stop(2));
    app.wait_operation(0, "prior mutation sending", |s| {
        matches!(s, OperationStatus::Sending)
    });
    app.send(command);
    app.wait_operation(1, "join queued", |s| matches!(s, OperationStatus::Queued));
    change_room(&mut app, update);
    app.wait("queued identity refused", |_, s| {
        s.simple_join_failure == Some((InstanceId(id(1)), SimpleJoinFailure::RoomIdentityChanged))
    });
    assert!(
        app.host
            .mutations()
            .iter()
            .all(|call| matches!(call, HostCall::SetDesired(_)))
    );
    assert!(app.profiles.profiles().is_empty());
    app.exit();
}

#[test]
fn queued_simple_join_rechecks_server_identity_before_dispatch() {
    assert_queued_join_refused(|spec| spec.peers = vec!["tcp://elsewhere.example:11010".into()]);
}

#[test]
fn queued_explicitly_passwordless_join_rechecks_protection_before_dispatch() {
    assert_queued_join_refused(|spec| spec.network_secret_set = true);
}

fn switch_from_stopped_room(
    app: &mut App,
    owned: bool,
) -> (UiPreferences, Option<UserCommand>, InstanceId) {
    let old = InstanceId(id(1));
    let old_uuid = uuid::Uuid::parse_str(old.as_str()).unwrap();
    let mut prefs = UiPreferences {
        simple_instance: Some(old_uuid),
        simple_owned_instance: owned.then_some(old_uuid),
        ..Default::default()
    };
    // An imported open room must not inherit the previous room's password.
    let draft = RoomDraft {
        view: SimpleView::new_room("open room".into(), "computer".into()),
        password: Secret::new(""),
    };
    let command = draft.into_connect(HostMode::Service, &app.last, Some(&old));
    let UserCommand::ConnectSimple { instance: new, .. } = &command else {
        panic!("expected join");
    };
    let new = new.clone();
    assert_ne!(new, old);
    let switch = RoomSwitch::begin(&prefs, &app.last, &command).unwrap();
    assert!(switch.finish(&mut prefs, &app.last).is_none());
    assert_eq!(prefs.simple_instance, Some(old_uuid));
    app.send(command);
    let accepted = app.wait_operation(0, "new room Apply accepted", accepted);
    assert!(!switch.is_abandoned(&accepted));
    let mut reset = accepted.clone();
    reset.simple_create = None;
    assert!(switch.is_abandoned(&reset));
    assert!(
        matches!(&app.host.mutations()[0], HostCall::Apply(req) if req.instance_id == new.0 && req.spec.as_ref().is_some_and(|spec| spec.network_secret.as_deref() == Some("")))
    );
    // Ownership is published atomically, only after the replacement receipt.
    let dir = tempfile::tempdir().unwrap();
    let file = UiPreferencesStore::new(dir.path().join("prefs.json"));
    file.save(&prefs).unwrap();
    let mut result = None;
    file.update(|prefs| result = switch.finish(prefs, &accepted))
        .unwrap();
    let committed = result.unwrap();
    let prefs = file.load().unwrap();
    assert_eq!(
        prefs.simple_instance,
        Some(uuid::Uuid::parse_str(new.as_str()).unwrap())
    );
    assert_eq!(prefs.simple_owned_instance, prefs.simple_instance);
    (prefs, committed.retire, new)
}

#[test]
fn room_switch_retires_only_the_previous_simple_created_stopped_room() {
    let mut app = App::connected(
        HostMode::Service,
        &[
            (1, Desired::Stopped, InstanceState::Stopped),
            (2, Desired::Running, InstanceState::ReadyFull),
        ],
    );
    let (_, retire, new) = switch_from_stopped_room(&mut app, true);
    let command = retire.expect("owned stopped room is eligible");
    app.send(command.clone());
    app.send(command); // a duplicate confirmation cannot send another Remove
    app.wait_operation(1, "previous room removed", accepted);
    assert!(
        matches!(app.host.mutations().as_slice(), [HostCall::Apply(apply), HostCall::RemoveInstance(remove)] if apply.instance_id == new.0 && remove.instance_id == id(1))
    );
    app.exit();
}

#[test]
fn room_switch_unlinks_a_pro_owned_room_without_removing_it() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let (_, retire, _) = switch_from_stopped_room(&mut app, false);
    assert!(retire.is_none());
    assert!(matches!(
        app.host.mutations().as_slice(),
        [HostCall::Apply(_)]
    ));
    app.exit();
}

#[test]
fn room_switch_cannot_mark_a_professional_apply_as_simple_created() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let old = InstanceId(id(1));
    let old_uuid = uuid::Uuid::parse_str(old.as_str()).unwrap();
    let mut prefs = UiPreferences {
        simple_instance: Some(old_uuid),
        simple_owned_instance: Some(old_uuid),
        ..Default::default()
    };
    let draft = RoomDraft::generate(&SimpleView::new_room("old".into(), "computer".into()));
    let command = draft.into_connect(HostMode::Service, &app.last, Some(&old));
    let switch = RoomSwitch::begin(&prefs, &app.last, &command).unwrap();
    let UserCommand::ConnectSimple {
        instance,
        view,
        password,
        ..
    } = command
    else {
        panic!("expected join");
    };
    // A professional Apply of this ID is not evidence it was created by
    // simple mode, even if the receipt and ID otherwise match.
    let (spec, secret) = view.create_spec(password);
    app.send(UserCommand::Apply(Box::new(ApplyDraft {
        instance_id: instance,
        spec: SecretFreeSpec::new(spec),
        secret,
        extended_secrets: Default::default(),
        desired: Desired::Running,
    })));
    let accepted = app.wait_operation(0, "ordinary Apply accepted", accepted);
    assert!(switch.finish(&mut prefs, &accepted).is_none());
    assert_eq!(prefs.simple_instance, Some(old_uuid));
    assert_eq!(prefs.simple_owned_instance, Some(old_uuid));
    app.exit();
}

#[test]
fn room_switch_is_abandoned_when_the_replacement_apply_fails() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let old = InstanceId(id(1));
    let old_uuid = uuid::Uuid::parse_str(old.as_str()).unwrap();
    let prefs = UiPreferences {
        simple_instance: Some(old_uuid),
        simple_owned_instance: Some(old_uuid),
        ..Default::default()
    };
    let draft = RoomDraft::generate(&SimpleView::new_room("old".into(), "computer".into()));
    let command = draft.into_connect(HostMode::Service, &app.last, Some(&old));
    let switch = RoomSwitch::begin(&prefs, &app.last, &command).unwrap();
    app.host
        .script(MutationReply::Reject(CallError::Unsupported(
            "test rejection".into(),
        )));
    app.send(command);
    let state = app.wait_operation(0, "replacement refused", failed);
    assert!(switch.is_abandoned(&state));
    app.exit();
}

#[test]
fn room_switch_does_not_transfer_ownership_from_an_earlier_host_run() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let old = InstanceId(id(1));
    let old_uuid = uuid::Uuid::parse_str(old.as_str()).unwrap();
    let mut prefs = UiPreferences {
        simple_instance: Some(old_uuid),
        simple_owned_instance: Some(old_uuid),
        ..Default::default()
    };
    let draft = RoomDraft::generate(&SimpleView::new_room("old".into(), "computer".into()));
    let command = draft.into_connect(HostMode::Service, &app.last, Some(&old));
    let switch = RoomSwitch::begin(&prefs, &app.last, &command).unwrap();
    app.send(command);
    let state = app.wait_operation(0, "replacement accepted", accepted);
    assert!(!switch.is_abandoned(&state));
    app.host.restart_host("new-run");
    let state = app.wait("new run synchronized", |_, s| {
        s.sync == SyncState::Synced && s.cursor.as_ref().is_some_and(|c| c.stream_id == "new-run")
    });
    assert!(switch.is_abandoned(&state));
    assert!(switch.finish(&mut prefs, &state).is_none());
    assert_eq!(prefs.simple_owned_instance, Some(old_uuid));
    assert!(matches!(
        app.host.mutations().as_slice(),
        [HostCall::Apply(_)]
    ));
    app.exit();
}

#[test]
fn same_run_connection_notification_invalidates_simple_creation_provenance() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let (_, retire, _) = switch_from_stopped_room(&mut app, true);
    assert!(retire.is_some());
    assert!(app.last.simple_create.is_some());
    let generation = app.last.connection_generation;
    app.host.reconnected();
    let state = app.wait("new connection observation", |_, s| {
        s.link == HostLink::Connected && s.connection_generation != generation
    });
    assert!(state.simple_create.is_none());
    app.exit();
}

#[test]
fn room_retirement_refuses_stale_snapshot_or_previous_connection() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Stopped, InstanceState::Stopped)],
    );
    let (_, retire, _) = switch_from_stopped_room(&mut app, true);
    let command = retire.unwrap();
    app.host.reconnecting(1);
    app.wait("host down", |_, s| s.is_reconnecting());
    app.host
        .fail_streams(CallError::Transport("lost events".into()));
    app.wait("snapshot stale", |_, s| s.sync == SyncState::Stale);
    app.send(command.clone());
    app.wait_operation(1, "stale retirement refused", |status| {
        matches!(
            status,
            OperationStatus::Failed(Failure::Local(LocalFailure::PreviousRoomChanged))
        )
    });
    app.host.reconnected();
    app.wait("fresh snapshot", |_, s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    });
    app.send(command);
    app.wait_operation(2, "previous session retirement refused", |status| {
        matches!(
            status,
            OperationStatus::Failed(Failure::Local(LocalFailure::PreviousRoomChanged))
        )
    });
    assert!(matches!(
        app.host.mutations().as_slice(),
        [HostCall::Apply(_)]
    ));
    app.exit();
}

#[test]
fn queued_room_retirement_rechecks_that_the_old_room_is_still_stopped() {
    let mut app = App::connected(
        HostMode::Service,
        &[
            (1, Desired::Stopped, InstanceState::Stopped),
            (2, Desired::Running, InstanceState::ReadyFull),
        ],
    );
    let (_, retire, _) = switch_from_stopped_room(&mut app, true);
    app.host.script(MutationReply::Hang);
    app.send(stop(2));
    app.wait_operation(1, "previous request sending", |s| {
        matches!(s, OperationStatus::Sending)
    });
    app.send(retire.unwrap());
    app.wait_operation(2, "retirement queued", |s| {
        matches!(s, OperationStatus::Queued)
    });
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::ReadyFull,
        )));
    app.wait_condition(1, InstanceCondition::Running);
    app.wait_operation(2, "retirement refused after room restarted", |status| {
        matches!(
            status,
            OperationStatus::Failed(Failure::Local(LocalFailure::PreviousRoomChanged))
        )
    });
    assert!(
        !app.host
            .mutations()
            .iter()
            .any(|c| matches!(c, HostCall::RemoveInstance(_)))
    );
    app.exit();
}

#[test]
fn declined_simple_elevation_drops_password_without_applying_or_using_user_host() {
    let mut app = App::start(HostMode::ElevatedSession);
    app.launcher
        .script_ensure(Err(LaunchError::ElevationDenied));
    app.send(UserCommand::ConnectSimple {
        host: HostMode::ElevatedSession,
        instance: InstanceId(id(1)),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: Some(Secret::new(uuid::Uuid::new_v4().to_string())),
    });
    app.wait("elevation declined", |_, state| {
        matches!(&state.link,
        HostLink::LaunchFailed(f) if f.kind == LaunchFailureKind::ElevationDenied)
            && state.simple_connecting.is_none()
    });
    assert_eq!(
        app.launcher.calls(),
        [LauncherCall::Ensure(HostMode::ElevatedSession)]
    );
    assert!(app.host.mutations().is_empty());
    assert!(app.profiles.profiles().is_empty());
    app.exit();
}

#[test]
fn simple_join_does_not_abandon_an_active_user_host() {
    let mut app = App::connected(HostMode::User, &[RUNNING]);
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(2)),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: None,
    });
    app.wait("host switch refused", |_, s| {
        s.simple_join_failure == Some((InstanceId(id(2)), SimpleJoinFailure::ActiveSession))
    });
    assert_eq!(app.launcher.calls(), [LauncherCall::Ensure(HostMode::User)]);
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn simple_join_refuses_user_form_even_if_requested() {
    let mut app = App::start(HostMode::User);
    app.send(UserCommand::ConnectSimple {
        host: HostMode::User,
        instance: InstanceId(id(1)),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: None,
    });
    app.wait("unprivileged form refused", |_, s| {
        s.simple_join_failure
            == Some((InstanceId(id(1)), SimpleJoinFailure::PrivilegedHostRequired))
    });
    assert!(app.launcher.calls().is_empty());
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn simple_quit_on_elevated_session_releases_lease_without_service_stop() {
    let mut app = App::connected(HostMode::ElevatedSession, &[RUNNING]);
    app.send(quit_disconnect(&app.last, Some(&InstanceId(id(1))), true).unwrap());
    let report = app.exit();
    assert!(report.errors().next().is_none());
    assert!(app.host.mutations().is_empty());
    assert!(
        app.host
            .calls()
            .iter()
            .any(|c| matches!(c, HostCall::ReleaseLease(LeaseRelease::StopInstances)))
    );
}

#[test]
fn simple_quit_queues_stop_after_apply_already_waiting_to_send() {
    let mut app = App::with_config(
        HostMode::Service,
        Arc::new(FakeProfileStore::default()),
        BridgeConfig {
            drain_timeout: Duration::from_secs(2),
            ..config()
        },
    );
    app.host.set_snapshot(snapshot(
        1,
        0,
        vec![view(2, Desired::Running, InstanceState::ReadyFull)],
    ));
    app.connect(HostMode::Service);
    app.host.script(MutationReply::Hang);
    app.send(stop(2));
    app.wait_operation(0, "prior request sending", |s| {
        matches!(s, OperationStatus::Sending)
    });
    let selected = InstanceId(id(1));
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: selected.clone(),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: None,
    });
    app.wait_operation(1, "apply queued", |s| matches!(s, OperationStatus::Queued));
    app.send(quit_disconnect(&app.last, Some(&selected), true).unwrap());
    let report = app.exit();
    assert!(report.errors().next().is_none());
    let calls = app.host.mutations();
    assert!(
        matches!(&calls[calls.len()-2..], [HostCall::Apply(apply), HostCall::SetDesired(stop)] if apply.instance_id == selected.0 && stop.instance_id == selected.0 && stop.desired() == Desired::Stopped)
    );
}

#[test]
fn simple_quit_cancels_join_still_waiting_for_host() {
    let mut app = App::start(HostMode::Service);
    app.host.set_connection(ConnectionState::Connecting);
    let selected = InstanceId(id(1));
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: selected.clone(),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: None,
    });
    app.wait("join waiting for handshake", |_, s| {
        s.link == HostLink::Connecting && s.simple_connecting == Some(selected.clone())
    });
    app.send(quit_disconnect(&app.last, Some(&selected), true).unwrap());
    let report = app.exit();
    assert!(report.errors().next().is_none());
    assert!(app.host.mutations().is_empty());
    assert!(app.profiles.profiles().is_empty());
}

#[test]
fn simple_member_watch_before_host_rearms_when_elevated_room_becomes_ready() {
    let mut app = App::start(HostMode::ElevatedSession);
    let selected = InstanceId(id(1));
    app.host.set_query(
        QueryKind::Nodes,
        Ok(QueryResponse {
            epoch: 0,
            truncated: false,
            at_unix_ms: 0,
            result: Some(query_response::Result::Nodes(NodeList {
                nodes: vec![Node::default()],
            })),
        }),
    );
    app.send(UserCommand::WatchMembers(Some(selected.clone())));
    app.send(UserCommand::ConnectSimple {
        host: HostMode::ElevatedSession,
        instance: selected.clone(),
        view: SimpleView::new_room("room".into(), "computer".into()),
        password: None,
    });
    app.wait_operation(0, "elevated room apply", accepted);
    assert!(
        !app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::Query(_, _)))
    );
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::ReadyFull,
        )));
    app.wait("members sampled when ready", |_, s| {
        s.watched
            .as_ref()
            .is_some_and(|w| w.id == selected && w.nodes.is_some())
    });
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::Stopped,
        )));
    app.wait("watch stopped when room stops", |_, s| {
        s.watched.is_none()
            && s.instance(&selected)
                .is_some_and(|e| e.condition() == InstanceCondition::Stopped)
    });
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::ReadyFull,
        )));
    app.wait("members rearmed when ready again", |_, s| {
        s.watched.as_ref().is_some_and(|w| w.nodes.is_some())
    });
    app.send(UserCommand::WatchMembers(None));
    app.wait("visibility cleared", |_, s| s.watched.is_none());
    app.exit();
}

#[test]
fn simple_member_watch_is_nodes_only_and_none_clears_the_watch() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.set_query(
        QueryKind::Nodes,
        Ok(QueryResponse {
            epoch: 0,
            truncated: false,
            at_unix_ms: 0,
            result: Some(query_response::Result::Nodes(NodeList {
                nodes: vec![Node::default()],
            })),
        }),
    );
    app.send(UserCommand::WatchMembers(Some(InstanceId(id(1)))));
    app.wait("member sample", |_, s| {
        s.watched.as_ref().is_some_and(|w| w.nodes.is_some())
    });
    app.send(UserCommand::WatchMembers(None));
    app.wait("watch stopped", |_, s| s.watched.is_none());
    assert!(app.host.calls().iter().all(|c| !matches!(
        c,
        HostCall::Query(_, QueryKind::Routes | QueryKind::Traffic)
    )));
    app.exit();
}

#[test]
fn stop_other_networks_only_stops_the_confirmed_still_running_ids() {
    let mut app = App::connected(
        HostMode::Service,
        &[
            RUNNING,
            (2, Desired::Running, InstanceState::ReadyFull),
            (3, Desired::Running, InstanceState::ReadyFull),
            (4, Desired::Stopped, InstanceState::Stopped),
        ],
    );
    let selected = InstanceId(id(1));
    let plan = confirm_stop_other_networks(&app.last, Some(&selected)).unwrap();
    assert_eq!(plan.ids(), [InstanceId(id(2)), InstanceId(id(3))]);
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            3,
            InstanceState::Stopped,
        )));
    app.wait_condition(3, InstanceCondition::Stopped);
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            4,
            InstanceState::ReadyFull,
        )));
    app.wait_condition(4, InstanceCondition::Running);
    app.send(UserCommand::StopOtherNetworks(plan));
    app.wait("confirmed stop settled", |_, s| {
        s.operations.len() == 2 && s.operations.iter().all(|op| op.status.is_finished())
    });
    let mutations = app.host.mutations();
    assert_eq!(mutations.len(), 1);
    assert!(
        matches!(&mutations[0], HostCall::SetDesired(r) if r.instance_id == id(2) && r.desired() == Desired::Stopped)
    );
    app.exit();
}

#[test]
fn stop_other_networks_refuses_a_stale_snapshot_and_a_reconnected_session() {
    let mut app = App::connected(
        HostMode::Service,
        &[RUNNING, (2, Desired::Running, InstanceState::ReadyFull)],
    );
    let plan = confirm_stop_other_networks(&app.last, Some(&InstanceId(id(1)))).unwrap();
    app.host.reconnecting(1);
    app.wait("host down", |_, s| s.is_reconnecting());
    app.host
        .fail_streams(CallError::Transport("lost events".into()));
    app.wait("snapshot stale", |_, s| s.sync == SyncState::Stale);
    app.send(UserCommand::StopOtherNetworks(plan.clone()));
    app.wait_operation(0, "rejected stale confirmation", |status| {
        matches!(
            status,
            OperationStatus::Failed(Failure::Local(LocalFailure::OtherNetworkChanged))
        )
    });
    app.host.reconnected();
    app.wait("back with fresh snapshot", |_, s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    });
    app.send(UserCommand::StopOtherNetworks(plan));
    app.wait_operation(1, "rejected previous session confirmation", |status| {
        matches!(
            status,
            OperationStatus::Failed(Failure::Local(LocalFailure::OtherNetworkChanged))
        )
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn stop_other_networks_rechecks_role_at_execution() {
    let mut app = App::connected(
        HostMode::Service,
        &[
            RUNNING,
            (2, Desired::Running, InstanceState::ReadyFull),
            (3, Desired::Running, InstanceState::ReadyFull),
        ],
    );
    let plan = confirm_stop_other_networks(&app.last, Some(&InstanceId(id(1)))).unwrap();
    // Hold a prior mutation so the named stops cannot dispatch yet.
    app.host.script(MutationReply::Hang);
    app.send(stop(1));
    app.wait_operation(0, "prior mutation sending", |s| {
        matches!(s, OperationStatus::Sending)
    });
    app.send(UserCommand::StopOtherNetworks(plan));
    app.wait_operation(2, "named stop queued", |s| {
        matches!(s, OperationStatus::Queued)
    });
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Viewer;
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.wait("role changed", |_, s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.role == Role::Viewer)
    });
    app.wait_operation(2, "named stop rejected at dispatch", failed);
    assert!(
        app.host
            .mutations()
            .iter()
            .all(|c| matches!(c, HostCall::SetDesired(r) if r.instance_id == id(1)))
    );
    app.exit();
}

fn remembered_room_command(app: &App) -> UserCommand {
    use etd_app::ui_prefs::{StartupJoinAction, startup_join_action};
    let StartupJoinAction::Join(command) = startup_join_action(
        &app.last,
        Some(&InstanceId(id(2))),
        Some(HostMode::Service),
        false,
    ) else {
        panic!("expected an existing-room startup attempt");
    };
    command
}

#[test]
fn startup_reconnect_starts_the_existing_room_without_apply() {
    let mut app = App::connected(
        HostMode::Service,
        &[(2, Desired::Stopped, InstanceState::Stopped)],
    );
    app.send(remembered_room_command(&app));
    app.wait_operation(0, "remembered room accepted", accepted);
    assert!(
        matches!(app.host.mutations().as_slice(), [HostCall::SetDesired(request)]
        if request.instance_id == id(2) && request.desired() == Desired::Running)
    );
    app.exit();
}

#[test]
fn startup_reconnect_refuses_room_removed_after_ui_selection() {
    let mut app = App::connected(
        HostMode::Service,
        &[(2, Desired::Stopped, InstanceState::Stopped)],
    );
    let command = remembered_room_command(&app);
    app.host.set_snapshot(snapshot(2, 0, vec![]));
    app.host.emit(removed(2, 2));
    app.wait("actor observed room removal", |_, s| s.instances.is_empty());
    app.send(command);
    let snapshots = app.snapshots();
    app.send(UserCommand::Refresh);
    app.wait("startup command processed before refresh", |app, s| {
        app.snapshots() > snapshots && s.sync == SyncState::Synced && s.instances.is_empty()
    });
    assert!(app.last.operations.is_empty());
    assert!(app.last.simple_join_failure.is_none());
    app.exit();
    assert!(app.host.mutations().is_empty());
}

#[test]
fn startup_reconnect_handles_host_room_gone_without_alert() {
    let mut app = App::connected(
        HostMode::Service,
        &[(2, Desired::Stopped, InstanceState::Stopped)],
    );
    app.host
        .script(MutationReply::Reject(CallError::Rejected(ErrorDetail {
            code: ErrorCode::UnknownInstance as i32,
            ..Default::default()
        })));
    let command = remembered_room_command(&app);
    app.host.set_snapshot(snapshot(2, 0, vec![]));
    app.send(command);
    app.wait(
        "host rejected optional start and refreshed state",
        |_, s| s.sync == SyncState::Synced && s.instances.is_empty() && s.operations.is_empty(),
    );
    app.exit();
    assert!(
        matches!(app.host.mutations().as_slice(), [HostCall::SetDesired(request)]
        if request.instance_id == id(2) && request.desired() == Desired::Running)
    );
    assert!(app.last.simple_join_failure.is_none());
}

#[test]
fn startup_reconnect_refuses_room_removed_while_queued() {
    let mut app = App::connected(
        HostMode::Service,
        &[RUNNING, (2, Desired::Stopped, InstanceState::Stopped)],
    );
    let command = remembered_room_command(&app);
    app.host.script(MutationReply::Hang);
    app.send(stop(1));
    app.wait_operation(0, "prior mutation sending", |s| {
        matches!(s, OperationStatus::Sending)
    });
    app.send(command);
    app.wait_operation(1, "startup start queued", |s| {
        matches!(s, OperationStatus::Queued)
    });
    app.host.emit(removed(2, 2));
    app.wait("queued startup attempt silently dropped", |_, s| {
        s.instance(&InstanceId(id(2))).is_none() && s.operations.len() == 1
    });
    assert!(app.last.simple_join_failure.is_none());
    assert!(
        app.host.mutations().iter().all(
            |call| matches!(call, HostCall::SetDesired(request) if request.instance_id == id(1))
        )
    );
    app.exit();
}

#[test]
fn events_reach_the_ui_and_reconnecting_keeps_the_data() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::Backoff,
        )));
    app.wait_condition(1, InstanceCondition::Backoff);

    app.host.reconnecting(1);
    let state = app.wait("reconnecting", |_, s| s.is_reconnecting());
    assert_eq!(state.instances.len(), 1);
    app.host.reconnected();
    app.wait("back", |_, s| s.link == HostLink::Connected);
    app.exit();
}

#[test]
fn a_gap_or_a_new_host_run_takes_a_new_snapshot() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    let first = app.snapshots();
    app.host.update_snapshot(|s| {
        s.instances = vec![view(1, Desired::Stopped, InstanceState::Stopped)];
    });
    app.host.skip_event();
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::Backoff,
        )));
    app.wait_condition(1, InstanceCondition::Stopped);
    assert!(app.snapshots() > first);

    app.host.update_snapshot(|s| {
        s.instances = vec![view(1, Desired::Running, InstanceState::Starting)];
    });
    app.host.restart_host("second-run");
    app.wait_condition(1, InstanceCondition::Starting);

    // A broken stream alone also leads to a fresh snapshot.
    app.host.update_snapshot(|s| {
        s.instances = vec![view(1, Desired::Running, InstanceState::GaveUp)];
    });
    app.host.fail_streams(CallError::Transport("broken".into()));
    app.wait_condition(1, InstanceCondition::GaveUp);
    app.exit();
}

#[test]
fn mutations_go_one_at_a_time_with_the_latest_revision() {
    let mut app = App::connected(
        HostMode::Service,
        &[RUNNING, (2, Desired::Running, InstanceState::ReadyFull)],
    );
    app.send(stop(1));
    app.send(stop(2));
    let state = app.wait("both accepted", |_, s| {
        s.operations.len() == 2 && s.operations.iter().all(|op| accepted(&op.status))
    });
    assert_eq!(state.revision, 3);
    let revisions: Vec<_> = app.host.mutations().iter().map(expected_revision).collect();
    assert_eq!(revisions, [1, 2]);
    app.exit();
}

#[test]
fn a_conflict_is_reported_not_overridden() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    // Someone else changed something this client has not heard of.
    app.host.update_snapshot(|s| s.revision = 9);
    app.send(stop(1));
    let state = app.wait("conflict and resync", |_, s| {
        s.operations.first().is_some_and(|op| failed(&op.status)) && s.revision == 9
    });
    let OperationStatus::Failed(failure) = &state.operations[0].status else {
        unreachable!()
    };
    assert_eq!(failure.code(), Some(ErrorCode::RevisionConflict));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(app.host.mutations().len(), 1);
    app.exit();
}

#[test]
fn a_lost_reply_is_recovered_by_receipt_without_resending() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.script(MutationReply::LoseReply(lost()));
    app.send(stop(1));
    app.wait_operation(0, "recovered", accepted);
    assert_eq!(app.host.mutations().len(), 1);
    assert_eq!(app.host.committed_count(), 1);
    app.exit();
}

#[test]
fn a_request_that_never_arrived_is_resent_unchanged() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.script(MutationReply::Reject(lost()));
    app.send(stop(1));
    app.wait_operation(0, "accepted", accepted);
    let sent = app.host.mutations();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "same id, same revision, same content");
    assert_eq!(app.host.committed_count(), 1);
    app.exit();
}

#[test]
fn an_unconfirmed_request_is_looked_up_after_reconnecting() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.script(MutationReply::LoseReply(lost()));
    for _ in 0..3 {
        app.host.fail_receipt_lookup(lost());
    }
    app.send(start(1));
    app.wait_operation(0, "unconfirmed", unconfirmed);

    app.host.reconnecting(1);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    app.host.reconnected();
    app.wait_operation(0, "found", accepted);
    assert_eq!(app.host.mutations().len(), 1, "looked up, not resent");
    app.exit();
}

#[test]
fn retrying_an_unconfirmed_request_cannot_apply_it_twice() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.script(MutationReply::LoseReply(lost()));
    for _ in 0..3 {
        app.host.fail_receipt_lookup(lost());
    }
    app.send(start(1));
    let state = app.wait_operation(0, "unconfirmed", unconfirmed);
    app.send(UserCommand::RetryOperation(
        state.operations[0].request_id.clone(),
    ));
    app.wait_operation(0, "accepted", accepted);
    let sent = app.host.mutations();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(app.host.committed_count(), 1);
    app.exit();
}

fn ledger_unavailable() -> CallError {
    CallError::Rejected(ErrorDetail {
        code: ErrorCode::LedgerUnavailable as i32,
        message: "ledger unavailable".into(),
        ..ErrorDetail::default()
    })
}

/// "Retry confirm" resends the very stop that could not be recorded.
#[test]
fn retry_confirm_resends_the_same_stop() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.script(MutationReply::Reject(ledger_unavailable()));
    app.send(stop(1));
    app.wait_operation(0, "rejected", failed);
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status(
            1,
            InstanceState::CutUnconfirmed,
        )));
    let state = app.wait_condition(1, InstanceCondition::CutUnconfirmed);
    assert!(
        state
            .instance(&InstanceId(id(1)))
            .unwrap()
            .needs_stop_confirm()
    );

    app.send(UserCommand::RetryConfirmStop(InstanceId(id(1))));
    app.wait_operation(0, "confirmed", accepted);
    let sent = app.host.mutations();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(app.last.operations.len(), 1);
    app.exit();
}

#[test]
fn retry_confirm_without_an_earlier_request_sends_a_new_stop() {
    let mut app = App::connected(
        HostMode::Service,
        &[(1, Desired::Running, InstanceState::CutUnconfirmed)],
    );
    app.send(UserCommand::RetryConfirmStop(InstanceId(id(1))));
    let state = app.wait_operation(0, "accepted", accepted);
    assert_eq!(state.operations[0].kind, OperationKind::Stop);
    assert!(matches!(
        &app.host.mutations()[..],
        [HostCall::SetDesired(r)] if r.desired() == Desired::Stopped
    ));
    app.exit();
}

/// A click while the host is away fails at once instead of running later.
#[test]
fn nothing_is_queued_while_disconnected() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.reconnecting(1);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    app.send(stop(1));
    app.wait_operation(0, "failed", failed);
    app.host.reconnected();
    app.wait("back", |_, s| s.link == HostLink::Connected);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(app.host.mutations(), []);
    app.exit();
}

#[test]
fn the_secret_goes_to_the_host_and_nowhere_else() {
    let mut app = App::connected(HostMode::Service, &[]);
    let mut spec = NetworkSpec {
        network_name: "office".into(),
        ..NetworkSpec::default()
    };
    // Even a secret put into the spec by mistake is dropped.
    spec.network_secret = Some("misplaced".into());
    let draft = ApplyDraft::create(spec, SecretInput::Set(Secret::new("hunter2")));
    let command = UserCommand::Apply(Box::new(draft.clone()));
    let printed = format!("{command:?}");
    assert!(!printed.contains("hunter2") && !printed.contains("misplaced"));
    app.send(command);
    let state = app.wait_operation(0, "applied", accepted);
    app.wait("profile saved", |app, _| !app.profiles.saved().is_empty());

    let edit = |secret| {
        UserCommand::Apply(Box::new(ApplyDraft {
            secret,
            ..draft.clone()
        }))
    };
    app.send(edit(SecretInput::Keep));
    app.send(edit(SecretInput::Clear));
    app.wait("three applied", |_, s| {
        s.operations.len() == 3 && s.operations.iter().all(|op| accepted(&op.status))
    });
    let secrets: Vec<_> = app
        .host
        .mutations()
        .into_iter()
        .map(|call| match call {
            HostCall::Apply(r) => r.spec.unwrap().network_secret,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(secrets, [Some("hunter2".into()), None, Some(String::new())]);
    for dump in [
        format!("{state:?}"),
        format!("{:?}", app.last),
        format!("{:?}", app.profiles.saved()),
    ] {
        assert!(
            !dump.contains("hunter2") && !dump.contains("misplaced"),
            "{dump}"
        );
    }
    assert_eq!(app.profiles.profiles().len(), 1);
    app.exit();
}

#[test]
fn explicit_peer_credential_clear_is_wire_only_and_requires_current_exact_match() {
    let peer = "https://relay.example.invalid/discover";
    let marker = "https://@relay.example.invalid/discover";
    let mut app = App::start(HostMode::Service);
    let mut instance = view(1, Desired::Stopped, InstanceState::Stopped);
    let spec = instance.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.peers = vec![peer.into()];
    let clean = spec.clone();
    app.host.set_snapshot(snapshot(1, 0, vec![instance]));
    app.connect(HostMode::Service);

    let apply = |spec| {
        UserCommand::Apply(Box::new(ApplyDraft {
            instance_id: InstanceId(id(1)),
            spec,
            secret: SecretInput::Keep,
            extended_secrets: Default::default(),
            desired: Desired::Stopped,
        }))
    };
    app.send(apply(SecretFreeSpec::new(clean.clone())));
    app.wait_operation(0, "keep accepted", accepted);
    let mut clearing = SecretFreeSpec::new(clean.clone());
    assert!(clearing.request_peer_credential_clear(peer));
    assert_eq!(clearing.get().peers, [peer]);
    assert!(!format!("{clearing:?}").contains(marker));
    app.send(apply(clearing));
    app.wait_operation(1, "clear accepted", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(keep), HostCall::Apply(clear)] = calls.as_slice() else {
        panic!("expected two Apply requests");
    };
    assert_eq!(keep.spec.as_ref().unwrap().peers, [peer]);
    assert_eq!(clear.spec.as_ref().unwrap().peers, [marker]);
    app.wait("profile saved", |a, _| !a.profiles.saved().is_empty());
    assert!(!format!("{:?}", app.profiles.saved()).contains(marker));

    let other = "https://different.example.invalid/discover";
    let mut wrong = clean.clone();
    wrong.peers = vec![other.into()];
    let mut wrong = SecretFreeSpec::new(wrong);
    assert!(wrong.request_peer_credential_clear(other));
    assert!(!wrong.request_peer_credential_clear(peer));
    app.send(apply(wrong));
    app.wait_operation(2, "stale peer rejected", failed);
    assert_eq!(app.host.mutations().len(), 2);

    let mut duplicate = clean;
    duplicate.peers.push(peer.into());
    assert!(!SecretFreeSpec::new(duplicate).request_peer_credential_clear(peer));
    app.exit();
}

#[test]
fn removing_can_forget_the_profile_once_accepted() {
    let profiles = Arc::new(FakeProfileStore::new(vec![Profile {
        instance_id: InstanceId(id(1)),
        spec: NetworkSpec::default(),
        updated_at: jiff::Timestamp::UNIX_EPOCH,
    }]));
    let mut app = App::with(HostMode::Service, profiles);
    app.host.set_snapshot(snapshot(
        1,
        0,
        vec![view(1, Desired::Stopped, InstanceState::Stopped)],
    ));
    app.connect(HostMode::Service);
    assert_eq!(app.last.profiles.len(), 1);

    let remove = || UserCommand::Remove {
        instance: InstanceId(id(1)),
        forget_profile: true,
    };
    app.host
        .script(MutationReply::Reject(CallError::ElevationRequired));
    app.send(remove());
    app.wait_operation(0, "rejected", failed);
    assert_eq!(app.profiles.profiles().len(), 1);

    app.send(remove());
    app.wait_operation(1, "accepted", accepted);
    app.wait("profile gone", |app, s| {
        s.profiles.is_empty() && app.profiles.profiles().is_empty()
    });
    app.exit();
}

#[test]
fn profile_failures_are_visible_and_never_overwrite_the_library() {
    let profiles = Arc::new(FakeProfileStore::default());
    profiles.fail_load(ProfileError::Corrupt("bad file".into()));
    let mut app = App::with(HostMode::Service, profiles);
    app.send(UserCommand::SaveProfile {
        instance_id: InstanceId(id(1)),
        spec: SecretFreeSpec::new(NetworkSpec::default()),
    });
    app.wait("load error", |_, s| s.profile_error.is_some());
    app.exit();
    assert!(app.profiles.saved().is_empty());

    let mut app = App::start(HostMode::Service);
    app.profiles.fail_save(ProfileError::Io("disk full".into()));
    let save = |n| UserCommand::SaveProfile {
        instance_id: InstanceId(id(n)),
        spec: SecretFreeSpec::new(NetworkSpec::default()),
    };
    app.send(save(1));
    app.wait("save error", |_, s| {
        s.profile_error
            .as_ref()
            .is_some_and(|e| e.contains("disk full"))
    });
    app.send(save(2));
    app.wait("recovered", |_, s| s.profile_error.is_none());
    assert_eq!(app.profiles.profiles().len(), 2);
    app.exit();
}

#[test]
fn watched_pages_follow_capabilities_and_stop() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.host.set_query(
        QueryKind::Nodes,
        Ok(QueryResponse {
            epoch: 0,
            truncated: false,
            result: Some(query_response::Result::Nodes(NodeList {
                nodes: vec![Node {
                    peer_id: 7,
                    ..Node::default()
                }],
            })),
            at_unix_ms: 1,
        }),
    );
    app.host.set_query(
        QueryKind::Routes,
        Err(CallError::Rejected(ErrorDetail {
            code: ErrorCode::ManagementUnavailable as i32,
            ..ErrorDetail::default()
        })),
    );
    app.send(UserCommand::Watch(Some(InstanceId(id(1)))));
    let state = app.wait("pages", |_, s| {
        s.watched
            .as_ref()
            .is_some_and(|w| w.nodes.is_some() && !w.errors.is_empty())
    });
    let watched = state.watched.unwrap();
    assert_eq!(watched.nodes.unwrap()[0].peer_id, 7);
    assert_eq!(watched.errors[0].0, QueryKind::Routes);

    app.send(UserCommand::Watch(None));
    app.wait("unwatched", |_, s| s.watched.is_none());
    thread::sleep(Duration::from_millis(30));
    let queries = |app: &App| {
        app.host
            .calls()
            .iter()
            .filter(|c| matches!(c, HostCall::Query(..)))
            .count()
    };
    let before = queries(&app);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(queries(&app), before);
    app.exit();
}

#[test]
fn watching_a_removed_instance_stops_polling() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    app.send(UserCommand::Watch(Some(InstanceId(id(1)))));
    app.wait("watching", |app, s| {
        s.watched.is_some()
            && app
                .host
                .calls()
                .iter()
                .any(|c| matches!(c, HostCall::Query(..)))
    });
    app.host.emit(removed(1, 2));
    app.wait("dropped", |_, s| {
        s.watched.is_none() && s.instances.is_empty()
    });
    thread::sleep(Duration::from_millis(30));
    let calls = app.host.calls().len();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(app.host.calls().len(), calls);
    app.exit();
}

#[test]
fn probing_and_launch_failures() {
    let mut app = App::start(HostMode::Service);
    app.send(UserCommand::AutoConnect);
    app.wait("no host", |_, s| s.link == HostLink::NoHost);

    app.launcher.script_ensure(Err(LaunchError::NotInstalled));
    app.send(UserCommand::Connect(HostMode::Service));
    app.wait("not installed", |_, s| {
        matches!(&s.link, HostLink::LaunchFailed(f) if f.kind == LaunchFailureKind::NotInstalled)
    });
    assert!(app.factory.targets.lock().unwrap().is_empty());

    app.launcher
        .script_probe(Ok(Some(FakeHostLauncher::target(HostMode::Service))));
    app.send(UserCommand::AutoConnect);
    app.wait("connected", |_, s| s.link == HostLink::Connected);
    assert_eq!(
        app.launcher.calls(),
        [
            LauncherCall::Probe,
            LauncherCall::Ensure(HostMode::Service),
            LauncherCall::Probe
        ]
    );
    app.exit();
}

#[test]
fn a_vanished_user_host_is_started_again() {
    let mut app = App::connected(HostMode::User, &[]);
    let ensures = |app: &App| {
        app.launcher
            .calls()
            .iter()
            .filter(|c| **c == LauncherCall::Ensure(HostMode::User))
            .count()
    };
    assert_eq!(ensures(&app), 1);
    app.host.reconnecting(1);
    app.wait("first retry", |_, s| s.is_reconnecting());
    thread::sleep(Duration::from_millis(30));
    assert_eq!(ensures(&app), 1, "one blip does not relaunch");
    app.host.reconnecting(2);
    app.wait("relaunch", |app, _| ensures(app) == 2);
    // Same endpoint: the same client keeps reconnecting.
    assert_eq!(app.factory.targets.lock().unwrap().len(), 1);
    app.exit();

    let mut app = App::connected(HostMode::Service, &[]);
    app.host.reconnecting(9);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    thread::sleep(Duration::from_millis(30));
    assert_eq!(app.launcher.calls().len(), 1, "the service manager's job");
    app.exit();
}

#[test]
fn an_impostor_is_named_while_reconnecting() {
    let mut app = App::connected(HostMode::Service, &[]);
    app.host
        .set_down_reason(CallError::HostNotVerified("wrong image".into()));
    app.host.reconnecting(1);
    app.wait("flagged", |_, s| {
        s.unverified_host.as_deref() == Some("wrong image")
    });
    app.host.reconnected();
    app.wait("cleared", |_, s| s.unverified_host.is_none());
    app.exit();
}

#[test]
fn a_service_that_refuses_this_account_is_not_authorized_not_unverified() {
    let mut app = App::connected(HostMode::Service, &[]);
    app.host.set_down_reason(CallError::PermissionDenied {
        required: Role::Viewer,
    });
    app.host.reconnecting(1);
    let state = app.wait("refused", |_, s| {
        matches!(&s.link, HostLink::LaunchFailed(f)
            if f.kind == LaunchFailureKind::NotAuthorized && f.mode == Some(HostMode::Service))
    });
    assert!(state.unverified_host.is_none());
    let HostLink::LaunchFailed(failure) = &state.link else {
        unreachable!()
    };
    assert!(
        failure
            .guidance()
            .is_some_and(|g| g.contains("Access control"))
    );
    app.exit();

    // A user host that refuses the handshake is not the service's allow list.
    let mut app = App::connected(HostMode::User, &[]);
    app.host.set_down_reason(CallError::PermissionDenied {
        required: Role::Viewer,
    });
    app.host.reconnecting(1);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    thread::sleep(Duration::from_millis(30));
    let state = app.wait("still reconnecting", |_, s| s.is_reconnecting());
    assert!(!matches!(state.link, HostLink::LaunchFailed(_)));
    app.exit();
}

const ORDER: [ExitPhase; 4] = [
    ExitPhase::SettleInstances,
    ExitPhase::StopSubscriptions,
    ExitPhase::StopRuntime,
    ExitPhase::QuitUi,
];

fn releases(app: &App) -> Vec<LeaseRelease> {
    app.host
        .calls()
        .iter()
        .filter_map(|c| match c {
            HostCall::ReleaseLease(release) => Some(*release),
            _ => None,
        })
        .collect()
}

#[test]
fn exiting_a_user_host_session_releases_the_lease_in_order() {
    let mut app = App::connected(HostMode::User, &[RUNNING]);
    app.send(UserCommand::Watch(Some(InstanceId(id(1)))));
    let started = Instant::now();
    let report = app.exit();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(report.phases(), ORDER);
    assert_eq!(report.errors().count(), 0, "{report:?}");
    assert_eq!(releases(&app), [LeaseRelease::StopInstances]);
    assert_eq!(app.host.subscriber_count(), 0, "subscriptions stopped");
    // The runtime is gone: commands go nowhere and the state channel closed.
    assert!(app.bridge.commands.try_send(UserCommand::Refresh).is_err());
    while app.bridge.states.try_recv().is_ok() {}
    assert!(app.bridge.states.is_closed());
}

#[test]
fn exiting_a_service_session_only_disconnects() {
    let mut app = App::connected(HostMode::Service, &[RUNNING]);
    let report = app.exit();
    assert_eq!(report.phases(), ORDER);
    assert_eq!(report.errors().count(), 0, "{report:?}");
    assert_eq!(releases(&app), []);
    assert_eq!(app.host.mutations(), [], "instances keep running");
}

#[test]
fn a_host_that_never_answers_cannot_hold_the_exit() {
    let mut app = App::connected(HostMode::User, &[RUNNING]);
    app.host.hang_release();
    app.host.script(MutationReply::Hang);
    app.send(stop(1));
    app.wait("sending", |app, _| !app.host.mutations().is_empty());
    let started = Instant::now();
    let report = app.exit();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(report.phases(), ORDER);
    let errors: Vec<_> = report.errors().map(|(phase, _)| phase).collect();
    assert_eq!(errors, [ExitPhase::SettleInstances]);
}

#[test]
fn what_was_clicked_before_exit_is_still_done() {
    let mut app = App::connected(HostMode::User, &[RUNNING]);
    app.send(stop(1));
    app.send(UserCommand::SaveProfile {
        instance_id: InstanceId(id(1)),
        spec: SecretFreeSpec::new(NetworkSpec::default()),
    });
    let report = app.exit();
    assert_eq!(report.errors().count(), 0, "{report:?}");
    assert_eq!(app.host.committed_count(), 1);
    assert_eq!(app.profiles.profiles().len(), 1);
    // The stop was accepted before the lease went back.
    let calls = app.host.calls();
    let position = |wanted: fn(&HostCall) -> bool| calls.iter().position(wanted).unwrap();
    assert!(position(HostCall::is_mutation) < position(|c| matches!(c, HostCall::ReleaseLease(_))));
}

#[test]
fn exiting_an_elevated_session_releases_the_lease() {
    let mut app = App::connected(HostMode::ElevatedSession, &[RUNNING]);
    let report = app.exit();
    assert_eq!(report.phases(), ORDER);
    assert_eq!(report.errors().count(), 0, "{report:?}");
    assert_eq!(releases(&app), [LeaseRelease::StopInstances]);
}

/// doc#13 #sequence outcome 3: a lost session host is reported, never
/// restarted on its own (that would be an unrequested UAC prompt).
#[test]
fn a_vanished_session_host_is_reported_not_restarted() {
    let mut app = App::connected(HostMode::ElevatedSession, &[]);
    app.host.reconnecting(1);
    app.wait("first retry", |_, s| s.is_reconnecting());
    thread::sleep(Duration::from_millis(30));
    assert!(!app.last.session_host_exited, "one blip is not an exit");
    app.host.reconnecting(5);
    app.wait("exited", |_, s| s.session_host_exited);
    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        app.launcher.calls(),
        [LauncherCall::Ensure(HostMode::ElevatedSession)],
        "no second start"
    );
    // The host comes back (e.g. started by another Connect): cleared.
    app.host.reconnected();
    app.wait("cleared", |_, s| !s.session_host_exited);
    app.exit();
}

#[test]
fn session_refusals_and_elevation_required_read_as_actions() {
    let mut app = App::start(HostMode::ElevatedSession);
    for (error, kind) in [
        (
            LaunchError::ElevationDenied,
            LaunchFailureKind::ElevationDenied,
        ),
        (
            LaunchError::SessionRefused(etd_app::SessionRefusal::NotConforming),
            LaunchFailureKind::SessionDirectory,
        ),
        (
            LaunchError::SessionRefused(etd_app::SessionRefusal::OtherUsersLeftovers),
            LaunchFailureKind::OtherUsersLeftovers,
        ),
        (
            LaunchError::SessionRefused(etd_app::SessionRefusal::EndpointOccupied),
            LaunchFailureKind::EndpointOccupied,
        ),
        (
            LaunchError::SessionRefused(etd_app::SessionRefusal::ServiceInstalled),
            LaunchFailureKind::ServiceInstalled,
        ),
    ] {
        app.launcher.script_ensure(Err(error));
        app.send(UserCommand::Connect(HostMode::ElevatedSession));
        app.wait("refused", |_, s| {
            matches!(&s.link, HostLink::LaunchFailed(f) if f.kind == kind && f.guidance().is_some())
        });
    }
    app.exit();
    let failure = etd_app::Failure::Call(CallError::ElevationRequired);
    assert_eq!(
        failure.guidance(),
        Some(etd_app::ELEVATION_REQUIRED_GUIDANCE)
    );
    assert_eq!(etd_app::Failure::Call(lost()).guidance(), None);
}

async fn wait_state(app: &mut App, predicate: impl Fn(&StateStore) -> bool) -> StateStore {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if predicate(&app.last) {
                return app.last.clone();
            }
            app.last = app.bridge.states.recv().await.unwrap();
        }
    })
    .await
    .expect("state condition arrived")
}

async fn professional_app(role: Role) -> App {
    let mut app = App::start(HostMode::Service);
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = role;
    negotiated.capabilities.extend(
        [
            capability::ADMIN_CORES,
            capability::ADMIN_ALLOW_LIST,
            capability::ADMIN_PURGE,
        ]
        .map(str::to_owned),
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected
            && s.sync == SyncState::Synced
            && s.connection_generation.is_some()
    })
    .await;
    app
}

#[tokio::test]
async fn pro_logs_are_bounded_redacted_in_debug_and_cancel_on_selection() {
    use etd_app::pro::telemetry::{LOG_LIMIT, LogTarget};
    use etd_contract::LogLine;
    let mut app = professional_app(Role::Viewer).await;
    app.send(UserCommand::WatchLogs(Some(LogTarget::Host)));
    wait_state(&mut app, |s| {
        s.logs.as_ref().is_some_and(|l| l.target == LogTarget::Host)
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while app.host.log_subscriber_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for i in 0..=LOG_LIMIT {
        app.host.emit_log(LogLine {
            at_unix_ms: i as i64,
            text: "scripted diagnostic line".into(),
            ..Default::default()
        });
    }
    let state = wait_state(&mut app, |s| {
        s.logs
            .as_ref()
            .and_then(|l| l.lines.back())
            .is_some_and(|line| line.at_unix_ms == LOG_LIMIT as i64)
    })
    .await;
    assert!(!format!("{state:?}").contains("scripted diagnostic line"));
    assert_eq!(state.logs.as_ref().unwrap().lines.len(), LOG_LIMIT);
    assert_eq!(
        state
            .logs
            .as_ref()
            .unwrap()
            .lines
            .front()
            .unwrap()
            .at_unix_ms,
        1
    );
    let id = InstanceId(id(1));
    app.send(UserCommand::WatchLogs(Some(LogTarget::Instance(
        id.clone(),
    ))));
    wait_state(&mut app, |s| {
        s.logs
            .as_ref()
            .is_some_and(|l| l.target == LogTarget::Instance(id.clone()) && l.lines.is_empty())
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while app.host.log_subscriber_count() != 1
            || !app
                .host
                .calls()
                .iter()
                .any(|c| matches!(c, HostCall::Logs(r) if r.instance_id == id.0))
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    app.host.emit_log(LogLine {
        text: "old host line".into(),
        ..Default::default()
    });
    app.host.emit_log(LogLine {
        instance_id: id.0.clone(),
        text: "instance line".into(),
        ..Default::default()
    });
    let state = wait_state(&mut app, |s| {
        s.logs.as_ref().is_some_and(|l| !l.lines.is_empty())
    })
    .await;
    assert_eq!(state.logs.unwrap().lines[0].text, "instance line");
    app.send(UserCommand::WatchLogs(None));
    wait_state(&mut app, |s| s.logs.is_none()).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while app.host.log_subscriber_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    app.exit();
}

fn cleanup_app() -> App {
    use etd_contract::v1::{Candidate, Conflict, ReclaimReport};
    let mut app = App::start(HostMode::Service);
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Admin;
    negotiated
        .capabilities
        .extend([capability::RECLAIM, capability::RECLAIM_CANDIDATES].map(str::to_owned));
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    let mut initial = snapshot(17, 0, vec![]);
    initial.reclaim = Some(ReclaimReport {
        candidates: vec![Candidate {
            candidate_id: "item".into(),
            identity: "original".into(),
            ..Default::default()
        }],
        conflicts: vec![Conflict {
            conflict_id: "conflict".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    app.host.set_snapshot(initial);
    app.connect(HostMode::Service);
    app
}

fn cleanup_command(store: &StateStore) -> UserCommand {
    UserCommand::ResolveCandidates {
        guard: etd_app::pro::reclaim::ReclaimGuard::capture(store).unwrap(),
        decisions: vec![etd_contract::CandidateDecision {
            candidate_id: "item".into(),
            action: etd_contract::v1::CandidateAction::Delete as i32,
        }],
    }
}

fn change_report(app: &App) {
    let mut report = app.last.reclaim.clone();
    report.candidates[0].identity = "replacement".into();
    app.host
        .update_snapshot(|s| s.reclaim = Some(report.clone()));
    app.host
        .emit(etd_contract::v1::event::Payload::ReclaimReport(report));
}

#[test]
fn cleanup_refuses_a_report_changed_before_admission_and_refreshes() {
    let mut app = cleanup_app();
    let command = cleanup_command(&app.last);
    let revision = app.last.revision;
    change_report(&app);
    app.wait("updated report", |_, s| {
        s.reclaim.candidates[0].identity == "replacement"
    });
    assert_eq!(app.last.revision, revision);
    let snapshots = app.snapshots();
    app.send(command);
    app.wait_operation(0, "expired confirmation", |status| {
        *status == OperationStatus::ReportChanged
    });
    app.wait("fresh snapshot", |app, s| {
        app.snapshots() > snapshots && s.sync == SyncState::Synced
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn cleanup_refuses_a_report_changed_after_admission_before_dispatch() {
    let mut app = cleanup_app();
    // A pending call holds the dispatch slot; the report event can be applied
    // after admission without changing the confirmed host revision.
    app.host.script(MutationReply::Hang);
    app.send(UserCommand::RetryReclaim(InstanceId(id(1))));
    app.send(cleanup_command(&app.last));
    app.wait_operation(1, "decision admitted", |status| {
        *status == OperationStatus::Queued
    });
    change_report(&app);
    app.wait_operation(1, "expired before dispatch", |status| {
        *status == OperationStatus::ReportChanged
    });
    assert!(
        !app.host
            .mutations()
            .iter()
            .any(|c| matches!(c, HostCall::ResolveCandidates(_)))
    );
    app.exit();
}

#[test]
fn cleanup_refuses_a_new_revision_even_when_the_report_is_identical() {
    let mut app = cleanup_app();
    let command = cleanup_command(&app.last);
    let generation = app.last.reclaim_generation;
    let next = app.last.revision + 1;
    app.host.update_snapshot(|s| s.revision = next);
    app.send(UserCommand::Refresh);
    app.wait("new revision", |_, s| {
        s.revision == next && s.sync == SyncState::Synced
    });
    assert_eq!(app.last.reclaim_generation, generation);
    app.send(command);
    app.wait_operation(0, "expired revision", |status| {
        *status == OperationStatus::ReportChanged
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn cleanup_actor_refuses_deleting_a_conflict_even_with_a_current_guard() {
    let mut app = cleanup_app();
    let mut command = cleanup_command(&app.last);
    let UserCommand::ResolveCandidates { decisions, .. } = &mut command else {
        unreachable!()
    };
    decisions[0].candidate_id = "conflict".into();
    app.send(command);
    app.wait_operation(0, "invalid conflict decision", |status| {
        *status == OperationStatus::ReportChanged
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn cleanup_refuses_a_new_connection_at_the_same_revision_and_report() {
    let mut app = cleanup_app();
    let command = cleanup_command(&app.last);
    let original = app.last.clone();
    app.host.reconnecting(1);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    app.host.reconnected();
    app.wait("new handshake", |_, s| {
        s.link == HostLink::Connected
            && s.sync == SyncState::Synced
            && s.connection_generation != original.connection_generation
    });
    assert_eq!(original.revision, app.last.revision);
    assert_eq!(original.reclaim, app.last.reclaim);
    app.send(command);
    app.wait_operation(0, "expired connection", |status| {
        *status == OperationStatus::ReportChanged
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn cleanup_uses_the_confirmed_revision_and_only_looks_up_a_lost_reply() {
    let mut app = cleanup_app();
    let revision = app.last.revision;
    app.host.script(MutationReply::Reject(lost()));
    app.send(cleanup_command(&app.last));
    let s = app.wait_operation(0, "unknown outcome", |status| {
        matches!(status, OperationStatus::Unconfirmed(_))
    });
    let id = &s.operations[0].request_id;
    let receipt_calls = |app: &App| {
        app.host
            .calls()
            .iter()
            .filter(|c| matches!(c, HostCall::Receipt(r) if r == id))
            .count()
    };
    let previous = receipt_calls(&app);
    app.send(UserCommand::RetryOperation(id.clone()));
    app.wait("receipt lookup only", |app, _| {
        receipt_calls(app) > previous
    });
    let mutations = app.host.mutations();
    assert!(
        matches!(mutations.as_slice(), [HostCall::ResolveCandidates(r)] if r.header.as_ref().unwrap().expected_revision == revision)
    );
    app.exit();
}

#[tokio::test]
async fn pro_admin_loads_and_mutates_using_receipts_and_confirmed_revision() {
    use etd_app::pro::{telemetry::LoadState, vm::AdminGuard};
    use etd_contract::v1::{CoreEntry, CoreSupport, ListCoresResponse};
    let mut app = professional_app(Role::Admin).await;
    app.host.set_cores(ListCoresResponse {
        cores: vec![CoreEntry {
            version: "test-version".into(),
            support: CoreSupport::Profiled as i32,
            ..Default::default()
        }],
        ..Default::default()
    });
    app.send(UserCommand::LoadCores);
    app.send(UserCommand::LoadAllowList);
    let loaded = wait_state(&mut app, |s| {
        matches!(&s.cores, LoadState::Loaded(_)) && matches!(&s.allow_list, LoadState::Loaded(_))
    })
    .await;
    let guard = AdminGuard::capture(&loaded).unwrap();
    app.host.script(MutationReply::LoseReply(lost()));
    app.send(UserCommand::SelectCore {
        version: "test-version".into(),
        guard: guard.clone(),
    });
    let after = wait_state(&mut app, |s| s.operations.first().is_some_and(|op| accepted(&op.status))
        && matches!(&s.cores, LoadState::Loaded(cores) if cores.default_version == "test-version")
        && s.sync == SyncState::Synced && s.default_core_version == "test-version").await;
    assert_eq!(app.host.committed_count(), 1);
    app.send(UserCommand::PurgeAllData {
        confirmation: guard.confirm_purge(),
    });
    let stale = wait_state(&mut app, |s| {
        s.operations.get(1).is_some_and(|op| failed(&op.status))
    })
    .await;
    assert!(
        matches!(&stale.operations[1].status, OperationStatus::Failed(failure) if failure.code() == Some(ErrorCode::RevisionConflict))
    );
    assert_eq!(app.host.mutations().len(), 1);
    // The old allow list cannot be used against the newly observed revision.
    let guard = AdminGuard::capture(&after).unwrap();
    app.send(UserCommand::SetAllowList {
        entries: Vec::new(),
        guard: guard.clone(),
    });
    wait_state(&mut app, |s| {
        s.operations.get(2).is_some_and(|op| {
            matches!(
                op.status,
                OperationStatus::Failed(Failure::Local(LocalFailure::AllowListChanged))
            )
        })
    })
    .await;
    app.send(UserCommand::LoadAllowList);
    let refreshed = wait_state(
        &mut app,
        |s| matches!(&s.allow_list, LoadState::Loaded(list) if list.revision == s.revision),
    )
    .await;
    let guard = AdminGuard::capture(&refreshed).unwrap();
    app.send(UserCommand::SetAllowList {
        entries: Vec::new(),
        guard,
    });
    let confirmed = wait_state(&mut app, |s| {
        s.operations.get(3).is_some_and(|op| accepted(&op.status))
            && matches!(&s.allow_list, LoadState::Loaded(list) if list.revision == s.revision)
    })
    .await;
    let guard = AdminGuard::capture(&confirmed).unwrap();
    app.send(UserCommand::PurgeAllData {
        confirmation: guard.confirm_purge(),
    });
    wait_state(&mut app, |s| {
        s.operations.get(4).is_some_and(|op| accepted(&op.status))
    })
    .await;
    let calls = app.host.mutations();
    assert_eq!(calls.len(), 3);
    assert!(matches!(calls.last(), Some(HostCall::PurgeAllData(request)) if request.confirm));
    app.exit();
}

#[tokio::test]
async fn pro_purge_confirmation_is_refused_after_reconnect_even_at_same_revision() {
    use etd_app::pro::vm::AdminGuard;
    let mut app = professional_app(Role::Admin).await;
    let generation = app.last.connection_generation;
    let confirmation = AdminGuard::capture(&app.last).unwrap().confirm_purge();
    app.host.reconnecting(1);
    wait_state(&mut app, |s| s.is_reconnecting()).await;
    app.host.reconnected();
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.connection_generation != generation
    })
    .await;
    app.send(UserCommand::PurgeAllData { confirmation });
    let stale = wait_state(&mut app, |s| {
        s.operations.first().is_some_and(|op| failed(&op.status))
    })
    .await;
    assert!(matches!(
        &stale.operations[0].status,
        OperationStatus::Failed(etd_app::Failure::Call(CallError::SessionChanged))
    ));
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[tokio::test]
async fn pro_queued_purge_cannot_inherit_the_revision_from_an_earlier_mutation() {
    use etd_app::pro::vm::AdminGuard;
    let mut app = professional_app(Role::Admin).await;
    let guard = AdminGuard::capture(&app.last).unwrap();
    // The earlier mutation commits but loses its reply, so the purge command
    // can enter the queue while the original confirmed revision is current.
    app.host.script(MutationReply::LoseReply(lost()));
    app.send(UserCommand::SelectCore {
        version: "test-version".into(),
        guard: guard.clone(),
    });
    app.send(UserCommand::PurgeAllData {
        confirmation: guard.confirm_purge(),
    });
    wait_state(&mut app, |s| {
        s.operations.first().is_some_and(|op| accepted(&op.status))
            && s.operations.get(1).is_some_and(|op| failed(&op.status))
    })
    .await;
    assert!(matches!(
        app.host.mutations().as_slice(),
        [HostCall::SelectCore(_)]
    ));
    app.exit();
}

#[tokio::test]
async fn pro_ambiguous_admin_mutation_does_not_resend_after_reconnect() {
    use etd_app::pro::vm::AdminGuard;
    let mut app = professional_app(Role::Admin).await;
    let guard = AdminGuard::capture(&app.last).unwrap();
    let generation = app.last.connection_generation;
    app.host.script(MutationReply::Hang);
    app.send(UserCommand::SelectCore {
        version: "test-version".into(),
        guard,
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while app.host.mutations().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    app.host.reconnecting(1);
    wait_state(&mut app, |s| s.is_reconnecting()).await;
    app.host.reconnected();
    let state = wait_state(&mut app, |s| {
        s.connection_generation != generation
            && matches!(
                s.operations.first().map(|op| &op.status),
                Some(OperationStatus::Unconfirmed(_))
            )
    })
    .await;
    assert_eq!(app.host.mutations().len(), 1);
    assert_eq!(app.host.committed_count(), 0);
    // A retry gesture cannot revive the stale confirmation either.
    app.send(UserCommand::RetryOperation(
        state.operations[0].request_id.clone(),
    ));
    wait_state(&mut app, |s| {
        matches!(
            &s.operations[0].status,
            OperationStatus::Unconfirmed(etd_app::Failure::Call(CallError::SessionChanged))
        )
    })
    .await;
    assert_eq!(app.host.mutations().len(), 1);
    app.exit();
}

#[test]
fn extended_secret_choices_are_wire_only_and_capability_gated() {
    use etd_app::{ExtendedSecretInputs, pro::telemetry::LoadState};
    use etd_contract::{
        HostPhase, Negotiated,
        v1::{
            CoreEntry, CoreSupport, ListCoresResponse, OwnKeys, SecureMode, secure_mode::KeySource,
        },
    };
    let mut app = App::start(HostMode::Service);
    let caps = [
        capability::INSTANCES,
        capability::ADMIN_CORES,
        capability::CONFIG_SECURE_MODE,
    ];
    app.host
        .set_connection(ConnectionState::Connected(Box::new(Negotiated {
            major: etd_contract::VERSION_MAJOR,
            minor: etd_contract::VERSION_MINOR,
            capabilities: caps.map(str::to_owned).to_vec(),
            role: Role::Admin,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: "fake".into(),
            stream_id: "fake-stream-1".into(),
        })));
    app.host
        .update_snapshot(|snapshot| snapshot.default_core_version = "fake-profile".into());
    app.host.set_cores(ListCoresResponse {
        default_version: "fake-profile".into(),
        cores: vec![CoreEntry {
            version: "fake-profile".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: vec![capability::CONFIG_SECURE_MODE.into()],
            ..Default::default()
        }],
    });
    app.connect(HostMode::Service);
    app.send(UserCommand::LoadCores);
    app.wait("core inventory", |_, s| {
        matches!(s.cores, LoadState::Loaded(_))
    });
    let material = etd_app::new_instance_id().0;
    let mut draft = ApplyDraft::create(
        NetworkSpec {
            network_name: "mesh".into(),
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys::default())),
            }),
            ..Default::default()
        },
        SecretInput::Clear,
    );
    draft.extended_secrets = ExtendedSecretInputs {
        private_key: Some(SecretInput::Set(Secret::new(material.clone()))),
        public_key: Some(SecretInput::Clear),
        ..Default::default()
    };
    app.send(UserCommand::Apply(Box::new(draft.clone())));
    app.wait_operation(0, "undeclared gate", failed);
    assert!(app.host.mutations().is_empty());
    assert!(
        draft
            .spec
            .declare_understood_capabilities(&[capability::CONFIG_SECURE_MODE])
    );
    assert!(etd_contract::configuration_secrets(draft.spec.get()).is_empty());
    assert!(!format!("{draft:?}").contains(&material));
    app.send(UserCommand::Apply(Box::new(draft)));
    app.wait_operation(1, "accepted", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("expected one Apply");
    };
    let Some(KeySource::OwnKeys(keys)) = request
        .spec
        .as_ref()
        .unwrap()
        .secure_mode
        .as_ref()
        .unwrap()
        .key_source
        .as_ref()
    else {
        panic!("expected own keys");
    };
    assert_eq!(keys.private_key.as_deref(), Some(material.as_str()));
    assert_eq!(keys.public_key.as_deref(), Some(""));
    app.wait("profile saved", |app, _| !app.profiles.saved().is_empty());
    assert!(
        app.profiles
            .profiles()
            .iter()
            .all(|p| etd_contract::configuration_secrets(&p.spec).is_empty())
    );
    assert!(!format!("{:?}", app.profiles.profiles()).contains(&material));
    app.exit();
}

#[test]
fn batch_b_apply_requires_exact_proof_and_declares_acl_secret_only_on_wire() {
    use etd_app::{AclSecretInput, pro::telemetry::LoadState};
    use etd_contract::{
        HostPhase, Negotiated,
        v1::{
            AclDeclaration, AclPolicy, CoreEntry, CoreSupport, DnsSpec, ListCoresResponse,
            PortalSpec,
        },
    };
    let mut app = App::start(HostMode::Service);
    let caps = [
        capability::INSTANCES,
        capability::ADMIN_CORES,
        capability::CONFIG_ACL,
        capability::CONFIG_VPN_PORTAL,
        capability::CONFIG_DNS,
        capability::CONFIG_STUN_SERVERS,
    ];
    app.host
        .set_connection(ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 2,
            capabilities: caps.map(str::to_owned).to_vec(),
            role: Role::Admin,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: "fake".into(),
            stream_id: "fake-stream-1".into(),
        })));
    app.host
        .update_snapshot(|snapshot| snapshot.default_core_version = "fake-profile".into());
    app.host.set_cores(ListCoresResponse {
        default_version: "fake-profile".into(),
        cores: vec![CoreEntry {
            version: "fake-profile".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: caps[2..].iter().map(|cap| (*cap).to_owned()).collect(),
            ..Default::default()
        }],
    });
    app.connect(HostMode::Service);
    let synthetic = etd_app::new_instance_id().0;
    let mut draft = ApplyDraft::create(
        NetworkSpec {
            network_name: "mesh".into(),
            acl: Some(AclPolicy {
                declares: vec![AclDeclaration {
                    name: "group".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            vpn_portal: Some(PortalSpec {
                key_generation: 7,
                ..Default::default()
            }),
            dns: Some(DnsSpec::default()),
            stun_servers: Some(StringList::default()),
            ..Default::default()
        },
        SecretInput::Clear,
    );
    draft.extended_secrets.acl.insert(
        "group".into(),
        AclSecretInput::Set(Secret::new(synthetic.clone())),
    );
    let understood = [
        capability::CONFIG_ACL,
        capability::CONFIG_VPN_PORTAL,
        capability::CONFIG_DNS,
        capability::CONFIG_STUN_SERVERS,
    ];
    assert!(draft.spec.declare_understood_capabilities(&understood));
    assert_eq!(
        draft.spec.get().vpn_portal.as_ref().unwrap().key_generation,
        0
    );
    app.send(UserCommand::Apply(Box::new(draft.clone())));
    app.wait_operation(0, "no exact inventory", |status| {
        *status == OperationStatus::ConfigRejected(etd_app::ConfigRejection::CatalogUnavailable)
    });
    assert!(app.host.mutations().is_empty());
    app.send(UserCommand::LoadCores);
    app.wait("core inventory", |_, s| {
        matches!(s.cores, LoadState::Loaded(_))
    });
    assert!(etd_contract::configuration_secrets(draft.spec.get()).is_empty());
    assert!(!format!("{draft:?}").contains(&synthetic));
    let mut missing_secret = draft.clone();
    missing_secret.extended_secrets.acl.clear();
    app.send(UserCommand::Apply(Box::new(missing_secret)));
    app.wait_operation(1, "ACL group 1 needs a secret", |status| {
        *status
            == OperationStatus::ConfigRejected(etd_app::ConfigRejection::AclSecretRequired {
                group: 1,
            })
    });
    app.send(UserCommand::Apply(Box::new(draft)));
    app.wait_operation(2, "accepted", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("one Apply");
    };
    let wire = request.spec.as_ref().unwrap();
    assert_eq!(
        wire.acl.as_ref().unwrap().declares[0].secret.as_deref(),
        Some(synthetic.as_str())
    );
    assert_eq!(wire.vpn_portal.as_ref().unwrap().key_generation, 0);
    assert!(wire.dns.is_some() && wire.stun_servers.is_some());
    app.wait("profile saved", |app, _| !app.profiles.saved().is_empty());
    assert!(
        app.profiles
            .profiles()
            .iter()
            .all(|p| etd_contract::configuration_secrets(&p.spec).is_empty())
    );
    assert!(!format!("{:?}", app.profiles.profiles()).contains(&synthetic));
    app.exit();
}

#[test]
fn simple_join_loads_batch_b_inventory_and_preserves_metadata_without_acl_secret() {
    use etd_contract::{
        HostPhase, Negotiated,
        v1::{
            AclDeclaration, AclPolicy, CoreEntry, CoreSupport, DnsSpec, ListCoresResponse,
            PortalSpec,
        },
    };
    let mut app = App::start(HostMode::Service);
    let caps = [
        capability::INSTANCES,
        capability::ADMIN_CORES,
        capability::CONFIG_ACL,
        capability::CONFIG_DNS,
        capability::CONFIG_VPN_PORTAL,
    ];
    app.host
        .set_connection(ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 2,
            capabilities: caps.map(str::to_owned).to_vec(),
            role: Role::Control,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: "fake".into(),
            stream_id: "fake-stream-1".into(),
        })));
    let mut existing = view(1, Desired::Stopped, InstanceState::Stopped);
    let spec = existing.desired.as_mut().unwrap().spec.as_mut().unwrap();
    let form = SimpleView::from_spec(spec);
    spec.acl = Some(AclPolicy {
        declares: vec![AclDeclaration {
            name: "group".into(),
            secret_set: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    spec.vpn_portal = Some(PortalSpec {
        key_generation: 5,
        ..Default::default()
    });
    spec.dns = Some(DnsSpec::default());
    let mut snap = snapshot(1, 0, vec![existing]);
    snap.default_core_version = "fake-profile".into();
    app.host.set_snapshot(snap);
    app.host.set_cores(ListCoresResponse {
        default_version: "fake-profile".into(),
        cores: vec![CoreEntry {
            version: "fake-profile".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: caps[2..].iter().map(|cap| (*cap).to_owned()).collect(),
            ..Default::default()
        }],
    });
    app.connect(HostMode::Service);
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(1)),
        view: form.clone(),
        password: None,
    });
    app.wait_operation(0, "batch B preserved", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("one Apply");
    };
    let wire = request.spec.as_ref().unwrap();
    assert_eq!(wire.acl.as_ref().unwrap().declares[0].secret, None);
    assert_eq!(wire.vpn_portal.as_ref().unwrap().key_generation, 0);
    assert!(wire.dns.is_some());
    for cap in caps[2..].iter() {
        assert!(
            request
                .understood_config_capabilities
                .iter()
                .any(|name| name == cap)
        );
    }
    app.exit();
}

fn batch_b_acl_app(proven: bool) -> (App, NetworkSpec) {
    use etd_contract::{
        HostPhase, Negotiated,
        v1::{AclDeclaration, AclPolicy, CoreEntry, CoreSupport, ListCoresResponse},
    };
    let mut app = App::with_config(
        HostMode::Service,
        Arc::new(FakeProfileStore::default()),
        BridgeConfig {
            call_timeout: Duration::from_secs(10),
            ..config()
        },
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 2,
            capabilities: [
                capability::INSTANCES,
                capability::ADMIN_CORES,
                capability::CONFIG_ACL,
            ]
            .map(str::to_owned)
            .to_vec(),
            role: Role::Admin,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: "fake".into(),
            stream_id: "fake-stream-1".into(),
        })));
    let mut first = view(1, Desired::Stopped, InstanceState::Stopped);
    let spec = first.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.acl = Some(AclPolicy {
        declares: vec![AclDeclaration {
            name: "group".into(),
            secret_set: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    let spec = spec.clone();
    let mut snap = snapshot(
        1,
        0,
        vec![first, view(2, Desired::Stopped, InstanceState::Stopped)],
    );
    snap.default_core_version = "fixture".into();
    app.host.set_snapshot(snap);
    app.host.set_cores(ListCoresResponse {
        default_version: "fixture".into(),
        cores: vec![CoreEntry {
            version: "fixture".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: if proven {
                vec![capability::CONFIG_ACL.into()]
            } else {
                Vec::new()
            },
            ..Default::default()
        }],
    });
    app.connect(HostMode::Service);
    (app, spec)
}

#[test]
fn batch_b_acl_can_be_cleared_without_kernel_proof_but_requires_marker() {
    use etd_app::{ConfigRejection, pro::telemetry::LoadState};
    let (mut app, mut spec) = batch_b_acl_app(false);
    app.send(UserCommand::LoadCores);
    app.wait("inventory", |_, s| matches!(s.cores, LoadState::Loaded(_)));
    let mut retained = ApplyDraft::create(spec.clone(), SecretInput::Keep);
    retained.instance_id = InstanceId(id(1));
    retained
        .spec
        .declare_understood_capabilities(&[capability::CONFIG_ACL]);
    app.send(UserCommand::Apply(Box::new(retained)));
    app.wait_operation(0, "unsupported retained ACL", |status| {
        *status
            == OperationStatus::ConfigRejected(ConfigRejection::UnsupportedRow(
                capability::CONFIG_ACL.into(),
            ))
    });
    spec.acl = None;
    let mut clear = ApplyDraft::create(spec, SecretInput::Keep);
    clear.instance_id = InstanceId(id(1));
    app.send(UserCommand::Apply(Box::new(clear.clone())));
    app.wait_operation(1, "missing clear marker", |status| {
        *status
            == OperationStatus::ConfigRejected(ConfigRejection::UnsupportedRow(
                capability::CONFIG_ACL.into(),
            ))
    });
    assert!(app.host.mutations().is_empty());
    clear
        .spec
        .declare_understood_capabilities(&[capability::CONFIG_ACL]);
    app.send(UserCommand::Apply(Box::new(clear)));
    app.wait_operation(2, "clear unsupported ACL", accepted);
    let calls = app.host.mutations();
    let [HostCall::Apply(request)] = calls.as_slice() else {
        panic!("one explicit clear")
    };
    assert!(request.spec.as_ref().unwrap().acl.is_none());
    assert_eq!(
        request.understood_config_capabilities,
        [capability::CONFIG_ACL]
    );
    app.exit();
}

#[test]
fn explicit_console_level_clear_requires_1_2_and_a_marker_but_no_current_proof() {
    let row = capability::CONFIG_CONSOLE_LOG_LEVEL;
    for minor in [1, 2] {
        let mut app = App::start(HostMode::Service);
        let mut welcome = app.host.negotiated().unwrap();
        welcome.minor = minor;
        welcome.capabilities.retain(|cap| cap != row);
        app.host
            .set_connection(ConnectionState::Connected(Box::new(welcome)));
        let mut room = view(1, Desired::Stopped, InstanceState::Stopped);
        let saved = room.desired.as_mut().unwrap().spec.as_mut().unwrap();
        saved.console_log_level = Some(etd_contract::v1::KernelLogLevel::Debug as i32);
        let mut spec = saved.clone();
        app.host.set_snapshot(snapshot(1, 0, vec![room]));
        app.connect(HostMode::Service);
        spec.console_log_level = None;
        let mut clear = ApplyDraft::create(spec, SecretInput::Keep);
        clear.instance_id = InstanceId(id(1));
        let rejected = |status: &OperationStatus| {
            *status
                == OperationStatus::ConfigRejected(etd_app::ConfigRejection::UnsupportedRow(
                    row.into(),
                ))
        };
        app.send(UserCommand::Apply(Box::new(clear.clone())));
        app.wait_operation(0, "unmarked console level clear", rejected);
        assert!(clear.spec.declare_understood_capabilities(&[row]));
        app.send(UserCommand::Apply(Box::new(clear)));
        if minor == 2 {
            app.wait_operation(1, "explicit console level clear", accepted);
            let calls = app.host.mutations();
            let [HostCall::Apply(request)] = calls.as_slice() else {
                panic!("one clear")
            };
            assert_eq!(request.understood_config_capabilities, [row]);
            assert!(request.spec.as_ref().unwrap().console_log_level.is_none());
        } else {
            app.wait_operation(1, "legacy host cannot interpret clear", rejected);
            assert!(app.host.mutations().is_empty());
        }
        app.exit();
    }
}

#[test]
fn simple_batch_b_password_change_requires_explicit_acl_secret() {
    let (mut app, spec) = batch_b_acl_app(true);
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(1)),
        view: SimpleView::from_spec(&spec),
        password: Some(Secret::new(etd_app::new_instance_id().0)),
    });
    app.wait_operation(0, "new ACL secret required", |status| {
        *status
            == OperationStatus::ConfigRejected(etd_app::ConfigRejection::AclSecretRequired {
                group: 1,
            })
    });
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn batch_b_catalog_wait_blocks_only_same_instance_jobs() {
    use etd_app::pro::telemetry::LoadState;
    let (mut app, spec) = batch_b_acl_app(true);
    let resume = app.host.pause_cores();
    app.send(UserCommand::ConnectSimple {
        host: HostMode::Service,
        instance: InstanceId(id(1)),
        view: SimpleView::from_spec(&spec),
        password: None,
    });
    app.wait("only the simple edit waits", |_, s| {
        matches!(s.cores, LoadState::Loading)
            && s.operations
                .first()
                .is_some_and(|op| op.status == OperationStatus::Queued)
    });
    app.send(UserCommand::SetDesired {
        instance: InstanceId(id(1)),
        desired: Desired::Stopped,
    });
    app.send(UserCommand::SetDesired {
        instance: InstanceId(id(2)),
        desired: Desired::Running,
    });
    let state = app.wait_operation(2, "unrelated start dispatched", accepted);
    assert_eq!(state.operations[0].status, OperationStatus::Queued);
    assert_eq!(state.operations[1].status, OperationStatus::Queued);
    let calls = app.host.mutations();
    assert!(matches!(calls.as_slice(), [HostCall::SetDesired(req)] if req.instance_id == id(2)));
    resume.send(()).unwrap();
    app.wait_operation(1, "same-instance stop follows apply", accepted);
    let calls = app.host.mutations();
    assert!(
        matches!(calls.as_slice(), [HostCall::SetDesired(_), HostCall::Apply(req), HostCall::SetDesired(stop)] if req.instance_id == id(1) && stop.instance_id == id(1))
    );
    app.exit();
}

fn portal_fake_app(wanted: Desired, running: bool) -> (App, StateStore) {
    use etd_contract::{
        HostPhase, Negotiated,
        v1::{
            CoreEntry, CoreSupport, ListCoresResponse, ManagementAccess, PortalDevice, PortalSpec,
        },
    };
    let mut app = App::start(HostMode::Service);
    let caps = [
        capability::INSTANCES,
        capability::ADMIN_CORES,
        capability::CONFIG_VPN_PORTAL,
        capability::PORTAL_CLAIM_CLIENT,
        capability::PORTAL_REGENERATE_KEY,
    ];
    app.host
        .set_connection(ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 2,
            capabilities: caps.map(str::to_owned).to_vec(),
            role: Role::Admin,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            host_build: "fake".into(),
            stream_id: "fake-stream-1".into(),
        })));
    let mut instance = view(
        1,
        wanted,
        if running {
            InstanceState::ReadyFull
        } else {
            InstanceState::Stopped
        },
    );
    let status = instance.status.as_mut().unwrap();
    status.epoch = 7;
    status.core_version = "portal-profile".into();
    status.management = ManagementAccess::Available as i32;
    instance
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .vpn_portal = Some(PortalSpec {
        enabled: true,
        key_generation: 2,
        devices: vec![PortalDevice {
            name: "device".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut snap = snapshot(1, 0, vec![instance]);
    let default_version = if running {
        "other-profile"
    } else {
        "portal-profile"
    };
    snap.default_core_version = default_version.into();
    app.host.set_snapshot(snap);
    app.host.set_cores(ListCoresResponse {
        default_version: default_version.into(),
        cores: vec![
            CoreEntry {
                version: "portal-profile".into(),
                support: CoreSupport::Profiled as i32,
                config_capabilities: vec![capability::CONFIG_VPN_PORTAL.into()],
                operation_capabilities: vec![
                    capability::PORTAL_CLAIM_CLIENT.into(),
                    capability::PORTAL_REGENERATE_KEY.into(),
                ],
                ..Default::default()
            },
            CoreEntry {
                version: "other-profile".into(),
                support: CoreSupport::Profiled as i32,
                ..Default::default()
            },
        ],
    });
    app.connect(HostMode::Service);
    app.send(UserCommand::LoadCores);
    let state = app.wait("portal core inventory", |_, s| {
        matches!(s.cores, etd_app::pro::telemetry::LoadState::Loaded(_))
    });
    (app, state)
}

#[test]
fn device_claim_guard_uses_running_profile_and_rejects_stale_connection_and_closed_delivery() {
    use etd_app::pro::portal::{PortalClaimDelivery, PortalClaimGuard};
    let (mut app, state) = portal_fake_app(Desired::Running, true);
    let instance = InstanceId(id(1));
    let guard = PortalClaimGuard::capture(&state, &instance, "device")
        .expect("running core, not default core");
    assert!(etd_app::pro::portal::page_available(&state, &instance));
    let mut refreshing = state.clone();
    refreshing.sync = SyncState::Stale;
    assert!(!etd_app::pro::portal::page_available(
        &refreshing,
        &instance
    ));
    assert!(etd_app::pro::portal::page_retained(&refreshing, &instance));
    assert!(etd_app::pro::portal::claim_display_retained(
        &refreshing,
        &instance,
        "device"
    ));
    assert!(PortalClaimGuard::capture(&refreshing, &instance, "device").is_none());
    refreshing.negotiated.as_mut().unwrap().role = Role::Viewer;
    assert!(!etd_app::pro::portal::claim_display_retained(
        &refreshing,
        &instance,
        "device"
    ));
    let mut wrong = state.clone();
    wrong
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .core_version = "other-profile".into();
    assert!(PortalClaimGuard::capture(&wrong, &instance, "device").is_none());
    assert!(!etd_app::pro::portal::page_available(&wrong, &instance));
    wrong = state.clone();
    wrong.negotiated.as_mut().unwrap().host_mode = HostMode::User;
    assert!(PortalClaimGuard::capture(&wrong, &instance, "device").is_none());
    wrong = state.clone();
    wrong.negotiated.as_mut().unwrap().minor = 1;
    assert!(PortalClaimGuard::capture(&wrong, &instance, "device").is_none());
    wrong = state.clone();
    wrong.negotiated.as_mut().unwrap().role = Role::Control;
    assert!(PortalClaimGuard::capture(&wrong, &instance, "device").is_none());

    let (delivery, receiver) = PortalClaimDelivery::channel();
    drop(receiver);
    app.send(UserCommand::ClaimPortalClient {
        guard: guard.clone(),
        delivery,
    });
    app.wait_operation(0, "closed receiver", failed);
    assert!(app.host.mutations().is_empty());
    let old_generation = state.connection_generation;
    app.host.reconnecting(1);
    app.wait("reconnecting", |_, s| s.is_reconnecting());
    app.host.reconnected();
    app.wait("new connection", |_, s| {
        s.connection_generation != old_generation
            && s.link == HostLink::Connected
            && s.sync == SyncState::Synced
    });
    let (delivery, mut receiver) = PortalClaimDelivery::channel();
    app.send(UserCommand::ClaimPortalClient { guard, delivery });
    app.wait_operation(1, "stale guard", failed);
    assert!(matches!(
        receiver.try_recv().unwrap(),
        Err(CallError::SessionChanged)
    ));
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[test]
fn removed_device_claim_delivers_the_safe_reason_without_host_text() {
    use etd_app::pro::portal::{PortalClaimDelivery, PortalClaimGuard};
    let (mut app, state) = portal_fake_app(Desired::Running, true);
    let guard = PortalClaimGuard::capture(&state, &InstanceId(id(1)), "device").unwrap();
    let (delivery, mut receiver) = PortalClaimDelivery::channel();
    app.host
        .script(MutationReply::Reject(CallError::Rejected(ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            features: vec!["portal_device=unknown".into()],
            message: "opaque detail".into(),
            ..Default::default()
        })));
    app.send(UserCommand::ClaimPortalClient { guard, delivery });
    let state = app.wait_operation(0, "device removed", failed);
    let Err(CallError::Rejected(detail)) = receiver.try_recv().unwrap() else {
        panic!("typed claim refusal")
    };
    assert!(etd_client::grpc::is_unknown_portal_device(&detail));
    assert_ne!(detail.message, "opaque detail");
    assert!(!format!("{state:?}").contains("opaque detail"));
    app.exit();
}

#[test]
fn device_claim_never_replays_unconfirmed_and_opaque_fake_errors_do_not_escape() {
    use etd_app::pro::portal::{PortalClaimDelivery, PortalClaimGuard};
    let (mut app, state) = portal_fake_app(Desired::Running, true);
    let instance = InstanceId(id(1));
    let marker = etd_app::new_instance_id().0;
    let guard = PortalClaimGuard::capture(&state, &instance, "device").unwrap();
    let (delivery, mut receiver) = PortalClaimDelivery::channel();
    app.host
        .script(MutationReply::Reject(CallError::Rejected(ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            message: marker.clone(),
            features: vec![marker.clone()],
            instance_id: marker.clone(),
            ..Default::default()
        })));
    app.send(UserCommand::ClaimPortalClient {
        guard: guard.clone(),
        delivery,
    });
    let failed_state = app.wait_operation(0, "rejected", failed);
    let error = receiver.try_recv().unwrap().unwrap_err();
    assert!(
        matches!(&error, CallError::Rejected(detail) if detail.code() == ErrorCode::FeatureRejected && detail.features.is_empty() && detail.instance_id.is_empty())
    );
    assert!(!format!("{error:?} {error} {failed_state:?}").contains(&marker));

    let (delivery, mut receiver) = PortalClaimDelivery::channel();
    app.host
        .script(MutationReply::Reject(CallError::Unavailable(
            marker.clone(),
        )));
    app.send(UserCommand::ClaimPortalClient { guard, delivery });
    let unconfirmed = app.wait_operation(1, "unconfirmed", |status| {
        matches!(status, OperationStatus::Unconfirmed(_))
    });
    assert!(!format!("{unconfirmed:?} {:?}", receiver.try_recv().unwrap()).contains(&marker));
    assert_eq!(app.host.mutations().len(), 2);
    let before = app
        .host
        .calls()
        .iter()
        .filter(|call| matches!(call, HostCall::Receipt(_)))
        .count();
    app.send(UserCommand::RetryOperation(
        unconfirmed.operations[1].request_id.clone(),
    ));
    app.wait("retry only reads", |app, _| {
        app.host
            .calls()
            .iter()
            .filter(|call| matches!(call, HostCall::Receipt(_)))
            .count()
            > before
    });
    assert_eq!(app.host.mutations().len(), 2);
    assert!(app.profiles.profiles().is_empty());
    app.exit();
}

#[test]
fn device_claim_post_commit_permission_denial_recovers_receipt_not_configuration() {
    use etd_app::pro::portal::{PortalClaimDelivery, PortalClaimGuard};
    let (mut app, state) = portal_fake_app(Desired::Running, true);
    let instance = InstanceId(id(1));
    app.host
        .set_portal_config(&instance.0, "device", b"public synthetic fixture".to_vec());
    let guard = PortalClaimGuard::capture(&state, &instance, "device").unwrap();
    let (delivery, mut receiver) = PortalClaimDelivery::channel();
    app.host
        .script(MutationReply::LoseReply(CallError::PermissionDenied {
            required: Role::Admin,
        }));
    app.send(UserCommand::ClaimPortalClient { guard, delivery });
    app.wait_operation(0, "claim receipt recovered", accepted);
    let result = receiver.try_recv().unwrap().unwrap();
    assert!(result.configuration.is_none());
    assert_eq!(app.host.mutations().len(), 1);
    assert!(
        app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::Receipt(_)))
    );
    app.exit();
}

#[test]
fn key_rotation_requires_stopped_clean_generation_and_recovers_only_metadata() {
    use etd_app::pro::portal::PortalRotationGuard;
    let (mut app, state) = portal_fake_app(Desired::Stopped, false);
    let instance = InstanceId(id(1));
    let guard = PortalRotationGuard::capture(&state, &instance).unwrap();
    let mut dirty = state.clone();
    dirty
        .instances
        .get_mut(&instance)
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .open_residues = 1;
    assert!(PortalRotationGuard::capture(&dirty, &instance).is_none());
    app.host
        .script(MutationReply::LoseReply(CallError::Unavailable(
            "lost".into(),
        )));
    app.send(UserCommand::RegeneratePortalServerKey { guard });
    app.wait_operation(0, "rotation receipt", accepted);
    let calls = app.host.mutations();
    let [HostCall::RegeneratePortalServerKey(request)] = calls.as_slice() else {
        panic!("one rotation");
    };
    assert_eq!(request.instance_id, instance.0);
    assert_eq!(request.expected_key_generation, 2);
    assert_eq!(
        request.header.as_ref().unwrap().expected_revision,
        state.revision
    );
    app.exit();
}

#[tokio::test]
async fn batch_c_diagnostics_use_role_running_core_epoch_and_preserve_partial_sources() {
    use etd_app::pro::diagnostics::{
        DiagnosticKind, DiagnosticPayload, DiagnosticState, DiagnosticUnavailable, DiagnosticWatch,
        diagnostic_available,
    };
    use etd_contract::v1::{
        AclHitList, ConnectionDetail, ConnectionList, CoreEntry, CoreSupport, EndpointQueryKind,
        ListCoresResponse, LocalNode, ManagementAccess, PortalStatusList, ProxySessionList,
        ProxySide, ProxySource, ProxyTransport,
    };
    use query_response::Result as Wire;

    fn script(host: &FakeHostClient, epoch: u64) {
        let reply = |result| {
            Ok(QueryResponse {
                result: Some(result),
                epoch,
                at_unix_ms: 40,
                ..Default::default()
            })
        };
        host.set_query(
            QueryKind::AclHits,
            reply(Wire::AclHits(AclHitList::default())),
        );
        host.set_query(
            QueryKind::PortalDevices,
            reply(Wire::PortalDevices(PortalStatusList::default())),
        );
        host.set_endpoint_query(
            EndpointQueryKind::LocalNode,
            None,
            reply(Wire::LocalNode(LocalNode {
                public_ips: vec!["192.0.2.1".into()],
                ..Default::default()
            })),
        );
        host.set_endpoint_query(
            EndpointQueryKind::Connections,
            Some(7),
            reply(Wire::Connections(ConnectionList {
                items: vec![ConnectionDetail {
                    peer_id: 7,
                    ..Default::default()
                }],
            })),
        );
        host.set_endpoint_query(
            EndpointQueryKind::ProxySessions,
            None,
            reply(Wire::ProxySessions(ProxySessionList {
                items: vec![],
                unavailable: vec![ProxySource {
                    transport: ProxyTransport::Quic as i32,
                    side: ProxySide::Server as i32,
                }],
            })),
        );
    }

    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut room = view(1, Desired::Running, InstanceState::ReadyFull);
    let status = room.status.as_mut().unwrap();
    status.epoch = 9;
    status.core_version = "running-proof".into();
    status.management = ManagementAccess::Available as i32;
    let mut status = status.clone();
    app.host.set_snapshot(snapshot(1, 0, vec![room]));
    let mut watch = DiagnosticWatch::new(instance.clone());
    watch.local_node = true;
    watch.connections = Some(7);
    watch.proxy_sessions = true;
    watch.acl_hits = true;
    watch.portal_devices = true;
    let caps: Vec<String> = watch
        .kinds()
        .map(|kind| kind.capability().to_owned())
        .collect();
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Viewer;
    negotiated.capabilities.extend(caps.clone());
    negotiated.capabilities.push(capability::ADMIN_CORES.into());
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated.clone())));
    let catalog = ListCoresResponse {
        // An unrelated default core must never authorize the running room.
        default_version: "not-running".into(),
        cores: vec![
            CoreEntry {
                version: "not-running".into(),
                support: CoreSupport::Profiled as i32,
                ..Default::default()
            },
            CoreEntry {
                version: status.core_version.clone(),
                support: CoreSupport::Profiled as i32,
                operation_capabilities: caps,
                ..Default::default()
            },
        ],
    };
    app.host
        .fail_cores(CallError::Transport("fixture inventory unavailable".into()));
    script(&app.host, 9);
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::WatchDiagnostics(Some(watch.clone())));
    wait_state(&mut app, |s| {
        diagnostic_available(s, &instance, DiagnosticKind::AclHits)
            == Err(DiagnosticUnavailable::CatalogFailed)
    })
    .await;
    assert!(!app.host.calls().iter().any(|call| matches!(
        call,
        HostCall::QueryAtEpoch(_) | HostCall::QueryEndpoints(_)
    )));
    app.host.set_query(
        QueryKind::AclHits,
        Err(CallError::Rejected(etd_contract::ErrorDetail {
            code: etd_contract::ErrorCode::InstanceBusy as i32,
            ..Default::default()
        })),
    );
    app.host.set_cores(catalog);
    app.send(UserCommand::LoadCores);
    let busy = wait_state(&mut app, |s| {
        s.diagnostics
            .as_ref()
            .and_then(|d| d.states.get(&DiagnosticKind::AclHits))
            .is_some_and(DiagnosticState::busy)
    })
    .await;
    let guard = etd_app::pro::diagnostics::DiagnosticGuard::capture(&busy, &watch).unwrap();
    script(&app.host, 9);
    app.send(UserCommand::RetryDiagnostics(
        Box::new(guard),
        DiagnosticKind::AclHits,
    ));
    let ready_viewer = |s: &StateStore| {
        s.diagnostics.as_ref().is_some_and(|d| {
            d.states.len() == 2
                && d.states
                    .values()
                    .all(|state| matches!(state, DiagnosticState::Ready(_)))
        })
    };
    let viewer = wait_state(&mut app, ready_viewer).await;
    let viewer_data = viewer.diagnostics.unwrap();
    assert_eq!(
        viewer_data.states.keys().copied().collect::<Vec<_>>(),
        [DiagnosticKind::AclHits, DiagnosticKind::PortalDevices]
    );
    assert!(
        !app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::QueryEndpoints(_)))
    );
    assert!(app.host.calls().iter().any(|call| matches!(call, HostCall::QueryAtEpoch(request) if request.expected_epoch == Some(9) && request.kind() == QueryKind::AclHits)));

    negotiated.role = Role::Control;
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated.clone())));
    // Role changes can make all five diagnostics ready before Refresh's
    // snapshot arrives. Observe that snapshot before counting recovery reads.
    let refreshed_revision = viewer.revision + 1;
    app.host
        .update_snapshot(|s| s.revision = refreshed_revision);
    app.send(UserCommand::Refresh);
    let control = wait_state(&mut app, |s| {
        s.revision == refreshed_revision
            && s.diagnostics.as_ref().is_some_and(|d| {
                d.states.len() == 5
                    && d.states
                        .values()
                        .all(|state| matches!(state, DiagnosticState::Ready(_)))
            })
    })
    .await;
    let data = control.diagnostics.as_ref().unwrap();
    assert!(matches!(&data.states[&DiagnosticKind::ProxySessions],
        DiagnosticState::Ready(sample) if matches!(&sample.payload, DiagnosticPayload::ProxySessions(value) if value.items.is_empty() && value.unavailable.len() == 1)));
    assert!(!format!("{data:?}").contains("192.0.2.1"));
    assert!(app.host.calls().iter().any(|call| matches!(call, HostCall::QueryEndpoints(request) if request.kind() == EndpointQueryKind::Connections && request.peer_id == Some(7) && request.expected_epoch == 9)));

    let snapshots = |app: &App| {
        app.host
            .calls()
            .iter()
            .filter(|call| matches!(call, HostCall::Snapshot))
            .count()
    };
    let before = snapshots(&app);
    app.host.fail_next_endpoint_query(
        EndpointQueryKind::LocalNode,
        None,
        CallError::SessionChanged,
    );
    app.host.set_endpoint_query(
        EndpointQueryKind::LocalNode,
        None,
        Ok(QueryResponse {
            result: Some(Wire::LocalNode(LocalNode::default())),
            epoch: 9,
            at_unix_ms: 81,
            ..Default::default()
        }),
    );
    // One refused read invalidates all prior samples. The refreshed snapshot
    // still proves epoch 9, so new observations can arrive automatically.
    app.wait("same-epoch management session restored", |app, s| {
        snapshots(app) > before && s.diagnostics.as_ref().is_some_and(|d| d.epoch == 9
            && d.states.values().all(|s| matches!(s, DiagnosticState::Ready(_)))
            && matches!(&d.states[&DiagnosticKind::LocalNode], DiagnosticState::Ready(s) if s.at_unix_ms == 81))
    });
    assert_eq!(snapshots(&app), before + 1);

    let before = snapshots(&app);
    app.host.set_endpoint_query(
        EndpointQueryKind::LocalNode,
        None,
        Err(CallError::SessionChanged),
    );
    let paused = wait_state(&mut app, |s| {
        s.diagnostics.as_ref().is_some_and(|d| {
            d.states.values().all(|state| {
                matches!(
                    state,
                    DiagnosticState::Failed(
                        etd_app::pro::diagnostics::DiagnosticError::SessionChanged
                    )
                )
            })
        })
    })
    .await;
    assert_eq!(snapshots(&app), before + 1);
    assert!(
        paused
            .diagnostics
            .as_ref()
            .unwrap()
            .states
            .values()
            .all(|s| s.can_retry() && !s.busy())
    );
    script(&app.host, 9);
    let guard = etd_app::pro::diagnostics::DiagnosticGuard::capture(&paused, &watch).unwrap();
    app.send(UserCommand::RetryDiagnostics(
        Box::new(guard),
        DiagnosticKind::LocalNode,
    ));
    wait_state(&mut app, |s| {
        s.diagnostics.as_ref().is_some_and(|d| {
            d.epoch == 9
                && d.states
                    .values()
                    .all(|s| matches!(s, DiagnosticState::Ready(_)))
        })
    })
    .await;
    assert_eq!(snapshots(&app), before + 2);

    // A newer epoch must not carry forward any previously scripted samples.
    status.epoch = 10;
    app.host
        .update_snapshot(|snapshot| snapshot.instances[0].status = Some(status.clone()));
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(status));
    let fresh = wait_state(&mut app, |s| {
        s.diagnostics.as_ref().is_some_and(|data| data.epoch == 10)
    })
    .await;
    assert!(
        fresh
            .diagnostics
            .as_ref()
            .unwrap()
            .states
            .values()
            .all(|state| !matches!(state, DiagnosticState::Ready(_)))
    );
    assert!(
        !fresh
            .diagnostics
            .as_ref()
            .is_some_and(|data| data.states.values().any(DiagnosticState::busy))
    );
    script(&app.host, 10);
    wait_state(&mut app, |s| {
        s.diagnostics.as_ref().is_some_and(|data| {
            data.epoch == 10
                && data
                    .states
                    .values()
                    .all(|state| matches!(state, DiagnosticState::Ready(_)))
        })
    })
    .await;

    negotiated.role = Role::Viewer;
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.send(UserCommand::Refresh);
    let viewer = wait_state(&mut app, |s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.role == Role::Viewer)
            && ready_viewer(s)
    })
    .await;
    assert!(
        viewer
            .diagnostics
            .unwrap()
            .states
            .keys()
            .all(|kind| !kind.exposes_endpoints())
    );
    app.send(UserCommand::WatchDiagnostics(None));
    wait_state(&mut app, |s| s.diagnostics.is_none()).await;
    app.exit();
}

#[tokio::test]
async fn batch_d_preview_confirmation_and_lost_receipt_readback_are_distinct() {
    use etd_app::pro::runtime::{
        RuntimeChangeState, RuntimeField, RuntimePreviewState, console_log_levels,
    };
    use etd_app::pro::telemetry::LoadState;
    use etd_contract::v1::{
        ChangeMode, ChangeStatusResponse, CoreEntry, CoreSupport, KernelLogLevel,
        ListCoresResponse, ManagementAccess, Realization, ValidateApplyResponse,
    };
    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut room = view(1, Desired::Running, InstanceState::ReadyFull);
    let current = room.desired.as_mut().unwrap().spec.as_mut().unwrap();
    current.hostname = "old-host".into();
    current.console_log_level = Some(KernelLogLevel::Debug as i32);
    let mut proposed = current.clone();
    proposed.hostname = "new-host".into();
    let status = room.status.as_mut().unwrap();
    status.epoch = 9;
    status.core_version = "running-proof".into();
    status.management = ManagementAccess::Available as i32;
    status.effective_console_log_level = Some(KernelLogLevel::Info as i32);
    app.host.set_snapshot(snapshot(3, 0, vec![room]));
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Control;
    negotiated.capabilities.extend(
        [
            capability::RUNTIME_VALIDATE,
            capability::RUNTIME_APPLY,
            capability::RUNTIME_STATUS,
            capability::RUNTIME_HOSTNAME,
            capability::ADMIN_CORES,
            capability::CONFIG_CONSOLE_LOG_LEVEL,
        ]
        .into_iter()
        .map(str::to_owned),
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated.clone())));
    app.host.set_cores(ListCoresResponse {
        default_version: "other-core".into(),
        cores: vec![
            CoreEntry {
                version: "other-core".into(),
                support: CoreSupport::Profiled as i32,
                ..Default::default()
            },
            CoreEntry {
                version: "running-proof".into(),
                support: CoreSupport::Profiled as i32,
                operation_capabilities: vec![capability::RUNTIME_HOSTNAME.into()],
                ..Default::default()
            },
        ],
    });
    app.send(UserCommand::Connect(HostMode::Service));
    let store = wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    let levels = console_log_levels(&store, &instance).unwrap();
    assert_eq!(levels.saved, Some(KernelLogLevel::Debug));
    assert_eq!(levels.effective, Some(KernelLogLevel::Info));
    assert!(levels.next_start_differs);
    app.send(UserCommand::LoadCores);
    wait_state(&mut app, |s| matches!(s.cores, LoadState::Loaded(_))).await;
    let mut draft = ApplyDraft {
        instance_id: instance.clone(),
        spec: SecretFreeSpec::new(proposed),
        secret: SecretInput::Keep,
        extended_secrets: Default::default(),
        desired: Desired::Unspecified,
    };
    assert!(
        draft
            .spec
            .declare_understood_capabilities(&[capability::CONFIG_CONSOLE_LOG_LEVEL])
    );
    let mut non_live = draft.clone();
    non_live.secret = SecretInput::Clear;
    app.send(UserCommand::PreviewRuntime(Box::new(non_live.clone())));
    let local = wait_state(&mut app, |s| matches!(&s.runtime_preview, Some(RuntimePreviewState::Ready(preview)) if !preview.validated_by_host)).await;
    let Some(RuntimePreviewState::Ready(local)) = local.runtime_preview else {
        unreachable!()
    };
    assert_eq!(local.mode, ChangeMode::Restart);
    assert!(
        !app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::ValidateApply(_)))
    );
    app.send(UserCommand::ConfirmRuntime {
        preview: local.id,
        draft: Box::new(non_live),
    });
    app.send(UserCommand::CancelRuntimePreview);
    wait_state(&mut app, |s| s.runtime_preview.is_none()).await;
    assert!(app.host.mutations().is_empty());
    let validate = |revision| ValidateApplyResponse {
        revision,
        epoch: 9,
        mode: ChangeMode::Live as i32,
        changed_paths: vec!["hostname".into()],
    };
    app.host.set_validation(Ok(validate(3)));
    app.send(UserCommand::PreviewRuntime(Box::new(draft.clone())));
    let preview_store = wait_state(&mut app, |s| {
        matches!(s.runtime_preview, Some(RuntimePreviewState::Ready(_)))
    })
    .await;
    let Some(RuntimePreviewState::Ready(preview)) = preview_store.runtime_preview else {
        unreachable!()
    };
    assert_eq!(preview.live_field, Some(RuntimeField::Hostname));
    assert!(app.host.mutations().is_empty());
    let mut changed = draft.clone();
    let mut changed_spec = changed.spec.get().clone();
    changed_spec.hostname = "different-host".into();
    changed.spec = SecretFreeSpec::new(changed_spec);
    assert!(
        changed
            .spec
            .declare_understood_capabilities(&[capability::CONFIG_CONSOLE_LOG_LEVEL])
    );
    app.send(UserCommand::ConfirmRuntime {
        preview: preview.id,
        draft: Box::new(changed),
    });
    wait_state(&mut app, |s| s.runtime_preview.is_none()).await;
    assert!(app.host.mutations().is_empty());
    app.send(UserCommand::PreviewRuntime(Box::new(draft.clone())));
    let repeated = wait_state(&mut app, |s| {
        matches!(s.runtime_preview, Some(RuntimePreviewState::Ready(_)))
    })
    .await;
    let Some(RuntimePreviewState::Ready(preview)) = repeated.runtime_preview else {
        unreachable!()
    };
    // A stale confirmation after the revision changes must not send anything.
    app.host.update_snapshot(|s| s.revision = 4);
    app.send(UserCommand::Refresh);
    wait_state(&mut app, |s| s.revision == 4 && s.runtime_preview.is_none()).await;
    app.send(UserCommand::ConfirmRuntime {
        preview: preview.id,
        draft: Box::new(draft.clone()),
    });
    app.host.set_validation(Ok(validate(4)));
    app.send(UserCommand::PreviewRuntime(Box::new(draft.clone())));
    let next = wait_state(&mut app, |s| {
        matches!(s.runtime_preview, Some(RuntimePreviewState::Ready(_)))
    })
    .await;
    let Some(RuntimePreviewState::Ready(preview)) = next.runtime_preview else {
        unreachable!()
    };
    assert_eq!(preview.revision, 4);
    assert!(app.host.mutations().is_empty());
    app.host
        .script(MutationReply::LoseReply(CallError::Transport(
            "fixture lost reply".into(),
        )));
    let reply = |state, epoch| ChangeStatusResponse {
        state: state as i32,
        instance_id: instance.0.clone(),
        epoch,
        revision: 5,
        ..Default::default()
    };
    app.host
        .set_change_status("ticket-1", Ok(reply(Realization::Pending, 9)));
    app.send(UserCommand::ConfirmRuntime {
        preview: preview.id,
        draft: Box::new(draft),
    });
    let pending = wait_state(&mut app, |s| {
        s.runtime_changes.values().any(|change| {
            matches!(
                &change.state,
                RuntimeChangeState::PendingCheck { error: None, .. }
            )
        })
    })
    .await;
    let change = pending.runtime_changes.values().next().unwrap();
    assert_eq!(change.epoch, 9);
    let calls = app.host.calls();
    let mutation = app.host.mutations();
    let [HostCall::ApplyRuntime(request)] = mutation.as_slice() else {
        panic!("one runtime mutation")
    };
    assert_eq!(request.expected_epoch, 9);
    let proposed = request.proposed.as_ref().unwrap();
    assert_eq!(proposed.header.as_ref().unwrap().expected_revision, 4);
    assert_eq!(proposed.desired(), Desired::Unspecified);
    assert!(
        calls
            .iter()
            .any(|call| matches!(call, HostCall::Receipt(id) if id == &change.request_id))
    );
    // A VERIFIED from the wrong epoch cannot become Applied.
    app.host
        .set_change_status("ticket-1", Ok(reply(Realization::Verified, 10)));
    wait_state(&mut app, |s| {
        s.runtime_changes.values().any(|change| {
            matches!(
                &change.state,
                RuntimeChangeState::PendingCheck { error: Some(_), .. }
            )
        })
    })
    .await;
    // The same verified target may restart its host/kernel. A status read
    // after that handshake can settle the old ticket, never the new epoch.
    app.host.update_snapshot(|s| {
        s.instances[0].status.as_mut().unwrap().epoch = 10;
    });
    app.host.restart_host("fixture-restarted");
    app.host
        .set_change_status("ticket-1", Ok(reply(Realization::Superseded, 9)));
    let settled = wait_state(&mut app, |s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.stream_id == "fixture-restarted")
            && s.runtime_changes
                .values()
                .any(|change| matches!(&change.state, RuntimeChangeState::Superseded(_)))
    })
    .await;
    assert_eq!(settled.runtime_changes.values().next().unwrap().epoch, 9);
    assert_eq!(app.host.mutations().len(), 1);
    app.exit();
}

#[tokio::test]
async fn batch_d_invalid_port_forward_list_cannot_be_confirmed_with_live_fixture() {
    use etd_app::pro::{runtime::RuntimePreviewState, telemetry::LoadState};
    use etd_contract::v1::{
        ChangeMode, CoreEntry, CoreSupport, ListCoresResponse, ManagementAccess, PortForward,
        TransportProtocol, ValidateApplyResponse,
    };
    let rule = |port: u16| PortForward {
        protocol: TransportProtocol::Tcp as i32,
        bind: format!("127.0.0.1:{port}"),
        destination: format!("192.0.2.1:{port}"),
    };
    let a = rule(1000);
    let b = rule(1001);
    let c = rule(1002);
    let d = rule(1003);
    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut room = view(1, Desired::Running, InstanceState::ReadyFull);
    let current = room.desired.as_mut().unwrap().spec.as_mut().unwrap();
    current.port_forwards = vec![a.clone(), b.clone()];
    let current = current.clone();
    let status = room.status.as_mut().unwrap();
    status.epoch = 9;
    status.core_version = "running-proof".into();
    status.management = ManagementAccess::Available as i32;
    app.host.set_snapshot(snapshot(3, 0, vec![room]));
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Control;
    negotiated.capabilities.extend(
        [
            capability::RUNTIME_VALIDATE,
            capability::RUNTIME_APPLY,
            capability::RUNTIME_STATUS,
            capability::RUNTIME_PORT_FORWARDS,
            capability::ADMIN_CORES,
        ]
        .into_iter()
        .map(str::to_owned),
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.host.set_cores(ListCoresResponse {
        default_version: "running-proof".into(),
        cores: vec![CoreEntry {
            version: "running-proof".into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: vec![capability::RUNTIME_PORT_FORWARDS.into()],
            ..Default::default()
        }],
    });
    app.host.set_validation(Ok(ValidateApplyResponse {
        revision: 3,
        epoch: 9,
        mode: ChangeMode::Live as i32,
        changed_paths: vec!["port_forwards".into()],
    }));
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::LoadCores);
    wait_state(&mut app, |s| matches!(s.cores, LoadState::Loaded(_))).await;
    let edited = PortForward {
        destination: "192.0.2.2:1000".into(),
        ..a.clone()
    };
    for rules in [
        vec![a.clone(), b.clone(), c.clone(), d],
        vec![edited, b],
        vec![a, c],
    ] {
        let spec = NetworkSpec {
            port_forwards: rules,
            ..current.clone()
        };
        let draft = ApplyDraft {
            instance_id: instance.clone(),
            spec: SecretFreeSpec::new(spec),
            secret: SecretInput::Keep,
            extended_secrets: Default::default(),
            desired: Desired::Unspecified,
        };
        app.send(UserCommand::PreviewRuntime(Box::new(draft.clone())));
        let result = wait_state(&mut app, |s| {
            matches!(s.runtime_preview, Some(RuntimePreviewState::Ready(_)))
        })
        .await;
        let Some(RuntimePreviewState::Ready(preview)) = result.runtime_preview else {
            unreachable!()
        };
        assert_eq!(preview.mode, ChangeMode::Restart);
        assert!(!preview.validated_by_host);
        assert!(preview.live_field.is_none());
        app.send(UserCommand::ConfirmRuntime {
            preview: preview.id,
            draft: Box::new(draft),
        });
        app.send(UserCommand::CancelRuntimePreview);
        wait_state(&mut app, |s| s.runtime_preview.is_none()).await;
    }
    assert!(
        !app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::ValidateApply(_)))
    );
    assert!(app.host.mutations().is_empty());
    app.exit();
}

#[tokio::test]
async fn batch_e_toml_preview_commit_and_export_are_typed_and_receipt_only() {
    use etd_app::pro::{
        telemetry::LoadState,
        toml_transfer::{ExportState, ImportState, TomlFailure, TomlUnavailable},
    };
    use etd_contract::v1::{
        CoreEntry, CoreSupport, ExportTomlResponse, ImportTomlResponse, ListCoresResponse,
        StringList, TomlPatch,
    };
    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut snapshot = snapshot(
        3,
        0,
        vec![view(1, Desired::Stopped, InstanceState::Stopped)],
    );
    snapshot.default_core_version = "selected-proof".into();
    app.host.set_snapshot(snapshot);
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Control;
    let caps = [
        capability::TOML_IMPORT,
        capability::TOML_COMMIT,
        capability::TOML_EXPORT,
    ];
    negotiated.capabilities.extend(
        caps.into_iter()
            .chain([capability::ADMIN_CORES])
            .map(str::to_owned),
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated.clone())));
    app.host.set_cores(ListCoresResponse {
        default_version: "selected-proof".into(),
        cores: vec![CoreEntry {
            version: "selected-proof".into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: caps.map(str::to_owned).to_vec(),
            ..Default::default()
        }],
    });
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::LoadCores);
    wait_state(&mut app, |s| matches!(s.cores, LoadState::Loaded(_))).await;
    let oversize_tag = etd_contract::RequestId("oversize-read".into());
    app.send(UserCommand::PreviewTomlImportTagged {
        instance: instance.clone(),
        text: etd_app::pro::toml_transfer::TomlInput::new(
            "x".repeat(etd_app::pro::toml_transfer::TOML_MAX_BYTES + 1),
        ),
        tag: oversize_tag.clone(),
    });
    let oversize = wait_state(&mut app, |s| {
        matches!(
            s.toml_import,
            Some(ImportState::Failed(TomlFailure::TooLarge))
        )
    })
    .await;
    assert_eq!(oversize.toml_import_tag.as_ref(), Some(&oversize_tag));
    assert!(
        !app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::ImportToml { .. }))
    );
    let patch = TomlPatch {
        listeners: Some(StringList { values: vec![] }),
        mtu: Some(0),
        disable_relay_data: Some(false),
        ..Default::default()
    };
    let response = |revision| ImportTomlResponse {
        patch: Some(patch.clone()),
        revision,
        changed_paths: vec![
            "listeners".into(),
            "flags.mtu".into(),
            "flags.disable_relay_data".into(),
        ],
    };
    let input = || UserCommand::PreviewTomlImport {
        instance: instance.clone(),
        text: etd_app::pro::toml_transfer::TomlInput::new(
            r#"listeners = []
[flags]
mtu = 0
disable_relay_data = false
"#,
        ),
    };
    app.host
        .set_import_toml(Err(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "fixture-parser-context".into(),
            features: vec!["fixture-parser-context".into()],
            ..Default::default()
        })));
    app.send(input());
    let rejected = wait_state(&mut app, |s| {
        matches!(
            s.toml_import,
            Some(ImportState::Failed(TomlFailure::Request(_)))
        )
    })
    .await;
    assert!(rejected.toml_import_tag.is_none());
    assert!(!format!("{rejected:?}").contains("fixture-parser-context"));
    app.host
        .set_import_toml(Err(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "fixture-parser-context".into(),
            features: vec![
                "toml_field=peers".into(),
                "toml_row=2".into(),
                "fixture-parser-context".into(),
            ],
            ..Default::default()
        })));
    app.send(input());
    let located = wait_state(&mut app, |s| {
        matches!(
            &s.toml_import,
            Some(ImportState::Failed(TomlFailure::RejectedLocation {
                field: Some(etd_app::pro::toml_transfer::TomlField::Peers),
                row: Some(2)
            }))
        )
    })
    .await;
    assert!(!format!("{located:?}").contains("fixture-parser-context"));
    app.host.set_import_toml(Ok(response(3)));
    app.send(input());
    let initial = wait_state(&mut app, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    })
    .await;
    let Some(ImportState::Ready(preview)) = initial.toml_import.as_ref() else {
        unreachable!()
    };
    assert_eq!(preview.patch, patch);
    assert!(preview.can_commit(&initial));
    assert!(app.host.mutations().is_empty());
    let stale_id = preview.id;
    app.host.update_snapshot(|s| s.revision = 4);
    app.send(UserCommand::Refresh);
    wait_state(&mut app, |s| s.revision == 4 && s.toml_import.is_none()).await;
    app.send(UserCommand::ConfirmTomlImport(stale_id));
    app.host.set_import_toml(Ok(response(4)));
    app.send(input());
    let current = wait_state(&mut app, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    })
    .await;
    let Some(ImportState::Ready(preview)) = current.toml_import.as_ref() else {
        unreachable!()
    };
    assert_ne!(preview.id, stale_id);
    let mut running = app.host.snapshot().await.unwrap().instances[0]
        .status
        .clone()
        .unwrap();
    running.state = InstanceState::Reclaiming as i32;
    app.host
        .update_snapshot(|s| s.instances[0].status = Some(running.clone()));
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(
            running.clone(),
        ));
    wait_state(&mut app, |s| {
        s.instance(&instance)
            .is_some_and(|entry| entry.condition() == InstanceCondition::Reclaiming)
    })
    .await;
    app.send(UserCommand::ConfirmTomlImport(preview.id));
    wait_state(&mut app, |s| {
        matches!(
            s.toml_import,
            Some(ImportState::Unavailable(TomlUnavailable::NotStopped))
        )
    })
    .await;
    assert!(app.host.mutations().is_empty());
    running.state = InstanceState::Stopped as i32;
    app.host
        .update_snapshot(|s| s.instances[0].status = Some(running.clone()));
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(running));
    wait_state(&mut app, |s| {
        s.instance(&instance)
            .is_some_and(|entry| entry.condition() == InstanceCondition::Stopped)
    })
    .await;
    app.send(input());
    let current = wait_state(&mut app, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    })
    .await;
    let Some(ImportState::Ready(preview)) = current.toml_import else {
        unreachable!()
    };
    app.host
        .script(MutationReply::LoseReply(CallError::Transport(
            "fixture lost reply".into(),
        )));
    // Commit succeeds, but every initial metadata lookup is interrupted.
    // A fresh verified run of the same target may recover the receipt only.
    for _ in 0..4 {
        app.host
            .fail_receipt_lookup(CallError::Transport("fixture receipt unavailable".into()));
    }
    app.send(UserCommand::ConfirmTomlImport(preview.id));
    wait_state(&mut app, |s| matches!(&s.toml_import, Some(ImportState::Submitted { request_id, .. })
        if s.operation(request_id).is_some_and(|op| matches!(op.status, OperationStatus::Unconfirmed(_))))).await;
    assert_eq!(app.host.mutations().len(), 1);
    app.host.restart_host("fixture-import-restarted");
    let committed = wait_state(&mut app, |s| matches!(&s.toml_import, Some(ImportState::Submitted { request_id, .. })
        if s.operation(request_id).is_some_and(|op| matches!(op.status, OperationStatus::Accepted(_))))).await;
    let Some(ImportState::Submitted { request_id, .. }) = committed.toml_import else {
        unreachable!()
    };
    let calls = app.host.mutations();
    let [HostCall::CommitTomlImport(request)] = calls.as_slice() else {
        panic!("one typed commit")
    };
    assert_eq!(request.patch.as_ref(), Some(&patch));
    assert_eq!(request.header.as_ref().unwrap().expected_revision, 4);
    assert!(
        app.host
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::Receipt(id) if id == &request_id))
    );
    assert_eq!(committed.revision, 5);
    wait_state(&mut app, |s| {
        s.sync == SyncState::Synced
            && s.negotiated
                .as_ref()
                .is_some_and(|n| n.stream_id == "fixture-import-restarted")
    })
    .await;
    app.send(UserCommand::LoadCores);
    wait_state(&mut app, |s| matches!(s.cores, LoadState::Loaded(_))).await;
    app.host.set_export_toml(Ok(ExportTomlResponse {
        revision: 5,
        toml: r#"hostname = "fixture"
# arbitrary comment
listeners = []
[flags]
mtu = 0
"#
        .into(),
        omitted_paths: vec!["network_secret".into()],
    }));
    app.send(UserCommand::ExportToml(instance.clone()));
    let exported = wait_state(&mut app, |s| {
        matches!(s.toml_export, Some(ExportState::Ready(_)))
    })
    .await;
    let Some(ExportState::Ready(export)) = exported.toml_export else {
        unreachable!()
    };
    assert!(!export.text().contains("arbitrary comment"));
    assert_eq!(export.omitted_paths, ["network_secret"]);
    app.host.set_export_toml(Ok(ExportTomlResponse {
        revision: 5,
        toml: r#"unknown = "fixture""#.into(),
        ..Default::default()
    }));
    app.send(UserCommand::ExportToml(instance.clone()));
    wait_state(&mut app, |s| {
        matches!(
            s.toml_export,
            Some(ExportState::Failed(TomlFailure::InvalidResponse))
        )
    })
    .await;
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Viewer;
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    wait_state(&mut app, |s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.role == Role::Viewer)
    })
    .await;
    app.send(input());
    wait_state(&mut app, |s| {
        matches!(
            s.toml_import,
            Some(ImportState::Unavailable(TomlUnavailable::Role))
        )
    })
    .await;
    assert_eq!(app.host.mutations().len(), 1);
    app.exit();
}

#[tokio::test]
async fn batch_e_import_receipts_never_cross_host_mode_or_major() {
    use etd_app::pro::{
        telemetry::LoadState,
        toml_transfer::{ImportState, TomlInput},
    };
    use etd_contract::v1::{
        CoreEntry, CoreSupport, ImportTomlResponse, ListCoresResponse, TomlPatch,
    };
    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut snapshot = snapshot(
        3,
        0,
        vec![view(1, Desired::Stopped, InstanceState::Stopped)],
    );
    snapshot.default_core_version = "selected-proof".into();
    app.host.set_snapshot(snapshot);
    let mut original = app.host.negotiated().unwrap();
    original.role = Role::Control;
    let caps = [capability::TOML_IMPORT, capability::TOML_COMMIT];
    original.capabilities.extend(
        caps.into_iter()
            .chain([capability::ADMIN_CORES])
            .map(str::to_owned),
    );
    app.host
        .set_connection(ConnectionState::Connected(Box::new(original.clone())));
    app.host.set_cores(ListCoresResponse {
        default_version: "selected-proof".into(),
        cores: vec![CoreEntry {
            version: "selected-proof".into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: caps.map(str::to_owned).to_vec(),
            ..Default::default()
        }],
    });
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::LoadCores);
    wait_state(&mut app, |s| matches!(s.cores, LoadState::Loaded(_))).await;
    app.host.set_import_toml(Ok(ImportTomlResponse {
        revision: 3,
        patch: Some(TomlPatch {
            mtu: Some(1400),
            ..Default::default()
        }),
        changed_paths: vec!["flags.mtu".into()],
    }));
    app.send(UserCommand::PreviewTomlImport {
        instance,
        text: TomlInput::new("[flags]\nmtu = 1400"),
    });
    let ready = wait_state(&mut app, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    })
    .await;
    let Some(ImportState::Ready(preview)) = ready.toml_import else {
        unreachable!()
    };
    let mut wrong_mode = original.clone();
    wrong_mode.host_mode = HostMode::User;
    wrong_mode.stream_id = "other-mode".into();
    app.host.script(MutationReply::LoseReplyAfterHandshake(
        CallError::Transport("fixture lost reply".into()),
        Box::new(wrong_mode),
    ));
    app.send(UserCommand::ConfirmTomlImport(preview.id));
    let unsettled = wait_state(&mut app, |s| matches!(&s.toml_import, Some(ImportState::Submitted { request_id, .. }) if s.operation(request_id).is_some_and(|op| matches!(op.status, OperationStatus::Unconfirmed(_)))) && s.negotiated.as_ref().is_some_and(|n| n.host_mode == HostMode::User)).await;
    let Some(ImportState::Submitted { request_id, .. }) = unsettled.toml_import else {
        unreachable!()
    };
    let no_receipt = |app: &App| {
        assert_eq!(app.host.mutations().len(), 1);
        assert!(
            !app.host
                .calls()
                .iter()
                .any(|c| matches!(c, HostCall::Receipt(id) if id == &request_id))
        );
    };
    no_receipt(&app);
    // The explicit retry shares the background readback path. The cancel
    // command is a state-publication barrier for the earlier retry command.
    app.send(UserCommand::RetryOperation(request_id.clone()));
    app.send(UserCommand::CancelTomlImport);
    wait_state(&mut app, |s| s.toml_import.is_none()).await;
    no_receipt(&app);
    let mut wrong_major = original.clone();
    wrong_major.major += 1;
    wrong_major.stream_id = "other-major".into();
    app.host
        .set_connection(ConnectionState::Connected(Box::new(wrong_major.clone())));
    let rejected = wait_state(&mut app, |s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.major == wrong_major.major)
    })
    .await;
    assert!(matches!(
        rejected.operation(&request_id).unwrap().status,
        OperationStatus::Unconfirmed(_)
    ));
    no_receipt(&app);
    // A receipt started in the correct mode must also be rejected if the
    // handshake changes before it is returned to the application.
    let mut revoked = original.clone();
    revoked.host_mode = HostMode::User;
    revoked.stream_id = "mode-changed-on-delivery".into();
    app.host.change_handshake_after_next_receipt(revoked);
    original.stream_id = "original-mode-first-readback".into();
    app.host
        .set_connection(ConnectionState::Connected(Box::new(original.clone())));
    let rejected = wait_state(&mut app, |s| {
        s.negotiated
            .as_ref()
            .is_some_and(|n| n.stream_id == "mode-changed-on-delivery")
    })
    .await;
    assert!(matches!(
        rejected.operation(&request_id).unwrap().status,
        OperationStatus::Unconfirmed(_)
    ));
    assert_eq!(
        app.host
            .calls()
            .iter()
            .filter(|c| matches!(c, HostCall::Receipt(id) if id == &request_id))
            .count(),
        1
    );
    assert_eq!(app.host.mutations().len(), 1);
    // A new run of the original verified mode/major may recover metadata,
    // not the mutation. The same request id must be accepted exactly once.
    original.stream_id = "original-mode-restarted".into();
    app.host
        .set_connection(ConnectionState::Connected(Box::new(original)));
    let settled = wait_state(&mut app, |s| {
        s.operation(&request_id)
            .is_some_and(|op| matches!(op.status, OperationStatus::Accepted(_)))
    })
    .await;
    assert_eq!(settled.revision, 4);
    assert_eq!(app.host.mutations().len(), 1);
    assert!(
        app.host
            .calls()
            .iter()
            .any(|c| matches!(c, HostCall::Receipt(id) if id == &request_id))
    );
    app.exit();
}

#[tokio::test]
async fn batch_e_timeline_resumes_epoch_and_host_gaps_resets_once_and_clears_on_downgrade() {
    use etd_app::pro::timeline::{TimelineEntry, TimelineFailure, TimelineUnavailable};
    use etd_contract::v1::{
        CoreEntry, CoreSupport, GapReason, KernelCursor, KernelTimelineEvent, KernelTimelineItem,
        ListCoresResponse, ManagementAccess, TimelineGap, TimelineKind,
        kernel_timeline_item::Payload,
    };
    let mut app = App::start(HostMode::Service);
    let instance = InstanceId(id(1));
    let mut room = view(1, Desired::Running, InstanceState::ReadyFull);
    let mut status = room.status.take().unwrap();
    status.epoch = 9;
    status.core_version = "running-proof".into();
    status.management = ManagementAccess::Available as i32;
    room.status = Some(status.clone());
    app.host.set_snapshot(snapshot(3, 0, vec![room]));
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Viewer;
    negotiated
        .capabilities
        .extend([capability::EVENTS_KERNEL, capability::ADMIN_CORES].map(str::to_owned));
    let first_stream = negotiated.stream_id.clone();
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.host.set_cores(ListCoresResponse {
        default_version: "not-running".into(),
        cores: vec![
            CoreEntry {
                version: "not-running".into(),
                support: CoreSupport::Profiled as i32,
                ..Default::default()
            },
            CoreEntry {
                version: "running-proof".into(),
                support: CoreSupport::Profiled as i32,
                operation_capabilities: vec![capability::EVENTS_KERNEL.into()],
                ..Default::default()
            },
        ],
    });
    let item = |stream: &str, epoch, seq, payload| KernelTimelineItem {
        cursor: Some(KernelCursor {
            stream_id: stream.into(),
            instance_id: instance.0.clone(),
            epoch,
            seq,
        }),
        payload: Some(payload),
    };
    let event = || {
        Payload::Event(KernelTimelineEvent {
            kind: TimelineKind::PeerUp as i32,
            peer_id: Some(7),
            at_unix_ms: 40,
        })
    };
    let gap = |reason: GapReason| {
        Payload::Gap(TimelineGap {
            reason: reason as i32,
        })
    };
    app.host.script_timeline(vec![
        Ok(item(&first_stream, 9, 1, event())),
        Ok(item(&first_stream, 9, 2, gap(GapReason::UpstreamRollover))),
    ]);
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::WatchKernelTimeline(Some(instance.clone())));
    wait_state(&mut app, |s| {
        s.kernel_timeline
            .as_ref()
            .and_then(|t| t.cursor.as_ref())
            .is_some_and(|c| c.epoch == 9 && c.seq == 2)
    })
    .await;
    status.epoch = 10;
    app.host.script_timeline(vec![
        Ok(item(&first_stream, 10, 0, gap(GapReason::NewEpoch))),
        Ok(item(&first_stream, 10, 1, event())),
    ]);
    app.host
        .update_snapshot(|s| s.instances[0].status = Some(status.clone()));
    app.host
        .emit(etd_contract::v1::event::Payload::InstanceStatus(
            status.clone(),
        ));
    wait_state(&mut app, |s| {
        s.kernel_timeline
            .as_ref()
            .and_then(|t| t.cursor.as_ref())
            .is_some_and(|c| c.epoch == 10 && c.seq == 1)
    })
    .await;
    assert!(app.host.calls().iter().any(|call| matches!(call, HostCall::KernelTimeline(request) if request.expected_epoch == 10 && request.after.as_ref().is_some_and(|after| after.epoch == 9 && after.seq == 2))));
    let second_stream = "fixture-new-stream";
    app.host.script_timeline(vec![
        Ok(item(second_stream, 10, 0, gap(GapReason::HostRestart))),
        Ok(item(second_stream, 10, 1, event())),
    ]);
    app.host.restart_host(second_stream);
    let restarted = wait_state(&mut app, |s| {
        s.kernel_timeline
            .as_ref()
            .and_then(|t| t.cursor.as_ref())
            .is_some_and(|c| c.stream_id == second_stream && c.seq == 1)
    })
    .await;
    let history = restarted.kernel_timeline.unwrap();
    for reason in [GapReason::NewEpoch, GapReason::HostRestart] {
        assert!(history.entries.iter().any(|entry| matches!(entry, TimelineEntry::Item(item) if matches!(&item.payload, Some(Payload::Gap(gap)) if gap.reason() == reason))));
    }
    let reset = || {
        Err(CallError::Rejected(ErrorDetail {
            code: ErrorCode::KernelCursorResetRequired as i32,
            ..Default::default()
        }))
    };
    app.host.script_timeline(vec![reset()]);
    app.host
        .script_timeline(vec![Ok(item(second_stream, 10, 2, event())), reset()]);
    app.host.reconnecting(1);
    app.host.reconnected();
    let stopped = wait_state(&mut app, |s| s.kernel_timeline.as_ref().is_some_and(|t|
        matches!(&t.error, Some(TimelineFailure::Request(error)) if error.code() == Some(ErrorCode::KernelCursorResetRequired))
        && t.entries.iter().any(|entry| *entry == TimelineEntry::CursorReset))).await;
    assert!(!stopped.kernel_timeline.unwrap().connected);
    let calls = app.host.calls();
    let requests: Vec<_> = calls
        .iter()
        .filter_map(|call| {
            if let HostCall::KernelTimeline(request) = call {
                Some(request)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(requests.len(), 5);
    assert!(requests[3].after.is_some());
    assert!(requests[4].after.is_none());
    // The cached Welcome still grants access, but the stream explicitly
    // revokes it. No old history or cursor may survive until reconnect.
    app.host.script_timeline(vec![
        Ok(item(second_stream, 10, 3, event())),
        Err(CallError::PermissionDenied {
            required: Role::Viewer,
        }),
    ]);
    app.send(UserCommand::RetryKernelTimeline);
    let revoked = wait_state(&mut app, |s| s.kernel_timeline.as_ref().is_some_and(|t|
        matches!(&t.error, Some(TimelineFailure::Request(error)) if error.code() == Some(ErrorCode::PermissionDenied)))).await;
    let revoked = revoked.kernel_timeline.unwrap();
    assert!(revoked.entries.is_empty());
    assert!(revoked.cursor.is_none());
    assert!(!revoked.connected);
    let mut downgraded = app.host.negotiated().unwrap();
    downgraded
        .capabilities
        .retain(|cap| cap != capability::EVENTS_KERNEL);
    app.host
        .set_connection(ConnectionState::Connected(Box::new(downgraded)));
    wait_state(&mut app, |s| {
        s.kernel_timeline.is_none()
            && s.timeline_unavailable == Some(TimelineUnavailable::HostUnsupported)
    })
    .await;
    assert_eq!(
        app.host
            .calls()
            .iter()
            .filter(|call| matches!(call, HostCall::KernelTimeline(_)))
            .count(),
        6
    );
    app.exit();
}

#[tokio::test]
async fn batch_e_timeline_revocation_does_not_wait_for_backoff() {
    use etd_app::pro::timeline::TimelineFailure;
    use etd_contract::v1::{
        CoreEntry, CoreSupport, KernelCursor, KernelTimelineEvent, KernelTimelineItem,
        ListCoresResponse, ManagementAccess, TimelineKind, kernel_timeline_item::Payload,
    };
    let mut settings = config();
    settings.retry_min = Duration::from_secs(8);
    settings.retry_max = settings.retry_min;
    let mut app = App::with_config(
        HostMode::Service,
        Arc::new(FakeProfileStore::default()),
        settings,
    );
    let instance = InstanceId(id(1));
    let mut room = view(1, Desired::Running, InstanceState::ReadyFull);
    let status = room.status.as_mut().unwrap();
    status.epoch = 1;
    status.core_version = "fixture-core".into();
    status.management = ManagementAccess::Available as i32;
    app.host.set_snapshot(snapshot(3, 0, vec![room]));
    let mut negotiated = app.host.negotiated().unwrap();
    negotiated.role = Role::Viewer;
    negotiated
        .capabilities
        .extend([capability::EVENTS_KERNEL, capability::ADMIN_CORES].map(str::to_owned));
    let stream_id = negotiated.stream_id.clone();
    app.host
        .set_connection(ConnectionState::Connected(Box::new(negotiated)));
    app.host.set_cores(ListCoresResponse {
        default_version: "fixture-core".into(),
        cores: vec![CoreEntry {
            version: "fixture-core".into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: vec![capability::EVENTS_KERNEL.into()],
            ..Default::default()
        }],
    });
    app.host.script_timeline(vec![Ok(KernelTimelineItem {
        cursor: Some(KernelCursor {
            stream_id,
            instance_id: instance.0.clone(),
            epoch: 1,
            seq: 1,
        }),
        payload: Some(Payload::Event(KernelTimelineEvent {
            kind: TimelineKind::PeerUp as i32,
            peer_id: Some(7),
            at_unix_ms: 1,
        })),
    })]);
    app.send(UserCommand::Connect(HostMode::Service));
    wait_state(&mut app, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    })
    .await;
    app.send(UserCommand::WatchKernelTimeline(Some(instance)));
    wait_state(&mut app, |s| {
        s.kernel_timeline
            .as_ref()
            .is_some_and(|t| t.cursor.is_some() && !t.entries.is_empty())
    })
    .await;
    app.host
        .script_timeline(vec![Err(CallError::Rejected(ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            ..Default::default()
        }))]);
    app.send(UserCommand::RetryKernelTimeline);
    // wait_state has a 5-second deadline, far shorter than the 8s backoff.
    let revoked = wait_state(&mut app, |s| s.kernel_timeline.as_ref().is_some_and(|t|
        matches!(&t.error, Some(TimelineFailure::Request(error)) if error.code() == Some(ErrorCode::FeatureRejected)))).await;
    let timeline = revoked.kernel_timeline.unwrap();
    assert!(timeline.entries.is_empty());
    assert!(timeline.cursor.is_none());
    assert!(!timeline.connected);
    app.exit();
}
