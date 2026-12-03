//! Professional presentation and capability registry; no UI or host process.
mod common;

use common::*;
use etd_app::{
    HostLink, StateStore, SyncState, UserCommand,
    pro::{
        fields::{FIELDS, FieldState, field},
        telemetry::ThroughputSeries,
        tray_model::ProTrayModel,
        vm::{
            AdminGuard, HostHint, NetworkAction, NetworkTab, ProVm, ReadOnlyReason, StatusDot,
            SystemPage,
        },
    },
    reducer,
    ui_prefs::UiPreferences,
};
use etd_client::HostClient;
use etd_contract::{
    Desired, HostMode, HostPhase, InstanceId, InstanceState, Role, capability,
    v1::{
        Candidate, Conflict, CoreEntry, CoreSupport, InstanceReclaim, ManagementAccess, Node,
        ReclaimStatus, TrafficStats,
    },
};
use etd_testkit::fakes::host::FakeHostClient;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

fn store(role: Role) -> StateStore {
    let mut negotiated = FakeHostClient::new(HostMode::Service).negotiated().unwrap();
    negotiated.role = role;
    negotiated.capabilities.extend(
        [
            capability::ADMIN_CORES,
            capability::ADMIN_ALLOW_LIST,
            capability::ADMIN_PURGE,
        ]
        .map(str::to_owned),
    );
    let mut store = StateStore {
        link: HostLink::Connected,
        connection_generation: Some(1),
        negotiated: Some(negotiated),
        ..Default::default()
    };
    reducer::apply_snapshot(&mut store, snapshot(1, 0, vec![]));
    store
}

#[test]
fn log_key_note_follows_only_the_targets_saved_key_rows() {
    use etd_app::pro::telemetry::LogTarget;
    use etd_contract::v1::{ManagedCredentials, SecureMode, secure_mode::KeySource};

    let mut store = store(Role::Viewer);
    let target = LogTarget::Instance(InstanceId(id(1)));
    assert!(!target.has_saved_key_rows(&store));
    for (source, managed, expected) in [
        (Some(KeySource::OwnKeys(Default::default())), None, true),
        (Some(KeySource::Credential(Default::default())), None, true),
        (
            None,
            Some(ManagedCredentials {
                values: vec![Default::default()],
            }),
            true,
        ),
        (None, Some(ManagedCredentials::default()), false),
        (None, None, false),
    ] {
        let mut instance = view(1, Desired::Running, InstanceState::ReadyFull);
        let spec = instance.desired.as_mut().unwrap().spec.as_mut().unwrap();
        spec.secure_mode = source.map(|key_source| SecureMode {
            key_source: Some(key_source),
        });
        spec.managed_credentials = managed;
        spec.network_secret_set = true;
        reducer::apply_snapshot(&mut store, snapshot(1, 0, vec![instance]));
        assert_eq!(target.has_saved_key_rows(&store), expected);
        assert!(!LogTarget::Host.has_saved_key_rows(&store));
        assert!(!LogTarget::Instance(InstanceId(id(2))).has_saved_key_rows(&store));
    }
}

#[test]
fn lifecycle_status_and_actions_follow_the_table() {
    use InstanceState as S;
    use NetworkAction as A;
    use StatusDot as D;
    let cases = [
        (S::Stopped, A::Start, D::Idle),
        (S::Starting, A::Stop, D::Busy),
        (S::ReadyBasic, A::Stop, D::Running),
        (S::ReadyFull, A::Stop, D::Running),
        (S::Stopping, A::None, D::Busy),
        (S::Reclaiming, A::None, D::Busy),
        (S::Backoff, A::Stop, D::Attention),
        (S::GaveUp, A::RetryStart, D::Error),
        (S::Quarantined, A::RetryReclaim, D::Error),
        (S::CutUnconfirmed, A::RetryConfirmStop, D::Attention),
        (S::Waiting, A::Stop, D::Attention),
        (S::Unspecified, A::None, D::Attention),
    ];
    for (state, action, dot) in cases {
        let mut store = store(Role::Control);
        reducer::apply_snapshot(
            &mut store,
            snapshot(1, 0, vec![view(1, Desired::Stopped, state)]),
        );
        let vm = ProVm::derive(&store, &UiPreferences::default());
        assert_eq!(vm.networks[0].action, action, "{state:?}");
        assert_eq!(vm.networks[0].dot, dot, "{state:?}");
    }
}

#[test]
fn navigation_and_permissions_use_capabilities_and_host_form() {
    let mut store = store(Role::Viewer);
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert_eq!(vm.read_only, Some(ReadOnlyReason::Viewer));
    assert!(vm.tabs.contains(&NetworkTab::Traffic));
    assert!(vm.system_pages.contains(&SystemPage::Cores));
    assert!(!vm.system_pages.contains(&SystemPage::Access));
    assert!(!vm.can_select_core);
    let n = store.negotiated.as_mut().unwrap();
    n.role = Role::Admin;
    n.capabilities
        .retain(|cap| cap != capability::QUERY_TRAFFIC);
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert!(!vm.tabs.contains(&NetworkTab::Traffic));
    assert!(vm.system_pages.contains(&SystemPage::Access));
    assert!(vm.can_select_core && vm.can_set_allow_list && vm.can_purge);
    store.negotiated.as_mut().unwrap().host_mode = HostMode::ElevatedSession;
    assert!(
        !ProVm::derive(&store, &UiPreferences::default())
            .system_pages
            .contains(&SystemPage::Access)
    );
    store.phase = HostPhase::DiagnosticOnly;
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert_eq!(vm.host_hint, Some(HostHint::Diagnostic));
    assert_eq!(vm.read_only, Some(ReadOnlyReason::HostNotServing));
    assert!(vm.system_pages.contains(&SystemPage::Logs));
    assert!(!vm.can_purge);
}

#[test]
fn confirmation_requires_current_verified_administrator() {
    let mut store = store(Role::Admin);
    assert!(AdminGuard::capture(&store).is_some());
    store.sync = SyncState::Stale;
    assert!(AdminGuard::capture(&store).is_none());
    store.sync = SyncState::Synced;
    store.unverified_host = Some("verification failed".into());
    assert!(AdminGuard::capture(&store).is_none());
    store.unverified_host = None;
    store.negotiated.as_mut().unwrap().role = Role::Control;
    assert!(AdminGuard::capture(&store).is_none());
}

#[test]
fn host_hints_keep_reconnect_upgrade_and_unverified_distinct() {
    let prefs = UiPreferences::default();
    let mut store = store(Role::Admin);
    for (link, hint, reason) in [
        (HostLink::NoHost, HostHint::NoHost, ReadOnlyReason::NoHost),
        (HostLink::Closed, HostHint::NoHost, ReadOnlyReason::NoHost),
        (
            HostLink::Connecting,
            HostHint::Connecting,
            ReadOnlyReason::Connecting,
        ),
        (
            HostLink::Reconnecting { attempt: 1 },
            HostHint::Reconnecting,
            ReadOnlyReason::Reconnecting,
        ),
        (
            HostLink::UpgradeRequired {
                host_major: 2,
                host_minor: 0,
            },
            HostHint::UpgradeRequired,
            ReadOnlyReason::UpgradeRequired,
        ),
    ] {
        store.link = link;
        let vm = ProVm::derive(&store, &prefs);
        assert_eq!(vm.host_hint, Some(hint));
        assert_eq!(vm.read_only, Some(reason));
    }
    store.link = HostLink::Reconnecting { attempt: 2 };
    store.session_host_exited = true;
    assert_eq!(
        ProVm::derive(&store, &prefs).host_hint,
        Some(HostHint::SessionExited)
    );
    store.unverified_host = Some("identity failed".into());
    let vm = ProVm::derive(&store, &prefs);
    assert_eq!(vm.host_hint, Some(HostHint::Unverified));
    assert_eq!(vm.read_only, Some(ReadOnlyReason::Unverified));
}

#[test]
fn field_registry_is_unique_and_intersects_exact_profile_capabilities() {
    let mut store = store(Role::Admin);
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for row in FIELDS {
        assert!(ids.insert(row.id), "duplicate {}", row.id);
        assert!(keys.insert(row.i18n_key), "duplicate {}", row.i18n_key);
    }
    let row = field("enable_udp_fec").unwrap();
    let mut core = CoreEntry {
        support: CoreSupport::Profiled as i32,
        ..Default::default()
    };
    assert_eq!(
        row.state(&store, Some(&core), &[]),
        FieldState::UnsupportedByCoreOrHost
    );
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .push(capability::CONFIG_UDP_FEC.into());
    assert_eq!(
        row.state(&store, Some(&core), &[]),
        FieldState::UnsupportedByCoreOrHost
    );
    core.config_capabilities
        .push(capability::CONFIG_UDP_FEC.into());
    assert_eq!(row.state(&store, Some(&core), &[]), FieldState::Available);
    assert_eq!(
        row.state(&store, Some(&core), &[capability::CONFIG_UDP_FEC.into()]),
        FieldState::RejectedByHost
    );
    assert_eq!(
        field("dhcpv6").unwrap().state(&store, Some(&core), &[]),
        FieldState::LockedInThisVersion
    );
    assert_eq!(
        field("magic_dns")
            .unwrap()
            .state(&store, Some(&core), &["windows.magic_dns".into()]),
        FieldState::RejectedByHost
    );
}

#[test]
fn throughput_is_measured_not_fabricated_and_resets_at_discontinuities() {
    let mut s = ThroughputSeries::default();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let stats = |rx, tx| TrafficStats {
        rx_bytes: rx,
        tx_bytes: tx,
        ..Default::default()
    };
    s.observe(1, 1000, at(1000), &stats(100, 200));
    assert!(s.samples.is_empty());
    s.observe(1, 3000, at(3000), &stats(500, 300));
    assert_eq!(s.samples[0].rx_bytes_per_second, 200.0);
    assert_eq!(s.samples[0].tx_bytes_per_second, 50.0);
    s.observe(2, 4000, at(4000), &stats(600, 400));
    assert!(s.samples.is_empty());
    s.observe(2, 5000, at(5000), &stats(1, 2));
    assert!(s.samples.is_empty());
    for i in 1..=400u64 {
        s.observe(
            2,
            5000 + i as i64 * 1000,
            at(5000 + i * 1000),
            &stats(i + 1, i + 2),
        );
    }
    assert_eq!(s.samples.len(), 300);
    s.observe(2, 100, at(406_000), &stats(500, 600));
    assert_eq!(s.samples.len(), 300);
    assert_eq!(s.samples.back().unwrap().rx_bytes_per_second, 99.0);
}

#[test]
fn throughput_gap_preserves_history_and_explicitly_breaks_the_line() {
    let start = Instant::now();
    let at = |s| start + Duration::from_secs(s);
    let stats = |rx| TrafficStats {
        rx_bytes: rx,
        ..Default::default()
    };
    let mut series = ThroughputSeries::default();
    series.observe(1, 1000, at(1), &stats(10));
    series.observe(1, 2000, at(2), &stats(20));
    series.gap(at(3));
    assert_eq!(series.samples.len(), 1);
    series.observe(1, 4000, at(4), &stats(40));
    assert_eq!(
        series.samples.len(),
        1,
        "first success only establishes baseline"
    );
    series.observe(1, 5000, at(5), &stats(50));
    assert_eq!(series.samples.len(), 2);
    assert!(series.samples.back().unwrap().gap_before);
    assert_eq!(series.samples.back().unwrap().rx_bytes_per_second, 10.0);
    // A host-clock jump drops the rate but not recent local history.
    series.observe(1, 400_000, at(6), &stats(60));
    assert_eq!(series.samples.len(), 2);
    series.observe(1, 401_000, at(7), &stats(70));
    assert!(series.samples.back().unwrap().gap_before);
    series.gap(at(8));
    series.observe(1, 403_000, at(9), &stats(1));
    assert!(
        series.samples.is_empty(),
        "counter reset across gap clears history"
    );
    series.observe(1, 404_000, at(10), &stats(2));
    series.gap(at(311));
    assert!(
        series.samples.is_empty(),
        "history expires during a query gap"
    );
}

#[test]
fn throughput_missing_or_backward_host_clock_uses_monotonic_elapsed_time() {
    let start = Instant::now();
    let stats = |rx| TrafficStats {
        rx_bytes: rx,
        ..Default::default()
    };
    let mut series = ThroughputSeries::default();
    series.observe(1, 0, start, &stats(10));
    series.observe(1, 0, start + Duration::from_secs(2), &stats(50));
    series.observe(1, -1, start + Duration::from_secs(3), &stats(80));
    assert_eq!(series.samples[0].rx_bytes_per_second, 20.0);
    assert_eq!(series.samples[1].rx_bytes_per_second, 30.0);
    assert!(series.samples[1].at_unix_ms > series.samples[0].at_unix_ms);
}

#[test]
fn tray_toggles_start_and_stop_actions_and_labels_simple_instance() {
    let mut store = store(Role::Control);
    reducer::apply_snapshot(
        &mut store,
        snapshot(
            1,
            0,
            vec![
                view(1, Desired::Running, InstanceState::ReadyFull),
                view(2, Desired::Running, InstanceState::GaveUp),
                view(3, Desired::Stopped, InstanceState::Stopped),
                view(4, Desired::Running, InstanceState::Backoff),
                view(5, Desired::Running, InstanceState::Starting),
                view(6, Desired::Running, InstanceState::Waiting),
            ],
        ),
    );
    let prefs = UiPreferences {
        simple_instance: Some(id(1).parse().unwrap()),
        ..Default::default()
    };
    assert!(ProVm::derive(&store, &prefs).networks[0].simple);
    let tray = ProTrayModel::derive(&store);
    assert!(tray.networks[0].checked && tray.networks[0].enabled);
    assert!(tray.networks[1].checked && !tray.networks[1].enabled);
    assert!(matches!(
        ProTrayModel::toggle(&store, &InstanceId(id(1))),
        Some(UserCommand::SetDesired {
            desired: Desired::Stopped,
            ..
        })
    ));
    for n in 4..=6 {
        assert!(matches!(
            ProTrayModel::toggle(&store, &InstanceId(id(n))),
            Some(UserCommand::SetDesired {
                desired: Desired::Stopped,
                ..
            })
        ));
    }
    assert!(ProTrayModel::toggle(&store, &InstanceId(id(2))).is_none());
    assert!(matches!(
        ProTrayModel::toggle(&store, &InstanceId(id(3))),
        Some(UserCommand::SetDesired {
            desired: Desired::Running,
            ..
        })
    ));
    store.link = HostLink::Reconnecting { attempt: 1 };
    assert!(ProTrayModel::toggle(&store, &InstanceId(id(3))).is_none());
}

#[test]
fn saved_only_profiles_are_distinct_from_host_instances_and_tray_rows() {
    let mut store = store(Role::Control);
    reducer::apply_snapshot(
        &mut store,
        snapshot(
            1,
            0,
            vec![view(1, Desired::Stopped, InstanceState::Stopped)],
        ),
    );
    for n in 1..=2 {
        store.profiles.push(etd_app::Profile {
            instance_id: InstanceId(id(n)),
            spec: etd_contract::NetworkSpec {
                display_name: format!("saved-{n}"),
                ..Default::default()
            },
            updated_at: jiff::Timestamp::UNIX_EPOCH,
        });
    }
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert_eq!(vm.networks.len(), 2);
    assert!(!vm.networks[0].saved_only);
    assert_eq!(vm.networks[0].name, "net-1");
    assert!(vm.networks[1].saved_only);
    assert_eq!(vm.networks[1].name, "saved-2");
    assert_eq!(vm.networks[1].action, NetworkAction::None);
    assert_eq!(ProTrayModel::derive(&store).networks.len(), 1);
    store.sync = SyncState::Stale;
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert!(!vm.networks[1].saved_only);
    assert_eq!(vm.networks[1].dot, StatusDot::Stale);
}

#[test]
fn navigation_sorts_by_name_then_id() {
    let mut store = store(Role::Control);
    let mut instances = vec![
        view(1, Desired::Stopped, InstanceState::Stopped),
        view(2, Desired::Stopped, InstanceState::Stopped),
        view(3, Desired::Stopped, InstanceState::Stopped),
    ];
    for (entry, name) in instances.iter_mut().zip(["zulu", "alpha", "alpha"]) {
        entry
            .desired
            .as_mut()
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .display_name = name.into();
    }
    reducer::apply_snapshot(&mut store, snapshot(1, 0, instances));
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert_eq!(
        vm.networks
            .iter()
            .map(|row| row.id.clone())
            .collect::<Vec<_>>(),
        [InstanceId(id(2)), InstanceId(id(3)), InstanceId(id(1))]
    );
}

#[test]
fn peer_count_is_only_other_watched_ipv4_members() {
    let mut store = store(Role::Control);
    let mut first = view(1, Desired::Running, InstanceState::ReadyFull);
    first.status.as_mut().unwrap().management = ManagementAccess::Available as i32;
    let mut second = first.clone();
    second.desired.as_mut().unwrap().instance_id = id(2);
    second.status.as_mut().unwrap().instance_id = id(2);
    reducer::apply_snapshot(&mut store, snapshot(1, 0, vec![first, second]));
    let mut watched = etd_app::WatchedInstance::new(InstanceId(id(1)));
    watched.nodes = Some(vec![
        Node {
            is_self: true,
            ipv4_cidr: "10.0.0.1/24".into(),
            ..Default::default()
        },
        Node {
            ipv4_cidr: "10.0.0.2/24".into(),
            ..Default::default()
        },
        Node::default(),
        Node {
            ipv4_cidr: "not-an-address".into(),
            ..Default::default()
        },
    ]);
    store.watched = Some(watched);
    let vm = ProVm::derive(&store, &UiPreferences::default());
    assert_eq!(vm.networks[0].peer_count, Some(1));
    assert_eq!(vm.networks[1].peer_count, None);
}

#[test]
fn cleanup_count_is_shared_and_excludes_display_only_conflicts() {
    let mut store = store(Role::Control);
    store.reclaim.candidates = vec![Candidate::default(), Candidate::default()];
    store.reclaim.conflicts = vec![Conflict::default()];
    store.reclaim.instances = vec![
        InstanceReclaim {
            status: ReclaimStatus::Quarantined as i32,
            ..Default::default()
        },
        InstanceReclaim {
            status: ReclaimStatus::AwaitingConfirmation as i32,
            ..Default::default()
        },
    ];
    assert_eq!(
        ProVm::derive(&store, &UiPreferences::default()).cleanup_count,
        3
    );
    assert_eq!(ProTrayModel::derive(&store).pending_cleanup, 3);
}
