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
    v1::{CoreEntry, CoreSupport, TrafficStats},
};
use etd_testkit::fakes::host::FakeHostClient;
use std::collections::BTreeSet;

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
    let stats = |rx, tx| TrafficStats {
        rx_bytes: rx,
        tx_bytes: tx,
        ..Default::default()
    };
    s.observe(1, 1000, &stats(100, 200));
    assert!(s.samples.is_empty());
    s.observe(1, 3000, &stats(500, 300));
    assert_eq!(s.samples[0].rx_bytes_per_second, 200.0);
    assert_eq!(s.samples[0].tx_bytes_per_second, 50.0);
    s.observe(2, 4000, &stats(600, 400));
    assert!(s.samples.is_empty());
    s.observe(2, 5000, &stats(1, 2));
    assert!(s.samples.is_empty());
    for i in 1..=400u64 {
        s.observe(2, 5000 + i as i64 * 1000, &stats(i + 1, i + 2));
    }
    assert_eq!(s.samples.len(), 300);
    s.observe(2, 100, &stats(500, 600));
    assert!(s.samples.is_empty());
}

#[test]
fn tray_only_toggles_stable_host_rows_and_labels_simple_instance() {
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
}
