//! Instance list and management-detail bindings.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, connected_store, make_entry, negotiated_with,
};
use etd_app::UserCommand;
use etd_contract::v1::{ManagementAccess, Node, PeerTraffic, Route, TrafficStats};
use etd_contract::{Desired, HostMode, InstanceId, InstanceState, Role, capability};
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, TestAppContext};

#[gpui_kit::test]
fn instance_list_waiting_gave_up_and_cut_unconfirmed_bindings(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    for entry in [
        make_entry(
            "run",
            "Office Mesh",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            true,
        ),
        make_entry(
            "wait",
            "Deferred Net",
            InstanceState::Waiting,
            ManagementAccess::Pending,
            false,
        ),
        make_entry(
            "gave",
            "Flapping Net",
            InstanceState::GaveUp,
            ManagementAccess::Pending,
            false,
        ),
        make_entry(
            "cut",
            "Unconfirmed Net",
            InstanceState::CutUnconfirmed,
            ManagementAccess::Pending,
            false,
        ),
    ] {
        store.instances.insert(entry.id.clone(), entry);
    }
    harness.push_store(store.clone(), cx);
    let _ = harness.drain_commands();

    cx.update_window(harness.window, |_, window, cx| {
        // Each selected network retains its state, detail and lifecycle action.
        window.click("btn-select-instance-wait", cx);
        assert_eq!(
            window.find("state-waiting-wait").label(),
            Some("Waiting to start")
        );
        let mut waiting = window.within("waiting-detail-wait");
        assert!(waiting.find_all("infobar-details-text").is_empty());
        waiting.click("infobar-details-toggle", cx);
        window.render_frame(cx);
        assert!(
            window
                .within("waiting-detail-wait")
                .find("infobar-details-text")
                .label()
                .unwrap()
                .contains("Magic DNS")
        );
        window
            .within("waiting-detail-wait")
            .click("infobar-details-toggle", cx);
        window.render_frame(cx);
        assert!(
            window
                .within("waiting-detail-wait")
                .find_all("infobar-details-text")
                .is_empty()
        );
        window.click("btn-select-instance-gave", cx);
        assert_eq!(
            window.find("state-gave-up-gave").label(),
            Some("Stopped retrying")
        );
        window.click("btn-retry-start-gave", cx);
        window.click("btn-select-instance-cut", cx);
        assert_eq!(
            window.find("state-cut-unconfirmed-cut").label(),
            Some("Cut, unconfirmed")
        );

        // Global "Cut, unconfirmed · retry" banner is shown.
        let banner = window.find("banner-cut-unconfirmed");
        assert!(banner.visible());
        assert!(banner.label().unwrap().contains("Cut, unconfirmed · retry"));

        // Action buttons emit the expected UserCommands.
        window.click("btn-retry-confirm-cut", cx);
        window.click("btn-select-instance-run", cx);
        window.click("btn-stop-run", cx);
    })
    .unwrap();

    let cmds = harness.drain_commands();
    assert!(cmds.contains(&UserCommand::RetryStart(InstanceId("gave".into()))));
    assert!(cmds.contains(&UserCommand::RetryConfirmStop(InstanceId("cut".into()))));
    assert!(cmds.contains(&UserCommand::SetDesired {
        instance: InstanceId("run".into()),
        desired: Desired::Stopped,
    }));
    let waiting = store.instances.get_mut(&InstanceId("wait".into())).unwrap();
    waiting.notice.as_mut().unwrap().message.clear();
    waiting.status.as_mut().unwrap().message = "original status reason".into();
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-select-instance-wait", cx);
        let mut waiting = window.within("waiting-detail-wait");
        waiting.click("infobar-details-toggle", cx);
        window.render_frame(cx);
        assert_eq!(
            window
                .within("waiting-detail-wait")
                .find("infobar-details-text")
                .label(),
            Some("original status reason")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn nodes_routes_traffic_pages_hide_when_capability_absent(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    // Host exposes ONLY query.nodes (no routes, no traffic).
    let mut store = connected_store(&[capability::INSTANCES, capability::QUERY_NODES]);
    let entry = make_entry(
        "n1",
        "Primary",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(entry.id.clone(), entry);
    harness.push_store(store.clone(), cx);

    cx.update_window(harness.window, |_, window, _cx| {
        assert_eq!(window.find("tab-overview").selected(), Some(true));
        assert!(window.try_find("tab-nodes").is_some());
        assert!(window.try_find("tab-routes").is_none());
        assert!(window.try_find("tab-traffic").is_none());
    })
    .unwrap();

    // Now advertise all three capabilities and attach watched management data.
    store.negotiated = Some(negotiated_with(
        HostMode::Service,
        Role::Control,
        &[
            capability::INSTANCES,
            capability::QUERY_NODES,
            capability::QUERY_ROUTES,
            capability::QUERY_TRAFFIC,
        ],
    ));
    store.watched = Some(etd_app::WatchedInstance {
        id: InstanceId("n1".into()),
        nodes: Some(vec![Node {
            peer_id: 7,
            hostname: "peer-seven".into(),
            ipv4_cidr: "10.144.144.7/24".into(),
            latency_us: 12_500,
            loss_rate: 0.0,
            nat_type: "FullCone".into(),
            tunnels: vec!["udp".into()],
            ..Node::default()
        }]),
        routes: Some(vec![Route {
            peer_id: 8,
            hostname: "peer-eight".into(),
            ipv4_cidr: "10.144.144.8/24".into(),
            next_hop_peer_id: 7,
            cost: 1,
            path_latency_us: 14_000,
            ..Route::default()
        }]),
        traffic: Some(TrafficStats {
            rx_bytes: 2048,
            tx_bytes: 4096,
            rx_packets: 10,
            tx_packets: 20,
            peers: vec![PeerTraffic {
                peer_id: 7,
                rx_bytes: 2048,
                tx_bytes: 4096,
            }],
        }),
        throughput: Default::default(),
        errors: Vec::new(),
    });
    harness.push_store(store.clone(), cx);

    cx.update_window(harness.window, |_, window, cx| {
        window.click("tab-nodes", cx);
        assert!(
            window
                .find("node-row-7")
                .label()
                .unwrap()
                .contains("peer-seven")
        );

        window.press("right", cx);
        window.render_frame(cx);
        assert_eq!(window.find("tab-routes").focused(), Some(true));
        assert_eq!(window.find("tab-routes").selected(), Some(true));
        assert_eq!(window.find("tab-nodes").selected(), Some(false));
        assert!(
            window
                .find("route-row-8")
                .label()
                .unwrap()
                .contains("peer-eight")
        );

        window.click("tab-traffic", cx);
        assert!(
            window
                .find("traffic-totals")
                .label()
                .unwrap()
                .contains("2.0 KiB")
        );
        assert!(window.try_find("traffic-peer-7").is_some());
    })
    .unwrap();

    // Removing query.traffic hides the tab and returns the view to Overview.
    store.negotiated = Some(negotiated_with(
        HostMode::Service,
        Role::Control,
        &[capability::INSTANCES],
    ));
    harness.push_store(store.clone(), cx);

    cx.update_window(harness.window, |_, window, _cx| {
        assert!(window.try_find("tab-nodes").is_none());
        assert!(window.try_find("tab-routes").is_none());
        assert!(window.try_find("tab-traffic").is_none());
        assert!(window.try_find("page-overview").is_some());
    })
    .unwrap();

    // When host has capability but instance is DenyAll, page shows unavailable notice.
    store.negotiated = Some(negotiated_with(
        HostMode::Service,
        Role::Control,
        &[capability::INSTANCES, capability::QUERY_NODES],
    ));
    store
        .instances
        .get_mut(&InstanceId("n1".into()))
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .management = ManagementAccess::DenyAll as i32;
    harness.push_store(store, cx);

    cx.update_window(harness.window, |_, window, cx| {
        window.click("tab-nodes", cx);
        assert!(
            window
                .find("page-nodes")
                .label()
                .unwrap()
                .contains("the background service has blocked access to its kernel details")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn selecting_a_network_flies_its_name_and_tabs_slide_in_reading_order(cx: &mut TestAppContext) {
    use std::time::Duration;

    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::QUERY_NODES]);
    for id in ["a", "b"] {
        let entry = make_entry(
            id,
            id,
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        );
        store.instances.insert(entry.id.clone(), entry);
    }
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, w, cx| {
        cx.set_reduce_motion(false);
        w.render_frame(cx);
        w.click("btn-select-instance-b", cx);
        w.render_frame(cx);
        w.render_frame(cx);
        assert!(w.find("connected-flight").visible());
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(500));
    cx.update_window(harness.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("connected-flight").is_none());
        let origin = w.find("detail-scroll-0").bounds().left();
        w.click("tab-nodes", cx);
        w.render_frame(cx);
        assert!(w.find("detail-scroll-1").bounds().left() > origin);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(500));
    cx.update_window(harness.window, |_, w, cx| {
        w.render_frame(cx);
        let origin = w.find("detail-scroll-1").bounds().left();
        w.click("tab-overview", cx);
        w.render_frame(cx);
        assert!(w.find("detail-scroll-0").bounds().left() < origin);
    })
    .unwrap();
}
