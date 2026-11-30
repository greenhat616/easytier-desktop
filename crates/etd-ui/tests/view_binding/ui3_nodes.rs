//! Professional node projection and ownership of the actor's management poller.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{StateStore, UserCommand, WatchedInstance, window_tray::WindowInput};
use etd_contract::{
    InstanceId, InstanceState, capability,
    v1::{ManagementAccess, Node},
};
use gpui_kit::{AppContext as _, TestAppContext, px, size, test::TestWindowExt as _};

fn fixture(cx: &mut TestAppContext) -> (TestHarness, StateStore) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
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
    let mut watched = WatchedInstance::new(InstanceId("a".into()));
    watched.nodes = Some(vec![
        Node {
            peer_id: 70,
            hostname: "local".into(),
            is_self: true,
            ..Default::default()
        },
        Node {
            peer_id: 71,
            hostname: "remote".into(),
            ipv4_cidr: "192.0.2.71/24".into(),
            ipv6_cidr: "2001:db8::71/64".into(),
            latency_us: 18_000,
            loss_rate: 0.012,
            nat_type: "PortRestricted".into(),
            tunnels: vec!["udp".into(), "tcp".into()],
            cost: 2,
            rx_bytes: 4000,
            tx_bytes: 3000,
            version: "2.4.5".into(),
            is_self: false,
        },
    ]);
    store.watched = Some(watched);
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("btn-select-instance-a", cx);
        w.click("tab-nodes", cx);
        w.click("pro-open-members", cx);
    })
    .unwrap();
    (harness, store)
}

#[gpui_kit::test]
fn professional_popout_follows_live_selection_and_releases_only_its_watch(cx: &mut TestAppContext) {
    let (harness, mut store) = fixture(cx);
    let a = InstanceId("a".into());
    let b = InstanceId("b".into());
    let popout = harness.controller.members_window().unwrap();
    cx.update_window(harness.window, |_, w, cx| w.click("pro-open-members", cx))
        .unwrap();
    assert_eq!(harness.controller.members_window(), Some(popout));
    let commands = harness.drain_commands();
    assert!(commands.contains(&UserCommand::Watch(Some(a.clone()))));
    assert!(
        !commands
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::WatchMembers(_)))
    );
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("pro-members-window").visible());
        assert!(w.find("node-row-71").label().unwrap().contains("remote"));
    })
    .unwrap();
    cx.update(|cx| {
        harness
            .controller
            .handle_window_input(WindowInput::CloseRequested, cx)
    });
    assert_eq!(
        harness.drain_commands(),
        [UserCommand::WatchMembers(Some(a))]
    );
    cx.update(|cx| harness.controller.select_instance(Some(b.clone()), cx));
    assert_eq!(
        harness.drain_commands(),
        [UserCommand::WatchMembers(Some(b.clone()))]
    );
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("node-row-71").is_none());
    })
    .unwrap();
    let mut watched = WatchedInstance::new(b);
    watched.nodes = Some(vec![Node {
        peer_id: 99,
        hostname: "new-peer".into(),
        ..Default::default()
    }]);
    store.watched = Some(watched);
    harness.push_store(store, cx);
    assert!(harness.drain_commands().is_empty());
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("node-row-99").visible());
        w.click("pro-members-title-close", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(harness.drain_commands(), [UserCommand::WatchMembers(None)]);
    assert!(harness.controller.members_window().is_none());
}

#[gpui_kit::test]
fn full_node_columns_respond_to_width_visibility_and_mode(cx: &mut TestAppContext) {
    let (harness, _) = fixture(cx);
    let popout = harness.controller.members_window().unwrap();
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("node-row-70").label().unwrap().contains("self"));
        for (id, value) in [
            ("node-row-71-ipv4", "192.0.2.71/24"),
            ("node-row-71-ipv6", "2001:db8::71/64"),
            ("node-row-71-version", "2.4.5"),
            ("node-row-71-id", "71"),
            ("node-row-71-nat", "PortRestricted"),
            ("node-row-71-latency", "18.0 ms"),
            ("node-row-71-loss", "1.2%"),
            ("node-row-71-path", "Relayed ×2"),
        ] {
            assert_eq!(w.find(id).label(), Some(value));
        }
        assert!(
            w.find("node-row-71-tunnels")
                .label()
                .unwrap()
                .contains("udp")
        );
        assert!(
            w.find("node-row-71-traffic")
                .label()
                .unwrap()
                .contains("KiB")
        );
        w.click("nodes-columns", cx);
        w.click("nodes-toggle-nat", cx);
        assert!(w.try_find("nodes-table-header-nat").is_none());
        w.click("nodes-columns", cx);
        w.click("node-row-71-name", cx);
        assert!(w.find("node-row-71-details").visible());
    })
    .unwrap();
    cx.simulate_window_resize(popout, size(px(540.), px(500.)));
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        w.render_frame(cx);
        assert!(w.try_find("nodes-table-header-ipv6").is_none());
        assert!(w.try_find("nodes-table-header-version").is_none());
        assert!(w.try_find("nodes-table-header-id").is_none());
        assert!(w.find("nodes-table-header-ipv4").visible());
    })
    .unwrap();
    cx.update_window(harness.window, |_, w, cx| {
        w.click("pro-settings", cx);
        w.click("pro-simple-mode", cx);
        assert_eq!(
            harness.controller.model.read(cx).mode,
            Some(etd_app::ui_prefs::UiMode::Simple)
        );
    })
    .unwrap();
    assert!(harness.controller.members_window().is_none());
}

#[gpui_kit::test]
fn node_numeric_sort_and_open_row_survive_a_new_poll(cx: &mut TestAppContext) {
    let (harness, mut store) = fixture(cx);
    let popup = harness.controller.members_window().unwrap();
    let rows = store.watched.as_mut().unwrap().nodes.as_mut().unwrap();
    rows.push(Node {
        peer_id: 72,
        hostname: "third".into(),
        latency_us: 9_000,
        ..Default::default()
    });
    harness.push_store(store.clone(), cx);
    cx.update_window(popup, |_, w, cx| {
        w.render_frame(cx);
        w.click("nodes-table-header-latency", cx);
        assert!(w.find("node-row-72").bounds().top() < w.find("node-row-71").bounds().top());
        w.click("node-row-71-name", cx);
        assert!(w.try_find("node-row-71-details").is_some());
    })
    .unwrap();
    let rows = store.watched.as_mut().unwrap().nodes.as_mut().unwrap();
    rows.reverse();
    rows.iter_mut()
        .find(|r| r.peer_id == 71)
        .unwrap()
        .latency_us = 6_000;
    harness.push_store(store, cx);
    cx.update_window(popup, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("node-row-71-details").is_some());
        w.click("node-row-71-name", cx);
        assert!(w.find("node-row-71").bounds().top() < w.find("node-row-72").bounds().top());
    })
    .unwrap();
}
