//! Public server picker, driven by fake state publications only.
use super::{
    harness::{FakeInstaller, FakeTray, TestHarness, connected_store},
    simple::harness,
};
use etd_app::{
    HostLink, UserCommand,
    simple::public_nodes::{
        PublicNode, PublicNodesError, PublicNodesState, public_nodes_available,
    },
};
use etd_contract::capability;
use gpui_kit::{AppContext as _, ScrollDelta, TestAppContext, point, px, test::TestWindowExt as _};

fn sample_nodes() -> Vec<PublicNode> {
    vec![
        PublicNode {
            name: "Community relay".into(),
            uri: "tcp://relay.example.invalid:11010".into(),
            region: Some("East".into()),
            allow_relay: true,
            load_percent: Some(20),
            latency_ms: Some(19),
        },
        PublicNode {
            name: "IPv6 relay".into(),
            uri: "wss://[2001:db9::1]:443".into(),
            region: None,
            allow_relay: false,
            load_percent: None,
            latency_ms: None,
        },
    ]
}

#[gpui_kit::test]
fn settings_picker_loads_explicitly_and_fills_only_the_server_field(cx: &mut TestAppContext) {
    cx.update(etd_ui::shell::MainView::enable_public_nodes_fixture);
    let h = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    h.push_store(store.clone(), cx);
    h.drain_commands();

    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-settings", cx);
        w.click("settings-servers", cx);
        w.click("settings-server-input", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input(
            "tcp://manual.example.invalid:11010 udp://second.example.invalid:11010",
            cx,
        );
        w.click("public-nodes-open", cx);
        assert!(w.find("public-nodes-not-loaded").visible());
        assert_ne!(w.find("public-nodes-refresh").disabled(), Some(true));
    })
    .unwrap();
    let commands = h.drain_commands();
    assert_eq!(
        commands
            .iter()
            .filter(|c| matches!(c, UserCommand::LoadPublicNodes))
            .count(),
        1
    );

    store.public_nodes = PublicNodesState::Loading;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("public-nodes-loading").visible());
        assert_eq!(w.find("public-nodes-refresh").disabled(), Some(true));
    })
    .unwrap();
    store.public_nodes = PublicNodesState::Ready(vec![]);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("public-nodes-empty").visible());
        w.click("public-nodes-refresh", cx);
    })
    .unwrap();
    assert_eq!(
        h.drain_commands()
            .iter()
            .filter(|c| matches!(c, UserCommand::LoadPublicNodes))
            .count(),
        1
    );

    store.public_nodes = PublicNodesState::Ready(sample_nodes());
    h.push_store(store, cx);
    // Publishing a result does not initiate a new request or connection.
    assert!(!h.drain_commands().iter().any(|c| matches!(
        c,
        UserCommand::LoadPublicNodes | UserCommand::ConnectSimple { .. } | UserCommand::Apply(_)
    )));
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find(("public-node-name", 0usize)).visible());
        assert!(w.find(("public-node-uri", 0usize)).visible());
        w.click("public-node-select-0", cx);
        assert_eq!(
            w.find("settings-server-input").value(),
            Some("tcp://manual.example.invalid:11010 udp://second.example.invalid:11010 tcp://relay.example.invalid:11010")
        );
    })
    .unwrap();
    let commands = h.drain_commands();
    assert_eq!(
        commands
            .iter()
            .filter(|c| matches!(c, UserCommand::ClosePublicNodes))
            .count(),
        1
    );
    assert!(
        !commands
            .iter()
            .any(|c| matches!(c, UserCommand::ConnectSimple { .. } | UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        w.click("public-nodes-open", cx);
        w.click("public-node-select-0", cx);
        assert_eq!(
            w.find("settings-server-input").value(),
            Some("tcp://manual.example.invalid:11010 udp://second.example.invalid:11010 tcp://relay.example.invalid:11010")
        );
    }).unwrap();
}

#[gpui_kit::test]
fn offline_picker_failure_keeps_manual_entry_and_back_cancels(cx: &mut TestAppContext) {
    cx.update(etd_ui::shell::MainView::enable_public_nodes_fixture);
    let h = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    h.push_store(store.clone(), cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-identity-header", cx);
        w.render_frame(cx);
        let viewport = w.find(("simple-scroll", 3usize)).bounds();
        let target = w.find("public-nodes-open").bounds();
        if !w.find("public-nodes-open").visible() {
            w.scroll(
                ("simple-scroll", 3usize),
                ScrollDelta::Pixels(point(px(0.), viewport.center().y - target.center().y)),
                cx,
            );
        }
        w.click("public-nodes-open", cx);
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::LoadPublicNodes))
    );

    let id = etd_app::new_instance_id();
    let mut active = store.clone();
    active.instances.insert(
        id.clone(),
        super::harness::make_entry(
            id.as_str(),
            "Joined elsewhere",
            etd_contract::InstanceState::ReadyFull,
            etd_contract::v1::ManagementAccess::Available,
            true,
        ),
    );
    active.public_nodes = PublicNodesState::Ready(sample_nodes());
    h.push_store(active, cx);
    cx.update(|cx| {
        h.controller.model.update(cx, |model, cx| {
            model.simple_instance = Some(id.clone());
            cx.notify();
        });
    });
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert_eq!(w.find("public-node-select-0").disabled(), Some(true));
    })
    .unwrap();

    store.link = HostLink::NoHost;
    store.public_nodes = PublicNodesState::Failed(PublicNodesError::Timeout);
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("public-nodes-error").visible());
        w.click("public-nodes-back", cx);
        w.render_frame(cx);
        assert!(w.try_find("public-nodes-picker").is_none());
        if w.try_find("simple-servers").is_none() {
            w.click("simple-identity-header", cx);
            w.render_frame(cx);
        }
        if !w.find("simple-servers").visible() {
            let viewport = w.find(("simple-scroll", 3usize)).bounds();
            let target = w.find("simple-servers").bounds();
            w.scroll(
                ("simple-scroll", 3usize),
                ScrollDelta::Pixels(point(px(0.), viewport.center().y - target.center().y)),
                cx,
            );
        }
        w.click("simple-servers", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input("tcp://manual.example.invalid:11010", cx);
        assert_eq!(
            w.find("simple-servers").value(),
            Some("tcp://manual.example.invalid:11010")
        );
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::ClosePublicNodes))
    );
}

#[gpui_kit::test]
fn disabled_directory_hides_both_entry_points(cx: &mut TestAppContext) {
    if public_nodes_available() {
        return;
    }
    let h = harness(cx);
    h.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-identity-header", cx);
        w.render_frame(cx);
        assert!(w.try_find("public-nodes-open").is_none());
        w.click("simple-settings", cx);
        w.click("settings-servers", cx);
        assert!(w.try_find("public-nodes-open").is_none());
        assert!(w.try_find("public-nodes-picker").is_none());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::LoadPublicNodes))
    );
}

#[gpui_kit::test]
fn picker_queue_failures_are_visible_and_retryable(cx: &mut TestAppContext) {
    cx.update(etd_ui::shell::MainView::enable_public_nodes_fixture);
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let (tx, rx) = async_channel::bounded(1);
    let h = TestHarness::with_commands(
        cx,
        Box::new(tray),
        installer,
        false,
        (tx.clone(), rx.clone()),
    );
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        h.controller.model.update(cx, |model, cx| {
            model.mode = Some(etd_app::ui_prefs::UiMode::Simple);
            model.service_installed = true;
            cx.notify();
        });
    });
    h.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-settings", cx);
        w.click("settings-servers", cx);
        h.drain_commands();
        tx.try_send(UserCommand::Refresh).unwrap();
        w.click("public-nodes-open", cx);
        assert!(w.find("public-nodes-not-loaded").visible());
        let full = w
            .find("public-nodes-queue-error")
            .label()
            .unwrap()
            .to_owned();
        assert_ne!(w.find("public-nodes-refresh").disabled(), Some(true));
        assert!(matches!(rx.try_recv(), Ok(UserCommand::Refresh)));
        w.click("public-nodes-refresh", cx);
        assert!(w.try_find("public-nodes-queue-error").is_none());
        assert!(matches!(rx.try_recv(), Ok(UserCommand::LoadPublicNodes)));
        rx.close();
        w.click("public-nodes-refresh", cx);
        let closed = w
            .find("public-nodes-queue-error")
            .label()
            .unwrap()
            .to_owned();
        assert_ne!(full, closed);
        assert_ne!(w.find("public-nodes-refresh").disabled(), Some(true));
    })
    .unwrap();
}
