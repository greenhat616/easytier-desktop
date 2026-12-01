//! Public server picker, driven by fake state publications only.
use super::{harness::connected_store, simple::harness};
use etd_app::{
    HostLink, UserCommand,
    simple::public_nodes::{PublicNode, PublicNodesError, PublicNodesState},
};
use etd_contract::capability;
use gpui_kit::{AppContext as _, ScrollDelta, TestAppContext, point, px, test::TestWindowExt as _};

fn sample_nodes() -> Vec<PublicNode> {
    vec![
        PublicNode {
            name: "Community relay".into(),
            uri: "tcp://relay.example.invalid:11010".into(),
            region: Some("East".into()),
            latency_ms: Some(19),
        },
        PublicNode {
            name: "IPv6 relay".into(),
            uri: "wss://[2001:db8::1]:443".into(),
            region: None,
            latency_ms: None,
        },
    ]
}

#[gpui_kit::test]
fn settings_picker_loads_explicitly_and_fills_only_the_server_field(cx: &mut TestAppContext) {
    let h = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    h.push_store(store.clone(), cx);
    h.drain_commands();

    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-settings", cx);
        w.click("settings-servers", cx);
        w.click("public-nodes-open", cx);
        assert!(w.find("public-nodes-loading").visible());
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
            Some("tcp://relay.example.invalid:11010")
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
}

#[gpui_kit::test]
fn offline_picker_failure_keeps_manual_entry_and_back_cancels(cx: &mut TestAppContext) {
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

    store.link = HostLink::NoHost;
    store.public_nodes = PublicNodesState::Failed(PublicNodesError::Timeout);
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("public-nodes-error").visible());
        w.click("public-nodes-back", cx);
        w.render_frame(cx);
        assert!(w.try_find("public-nodes-picker").is_none());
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
