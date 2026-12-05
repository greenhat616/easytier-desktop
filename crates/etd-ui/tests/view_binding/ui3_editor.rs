//! Network editor and its password control.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, expand_editor_groups,
    make_entry,
};
use etd_app::{SUGGESTED_LISTENERS, Secret, SecretInput, UserCommand};
use etd_contract::v1::ManagementAccess;
use etd_contract::{Desired, InstanceId, InstanceState, capability};
use etd_ui::SecretMode;
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, TestAppContext};

#[gpui_kit::test]
fn new_network_leads_with_basic_fields_and_folds_the_groups(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(harness.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        w.render_frame(cx);
        let first_group = w.find("editor-identity").bounds().origin.y;
        for id in [
            "editor-display-name",
            "editor-network-name",
            "editor-row-network_secret",
            "editor-ipv4-cidr",
            "editor-dhcp",
            "editor-row-peers",
        ] {
            assert!(w.find(id).bounds().origin.y < first_group, "{id}");
        }
        // TOML transfer and the running-change check act on a saved network.
        assert!(w.try_find("editor-toml-toolbar").is_none());
        assert!(w.try_find("runtime-check").is_none());
        assert_eq!(w.find("editor-peers-group-header").expanded(), Some(false));
        assert!(w.try_find("editor-routes-summary").is_some());
        click_scrolled(w, "network-editor-scroll", "editor-peers-group-header", cx);
        assert_eq!(w.find("editor-peers-group-header").expanded(), Some(true));
        assert!(w.try_find("editor-peers-group-summary").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn a_failed_save_unfolds_the_groups_so_the_named_field_is_reachable(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(harness.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        w.render_frame(cx);
        assert_eq!(w.find("editor-performance-header").expanded(), Some(false));
        // The network name is empty, so the draft is refused locally.
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.find("editor-validation-error").visible());
        for id in ["editor-peers-group-header", "editor-performance-header"] {
            assert_eq!(w.find(id).expanded(), Some(true), "{id}");
        }
    })
    .unwrap();
}

#[gpui_kit::test]
fn whole_number_fields_are_number_boxes_that_step_by_one(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(harness.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        expand_editor_groups(w, cx);
        click_scrolled(w, "network-editor-scroll", "editor-mtu", cx);
        w.input("1380", cx);
        click_scrolled(w, "network-editor-scroll", "editor-mtu-Increase", cx);
        assert_eq!(w.find("editor-mtu").value(), Some("1381"));
        click_scrolled(w, "network-editor-scroll", "editor-socks5-port", cx);
        w.input("65535", cx);
        // NumberBox clamps a step to its range.
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-socks5-port-Increase",
            cx,
        );
        assert_eq!(w.find("editor-socks5-port").value(), Some("65535"));
    })
    .unwrap();
}

#[gpui_kit::test]
fn editor_never_stores_secret_and_uses_suggested_11010_listeners_without_faketcp(
    cx: &mut TestAppContext,
) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let existing = make_entry(
        "exist",
        "Existing Net",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    store.instances.insert(existing.id.clone(), existing);
    harness.push_store(store, cx);
    let _ = harness.drain_commands();

    // 1. Create a new network: enter secret + apply suggested 11010 listeners.
    let secret = etd_app::new_instance_id().0;
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-new-network", cx);
        click_scrolled(window, "network-editor-scroll", "editor-display-name", cx);
        window.input("Mesh Alpha", cx);
        click_scrolled(window, "network-editor-scroll", "editor-network-name", cx);
        window.input("alpha-net", cx);
        click_scrolled(
            window,
            "network-editor-scroll",
            "secret-mode-replacement",
            cx,
        );
        window.input(&secret, cx);
        expand_editor_groups(window, cx);
        click_scrolled(
            window,
            "network-editor-scroll",
            "btn-suggested-listeners",
            cx,
        );
        window.click("editor-submit-start", cx);
    })
    .unwrap();

    let cmds = harness.drain_commands();
    let applied = cmds.iter().find_map(|cmd| match cmd {
        UserCommand::Apply(draft) => Some(draft.as_ref()),
        _ => None,
    });
    let draft = applied.expect("expected Apply command");
    assert_eq!(draft.spec.get().display_name, "Mesh Alpha");
    assert_eq!(draft.spec.get().network_name, "alpha-net");
    assert_eq!(draft.spec.get().network_secret, None);
    assert_eq!(draft.secret, SecretInput::Set(Secret::new(secret)));
    assert_eq!(draft.desired, Desired::Running);

    let expected_listeners: Vec<String> = SUGGESTED_LISTENERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(draft.spec.get().listeners, expected_listeners);
    assert!(
        draft
            .spec
            .get()
            .listeners
            .iter()
            .all(|uri| !uri.contains("faketcp")),
        "faketcp must never be in suggested listeners"
    );

    // Secret input must be scrubbed immediately after submit.
    cx.update(|cx| {
        let secret_empty = harness
            .view
            .read(cx)
            .editor
            .secret
            .replacement()
            .is_none_or(|input| input.read(cx).value().is_empty());
        assert!(secret_empty, "secret input was not cleared");
    });

    // 2. Edit existing instance with network_secret_set=true: defaults to Keep, empty input.
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-select-instance-exist", cx);
        window.click("btn-edit-exist", cx);
    })
    .unwrap();

    cx.update(|cx| {
        let view = harness.view.read(cx);
        assert_eq!(view.editor.secret.mode(), SecretMode::Keep);
        assert!(view.editor.secret.replacement().is_none());
    });

    cx.update_window(harness.window, |_, window, cx| {
        window.click("editor-submit-save", cx);
    })
    .unwrap();

    let edit_cmds = harness.drain_commands();
    let edit_draft = edit_cmds
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft.as_ref()),
            _ => None,
        })
        .expect("expected Apply on edit");
    assert_eq!(edit_draft.instance_id, InstanceId("exist".into()));
    assert_eq!(edit_draft.secret, SecretInput::Keep);

    // 3. Edit again and choose Clear Secret.
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-edit-exist", cx);
        click_scrolled(window, "network-editor-scroll", "secret-mode-2", cx);
        window.click("editor-submit-save", cx);
    })
    .unwrap();

    let clear_cmds = harness.drain_commands();
    let clear_draft = clear_cmds
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft.as_ref()),
            _ => None,
        })
        .expect("expected Apply on clear");
    assert_eq!(clear_draft.secret, SecretInput::Clear);
}

#[gpui_kit::test]
fn leaving_the_editor_section_scrubs_the_secret_and_rejects_a_stale_submit(
    cx: &mut TestAppContext,
) {
    stale_submit_after_leaving_editor(cx, false);
}

#[gpui_kit::test]
fn leaving_pro_mode_scrubs_the_editor_secret_and_rejects_a_stale_submit(cx: &mut TestAppContext) {
    stale_submit_after_leaving_editor(cx, true);
}

fn stale_submit_after_leaving_editor(cx: &mut TestAppContext, leave_mode: bool) {
    use etd_app::ui_prefs::UiMode;
    use etd_ui::Section;

    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::RECLAIM]),
        cx,
    );
    let secret = etd_app::new_instance_id().0;
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-new-network", cx);
        click_scrolled(window, "network-editor-scroll", "editor-network-name", cx);
        window.input("draft-network", cx);
        click_scrolled(
            window,
            "network-editor-scroll",
            "secret-mode-replacement",
            cx,
        );
        window.input(&secret, cx);
        let editor = &harness.view.read(cx).editor;
        assert!(
            editor
                .secret
                .replacement()
                .unwrap()
                .read(cx)
                .value()
                .as_ref()
                == secret.as_str()
        );

        if leave_mode {
            // Keep the underlying Editor section to exercise the independent mode guard.
            harness.controller.model.update(cx, |model, cx| {
                model.mode = Some(UiMode::Simple);
                cx.notify();
            });
            window.render_frame(cx);
            assert!(window.find("simple-lobby").visible());
            assert_eq!(
                harness.controller.model.read(cx).active_section,
                Section::Editor
            );
        } else {
            window.click("nav-reclaim", cx);
            assert_eq!(
                harness.controller.model.read(cx).active_section,
                Section::Reclaim
            );
        }
        assert!(window.try_find("editor-submit-start").is_none());
        assert!(
            harness
                .view
                .read(cx)
                .editor
                .secret
                .replacement()
                .is_none_or(|input| input.read(cx).value().is_empty())
        );

        // A click captured by the departed editor must recheck the current route.
        harness.view.update(cx, |view, cx| {
            view.submit_editor(Desired::Running, window, cx)
        });
    })
    .unwrap();
    assert!(
        !harness
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
}

#[gpui_kit::test]
fn open_editor_cannot_submit_after_the_host_becomes_read_only(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES]);
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.input("test-network", cx);
    })
    .unwrap();
    for role_change in [true, false] {
        store.negotiated.as_mut().unwrap().role = if role_change {
            etd_contract::Role::Viewer
        } else {
            etd_contract::Role::Admin
        };
        store.phase = if role_change {
            etd_contract::HostPhase::Serving
        } else {
            etd_contract::HostPhase::DiagnosticOnly
        };
        harness.push_store(store.clone(), cx);
        cx.update_window(harness.window, |_, w, cx| {
            for id in ["editor-submit-save", "editor-submit-start"] {
                assert_eq!(w.find(id).disabled(), Some(true));
                w.click(id, cx);
            }
            assert!(w.find("network-editor-view").visible());
        })
        .unwrap();
        assert!(
            !harness
                .drain_commands()
                .iter()
                .any(|c| matches!(c, UserCommand::Apply(_)))
        );
    }
}

#[gpui_kit::test]
fn offline_editor_saves_a_secret_free_local_profile_without_starting(cx: &mut TestAppContext) {
    use etd_app::{HostLink, StateStore};
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    h.push_store(connected_store(&[capability::INSTANCES]), cx);
    let secret = etd_app::new_instance_id().0;
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.input("offline-room", cx);
        click_scrolled(w, "network-editor-scroll", "secret-mode-replacement", cx);
        w.input(&secret, cx);
    })
    .unwrap();
    h.push_store(
        StateStore {
            link: HostLink::NoHost,
            ..Default::default()
        },
        cx,
    );
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        assert_eq!(w.find("editor-save-local").label(), Some("Save locally"));
        assert_eq!(w.find("editor-submit-start").disabled(), Some(true));
        assert_eq!(w.find("editor-secret-hint").label(), Some("A local save does not include the network secret; enter it when applying to the background service"));
        assert!(w.try_find("secret-mode-replacement").is_none());
        assert_eq!(w.find("secret-mode-0").disabled(), Some(true));
        // The previously painted online action cannot become a local save.
        h.view
            .update(cx, |v, cx| v.submit_editor(Desired::Stopped, w, cx));
        w.click("editor-submit-start", cx);
        assert!(h.drain_commands().is_empty());
        w.click("editor-save-local", cx);
        assert!(
            h.view
                .read(cx)
                .editor
                .secret
                .replacement()
                .is_none_or(|input| input.read(cx).value().is_empty())
        );
    })
    .unwrap();
    let commands = h.drain_commands();
    let [UserCommand::SaveProfile { instance_id, spec }] = commands.as_slice() else {
        panic!("expected one local profile save");
    };
    assert!(!instance_id.as_str().is_empty());
    assert_eq!(spec.get().network_name, "offline-room");
    assert!(spec.get().network_secret.is_none() && !spec.get().network_secret_set);
}

#[gpui_kit::test]
fn offline_saved_profile_can_be_edited_and_deleted_locally(cx: &mut TestAppContext) {
    use etd_app::{HostLink, Profile};
    use etd_contract::{NetworkSpec, v1::NetworkFlags};
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES]);
    store.link = HostLink::Reconnecting { attempt: 1 };
    let id = etd_app::new_instance_id();
    store.profiles.push(Profile {
        instance_id: id.clone(),
        spec: NetworkSpec {
            network_name: "offline-room".into(),
            ipv6_cidr: Some("fd00::2/64".into()),
            flags: Some(NetworkFlags {
                multi_thread: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        updated_at: Default::default(),
    });
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        let edit = gpui_kit::SharedString::from(format!("btn-load-profile-{}", id.0));
        assert_eq!(w.find(edit.clone()).label(), Some("Edit locally"));
        w.click(edit, cx);
        click_scrolled(w, "network-editor-scroll", "editor-display-name", cx);
        w.input("Renamed room", cx);
        w.click("editor-save-local", cx);
        w.click(
            gpui_kit::SharedString::from(format!("btn-delete-profile-{}", id.0)),
            cx,
        );
    })
    .unwrap();
    let cmds = h.drain_commands();
    let [
        UserCommand::SaveProfile { instance_id, spec },
        UserCommand::DeleteProfile(deleted),
    ] = cmds.as_slice()
    else {
        panic!("expected local edit and delete only");
    };
    assert_eq!(instance_id, &id);
    assert_eq!(deleted, &id);
    assert_eq!(spec.get().display_name, "Renamed room");
    assert_eq!(spec.get().flags.as_ref().unwrap().multi_thread, Some(true));
    assert_eq!(spec.get().ipv6_cidr.as_deref(), Some("fd00::2/64"));
    assert!(!spec.get().network_secret_set);
}

#[gpui_kit::test]
fn local_save_keeps_the_draft_when_the_background_actor_is_unavailable(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    h.push_store(etd_app::StateStore::default(), cx);
    let window = h.window;
    drop(h);
    cx.update_window(window, |_, w, cx| {
        w.click("btn-new-network", cx);
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.input("kept-offline", cx);
        w.click("editor-save-local", cx);
        assert!(w.find("network-editor-view").visible());
        assert_eq!(w.find("editor-network-name").value(), Some("kept-offline"));
        assert!(w.find("editor-validation-error").visible());
        assert!(w.find("background-stopped").visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn offline_save_is_replaced_by_a_separate_host_action_on_reconnect(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    h.push_store(etd_app::StateStore::default(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.input("draft", cx);
        assert!(w.find("editor-save-local").visible());
        assert!(w.try_find("editor-submit-save").is_none());
    })
    .unwrap();
    h.push_store(connected_store(&[capability::INSTANCES]), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("editor-save-local").is_none());
        assert!(w.find("editor-submit-save").visible());
        assert_eq!(w.find("editor-network-name").value(), Some("draft"));
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::SaveProfile { .. } | UserCommand::Apply(_)))
    );
}

#[test]
fn all_registry_rows_have_localized_labels() {
    for row in etd_app::pro::fields::FIELDS {
        let key = format!("UI3-editor.{}", row.i18n_key);
        assert!(include_str!("../../locales/UI3-editor.en.yml").contains(&format!("{key}:")));
        assert!(include_str!("../../locales/UI3-editor.zh-CN.yml").contains(&format!("{key}:")));
    }
}

#[gpui_kit::test]
fn saved_only_first_apply_requires_an_explicit_secret_choice(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let id = etd_app::new_instance_id();
    store.profiles.push(etd_app::Profile {
        instance_id: id.clone(),
        spec: etd_contract::NetworkSpec {
            network_name: "saved-only".into(),
            ..Default::default()
        },
        updated_at: Default::default(),
    });
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click(
            gpui_kit::SharedString::from(format!("btn-load-profile-{}", id.0)),
            cx,
        );
        assert_eq!(h.view.read(cx).editor.secret.mode(), SecretMode::Set);
        w.click("editor-submit-save", cx);
        assert!(w.find("editor-validation-error").visible());
        assert!(h.drain_commands().is_empty());
        click_scrolled(w, "network-editor-scroll", "secret-mode-1", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    assert!(
        matches!(h.drain_commands().as_slice(), [UserCommand::Apply(draft)]
        if draft.instance_id == id && draft.secret == SecretInput::Clear)
    );
}

#[gpui_kit::test]
fn all_base_fields_roundtrip_without_exposing_the_secret(cx: &mut TestAppContext) {
    use etd_contract::v1::{NetworkFlags, PortForward, TransportProtocol, network_spec::Ipv4};
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut entry = make_entry(
        "all",
        "Mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.hostname = "node".into();
    spec.ipv4 = Some(Ipv4::Ipv4Cidr("192.0.2.10/24".into()));
    spec.mtu = 1300;
    spec.socks5_port = 1234;
    spec.peers = vec!["https://relay.example.invalid/discovery".into()];
    spec.listeners = vec!["tcp://0.0.0.0:11010".into()];
    spec.proxy_cidrs = vec!["198.51.100.0/24".into()];
    spec.exit_nodes = vec!["192.0.2.1".into()];
    spec.enable_exit_node = true;
    spec.magic_dns = true;
    spec.public_ipv6_provider = true;
    spec.port_forwards = vec![PortForward {
        protocol: TransportProtocol::Tcp as i32,
        bind: "127.0.0.1:1234".into(),
        destination: "192.0.2.1:1235".into(),
    }];
    spec.flags = Some(NetworkFlags {
        latency_first: true,
        disable_encryption: true,
        enable_kcp_proxy: true,
        enable_quic_proxy: true,
        disable_p2p: true,
        disable_udp_hole_punching: true,
        relay_all_peer_rpc: true,
        private_mode: true,
        disable_ipv6: true,
        use_smoltcp: true,
        multi_thread: Some(false),
        bind_device: Some(false),
        compression: "zstd".into(),
        ..Default::default()
    });
    let expected = etd_app::SecretFreeSpec::new(spec.clone());
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-all", cx);
        w.click("btn-edit-all", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let cmds = h.drain_commands();
    let draft = cmds
        .iter()
        .find_map(|c| match c {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("expected Apply");
    assert_eq!(draft.spec.get(), expected.get());
    assert_eq!(draft.secret, SecretInput::Keep);
}

#[gpui_kit::test]
fn compression_select_changes_the_submitted_algorithm(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let entry = make_entry(
        "select",
        "Mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        false,
    );
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-select", cx);
        w.click("btn-edit-select", cx);
        click_scrolled(w, "network-editor-scroll", "editor-compression", cx);
        w.click("editor-compression-item-2", cx);
        assert_eq!(w.find("editor-compression").value(), Some("zstd"));
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let commands = h.drain_commands();
    let draft = commands
        .iter()
        .find_map(|command| match command {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("expected Apply");
    assert_eq!(draft.spec.get().flags.as_ref().unwrap().compression, "zstd");
}

#[gpui_kit::test]
fn peer_clear_control_marks_only_the_unchanged_peer(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut entry = make_entry(
        "peer",
        "Mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    let peer = "https://relay.example.invalid/discovery";
    spec.peers = vec![peer.into()];
    let mut expected = etd_app::SecretFreeSpec::new(spec.clone());
    assert!(expected.request_peer_credential_clear(peer));
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-peer", cx);
        w.click("btn-edit-peer", cx);
        click_scrolled(w, "network-editor-scroll", "editor-peer-clear-0", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let cmds = h.drain_commands();
    let draft = cmds
        .iter()
        .find_map(|c| match c {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("expected Apply");
    assert_eq!(draft.spec, expected);
    assert_eq!(draft.spec.get().peers, [peer]);
}

#[gpui_kit::test]
fn composer_append_does_not_slide_existing_peer_rows(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut entry = make_entry(
        "compose",
        "Mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        false,
    );
    entry.desired.as_mut().unwrap().spec.as_mut().unwrap().peers =
        vec!["tcp://relay.example.invalid:11010".into()];
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        cx.set_reduce_motion(false);
        w.click("btn-select-instance-compose", cx);
        w.click("btn-edit-compose", cx);
        click_scrolled(w, "network-editor-scroll", "editor-compose-peer", cx);
        w.click("editor-peer-composer-host", cx);
        w.input("second.example.invalid", cx);
        w.render_frame(cx);
        let offset = w.find("editor-peer-0").bounds().origin.y
            - w.find("editor-row-peers").bounds().origin.y;
        w.click("editor-compose-peer-add", cx);
        // One layout frame detects the movement, the next paints a slide if
        // a list generation was incorrectly advanced during the append.
        w.render_frame(cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-peer-composer-host").is_none());
        assert!(w.try_find("editor-peer-1").is_some());
        assert_eq!(
            w.find("editor-peer-0").bounds().origin.y
                - w.find("editor-row-peers").bounds().origin.y,
            offset,
            "composer closure must not shift an existing row relative to its list"
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn extended_config_cannot_be_sent_through_the_base_apply_path(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut entry = make_entry(
        "ext",
        "Extended",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        false,
    );
    entry
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .ipv6_cidr = Some("fd00::2/64".into());
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-ext", cx);
        w.click("btn-edit-ext", cx);
        assert!(w.find("editor-toc-rail").visible());
        assert!(w.try_find("editor-toc-expander").is_none());
        assert_eq!(
            w.find("editor-current-ipv6_cidr").label(),
            Some("fd00::2/64")
        );
        for id in [
            "editor-current-dhcpv6",
            "editor-current-ipv6_public_addr_auto",
        ] {
            assert_eq!(w.find(id).label(), Some("Default"), "{id}");
        }
        for row in etd_app::pro::fields::FIELDS {
            assert_eq!(
                w.find_all(gpui_kit::SharedString::from(format!(
                    "editor-row-{}",
                    row.id
                )))
                .len(),
                1,
                "expected exactly one {}",
                row.id
            );
        }
        w.click("editor-submit-save", cx);
        assert!(w.find("editor-validation-error").visible());
        assert!(
            w.find("editor-validation-error")
                .label()
                .unwrap()
                .contains("IPv6 address")
        );
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
}

#[gpui_kit::test]
fn host_rejection_marks_the_correct_field_until_a_new_apply(cx: &mut TestAppContext) {
    use etd_app::{Failure, Operation, OperationKind, OperationStatus};
    use etd_client::CallError;
    use etd_contract::{ErrorCode, RequestId, v1::ErrorDetail};
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let entry = make_entry(
        "rejected",
        "Mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        false,
    );
    let id = entry.id.clone();
    store.instances.insert(id.clone(), entry);
    store.operations.push(Operation {
        request_id: RequestId("failed-apply".into()),
        kind: OperationKind::Apply,
        instance: Some(id.clone()),
        status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            features: vec!["windows.magic_dns".into(), "unknown-feature".into()],
            message: "unstructured diagnostic".into(),
            ..Default::default()
        }))),
    });
    h.push_store(store.clone(), cx);
    // Evict the operation from the bounded history. The last field error is
    // still available for this instance without retaining host text.
    store.operations.clear();
    h.push_store(store.clone(), cx);
    h.controller.model.update(cx, |model, cx| {
        model.simple_instance = Some(id.clone());
        cx.notify();
    });
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-rejected", cx);
        w.click("btn-edit-rejected", cx);
        let mark = w.find("editor-rejected-magic_dns");
        assert!(
            mark.label()
                .unwrap()
                .starts_with("Rejected by background service:")
        );
        assert!(!mark.label().unwrap().contains("unstructured diagnostic"));
        assert!(w.try_find("editor-rejected-hostname").is_none());
        assert_eq!(
            w.find("editor-network-name").label(),
            Some("Network name (room name) *")
        );
    })
    .unwrap();
    store.operations.push(Operation {
        request_id: RequestId("next-apply".into()),
        kind: OperationKind::Apply,
        instance: Some(id),
        status: OperationStatus::Queued,
    });
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("editor-rejected-magic_dns").is_none());
    })
    .unwrap();
}

#[test]
fn icon_asset_source_serves_eye_svg() {
    use gpui_kit::AssetSource as _;

    let bytes = etd_ui::assets::FluentAssets
        .load("icons/eye.svg")
        .expect("asset source should not error")
        .expect("icons/eye.svg must be embedded for Input::mask_toggle()");
    let svg = std::str::from_utf8(&bytes).expect("icons/eye.svg should be valid UTF-8");
    assert!(
        svg.contains("<svg"),
        "expected SVG markup for icons/eye.svg"
    );
}

/// Gallery evidence uses the same fake bridge and never starts a host.
#[gpui_kit::test]
fn advertised_extended_rows_and_new_rejection_remain_in_the_editor(cx: &mut TestAppContext) {
    use etd_app::{Failure, Operation, OperationKind, OperationStatus, pro::telemetry::LoadState};
    use etd_client::CallError;
    use etd_contract::{
        ErrorCode, RequestId,
        v1::{CoreEntry, CoreSupport, ErrorDetail, ListCoresResponse},
    };
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::CONFIG_IPV6_CIDR,
        capability::CONFIG_SECURE_MODE,
        capability::CONFIG_CREDENTIAL,
    ]);
    store.connection_generation = Some(1);
    store.default_core_version = "fake-profile".into();
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: store.default_core_version.clone(),
        cores: vec![CoreEntry {
            version: store.default_core_version.clone(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: [
                capability::CONFIG_IPV6_CIDR,
                capability::CONFIG_SECURE_MODE,
                capability::CONFIG_CREDENTIAL,
            ]
            .map(str::to_owned)
            .to_vec(),
            ..Default::default()
        }],
    });
    h.push_store(store.clone(), cx);
    h.drain_commands();
    let material = etd_app::new_instance_id().0;
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-new-network", cx);
        expand_editor_groups(w, cx);
        assert!(w.try_find("editor-current-ipv6_cidr").is_none());
        assert!(w.try_find("editor-current-manual_routes").is_some());
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.input("new-mesh", cx);
        click_scrolled(w, "network-editor-scroll", "secret-mode-1", cx);
        click_scrolled(w, "network-editor-scroll", "editor-secure-source-2", cx);
        assert!(w.try_find("credential-replacement").is_none());
        click_scrolled(w, "network-editor-scroll", "credential-0", cx);
        click_scrolled(w, "network-editor-scroll", "credential-replacement", cx);
        w.input(&material, cx);
        click_scrolled(w, "network-editor-scroll", "editor-ipv6-cidr", cx);
        w.input("fd00::2/64", cx);
    })
    .unwrap();
    let mut resyncing = store.clone();
    resyncing.sync = etd_app::SyncState::Stale;
    h.push_store(resyncing, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("credential-replacement").is_none());
        assert!(w.try_find("editor-current-credential").is_some());
    })
    .unwrap();
    let mut loading = store.clone();
    loading.cores = LoadState::Loading;
    h.push_store(loading, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("credential-replacement").is_none());
    })
    .unwrap();
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("credential-replacement").is_some());
        w.click("editor-submit-save", cx);
        assert_eq!(w.find("editor-submit-save").disabled(), Some(true));
        assert!(w.try_find("credential-replacement").is_none());
    })
    .unwrap();
    let commands = h.drain_commands();
    let draft = commands
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("Apply");
    assert_eq!(draft.spec.get().ipv6_cidr.as_deref(), Some("fd00::2/64"));
    assert_eq!(
        draft.extended_secrets.credential,
        Some(SecretInput::Set(Secret::new(material.clone())))
    );
    assert!(etd_contract::configuration_secrets(draft.spec.get()).is_empty());
    assert!(!format!("{draft:?}").contains(&material));
    store.operations.push(Operation {
        request_id: RequestId("new-rejected".into()),
        kind: OperationKind::Apply,
        instance: Some(draft.instance_id.clone()),
        status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            features: vec!["ipv6_cidr".into()],
            ..Default::default()
        }))),
    });
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        // A rejected text row shows the reason as the field's invalid message.
        let message = (gpui_kit::ElementId::from("editor-ipv6-cidr"), "message");
        assert!(
            w.find(message)
                .label()
                .unwrap()
                .starts_with("Rejected by background service:")
        );
        assert!(w.try_find("editor-rejected-ipv6_cidr").is_none());
        assert_ne!(w.find("editor-submit-save").disabled(), Some(true));
        assert!(w.try_find("credential-replacement").is_none());
    })
    .unwrap();
    // A new verified connection, even with the same host and core, does not
    // inherit the replacement input. A transient read on it cannot revive it.
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "credential-0", cx);
        click_scrolled(w, "network-editor-scroll", "credential-replacement", cx);
        w.input(&material, cx);
    })
    .unwrap();
    store.connection_generation = Some(2);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("credential-replacement").is_none());
        assert!(w.try_find("editor-current-credential").is_none());
    })
    .unwrap();
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "credential-0", cx);
        click_scrolled(w, "network-editor-scroll", "credential-replacement", cx);
        w.input(&material, cx);
    })
    .unwrap();
    let mut revoked = store.clone();
    revoked.cores = LoadState::Loading;
    revoked
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|cap| cap != capability::CONFIG_CREDENTIAL);
    h.push_store(revoked, cx);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("credential-replacement").is_none());
        assert!(w.try_find("editor-current-credential").is_none());
    })
    .unwrap();
    store.default_core_version = "unknown".into();
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("editor-current-ipv6_cidr").is_some());
        assert!(w.try_find("credential-replacement").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn all_advertised_1_1_rows_roundtrip_with_write_only_material_and_expiry(cx: &mut TestAppContext) {
    use etd_app::pro::{
        fields::{Availability, FIELDS},
        telemetry::LoadState,
    };
    use etd_contract::v1::{
        CoreEntry, CoreSupport, ListCoresResponse, ManagedCredential, ManagedCredentials,
        NetworkFlags, OwnKeys, ProxyNetwork, ProxyNetworks, SecureMode, StringList,
        secure_mode::KeySource,
    };
    let config_caps = FIELDS
        .iter()
        .filter_map(|row| match row.availability {
            Availability::Core(cap) => Some(cap),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut caps = vec![capability::INSTANCES, capability::TUN];
    caps.extend(config_caps.iter().copied());
    let mut store = connected_store(&caps);
    store.default_core_version = "all-advertised-fake".into();
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: store.default_core_version.clone(),
        cores: vec![CoreEntry {
            version: store.default_core_version.clone(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: config_caps.into_iter().map(str::to_owned).collect(),
            ..Default::default()
        }],
    });
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut entry = make_entry(
        "extended",
        "Extended",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    let material = etd_app::new_instance_id().0;
    spec.ipv4 = Some(etd_contract::v1::network_spec::Ipv4::Dhcp(true));
    spec.dhcp_ipv4_cidr = Some("192.0.2.0/24".into());
    spec.ipv6_cidr = Some("fd00::2/64".into());
    spec.mapped_listeners = vec!["tcp://192.0.2.2:11010".into()];
    spec.stun_servers = Some(StringList { values: vec![] });
    spec.stun_servers_v6 = Some(StringList {
        values: vec!["stun.example.invalid:3478".into()],
    });
    spec.tcp_stun_servers = Some(StringList { values: vec![] });
    spec.relay_network_whitelist = Some(StringList {
        values: vec!["mesh".into()],
    });
    spec.manual_routes = Some(StringList {
        values: vec!["192.0.2.0/24".into()],
    });
    spec.proxy_networks = Some(ProxyNetworks {
        values: vec![ProxyNetwork {
            cidr: "192.0.2.0/24".into(),
            mapped_cidr: Some("198.51.100.0/24".into()),
        }],
    });
    spec.tcp_whitelist = vec!["80".into()];
    spec.udp_whitelist = vec!["53".into()];
    spec.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::OwnKeys(OwnKeys {
            private_key: Some(material.clone()),
            public_key: Some(material.clone()),
            ..Default::default()
        })),
    });
    spec.managed_credentials = Some(ManagedCredentials {
        values: vec![ManagedCredential {
            credential_id: "example".into(),
            credential_secret: Some(material.clone()),
            groups: vec!["group".into()],
            allow_relay: true,
            allowed_proxy_cidrs: vec!["192.0.2.0/24".into()],
            expiry_unix: 2_100_000_123,
            reusable: None,
            secret_set: true,
        }],
    });
    spec.flags = Some(NetworkFlags {
        default_protocol: Some("udp".into()),
        encryption_algorithm: Some("aes-gcm".into()),
        p2p_only: true,
        lazy_p2p: true,
        need_p2p: true,
        disable_tcp_hole_punching: true,
        disable_sym_hole_punching: true,
        disable_upnp: true,
        disable_relay_data: true,
        prefer_peer_relay: true,
        disable_relay_kcp: true,
        disable_relay_quic: true,
        enable_relay_foreign_network_kcp: true,
        enable_relay_foreign_network_quic: true,
        foreign_relay_bps_limit: Some(0),
        instance_recv_bps_limit: Some(1),
        multi_thread_count: Some(4),
        disable_kcp_input: true,
        disable_quic_input: true,
        enable_udp_fec: true,
        enable_udp_fec_kcp: true,
        enable_udp_fec_quic: true,
        ..Default::default()
    });
    let clean = etd_app::SecretFreeSpec::new(spec.clone());
    store.instances.insert(entry.id.clone(), entry);
    h.push_store(store, cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-extended", cx);
        w.click("btn-edit-extended", cx);
        for row in FIELDS
            .iter()
            .filter(|row| matches!(row.availability, Availability::Core(_)))
        {
            assert!(
                w.try_find(gpui_kit::SharedString::from(format!(
                    "editor-current-{}",
                    row.id
                )))
                .is_none(),
                "locked: {}",
                row.id
            );
        }
        assert!(w.try_find("private_key-replacement").is_none());
        assert!(w.try_find("public_key-replacement").is_none());
        assert!(w.try_find("editor-managed-secret-replacement").is_none());
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let commands = h.drain_commands();
    let draft = commands
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("Apply");
    assert_eq!(draft.spec.get(), clean.get());
    assert_eq!(draft.extended_secrets.private_key, Some(SecretInput::Keep));
    assert_eq!(draft.extended_secrets.public_key, Some(SecretInput::Keep));
    assert_eq!(
        draft.extended_secrets.managed.get("example"),
        Some(&SecretInput::Keep)
    );
    assert!(!format!("{draft:?}").contains(&material));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn capture_editor_screenshots() {
    use etd_app::AppBridge;
    use etd_ui::{MainView, UiController};
    use gpui_kit::{
        Bounds, HeadlessAppContext, WindowBounds, WindowOptions,
        platform::{current_headless_renderer, current_platform},
        px, size,
    };
    use std::{path::PathBuf, sync::Arc};

    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    for (locale, theme, width) in [
        ("en", "light", 1200.),
        ("en", "dark", 1200.),
        ("zh-CN", "light", 680.),
    ] {
        let mut cx = HeadlessAppContext::with_platform(
            current_platform(true).text_system(),
            Arc::new(etd_ui::assets::FluentAssets),
            current_headless_renderer,
        );
        let (cmd_tx, _cmd_rx) = async_channel::unbounded();
        let (_state_tx, state_rx) = async_channel::bounded(1);
        let (tray, _, _) = FakeTray::available();
        let (installer, _) = FakeInstaller::ok();
        let handle = cx.update(|cx| {
            gpui_kit::init(cx);
            etd_ui::i18n::init(Some(locale));
            etd_ui::theme::install_palette(cx);
            let controller = UiController::new_for_window(
                AppBridge {
                    commands: cmd_tx,
                    states: state_rx,
                },
                None,
                Box::new(tray),
                installer,
                false,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            use etd_app::pro::telemetry::LoadState;
            use etd_contract::v1::{CoreEntry, CoreSupport, ListCoresResponse};
            let config_caps = [
                capability::CONFIG_DHCP_IPV4_CIDR,
                capability::CONFIG_IPV6_CIDR,
                capability::CONFIG_DEFAULT_PROTOCOL,
                capability::CONFIG_STUN_SERVERS,
                capability::CONFIG_PROXY_NETWORK_MAPPING,
                capability::CONFIG_DISABLE_RELAY_DATA,
                capability::CONFIG_PREFER_PEER_RELAY,
                capability::CONFIG_RELAY_NETWORK_WHITELIST,
                capability::CONFIG_FOREIGN_RELAY_CONTROLS,
                capability::CONFIG_P2P_POLICY,
                capability::CONFIG_MULTI_THREAD_COUNT,
                capability::CONFIG_ENCRYPTION_ALGORITHM,
                capability::CONFIG_DISABLE_KCP_INPUT,
                capability::CONFIG_DISABLE_QUIC_INPUT,
                capability::CONFIG_UDP_FEC,
                capability::CONFIG_INSTANCE_RECV_BPS_LIMIT,
            ];
            let mut caps = vec![
                capability::INSTANCES,
                capability::TUN,
                capability::ADMIN_CORES,
            ];
            caps.extend(config_caps);
            let mut store = connected_store(&caps);
            store.default_core_version = "gallery-profile".into();
            store.cores = LoadState::Loaded(ListCoresResponse {
                default_version: store.default_core_version.clone(),
                cores: vec![CoreEntry {
                    version: store.default_core_version.clone(),
                    support: CoreSupport::Profiled as i32,
                    config_capabilities: config_caps.map(str::to_owned).to_vec(),
                    ..Default::default()
                }],
            });
            let mut entry = make_entry(
                "demo",
                "Office mesh",
                InstanceState::Stopped,
                ManagementAccess::Pending,
                true,
            );
            let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
            spec.peers = vec!["tcp://relay.example.invalid:11010".into()];
            spec.listeners = vec!["udp://0.0.0.0:11010".into()];
            spec.proxy_cidrs = vec!["192.0.2.0/24".into()];
            spec.port_forwards = vec![etd_contract::v1::PortForward {
                protocol: etd_contract::v1::TransportProtocol::Tcp as i32,
                bind: "127.0.0.1:1234".into(),
                destination: "192.0.2.1:1235".into(),
            }];
            store.instances.insert(entry.id.clone(), entry);
            controller.apply_store(store, cx);
            cx.set_reduce_motion(true);
            let (handle, _) = gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds {
                        origin: Default::default(),
                        size: size(px(width), px(900.)),
                    })),
                    focus: false,
                    show: false,
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| MainView::new(controller, window, cx)),
            )
            .unwrap();
            handle
        });
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.click("pro-settings", cx);
            let dark = theme == "dark";
            click_scrolled(
                window,
                "pro-settings-page",
                if dark { "theme-dark" } else { "theme-light" },
                cx,
            );
            assert_eq!(gpui_kit::component::Theme::global(cx).is_dark(), dark);
            if window.try_find("pro-back-networks").is_some() {
                window.click("pro-back-networks", cx);
            }
            window.click("btn-select-instance-demo", cx);
            window.click("btn-edit-demo", cx);
            window.render_frame(cx);
            if width >= 1000. {
                assert!(window.find("editor-toc-rail").visible());
            } else {
                assert!(window.find("editor-toc-expander-header").visible());
            }
        })
        .unwrap();
        for group in [
            "identity",
            "address",
            "peers-group",
            "routes",
            "services",
            "dns",
            "wireguard",
            "acl",
            "relay",
            "p2p",
            "performance",
        ] {
            let header = gpui_kit::SharedString::from(format!("editor-{group}-header"));
            cx.update_window(handle, |_, w, cx| {
                for _ in 0..8 {
                    let viewport = w.find("network-editor-scroll").bounds();
                    let bounds = w.find(header.clone()).bounds();
                    let delta = viewport.origin.y + px(12.) - bounds.origin.y;
                    if delta.abs() < px(2.) {
                        break;
                    }
                    w.scroll(
                        "network-editor-scroll",
                        gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), delta)),
                        cx,
                    );
                    w.render_frame(cx);
                }
                assert!(w.find(header.clone()).visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("pro-editor-{locale}-{theme}-{group}.png")))
                .unwrap();
            if group == "peers-group" {
                cx.update_window(handle, |_, w, cx| {
                    click_scrolled(w, "network-editor-scroll", "editor-compose-peer", cx);
                    w.render_frame(cx);
                })
                .unwrap();
                cx.capture_screenshot(handle)
                    .unwrap()
                    .save(output.join(format!("pro-editor-{locale}-{theme}-peer-composer.png")))
                    .unwrap();
                cx.update_window(handle, |_, w, cx| {
                    w.click("editor-compose-peer-cancel", cx);
                })
                .unwrap();
            }
            // Cover the remainder of groups taller than the viewport rather
            // than hiding lower rows in the screenshot evidence.
            for part in 2..=6 {
                let group_id = gpui_kit::SharedString::from(format!("editor-{group}"));
                let advanced = cx
                    .update_window(handle, |_, w, cx| {
                        let viewport = w.find("network-editor-scroll").bounds();
                        let prior = w.find(group_id.clone()).bounds();
                        let remaining = prior.origin.y + prior.size.height
                            - viewport.origin.y
                            - viewport.size.height;
                        if remaining <= px(1.) {
                            return false;
                        }
                        let distance = remaining.min(viewport.size.height - px(64.));
                        w.scroll(
                            "network-editor-scroll",
                            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), -distance)),
                            cx,
                        );
                        w.render_frame(cx);
                        w.find(group_id).bounds().origin.y < prior.origin.y
                    })
                    .unwrap();
                if !advanced {
                    break;
                }
                cx.capture_screenshot(handle)
                    .unwrap()
                    .save(output.join(format!(
                        "pro-editor-{locale}-{theme}-{group}-part-{part}.png"
                    )))
                    .unwrap();
            }
        }
        // A new network opens with the basic card first and the groups folded.
        cx.update_window(handle, |_, w, cx| {
            w.click("editor-cancel", cx);
            w.render_frame(cx);
            if w.try_find("btn-new-network").is_none() {
                w.click("pro-back-networks", cx);
                w.render_frame(cx);
            }
            w.click("btn-new-network", cx);
            w.render_frame(cx);
        })
        .unwrap();
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("pro-editor-new-{locale}-{theme}.png")))
            .unwrap();
    }
}
