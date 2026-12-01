//! Network editor and its password control.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, make_entry,
};
use etd_app::{SUGGESTED_LISTENERS, Secret, SecretInput, UserCommand};
use etd_contract::v1::ManagementAccess;
use etd_contract::{Desired, InstanceId, InstanceState, capability};
use etd_ui::SecretMode;
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, TestAppContext};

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
            let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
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
    }
}
