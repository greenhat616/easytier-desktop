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
        window.click("editor-display-name", cx);
        window.input("Mesh Alpha", cx);
        window.click("editor-network-name", cx);
        window.input("alpha-net", cx);
        window.click("editor-network-secret", cx);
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
        let secret_val = harness.view.read(cx).editor.network_secret.read(cx).value();
        assert!(secret_val.is_empty(), "secret input was not cleared");
    });

    // 2. Edit existing instance with network_secret_set=true: defaults to Keep, empty input.
    cx.update_window(harness.window, |_, window, cx| {
        window.click("btn-select-instance-exist", cx);
        window.click("btn-edit-exist", cx);
    })
    .unwrap();

    cx.update(|cx| {
        let view = harness.view.read(cx);
        assert_eq!(view.editor.secret_mode, SecretMode::Keep);
        assert!(view.editor.network_secret.read(cx).value().is_empty());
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
        window.click("secret-mode-clear", cx);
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
        window.click("editor-network-name", cx);
        window.input("draft-network", cx);
        window.click("editor-network-secret", cx);
        window.input(&secret, cx);
        let editor = &harness.view.read(cx).editor;
        assert!(editor.network_secret.read(cx).value().as_ref() == secret.as_str());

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
                .network_secret
                .read(cx)
                .value()
                .is_empty()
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
        w.click("editor-network-name", cx);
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
