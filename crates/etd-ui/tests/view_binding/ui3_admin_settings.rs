//! The professional S4/F6 surface uses fake desktop ports and a verified host snapshot.
use super::harness::{FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store};
use etd_app::UserCommand;
use etd_contract::{EventCursor, HostPhase, Role, capability};
use etd_ui::Section;
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};
use std::sync::atomic::Ordering;

#[gpui_kit::test]
fn settings_preserves_log_navigation_and_locks_changes_after_a_permission_change(
    cx: &mut TestAppContext,
) {
    let (tray, _, _) = FakeTray::available();
    let (installer, installs) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::LOGS,
        capability::ADMIN_PURGE,
    ]);
    store.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    store.connection_generation = Some(1);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("pro-settings", cx);
        assert!(w.find("pro-admin-settings").visible());
        for id in [
            "settings-launch-at-login",
            "settings-member-notifications",
            "pro-settings-close-to-tray",
        ] {
            assert!(w.try_find(id).is_some(), "{id}");
        }
        assert_ne!(w.find("theme-light").disabled(), Some(true));
        assert_ne!(w.find("pro-purge-data").disabled(), Some(true));
        click_scrolled(w, "pro-settings-page", "pro-purge-data", cx);
        w.click("pro-purge-confirm-close", cx);
        click_scrolled(w, "pro-settings-page", "pro-purge-data", cx);
        w.click("pro-purge-confirm-primary", cx);
        click_scrolled(w, "pro-settings-page", "settings-uninstall-service", cx);
        assert!(w.try_find("settings-confirm-uninstall").is_some());
    })
    .unwrap();
    let expected = etd_app::pro::vm::AdminGuard::capture(&store)
        .unwrap()
        .confirm_purge();
    let purges: Vec<_> = h
        .drain_commands()
        .into_iter()
        .filter_map(|c| match c {
            UserCommand::PurgeAllData { confirmation } => Some(confirmation),
            _ => None,
        })
        .collect();
    assert_eq!(purges, vec![expected]);
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "pro-settings-page", "pro-purge-data", cx);
    })
    .unwrap();
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(store.clone(), cx);
    // Restoring the role in the same session must not revive an earlier confirmation.
    store.negotiated.as_mut().unwrap().role = Role::Admin;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("pro-purge-confirm-primary").is_none());
        w.click("pro-purge-confirm-close", cx);
    })
    .unwrap();
    for (role, phase, banner) in [
        (Role::Viewer, HostPhase::Serving, "pro-view-only"),
        (Role::Admin, HostPhase::DiagnosticOnly, "pro-diagnostic"),
    ] {
        store.negotiated.as_mut().unwrap().role = role;
        store.phase = phase;
        h.push_store(store.clone(), cx);
        cx.update_window(h.window, |_, w, cx| {
            assert!(w.find(banner).visible());
            assert!(w.try_find("settings-confirm-uninstall").is_none());
            for id in ["settings-uninstall-service", "pro-purge-data"] {
                assert_eq!(w.find(id).disabled(), Some(true), "{id}");
            }
            for id in ["theme-dark", "simple-language-2", "pro-simple-mode"] {
                assert_ne!(w.find(id).disabled(), Some(true), "{id}");
            }
            click_scrolled(w, "pro-settings-page", "theme-light", cx);
            assert!(!gpui_kit::component::Theme::global(cx).is_dark());
            click_scrolled(w, "pro-settings-page", "theme-dark", cx);
            assert!(gpui_kit::component::Theme::global(cx).is_dark());
            click_scrolled(w, "pro-settings-page", "settings-uninstall-service", cx);
            assert!(w.try_find("settings-confirm-uninstall").is_none());
        })
        .unwrap();
        cx.update(|cx| h.controller.request_service_install(cx));
    }
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "pro-settings-page", "pro-settings-host-logs", cx);
        assert_eq!(
            h.controller.model.read(cx).active_section,
            Section::HostLogs
        );
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(installs.load(Ordering::SeqCst), 0);
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::PurgeAllData { .. }))
    );
}
