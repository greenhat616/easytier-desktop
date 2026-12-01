//! Professional status and local join refusals exercised through visible controls.
use super::{
    harness::{FakeInstaller, FakeTray, TestHarness, connected_store},
    simple,
};
use etd_app::{HostLink, UserCommand};
use etd_contract::{HostPhase, Role, capability};
use etd_ui::Section;
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

#[gpui_kit::test]
fn verified_role_and_diagnostic_phase_update_the_banner_and_log_action(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[capability::INSTANCES, capability::LOGS]);
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("pro-view-only").visible());
        let status = w.find("header-host-status").bounds();
        assert!(status.right() <= w.find("app-header").bounds().right());
        w.click("header-host-status", cx);
        assert!(w.find("pro-host-status-panel").visible());
    })
    .unwrap();
    // The flyout takes keyboard focus on the next window update.
    cx.run_until_parked();
    cx.update_window(h.window, |_, w, cx| {
        w.press("escape", cx);
        assert!(w.try_find("pro-host-status-panel").is_none());
    })
    .unwrap();
    store.phase = HostPhase::DiagnosticOnly;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("pro-diagnostic").visible());
        w.click("pro-open-host-logs", cx);
        assert_eq!(
            h.controller.model.read(cx).active_section,
            Section::HostLogs
        );
    })
    .unwrap();
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|c| c != capability::LOGS);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("pro-diagnostic").visible());
        assert!(w.try_find("pro-open-host-logs").is_none());
    })
    .unwrap();
    store.link = HostLink::Reconnecting { attempt: 1 };
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("pro-diagnostic").is_none());
        assert!(w.try_find("pro-view-only").is_none());
        assert!(w.try_find("pro-open-host-logs").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn a_narrow_title_bar_keeps_host_commands_in_the_status_flyout(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(connected_store(&[capability::INSTANCES]), cx);
    cx.simulate_window_resize(
        h.window,
        gpui_kit::size(gpui_kit::px(500.), gpui_kit::px(720.)),
    );
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("header-host-status").visible());
        assert!(w.try_find("btn-refresh").is_none());
        w.click("header-host-status", cx);
        assert!(
            w.within("pro-host-status-panel")
                .find("btn-refresh")
                .visible()
        );
        w.click("btn-refresh", cx);
    })
    .unwrap();
    assert!(h.drain_commands().contains(&UserCommand::Refresh));
}

#[gpui_kit::test]
fn pending_room_click_shows_feedback_and_sends_only_the_first_join(cx: &mut TestAppContext) {
    let h = simple::harness(cx);
    h.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-room", cx);
        w.input("Weekend room", cx);
        w.click("simple-primary", cx);
        w.click("simple-primary", cx);
        assert!(w.find("simple-join-pending").visible());
        w.click("simple-join-feedback-dismiss", cx);
        assert!(w.try_find("simple-join-pending").is_none());
    })
    .unwrap();
    assert_eq!(
        h.drain_commands()
            .iter()
            .filter(|c| matches!(c, UserCommand::ConnectSimple { .. }))
            .count(),
        1
    );
}

#[gpui_kit::test]
fn retry_buttons_require_current_permission_for_the_original_command(cx: &mut TestAppContext) {
    use super::harness::make_entry;
    use etd_app::{Failure, Operation, OperationKind, OperationStatus};
    use etd_contract::{InstanceState, RequestId, v1::ManagementAccess};

    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ]);
    store.connection_generation = Some(1);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: store.negotiated.as_ref().unwrap().stream_id.clone(),
        ..Default::default()
    });
    let cut = make_entry(
        "cut",
        "Stopped network",
        InstanceState::CutUnconfirmed,
        ManagementAccess::Pending,
        false,
    );
    store.instances.insert(cut.id.clone(), cut);
    store.operations.push(Operation {
        request_id: RequestId("reclaim-request".into()),
        kind: OperationKind::ResolveCandidates,
        instance: None,
        status: OperationStatus::Unconfirmed(Failure::Call(etd_client::CallError::Unavailable(
            "Lost reply".into(),
        ))),
    });
    for (role, phase, exited, can_confirm_stop, can_retry_admin) in [
        (Role::Viewer, HostPhase::Serving, false, false, false),
        (Role::Admin, HostPhase::DiagnosticOnly, false, false, false),
        (Role::Admin, HostPhase::Serving, true, false, false),
        (Role::Control, HostPhase::Serving, false, true, false),
        (Role::Admin, HostPhase::Serving, false, true, true),
    ] {
        store.negotiated.as_mut().unwrap().role = role;
        store.phase = phase;
        store.session_host_exited = exited;
        h.push_store(store.clone(), cx);
        cx.update_window(h.window, |_, w, _| {
            assert_eq!(
                w.find("btn-banner-retry-confirm-cut").disabled() == Some(true),
                !can_confirm_stop
            );
            assert_eq!(
                w.find("btn-op-retry-reclaim-request").disabled() == Some(true),
                !can_retry_admin
            );
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn stopped_connection_manager_preserves_the_room_and_explains_the_failure(cx: &mut TestAppContext) {
    let h = simple::harness(cx);
    h.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    let window = h.window;
    drop(h); // Closing the fake actor's command receiver leaves the live window intact.
    cx.update_window(window, |_, w, cx| {
        w.click("simple-room", cx);
        w.input("Weekend room", cx);
        w.click("simple-password", cx);
        let password = etd_app::new_instance_id().0;
        w.input(&password, cx);
        w.click("simple-primary", cx);
        let banner = w.find("background-stopped");
        assert!(banner.visible());
        assert!(!banner.label().unwrap().contains(&password));
        assert_eq!(w.find("simple-room").value(), Some("Weekend room"));
        assert!(w.find("simple-password").value().is_none());
    })
    .unwrap();
}
