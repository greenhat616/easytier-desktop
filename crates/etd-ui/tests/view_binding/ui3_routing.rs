//! Professional page selection and subscriptions through the real window controls.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{
    Profile, StateStore, TrayEvent, UserCommand,
    pro::telemetry::LogTarget,
    window_tray::{Visibility, WindowInput},
};
use etd_contract::{
    HostMode, InstanceId, InstanceState, NetworkSpec, Role, capability, v1::ManagementAccess,
};
use etd_ui::{DetailTab, Section};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

fn harness(cx: &mut TestAppContext) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    h
}

fn live_store() -> StateStore {
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::QUERY_NODES,
        capability::LOGS,
    ]);
    let live = make_entry(
        "live",
        "Office",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(live.id.clone(), live);
    store
}

#[gpui_kit::test]
fn saved_profile_is_selectable_without_polling_and_stays_selected_when_uploaded(
    cx: &mut TestAppContext,
) {
    let h = harness(cx);
    let mut store = live_store();
    let saved = InstanceId("saved".into());
    store.profiles.push(Profile {
        instance_id: saved.clone(),
        spec: NetworkSpec {
            display_name: "Design".into(),
            network_name: "design-lan".into(),
            ..Default::default()
        },
        updated_at: Default::default(),
    });
    h.push_store(store.clone(), cx);
    // A live network is the initial selection even if the local profile sorts first.
    assert_eq!(
        h.drain_commands(),
        [UserCommand::Watch(Some(InstanceId("live".into())))]
    );
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-saved", cx);
        assert_eq!(w.find("profile-row-saved").label(), Some("Design"));
        assert_eq!(w.find("btn-select-instance-saved").selected(), Some(true));
        assert!(w.try_find("tab-nodes").is_none());
        assert!(w.try_find("tab-logs").is_none());
        w.click("tab-configuration", cx);
        assert_eq!(
            h.controller.model.read(cx).detail_tab,
            DetailTab::Configuration
        );
    })
    .unwrap();
    assert_eq!(h.drain_commands(), [UserCommand::Watch(None)]);
    h.push_store(store.clone(), cx);
    assert!(h.drain_commands().is_empty());

    let live = make_entry(
        "saved",
        "Design",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(saved.clone(), live);
    h.push_store(store.clone(), cx);
    assert_eq!(
        h.drain_commands(),
        [UserCommand::Watch(Some(saved.clone()))]
    );
    cx.update_window(h.window, |_, w, cx| {
        assert_eq!(w.find("btn-select-instance-saved").selected(), Some(true));
        assert!(w.try_find("profile-row-saved").is_none());
        w.click("tab-logs", cx);
    })
    .unwrap();
    assert_eq!(
        h.drain_commands(),
        [UserCommand::WatchLogs(Some(LogTarget::Instance(
            saved.clone()
        )))]
    );
    store.instances.remove(&saved);
    h.push_store(store, cx);
    assert_eq!(
        h.drain_commands(),
        [UserCommand::Watch(None), UserCommand::WatchLogs(None)]
    );
    cx.update_window(h.window, |_, w, cx| {
        assert_eq!(w.find("profile-row-saved").label(), Some("Design"));
        assert!(w.try_find("tab-logs").is_none());
        assert_eq!(h.controller.model.read(cx).detail_tab, DetailTab::Overview);
    })
    .unwrap();
}

#[gpui_kit::test]
fn log_watches_follow_the_active_page_and_suspend_while_hidden(cx: &mut TestAppContext) {
    let h = harness(cx);
    let store = live_store();
    let id = InstanceId("live".into());
    h.push_store(store.clone(), cx);
    assert_eq!(h.drain_commands(), [UserCommand::Watch(Some(id.clone()))]);
    cx.update_window(h.window, |_, w, cx| {
        w.click("tab-logs", cx);
        w.click("tab-logs", cx);
        assert_eq!(
            h.drain_commands(),
            [UserCommand::WatchLogs(Some(LogTarget::Instance(
                id.clone()
            )))]
        );
        w.click("nav-host-logs", cx);
        w.click("nav-host-logs", cx);
        assert_eq!(
            h.controller.model.read(cx).active_section,
            Section::HostLogs
        );
        assert_eq!(
            h.drain_commands(),
            [
                UserCommand::Watch(None),
                UserCommand::WatchLogs(Some(LogTarget::Host))
            ]
        );
        w.click("btn-select-instance-live", cx);
        assert_eq!(h.controller.model.read(cx).detail_tab, DetailTab::Overview);
        assert_eq!(
            h.drain_commands(),
            [
                UserCommand::Watch(Some(id.clone())),
                UserCommand::WatchLogs(None)
            ]
        );
        w.click("tab-logs", cx);
        assert_eq!(
            h.drain_commands(),
            [UserCommand::WatchLogs(Some(LogTarget::Instance(
                id.clone()
            )))]
        );
    })
    .unwrap();
    h.push_store(store.clone(), cx);
    assert!(h.drain_commands().is_empty());
    cx.update(|cx| {
        h.controller
            .handle_window_input(WindowInput::CloseRequested, cx);
        assert_eq!(
            h.controller.window_tray_snapshot().visibility(),
            Visibility::HiddenToTray
        );
        assert_eq!(
            h.drain_commands(),
            [UserCommand::Watch(None), UserCommand::WatchLogs(None)]
        );
        h.controller.apply_store(store, cx);
        assert!(h.drain_commands().is_empty());
        h.controller
            .handle_window_input(WindowInput::Tray(TrayEvent::Activated), cx);
        assert_eq!(
            h.controller.window_tray_snapshot().visibility(),
            Visibility::Shown
        );
    });
    assert_eq!(
        h.drain_commands(),
        [
            UserCommand::Watch(Some(id.clone())),
            UserCommand::WatchLogs(Some(LogTarget::Instance(id)))
        ]
    );
}

#[gpui_kit::test]
fn service_access_page_is_removed_when_the_role_or_host_form_changes(cx: &mut TestAppContext) {
    let h = harness(cx);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::ADMIN_ALLOW_LIST,
        capability::ADMIN_CORES,
    ]);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("nav-access", cx);
        assert_eq!(h.controller.model.read(cx).active_section, Section::Access);
    })
    .unwrap();
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("nav-access").is_none());
        assert!(w.find("nav-cores").visible());
        assert_eq!(
            h.controller.model.read(cx).active_section,
            Section::Instances
        );
    })
    .unwrap();
    let host = store.negotiated.as_mut().unwrap();
    host.role = Role::Admin;
    host.host_mode = HostMode::User;
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("nav-access").is_none());
        assert!(w.find("pro-settings").visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn narrow_navigation_list_releases_the_hidden_page_watches(cx: &mut TestAppContext) {
    let h = harness(cx);
    h.push_store(live_store(), cx);
    let id = InstanceId("live".into());
    assert_eq!(h.drain_commands(), [UserCommand::Watch(Some(id.clone()))]);
    cx.simulate_window_resize(
        h.window,
        gpui_kit::size(gpui_kit::px(640.), gpui_kit::px(720.)),
    );
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("btn-select-instance-live").visible());
        assert!(w.try_find("tab-logs").is_none());
        assert_eq!(h.drain_commands(), [UserCommand::Watch(None)]);
        w.click("btn-select-instance-live", cx);
        w.click("tab-logs", cx);
        assert_eq!(
            h.drain_commands(),
            [
                UserCommand::Watch(Some(id.clone())),
                UserCommand::WatchLogs(Some(LogTarget::Instance(id)))
            ]
        );
        w.click("pro-back-networks", cx);
        assert!(w.try_find("tab-logs").is_none());
        assert_eq!(
            h.drain_commands(),
            [UserCommand::Watch(None), UserCommand::WatchLogs(None)]
        );
        w.click("nav-host-logs", cx);
        assert_eq!(
            h.drain_commands(),
            [UserCommand::WatchLogs(Some(LogTarget::Host))]
        );
        w.click("pro-back-networks", cx);
        assert_eq!(h.drain_commands(), [UserCommand::WatchLogs(None)]);
    })
    .unwrap();
}
