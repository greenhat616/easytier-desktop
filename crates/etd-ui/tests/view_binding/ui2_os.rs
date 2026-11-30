//! Desktop notification and launch-at-login bindings.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{StateStore, TrayEvent, WatchedInstance, ui_prefs::UiMode, window_tray::WindowInput};
use etd_contract::{
    InstanceId, InstanceState, capability,
    v1::{ManagementAccess, Node},
};
use etd_ui::{
    i18n::Diagnostic,
    shell::platform::{DesktopFeature, DesktopPlatform},
};
use gpui_kit::TestAppContext;
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Default)]
struct ToastRecorder {
    sent: Mutex<Vec<String>>,
    permission_revoked: AtomicBool,
}

impl DesktopPlatform for ToastRecorder {
    fn supports(&self, feature: DesktopFeature) -> bool {
        feature == DesktopFeature::MemberNotifications
            && (!self.permission_revoked.load(Ordering::SeqCst)
                || self.sent.lock().unwrap().is_empty())
    }
    fn show_toast(&self, _: &str, body: &str) -> Result<(), Diagnostic> {
        self.sent.lock().unwrap().push(body.to_owned());
        if self.permission_revoked.load(Ordering::SeqCst) {
            return Err(Diagnostic {
                summary: "Notifications disabled".into(),
                details: None,
            });
        }
        Ok(())
    }
    fn launch_at_login(&self) -> Result<bool, Diagnostic> {
        unreachable!()
    }
    fn set_launch_at_login(&self, _: bool) -> Result<(), Diagnostic> {
        unreachable!()
    }
    fn reveal_folder(&self, _: &Path) -> Result<(), Diagnostic> {
        unreachable!()
    }
}

fn notification_harness(cx: &mut TestAppContext) -> (TestHarness, Arc<ToastRecorder>, StateStore) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let recorder = Arc::new(ToastRecorder::default());
    let room = InstanceId("48cd901d-aa4b-49b5-b103-84b0ac917909".into());
    cx.update(|cx| {
        harness
            .controller
            .set_desktop_platform(recorder.clone(), cx);
        harness.controller.model.update(cx, |m, _| {
            m.mode = Some(UiMode::Simple);
            m.simple_instance = Some(room.clone());
            m.member_notifications = true;
        });
    });
    let mut store = connected_store(&[capability::QUERY_NODES]);
    store.connection_generation = Some(1);
    let entry = make_entry(
        room.as_str(),
        "Room",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(room.clone(), entry);
    let mut watch = WatchedInstance::new(room);
    watch.nodes = Some(vec![node(1, "Alice")]);
    store.watched = Some(watch);
    (harness, recorder, store)
}

fn node(id: u32, name: &str) -> Node {
    Node {
        peer_id: id,
        hostname: name.into(),
        ipv4_cidr: format!("10.0.0.{id}/24"),
        ..Default::default()
    }
}

#[gpui_kit::test]
fn selected_room_sends_join_and_leave_only_while_enabled(cx: &mut TestAppContext) {
    let (harness, recorder, mut store) = notification_harness(cx);
    harness.push_store(store.clone(), cx);
    store.watched.as_mut().unwrap().nodes = Some(vec![node(2, "Bob")]);
    harness.push_store(store.clone(), cx);
    harness.push_store(store.clone(), cx);
    cx.run_until_parked();
    {
        let sent = recorder.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("Bob") && sent[0].contains("Alice"));
    }
    cx.update(|cx| {
        harness
            .controller
            .model
            .update(cx, |m, _| m.member_notifications = false)
    });
    store.watched.as_mut().unwrap().nodes = Some(vec![]);
    harness.push_store(store, cx);
    cx.run_until_parked();
    assert_eq!(recorder.sent.lock().unwrap().len(), 1);
}

#[gpui_kit::test]
fn room_switch_ignores_old_watch_and_baselines_the_new_room(cx: &mut TestAppContext) {
    let (harness, recorder, mut store) = notification_harness(cx);
    harness.push_store(store.clone(), cx);
    let next = InstanceId("8e2602b6-21e1-4870-877b-25363acd902d".into());
    store.instances.insert(
        next.clone(),
        make_entry(
            next.as_str(),
            "Second room",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        ),
    );
    cx.update(|cx| {
        harness
            .controller
            .model
            .update(cx, |m, _| m.simple_instance = Some(next.clone()))
    });
    store.watched.as_mut().unwrap().nodes = Some(vec![node(2, "Bob")]);
    harness.push_store(store.clone(), cx);
    let mut watch = WatchedInstance::new(next);
    watch.nodes = Some(vec![node(3, "Chris")]);
    store.watched = Some(watch);
    harness.push_store(store, cx);
    cx.run_until_parked();
    assert!(recorder.sent.lock().unwrap().is_empty());
}

#[gpui_kit::test]
fn focused_main_window_suppresses_toasts_until_hidden(cx: &mut TestAppContext) {
    let (harness, recorder, mut store) = notification_harness(cx);
    cx.update(|cx| {
        harness
            .controller
            .handle_window_input(WindowInput::CloseRequested, cx);
        harness
            .controller
            .handle_window_input(WindowInput::Tray(TrayEvent::Activated), cx);
    });
    cx.run_until_parked();
    harness.push_store(store.clone(), cx);
    store.watched.as_mut().unwrap().nodes = Some(vec![node(2, "Bob")]);
    harness.push_store(store.clone(), cx);
    cx.run_until_parked();
    assert!(recorder.sent.lock().unwrap().is_empty());
    cx.update(|cx| {
        harness
            .controller
            .handle_window_input(WindowInput::CloseRequested, cx)
    });
    store.watched.as_mut().unwrap().nodes = Some(vec![]);
    harness.push_store(store, cx);
    cx.run_until_parked();
    assert_eq!(recorder.sent.lock().unwrap().len(), 1);
}

#[gpui_kit::test]
fn disabled_notification_permission_stops_subsequent_attempts(cx: &mut TestAppContext) {
    let (harness, recorder, mut store) = notification_harness(cx);
    recorder.permission_revoked.store(true, Ordering::SeqCst);
    harness.push_store(store.clone(), cx);
    for id in [2, 3] {
        store.watched.as_mut().unwrap().nodes = Some(vec![node(id, "Member")]);
        harness.push_store(store.clone(), cx);
        cx.run_until_parked();
    }
    assert_eq!(recorder.sent.lock().unwrap().len(), 1);
    cx.update(|cx| {
        assert!(
            harness
                .controller
                .model
                .read(cx)
                .settings_platform_error
                .is_none()
        )
    });
}
