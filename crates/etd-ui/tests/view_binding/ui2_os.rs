//! Desktop notification and launch-at-login bindings.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{WatchedInstance, ui_prefs::UiMode};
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
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct ToastRecorder(Mutex<Vec<String>>);

impl DesktopPlatform for ToastRecorder {
    fn supports(&self, feature: DesktopFeature) -> bool {
        feature == DesktopFeature::MemberNotifications
    }
    fn show_toast(&self, _: &str, body: &str) -> Result<(), Diagnostic> {
        self.0.lock().unwrap().push(body.to_owned());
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

#[gpui_kit::test]
fn selected_room_sends_join_and_leave_only_while_enabled(cx: &mut TestAppContext) {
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
    let node = |id, name: &str| Node {
        peer_id: id,
        ipv4_cidr: format!("10.0.0.{id}/24"),
        hostname: name.into(),
        ..Default::default()
    };
    watch.nodes = Some(vec![node(1, "Alice")]);
    store.watched = Some(watch);
    harness.push_store(store.clone(), cx);
    store.watched.as_mut().unwrap().nodes = Some(vec![node(2, "Bob")]);
    harness.push_store(store.clone(), cx);
    harness.push_store(store.clone(), cx);
    cx.run_until_parked();
    {
        let sent = recorder.0.lock().unwrap();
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
    assert_eq!(recorder.0.lock().unwrap().len(), 1);
}
