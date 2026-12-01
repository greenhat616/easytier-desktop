//! Kernel inventory reads and session-bound default selection through the real shell.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store};
use etd_app::{
    StateStore, UserCommand,
    pro::{telemetry::LoadState, vm::AdminGuard},
};
use etd_contract::{
    EventCursor, Role, capability,
    v1::{CoreEntry, CoreSupport, ListCoresResponse},
};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

fn inventory() -> StateStore {
    let mut store = connected_store(&[capability::INSTANCES, capability::ADMIN_CORES]);
    store.connection_generation = Some(1);
    store.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: "v1".into(),
        cores: [
            ("v1", CoreSupport::Profiled),
            ("v2", CoreSupport::Profiled),
            ("v3", CoreSupport::Rejected),
            ("v4", CoreSupport::LifecycleOnly),
        ]
        .into_iter()
        .map(|(version, support)| CoreEntry {
            version: version.into(),
            support: support as i32,
            proto_revision: "7".into(),
            sha256: "abcd".repeat(16),
            ..Default::default()
        })
        .collect(),
    });
    store
}

fn open(cx: &mut TestAppContext, store: &StateStore) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| w.click("nav-cores", cx))
        .unwrap();
    h
}

#[gpui_kit::test]
fn selecting_an_eligible_kernel_sends_only_the_confirmed_version_and_guard(
    cx: &mut TestAppContext,
) {
    let store = inventory();
    let guard = AdminGuard::capture(&store).unwrap();
    let h = open(cx, &store);
    assert!(matches!(
        h.drain_commands().as_slice(),
        [UserCommand::LoadCores]
    ));
    h.push_store(store, cx);
    assert!(h.drain_commands().is_empty());
    cx.update_window(h.window, |_, w, cx| {
        for id in ["core-select-v1", "core-select-v3", "core-select-v4"] {
            assert_eq!(w.find(id).disabled(), Some(true));
        }
        w.click("core-select-v2", cx);
        w.click("core-cancel", cx);
        assert!(w.try_find("core-confirm").is_none());
        w.click("core-select-v2", cx);
        w.click("core-confirm", cx);
    })
    .unwrap();
    assert!(matches!(h.drain_commands().as_slice(),
        [UserCommand::SelectCore { version, guard: sent }] if version == "v2" && sent == &guard));
}

#[gpui_kit::test]
fn reconnect_requires_a_new_kernel_confirmation_and_inventory_read(cx: &mut TestAppContext) {
    let mut store = inventory();
    let h = open(cx, &store);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| w.click("core-select-v2", cx))
        .unwrap();
    store.connection_generation = Some(2);
    h.push_store(store.clone(), cx);
    assert!(matches!(
        h.drain_commands().as_slice(),
        [UserCommand::LoadCores]
    ));
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("core-confirm").is_none());
        assert!(w.find("core-error").visible());
        w.click("core-select-v2", cx);
    })
    .unwrap();
    if let LoadState::Loaded(list) = &mut store.cores {
        list.cores[1].sha256 = "changed".into();
    }
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("core-confirm").is_none());
        w.click("core-select-v2", cx);
    })
    .unwrap();
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("core-confirm").is_none());
        assert_eq!(w.find("core-select-v2").disabled(), Some(true));
        assert!(w.find("pro-view-only").visible());
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}

#[gpui_kit::test]
fn kernel_queue_failures_offer_the_matching_recovery(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let (tx, rx) = async_channel::bounded(1);
    let h = TestHarness::with_commands(cx, Box::new(tray), installer, false, (tx, rx.clone()));
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(inventory(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("nav-cores", cx);
        // The inventory read occupies the only queue slot.
        assert_eq!(rx.len(), 1);
        for (closed, reason) in [(false, "Wait a moment"), (true, "Reopen the app")] {
            if closed {
                rx.close();
            }
            w.click("core-select-v2", cx);
            w.click("core-confirm", cx);
            assert!(w.find("core-error").label().unwrap().contains(reason));
        }
    })
    .unwrap();
    assert!(matches!(
        h.drain_commands().as_slice(),
        [UserCommand::LoadCores]
    ));
}
