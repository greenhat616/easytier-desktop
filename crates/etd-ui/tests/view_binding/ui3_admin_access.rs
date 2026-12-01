//! Administrator access rows are readable; editing is transport-gated.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store};
use etd_app::{UserCommand, pro::telemetry::LoadState};
use etd_contract::{
    AllowEntry, EventCursor, HostMode, HostPhase, OsPrincipal, Role, capability,
    v1::{GetAllowListResponse, os_principal::Id},
};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

#[gpui_kit::test]
fn access_displays_real_principals_and_refuses_edits(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[capability::INSTANCES, capability::ADMIN_ALLOW_LIST]);
    store.connection_generation = Some(2);
    store.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        seq: 3,
    });
    store.revision = 4;
    store.allow_list = LoadState::Loaded(GetAllowListResponse {
        revision: 4,
        entries: [
            (
                "Local operator",
                Id::WindowsUserSid("S-1-5-21-22-33-44-1001".into()),
                Role::Admin,
            ),
            (
                "Readers",
                Id::WindowsGroupSid("S-1-5-32-545".into()),
                Role::Viewer,
            ),
            ("", Id::UnixUid(1001), Role::Control),
            ("", Id::UnixGid(420), Role::Viewer),
        ]
        .into_iter()
        .map(|(name, id, role)| AllowEntry {
            display_name: name.into(),
            principal: Some(OsPrincipal { id: Some(id) }),
            role: role as i32,
        })
        .collect(),
    });
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("nav-access", cx);
        assert!(w.find("access-list").visible());
        for (row, expected) in [
            (
                0,
                ["Local operator", "S-1-5-21-22-33-44-1001", "Administrator"],
            ),
            (1, ["Readers", "S-1-5-32-545", "View only"]),
            (2, ["UID", "1001", "Control"]),
            (3, ["GID", "420", "View only"]),
        ] {
            let element = w.find(format!("access-row-{row}"));
            for value in expected {
                assert!(element.label().unwrap().contains(value));
            }
        }
        assert_eq!(
            w.find("access-safety-note").label(),
            Some("Available after a safety update")
        );
        for id in ["access-add", "access-edit-0", "access-remove-0"] {
            assert_eq!(w.find(id).disabled(), Some(true));
            w.click(id, cx);
            assert!(w.try_find("access-editor-surface").is_none());
            assert!(w.try_find("access-confirm-surface").is_none());
        }
    })
    .unwrap();
    assert!(
        !harness
            .drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::SetAllowList { .. }))
    );
    store.phase = HostPhase::DiagnosticOnly;
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, _| {
        assert_eq!(w.find("access-edit-0").disabled(), Some(true))
    })
    .unwrap();
    for (mode, role) in [
        (HostMode::Service, Role::Viewer),
        (HostMode::ElevatedSession, Role::Admin),
    ] {
        store.negotiated.as_mut().unwrap().host_mode = mode;
        store.negotiated.as_mut().unwrap().role = role;
        harness.push_store(store.clone(), cx);
        cx.update_window(harness.window, |_, w, _| {
            assert!(w.try_find("nav-access").is_none());
            assert!(w.try_find("access-row-0").is_none());
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn access_loading_failure_and_empty_are_distinct(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[capability::INSTANCES, capability::ADMIN_ALLOW_LIST]);
    store.allow_list = LoadState::Loading;
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("nav-access", cx);
        assert!(w.find("access-loading").visible());
    })
    .unwrap();
    store.allow_list = LoadState::Failed(etd_app::Failure(etd_client::CallError::Unsupported(
        capability::ADMIN_ALLOW_LIST.into(),
    )));
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.find("access-error").visible());
        assert!(w.try_find("access-empty").is_none());
    })
    .unwrap();
    store.allow_list = LoadState::Loaded(GetAllowListResponse::default());
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.find("access-empty").visible());
        assert!(w.try_find("access-error").is_none());
    })
    .unwrap();
}
