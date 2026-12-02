//! Service administrators review changes before sending them on the confirmed session.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store};
use etd_app::{UserCommand, pro::telemetry::LoadState};
use etd_contract::{
    AllowEntry, EventCursor, HostMode, HostPhase, OsPrincipal, Role, capability,
    v1::{GetAllowListResponse, os_principal::Id},
};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

#[gpui_kit::test]
fn access_reviews_principals_and_dispatches_only_valid_confirmed_changes(cx: &mut TestAppContext) {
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
    let (seed, second_admin) = if cfg!(windows) {
        (
            Id::WindowsUserSid("S-1-5-18".into()),
            Id::WindowsGroupSid("S-1-5-32-544".into()),
        )
    } else {
        (Id::UnixUid(0), Id::UnixUid(1002))
    };
    store.allow_list = LoadState::Loaded(GetAllowListResponse {
        revision: 4,
        entries: [
            ("Local operator", seed, Role::Admin),
            (
                "Readers",
                Id::WindowsGroupSid("S-1-5-21-9-8-7-2002".into()),
                Role::Viewer,
            ),
            ("", Id::UnixUid(1001), Role::Control),
            ("", Id::UnixGid(420), Role::Viewer),
            ("Maintainer", second_admin, Role::Admin),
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
                [
                    "Local operator",
                    if cfg!(windows) { "S-1-5-18" } else { "UID" },
                    "Administrator",
                ],
            ),
            (1, ["Readers", "S-1-5-21-9-8-7-2002", "View only"]),
            (2, ["UID", "1001", "Control"]),
            (3, ["GID", "420", "View only"]),
        ] {
            let element = w.find(format!("access-row-{row}"));
            for value in expected {
                assert!(element.label().unwrap().contains(value));
            }
        }
        w.click("access-remove-0", cx);
        assert!(
            w.find("access-policy-reason")
                .label()
                .unwrap()
                .contains("must keep administrator access")
        );
        assert!(w.try_find("access-confirm-primary").is_none());
        w.click("access-confirm-close", cx);
        w.click("access-add", cx);
        w.click("access-identity", cx);
        let identity = if cfg!(windows) {
            "S-1-5-21-9-8-7-1001"
        } else {
            "1200"
        };
        w.input(identity, cx);
        w.click("access-editor-primary", cx);
        assert!(w.find("access-confirm-primary").visible());
        w.click("access-confirm-primary", cx);
        w.click("access-edit-1", cx);
        w.click("access-role-1", cx);
        w.click("access-editor-primary", cx);
        w.click("access-confirm-primary", cx);
        w.click("access-remove-1", cx);
        w.click("access-confirm-close", cx);
        w.click("access-remove-1", cx);
        w.click("access-confirm-primary", cx);
        w.click("access-remove-2", cx);
    })
    .unwrap();
    let guard = etd_app::pro::vm::AdminGuard::capture(&store).unwrap();
    let commands: Vec<_> = harness
        .drain_commands()
        .into_iter()
        .filter_map(|cmd| match cmd {
            UserCommand::SetAllowList {
                guard: actual,
                entries,
            } => {
                assert_eq!(actual, guard);
                Some(entries)
            }
            _ => None,
        })
        .collect();
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[0].len(), 6);
    assert_eq!(commands[0].last().unwrap().role(), Role::Viewer);
    assert_eq!(commands[1][1].role(), Role::Control);
    assert_eq!(commands[2].len(), 4);
    assert_eq!(
        commands[2][1].principal.as_ref().unwrap().id,
        Some(Id::UnixUid(1001))
    );
    store.connection_generation = Some(3);
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.try_find("access-confirm-primary").is_none());
    })
    .unwrap();
    assert!(
        !harness
            .drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::SetAllowList { .. }))
    );
    let LoadState::Loaded(list) = &mut store.allow_list else {
        unreachable!()
    };
    list.entries[1].principal = Some(OsPrincipal {
        id: Some(Id::WindowsGroupSid("s-1-5-32-545".into())),
    });
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("access-edit-1", cx);
        w.click("access-role-1", cx);
        w.click("access-editor-primary", cx);
        assert!(
            w.find("access-policy-reason")
                .label()
                .unwrap()
                .contains("view-only")
        );
        assert!(w.try_find("access-confirm-primary").is_none());
        w.click("access-confirm-close", cx);
    })
    .unwrap();
    let LoadState::Loaded(list) = &mut store.allow_list else {
        unreachable!()
    };
    list.entries.retain(|entry| entry.role() != Role::Admin);
    list.entries[0].role = Role::Admin as i32;
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("access-remove-0", cx);
        assert!(
            w.find("access-policy-reason")
                .label()
                .unwrap()
                .contains("at least one administrator")
        );
        assert!(w.try_find("access-confirm-primary").is_none());
        w.click("access-confirm-close", cx);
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
    store.allow_list = LoadState::Failed(etd_app::Failure::Call(
        etd_client::CallError::Unsupported(capability::ADMIN_ALLOW_LIST.into()),
    ));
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
