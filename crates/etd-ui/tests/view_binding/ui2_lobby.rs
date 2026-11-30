//! The Phase 2 lobby exercised through the visible controls with fake ports.
use super::{
    harness::{connected_store, make_entry},
    simple::harness,
};
use etd_app::{
    Secret, UserCommand,
    simple::{RoomShare, encode_share_link},
};
use etd_contract::{InstanceState, capability, v1::ManagementAccess};
use gpui_kit::{AppContext as _, ClipboardItem, TestAppContext, test::TestWindowExt as _};

#[gpui_kit::test]
fn create_generates_a_room_and_only_joins_on_submit(cx: &mut TestAppContext) {
    let harness = harness(cx);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    harness.drain_commands();
    let created = cx
        .update_window(harness.window, |_, w, cx| {
            w.click("simple-room-tabs-1", cx);
            let first = w.find("simple-room").value().unwrap().to_owned();
            w.click("simple-generate-room", cx);
            let second = w.find("simple-room").value().unwrap().to_owned();
            assert!(first.starts_with("room-") && second.starts_with("room-") && first != second);
            assert!(w.find("simple-password").value().is_none());
            assert!(harness.drain_commands().is_empty());
            w.click("simple-primary", cx);
            second
        })
        .unwrap();
    let commands = harness.drain_commands();
    assert!(
        commands
            .iter()
            .any(|c| matches!(c, UserCommand::ConnectSimple {
        view, password: Some(password), ..
    } if view.room_name == created && password != &Secret::new(String::new())))
    );
}

#[gpui_kit::test]
fn paste_preserves_the_form_on_error_and_imports_an_explicit_empty_password(
    cx: &mut TestAppContext,
) {
    let harness = harness(cx);
    let old = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    store.instances.insert(
        old.clone(),
        make_entry(
            old.as_str(),
            "Old",
            InstanceState::Stopped,
            ManagementAccess::Available,
            true,
        ),
    );
    harness.push_store(store, cx);
    let new_room = RoomShare {
        room_name: "Board game".into(),
        servers: vec!["tcp://friends.example:11010".into()],
        password: Secret::new(String::new()),
    };
    let link = encode_share_link(&new_room).unwrap();
    cx.update_window(harness.window, |_, w, cx| {
        let before = w.find("simple-room").value().map(str::to_owned);
        cx.write_to_clipboard(ClipboardItem::new_string("unrecognized invitation".into()));
        w.click("simple-paste-invite", cx);
        assert!(w.find("simple-import-error").visible());
        assert_eq!(w.find("simple-room").value(), before.as_deref());
        cx.write_to_clipboard(ClipboardItem::new_string(link));
        w.click("simple-paste-invite", cx);
        assert_eq!(
            w.find("simple-room").value(),
            Some(new_room.room_name.as_str())
        );
        assert!(w.try_find("simple-import-error").is_none());
        w.click("simple-primary", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().iter().any(|cmd| matches!(cmd,
        UserCommand::ConnectSimple { instance, view, password: Some(p), .. }
        if instance != &old && view.room_name == new_room.room_name
            && view.servers == new_room.servers && p == &new_room.password)));
}

#[gpui_kit::test]
fn a_matching_protected_room_distinguishes_a_blank_edit_from_an_open_invitation(
    cx: &mut TestAppContext,
) {
    let harness = harness(cx);
    let id = etd_app::new_instance_id();
    let share = RoomShare {
        room_name: "Board game".into(),
        servers: vec!["tcp://friends.example:11010".into()],
        password: Secret::new(""),
    };
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut room = make_entry(
        id.as_str(),
        &share.room_name,
        InstanceState::Stopped,
        ManagementAccess::Available,
        true,
    );
    let spec = room.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.network_name = share.room_name.clone();
    spec.peers.clone_from(&share.servers);
    store.instances.insert(id.clone(), room);
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.simple_instance = Some(id.clone());
            cx.notify();
        })
    });
    harness.push_store(store, cx);
    harness.drain_commands();
    cx.update_window(harness.window, |_, w, cx| {
        assert_eq!(
            w.find("simple-room").value(),
            Some(share.room_name.as_str())
        );
        w.click("simple-primary", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().iter().any(|cmd| matches!(cmd,
        UserCommand::ConnectSimple { instance, password: None, view, .. }
        if instance == &id && view.room_name == share.room_name && view.servers == share.servers)));
    cx.update_window(harness.window, |_, w, cx| {
        cx.write_to_clipboard(ClipboardItem::new_string(
            encode_share_link(&share).unwrap(),
        ));
        w.click("simple-paste-invite", cx);
        w.click("simple-primary", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().iter().any(|cmd| matches!(cmd,
        UserCommand::ConnectSimple { instance, password: Some(password), view, .. }
        if instance != &id && password == &share.password && view.room_name == share.room_name && view.servers == share.servers)));
}

#[gpui_kit::test]
fn selecting_a_recent_room_drops_the_password_from_the_previous_draft(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let store = connected_store(&[capability::INSTANCES, capability::TUN]);
    harness.push_store(store, cx);
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.recent_rooms = vec!["Last weekend".into()];
            cx.notify();
        })
    });
    let transient = etd_app::new_instance_id().0;
    cx.update_window(harness.window, |_, w, cx| {
        w.render_frame(cx);
        w.click("simple-password", cx);
        w.input(&transient, cx);
        w.click("simple-recent-0", cx);
        assert_eq!(w.find("simple-room").value(), Some("Last weekend"));
        assert!(w.find("simple-password").value().is_none());
        w.click("simple-primary", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().iter().any(|cmd| matches!(cmd,
        UserCommand::ConnectSimple { view, password, .. }
        if view.room_name == "Last weekend" && password.as_ref().is_none_or(|p| p == &Secret::new(String::new())))));
}

#[gpui_kit::test]
fn a_room_identity_refusal_requires_confirmation_before_creating_a_fresh_id(
    cx: &mut TestAppContext,
) {
    use etd_app::simple::vm::SimpleJoinFailure;
    let harness = harness(cx);
    let id = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let mut old = make_entry(
        id.as_str(),
        "Old room",
        InstanceState::Stopped,
        ManagementAccess::Available,
        true,
    );
    old.desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .network_name = "Old room".into();
    store.instances.insert(id.clone(), old);
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.simple_instance = Some(id.clone());
            cx.notify();
        })
    });
    harness.push_store(store.clone(), cx);
    harness.drain_commands();
    store.simple_join_failure = Some((id.clone(), SimpleJoinFailure::RoomIdentityChanged));
    harness.push_store(store, cx);
    assert!(
        !harness
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ConnectSimple { .. }))
    );
    cx.update_window(harness.window, |_, w, cx| {
        assert!(w.try_find("simple-primary").is_none());
        assert!(w.find("simple-confirm-fresh").visible());
        let hint = w.find("simple-password-hint");
        assert!(hint.visible());
        assert!(matches!(
            hint.label(),
            Some("The new room will not reuse the old password. Re-enter it if the original room had one."
                | "新房间不会沿用原来的密码；原房间有密码时请重新输入")
        ));
        w.click("simple-password", cx);
        w.input(&etd_app::new_instance_id().0, cx);
        assert!(w.try_find("simple-password-hint").is_none());
        w.click("simple-confirm-fresh", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().iter().any(|cmd| matches!(cmd,
        UserCommand::ConnectSimple { instance, .. } if instance != &id)));
}

#[gpui_kit::test]
fn first_connect_guidance_and_invitation_require_an_explicit_copy(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let id = etd_app::new_instance_id();
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    store.connection_generation = Some(1);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    let mut entry = make_entry(
        id.as_str(),
        "Board game",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.network_name = "Board game".into();
    spec.peers = vec!["tcp://friends.example:11010".into()];
    store.instances.insert(id, entry);
    harness.push_store(store.clone(), cx);
    let password = etd_app::new_instance_id().0;
    cx.update_window(harness.window, |_, w, cx| {
        assert!(w.find("simple-invite-tip").visible());
        w.click("simple-invite-tip-close", cx);
        cx.write_to_clipboard(ClipboardItem::new_string("clipboard unchanged".into()));
        w.click("simple-invite-open", cx);
        assert!(w.find("simple-invite-password").visible());
        assert!(w.try_find("simple-invite-link").is_none());
        w.click("simple-invite-password", cx);
        w.input(&password, cx);
        assert!(w.find("simple-invite-password").value().is_none());
        w.click("simple-invite-dialog-primary", cx);
        assert!(w.find("simple-invite-link").visible());
        assert!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref()
                == Some("clipboard unchanged")
        );
        w.click("simple-invite-dialog-primary", cx);
        let copied = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap();
        let invitation = etd_app::simple::decode_share(&copied).unwrap();
        assert_eq!(invitation.room_name, "Board game");
        assert_eq!(invitation.servers, ["tcp://friends.example:11010"]);
        assert!(invitation.password_text() == password);
        assert!(w.try_find("simple-invite-tip").is_none());
    })
    .unwrap();
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        assert!(w.try_find("simple-invite-tip").is_none());
        cx.write_to_clipboard(ClipboardItem::new_string(
            "unchanged after reconnect".into(),
        ));
        w.click("simple-invite-open", cx);
        assert!(w.find("simple-invite-password").visible());
    })
    .unwrap();
    store.connection_generation = Some(2);
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        assert!(w.try_find("simple-invite-dialog-primary").is_none());
        assert!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref()
                == Some("unchanged after reconnect")
        );
    })
    .unwrap();
    cx.update_window(harness.window, |_, w, cx| {
        w.click("simple-invite-open", cx);
        assert!(w.find("simple-invite-password").visible());
    })
    .unwrap();
    store.session_host_exited = true;
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.try_find("simple-invite-dialog-primary").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn a_generated_room_can_be_shared_only_while_its_accepted_identity_is_current(
    cx: &mut TestAppContext,
) {
    use etd_app::{Operation, OperationKind, OperationStatus};
    use etd_contract::{EventCursor, Receipt, RequestId};
    let harness = harness(cx);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    store.connection_generation = Some(1);
    store.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("simple-room-tabs-1", cx);
        w.click("simple-primary", cx);
    })
    .unwrap();
    let (id, view, password) = harness
        .drain_commands()
        .into_iter()
        .find_map(|cmd| match cmd {
            UserCommand::ConnectSimple {
                instance,
                view,
                password: Some(password),
                ..
            } => Some((instance, view, password)),
            _ => None,
        })
        .expect("create submitted a new room");
    let request = RequestId(etd_app::new_instance_id().0);
    store.revision = 1;
    store.simple_create = Some((id.clone(), request.clone()));
    store.operations.push(Operation {
        request_id: request.clone(),
        kind: OperationKind::Apply,
        instance: Some(id.clone()),
        status: OperationStatus::Accepted(Receipt {
            request_id: request.0,
            revision: store.revision,
            ..Default::default()
        }),
    });
    let mut entry = make_entry(
        id.as_str(),
        &view.room_name,
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        true,
    );
    let mut spec = view.create_spec(None).0;
    spec.network_secret_set = true;
    entry.desired.as_mut().unwrap().spec = Some(spec);
    store.instances.insert(id.clone(), entry);
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        if w.try_find("simple-invite-tip-close").is_some() {
            w.click("simple-invite-tip-close", cx);
        }
        w.click("simple-invite-open", cx);
        assert!(w.find("simple-invite-link").visible());
        w.click("simple-invite-dialog-primary", cx);
        let text = cx.read_from_clipboard().and_then(|c| c.text()).unwrap();
        let shared = etd_app::simple::decode_share(&text).unwrap();
        assert!(shared.password == password);
        assert_eq!(shared.room_name, view.room_name);
        if w.try_find("simple-invite-dialog-close").is_some() {
            w.click("simple-invite-dialog-close", cx);
        }
    })
    .unwrap();

    // A later room revision can have a different password even with the same name.
    store.revision += 1;
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("simple-invite-open", cx);
        assert!(w.find("simple-invite-password").visible());
        assert!(w.try_find("simple-invite-link").is_none());
    })
    .unwrap();
}
