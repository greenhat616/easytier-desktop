//! Simple creation, invitation and recent-room logic without a host process.
mod common;

use common::{STREAM, id, snapshot, view};
use etd_app::{
    SecretInput, StateStore, SyncState,
    reducer::{apply_connection, apply_snapshot},
    simple::{
        DEFAULT_SERVER, ShareError, SimpleView, online_preset,
        room::{RoomDraft, invite_link, remember_connected_room},
    },
    ui_prefs::{UiMode, UiPreferences, UiPreferencesStore},
};
use etd_client::ConnectionState;
use etd_contract::{Desired, HostMode, HostPhase, InstanceId, InstanceState, Negotiated, Role};

#[test]
fn generated_room_has_independent_readable_password_and_online_preset() {
    let draft = RoomDraft::generate("computer".into());
    let other = RoomDraft::generate("computer".into());
    assert!(draft.view.room_name.starts_with("room-"));
    assert_ne!(draft.view.room_name, other.view.room_name);
    assert_eq!(draft.password_text().len(), 32);
    assert!(
        draft
            .password_text()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_ne!(draft.password, other.password);
    assert!(!draft.view.room_name.contains(draft.password_text()));
    assert_eq!(draft.view.hostname, "computer");
    assert_eq!(draft.view.servers, [DEFAULT_SERVER]);
    let (spec, secret) = draft.view.create_spec(Some(draft.password.clone()));
    assert_eq!(spec.ipv4, online_preset().ipv4);
    assert_eq!(spec.flags, online_preset().flags);
    assert!(spec.network_secret.is_none());
    assert_eq!(secret, SecretInput::Set(draft.password));
}

#[test]
fn invitation_round_trip_preserves_local_options_and_masks_sensitive_values() {
    let mut draft = RoomDraft::generate("host A".into());
    draft.view.room_name = "联机 + room".into();
    draft.view.servers = vec!["tcp://relay.example:11010".into()];
    let reply = invite_link(&draft.view, &draft.password).unwrap();
    assert!(
        reply
            .as_str()
            .starts_with("https://easytier.cn/comp_cfg?cfg=")
    );
    let mut current = SimpleView::new_room("old".into(), "host B".into());
    current.latency_first = true;
    current.disable_p2p = true;
    current.private_mode = true;
    let imported = RoomDraft::import(reply.as_str(), &current).unwrap();
    assert_eq!(imported.view.room_name, draft.view.room_name);
    assert_eq!(imported.view.servers, draft.view.servers);
    assert_eq!(imported.password, draft.password);
    assert_eq!(imported.view.hostname, current.hostname);
    assert!(imported.view.latency_first && imported.view.disable_p2p && imported.view.private_mode);
    assert_eq!(
        RoomDraft::import("malformed", &current),
        Err(ShareError::Invalid)
    );
    assert_eq!(current.room_name, "old");
    // Failure diagnostics must never include the generated password or URL.
    assert!(!format!("{draft:?}").contains(draft.password_text()));
    assert!(!format!("{imported:?}").contains(draft.password_text()));
    assert!(!format!("{reply:?}").contains(reply.as_str()));
    assert!(!format!("{reply:?}").contains(draft.password_text()));
}

fn connected() -> StateStore {
    let mut store = StateStore::default();
    apply_connection(
        &mut store,
        ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 1,
            capabilities: Vec::new(),
            role: Role::Control,
            host_mode: HostMode::ElevatedSession,
            host_phase: HostPhase::Serving,
            host_build: String::new(),
            stream_id: STREAM.into(),
        })),
    );
    store
}

fn room_snapshot(
    store: &mut StateStore,
    draft: &RoomDraft,
    state: InstanceState,
    desired: Desired,
) {
    let mut room = view(1, desired, state);
    room.desired.as_mut().unwrap().spec = Some(draft.view.create_spec(None).0);
    apply_snapshot(
        store,
        snapshot(
            1,
            0,
            vec![room, view(2, Desired::Running, InstanceState::ReadyFull)],
        ),
    );
}

#[test]
fn recent_rooms_only_keep_ready_selected_names_and_never_persist_credentials() {
    let mut draft = RoomDraft::generate("local computer".into());
    draft.view.servers = vec!["tcp://other-relay.example:11010".into()];
    let invitation = invite_link(&draft.view, &draft.password).unwrap();
    let selected = InstanceId(id(1));
    let mut store = connected();
    let mut prefs = UiPreferences {
        mode: Some(UiMode::Simple),
        ..Default::default()
    };
    for n in 0..10 {
        prefs.remember_room(&format!("earlier-{n}"));
    }
    room_snapshot(
        &mut store,
        &draft,
        InstanceState::Starting,
        Desired::Running,
    );
    assert!(!remember_connected_room(&mut prefs, &store, &selected));
    room_snapshot(
        &mut store,
        &draft,
        InstanceState::ReadyFull,
        Desired::Running,
    );
    store.sync = SyncState::Stale;
    assert!(!remember_connected_room(&mut prefs, &store, &selected));
    store.sync = SyncState::Synced;
    store.unverified_host = Some("unverified".into());
    assert!(!remember_connected_room(&mut prefs, &store, &selected));
    store.unverified_host = None;
    assert!(!remember_connected_room(
        &mut prefs,
        &store,
        &InstanceId(id(3))
    ));
    assert!(remember_connected_room(&mut prefs, &store, &selected));
    assert_eq!(prefs.recent_rooms.len(), 10);
    assert_eq!(prefs.recent_rooms[0], draft.view.room_name);
    assert!(
        !prefs
            .recent_rooms
            .iter()
            .any(|room| room == "earlier-0" || room == "net-2")
    );
    assert!(!remember_connected_room(&mut prefs, &store, &selected));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui-preferences.json");
    let file = UiPreferencesStore::new(&path);
    file.save(&prefs).unwrap();
    // Actual atomic preference update on a successful second room connection.
    let other = RoomDraft::generate("other computer".into());
    room_snapshot(
        &mut store,
        &other,
        InstanceState::ReadyBasic,
        Desired::Running,
    );
    file.update(|prefs| {
        assert!(remember_connected_room(prefs, &store, &selected));
    })
    .unwrap();
    let saved = file.load().unwrap();
    assert_eq!(saved.mode, Some(UiMode::Simple));
    assert_eq!(
        &saved.recent_rooms[..2],
        &[other.view.room_name.as_str(), draft.view.room_name.as_str()]
    );
    assert_eq!(saved.recent_rooms.len(), 10);
    let bytes = std::fs::read_to_string(path).unwrap();
    assert!(!bytes.contains(draft.password_text()));
    assert!(!bytes.contains(other.password_text()));
    assert!(!bytes.contains(invitation.as_str()));
    assert!(!bytes.contains("comp_cfg"));
    assert!(!bytes.contains("other-relay.example"));
    assert!(!bytes.contains("local computer"));
}
