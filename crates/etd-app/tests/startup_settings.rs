//! Startup reconnect is opt-in and never creates an unknown passwordless room.
mod common;
use common::{STREAM, id, snapshot, view};
use etd_app::{
    HostLink, Profile, StateStore, UserCommand,
    reducer::{apply_connection, apply_snapshot},
    simple::SimpleView,
    ui_prefs::{StartupJoinAction as A, startup_join_action},
};
use etd_client::ConnectionState;
use etd_contract::{Desired, HostMode, HostPhase, InstanceId, InstanceState, Negotiated, Role};

#[test]
fn forgetting_host_choice_is_idempotent_and_leaves_other_preferences_alone() {
    use etd_app::launcher_session::{HostChoice, HostChoiceFile};
    let dir = tempfile::tempdir().unwrap();
    let choice = HostChoiceFile::new(dir.path().join("host-choice"));
    let preferences = dir.path().join("ui-preferences.json");
    std::fs::write(&preferences, b"{}\n").unwrap();
    choice.save(HostChoice::Service).unwrap();
    choice.clear().unwrap();
    choice.clear().unwrap();
    assert_eq!(choice.load(), None);
    assert_eq!(std::fs::read(preferences).unwrap(), b"{}\n");
}

fn connected(mode: HostMode, room: Option<InstanceState>) -> StateStore {
    let mut store = StateStore::default();
    apply_connection(
        &mut store,
        ConnectionState::Connected(Box::new(Negotiated {
            major: 1,
            minor: 1,
            capabilities: vec![],
            role: Role::Control,
            host_mode: mode,
            host_phase: HostPhase::Serving,
            host_build: String::new(),
            stream_id: STREAM.to_owned(),
        })),
    );
    let instances = room
        .map(|state| {
            view(
                1,
                if state == InstanceState::Stopped {
                    Desired::Stopped
                } else {
                    Desired::Running
                },
                state,
            )
        })
        .into_iter()
        .collect();
    apply_snapshot(&mut store, snapshot(1, 0, instances));
    store
}

#[test]
fn service_reconnect_only_joins_existing_stopped_room() {
    let selected = InstanceId(id(1));
    let host = Some(HostMode::Service);
    assert_eq!(
        startup_join_action(
            &connected(HostMode::Service, Some(InstanceState::ReadyFull)),
            Some(&selected),
            host,
            false
        ),
        A::Skip
    );
    assert_eq!(
        startup_join_action(
            &connected(HostMode::Service, None),
            Some(&selected),
            host,
            false
        ),
        A::Skip
    );
    let store = connected(HostMode::Service, Some(InstanceState::Stopped));
    let A::Join(UserCommand::ConnectSimple {
        instance,
        view,
        password,
        ..
    }) = startup_join_action(&store, Some(&selected), host, false)
    else {
        panic!("expected reconnect");
    };
    assert_eq!(instance, selected);
    assert_eq!(view.room_name, "net-1");
    assert!(password.is_none());
}

#[test]
fn elevated_reconnect_opens_one_host_then_joins_verified_room() {
    let selected = InstanceId(id(1));
    let mut store = StateStore {
        link: HostLink::NoHost,
        ..Default::default()
    };
    let host = Some(HostMode::ElevatedSession);
    assert_eq!(
        startup_join_action(&store, Some(&selected), host, false),
        A::Skip
    );
    store.profiles.push(Profile {
        instance_id: selected.clone(),
        updated_at: Default::default(),
        spec: SimpleView::new_room("saved".into(), "machine".into())
            .create_spec(None)
            .0,
    });
    assert_eq!(
        startup_join_action(&store, Some(&selected), host, false),
        A::OpenHost(UserCommand::Connect(HostMode::ElevatedSession))
    );
    assert_eq!(
        startup_join_action(&store, Some(&selected), host, true),
        A::Wait
    );
    assert_eq!(
        startup_join_action(
            &connected(HostMode::ElevatedSession, None),
            Some(&selected),
            host,
            true
        ),
        A::Skip
    );
    assert!(matches!(
        startup_join_action(
            &connected(HostMode::ElevatedSession, Some(InstanceState::Stopped)),
            Some(&selected),
            host,
            true
        ),
        A::Join(UserCommand::ConnectSimple {
            host: HostMode::ElevatedSession,
            password: None,
            ..
        })
    ));
    assert_eq!(
        startup_join_action(
            &connected(HostMode::User, Some(InstanceState::Stopped)),
            Some(&selected),
            host,
            false
        ),
        A::Skip
    );
}
