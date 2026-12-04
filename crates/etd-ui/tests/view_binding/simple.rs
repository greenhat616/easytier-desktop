//! User-visible routing and actions in simple mode, with a fake host and tray.
use super::harness::{
    FakeInstaller, FakeTray, StaticFactory, TestHarness, connected_store, make_entry,
};
use etd_app::window_tray::WindowInput;
use etd_app::{
    AppRuntime, AppServices, BridgeConfig, HostLink, Secret, StateStore, SyncState, TrayEvent,
    UserCommand,
};
use etd_app::{
    launcher_session::{HostChoice, UiElevation},
    ui_prefs::UiMode,
};
use etd_contract::v1::{ManagementAccess, Node};
use etd_contract::{Desired, HostMode, InstanceId, InstanceState, capability};
use etd_testkit::fakes::host::{FakeHostClient, HostCall};
use etd_testkit::fakes::launcher::FakeHostLauncher;
use etd_testkit::fakes::profiles::FakeProfileStore;
use gpui_kit::test::{TestAppContextExt as _, TestWindowExt as _};
use gpui_kit::{AppContext as _, TestAppContext};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(super) fn harness(cx: &mut TestAppContext) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        harness.controller.model.update(cx, |model, cx| {
            model.mode = Some(UiMode::Simple);
            model.service_installed = true;
            cx.notify();
        });
    });
    harness
}

#[gpui_kit::test]
fn onboarding_remembers_session_without_starting_a_host_and_modes_switch_live(
    cx: &mut TestAppContext,
) {
    let (tray, _, _) = FakeTray::available();
    let (installer, installs) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        harness.controller.model.update(cx, |model, cx| {
            model.mode = None;
            model.ui_elevation = Some(UiElevation::Limited);
            cx.notify();
        });
    });
    harness.push_store(
        StateStore {
            link: HostLink::NoHost,
            ..Default::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("onboarding-simple").visible());
        window.click("onboarding-next", cx);
        assert!(window.find("onboarding-service").visible());
        window.click("onboarding-session", cx);
        assert!(window.find("simple-lobby").visible());
        assert!(window.try_find("nav-instances").is_none());
    })
    .unwrap();

    cx.update(|cx| {
        let model = harness.controller.model.read(cx);
        assert_eq!(model.mode, Some(UiMode::Simple));
        assert_eq!(model.host_choice, Some(HostChoice::ElevatedSession));
        assert!(model.disconnect_on_exit);
    });
    assert_eq!(installs.load(Ordering::SeqCst), 0);
    assert!(!harness.drain_commands().iter().any(|cmd| matches!(
        cmd,
        UserCommand::Connect(_) | UserCommand::ConnectSimple { .. }
    )));

    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-settings", cx);
        for _ in 0..12 {
            if window.find("simple-switch-pro").visible() {
                break;
            }
            window.scroll(
                ("simple-scroll", 4usize),
                gpui_kit::ScrollDelta::Pixels(gpui_kit::point(
                    gpui_kit::px(0.),
                    gpui_kit::px(-180.),
                )),
                cx,
            );
        }
        window.click("simple-switch-pro", cx);
        assert!(window.find("nav-instances").visible());
        assert!(window.try_find("simple-shell").is_none());
        window.click("pro-settings", cx);
        window.click("pro-simple-mode", cx);
        assert!(window.find("simple-lobby").visible());
        assert!(window.try_find("onboarding-next").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn lobby_connect_passes_entered_room_and_options_to_the_join_command(cx: &mut TestAppContext) {
    let harness = harness(cx);
    harness.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    let _ = harness.drain_commands();
    // An ephemeral value lets us check write-only handling without a stored credential.
    let password = etd_app::new_instance_id().0;
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-identity-header", cx);
        for (id, value) in [
            ("simple-room", "Friday game"),
            ("simple-password", password.as_str()),
            ("simple-hostname", "guest-desktop"),
            ("simple-servers", "tcp://room.example:11010"),
        ] {
            window.click(id, cx);
            window.press(
                if cfg!(target_os = "macos") {
                    "cmd-a"
                } else {
                    "ctrl-a"
                },
                cx,
            );
            window.input(value, cx);
        }
        assert!(window.find("simple-password").value().is_none());
        window.click("simple-identity-header", cx);
        window.click("simple-more-header", cx);
        window.click("simple-latency-first", cx);
        window.click("simple-private-mode", cx);
        window.click("simple-more-header", cx);
        window.click("simple-primary", cx);
    })
    .unwrap();
    let joins: Vec<_> = harness
        .drain_commands()
        .into_iter()
        .filter(|cmd| matches!(cmd, UserCommand::ConnectSimple { .. }))
        .collect();
    let [
        command @ UserCommand::ConnectSimple {
            host,
            instance,
            view,
            password: submitted,
        },
    ] = joins.as_slice()
    else {
        panic!("expected a single join command");
    };
    assert_eq!(*host, HostMode::Service);
    assert_eq!(view.room_name, "Friday game");
    assert_eq!(view.hostname, "guest-desktop");
    assert_eq!(view.servers, ["tcp://room.example:11010"]);
    assert!(view.latency_first && view.private_mode && !view.disable_p2p);
    assert!(submitted.as_ref() == Some(&Secret::new(password.clone())));
    cx.update(|cx| {
        assert_eq!(
            harness.controller.model.read(cx).simple_instance.as_ref(),
            Some(instance)
        );
    });

    let client = Arc::new(FakeHostClient::new(HostMode::Service));
    let (bridge, _runtime) = AppRuntime::start(
        AppServices {
            clients: Arc::new(StaticFactory(client.clone())),
            launcher: Arc::new(FakeHostLauncher::default()),
            profiles: Arc::new(FakeProfileStore::default()),
        },
        BridgeConfig::default(),
    )
    .unwrap();
    bridge.commands.try_send(command.clone()).unwrap();
    let wait = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    wait.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(state) = bridge.states.recv().await {
                if state
                    .operations
                    .iter()
                    .any(|op| matches!(op.status, etd_app::OperationStatus::Accepted(_)))
                {
                    return;
                }
            }
            panic!("bridge closed before the join was accepted");
        })
        .await
        .expect("fake host received the join");
    });
    let calls = client.mutations();
    let [HostCall::Apply(apply)] = calls.as_slice() else {
        panic!("expected one Apply");
    };
    assert_eq!(apply.instance_id, instance.0);
    assert_eq!(apply.desired(), Desired::Running);
    let spec = apply.spec.as_ref().unwrap();
    assert_eq!(spec.ipv4, etd_app::simple::online_preset().ipv4);
    assert_eq!(spec.network_name, view.room_name);
    assert!(spec.network_secret.as_deref() == Some(password.as_str()));
}

#[gpui_kit::test]
fn gave_up_retry_uses_retry_start_for_the_selected_room(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let id = etd_app::new_instance_id();
    store.instances.insert(
        id.clone(),
        make_entry(
            id.as_str(),
            "Game",
            InstanceState::GaveUp,
            ManagementAccess::Pending,
            true,
        ),
    );
    harness.push_store(store, cx);
    let _ = harness.drain_commands();
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-primary", cx)
    })
    .unwrap();
    assert_eq!(harness.drain_commands(), vec![UserCommand::RetryStart(id)]);
}

#[gpui_kit::test]
fn member_window_tracks_live_rows_and_stops_watching_when_the_last_view_closes(
    cx: &mut TestAppContext,
) {
    let harness = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::QUERY_NODES]);
    let id = etd_app::new_instance_id();
    store.instances.insert(
        id.clone(),
        make_entry(
            id.as_str(),
            "Game",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            true,
        ),
    );
    let mut watch = etd_app::WatchedInstance::new(id.clone());
    watch.nodes = Some(vec![Node {
        peer_id: 41,
        hostname: "guest-desktop".into(),
        ipv4_cidr: "192.0.2.41/24".into(),
        cost: 1,
        latency_us: 18_000,
        ..Default::default()
    }]);
    store.watched = Some(watch);
    harness.push_store(store.clone(), cx);
    assert!(
        harness
            .drain_commands()
            .contains(&UserCommand::WatchMembers(Some(id)))
    );
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-open-members", cx);
    })
    .unwrap();
    let popout = harness
        .controller
        .members_window()
        .expect("member window opened");
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-open-members", cx)
    })
    .unwrap();
    assert_eq!(harness.controller.members_window(), Some(popout));
    cx.update_window(popout, |_, window, cx| {
        window.render_frame(cx);
        assert!(
            window
                .find("simple-member-41")
                .label()
                .unwrap()
                .contains("192.0.2.41")
        );
        window.click("simple-members-copy-ip", cx);
        assert_eq!(
            cx.read_from_clipboard().and_then(|c| c.text()).as_deref(),
            Some("10.144.144.1")
        );
    })
    .unwrap();

    let _ = harness.drain_commands();
    cx.update(|cx| {
        harness
            .controller
            .handle_window_input(WindowInput::CloseRequested, cx);
    });
    assert_eq!(harness.controller.members_window(), Some(popout));
    assert!(
        !harness
            .drain_commands()
            .contains(&UserCommand::WatchMembers(None))
    );

    store.link = HostLink::Reconnecting { attempt: 1 };
    harness.push_store(store.clone(), cx);
    cx.update_window(popout, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("simple-members-stale").visible());
        assert!(window.find("simple-member-41").visible());
    })
    .unwrap();

    // Once the new snapshot arrives, a departed peer disappears from both views.
    store.link = HostLink::Connected;
    store.watched.as_mut().unwrap().nodes = Some(Vec::new());
    harness.push_store(store, cx);
    cx.update_window(popout, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("simple-member-41").is_none());
        assert!(window.try_find("simple-members-stale").is_none());
        window.click("simple-members-title-close", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(harness.controller.members_window().is_none());
    assert!(
        harness
            .drain_commands()
            .contains(&UserCommand::WatchMembers(None))
    );
}

#[gpui_kit::test]
fn manual_tray_disconnect_targets_the_selected_room_but_exit_does_not_adopt_it(
    cx: &mut TestAppContext,
) {
    use etd_app::simple::tray_model::{COPY_IP_ID, DISCONNECT_ID};
    let (tray, _, _) = FakeTray::available();
    let menu = tray.menu.clone();
    tray.events.lock().unwrap().extend([
        TrayEvent::Menu(COPY_IP_ID.into()),
        TrayEvent::Menu(DISCONNECT_ID.into()),
    ]);
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let room = etd_app::new_instance_id();
    let other = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    for id in [&room, &other] {
        store.instances.insert(
            id.clone(),
            make_entry(
                id.as_str(),
                "Game",
                InstanceState::ReadyFull,
                ManagementAccess::Available,
                true,
            ),
        );
    }
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.mode = Some(UiMode::Simple);
            m.simple_instance = Some(room.clone());
            m.disconnect_on_exit = true;
            cx.notify();
        })
    });
    harness.push_store(store, cx);
    assert!(menu.lock().unwrap().items.iter().all(|item| !item.checked));
    let _ = harness.drain_commands();
    cx.update(|cx| {
        harness.controller.poll_tray(cx);
        assert_eq!(
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .as_deref(),
            Some("10.144.144.1")
        );
    });
    assert_eq!(
        harness.drain_commands(),
        vec![UserCommand::SetDesired {
            instance: room.clone(),
            desired: Desired::Stopped
        }]
    );
    cx.update(|cx| {
        harness
            .controller
            .request_exit(etd_app::window_tray::ExitReason::AppMenu, cx);
        harness.controller.end_session(cx);
    });
    let stops: Vec<_> = harness
        .drain_commands()
        .into_iter()
        .filter_map(|cmd| match cmd {
            UserCommand::DisconnectSimpleOnExit(room) => Some(room),
            _ => None,
        })
        .collect();
    assert!(stops.is_empty());
}

#[gpui_kit::test]
fn removing_the_selected_room_does_not_give_simple_mode_control_of_another_network(
    cx: &mut TestAppContext,
) {
    let harness = harness(cx);
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    let selected = etd_app::new_instance_id();
    let other = etd_app::new_instance_id();
    let entry = |id: &InstanceId| {
        make_entry(
            id.as_str(),
            "Game",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        )
    };
    store.instances.insert(selected.clone(), entry(&selected));
    harness.push_store(store.clone(), cx);
    store.instances.remove(&selected);
    store.instances.insert(other.clone(), entry(&other));
    harness.push_store(store, cx);
    cx.update(|cx| {
        assert_eq!(
            harness.controller.model.read(cx).simple_instance.as_ref(),
            Some(&selected)
        )
    });
}

#[gpui_kit::test]
fn stop_others_uses_only_the_networks_in_the_confirmation(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let room = etd_app::new_instance_id();
    let other = etd_app::new_instance_id();
    let later = etd_app::new_instance_id();
    let ready = |id: &InstanceId| {
        make_entry(
            id.as_str(),
            "Room",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        )
    };
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    store.connection_generation = Some(7);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    store.instances.insert(room.clone(), ready(&room));
    store.instances.insert(other.clone(), ready(&other));
    cx.update(|cx| {
        harness
            .controller
            .model
            .update(cx, |m, _| m.simple_instance = Some(room.clone()))
    });
    harness.push_store(store.clone(), cx);
    let _ = harness.drain_commands();
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-stop-others", cx);
        window.click("simple-stop-cancel", cx);
        window.click("simple-stop-others", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().is_empty());
    store.instances.insert(later.clone(), ready(&later));
    store.connection_generation = Some(8);
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-stop-confirm", cx)
    })
    .unwrap();
    let commands = harness.drain_commands();
    let [UserCommand::StopOtherNetworks(plan)] = commands.as_slice() else {
        panic!("expected one confirmed stop plan");
    };
    assert_eq!(plan.ids(), &[other]);
}

#[gpui_kit::test]
async fn installing_a_service_preserves_an_active_elevated_room(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let room = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    store.negotiated.as_mut().unwrap().host_mode = HostMode::ElevatedSession;
    store.instances.insert(
        room.clone(),
        make_entry(
            room.as_str(),
            "Current room",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        ),
    );
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, _| {
            m.service_installed = false;
            m.host_choice = Some(HostChoice::ElevatedSession);
        })
    });
    harness.push_store(store, cx);
    let _ = harness.drain_commands();
    cx.update(|cx| harness.controller.request_service_install(cx));
    cx.wait_for(harness.window, Duration::from_secs(2), |_, cx| {
        harness.controller.model.read(cx).service_installed
    })
    .await;
    assert!(
        !harness
            .drain_commands()
            .contains(&UserCommand::Connect(HostMode::Service))
    );
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-primary", cx)
    })
    .unwrap();
    assert!(harness.drain_commands().contains(&UserCommand::SetDesired {
        instance: room,
        desired: Desired::Stopped
    }));
}

#[gpui_kit::test]
fn installed_service_on_first_run_selects_existing_room_before_join(cx: &mut TestAppContext) {
    let harness = harness(cx);
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.mode = None;
            cx.notify();
        })
    });
    harness.push_store(StateStore::default(), cx);
    cx.update_window(harness.window, |_, window, cx| {
        window.click("onboarding-next", cx);
        assert_eq!(window.find("simple-primary").disabled(), Some(true));
        assert!(window.find("simple-connecting-ring").visible());
        window.click("simple-primary", cx);
    })
    .unwrap();
    let cmds = harness.drain_commands();
    assert_eq!(
        cmds.iter()
            .filter(|c| matches!(c, UserCommand::Connect(HostMode::Service)))
            .count(),
        1
    );
    assert!(
        !cmds
            .iter()
            .any(|c| matches!(c, UserCommand::ConnectSimple { .. }))
    );
    cx.update(|cx| assert!(harness.controller.model.read(cx).simple_instance.is_none()));
    let room = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    store.instances.insert(
        room.clone(),
        make_entry(
            room.as_str(),
            "Existing room",
            InstanceState::Stopped,
            ManagementAccess::Pending,
            false,
        ),
    );
    harness.push_store(store, cx);
    cx.update(|cx| {
        assert_eq!(
            harness.controller.model.read(cx).simple_instance.as_ref(),
            Some(&room)
        )
    });
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-primary", cx)
    })
    .unwrap();
    assert!(
        harness
            .drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::ConnectSimple { instance, .. } if instance == &room))
    );
}

#[gpui_kit::test]
fn members_copy_checks_the_room_and_connection_again_on_release(cx: &mut TestAppContext) {
    use gpui_kit::{ClipboardItem, InputEvent as _, MouseButton, MouseDownEvent, MouseUpEvent};
    let harness = harness(cx);
    let room = etd_app::new_instance_id();
    let other = etd_app::new_instance_id();
    let mut ready = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    for id in [&room, &other] {
        ready.instances.insert(
            id.clone(),
            make_entry(
                id.as_str(),
                "Room",
                InstanceState::ReadyFull,
                ManagementAccess::Available,
                false,
            ),
        );
    }
    cx.update(|cx| {
        harness
            .controller
            .model
            .update(cx, |m, _| m.simple_instance = Some(room.clone()))
    });
    harness.push_store(ready.clone(), cx);
    cx.update_window(harness.window, |_, window, cx| {
        window.click("simple-open-members", cx)
    })
    .unwrap();
    let popout = harness.controller.members_window().unwrap();
    // Both rooms deliberately have the same IP. Matching the string alone is insufficient.
    for (link, sync, selected, allowed) in [
        (HostLink::Connected, SyncState::Synced, &room, true),
        (HostLink::Connected, SyncState::Stale, &room, false),
        (
            HostLink::Reconnecting { attempt: 1 },
            SyncState::Synced,
            &room,
            false,
        ),
        (HostLink::Connected, SyncState::Synced, &other, false),
    ] {
        cx.update(|cx| {
            harness.controller.model.update(cx, |m, cx| {
                m.store = ready.clone();
                m.simple_instance = Some(room.clone());
                cx.notify();
            })
        });
        cx.update_window(popout, |_, window, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string("untouched".into()));
            window.render_frame(cx);
            let position = window.find("simple-members-copy-ip").bounds().center();
            let button = MouseButton::Left;
            let modifiers = window.modifiers();
            window.dispatch_event(
                MouseDownEvent {
                    button,
                    position,
                    modifiers,
                    click_count: 1,
                    first_mouse: false,
                }
                .to_platform_input(),
                cx,
            );
            // A host update can arrive after the button was drawn and pressed.
            harness.controller.model.update(cx, |m, cx| {
                m.store.link = link;
                m.store.sync = sync;
                m.simple_instance = Some(selected.clone());
                cx.notify();
            });
            window.dispatch_event(
                MouseUpEvent {
                    button,
                    position,
                    modifiers,
                    click_count: 1,
                }
                .to_platform_input(),
                cx,
            );
            assert_eq!(
                cx.read_from_clipboard().and_then(|c| c.text()).as_deref(),
                Some(if allowed { "10.144.144.1" } else { "untouched" })
            );
            window.render_frame(cx);
            if sync != SyncState::Synced
                || harness.controller.model.read(cx).store.is_reconnecting()
            {
                assert!(window.try_find("simple-members-copy-ip").is_none());
            }
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn session_relaunch_prefills_the_selected_profile_without_a_snapshot(cx: &mut TestAppContext) {
    use etd_app::simple::SimpleView;
    let harness = harness(cx);
    let room = etd_app::new_instance_id();
    cx.update(|cx| {
        harness.controller.model.update(cx, |m, cx| {
            m.simple_instance = Some(room.clone());
            m.service_installed = false;
            m.host_choice = Some(HostChoice::ElevatedSession);
            cx.notify();
        })
    });
    let mut saved = SimpleView::new_room("Friday game".into(), "Gaming PC".into());
    saved.servers = vec!["tcp://friend.example:11010".into()];
    saved.latency_first = true;
    saved.disable_p2p = true;
    saved.private_mode = true;
    let mut store = StateStore {
        link: HostLink::NoHost,
        ..Default::default()
    };
    for (id, view) in [
        (
            etd_app::new_instance_id(),
            SimpleView::new_room("Other room".into(), "Other PC".into()),
        ),
        (room.clone(), saved.clone()),
    ] {
        store.profiles.push(etd_app::Profile {
            instance_id: id,
            spec: view.create_spec(None).0,
            updated_at: Default::default(),
        });
    }
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("simple-password-hint").visible());
        assert!(window.find("simple-password").value().is_none());
        assert_eq!(window.find("simple-room").value(), Some("Friday game"));
        window.click("simple-identity-header", cx);
        assert_eq!(window.find("simple-hostname").value(), Some("Gaming PC"));
        assert_eq!(
            window.find("simple-servers").value(),
            Some("tcp://friend.example:11010")
        );
        window.click("simple-identity-header", cx);
        window.click("simple-primary", cx);
    })
    .unwrap();
    assert!(harness.drain_commands().into_iter().any(
        |cmd| matches!(cmd, UserCommand::ConnectSimple {
        instance, host: HostMode::ElevatedSession, view, password: None
    } if instance == room && view == saved)
    ));

    // As soon as the host supplies a spec it owns the defaults and password status.
    let mut live = connected_store(&[capability::INSTANCES, capability::TUN]);
    live.negotiated.as_mut().unwrap().host_mode = HostMode::ElevatedSession;
    live.profiles = store.profiles;
    let mut entry = make_entry(
        room.as_str(),
        "Current room",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        false,
    );
    entry.desired.as_mut().unwrap().spec = Some(
        SimpleView::new_room("Current room".into(), "Current PC".into())
            .create_spec(None)
            .0,
    );
    live.instances.insert(room, entry);
    harness.push_store(live, cx);
    cx.update_window(harness.window, |_, window, _| {
        assert_eq!(window.find("simple-room").value(), Some("Current room"));
        assert!(window.try_find("simple-password-hint").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn simple_mode_shows_profile_storage_failures_with_the_original_detail(cx: &mut TestAppContext) {
    let harness = harness(cx);
    let reason = "The profile library has an invalid record.";
    harness.push_store(
        StateStore {
            link: HostLink::NoHost,
            profile_error: Some(reason.into()),
            ..Default::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, cx| {
        let banner = window.find("banner-profile-error");
        assert!(banner.visible());
        assert!(!banner.label().unwrap().contains(reason));
        window.click("infobar-details-toggle", cx);
        assert_eq!(window.find("infobar-details-text").label(), Some(reason));
        window.render_frame(cx);
        // 8 px below the open text, plus the bar's 4 px padding and border.
        let gap = window.find("banner-profile-error").bounds().bottom()
            - window.find("infobar-details-text").bounds().bottom();
        assert!(gap >= gpui_kit::px(13.), "{gap:?}");
    })
    .unwrap();
}

#[gpui_kit::test]
fn empty_members_hint_waits_for_fifteen_seconds_and_resets_when_a_friend_joins(
    cx: &mut TestAppContext,
) {
    let harness = harness(cx);
    let room = etd_app::new_instance_id();
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    store.instances.insert(
        room.clone(),
        make_entry(
            room.as_str(),
            "Friday game",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        ),
    );
    let mut watch = etd_app::WatchedInstance::new(room);
    watch.nodes = Some(vec![
        Node {
            peer_id: 1,
            is_self: true,
            ipv4_cidr: "192.0.2.1/24".into(),
            ..Default::default()
        },
        Node {
            peer_id: 3,
            hostname: "public-relay".into(),
            ..Default::default()
        },
    ]);
    store.watched = Some(watch);
    harness.push_store(store.clone(), cx);
    cx.executor().advance_clock(Duration::from_secs(14));
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.find("simple-members-waiting").visible());
        assert!(w.try_find("simple-members-join-hint").is_none());
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_secs(2));
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        assert!(w.find("simple-members-join-hint").visible());
        assert!(w.find("simple-member-3").visible());
        assert!(
            w.find("simple-members-count")
                .label()
                .unwrap()
                .contains('0')
        );
        w.click("simple-open-members", cx);
    })
    .unwrap();
    let popout = harness.controller.members_window().unwrap();
    cx.update_window(popout, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("simple-members-join-hint").visible());
    })
    .unwrap();
    store
        .watched
        .as_mut()
        .unwrap()
        .nodes
        .as_mut()
        .unwrap()
        .push(Node {
            peer_id: 2,
            ipv4_cidr: "192.0.2.2/24".into(),
            ..Default::default()
        });
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.try_find("simple-members-join-hint").is_none());
        assert!(
            w.find("simple-members-count")
                .label()
                .unwrap()
                .contains('1')
        );
    })
    .unwrap();
    store.watched.as_mut().unwrap().nodes = Some(vec![]);
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, w, _| {
        assert!(w.find("simple-members-waiting").visible())
    })
    .unwrap();
}

#[gpui_kit::test]
fn professional_running_network_is_not_adopted_on_simple_handoff(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let room = etd_app::new_instance_id();
    let mut store = connected_store(&[capability::INSTANCES, capability::TUN]);
    store.instances.insert(
        room.clone(),
        make_entry(
            room.as_str(),
            "Office",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            true,
        ),
    );
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        h.controller.model.update(cx, |m, cx| {
            m.mode = Some(UiMode::Pro);
            m.service_installed = true;
            m.disconnect_on_exit = true;
            cx.notify();
        });
    });
    h.push_store(store.clone(), cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("pro-settings", cx);
        w.click("pro-simple-mode", cx);
        assert!(w.find("simple-lobby").visible());
        assert!(w.find("simple-room-not-owned").visible());
        w.click("simple-room-not-owned-dismiss", cx);
        assert!(w.try_find("simple-room-not-owned").is_none());
    })
    .unwrap();
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("simple-room-not-owned").is_none());
    })
    .unwrap();
    cx.update(|cx| {
        assert_eq!(
            h.controller.model.read(cx).simple_instance.as_ref(),
            Some(&room)
        );
        h.controller
            .request_exit(etd_app::window_tray::ExitReason::AppMenu, cx);
        h.controller.end_session(cx);
    });
    assert!(!h.drain_commands().iter().any(|cmd| matches!(
        cmd,
        UserCommand::DisconnectSimpleOnExit(_)
            | UserCommand::SetDesired {
                desired: Desired::Stopped,
                ..
            }
    )));
}
