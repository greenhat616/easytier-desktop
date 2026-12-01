//! Tray, window lifecycle and exit ordering.
use super::harness::{FakeInstaller, FakeTray, StaticFactory, TestHarness};
use etd_app::window_tray::{WindowAction, WindowInput};
use etd_app::{AppBridge, AppRuntime, AppServices, BridgeConfig, TrayEvent, UserCommand};
use etd_contract::HostMode;
use etd_testkit::fakes::host::{FakeHostClient, HostCall};
use etd_testkit::fakes::launcher::FakeHostLauncher;
use etd_testkit::fakes::profiles::FakeProfileStore;
use etd_ui::UiController;
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, TestAppContext};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[gpui_kit::test]
async fn trayless_fallback_keeps_window_and_exit_gate_runs_before_quit(cx: &mut TestAppContext) {
    // Part 1: Without tray (Wayland / GNOME fallback), closing window is vetoed with notice.
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(FakeTray::unavailable()), installer, false);
    cx.update_window(harness.window, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("header-no-tray-badge").is_some());
    })
    .unwrap();

    let action = cx.update(|cx| {
        harness
            .controller
            .handle_window_input(WindowInput::CloseRequested, cx)
    });
    assert_eq!(action, Some(WindowAction::KeepWindow));

    cx.update_window(harness.window, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("banner-keep-window").visible());
    })
    .unwrap();

    // Part 2: Real AppRuntime + FakeHostClient(User) runs ExitGate (releasing lease,
    // stopping subscriptions/tokio, removing tray) strictly BEFORE invoking quit hook.
    let client = Arc::new(FakeHostClient::new(HostMode::User));
    let launcher = Arc::new(FakeHostLauncher::default());
    launcher.script_probe(Ok(Some(FakeHostLauncher::target(HostMode::User))));
    let services = AppServices {
        clients: Arc::new(StaticFactory(client.clone())),
        launcher,
        profiles: Arc::new(FakeProfileStore::default()),
    };
    let (bridge, runtime) = AppRuntime::start(services, BridgeConfig::default()).unwrap();

    let (tray, removed_count, _) = FakeTray::available();
    let quit_called = Arc::new(AtomicBool::new(false));
    let quit_saw_tray_removed = Arc::new(AtomicBool::new(false));
    let quit_flag = quit_called.clone();
    let tray_removed_check = removed_count.clone();
    let saw_removed = quit_saw_tray_removed.clone();
    let (installer2, _) = FakeInstaller::ok();

    let controller = cx.update(|cx| {
        let ctrl = UiController::new_for_window(
            bridge,
            Some(runtime),
            Box::new(tray),
            installer2,
            false,
            std::rc::Rc::new(move |_| {
                saw_removed.store(
                    tray_removed_check.load(Ordering::SeqCst) == 1,
                    Ordering::SeqCst,
                );
                quit_flag.store(true, Ordering::SeqCst);
            }),
            cx,
        );
        ctrl.send_command(UserCommand::Connect(HostMode::User));
        ctrl
    });

    // Wait for background runtime to connect to FakeHostClient.
    for _ in 0..200 {
        if client
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::Snapshot))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Trigger ExitGate directly via AsyncApp and verify ordering.
    cx.background_executor.allow_parking();
    let mut async_cx = cx.to_async();
    controller.run_exit_gate(&mut async_cx).await;

    assert!(quit_called.load(Ordering::SeqCst), "quit hook must run");
    assert!(
        quit_saw_tray_removed.load(Ordering::SeqCst),
        "tray must be removed before cx.quit()"
    );
    assert!(
        client
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::ReleaseLease(_))),
        "ExitGate must settle user-host lease before stopping runtime and quitting"
    );
}

#[gpui_kit::test]
fn session_end_runs_the_exit_gate_without_quitting_again(cx: &mut TestAppContext) {
    let client = Arc::new(FakeHostClient::new(HostMode::User));
    let launcher = Arc::new(FakeHostLauncher::default());
    launcher.script_probe(Ok(Some(FakeHostLauncher::target(HostMode::User))));
    let services = AppServices {
        clients: Arc::new(StaticFactory(client.clone())),
        launcher,
        profiles: Arc::new(FakeProfileStore::default()),
    };
    let (bridge, runtime) = AppRuntime::start(services, BridgeConfig::default()).unwrap();
    let (tray, removed, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let quit_called = Arc::new(AtomicBool::new(false));
    let quit_flag = quit_called.clone();

    let controller = cx.update(|cx| {
        let ctrl = UiController::new_for_window(
            bridge,
            Some(runtime),
            Box::new(tray),
            installer,
            false,
            std::rc::Rc::new(move |_| quit_flag.store(true, Ordering::SeqCst)),
            cx,
        );
        ctrl.send_command(UserCommand::Connect(HostMode::User));
        ctrl
    });
    for _ in 0..200 {
        if client
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::Snapshot))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    cx.background_executor.allow_parking();
    cx.update(|cx| controller.end_session(cx));

    assert!(controller.is_exiting());
    assert!(controller.window_tray_snapshot().is_exiting());
    assert_eq!(removed.load(Ordering::SeqCst), 1, "tray removed once");
    assert!(
        !quit_called.load(Ordering::SeqCst),
        "GPUI is already quitting: the gate must not quit it again"
    );
    assert!(
        client
            .calls()
            .iter()
            .any(|call| matches!(call, HostCall::ReleaseLease(_))),
        "the user-host lease is settled before the session ends"
    );

    // GPUI's quit hook also runs after an ordinary exit: nothing runs twice.
    cx.update(|cx| controller.end_session(cx));
    assert_eq!(removed.load(Ordering::SeqCst), 1);
}

#[gpui_kit::test]
fn tray_hide_and_restore_preserves_state_and_exits_from_menu(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        etd_ui::theme::install_palette(cx);
    });
    let (cmd_tx, _cmd_rx) = async_channel::unbounded();
    let (_state_tx, state_rx) = async_channel::bounded(1);
    let bridge = AppBridge {
        commands: cmd_tx,
        states: state_rx,
    };

    let (tray, _removed, _updates) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let quit_called = Arc::new(AtomicBool::new(false));
    let quit_flag = quit_called.clone();

    let controller = cx.update(|cx| {
        UiController::start_with_exit_hook(
            bridge,
            None,
            Box::new(tray),
            None,
            installer,
            false,
            std::rc::Rc::new(move |_| {
                quit_flag.store(true, Ordering::SeqCst);
            }),
            cx,
        )
        .expect("start controller")
    });

    // Window opens at generation 1.
    assert_eq!(controller.window_tray_snapshot().generation(), 1);
    assert_eq!(
        controller.window_tray_snapshot().visibility(),
        etd_app::window_tray::Visibility::Shown
    );

    // Close hides to tray without quitting.
    let close_action =
        cx.update(|cx| controller.handle_window_input(WindowInput::CloseRequested, cx));
    assert_eq!(
        close_action,
        Some(WindowAction::CloseWindow { generation: 1 })
    );
    assert_eq!(
        controller.window_tray_snapshot().visibility(),
        etd_app::window_tray::Visibility::HiddenToTray
    );
    assert!(!quit_called.load(Ordering::SeqCst));

    // Tray activation restores a new window at generation 2.
    let open_action =
        cx.update(|cx| controller.handle_window_input(WindowInput::Tray(TrayEvent::Activated), cx));
    assert_eq!(
        open_action,
        Some(WindowAction::OpenWindow { generation: 2 })
    );
    assert_eq!(
        controller.window_tray_snapshot().visibility(),
        etd_app::window_tray::Visibility::Shown
    );
}

#[gpui_kit::test]
fn professional_tray_uses_host_state_for_checks_actions_and_cleanup(cx: &mut TestAppContext) {
    use super::harness::{connected_store, make_entry};
    use etd_app::ui_prefs::UiMode;
    use etd_contract::{
        Desired, InstanceId, InstanceState, Role, capability, v1::ManagementAccess,
    };
    use etd_ui::Section;

    let (tray, _, updates) = FakeTray::available();
    let menu = tray.menu.clone();
    let events = tray.events.clone();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let ctrl = &harness.controller;
    cx.update(|cx| ctrl.model.update(cx, |m, _| m.mode = Some(UiMode::Pro)));
    let mut store = connected_store(&[capability::INSTANCES, capability::RECLAIM]);
    store.connection_generation = Some(7);
    for (id, name, state) in [
        ("a", "R&D", InstanceState::ReadyFull),
        ("b", "Office", InstanceState::Stopped),
        ("c", "Lab", InstanceState::GaveUp),
    ] {
        let row = make_entry(id, name, state, ManagementAccess::Available, false);
        store.instances.insert(row.id.clone(), row);
    }
    store.reclaim.candidates.push(Default::default());
    store.reclaim.conflicts = vec![Default::default(); 2];
    harness.push_store(store.clone(), cx);
    let items = menu.lock().unwrap().items.clone();
    assert_eq!(items.len(), 7);
    assert_eq!(items[0].label, "1 network running");
    assert!(!items[0].enabled);
    assert!(items[1].label.starts_with("Lab ("));
    assert!(!items[1].checked && items[1].enabled);
    assert_eq!(items[2].label, "Office");
    assert!(!items[2].checked && items[2].enabled);
    assert_eq!(items[3].label, "R&D");
    assert!(items[3].checked && items[3].enabled);
    assert_eq!(items[4].label, "Cleanup report (1 pending)");
    assert_eq!(
        updates.lock().unwrap().last().unwrap().1,
        "EasyTier Desktop: 1 running, 1 failed, 1 pending cleanup"
    );
    let click = |index: usize| {
        events
            .lock()
            .unwrap()
            .push_back(TrayEvent::Menu(items[index].id.clone()))
    };
    harness.drain_commands();
    click(3);
    click(2);
    cx.update(|cx| ctrl.poll_tray(cx));
    assert_eq!(
        harness.drain_commands(),
        [
            UserCommand::SetDesired {
                instance: InstanceId("a".into()),
                desired: Desired::Stopped
            },
            UserCommand::SetDesired {
                instance: InstanceId("b".into()),
                desired: Desired::Running
            },
        ]
    );

    cx.update(|cx| ctrl.handle_window_input(WindowInput::CloseRequested, cx));
    click(1);
    cx.update(|cx| {
        ctrl.poll_tray(cx);
        assert_eq!(
            ctrl.model.read(cx).selected_instance,
            Some(InstanceId("c".into()))
        );
        assert_eq!(
            ctrl.window_tray_snapshot().visibility(),
            etd_app::window_tray::Visibility::Shown
        );
    });
    assert!(
        harness
            .drain_commands()
            .iter()
            .all(|cmd| !matches!(cmd, UserCommand::SetDesired { .. }))
    );

    cx.simulate_window_resize(
        harness.window,
        gpui_kit::size(gpui_kit::px(520.), gpui_kit::px(650.)),
    );
    click(4);
    cx.update(|cx| ctrl.poll_tray(cx));
    cx.update_window(harness.window, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("reclaim-report-view").is_some());
    })
    .unwrap();
    cx.update(|cx| ctrl.handle_window_input(WindowInput::CloseRequested, cx));
    click(4);
    cx.update(|cx| {
        ctrl.poll_tray(cx);
        assert_eq!(ctrl.model.read(cx).active_section, Section::Reclaim);
        assert_eq!(
            ctrl.window_tray_snapshot().visibility(),
            etd_app::window_tray::Visibility::Shown
        );
    });

    store.reclaim.candidates.clear();
    store.instances.remove(&InstanceId("b".into()));
    let replacement = make_entry(
        "a",
        "R&D",
        InstanceState::Stopped,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(replacement.id.clone(), replacement);
    harness.push_store(store.clone(), cx);
    assert!(
        menu.lock()
            .unwrap()
            .items
            .iter()
            .all(|item| item.id != items[4].id)
    );
    cx.update(|cx| ctrl.select_section(Section::Instances, cx));
    harness.drain_commands();
    click(3);
    click(2);
    click(4);
    cx.update(|cx| {
        ctrl.poll_tray(cx);
        assert_eq!(ctrl.model.read(cx).active_section, Section::Instances);
    });
    assert!(harness.drain_commands().is_empty());

    let before_reconnect = menu.lock().unwrap().items[2].id.clone();
    store.connection_generation = Some(8);
    harness.push_store(store.clone(), cx);
    events
        .lock()
        .unwrap()
        .push_back(TrayEvent::Menu(before_reconnect));
    cx.update(|cx| ctrl.poll_tray(cx));
    assert!(harness.drain_commands().is_empty());
    let before_downgrade = menu.lock().unwrap().items[2].id.clone();
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    harness.push_store(store, cx);
    assert!(!menu.lock().unwrap().items[2].enabled);
    assert_eq!(
        menu.lock().unwrap().items[0].label,
        "0 networks running (read-only)"
    );
    events
        .lock()
        .unwrap()
        .push_back(TrayEvent::Menu(before_downgrade));
    cx.update(|cx| ctrl.poll_tray(cx));
    assert!(harness.drain_commands().is_empty());
}

#[gpui_kit::test]
fn professional_tray_distinguishes_network_attention_from_actionable_cleanup(
    cx: &mut TestAppContext,
) {
    use super::harness::{connected_store, make_entry};
    use etd_contract::{InstanceState, capability, v1::ManagementAccess};
    let (tray, _, updates) = FakeTray::available();
    let menu = tray.menu.clone();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::RECLAIM]);
    let row = make_entry(
        "retry",
        "Office",
        InstanceState::Backoff,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(row.id.clone(), row);
    store.reclaim.conflicts.push(Default::default());
    harness.push_store(store.clone(), cx);
    let tooltip = || updates.lock().unwrap().last().unwrap().1.clone();
    let has_report = || {
        menu.lock()
            .unwrap()
            .items
            .iter()
            .any(|item| item.id == "pro.cleanup")
    };
    assert_eq!(tooltip(), "EasyTier Desktop: 0 running, 1 needs attention");
    assert!(!has_report());
    store.reclaim.candidates.push(Default::default());
    harness.push_store(store.clone(), cx);
    assert_eq!(
        tooltip(),
        "EasyTier Desktop: 0 running, 1 needs attention, 1 pending cleanup"
    );
    assert!(has_report());
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|cap| cap != capability::RECLAIM);
    harness.push_store(store, cx);
    assert_eq!(tooltip(), "EasyTier Desktop: 0 running, 1 needs attention");
    assert!(!has_report());
}

#[gpui_kit::test]
fn professional_tray_shows_why_a_command_could_not_be_sent(cx: &mut TestAppContext) {
    use super::harness::{connected_store, make_entry};
    use etd_contract::{InstanceState, capability, v1::ManagementAccess};
    let (commands, receiver) = async_channel::bounded(1);
    let (_, states) = async_channel::bounded(1);
    let (tray, _, _) = FakeTray::available();
    let events = tray.events.clone();
    let menu = tray.menu.clone();
    let (installer, _) = FakeInstaller::ok();
    let ctrl = cx.update(|cx| {
        gpui_kit::init(cx);
        etd_ui::theme::install_palette(cx);
        UiController::new_for_window(
            AppBridge {
                commands: commands.clone(),
                states,
            },
            None,
            Box::new(tray),
            installer,
            false,
            std::rc::Rc::new(|_| {}),
            cx,
        )
    });
    let mut store = connected_store(&[capability::INSTANCES]);
    let row = make_entry(
        "office",
        "Office",
        InstanceState::Stopped,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(row.id.clone(), row);
    cx.update(|cx| ctrl.apply_store(store, cx));
    let id = menu.lock().unwrap().items[1].id.clone();
    while receiver.try_recv().is_ok() {}
    commands.try_send(UserCommand::Watch(None)).unwrap();
    for (closed, reason) in [
        (false, "still sending earlier requests"),
        (true, "connection manager has stopped"),
    ] {
        if closed {
            receiver.close();
        }
        cx.update(|cx| ctrl.handle_window_input(WindowInput::CloseRequested, cx));
        events
            .lock()
            .unwrap()
            .push_back(TrayEvent::Menu(id.clone()));
        let window = cx.update(|cx| {
            ctrl.poll_tray(cx);
            assert_eq!(
                ctrl.window_tray_snapshot().visibility(),
                etd_app::window_tray::Visibility::Shown
            );
            cx.windows()[0]
        });
        cx.update_window(window, |_, w, cx| {
            w.render_frame(cx);
            let error = w.find("banner-tray-command");
            assert!(error.visible() && error.label().unwrap().contains(reason));
            w.click("btn-dismiss-tray-command", cx);
            w.render_frame(cx);
            assert!(w.try_find("banner-tray-command").is_none());
        })
        .unwrap();
    }
}
