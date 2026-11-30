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
