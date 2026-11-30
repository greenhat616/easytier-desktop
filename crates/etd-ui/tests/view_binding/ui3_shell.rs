//! Professional shell, navigation and host-connection bindings.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{
    HostLauncher as _, HostLink, LaunchFailure, LaunchFailureKind, StateStore, TrayIndicator,
    UserCommand,
};
use etd_contract::v1::ManagementAccess;
use etd_contract::{HostMode, InstanceState, capability};
use etd_testkit::fakes::launcher::FakeHostLauncher;
use etd_ui::ElevatedAwareLauncher;
use gpui_kit::test::{TestAppContextExt as _, TestWindowExt as _};
use gpui_kit::{AppContext as _, TestAppContext, px};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[gpui_kit::test]
fn pane_and_page_header_share_top_edge_and_banners_are_in_content(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(
        StateStore {
            link: HostLink::NoHost,
            ..Default::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, _cx| {
        let pane = window.find("pane-title").bounds();
        let header = window.find("app-header").bounds();
        let content = window.find("page-content").bounds();
        let notification = window.find("banner-no-host").bounds();
        assert!(pane.origin.x < header.origin.x);
        // The pane's toggle is inset in the top row; it must no longer start
        // beneath the header or the notification band.
        assert!(pane.origin.y < header.bottom());
        assert!(notification.origin.x >= content.origin.x + px(24.));
        assert!(notification.origin.y >= content.origin.y);
        assert!(notification.right() <= content.right());
        // Multiple action buttons are WinUI custom content below the message.
        let body = window
            .within("banner-no-host")
            .find("infobar-body")
            .bounds();
        let actions = window
            .within("banner-no-host")
            .find("infobar-actions")
            .bounds();
        assert!(actions.origin.y >= body.bottom());
        for id in [
            "btn-connect-service",
            "btn-connect-user",
            "btn-refresh",
            "btn-app-exit",
            "btn-nohost-install-service",
        ] {
            assert_eq!(window.find(id).bounds().size.height, px(32.), "{id}");
        }
    })
    .unwrap();
}

#[gpui_kit::test]
fn navigation_selection_and_collapse_are_live(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::QUERY_NODES,
        capability::LOGS,
    ]);
    for id in ["a", "b"] {
        let entry = make_entry(
            id,
            "Same name",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        );
        store.instances.insert(entry.id.clone(), entry);
    }
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, window, cx| {
        assert_eq!(window.find("btn-select-instance-a").selected(), Some(true));
        assert_eq!(window.find("nav-reclaim").selected(), Some(false));
        window.click("tab-nodes", cx);
        window.click("btn-select-instance-b", cx);
        assert_eq!(window.find("btn-select-instance-b").selected(), Some(true));
        assert!(window.find("tab-overview").visible());
        assert_eq!(
            harness.controller.model.read(cx).detail_tab,
            etd_ui::model::DetailTab::Overview
        );
        assert!(window.find("pro-network-indicator").visible());
        assert!(window.try_find("nav-access").is_none());
        window.click("nav-reclaim", cx);
        assert_eq!(window.find("nav-reclaim").selected(), Some(true));
        assert!(window.try_find("pro-network-indicator").is_none());
        window.click("nav-host-logs", cx);
        assert_eq!(window.find("nav-host-logs").selected(), Some(true));
        window.click("collapse", cx);
        assert_eq!(window.find("collapse").label(), Some("Expand navigation"));
        assert!(window.find("btn-select-instance-a").visible());
        window.click("collapse", cx);
        assert_eq!(window.find("collapse").label(), Some("Collapse navigation"));
        assert!(window.find("theme-follow-system").visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn theme_menu_switches_live_without_reopening_window(cx: &mut TestAppContext) {
    use gpui_kit::component::{Theme, ThemeMode};
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    harness.push_store(connected_store(&[capability::INSTANCES]), cx);

    cx.update_window(harness.window, |_, window, cx| {
        assert_eq!(
            window.find("theme-follow-system").label(),
            Some("Follow system (selected)")
        );
        let system_dark = ThemeMode::from(window.appearance()).is_dark();
        for (id, choice, expected) in [
            ("theme-dark", "Dark", true),
            ("theme-light", "Light", false),
            ("theme-follow-system", "Follow system", system_dark),
        ] {
            window.click(id, cx);
            assert_eq!(Theme::global(cx).is_dark(), expected);
            window.render_frame(cx);
            let label = format!("{choice} (selected)");
            assert_eq!(window.find(id).label(), Some(label.as_str()));
        }
    })
    .unwrap();
}

#[gpui_kit::test]
fn elevated_session_choice_and_recovery_keep_their_actions(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, installs) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| {
        harness.controller.model.update(cx, |model, _| {
            model.ui_elevation = Some(etd_app::launcher_session::UiElevation::Limited);
        });
    });
    harness.push_store(
        StateStore {
            link: HostLink::NoHost,
            ..StateStore::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("btn-choice-install-service").visible());
        window.click("btn-choice-elevated-session", cx);
    })
    .unwrap();
    assert!(
        harness
            .drain_commands()
            .contains(&UserCommand::Connect(HostMode::ElevatedSession))
    );
    assert_eq!(installs.load(Ordering::SeqCst), 0);

    harness.push_store(
        StateStore {
            link: HostLink::LaunchFailed(LaunchFailure {
                mode: Some(HostMode::ElevatedSession),
                kind: LaunchFailureKind::OtherUsersLeftovers,
                message: "original host diagnostic".into(),
            }),
            ..StateStore::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("btn-failed-cleanup-all").visible());
        let banner = window.find("banner-launch-failed");
        assert!(!banner.label().unwrap().contains("original host diagnostic"));
        assert!(window.try_find("infobar-details-text").is_none());
        window.click("infobar-details-toggle", cx);
        assert_eq!(
            window.find("infobar-details-text").label(),
            Some("original host diagnostic")
        );
    })
    .unwrap();
    harness.push_store(
        StateStore {
            session_host_exited: true,
            ..StateStore::default()
        },
        cx,
    );
    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("btn-session-cleanup").visible());
        window.click("btn-session-reconnect", cx);
    })
    .unwrap();
    assert!(
        harness
            .drain_commands()
            .contains(&UserCommand::Connect(HostMode::ElevatedSession))
    );
}

#[gpui_kit::test]
fn host_reconnecting_banner_keeps_last_known_data_and_tray_unchanged(cx: &mut TestAppContext) {
    let (tray, _, updates) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    let mut store = connected_store(&[capability::INSTANCES]);
    let entry = make_entry(
        "live",
        "Live Mesh",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    store.instances.insert(entry.id.clone(), entry);
    harness.push_store(store.clone(), cx);
    assert_eq!(updates.lock().unwrap().len(), 1);
    assert_eq!(updates.lock().unwrap()[0].0, TrayIndicator::Connected);

    // Host drops into Reconnecting: banner appears, instance stays visible, tray unchanged.
    store.link = HostLink::Reconnecting { attempt: 3 };
    harness.push_store(store, cx);

    cx.update_window(harness.window, |_, window, _cx| {
        let banner = window.find("banner-reconnecting");
        assert!(banner.visible());
        assert!(banner.label().unwrap().contains("attempt 3"));
        assert!(window.try_find("instance-row-live").is_some());
    })
    .unwrap();

    assert_eq!(
        updates.lock().unwrap().len(),
        1,
        "tray indicator must not change while reconnecting"
    );
}

#[gpui_kit::test]
async fn not_installed_offers_service_install_and_connects_on_success(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, install_calls) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    let store = StateStore {
        link: HostLink::LaunchFailed(LaunchFailure {
            mode: Some(HostMode::Service),
            kind: LaunchFailureKind::NotInstalled,
            message: "no host service is installed".into(),
        }),
        ..StateStore::default()
    };
    harness.push_store(store, cx);
    let _ = harness.drain_commands();

    cx.update_window(harness.window, |_, window, cx| {
        assert!(window.find("banner-not-installed").visible());
        window.click("btn-install-service", cx);
    })
    .unwrap();

    cx.wait_for(harness.window, Duration::from_secs(2), |_, _| {
        install_calls.load(Ordering::SeqCst) == 1
    })
    .await;

    // Wait briefly for the post-install Connect(Service) dispatch on foreground executor.
    cx.run_until_parked();
    let cmds = harness.drain_commands();
    assert!(cmds.contains(&UserCommand::Connect(HostMode::Service)));
}

#[gpui_kit::test]
fn elevated_user_host_refused_offers_the_service(cx: &mut TestAppContext) {
    // 1. Verify ElevatedAwareLauncher refuses User mode when elevated.
    let fake_launcher = Arc::new(FakeHostLauncher::default());
    let elevated_launcher = ElevatedAwareLauncher::new(fake_launcher, true);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let err = rt
        .block_on(elevated_launcher.ensure(HostMode::User))
        .expect_err("elevated user host must be refused");
    assert!(err.to_string().contains("elevated"));

    // 2. Verify UI shows elevated-refused banner offering the system service.
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, true);

    let store = StateStore {
        link: HostLink::LaunchFailed(LaunchFailure::new(Some(HostMode::User), &err)),
        ..StateStore::default()
    };
    harness.push_store(store, cx);
    let _ = harness.drain_commands();

    cx.update_window(harness.window, |_, window, cx| {
        let banner = window.find("banner-elevated-user-refused");
        assert!(banner.visible());
        assert!(
            banner
                .label()
                .unwrap()
                .contains("Elevated user host refused")
        );
        assert!(window.try_find("btn-offer-service-install").is_some());
        window.click("btn-offer-service-connect", cx);
    })
    .unwrap();

    let cmds = harness.drain_commands();
    assert!(cmds.contains(&UserCommand::Connect(HostMode::Service)));
}

#[test]
fn main_thread_constrained_stack_renders_all_views_banners_and_editor_without_overflow() {
    // Windows default main-thread stack is 1 MiB (0x100000), of which Win32 WndProc /
    // gpui_windows dispatch consumes ~110 KiB before entering GPUI rendering, while
    // gpui_component::Button::render alone uses ~340 KiB in unoptimized debug builds.
    // Run the full GPUI render + banners + editor + reclaim flow on a 768 KiB stack
    // thread (leaving 256 KiB Win32 headroom) so debug stack-frame bloat in etd-ui
    // fails deterministically in CI across all OSes.
    let handle = std::thread::Builder::new()
        .name("win-constrained-stack-repro".into())
        .stack_size(768 * 1024)
        .spawn(|| {
            let mut cx = TestAppContext::single();
            let (tray, _, _) = FakeTray::available();
            let (installer, _) = FakeInstaller::ok();
            let harness = TestHarness::new(&mut cx, Box::new(tray), installer, false);

            // 1. Render NotInstalled onboarding banner (first-run Windows state).
            harness.push_store(
                StateStore {
                    link: HostLink::LaunchFailed(LaunchFailure {
                        mode: Some(HostMode::Service),
                        kind: LaunchFailureKind::NotInstalled,
                        message: "no host service is installed".into(),
                    }),
                    ..StateStore::default()
                },
                &mut cx,
            );

            // 2. Render Reconnecting + CutUnconfirmed + Waiting + GaveUp + Reclaim + Editor.
            let mut store = connected_store(&[
                capability::INSTANCES,
                capability::TUN,
                capability::QUERY_NODES,
                capability::QUERY_ROUTES,
                capability::QUERY_TRAFFIC,
                capability::RECLAIM,
                capability::RECLAIM_CANDIDATES,
            ]);
            store.link = HostLink::Reconnecting { attempt: 2 };
            for entry in [
                make_entry(
                    "m1",
                    "Mesh One",
                    InstanceState::ReadyFull,
                    ManagementAccess::Available,
                    true,
                ),
                make_entry(
                    "cut1",
                    "Cut Mesh",
                    InstanceState::CutUnconfirmed,
                    ManagementAccess::Pending,
                    false,
                ),
            ] {
                store.instances.insert(entry.id.clone(), entry);
            }
            harness.push_store(store, &mut cx);

            cx.update_window(harness.window, |_, window, cx| {
                assert!(window.find("banner-reconnecting").visible());
                assert!(window.find("banner-cut-unconfirmed").visible());
                window.click("btn-new-network", cx);
                window.click("editor-network-name", cx);
                window.input("中文测试net", cx);
                window.click("editor-network-secret", cx);
                window.input("secret-123", cx);
                // The WinUI-style multiline InfoBars can consume different
                // vertical space depending on text metrics. Scroll like a
                // user until the later form control is in the viewport.
                for _ in 0..6 {
                    if window.find("btn-suggested-listeners").visible() {
                        break;
                    }
                    window.scroll(
                        "network-editor-scroll",
                        gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), px(-140.))),
                        cx,
                    );
                }
                window.click("btn-suggested-listeners", cx);
                window.click("editor-cancel", cx);
                window.click("nav-reclaim", cx);
                window.click("btn-select-instance-m1", cx);
            })
            .unwrap();
        })
        .expect("spawn 768 KiB stack thread");

    handle
        .join()
        .expect("768 KiB stack thread panicked or overflowed");
}

/// Offscreen product layout evidence for the gallery report. This reuses
/// the existing fake bridge, tray and installer; no host/runtime is started.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "requires a real offscreen renderer and GALLERY_SCREENSHOT_DIR"]
fn capture_product_layout_screenshots() {
    use etd_app::AppBridge;
    use etd_ui::{MainView, UiController};
    use gpui_kit::{Bounds, WindowBounds, WindowOptions, size};
    use gpui_kit::{
        HeadlessAppContext,
        platform::{current_headless_renderer, current_platform},
    };
    use std::path::PathBuf;
    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    for theme in ["light", "dark"] {
        let mut cx = HeadlessAppContext::with_platform(
            current_platform(true).text_system(),
            Arc::new(etd_ui::assets::FluentAssets),
            current_headless_renderer,
        );
        let (cmd_tx, _cmd_rx) = async_channel::unbounded();
        let (_state_tx, state_rx) = async_channel::bounded(1);
        let bridge = AppBridge {
            commands: cmd_tx,
            states: state_rx,
        };
        let (tray, _, _) = FakeTray::available();
        let (installer, _) = FakeInstaller::ok();
        let (handle, controller) = cx.update(|cx| {
            gpui_kit::init(cx);
            etd_ui::theme::install_palette(cx);
            let controller = UiController::new_for_window(
                bridge,
                None,
                Box::new(tray),
                installer,
                false,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            controller.apply_store(
                StateStore {
                    link: HostLink::NoHost,
                    ..Default::default()
                },
                cx,
            );
            cx.set_reduce_motion(true);
            let (handle, _) = gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds {
                        origin: Default::default(),
                        size: size(px(1200.), px(900.)),
                    })),
                    focus: false,
                    show: false,
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| MainView::new(controller.clone(), window, cx)),
            )
            .unwrap();
            (handle, controller)
        });
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.click(gpui_kit::SharedString::from(format!("theme-{theme}")), cx);
            window.click("btn-new-network", cx);
            window.render_frame(cx);
            assert!(window.find("banner-no-host").visible());
            assert!(window.find("network-editor-view").visible());
        })
        .unwrap();
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("product-layout-{theme}.png")))
            .unwrap();
        let mut store = connected_store(&[
            capability::INSTANCES,
            capability::QUERY_NODES,
            capability::QUERY_ROUTES,
            capability::QUERY_TRAFFIC,
            capability::LOGS,
            capability::RECLAIM,
            capability::ADMIN_CORES,
            capability::ADMIN_ALLOW_LIST,
        ]);
        for (id, name, state) in [
            ("friends", "Weekend LAN", InstanceState::ReadyFull),
            ("office", "Office", InstanceState::Waiting),
            ("home", "Home NAS", InstanceState::Stopped),
        ] {
            let entry = make_entry(id, name, state, ManagementAccess::Available, false);
            store.instances.insert(entry.id.clone(), entry);
        }
        cx.update(|cx| controller.apply_store(store.clone(), cx));
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.click("btn-select-instance-friends", cx);
            assert!(window.find("tab-overview").visible());
        })
        .unwrap();
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("pro-networks-{theme}.png")))
            .unwrap();
        store.negotiated.as_mut().unwrap().role = etd_contract::Role::Viewer;
        cx.update(|cx| controller.apply_store(store, cx));
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("pro-view-only").visible());
        })
        .unwrap();
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("pro-viewer-{theme}.png")))
            .unwrap();
    }
}
