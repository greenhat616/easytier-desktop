//! S4 routes, fake desktop operations, service removal confirmation and startup reconnect.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{
    HostLink, Profile, StateStore, UserCommand,
    launcher_session::{HostChoice, UiElevation},
    simple::SimpleView,
    ui_prefs::UiMode,
};
use etd_contract::{
    HostMode, InstanceId, InstanceState, Role,
    v1::{Candidate, Conflict, InstanceReclaim, ManagementAccess, ReclaimStatus},
};
use etd_ui::{
    ServiceInstaller,
    i18n::Diagnostic,
    model::SettingsPage,
    shell::platform::{DesktopFeature, DesktopPlatform, LoginState},
};
use gpui_kit::{
    App, AppContext as _, ScrollDelta, TestAppContext, Window, point, px, test::TestWindowExt as _,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const ROOM: &str = "34efaac9-5534-4527-9aae-85f6a974b10a";

fn settings_harness(cx: &mut TestAppContext, installer: Arc<dyn ServiceInstaller>) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        h.controller.model.update(cx, |m, cx| {
            m.mode = Some(UiMode::Simple);
            m.service_installed = true;
            m.simple_instance = Some(InstanceId(ROOM.into()));
            m.host_choice = Some(HostChoice::Service);
            cx.notify();
        });
    });
    h
}

fn stopped() -> StateStore {
    let mut store = connected_store(&[]);
    let mut entry = make_entry(
        ROOM,
        "Saved room",
        InstanceState::Stopped,
        ManagementAccess::LifecycleOnly,
        true,
    );
    entry.desired.as_mut().unwrap().spec = Some(
        SimpleView::new_room("Saved room".into(), "This machine".into())
            .create_spec(None)
            .0,
    );
    store.instances.insert(entry.id.clone(), entry);
    store
}

fn scroll_to(window: &mut Window, id: &'static str, cx: &mut App) {
    for _ in 0..16 {
        if window.find(id).visible() {
            return;
        }
        window.scroll(
            ("simple-scroll", 4usize),
            ScrollDelta::Pixels(point(px(0.), px(-180.))),
            cx,
        );
    }
    assert!(
        window.find(id).visible(),
        "settings control {id} is not reachable"
    );
}

#[gpui_kit::test]
fn settings_subpages_share_lobby_fields_and_unavailable_platform_controls(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    h.push_store(stopped(), cx);
    let _ = h.drain_commands();
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        window.click("settings-name", cx);
        assert_eq!(
            window.find("settings-name-input").value(),
            Some("This machine")
        );
        window.click("settings-name-input", cx);
        window.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        window.input("Game PC", cx);
        window.click("simple-settings-back", cx);
        window.click("settings-servers", cx);
        window.click("settings-server-input", cx);
        window.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        window.input("tcp://friend.example:11010", cx);
        window.click("simple-settings-back", cx);
        scroll_to(window, "settings-launch-at-login", cx);
        assert_eq!(
            window.find("settings-launch-at-login").disabled(),
            Some(true)
        );
        window.click("settings-reconnect-on-start", cx);
        scroll_to(window, "settings-member-notifications", cx);
        assert_eq!(
            window.find("settings-member-notifications").disabled(),
            Some(true)
        );
        scroll_to(window, "settings-open-logs", cx);
        assert_eq!(window.find("settings-open-logs").disabled(), Some(true));
        window.click("simple-settings-back", cx);
        window.click("simple-identity-header", cx);
        assert_eq!(window.find("simple-hostname").value(), Some("Game PC"));
        assert_eq!(
            window.find("simple-servers").value(),
            Some("tcp://friend.example:11010")
        );
    })
    .unwrap();
    cx.update(|cx| assert!(h.controller.model.read(cx).reconnect_on_start));
    assert!(
        !h.drain_commands()
            .iter()
            .any(|command| matches!(command, UserCommand::StartRememberedRoom { .. }))
    );
}

#[derive(Default)]
struct FakeDesktop {
    after_refresh: Option<Arc<FakeDesktop>>,
    disabled_by_windows: AtomicBool,
    login: AtomicBool,
    login_writes: AtomicUsize,
    reveals: AtomicUsize,
}
impl DesktopPlatform for FakeDesktop {
    fn refreshed(&self) -> Option<Arc<dyn DesktopPlatform>> {
        self.after_refresh
            .clone()
            .map(|d| d as Arc<dyn DesktopPlatform>)
    }
    fn supports(&self, _: DesktopFeature) -> bool {
        self.after_refresh.is_none()
    }
    fn launch_at_login(&self) -> Result<bool, Diagnostic> {
        Ok(self.login.load(Ordering::SeqCst))
    }
    fn set_launch_at_login(&self, enabled: bool) -> Result<(), Diagnostic> {
        self.disabled_by_windows.store(false, Ordering::SeqCst);
        self.login.store(enabled, Ordering::SeqCst);
        self.login_writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn login_state(&self) -> Result<LoginState, Diagnostic> {
        if self.disabled_by_windows.load(Ordering::SeqCst) {
            Ok(LoginState::DisabledByWindows)
        } else {
            self.launch_at_login().map(Into::into)
        }
    }
    fn reveal_folder(&self, _path: &Path) -> Result<(), Diagnostic> {
        self.reveals.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[gpui_kit::test]
fn professional_settings_navigation_refreshes_desktop_state(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    let refreshed = FakeDesktop {
        login: AtomicBool::new(true),
        ..Default::default()
    };
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.mode = Some(UiMode::Pro);
            cx.notify();
        });
        h.controller.set_desktop_platform(
            Arc::new(FakeDesktop {
                after_refresh: Some(Arc::new(refreshed)),
                ..Default::default()
            }),
            cx,
        );
    });
    h.push_store(connected_store(&[]), cx);
    cx.update_window(h.window, |_, window, cx| window.click("pro-settings", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let model = h.controller.model.read(cx);
        assert!(model.simple_settings && model.launch_at_login);
    });
}

#[gpui_kit::test]
fn fake_desktop_controls_commit_only_the_confirmed_value(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    let desktop = Arc::new(FakeDesktop {
        disabled_by_windows: AtomicBool::new(true),
        ..Default::default()
    });
    let unavailable = Arc::new(FakeDesktop {
        after_refresh: Some(desktop.clone()),
        ..Default::default()
    });
    cx.update(|cx| h.controller.set_desktop_platform(unavailable, cx));
    cx.run_until_parked();
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let model = h.controller.model.read(cx);
        assert!(model.login_disabled_by_windows);
        assert!(!model.launch_at_login);
    });
    cx.update_window(h.window, |_, window, cx| {
        scroll_to(window, "settings-launch-at-login", cx);
        window.click("settings-launch-at-login", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(desktop.login_writes.load(Ordering::SeqCst), 1);
    cx.update(|cx| {
        let model = h.controller.model.read(cx);
        assert!(model.launch_at_login);
        assert!(!model.login_disabled_by_windows);
    });
    cx.update_window(h.window, |_, window, cx| {
        scroll_to(window, "settings-member-notifications", cx);
        window.click("settings-member-notifications", cx);
        scroll_to(window, "settings-open-logs", cx);
        window.click("settings-open-logs", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(desktop.reveals.load(Ordering::SeqCst), 1);
    cx.update(|cx| assert!(h.controller.model.read(cx).member_notifications));
}

struct RemovalFake {
    calls: AtomicUsize,
    fail: bool,
}

#[gpui_kit::test]
fn service_card_installs_via_the_fake_adapter(cx: &mut TestAppContext) {
    let (installer, calls) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.service_installed = false;
            m.host_choice = Some(HostChoice::ElevatedSession);
            cx.notify();
        })
    });
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        scroll_to(window, "settings-service", cx);
        window.click("settings-service", cx);
        window.click("settings-install-service", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    cx.update(|cx| assert!(h.controller.model.read(cx).service_installed));
}
impl ServiceInstaller for RemovalFake {
    fn install(&self) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn uninstall(&self) -> Result<(), Diagnostic> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(Diagnostic {
                summary: "Removal was refused.".into(),
                details: Some("test maintenance conflict".into()),
            })
        } else {
            Ok(())
        }
    }
}

#[gpui_kit::test]
fn uninstall_requires_confirmation_then_falls_back_to_session(cx: &mut TestAppContext) {
    let installer = Arc::new(RemovalFake {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let h = settings_harness(cx, installer.clone());
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.ui_elevation = Some(UiElevation::Limited);
            cx.notify();
        })
    });
    h.push_store(stopped(), cx);
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        scroll_to(window, "settings-service", cx);
        window.click("settings-service", cx);
        window.click("settings-uninstall-service", cx);
        assert!(window.find("settings-uninstall-confirmation").visible());
        window.click("settings-cancel-uninstall", cx);
        assert_eq!(installer.calls.load(Ordering::SeqCst), 0);
        window.click("settings-uninstall-service", cx);
        window.click("settings-confirm-uninstall", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(installer.calls.load(Ordering::SeqCst), 1);
    cx.update(|cx| {
        let m = h.controller.model.read(cx);
        assert!(!m.service_installed);
        assert_eq!(m.host_choice, Some(HostChoice::ElevatedSession));
        assert_eq!(m.simple_instance, None);
        assert!(!m.reconnect_on_start);
    });
}

#[gpui_kit::test]
fn uninstall_failure_keeps_service_and_discloses_reason(cx: &mut TestAppContext) {
    let installer = Arc::new(RemovalFake {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let h = settings_harness(cx, installer.clone());
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        scroll_to(window, "settings-service", cx);
        window.click("settings-service", cx);
        window.click("settings-uninstall-service", cx);
        window.click("settings-confirm-uninstall", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(installer.calls.load(Ordering::SeqCst), 1);
    cx.update(|cx| assert!(h.controller.model.read(cx).service_installed));
    cx.update_window(h.window, |_, window, cx| {
        assert!(window.find("settings-uninstall-result").visible());
        window.click("infobar-details-toggle", cx);
        assert_eq!(
            window.find("infobar-details-text").label(),
            Some("test maintenance conflict")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn uninstall_without_session_support_returns_to_first_run(cx: &mut TestAppContext) {
    let installer = Arc::new(RemovalFake {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let h = settings_harness(cx, installer.clone());
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        scroll_to(window, "settings-service", cx);
        window.click("settings-service", cx);
        window.click("settings-uninstall-service", cx);
        window.click("settings-confirm-uninstall", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(installer.calls.load(Ordering::SeqCst), 1);
    cx.update(|cx| {
        let m = h.controller.model.read(cx);
        assert_eq!(m.mode, None);
        assert_eq!(m.host_choice, None);
        assert!(!m.service_installed);
    });
}

#[gpui_kit::test]
fn pending_cleanup_opens_report_and_back_returns_to_settings(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    let mut store = stopped();
    store.reclaim.candidates.push(Candidate {
        candidate_id: "pending".into(),
        kind: "test".into(),
        identity: "test candidate".into(),
        ..Default::default()
    });
    // Display-only conflicts and awaiting-confirmation generations are not
    // added a second time to the count of actionable cleanup items.
    store.reclaim.conflicts.push(Conflict::default());
    store.reclaim.instances.push(InstanceReclaim {
        status: ReclaimStatus::AwaitingConfirmation as i32,
        ..Default::default()
    });
    h.push_store(store, cx);
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings", cx);
        scroll_to(window, "settings-cleanup", cx);
        assert_eq!(
            window.find("settings-cleanup").label(),
            Some("System cleanup (1 pending)")
        );
        window.click("settings-cleanup", cx);
    })
    .unwrap();
    cx.update(|cx| {
        assert_eq!(
            h.controller.model.read(cx).settings_page,
            SettingsPage::Cleanup
        )
    });
    cx.update_window(h.window, |_, window, cx| {
        window.click("simple-settings-back", cx)
    })
    .unwrap();
    cx.update(|cx| {
        assert_eq!(
            h.controller.model.read(cx).settings_page,
            SettingsPage::Root
        )
    });
}

#[gpui_kit::test]
fn startup_reconnect_sends_one_existing_only_room_start(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.reconnect_on_start = true;
            cx.notify();
        })
    });
    h.push_store(stopped(), cx);
    let _ = h.drain_commands();
    cx.update(|cx| h.controller.begin_startup_reconnect(cx));
    h.push_store(stopped(), cx);
    let joins: Vec<_> = h
        .drain_commands()
        .into_iter()
        .filter(|c| matches!(c, UserCommand::StartRememberedRoom { .. }))
        .collect();
    assert!(
        matches!(joins.as_slice(), [UserCommand::StartRememberedRoom { host: HostMode::Service, instance }] if instance.0 == ROOM)
    );
}

#[gpui_kit::test]
fn startup_session_reconnect_asks_for_host_once_before_joining(cx: &mut TestAppContext) {
    let (installer, _) = FakeInstaller::ok();
    let h = settings_harness(cx, installer);
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.reconnect_on_start = true;
            m.service_installed = false;
            m.host_choice = Some(HostChoice::ElevatedSession);
            cx.notify();
        })
    });
    let mut offline = StateStore {
        link: HostLink::NoHost,
        ..Default::default()
    };
    offline.profiles.push(Profile {
        instance_id: InstanceId(ROOM.into()),
        updated_at: Default::default(),
        spec: SimpleView::new_room("Saved room".into(), "This machine".into())
            .create_spec(None)
            .0,
    });
    h.push_store(offline.clone(), cx);
    let _ = h.drain_commands();
    cx.update(|cx| h.controller.begin_startup_reconnect(cx));
    h.push_store(offline, cx);
    let opens: Vec<_> = h
        .drain_commands()
        .into_iter()
        .filter(|c| matches!(c, UserCommand::Connect(_)))
        .collect();
    assert_eq!(opens, [UserCommand::Connect(HostMode::ElevatedSession)]);
    let mut store = stopped();
    let negotiated = store.negotiated.as_mut().unwrap();
    negotiated.host_mode = HostMode::ElevatedSession;
    negotiated.role = Role::Control;
    h.push_store(store.clone(), cx);
    h.push_store(store, cx);
    let joins: Vec<_> = h
        .drain_commands()
        .into_iter()
        .filter(|c| matches!(c, UserCommand::StartRememberedRoom { .. }))
        .collect();
    assert!(matches!(
        joins.as_slice(),
        [UserCommand::StartRememberedRoom {
            host: HostMode::ElevatedSession,
            ..
        }]
    ));
}
