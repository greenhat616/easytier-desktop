//! S4 navigation, desktop preference actions, startup reconnect, and confirmed
//! service removal. Blocking desktop operations never run on GPUI's thread.
use super::UiController;
use crate::{
    i18n::{Diagnostic, t},
    model::{InstallStatus, SettingsPage},
    shell::platform::{DesktopFeature, DesktopPlatform, LoginState, log_folder},
};
use etd_app::{
    launcher_session::HostChoice,
    ui_prefs::{StartupJoinAction, UiMode, startup_join_action},
};
use gpui_kit::App;
use std::sync::Arc;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum StartupReconnect {
    #[default]
    Done,
    Waiting,
    HostRequested,
}

impl UiController {
    pub(crate) fn settings_root_visible(&self, mode: Option<UiMode>, cx: &App) -> bool {
        let model = self.model.read(cx);
        if model.mode != mode || model.choosing_privilege {
            return false;
        }
        match mode {
            Some(UiMode::Pro) => self.pro_page_visible(crate::model::Section::Settings, cx),
            Some(UiMode::Simple) => {
                let window = self.window_tray.borrow();
                model.simple_settings
                    && model.settings_page == SettingsPage::Root
                    && window.visibility() == etd_app::window_tray::Visibility::Shown
                    && !window.is_exiting()
            }
            None => false,
        }
    }

    /// Arm a single reconnect attempt at app launch; saving a preference
    /// later in Settings must not initiate an unrequested connection.
    pub fn begin_startup_reconnect(&self, cx: &mut App) {
        let m = self.model.read(cx);
        if m.mode == Some(UiMode::Simple) && m.reconnect_on_start && m.simple_instance.is_some() {
            self.startup_reconnect.set(StartupReconnect::Waiting);
            self.maybe_startup_reconnect(cx);
        }
    }

    pub(super) fn cancel_startup_reconnect(&self) {
        self.startup_reconnect.set(StartupReconnect::Done);
    }

    pub(super) fn maybe_startup_reconnect(&self, cx: &mut App) {
        let stage = self.startup_reconnect.get();
        if stage == StartupReconnect::Done {
            return;
        }
        if self.window_tray.borrow().is_exiting() {
            self.cancel_startup_reconnect();
            return;
        }
        let m = self.model.read(cx);
        if m.mode != Some(UiMode::Simple) || !m.reconnect_on_start || m.choosing_privilege {
            self.cancel_startup_reconnect();
            return;
        }
        match startup_join_action(
            &m.store,
            m.simple_instance.as_ref(),
            m.simple_host(),
            stage == StartupReconnect::HostRequested,
        ) {
            StartupJoinAction::Wait => {}
            StartupJoinAction::Skip => self.cancel_startup_reconnect(),
            StartupJoinAction::OpenHost(command) => {
                self.startup_reconnect.set(StartupReconnect::HostRequested);
                self.send_command(command);
            }
            StartupJoinAction::Join(command) => {
                self.cancel_startup_reconnect();
                self.send_command(command);
            }
        }
    }

    pub(crate) fn settings_page(&self, page: SettingsPage, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            m.settings_returning =
                page == SettingsPage::Root && m.settings_page != SettingsPage::Root;
            m.settings_page = page;
            m.confirm_service_uninstall = false;
            cx.notify();
        });
    }

    /// Inject the desktop adapter (UI2-os) or a fake. Availability is queried
    /// without doing a system mutation; the login state is read off-thread.
    pub fn set_desktop_platform(&self, platform: Arc<dyn DesktopPlatform>, cx: &mut App) {
        *self.desktop_platform.borrow_mut() = platform.clone();
        let login_supported = platform.supports(DesktopFeature::LaunchAtLogin);
        self.model.update(cx, |m, cx| {
            m.settings_platform_busy = login_supported;
            m.settings_platform_error = None;
            cx.notify();
        });
        if !login_supported {
            return;
        }
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move { platform.login_state() })
                .await;
            cx.update(|cx| ctrl.finish_login_setting(result, cx));
        })
        .detach();
    }

    pub(crate) fn desktop_supports(&self, feature: DesktopFeature) -> bool {
        self.desktop_platform.borrow().supports(feature)
    }

    pub(crate) fn desktop_unavailable_hint(&self, feature: DesktopFeature) -> &'static str {
        self.desktop_platform.borrow().unavailable_hint(feature)
    }

    pub(crate) fn change_login_setting(&self, enabled: bool, cx: &mut App) {
        if !self.desktop_supports(DesktopFeature::LaunchAtLogin)
            || self.model.read(cx).settings_platform_busy
        {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.settings_platform_busy = true;
            m.settings_platform_error = None;
            cx.notify();
        });
        let platform = self.desktop_platform.borrow().clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    platform.set_launch_at_login(enabled)?;
                    platform.login_state()
                })
                .await;
            cx.update(|cx| ctrl.finish_login_setting(result, cx));
        })
        .detach();
    }

    fn finish_login_setting(&self, result: Result<LoginState, Diagnostic>, cx: &mut App) {
        if let Ok(state) = &result {
            crate::theme::update_preferences(|p| p.launch_at_login = *state == LoginState::On, cx);
        }
        self.model.update(cx, |m, cx| {
            m.settings_platform_busy = false;
            match result {
                Ok(state) => {
                    m.launch_at_login = state == LoginState::On;
                    m.login_disabled_by_windows = state == LoginState::DisabledByWindows;
                    m.settings_platform_error = None;
                }
                Err(error) => m.settings_platform_error = Some(error),
            }
            cx.notify();
        });
    }

    pub(crate) fn change_reconnect_on_start(&self, enabled: bool, cx: &mut App) {
        if !enabled {
            self.cancel_startup_reconnect();
        }
        crate::theme::update_preferences(|p| p.reconnect_at_boot = enabled, cx);
        self.model.update(cx, |m, cx| {
            m.reconnect_on_start = enabled;
            cx.notify();
        });
    }

    pub(crate) fn change_member_notifications(&self, enabled: bool, cx: &mut App) {
        if !self.desktop_supports(DesktopFeature::MemberNotifications) {
            return;
        }
        crate::theme::update_preferences(|p| p.member_notifications = enabled, cx);
        self.model.update(cx, |m, cx| {
            m.member_notifications = enabled;
            cx.notify();
        });
        self.sync_members(cx);
    }

    pub(crate) fn reveal_logs(&self, cx: &mut App) {
        if !self.desktop_supports(DesktopFeature::RevealFolder)
            || self.model.read(cx).settings_platform_busy
        {
            return;
        }
        let Some(path) = log_folder() else {
            self.model.update(cx, |m, cx| {
                m.settings_platform_error =
                    Some(Diagnostic::new(t!("UI2-settings.log_folder_missing"), ""));
                cx.notify();
            });
            return;
        };
        self.model.update(cx, |m, cx| {
            m.settings_platform_busy = true;
            m.settings_platform_error = None;
            cx.notify();
        });
        let platform = self.desktop_platform.borrow().clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move { platform.reveal_folder(&path) })
                .await;
            cx.update(|cx| {
                ctrl.model.update(cx, |m, cx| {
                    m.settings_platform_busy = false;
                    m.settings_platform_error = result.err();
                    cx.notify();
                })
            });
        })
        .detach();
    }

    pub(crate) fn confirm_service_removal(&self, show: bool, cx: &mut App) {
        if show
            && self.model.read(cx).mode == Some(UiMode::Pro)
            && !self.pro_page_visible(crate::model::Section::Settings, cx)
        {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.confirm_service_uninstall = show
                && !m.settings_read_only()
                && m.settings_service_installed()
                && !matches!(m.install_status, Some(InstallStatus::InProgress))
                && !matches!(m.uninstall_status, Some(InstallStatus::InProgress));
            cx.notify();
        });
    }

    pub(crate) fn request_service_uninstall(&self, cx: &mut App) {
        let m = self.model.read(cx);
        if !m.confirm_service_uninstall
            || m.settings_read_only()
            || (m.mode == Some(UiMode::Pro)
                && !self.pro_page_visible(crate::model::Section::Settings, cx))
            || !m.settings_service_installed()
            || matches!(m.install_status, Some(InstallStatus::InProgress))
            || matches!(m.uninstall_status, Some(InstallStatus::InProgress))
        {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.confirm_service_uninstall = false;
            m.uninstall_status = Some(InstallStatus::InProgress);
            cx.notify();
        });
        let installer = self.installer.clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move { installer.uninstall() })
                .await;
            cx.update(|cx| match result {
                Ok(()) => ctrl.service_removed(cx),
                Err(error) => ctrl.model.update(cx, |m, cx| {
                    m.uninstall_status = Some(InstallStatus::Failed(error));
                    cx.notify();
                }),
            });
        })
        .detach();
    }

    fn service_removed(&self, cx: &mut App) {
        self.cancel_startup_reconnect();
        self.leave_room_ui(cx);
        let session = self.model.read(cx).session_form_available();
        let choice = session.then_some(HostChoice::ElevatedSession);
        let choice_error = self.choice_file.borrow().as_ref().and_then(|file| {
            match choice {
                Some(choice) => file.save(choice),
                None => file.clear(),
            }
            .err()
        });
        crate::theme::update_preferences(
            |p| {
                p.simple_instance = None;
                p.simple_owned_instance = None;
                p.reconnect_at_boot = false;
                if !session {
                    p.mode = None;
                }
            },
            cx,
        );
        self.model.update(cx, |m, cx| {
            m.service_installed = false;
            m.install_status = None;
            m.uninstall_status = Some(InstallStatus::Succeeded);
            m.host_choice = choice;
            m.simple_instance = None;
            m.reconnect_on_start = false;
            m.pick_on_entry = false;
            if !session {
                m.mode = None;
                m.simple_settings = false;
                m.settings_page = SettingsPage::Root;
                m.settings_returning = false;
                m.choosing_privilege = false;
            }
            if let Some(error) = choice_error {
                m.settings_platform_error = Some(Diagnostic::new(
                    t!("UI2-settings.choice_save_failed", reason = error),
                    "",
                ));
            }
            cx.notify();
        });
        if let Some((_, window)) = *self.active_window.borrow() {
            let _ = window.update(cx, |_, window, cx| self.resize_for_mode(window, cx));
        }
        self.sync_simple(cx);
    }
}
