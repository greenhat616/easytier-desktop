//! Simple-mode navigation, members subscription and tray actions on the UI thread.
use super::UiController;
use crate::{i18n::t, pages::simple::members};
use etd_app::{
    TrayBackend as _, UserCommand,
    launcher_session::HostChoice,
    ui_prefs::UiMode,
    window_tray::{WindowInput, tray_menu},
};
use etd_app::{
    simple::{
        tray_model,
        vm::{self, SimplePick},
    },
    ui_prefs::LanguagePreference,
    window_tray::Visibility,
};
use etd_contract::Desired;
use etd_contract::{HostMode, InstanceId};
use gpui_kit::{AnyWindowHandle, App, px, size};
use gpui_kit::{ClipboardItem, Window};

/// Publish a handoff to Professional and relinquish ownership in the same write.
fn save_mode(mode: UiMode, first: bool, cx: &mut App) -> bool {
    let update = |p: &mut etd_app::ui_prefs::UiPreferences| {
        p.mode = Some(mode);
        if mode == UiMode::Pro {
            p.simple_owned_instance = None;
        }
        if first {
            p.disconnect_on_exit = true;
        }
    };
    if mode == UiMode::Pro
        && crate::theme::desktop_preferences(cx).is_some_and(|p| p.simple_owned_instance.is_some())
    {
        return crate::theme::update_room_preferences(update, cx).is_some();
    }
    crate::theme::update_preferences(update, cx);
    true
}

impl UiController {
    pub(crate) fn select_mode(&self, mode: UiMode, window: &mut Window, cx: &mut App) {
        self.cancel_startup_reconnect();
        self.model.update(cx, |m, cx| {
            m.onboarding_mode = mode;
            m.confirm_service_uninstall = false;
            m.simple_settings = false;
            cx.notify();
        });
        let m = self.model.read(cx);
        if (m.mode.is_none() || mode == UiMode::Simple)
            && !m.service_installed
            && m.host_choice.is_none()
            && (matches!(
                m.uninstall_status,
                Some(crate::model::InstallStatus::Succeeded)
            ) || m.store.link != etd_app::HostLink::Connected
                || m.store
                    .negotiated
                    .as_ref()
                    .is_none_or(|n| n.host_mode != HostMode::Service))
        {
            self.model.update(cx, |m, cx| {
                m.choosing_privilege = true;
                cx.notify();
            });
        } else {
            self.finish_mode(cx);
        }
        self.resize_for_mode(window, cx);
        self.sync_pro_watches(cx);
        self.sync_simple(cx);
    }

    pub(crate) fn resize_for_mode(&self, window: &mut Window, cx: &App) {
        let m = self.model.read(cx);
        let wide = m.mode == Some(UiMode::Pro) && !m.choosing_privilege;
        window.resize(if wide {
            size(px(1080.), px(720.))
        } else {
            size(px(360.), px(620.))
        });
    }

    pub(super) fn finish_mode(&self, cx: &mut App) {
        let mode = self.model.read(cx).onboarding_mode;
        let previous = self.model.read(cx).mode;
        let first = previous.is_none();
        if !save_mode(mode, first, cx) {
            return;
        }
        self.model.update(cx, |m, cx| {
            if mode == UiMode::Simple && m.mode != Some(mode) {
                m.pick_on_entry = true;
                m.candidate_decisions.clear();
            }
            m.mode = Some(mode);
            m.choosing_privilege = false;
            m.simple_settings = false;
            if first {
                m.disconnect_on_exit = true;
            }
            cx.notify();
        });
        if previous != Some(mode) {
            self.close_members(cx);
        }
        if mode == UiMode::Pro {
            self.leave_room_ui(cx);
            // Stop the members-only watch before starting the professional watch.
            self.sync_members(cx);
            if previous != Some(UiMode::Pro) {
                self.model.update(cx, |m, cx| {
                    if let Some(id) = &m.simple_instance
                        && m.has_network(id)
                    {
                        m.selected_instance = Some(id.clone());
                    }
                    m.active_section = crate::model::Section::Instances;
                    m.detail_tab = crate::model::DetailTab::Overview;
                    cx.notify();
                });
            }
        }
        self.sync_pro_watches(cx);
        self.connect_if_idle(cx);
    }

    /// Probe the existing configuration without releasing a live connection.
    pub(super) fn connect_if_idle(&self, cx: &App) {
        use etd_app::HostLink;
        let model = self.model.read(cx);
        if model.store.simple_connecting.is_none()
            && (model.store.unverified_host.is_some()
                || matches!(
                    model.store.link,
                    HostLink::Idle
                        | HostLink::NoHost
                        | HostLink::Closed
                        | HostLink::LaunchFailed(_)
                        | HostLink::UpgradeRequired { .. }
                ))
        {
            self.send_command(if model.service_installed {
                UserCommand::Connect(HostMode::Service)
            } else {
                UserCommand::AutoConnect
            });
        }
    }

    pub(crate) fn onboarding_privilege(
        &self,
        choice: HostChoice,
        window: &mut Window,
        cx: &mut App,
    ) {
        match choice {
            HostChoice::Service => self.request_service_install(cx),
            HostChoice::ElevatedSession => {
                if !self.model.read(cx).session_form_available() {
                    return;
                }
                self.remember_host(choice, cx);
                self.finish_mode(cx);
                self.resize_for_mode(window, cx);
                self.sync_simple(cx);
            }
        }
    }

    pub(crate) fn continue_without_service(&self, window: &mut Window, cx: &mut App) {
        if self.model.read(cx).onboarding_mode != UiMode::Pro {
            return;
        }
        self.finish_mode(cx);
        self.resize_for_mode(window, cx);
        self.sync_simple(cx);
    }

    pub(crate) fn remember_host(&self, choice: HostChoice, cx: &mut App) {
        if let Some(file) = self.choice_file.borrow().as_ref()
            && let Err(error) = file.save(choice)
        {
            tracing::warn!(%error, "could not save the host choice");
        }
        self.model.update(cx, |m, cx| {
            m.host_choice = Some(choice);
            cx.notify();
        });
    }

    pub(crate) fn language(&self, language: LanguagePreference, cx: &mut App) {
        crate::theme::update_preferences(|p| p.language = language, cx);
        crate::i18n::init(match language {
            LanguagePreference::ZhCn => Some("zh-CN"),
            LanguagePreference::En => Some("en"),
            LanguagePreference::FollowSystem => None,
        });
        self.model.update(cx, |m, cx| {
            m.language = language;
            cx.notify();
        });
        self.sync_simple(cx);
        cx.refresh_windows();
    }

    pub(crate) fn pick_instance(&self, id: InstanceId, cx: &mut App) {
        if self.model.read(cx).simple_instance.as_ref() == Some(&id) {
            self.model.update(cx, |m, _| m.pick_on_entry = false);
            return;
        }
        self.close_members(cx);
        self.leave_room_ui(cx);
        if crate::theme::update_room_preferences(
            |p| {
                let selected = id.0.parse().ok();
                if p.simple_instance != selected || p.simple_owned_instance != selected {
                    p.simple_owned_instance = None;
                }
                p.simple_instance = selected;
            },
            cx,
        )
        .is_none()
        {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.pick_on_entry = false;
            m.simple_instance = Some(id);
            cx.notify();
        });
        self.sync_members(cx);
    }

    pub(crate) fn simple_settings(&self, open: bool, cx: &mut App) {
        if self.model.read(cx).mode == Some(UiMode::Pro) {
            self.select_section(
                if open {
                    crate::model::Section::Settings
                } else {
                    crate::model::Section::Instances
                },
                cx,
            );
            return;
        }
        if open {
            self.refresh_desktop(cx);
        }
        self.model.update(cx, |m, cx| {
            m.simple_settings = open;
            m.settings_page = crate::model::SettingsPage::Root;
            m.settings_returning = false;
            m.confirm_service_uninstall = false;
            cx.notify();
        });
        self.sync_members(cx);
    }

    pub(crate) fn open_members(&self, cx: &mut App) {
        if self.model.read(cx).mode == Some(UiMode::Simple) {
            self.open_members_window(members::Columns::Simple, cx);
        }
    }

    pub(crate) fn open_pro_members(&self, selected: &InstanceId, cx: &mut App) {
        let model = self.model.read(cx);
        if model.mode == Some(UiMode::Pro)
            && !model.choosing_privilege
            && model.active_section == crate::model::Section::Instances
            && model.selected_instance.as_ref() == Some(selected)
            && model.store.instance(selected).is_some()
            && model
                .store
                .has_capability(etd_contract::capability::QUERY_NODES)
        {
            self.open_members_window(members::Columns::Full, cx);
        }
    }

    fn open_members_window(&self, columns: members::Columns, cx: &mut App) {
        if let Some(h) = *self.members_window.borrow()
            && h.update(cx, |_, w, _| w.activate_window()).is_ok()
        {
            return;
        }
        if let Ok(handle) = members::open(self.clone(), columns, cx) {
            *self.members_window.borrow_mut() = Some(handle);
            let ctrl = self.clone();
            let subscription = cx.on_window_closed(move |cx, id| {
                if ctrl
                    .members_window
                    .borrow()
                    .is_some_and(|h| h.window_id() == id)
                {
                    ctrl.members_window.borrow_mut().take();
                    ctrl.member_close_subscription.borrow_mut().take();
                    ctrl.sync_pro_watches(cx);
                    ctrl.sync_members(cx);
                }
            });
            *self.member_close_subscription.borrow_mut() = Some(subscription);
            self.sync_pro_watches(cx);
            self.sync_members(cx);
        }
    }

    pub fn members_window(&self) -> Option<AnyWindowHandle> {
        *self.members_window.borrow()
    }

    pub(super) fn close_members(&self, cx: &mut App) {
        self.member_close_subscription.borrow_mut().take();
        let handle = self.members_window.borrow_mut().take();
        if let Some(handle) = handle {
            let _ = handle.update(cx, |_, w, _| w.remove_window());
        }
    }

    pub(super) fn sync_members(&self, cx: &App) {
        let m = self.model.read(cx);
        let lobby_visible =
            self.window_tray.borrow().visibility() == Visibility::Shown && !m.simple_settings;
        let active = m.mode == Some(UiMode::Simple)
            && !m.choosing_privilege
            && !self.window_tray.borrow().is_exiting()
            && (lobby_visible || self.members_window().is_some() || self.notifications_enabled(cx));
        let next = if active {
            m.simple_instance.clone()
        } else {
            None
        };
        if *self.watched_members.borrow() != next {
            *self.watched_members.borrow_mut() = next.clone();
            self.send_command(UserCommand::WatchMembers(next));
        }
    }

    pub(super) fn sync_simple(&self, cx: &mut App) {
        let m = self.model.read(cx);
        if m.mode == Some(UiMode::Simple)
            && m.pick_on_entry
            && m.store.link == etd_app::HostLink::Connected
            && m.store.sync == etd_app::SyncState::Synced
            && m.store.simple_connecting.is_none()
        {
            match vm::pick_simple_instance(&m.store, m.simple_instance.as_ref()) {
                SimplePick::Selected(id) => self.pick_instance(id, cx),
                SimplePick::None => self.model.update(cx, |m, _| m.pick_on_entry = false),
                SimplePick::Choose(_) => {}
            }
        }
        self.sync_members(cx);
        // Each successful three-second member poll publishes a new snapshot.
        self.model.update(cx, |m, cx| {
            m.observe_empty_members(cx.background_executor().now())
        });
        let m = self.model.read(cx);
        let menu = if m.mode == Some(UiMode::Simple) {
            let tray = tray_model::SimpleTrayModel::derive(&m.store, m.simple_instance.as_ref());
            let status = crate::pages::simple::tray_status(&tray);
            let ip = tray.ip.as_ref().map(|ip| t!("UI1-ui.tray_ip", ip = ip));
            let menu = tray.menu(
                &status,
                ip.as_deref(),
                t!("UI2-lobby.disconnect"),
                t!("shell.open_easytier_desktop"),
                t!("host.exit"),
            );
            let summary = etd_app::window_tray::TraySummary {
                indicator: tray.indicator,
                tooltip: status,
            };
            let lost = self.tray_driver.borrow_mut().show(&summary);
            if let Some(input) = lost {
                self.handle_window_input(input, cx);
            }
            menu
        } else {
            tray_menu(t!("shell.open_easytier_desktop"), t!("host.exit"))
        };
        if self.model.read(cx).tray_available && self.shown_menu.borrow().as_ref() != Some(&menu) {
            let result = self.tray_driver.borrow_mut().backend_mut().set_menu(&menu);
            match result {
                Ok(()) => *self.shown_menu.borrow_mut() = Some(menu),
                Err(etd_app::TrayError::Unavailable(_)) => {
                    self.shown_menu.borrow_mut().take();
                    self.handle_window_input(WindowInput::TrayAvailability(false), cx);
                }
                Err(error) => tracing::debug!(%error, "could not update the tray menu"),
            }
        }
    }

    pub(super) fn handle_simple_tray(&self, id: &str, cx: &mut App) -> bool {
        let m = self.model.read(cx);
        if m.mode != Some(UiMode::Simple) {
            return false;
        }
        let tray = tray_model::SimpleTrayModel::derive(&m.store, m.simple_instance.as_ref());
        match id {
            tray_model::COPY_IP_ID => {
                if let Some(ip) = tray.ip {
                    cx.write_to_clipboard(ClipboardItem::new_string(ip));
                }
            }
            tray_model::DISCONNECT_ID => {
                if tray.can_disconnect
                    && let Some(instance) = m.simple_instance.clone()
                {
                    self.send_command(UserCommand::SetDesired {
                        instance,
                        desired: Desired::Stopped,
                    });
                }
            }
            _ => return false,
        }
        true
    }

    pub(super) fn prepare_simple_exit(&self, cx: &mut App) {
        let m = self.model.read(cx);
        if m.mode == Some(UiMode::Simple)
            && let Some(command) = vm::quit_disconnect(
                &m.store,
                m.simple_instance.as_ref(),
                m.disconnect_on_exit || m.session_disconnect_required(),
            )
        {
            self.send_command(command);
        }
        self.close_members(cx);
        self.sync_members(cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_app::ui_prefs::{UiPreferences, UiPreferencesStore};

    #[gpui_kit::test]
    fn professional_handoff_relinquishes_the_room_without_changing_the_selection(
        cx: &mut gpui_kit::TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            let dir = tempfile::tempdir().unwrap();
            let store = UiPreferencesStore::new(dir.path().join("prefs.json"));
            let id = etd_app::new_instance_id().0.parse().unwrap();
            store
                .save(&UiPreferences {
                    mode: Some(UiMode::Simple),
                    simple_instance: Some(id),
                    simple_owned_instance: Some(id),
                    ..Default::default()
                })
                .unwrap();
            crate::theme::load_preferences(Some(store.clone()), cx);
            assert!(save_mode(UiMode::Pro, false, cx));
            let saved = store.load().unwrap();
            assert_eq!(saved.mode, Some(UiMode::Pro));
            assert_eq!(saved.simple_instance, Some(id));
            assert!(saved.simple_owned_instance.is_none());
            assert_eq!(crate::theme::desktop_preferences(cx), Some(&saved));
        });
    }
}
