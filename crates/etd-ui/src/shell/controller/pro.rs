//! Professional workspace navigation and host choices.
use super::UiController;
use crate::model::{DetailTab, Section};
use etd_app::{
    UserCommand, launcher_session::HostChoice, pro::telemetry::LogTarget, ui_prefs::UiMode,
    window_tray::Visibility,
};
use etd_contract::{HostMode, InstanceId};
use gpui_kit::App;

/// Last professional watch intents sent to the actor. Store snapshots arrive
/// for the watch itself, so refreshing an unchanged page must send nothing.
#[derive(Default)]
pub(super) struct ProWatches {
    /// A narrow window can show the navigation list without the selected page.
    content_hidden: bool,
    network: Option<InstanceId>,
    logs: Option<LogTarget>,
}

impl UiController {
    pub(crate) fn set_pro_content_visible(&self, visible: bool, cx: &App) {
        let hidden = !visible;
        if self.pro_watches.borrow().content_hidden != hidden {
            self.pro_watches.borrow_mut().content_hidden = hidden;
            self.sync_pro_watches(cx);
        }
    }

    pub(super) fn sync_pro_watches(&self, cx: &App) {
        let m = self.model.read(cx);
        let window = self.window_tray.borrow();
        let mut previous = self.pro_watches.borrow_mut();
        let visible = !previous.content_hidden
            && m.mode == Some(UiMode::Pro)
            && !m.choosing_privilege
            && !m.simple_settings
            && window.visibility() == Visibility::Shown
            && !window.is_exiting();
        let network = m
            .selected_instance
            .as_ref()
            .filter(|id| {
                visible && m.active_section == Section::Instances && m.store.instance(id).is_some()
            })
            .cloned();
        let logs = if visible && m.active_section == Section::HostLogs {
            Some(LogTarget::Host)
        } else if m.detail_tab == DetailTab::Logs {
            network.clone().map(LogTarget::Instance)
        } else {
            None
        };
        if network != previous.network && self.try_send_command(UserCommand::Watch(network.clone()))
        {
            previous.network = network;
        }
        if logs != previous.logs && self.try_send_command(UserCommand::WatchLogs(logs.clone())) {
            previous.logs = logs;
        }
    }

    pub fn select_section(&self, section: Section, cx: &mut App) {
        let opened_settings = self.model.update(cx, |m, cx| {
            if m.mode != Some(UiMode::Pro) || !section.available(&m.pro_vm()) {
                return false;
            }
            m.active_section = section;
            m.simple_settings = section == Section::Settings;
            cx.notify();
            m.simple_settings
        });
        if opened_settings {
            self.refresh_desktop(cx);
        }
        self.sync_pro_watches(cx);
    }

    pub fn select_instance(&self, instance: Option<InstanceId>, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            // A newly submitted editor draft may arrive before the actor's snapshot.
            if m.mode != Some(UiMode::Pro)
                || (m.active_section != Section::Editor
                    && instance.as_ref().is_some_and(|id| !m.has_network(id)))
            {
                return;
            }
            m.detail_tab = DetailTab::Overview;
            m.selected_instance = instance;
            m.active_section = Section::Instances;
            m.simple_settings = false;
            cx.notify();
        });
        self.sync_pro_watches(cx);
    }

    pub fn select_detail_tab(&self, tab: DetailTab, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            if m.mode != Some(UiMode::Pro)
                || m.active_section != Section::Instances
                || m.selected_instance.is_none()
                || !m
                    .pro_vm()
                    .tabs
                    .iter()
                    .any(|&item| DetailTab::from(item) == tab)
            {
                return;
            }
            m.detail_tab = tab;
            cx.notify();
        });
        self.sync_pro_watches(cx);
    }

    /// The first-run choice (doc#13 #choose): remembered, then acted on at
    /// once. Choosing the session form connects, which shows the one UAC
    /// prompt; nothing prompts later without a Connect.
    pub fn choose_host(&self, choice: HostChoice, cx: &mut App) {
        self.remember_host(choice, cx);
        match choice {
            HostChoice::Service => self.request_service_install(cx),
            HostChoice::ElevatedSession => {
                self.send_command(UserCommand::Connect(HostMode::ElevatedSession));
            }
        }
    }
}
