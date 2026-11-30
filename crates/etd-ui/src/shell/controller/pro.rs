//! Professional workspace navigation and host choices.
use super::UiController;
use crate::model::{DetailTab, Section};
use etd_app::{UserCommand, launcher_session::HostChoice};
use etd_contract::{HostMode, InstanceId};
use gpui_kit::App;

impl UiController {
    pub fn select_section(&self, section: Section, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            m.active_section = section;
            m.simple_settings = false;
            cx.notify();
        });
    }

    pub fn select_instance(&self, instance: Option<InstanceId>, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            m.selected_instance = instance.clone();
            m.active_section = Section::Instances;
            cx.notify();
        });
        self.send_command(UserCommand::Watch(instance));
    }

    pub fn select_detail_tab(&self, tab: DetailTab, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            if let Some(cap) = tab.required_capability()
                && !m.store.has_capability(cap)
            {
                return;
            }
            m.detail_tab = tab;
            cx.notify();
        });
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
