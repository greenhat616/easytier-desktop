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
    admin: Option<(Section, u64, String, String)>,
    network: Option<NetworkWatch>,
    logs: Option<LogTarget>,
    diagnostics: Option<etd_app::pro::diagnostics::DiagnosticWatch>,
    peer: Option<crate::pages::pro::sessions::PeerSelection>,
    catalog_requested: bool,
    timeline: Option<InstanceId>,
}

#[derive(Clone, PartialEq)]
enum NetworkWatch {
    All(InstanceId),
    Nodes(InstanceId),
}

impl UiController {
    pub(crate) fn set_pro_content_visible(&self, visible: bool, cx: &mut App) {
        let hidden = !visible;
        if self.pro_watches.borrow().content_hidden != hidden {
            self.pro_watches.borrow_mut().content_hidden = hidden;
            if hidden && self.model.read(cx).confirm_service_uninstall {
                self.model.update(cx, |m, cx| {
                    m.confirm_service_uninstall = false;
                    cx.notify();
                });
            }
            self.sync_pro_watches(cx);
        }
    }

    pub(crate) fn pro_page_visible(&self, section: Section, cx: &App) -> bool {
        let m = self.model.read(cx);
        let window = self.window_tray.borrow();
        m.mode == Some(UiMode::Pro)
            && !m.choosing_privilege
            && (if m.simple_settings {
                Section::Settings
            } else {
                m.active_section
            }) == section
            && !self.pro_watches.borrow().content_hidden
            && window.visibility() == Visibility::Shown
            && !window.is_exiting()
    }

    pub(crate) fn diagnostic_peer(&self) -> Option<crate::pages::pro::sessions::PeerSelection> {
        self.pro_watches.borrow().peer.clone()
    }

    pub(crate) fn select_diagnostic_peer(
        &self,
        peer: crate::pages::pro::sessions::PeerSelection,
        cx: &mut App,
    ) {
        if !self.pro_page_visible(Section::Instances, cx) || !peer.current(self.model.read(cx)) {
            return;
        }
        self.pro_watches.borrow_mut().peer = Some(peer);
        self.sync_pro_watches(cx);
        self.model.update(cx, |_, cx| cx.notify());
    }

    fn admin_read_intent(&self, cx: &App) -> Option<(Section, u64, String, String)> {
        let m = self.model.read(cx);
        let section = m.active_section;
        if !matches!(
            section,
            Section::Cores | Section::Access | Section::Settings | Section::Editor
        ) || (matches!(section, Section::Settings | Section::Editor)
            && !m
                .store
                .has_capability(etd_contract::capability::ADMIN_CORES))
            || !self.pro_page_visible(section, cx)
            || m.store.link != etd_app::HostLink::Connected
            || m.store.unverified_host.is_some()
            || m.store.session_host_exited
            || !section.available(&m.pro_vm())
        {
            return None;
        }
        Some((
            section,
            m.store.connection_generation?,
            m.store.negotiated.as_ref()?.stream_id.clone(),
            if section == Section::Editor {
                m.store.default_core_version.clone()
            } else {
                String::new()
            },
        ))
    }

    fn send_admin_read(&self, section: Section) -> bool {
        match section {
            Section::Settings | Section::Cores | Section::Editor => {
                self.try_send_command(UserCommand::LoadCores)
            }
            Section::Access => self.try_send_command(UserCommand::LoadAllowList),
            _ => false,
        }
    }

    pub(crate) fn refresh_admin_page(&self, section: Section, cx: &App) {
        use etd_app::pro::telemetry::LoadState;
        let store = &self.model.read(cx).store;
        if self
            .admin_read_intent(cx)
            .is_some_and(|intent| intent.0 == section)
            && !matches!(
                (section, &store.cores, &store.allow_list),
                (Section::Cores, LoadState::Loading, _) | (Section::Access, _, LoadState::Loading)
            )
        {
            self.send_admin_read(section);
        }
    }

    pub(super) fn sync_pro_watches(&self, cx: &App) {
        let m = self.model.read(cx);
        let window = self.window_tray.borrow();
        let admin = self.admin_read_intent(cx);
        let mut previous = self.pro_watches.borrow_mut();
        if previous.admin != admin
            && admin
                .as_ref()
                .is_none_or(|intent| self.send_admin_read(intent.0))
        {
            previous.admin = admin;
        }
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
        if network.is_none() || previous.peer.as_ref().is_some_and(|p| !p.current(m)) {
            previous.peer = None;
        }
        // Load core proof for node diagnostics, WireGuard, or the selected network timeline.
        let needs_catalog = network.as_ref().is_some_and(|id| {
            ((m.detail_tab == DetailTab::Nodes
                && etd_app::pro::diagnostics::diagnostic_available(
                    &m.store,
                    id,
                    crate::pages::pro::sessions::CONNECTIONS_PROBE,
                ) == Err(etd_app::pro::diagnostics::DiagnosticUnavailable::CatalogPending))
                || etd_app::pro::portal::page_candidate(&m.store, id)
                || etd_app::pro::timeline::timeline_available(&m.store, id)
                    == Err(etd_app::pro::timeline::TimelineUnavailable::CatalogPending))
                && matches!(m.store.cores, etd_app::pro::telemetry::LoadState::Idle)
        });
        if !needs_catalog {
            previous.catalog_requested = false;
        } else if !previous.catalog_requested {
            previous.catalog_requested = self.try_send_command(UserCommand::LoadCores);
        }
        let diagnostics = network
            .as_ref()
            .and_then(|id| crate::pages::pro::sessions::watch(m, id, previous.peer.as_ref()));
        if diagnostics != previous.diagnostics
            && self.try_send_command(UserCommand::WatchDiagnostics(diagnostics.clone()))
        {
            previous.diagnostics = diagnostics;
        }
        let timeline = network
            .as_ref()
            .filter(|id| {
                m.detail_tab == DetailTab::Timeline
                    && crate::pages::pro::timeline::tab_available(m, id)
            })
            .cloned();
        if timeline != previous.timeline
            && self.try_send_command(UserCommand::WatchKernelTimeline(timeline.clone()))
        {
            previous.timeline = timeline;
        }
        let logs = if visible && m.active_section == Section::HostLogs {
            Some(LogTarget::Host)
        } else if m.detail_tab == DetailTab::Logs {
            network.clone().map(LogTarget::Instance)
        } else {
            None
        };
        // The actor has one management poller. Prefer the complete visible
        // page, or poll only nodes when the floating window is its sole owner.
        let watch = network.map(NetworkWatch::All).or_else(|| {
            let id = m.selected_instance.as_ref()?;
            (m.mode == Some(UiMode::Pro)
                && !m.choosing_privilege
                && !window.is_exiting()
                && self.members_window().is_some()
                && m.store.instance(id).is_some()
                && m.store
                    .has_capability(etd_contract::capability::QUERY_NODES))
            .then(|| NetworkWatch::Nodes(id.clone()))
        });
        if watch != previous.network {
            let command = match &watch {
                Some(NetworkWatch::All(id)) => UserCommand::Watch(Some(id.clone())),
                Some(NetworkWatch::Nodes(id)) => UserCommand::WatchMembers(Some(id.clone())),
                None if matches!(previous.network, Some(NetworkWatch::Nodes(_))) => {
                    UserCommand::WatchMembers(None)
                }
                None => UserCommand::Watch(None),
            };
            if self.try_send_command(command) {
                previous.network = watch;
            }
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
            if section != Section::Settings {
                m.confirm_service_uninstall = false;
            }
            if section != Section::Editor {
                m.clear_new_editor();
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
            m.confirm_service_uninstall = false;
            m.clear_new_editor();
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
