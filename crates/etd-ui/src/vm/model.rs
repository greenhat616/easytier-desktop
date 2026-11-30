//! Reactive GPUI UI model wrapping [`etd_app::StateStore`] plus view-only
//! selection/navigation state. Never holds a network secret.

use crate::i18n::t;

use std::collections::{BTreeMap, BTreeSet};

use etd_app::{
    HostLink, InstanceCondition, LaunchFailure, LaunchFailureKind, StateStore,
    launcher_session::{HostChoice, UiElevation},
};
use etd_contract::{
    CandidateDecision, HostMode, InstanceId, QueryKind, capability,
    v1::{CandidateAction, ReclaimStatus},
};

/// Room peers with an assigned virtual IPv4 contribute to the other-members count.
pub(crate) fn other_member_ipv4(node: &etd_contract::v1::Node) -> Option<std::net::Ipv4Addr> {
    if node.is_self {
        return None;
    }
    node.ipv4_cidr.split('/').next()?.parse().ok()
}

/// Top-level workspace section shown in the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Instances,
    Reclaim,
    Editor,
}

/// Detail sub-tab for the selected instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DetailTab {
    #[default]
    Overview,
    Nodes,
    Routes,
    Traffic,
}

impl DetailTab {
    pub fn required_capability(self) -> Option<&'static str> {
        match self {
            Self::Overview => None,
            Self::Nodes => Some(capability::QUERY_NODES),
            Self::Routes => Some(capability::QUERY_ROUTES),
            Self::Traffic => Some(capability::QUERY_TRAFFIC),
        }
    }

    pub fn query_kind(self) -> Option<QueryKind> {
        match self {
            Self::Overview => None,
            Self::Nodes => Some(QueryKind::Nodes),
            Self::Routes => Some(QueryKind::Routes),
            Self::Traffic => Some(QueryKind::Traffic),
        }
    }
}

/// Progress of an in-app service installation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallStatus {
    InProgress,
    Succeeded,
    Failed(crate::i18n::Diagnostic),
}

/// Typed result of the session cleanup, localized when displayed.
#[derive(Debug, Clone)]
pub enum CleanupStatus {
    InProgress,
    Finished(
        Result<etd_app::launcher_session::CleanupDone, etd_app::launcher_session::CleanupError>,
    ),
}

/// Shared UI state owned as a GPUI [`gpui_kit::Entity`].
///
/// The window can close to the tray and re-open later bound to this exact entity
/// without losing selection or the latest [`StateStore`].
#[derive(Debug, Clone)]
pub struct UiModel {
    pub store: StateStore,
    pub mode: Option<etd_app::ui_prefs::UiMode>,
    pub onboarding_mode: etd_app::ui_prefs::UiMode,
    pub choosing_privilege: bool,
    pub simple_settings: bool,
    pub simple_instance: Option<InstanceId>,
    /// First consecutive successful members sample with no other peers, shared by both views.
    pub(crate) empty_members_since: Option<(InstanceId, std::time::Instant)>,
    /// Resolve the initial simple-mode choice against one synchronized snapshot.
    /// A later deletion must not silently put a different network under simple control.
    pub(crate) pick_on_entry: bool,
    pub service_installed: bool,
    pub language: etd_app::ui_prefs::LanguagePreference,
    pub disconnect_on_exit: bool,
    pub is_elevated: bool,
    pub tray_available: bool,
    pub keep_window_notice: bool,
    pub active_section: Section,
    pub selected_instance: Option<InstanceId>,
    pub detail_tab: DetailTab,
    /// Per-item decisions keyed by `candidate_id` or `conflict_id`.
    pub candidate_decisions: BTreeMap<String, CandidateAction>,
    pub install_status: Option<InstallStatus>,
    /// This UI's token, where the elevated session form exists (Windows).
    pub ui_elevation: Option<UiElevation>,
    /// The first-run "install the service / ask each time" choice, once made.
    pub host_choice: Option<HostChoice>,
    /// Progress of "clean up leftovers" of the elevated session.
    pub cleanup_status: Option<CleanupStatus>,
}

impl UiModel {
    pub fn new(is_elevated: bool) -> Self {
        Self {
            store: StateStore::default(),
            // Standalone windows retain the professional workspace. The desktop
            // controller replaces this with the saved mode (None on first run).
            mode: Some(etd_app::ui_prefs::UiMode::Pro),
            onboarding_mode: etd_app::ui_prefs::UiMode::Simple,
            choosing_privilege: false,
            simple_settings: false,
            simple_instance: None,
            empty_members_since: None,
            pick_on_entry: true,
            service_installed: false,
            language: Default::default(),
            disconnect_on_exit: false,
            is_elevated,
            tray_available: false,
            keep_window_notice: false,
            active_section: Section::Instances,
            selected_instance: None,
            detail_tab: DetailTab::Overview,
            candidate_decisions: BTreeMap::new(),
            install_status: None,
            ui_elevation: None,
            host_choice: None,
            cleanup_status: None,
        }
    }

    /// Replaces the store snapshot and reconciles view-only pointers (selected
    /// instance, capability-gated tab, stale candidate decisions).
    pub fn apply_store(&mut self, store: StateStore) {
        self.store = store;

        // Keep selected instance valid; auto-select first instance if none selected.
        if let Some(selected) = &self.selected_instance
            && !self.store.instances.contains_key(selected)
        {
            self.selected_instance = None;
        }
        if self.selected_instance.is_none() {
            self.selected_instance = self.store.instances.keys().next().cloned();
        }

        // If the host no longer advertises the capability for the active detail tab,
        // fall back to Overview immediately.
        if let Some(cap) = self.detail_tab.required_capability()
            && !self.store.has_capability(cap)
        {
            self.detail_tab = DetailTab::Overview;
        }

        // Drop candidate decisions for items that are no longer in the report.
        let mut live_ids: BTreeSet<&str> = self
            .store
            .reclaim
            .candidates
            .iter()
            .map(|c| c.candidate_id.as_str())
            .collect();
        live_ids.extend(
            self.store
                .reclaim
                .conflicts
                .iter()
                .filter(|c| !c.conflict_id.is_empty())
                .map(|c| c.conflict_id.as_str()),
        );
        self.candidate_decisions
            .retain(|id, _| live_ids.contains(id.as_str()));
    }

    pub(crate) fn simple_host(&self) -> Option<HostMode> {
        etd_app::simple::vm::simple_host_mode(&self.store, self.service_installed, self.host_choice)
    }

    pub(crate) fn session_disconnect_required(&self) -> bool {
        self.simple_host() == Some(HostMode::ElevatedSession)
            || self
                .store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.host_mode == HostMode::ElevatedSession)
    }

    pub(crate) fn observe_empty_members(&mut self, now: std::time::Instant) {
        use etd_app::simple::vm::{MembersState, SimplePhase};
        let empty_room = self.simple_instance.as_ref().filter(|_| {
            if self.mode != Some(etd_app::ui_prefs::UiMode::Simple)
                || self.store.link != HostLink::Connected
                || self.store.sync != etd_app::SyncState::Synced
            {
                return false;
            }
            let vm = self.simple_vm();
            vm.phase == SimplePhase::Connected
                && matches!(vm.members, MembersState::Ready(nodes) if nodes.iter().all(|node| other_member_ipv4(node).is_none()))
        });
        if self.empty_members_since.as_ref().map(|(room, _)| room) != empty_room {
            self.empty_members_since = empty_room.map(|room| (room.clone(), now));
        }
    }

    pub(crate) fn needs_service_selection(&self) -> bool {
        self.pick_on_entry && self.simple_instance.is_none() && self.service_installed
    }

    pub(crate) fn simple_vm(&self) -> etd_app::simple::vm::SimpleVm {
        use etd_app::simple::vm::{SimpleAction, SimpleBanner, SimplePhase, SimpleVm};
        let mut vm = SimpleVm::derive(
            &self.store,
            self.simple_instance.as_ref(),
            self.simple_host(),
        );
        if self.needs_service_selection()
            && vm.banner.is_none()
            && matches!(
                self.store.link,
                HostLink::Idle | HostLink::NoHost | HostLink::Closed
            )
        {
            vm.action = SimpleAction::None;
            vm.phase = SimplePhase::Connecting;
            vm.banner = Some(SimpleBanner::HostPending);
        }
        vm
    }

    /// Instances currently in `CUT_UNCONFIRMED` (stop not yet durable).
    pub fn cut_unconfirmed_instances(&self) -> Vec<(InstanceId, String)> {
        self.store
            .instances
            .values()
            .filter(|entry| entry.needs_stop_confirm())
            .map(|entry| (entry.id.clone(), entry.display_name().to_owned()))
            .collect()
    }

    /// The elevated session form can be offered: Windows, an administrator
    /// account (elevated or not), no service in use.
    pub fn session_form_available(&self) -> bool {
        matches!(
            self.ui_elevation,
            Some(UiElevation::Limited | UiElevation::Elevated)
        )
    }

    /// Whether the current launch failure indicates the system service is not installed.
    pub fn is_service_not_installed(&self) -> bool {
        matches!(
            &self.store.link,
            HostLink::LaunchFailed(LaunchFailure {
                kind: LaunchFailureKind::NotInstalled,
                ..
            })
        )
    }

    /// Whether a user-mode host launch was refused because the process is elevated.
    pub fn is_elevated_user_host_refused(&self) -> bool {
        let failure_is_elevated_refusal = |failure: &LaunchFailure| {
            let msg = failure.message.to_ascii_lowercase();
            let mentions_elevated = msg.contains("elevated")
                || msg.contains("administrator")
                || msg.contains("system service");
            failure.mode == Some(HostMode::User) && (self.is_elevated || mentions_elevated)
        };

        matches!(&self.store.link, HostLink::LaunchFailed(f) if failure_is_elevated_refusal(f))
            || self
                .store
                .relaunch_failure
                .as_ref()
                .is_some_and(failure_is_elevated_refusal)
    }

    /// Number of actionable items in the reclaim report (candidates + conflicts +
    /// quarantined/awaiting instances).
    pub fn reclaim_attention_count(&self) -> usize {
        let quarantined = self
            .store
            .reclaim
            .instances
            .iter()
            .filter(|item| {
                matches!(
                    item.status(),
                    ReclaimStatus::Quarantined | ReclaimStatus::AwaitingConfirmation
                )
            })
            .count();
        self.store.reclaim.candidates.len() + self.store.reclaim.conflicts.len() + quarantined
    }

    /// Records a per-item decision for a candidate (`Delete` or `Keep`).
    pub fn set_candidate_decision(&mut self, candidate_id: String, action: CandidateAction) {
        if self.candidate_decisions.get(&candidate_id) == Some(&action) {
            self.candidate_decisions.remove(&candidate_id);
        } else {
            self.candidate_decisions.insert(candidate_id, action);
        }
    }

    /// Builds the `ResolveCandidates` payload for all explicitly decided items.
    pub fn take_candidate_decisions(&mut self) -> Vec<CandidateDecision> {
        let mut decisions = Vec::new();
        for (id, action) in std::mem::take(&mut self.candidate_decisions) {
            decisions.push(CandidateDecision {
                candidate_id: id,
                action: action as i32,
            });
        }
        decisions
    }

    /// Human-readable label for an [`InstanceCondition`].
    pub fn condition_label(condition: InstanceCondition) -> &'static str {
        match condition {
            InstanceCondition::Unknown => t!("state.unknown"),
            InstanceCondition::Stopped => t!("state.stopped"),
            InstanceCondition::Starting => t!("state.starting"),
            InstanceCondition::RunningBasic => t!("state.running_basic"),
            InstanceCondition::Running => t!("state.running"),
            InstanceCondition::Stopping => t!("state.stopping"),
            InstanceCondition::Reclaiming => t!("state.reclaiming"),
            InstanceCondition::Backoff => t!("state.backoff"),
            InstanceCondition::GaveUp => t!("state.gave_up"),
            InstanceCondition::Quarantined => t!("reclaim.quarantined"),
            InstanceCondition::CutUnconfirmed => t!("state.cut_unconfirmed"),
            InstanceCondition::Waiting => t!("state.waiting"),
        }
    }
}
