//! Professional workspace navigation, host banners and reclaim decisions.

use super::model::{DetailTab, ReclaimNotice, Section, UiModel};
use crate::i18n::t;
use etd_app::{HostLink, InstanceCondition, LaunchFailure, LaunchFailureKind, StateStore};
use etd_app::{
    pro::vm::{NetworkTab, ProVm, SystemPage},
    ui_prefs::UiPreferences,
};
use etd_contract::{HostMode, InstanceId, QueryKind, Role, capability, v1::CandidateAction};

impl From<SystemPage> for Section {
    fn from(page: SystemPage) -> Self {
        match page {
            SystemPage::Logs => Self::HostLogs,
            SystemPage::Cleanup => Self::Reclaim,
            SystemPage::Cores => Self::Cores,
            SystemPage::Access => Self::Access,
            SystemPage::Settings => Self::Settings,
        }
    }
}

impl Section {
    pub(crate) fn available(self, vm: &ProVm) -> bool {
        matches!(self, Self::Instances | Self::Editor)
            || vm.system_pages.iter().any(|&page| Self::from(page) == self)
    }
}

impl From<NetworkTab> for DetailTab {
    fn from(tab: NetworkTab) -> Self {
        match tab {
            NetworkTab::Overview => Self::Overview,
            NetworkTab::Nodes => Self::Nodes,
            NetworkTab::Routes => Self::Routes,
            NetworkTab::Traffic => Self::Traffic,
            NetworkTab::Logs => Self::Logs,
            NetworkTab::Configuration => Self::Configuration,
            NetworkTab::WireGuard => Self::WireGuard,
            NetworkTab::Timeline => Self::Timeline,
        }
    }
}

impl DetailTab {
    pub fn required_capability(self) -> Option<&'static str> {
        match self {
            Self::Overview | Self::Configuration => None,
            Self::Nodes => Some(capability::QUERY_NODES),
            Self::Routes => Some(capability::QUERY_ROUTES),
            Self::Traffic => Some(capability::QUERY_TRAFFIC),
            Self::Logs => Some(capability::LOGS),
            Self::WireGuard => Some(capability::CONFIG_VPN_PORTAL),
            Self::Timeline => Some(capability::EVENTS_KERNEL),
        }
    }

    pub fn query_kind(self) -> Option<QueryKind> {
        match self {
            Self::Overview
            | Self::Configuration
            | Self::Logs
            | Self::WireGuard
            | Self::Timeline => None,
            Self::Nodes => Some(QueryKind::Nodes),
            Self::Routes => Some(QueryKind::Routes),
            Self::Traffic => Some(QueryKind::Traffic),
        }
    }
}

fn can_resolve_candidates(store: &StateStore) -> bool {
    etd_app::pro::reclaim::ReclaimGuard::capture(store).is_some()
}

impl UiModel {
    pub(crate) fn settings_service_installed(&self) -> bool {
        self.service_installed
            || (self.mode == Some(etd_app::ui_prefs::UiMode::Pro)
                && !matches!(
                    self.uninstall_status,
                    Some(super::model::InstallStatus::Succeeded)
                )
                && self.store.link == HostLink::Connected
                && self.store.unverified_host.is_none()
                && !self.store.session_host_exited
                && self
                    .store
                    .negotiated
                    .as_ref()
                    .is_some_and(|n| n.host_mode == HostMode::Service))
    }

    /// A retained viewer or diagnostic handshake still describes a read-only
    /// professional workspace. Local setup can run before the first handshake.
    pub(crate) fn settings_read_only(&self) -> bool {
        self.mode == Some(etd_app::ui_prefs::UiMode::Pro)
            && (self.store.phase == etd_contract::HostPhase::DiagnosticOnly
                || self.store.negotiated.as_ref().is_some_and(|n| {
                    n.role == Role::Viewer
                        || (self.store.phase == etd_contract::HostPhase::Unspecified
                            && n.host_phase == etd_contract::HostPhase::DiagnosticOnly)
                }))
    }

    /// Professional navigation and status for the current snapshot and simple-room handoff.
    pub fn pro_vm(&self) -> ProVm {
        let prefs = UiPreferences {
            simple_instance: self
                .simple_instance
                .as_ref()
                .and_then(|id| id.as_str().parse().ok()),
            ..Default::default()
        };
        let mut vm = ProVm::derive(&self.store, &prefs);
        if self
            .selected_instance
            .as_ref()
            .and_then(|id| self.store.instance(id))
            .is_none()
        {
            vm.tabs
                .retain(|t| matches!(t, NetworkTab::Overview | NetworkTab::Configuration));
        }
        if self.selected_instance.as_ref().is_some_and(|id| {
            etd_app::pro::portal::page_available(&self.store, id)
                || (self.detail_tab == DetailTab::WireGuard
                    && etd_app::pro::portal::page_retained(&self.store, id))
        }) {
            vm.tabs.push(NetworkTab::WireGuard);
        }
        if self
            .selected_instance
            .as_ref()
            .is_some_and(|id| crate::pages::pro::timeline::tab_available(self, id))
        {
            vm.tabs.push(NetworkTab::Timeline);
        }
        vm
    }

    /// New profiles and saved-only networks can be written without a host.
    /// A retained viewer/diagnostic snapshot still prohibits changes.
    pub(crate) fn can_save_local_profile(&self, editing: Option<&InstanceId>) -> bool {
        use etd_contract::HostPhase;
        let store = &self.store;
        self.mode == Some(etd_app::ui_prefs::UiMode::Pro)
            && !self.choosing_privilege
            && !self.new_editor_pending
            && !store.session_host_exited
            && store.unverified_host.is_none()
            && matches!(
                store.link,
                HostLink::Idle
                    | HostLink::NoHost
                    | HostLink::Closed
                    | HostLink::LaunchFailed(_)
                    | HostLink::Reconnecting { .. }
            )
            && matches!(store.phase, HostPhase::Unspecified | HostPhase::Serving)
            && store.negotiated.as_ref().is_none_or(|n| {
                matches!(n.role, Role::Control | Role::Admin)
                    && (store.phase != HostPhase::Unspecified
                        || matches!(n.host_phase, HostPhase::Unspecified | HostPhase::Serving))
            })
            && editing.is_none_or(|id| {
                self.selected_instance.as_ref() == Some(id)
                    && store.instance(id).is_none()
                    && store
                        .profiles
                        .iter()
                        .any(|profile| &profile.instance_id == id)
                    && !store
                        .operations
                        .iter()
                        .any(|op| op.instance.as_ref() == Some(id) && !op.status.is_finished())
            })
    }

    pub(crate) fn can_apply_editor(&self, editing: Option<&InstanceId>) -> bool {
        self.mode == Some(etd_app::ui_prefs::UiMode::Pro)
            && !self.choosing_privilege
            && !self.new_editor_pending
            && !self.store.session_host_exited
            && etd_app::pro::vm::read_only_reason(&self.store).is_none()
            && editing.is_none_or(|id| {
                self.selected_instance.as_ref() == Some(id)
                    && self.has_network(id)
                    && !self
                        .store
                        .operations
                        .iter()
                        .any(|op| op.instance.as_ref() == Some(id) && !op.status.is_finished())
            })
    }

    pub(crate) fn has_network(&self, id: &InstanceId) -> bool {
        self.store.instance(id).is_some()
            || self.store.profiles.iter().any(|p| &p.instance_id == id)
    }

    pub(super) fn reconcile_pro_selection(&mut self) {
        let vm = self.pro_vm();
        let selection_exists = vm
            .networks
            .iter()
            .any(|row| Some(&row.id) == self.selected_instance.as_ref());
        if !selection_exists {
            // Prefer a host instance, then a local profile, using the sidebar's order.
            self.selected_instance = vm
                .networks
                .iter()
                .find(|row| self.store.instance(&row.id).is_some())
                .or_else(|| vm.networks.first())
                .map(|row| row.id.clone());
            self.detail_tab = DetailTab::Overview;
        } else if !vm
            .tabs
            .iter()
            .any(|&tab| DetailTab::from(tab) == self.detail_tab)
        {
            self.detail_tab = DetailTab::Overview;
        }
        if !self.active_section.available(&vm) {
            self.active_section = Section::Instances;
            self.detail_tab = DetailTab::Overview;
        }
    }

    pub(crate) fn can_resolve_candidates(&self) -> bool {
        can_resolve_candidates(&self.store)
    }

    pub(super) fn reconcile_candidate_decisions(&mut self, next: &StateStore) {
        let previous = &self.store;
        fn session(store: &StateStore) -> Option<(HostMode, &str)> {
            store
                .negotiated
                .as_ref()
                .map(|n| (n.host_mode, n.stream_id.as_str()))
        }
        let replaced = previous.reclaim_generation != next.reclaim_generation
            || previous.reclaim != next.reclaim
            || previous.connection_generation != next.connection_generation
            || session(previous) != session(next);
        let mut invalidated_choices = false;
        if replaced
            || previous.revision != next.revision
            || can_resolve_candidates(previous) != can_resolve_candidates(next)
            || etd_app::pro::vm::read_only_reason(previous)
                != etd_app::pro::vm::read_only_reason(next)
        {
            self.reclaim_generation += 1;
            invalidated_choices = !self.candidate_decisions.is_empty();
            self.candidate_decisions.clear();
        }
        let rejected = next.operations.iter().any(|op| {
            op.kind == etd_app::OperationKind::ResolveCandidates
                && op.status == etd_app::OperationStatus::ReportChanged
                && previous
                    .operation(&op.request_id)
                    .is_none_or(|old| old.status != op.status)
        });
        if next.reclaim.candidates.is_empty() && next.reclaim.conflicts.is_empty() {
            self.reclaim_notice = None;
            return;
        }
        let disconnected = next.session_host_exited || next.link != HostLink::Connected;
        let lost_after_refusal = disconnected
            && self
                .reclaim_notice
                .is_some_and(|(_, n)| n == ReclaimNotice::Changed);
        if invalidated_choices || rejected || lost_after_refusal {
            let notice = if disconnected {
                ReclaimNotice::Disconnected
            } else {
                ReclaimNotice::Changed
            };
            self.reclaim_notice = Some((next.reclaim_generation, notice));
        } else if replaced {
            self.reclaim_notice = None;
        }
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

    /// Number of actionable cleanup items, shared with the professional tray.
    pub fn reclaim_attention_count(&self) -> usize {
        etd_app::pro::vm::cleanup_count(&self.store)
    }

    /// Records a per-item decision for a candidate (`Delete` or `Keep`).
    pub fn set_candidate_decision(&mut self, candidate_id: String, action: CandidateAction) {
        self.reclaim_notice = None;
        if self.candidate_decisions.get(&candidate_id) == Some(&action) {
            self.candidate_decisions.remove(&candidate_id);
        } else {
            self.candidate_decisions.insert(candidate_id, action);
        }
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
            InstanceCondition::Quarantined => t!("UI3-reclaim.reclaim.quarantined"),
            InstanceCondition::CutUnconfirmed => t!("state.cut_unconfirmed"),
            InstanceCondition::Waiting => t!("state.waiting"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_app::{InstanceEntry, Profile};
    use etd_contract::{HostPhase, Negotiated, VERSION_MAJOR, VERSION_MINOR};

    fn connected_store(capabilities: &[&str]) -> StateStore {
        StateStore {
            link: HostLink::Connected,
            sync: etd_app::SyncState::Synced,
            phase: HostPhase::Serving,
            connection_generation: Some(1),
            cursor: Some(etd_contract::EventCursor {
                stream_id: "selection-test".into(),
                ..Default::default()
            }),
            negotiated: Some(Negotiated {
                major: VERSION_MAJOR,
                minor: VERSION_MINOR,
                host_mode: HostMode::Service,
                host_build: String::new(),
                role: Role::Admin,
                host_phase: HostPhase::Serving,
                stream_id: "selection-test".into(),
                capabilities: capabilities.iter().map(|s| s.to_string()).collect(),
            }),
            ..StateStore::default()
        }
    }

    #[test]
    fn selected_network_remains_available_as_a_local_profile_when_removed_from_host() {
        let id = InstanceId("00000000-0000-4000-8000-000000000001".into());
        let mut store = connected_store(&[
            capability::INSTANCES,
            capability::QUERY_NODES,
            capability::ADMIN_ALLOW_LIST,
        ]);
        store
            .instances
            .insert(id.clone(), InstanceEntry::new(id.clone()));
        store.profiles.push(Profile {
            instance_id: id.clone(),
            spec: Default::default(),
            updated_at: Default::default(),
        });
        let mut model = UiModel::new(false);
        model.simple_instance = Some(id.clone());
        model.apply_store(store.clone());
        assert_eq!(model.selected_instance.as_ref(), Some(&id));
        assert!(model.pro_vm().networks[0].simple);
        assert!(model.pro_vm().tabs.contains(&NetworkTab::Nodes));

        model.detail_tab = DetailTab::Nodes;
        store.instances.clear();
        model.apply_store(store.clone());
        assert_eq!(model.selected_instance.as_ref(), Some(&id));
        assert_eq!(model.detail_tab, DetailTab::Overview);
        assert_eq!(
            model.pro_vm().tabs,
            [NetworkTab::Overview, NetworkTab::Configuration]
        );

        model.active_section = Section::Access;
        store.negotiated.as_mut().unwrap().role = Role::Viewer;
        model.apply_store(store);
        assert_eq!(model.active_section, Section::Instances);
        assert!(!model.pro_vm().system_pages.contains(&SystemPage::Access));
        assert_eq!(model.simple_instance, Some(id));
    }

    #[test]
    fn rejected_cleanup_notice_is_consumed_once_for_its_report() {
        use etd_app::{Operation, OperationKind, OperationStatus};
        use etd_contract::{RequestId, v1::Candidate};
        let mut store = connected_store(&[
            capability::INSTANCES,
            capability::RECLAIM,
            capability::RECLAIM_CANDIDATES,
        ]);
        store.reclaim_generation = 7;
        store.reclaim.candidates.push(Candidate {
            candidate_id: "item".into(),
            ..Default::default()
        });
        let mut model = UiModel::new(false);
        model.apply_store(store.clone());
        store.operations.push(Operation {
            request_id: RequestId("rejected".into()),
            kind: OperationKind::ResolveCandidates,
            instance: None,
            status: OperationStatus::ReportChanged,
        });
        model.apply_store(store.clone());
        assert_eq!(model.reclaim_notice, Some((7, ReclaimNotice::Changed)));
        model.set_candidate_decision("item".into(), CandidateAction::Keep);
        model.apply_store(store.clone());
        assert_eq!(model.reclaim_notice, None);
        store.reclaim.candidates.clear();
        store.reclaim_generation += 1;
        model.apply_store(store);
        assert_eq!(model.reclaim_notice, None);
    }

    #[test]
    fn reclaim_decisions_expire_with_the_report_revision_or_admin_session() {
        use etd_contract::v1::{Candidate, Conflict};
        let mut store = connected_store(&[
            capability::INSTANCES,
            capability::RECLAIM,
            capability::RECLAIM_CANDIDATES,
        ]);
        store.reclaim.candidates.push(Candidate {
            candidate_id: "c1".into(),
            epoch: 1,
            ..Default::default()
        });
        store.reclaim.conflicts.push(Conflict {
            conflict_id: "k1".into(),
            ..Default::default()
        });
        let mut model = UiModel::new(false);
        model.apply_store(store.clone());
        model.set_candidate_decision("c1".into(), CandidateAction::Delete);
        model.set_candidate_decision("k1".into(), CandidateAction::Keep);
        store.revision += 1;
        model.apply_store(store.clone());
        assert!(model.candidate_decisions.is_empty());
        model.set_candidate_decision("c1".into(), CandidateAction::Delete);
        model.set_candidate_decision("k1".into(), CandidateAction::Keep);
        store.reclaim.candidates[0].epoch += 1;
        model.apply_store(store.clone());
        assert!(model.candidate_decisions.is_empty());
        model.set_candidate_decision("k1".into(), CandidateAction::Keep);
        store.connection_generation = Some(2);
        model.apply_store(store.clone());
        assert!(model.candidate_decisions.is_empty());

        model.set_candidate_decision("k1".into(), CandidateAction::Keep);
        store.negotiated.as_mut().unwrap().role = Role::Viewer;
        model.apply_store(store);
        assert!(model.candidate_decisions.is_empty());
    }
}
