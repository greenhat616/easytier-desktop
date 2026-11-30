//! Professional workspace navigation, host banners and reclaim decisions.
use std::collections::BTreeSet;

use super::model::{DetailTab, UiModel};
use crate::i18n::t;
use etd_app::{HostLink, InstanceCondition, LaunchFailure, LaunchFailureKind};
use etd_contract::{
    CandidateDecision, HostMode, InstanceId, QueryKind, capability,
    v1::{CandidateAction, ReclaimStatus},
};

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

impl UiModel {
    pub(super) fn reconcile_pro_selection(&mut self) {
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
            InstanceCondition::Quarantined => t!("UI3-reclaim.reclaim.quarantined"),
            InstanceCondition::CutUnconfirmed => t!("state.cut_unconfirmed"),
            InstanceCondition::Waiting => t!("state.waiting"),
        }
    }
}
