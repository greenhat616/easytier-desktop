//! Confirmation of decisions about objects in one authoritative cleanup report.
use super::vm::AdminGuard;
use crate::StateStore;
use etd_contract::{CandidateDecision, ReclaimReport, capability, v1::CandidateAction};
use std::collections::BTreeSet;

/// The report generation, host revision and connection shown at confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimGuard {
    pub(crate) host: AdminGuard,
    report_generation: u64,
}

impl ReclaimGuard {
    /// Capture only a synchronized, verified admin connection offering both cleanup capabilities.
    pub fn capture(store: &StateStore) -> Option<Self> {
        if store.session_host_exited
            || !store.has_capability(capability::RECLAIM)
            || !store.has_capability(capability::RECLAIM_CANDIDATES)
        {
            return None;
        }
        Some(Self {
            host: AdminGuard::capture(store)?,
            report_generation: store.reclaim_generation,
        })
    }

    pub(crate) fn permits(&self, store: &StateStore, decisions: &[CandidateDecision]) -> bool {
        let mut seen = BTreeSet::new();
        Self::capture(store).as_ref() == Some(self)
            && !decisions.is_empty()
            && decisions.iter().all(|d| {
                seen.insert(&d.candidate_id)
                    && CandidateAction::try_from(d.action).is_ok_and(|action| {
                        decision_allowed(&store.reclaim, &d.candidate_id, action)
                    })
            })
    }
}

/// A decision carries only the opaque ID. If two rows share it, neither is actionable.
pub fn decision_allowed(report: &ReclaimReport, id: &str, action: CandidateAction) -> bool {
    let mut candidates = report.candidates.iter().filter(|c| c.candidate_id == id);
    let mut conflicts = report.conflicts.iter().filter(|c| c.conflict_id == id);
    !id.is_empty()
        && match (candidates.next(), conflicts.next()) {
            (Some(_), None) => {
                candidates.next().is_none()
                    && matches!(action, CandidateAction::Keep | CandidateAction::Delete)
            }
            (None, Some(_)) => conflicts.next().is_none() && action == CandidateAction::Keep,
            _ => false,
        }
}
