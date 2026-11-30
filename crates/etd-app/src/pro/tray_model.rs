//! Professional tray rows and aggregate status; no native menu dependencies.
use super::vm::{NetworkAction, action, pending, read_only_reason};
use crate::{
    HostLink, InstanceCondition, StateStore, TrayIndicator, UserCommand,
    window_tray::{TrayCounts, tray_counts},
};
use etd_contract::{Desired, HostPhase, InstanceId};

/// Native checkbox data for one host instance, not a saved-only profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProTrayRow {
    pub id: InstanceId,
    pub name: String,
    pub checked: bool,
    pub enabled: bool,
    pub condition: InstanceCondition,
}

/// The UI provides localized label text and native menu ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProTrayModel {
    pub counts: Option<TrayCounts>,
    pub indicator: TrayIndicator,
    pub networks: Vec<ProTrayRow>,
    pub pending_cleanup: usize,
}

impl ProTrayModel {
    /// Transitional, paused and read-only rows cannot be toggled.
    pub fn derive(store: &StateStore) -> Self {
        let counts = tray_counts(store);
        let mutable = read_only_reason(store).is_none();
        Self {
            counts,
            indicator: if store.unverified_host.is_some()
                || matches!(store.link, HostLink::UpgradeRequired { .. })
                || (store.link == HostLink::Connected && store.phase == HostPhase::DiagnosticOnly)
            {
                TrayIndicator::Attention
            } else if store.is_reconnecting() {
                TrayIndicator::Connecting
            } else {
                counts.map_or(TrayIndicator::Idle, TrayCounts::indicator)
            },
            networks: store
                .instances
                .values()
                .map(|entry| ProTrayRow {
                    id: entry.id.clone(),
                    name: entry.display_name().into(),
                    checked: entry.desired_state() == Desired::Running,
                    enabled: mutable
                        && !pending(store, &entry.id)
                        && matches!(
                            entry.condition(),
                            InstanceCondition::Stopped
                                | InstanceCondition::Running
                                | InstanceCondition::RunningBasic
                        )
                        && matches!(action(entry), NetworkAction::Start | NetworkAction::Stop),
                    condition: entry.condition(),
                })
                .collect(),
            pending_cleanup: store.reclaim.candidates.len() + store.reclaim.conflicts.len(),
        }
    }

    /// Re-derive from the latest store when the menu action arrives.
    pub fn toggle(store: &StateStore, id: &InstanceId) -> Option<UserCommand> {
        let model = Self::derive(store);
        let row = model
            .networks
            .iter()
            .find(|row| &row.id == id && row.enabled)?;
        Some(UserCommand::SetDesired {
            instance: id.clone(),
            desired: if row.checked {
                Desired::Stopped
            } else {
                Desired::Running
            },
        })
    }
}
