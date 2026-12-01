//! Simple-mode tray menu and status. All user-facing labels come from the UI.
use super::vm::{SimpleAction, SimpleBanner, SimplePhase, SimpleVm};
use crate::{
    HostLink, StateStore, SyncState, TrayIndicator, TrayMenu, TrayMenuItem, menu_id,
    window_tray::{TrayCounts, tray_counts},
};
use etd_contract::{HostPhase, InstanceId};

pub const COPY_IP_ID: &str = "simple.copy-ip";
pub const DISCONNECT_ID: &str = "simple.disconnect";
const STATUS_ID: &str = "simple.status";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleTrayModel {
    pub phase: SimplePhase,
    pub indicator: TrayIndicator,
    pub counts: Option<TrayCounts>,
    pub room_name: Option<String>,
    pub ip: Option<String>,
    pub can_disconnect: bool,
}

impl SimpleTrayModel {
    /// The icon covers all host instances; the room and disconnect action are
    /// restricted to the selected simple instance. A missing count is stale.
    pub fn derive(store: &StateStore, selected: Option<&InstanceId>) -> Self {
        let host = store.negotiated.as_ref().map(|n| n.host_mode);
        let vm = SimpleVm::derive(store, selected, host);
        let counts = tray_counts(store);
        let own_indicator = if matches!(
            vm.banner,
            Some(
                SimpleBanner::HostUnverified
                    | SimpleBanner::UpgradeRequired
                    | SimpleBanner::HostDiagnostic
            )
        ) {
            TrayIndicator::Attention
        } else if store.is_reconnecting() {
            TrayIndicator::Connecting
        } else {
            match vm.phase {
                SimplePhase::Connected => TrayIndicator::Connected,
                SimplePhase::Connecting | SimplePhase::Disconnecting => TrayIndicator::Connecting,
                SimplePhase::Failed => TrayIndicator::Attention,
                SimplePhase::GaveUp => TrayIndicator::Error,
                SimplePhase::Lobby => TrayIndicator::Idle,
            }
        };
        // Before a join produces an instance/status event there may be no
        // connecting count yet. The selected room's pending state still needs
        // the connecting glyph; a harder alert from any other room wins.
        let indicator = match (
            own_indicator,
            counts.map_or(TrayIndicator::Idle, TrayCounts::indicator),
        ) {
            (TrayIndicator::Error, _) | (_, TrayIndicator::Error) => TrayIndicator::Error,
            (TrayIndicator::Attention, _) | (_, TrayIndicator::Attention) => {
                TrayIndicator::Attention
            }
            (TrayIndicator::Connecting, _) | (_, TrayIndicator::Connecting) => {
                TrayIndicator::Connecting
            }
            (TrayIndicator::Connected, _) | (_, TrayIndicator::Connected) => {
                TrayIndicator::Connected
            }
            _ => TrayIndicator::Idle,
        };
        Self {
            phase: if store.is_reconnecting() {
                SimplePhase::Connecting
            } else {
                vm.phase
            },
            indicator,
            counts,
            room_name: vm.room_name,
            ip: (store.link == HostLink::Connected
                && store.sync == SyncState::Synced
                && store.phase == HostPhase::Serving
                && store.unverified_host.is_none()
                && vm.phase == SimplePhase::Connected)
                .then_some(vm.ip)
                .flatten(),
            can_disconnect: vm.action == SimpleAction::Disconnect,
        }
    }

    /// Status, optional copy-IP action, disconnect, open, quit. The controller
    /// handles the two simple-specific ids before forwarding open/quit to the
    /// window state table. Disabled status is never an action.
    pub fn menu(
        &self,
        status: &str,
        ip: Option<&str>,
        disconnect: &str,
        open: &str,
        quit: &str,
    ) -> TrayMenu {
        let item = |id: &str, label: &str, enabled| TrayMenuItem {
            id: id.into(),
            label: label.into(),
            enabled,
            checked: false,
        };
        let mut items = vec![item(STATUS_ID, status, false)];
        if let Some(label) = ip.filter(|_| self.ip.is_some()) {
            items.push(item(COPY_IP_ID, label, true));
        }
        items.push(item(DISCONNECT_ID, disconnect, self.can_disconnect));
        items.push(item(menu_id::OPEN, open, true));
        items.push(item(menu_id::EXIT, quit, true));
        TrayMenu { items }
    }
}
