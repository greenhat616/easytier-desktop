//! Simple-mode host selection, lobby state and member observations.
use super::model::UiModel;
use etd_app::HostLink;
use etd_contract::HostMode;

/// Room peers with an assigned virtual IPv4 contribute to the other-members count.
pub(crate) fn other_member_ipv4(node: &etd_contract::v1::Node) -> Option<std::net::Ipv4Addr> {
    if node.is_self {
        return None;
    }
    node.ipv4_cidr.split('/').next()?.parse().ok()
}

impl UiModel {
    pub(crate) fn simple_host(&self) -> Option<HostMode> {
        // A successful removal is authoritative for service availability.
        // The last service handshake may still be displayed while its
        // transport notices the service has stopped.
        if !self.service_installed
            && matches!(
                self.uninstall_status,
                Some(super::model::InstallStatus::Succeeded)
            )
        {
            return (self.host_choice
                == Some(etd_app::launcher_session::HostChoice::ElevatedSession))
            .then_some(HostMode::ElevatedSession);
        }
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
}
