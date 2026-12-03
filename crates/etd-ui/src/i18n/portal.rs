//! Localized recovery messages for WireGuard portal fields.
use super::t;
use etd_app::pro::portal::rules::{Issue, Reason};

pub(crate) fn reason(issue: Reason) -> &'static str {
    match issue {
        Reason::NetworkSecret => t!("CB-wg-ui.secret_required"),
        Reason::DeviceLimit => t!("CB-wg-ui.device_limit"),
        Reason::Listen => t!("CB-wg-ui.listen_socket"),
        Reason::ListenReachable => t!("CB-wg-ui.listen_reachable"),
        Reason::DraftName => t!("CB-wg-ui.draft_name"),
        Reason::Name => t!("CB-wg-ui.name_invalid"),
        Reason::DuplicateName => t!("CB-wg-ui.duplicate_name"),
        Reason::Address => t!("CB-wg-ui.virtual_invalid"),
        Reason::DuplicateAddress => t!("CB-wg-ui.duplicate_address"),
        Reason::NetworkRequired => t!("CB-wg-ui.network_required"),
        Reason::DhcpRangeRequired => t!("CB-wg-ui.dhcp_range_required"),
        Reason::OutsideNetwork => t!("CB-wg-ui.outside_network"),
        Reason::HostAddress => t!("CB-wg-ui.host_address"),
        Reason::ReservedAddress => t!("CB-wg-ui.reserved_address"),
        Reason::OwnPrefix => t!("CB-wg-ui.own_prefix"),
        Reason::FreeAddress => t!("CB-wg-ui.free_address"),
        Reason::Groups => t!("CB-wg-ui.groups_invalid"),
        Reason::UndeclaredGroup => t!("CB-wg-ui.undeclared_group"),
    }
}
pub(crate) fn summary(issue: Issue) -> String {
    match issue.device() {
        Some(i) => t!(
            "CB-wg-ui.device_error",
            device = i + 1,
            reason = reason(issue.1)
        ),
        None => reason(issue.1).into(),
    }
}
