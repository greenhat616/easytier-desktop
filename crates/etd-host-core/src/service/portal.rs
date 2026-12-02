//! A profile alone cannot prove management isolation. Keep every portal row
//! hidden until the host has a verified Fence and the device proof is accepted.
use super::{config_rejection, invalid};
use etd_contract::{HostMode, capability, v1::PortalSpec};
use tonic::Status;

// Host form is a prerequisite. The active generation must separately prove its Fence.
pub(super) fn require_privileged_host(
    mode: HostMode,
    capability: &'static str,
) -> Result<(), Status> {
    match mode {
        HostMode::Service | HostMode::ElevatedSession => Ok(()),
        HostMode::User | HostMode::Unspecified => Err(config_rejection(
            [capability],
            "WireGuard requires a fenced service or elevated session",
        )),
    }
}

pub(super) fn check_apply_input(mode: HostMode, portal: &PortalSpec) -> Result<(), Status> {
    require_privileged_host(mode, capability::CONFIG_VPN_PORTAL)?;
    if portal.key_generation != 0 {
        return Err(invalid("vpn_portal.key_generation is output-only"));
    }
    Ok(())
}

pub(super) fn hide_unproved_capabilities(rows: &mut Vec<String>) {
    rows.retain(|row| {
        !matches!(
            row.as_str(),
            capability::CONFIG_VPN_PORTAL
                | capability::PORTAL_CLAIM_CLIENT
                | capability::PORTAL_REGENERATE_KEY
                | capability::QUERY_PORTAL_DEVICES
                | capability::RUNTIME_PORTAL_DEVICES
        )
    });
}
