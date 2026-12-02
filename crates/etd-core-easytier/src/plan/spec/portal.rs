//! Validate public WireGuard device fields without reading or deriving keys.
use etd_contract::v1::PortalSpec;
use etd_core_api::CoreError;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
};

pub(super) fn validate(portal: &PortalSpec) -> Result<(), CoreError> {
    if portal.enabled || !portal.listen_socket.is_empty() {
        let listen = portal.listen_socket.parse::<SocketAddr>().ok();
        if listen.is_none_or(|s| s.port() == 0 || s.ip().is_multicast()) {
            return Err(CoreError::InvalidSpec(
                "vpn_portal.listen_socket requires a UDP socket address with a nonzero port".into(),
            ));
        }
    }
    let mut names = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for (i, device) in portal.devices.iter().enumerate() {
        let location = format!("vpn_portal.devices[{i}]");
        if device.name.is_empty()
            || device.name.len() > 64
            || !device
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(CoreError::InvalidSpec(format!(
                "{location}.name must contain 1–64 ASCII letters, digits, dots, underscores or hyphens"
            )));
        }
        if !names.insert(device.name.as_str()) {
            return Err(CoreError::InvalidSpec(format!(
                "{location}.name duplicates another device"
            )));
        }
        let parsed = device
            .virtual_ipv4_cidr
            .split_once('/')
            .and_then(|(ip, prefix)| {
                Some((ip.parse::<Ipv4Addr>().ok()?, prefix.parse::<u8>().ok()?))
            });
        let Some((ip, 0..=32)) = parsed else {
            return Err(CoreError::InvalidSpec(format!(
                "{location}.virtual_ipv4_cidr requires IPv4 address/prefix"
            )));
        };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || !addresses.insert(ip) {
            return Err(CoreError::InvalidSpec(format!(
                "{location}.virtual_ipv4_cidr requires a unique unicast device address"
            )));
        }
        let mut groups = BTreeSet::new();
        for (j, group) in device.groups.iter().enumerate() {
            if group.is_empty()
                || group.trim() != group
                || group.len() > 256
                || group.chars().any(char::is_control)
                || !groups.insert(group)
            {
                return Err(CoreError::InvalidSpec(format!(
                    "{location}.groups[{j}] requires a distinct nonempty group name"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{plan::spec::Settings, profiles};
    use etd_contract::{NetworkSpec, capability, v1::PortalDevice};

    fn device(name: &str, address: &str) -> PortalDevice {
        PortalDevice {
            name: name.into(),
            virtual_ipv4_cidr: address.into(),
            groups: vec!["office".into()],
        }
    }

    #[test]
    fn named_devices_use_exact_names_and_unique_addresses() {
        let mut row = PortalSpec {
            enabled: true,
            listen_socket: "0.0.0.0:51820".into(),
            devices: vec![
                device("Peer-1", "10.0.0.2/24"),
                device("peer-1", "10.0.0.3/32"),
            ],
            ..Default::default()
        };
        assert!(validate(&row).is_ok());
        row.devices[1].virtual_ipv4_cidr = "10.0.0.2/32".into();
        assert!(validate(&row).is_err());
        row.devices[1] = device("Peer-1", "10.0.0.3/32");
        assert!(validate(&row).is_err());
        for (name, addr) in [
            ("bad name", "10.0.0.3/24"),
            ("ok", "::1/128"),
            ("ok", "bad"),
            ("ok", "224.0.0.1/32"),
        ] {
            row.devices = vec![device(name, addr)];
            assert!(validate(&row).is_err());
        }
    }

    #[test]
    fn device_validation_reports_positions_without_echoing_input() {
        let mut row = PortalSpec {
            devices: vec![device(&"d".repeat(64), "192.0.2.31/32")],
            ..Default::default()
        };
        assert!(validate(&row).is_ok());
        row.devices[0].name.push('d');
        let err = validate(&row).unwrap_err().to_string();
        assert!(err.contains("vpn_portal.devices[0].name"));
        assert!(!err.contains(&row.devices[0].name));
        row.devices[0] = device("test", "192.0.2.31/32");
        row.devices[0].groups.push("office".into());
        assert!(
            validate(&row)
                .unwrap_err()
                .to_string()
                .contains("devices[0].groups[1]")
        );
    }

    #[test]
    fn public_planner_never_generates_a_portal_with_an_implicit_key() {
        let mut row = PortalSpec::default();
        assert!(validate(&row).is_ok());
        row.enabled = true;
        assert!(validate(&row).is_err());
        row.listen_socket = "127.0.0.1:0".into();
        assert!(validate(&row).is_err());
        row.listen_socket = "[::]:51820".into();
        let spec = NetworkSpec {
            network_name: "test".into(),
            vpn_portal: Some(row),
            ..Default::default()
        };
        assert!(matches!(
            Settings::from_spec(&spec),
            Err(CoreError::FeatureRejected { .. })
        ));
        for profile in profiles::ALL {
            assert!(
                !profiles::config_capabilities(Some(profile))
                    .contains(&capability::CONFIG_VPN_PORTAL)
            );
        }
    }
}
