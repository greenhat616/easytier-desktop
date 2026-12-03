//! Validate public WireGuard device fields without reading or deriving keys.
use etd_contract::v1::PortalSpec;
use etd_core_api::CoreError;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

pub(crate) fn usable_endpoint(addr: SocketAddr) -> bool {
    !matches!(addr, SocketAddr::V6(a) if a.scope_id() != 0)
        && addr.port() != 0
        && match addr.ip() {
            IpAddr::V4(ip) => {
                ip.octets()[0] != 0
                    && ip.octets()[0] < 224
                    && !ip.is_documentation()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
            }
            IpAddr::V6(ip) => {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_unicast_link_local()
                    && !ip.is_multicast()
                    && ip.to_ipv4().is_none()
            }
        }
}

/// Upstream's client limit (`gateway/vpn_portal/runtime.rs`
/// `MAX_VPN_PORTAL_CLIENTS`).
const MAX_DEVICES: usize = 64;

/// Upstream `validate_client_name`: 1–63 ASCII letters, digits and hyphens,
/// starting and ending with a letter or digit.
fn upstream_device_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
}

pub(super) fn validate(portal: &PortalSpec) -> Result<(), CoreError> {
    if portal.enabled || !portal.listen_socket.is_empty() {
        let listen = portal.listen_socket.parse::<SocketAddr>().ok();
        if portal.enabled && listen.is_none_or(|s| !usable_endpoint(s)) {
            return Err(CoreError::InvalidSpec("vpn_portal.listen_socket requires a concrete local address reachable by devices and a nonzero UDP port".into()));
        }
        if listen.is_none_or(|s| s.port() == 0 || s.ip().is_multicast()) {
            return Err(CoreError::InvalidSpec(
                "vpn_portal.listen_socket requires a UDP socket address with a nonzero port".into(),
            ));
        }
    }
    // Upstream's start rules hold only for a portal that starts: a disabled
    // portal is not rendered, and saved drafts from before must still
    // replay (topic#120 msg#4487).
    if portal.enabled && portal.devices.len() > MAX_DEVICES {
        return Err(CoreError::InvalidSpec(format!(
            "vpn_portal.devices supports at most {MAX_DEVICES} devices"
        )));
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
        if portal.enabled && !upstream_device_name(&device.name) {
            return Err(CoreError::InvalidSpec(format!(
                "{location}.name must be 1–63 ASCII letters, digits or hyphens, starting and ending with a letter or digit"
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

fn ipv4_net(text: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip, prefix) = text.split_once('/')?;
    let prefix = prefix.parse::<u32>().ok().filter(|p| *p <= 32)?;
    Some((ip.parse().ok()?, prefix))
}

fn mask(prefix: u32) -> u32 {
    u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
}

/// What upstream checks when an enabled portal starts
/// (`validate_runtime_compatibility`, `validate_clients`); a failure there
/// exits the kernel (topic#120 msg#4474). The host is an admin node: it
/// needs a nonempty network secret. Each device group must be declared in
/// the instance's ACL. Fixed texts only, never a secret or a group name.
pub(super) fn require_runtime_compatible(
    portal: &PortalSpec,
    spec: &etd_contract::NetworkSpec,
) -> Result<(), CoreError> {
    if !portal.enabled {
        return Ok(());
    }
    if spec.network_secret.as_deref().is_none_or(str::is_empty) {
        return Err(CoreError::InvalidSpec(
            "vpn_portal requires a nonempty network secret".into(),
        ));
    }
    let declared: BTreeSet<&str> = spec
        .acl
        .iter()
        .flat_map(|acl| &acl.declares)
        .map(|d| d.name.as_str())
        .collect();
    for (i, device) in portal.devices.iter().enumerate() {
        for (j, group) in device.groups.iter().enumerate() {
            if !declared.contains(group.as_str()) {
                return Err(CoreError::InvalidSpec(format!(
                    "vpn_portal.devices[{i}].groups[{j}] must name a group declared in acl.declares"
                )));
            }
        }
    }
    Ok(())
}

/// Each device address must lie inside the instance's IPv4 network (the
/// static `ipv4_cidr`, or `dhcp_ipv4_cidr` with DHCP) and must not be the
/// host's own, network or broadcast address. The native proof showed a device
/// outside the network handshakes but gets no replies, so it is refused
/// rather than accepted silently (topic#118 msg#4044 m1, msg#4046). For an
/// enabled portal, upstream also refuses the network and broadcast address
/// of the device's own prefix, so a /31 or /32 device address is refused.
pub(super) fn require_in_network(
    portal: &PortalSpec,
    spec: &etd_contract::NetworkSpec,
) -> Result<(), CoreError> {
    use etd_contract::v1::network_spec::Ipv4;
    if portal.devices.is_empty() {
        return Ok(());
    }
    let (host, network) = match &spec.ipv4 {
        Some(Ipv4::Ipv4Cidr(text)) => {
            let net = ipv4_net(text);
            (net.map(|(ip, _)| ip), net)
        }
        Some(Ipv4::Dhcp(true)) => (None, spec.dhcp_ipv4_cidr.as_deref().and_then(ipv4_net)),
        _ => (None, None),
    };
    let Some((base, prefix)) = network else {
        return Err(CoreError::InvalidSpec(
            "vpn_portal.devices requires the network's ipv4_cidr, or dhcp_ipv4_cidr with DHCP"
                .into(),
        ));
    };
    let mask = mask(prefix);
    let first = u32::from(base) & mask;
    let last = first | !mask;
    for (i, device) in portal.devices.iter().enumerate() {
        let Some((ip, own_prefix)) = ipv4_net(&device.virtual_ipv4_cidr) else {
            continue; // `validate` reports the malformed address
        };
        let address = u32::from(ip);
        let own = self::mask(own_prefix);
        if address & mask != first
            || (prefix < 31 && (address == first || address == last))
            || (portal.enabled && (address == address & own || address == address | !own))
            || host == Some(ip)
        {
            return Err(CoreError::InvalidSpec(format!(
                "vpn_portal.devices[{i}].virtual_ipv4_cidr must be a free host address inside the network's IPv4 range"
            )));
        }
    }
    Ok(())
}

/// Serialize public fields first, then append the private scalar directly to the
/// header in the final allocation. The generic serializer never sees the key.
pub(crate) fn append_config(
    out: &mut String,
    portal: &PortalSpec,
    key: &etd_sysfx::PortalServerKey,
) -> Result<(), CoreError> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use easytier_core::config::toml::{VpnPortalClientConfig, VpnPortalConfig};
    #[derive(serde::Serialize)]
    struct Section {
        vpn_portal_config: VpnPortalConfig,
    }
    let clients = portal
        .devices
        .iter()
        .map(|d| {
            Ok(VpnPortalClientConfig {
                name: d.name.clone(),
                virtual_ip: d
                    .virtual_ipv4_cidr
                    .parse()
                    .map_err(|_| CoreError::InvalidSpec("invalid portal address".into()))?,
                groups: d.groups.clone(),
            })
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    let section = Section {
        vpn_portal_config: VpnPortalConfig {
            enabled: Some(true),
            wireguard_listen: portal
                .listen_socket
                .parse()
                .map_err(|_| CoreError::InvalidSpec("invalid portal listen address".into()))?,
            wireguard_private_key: None,
            clients,
        },
    };
    let public = toml::to_string(&section)
        .map_err(|_| CoreError::InvalidSpec("invalid portal devices".into()))?;
    let header = "[vpn_portal_config]\n";
    let body = public
        .strip_prefix(header)
        .ok_or_else(|| CoreError::InvalidSpec("invalid portal section".into()))?;
    let field = "wireguard_private_key = \"";
    out.reserve_exact(1 + public.len() + field.len() + 44 + 2);
    out.push('\n');
    out.push_str(header);
    out.push_str(field);
    STANDARD.encode_string(key.expose(), out);
    out.push_str("\"\n");
    out.push_str(body);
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
            listen_socket: "192.168.1.2:51820".into(),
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
            // Upstream's client name rule (exit 1 at portal start).
            ("dotted.name", "10.0.0.3/24"),
            ("under_score", "10.0.0.3/24"),
            ("-leading", "10.0.0.3/24"),
            ("trailing-", "10.0.0.3/24"),
            ("ok", "::1/128"),
            ("ok", "bad"),
            ("ok", "224.0.0.1/32"),
        ] {
            row.devices = vec![device(name, addr)];
            assert!(validate(&row).is_err());
        }
    }

    #[test]
    fn enabled_portal_rejects_unreachable_listeners_but_disabled_draft_can_bind_anywhere() {
        for value in [
            "0.0.0.0:51820",
            "[::]:51820",
            "127.0.0.1:51820",
            "[::1]:51820",
            "169.254.1.2:51820",
            "[fe80::1]:51820",
        ] {
            let mut row = PortalSpec {
                listen_socket: value.into(),
                ..Default::default()
            };
            assert!(validate(&row).is_ok());
            row.enabled = true;
            assert!(
                validate(&row)
                    .unwrap_err()
                    .to_string()
                    .contains("vpn_portal.listen_socket")
            );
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
    fn devices_must_sit_inside_the_instance_network() {
        use etd_contract::{NetworkSpec, v1::network_spec::Ipv4};
        let net = |ipv4: Option<Ipv4>, dhcp: Option<&str>| NetworkSpec {
            ipv4,
            dhcp_ipv4_cidr: dhcp.map(str::to_owned),
            ..Default::default()
        };
        let row = |address: &str| PortalSpec {
            enabled: true,
            devices: vec![device("phone", address)],
            ..Default::default()
        };
        let fixed = net(Some(Ipv4::Ipv4Cidr("192.0.2.41/28".into())), None);
        // A disabled portal keeps the instance-range rule only.
        let draft = PortalSpec {
            enabled: false,
            ..row("192.0.2.45/32")
        };
        assert!(require_in_network(&draft, &fixed).is_ok());
        // The native proof's address, and a narrower prefix around it.
        assert!(require_in_network(&row("192.0.2.45/28"), &fixed).is_ok());
        assert!(require_in_network(&row("192.0.2.45/29"), &fixed).is_ok());
        assert!(require_in_network(&PortalSpec::default(), &net(None, None)).is_ok());
        for refused in [
            "192.0.2.50/28", // outside: handshakes, no replies (run 46980724557)
            "192.0.2.41/28", // the host itself
            "192.0.2.32/28", // network
            "192.0.2.47/28", // broadcast
            "10.0.0.2/32",
            // Upstream refuses the device prefix's own network and
            // broadcast address (validate_runtime_compatibility).
            "192.0.2.45/32",
            "192.0.2.45/31",
            "192.0.2.44/30",
            "192.0.2.43/30",
        ] {
            let err = require_in_network(&row(refused), &fixed).unwrap_err();
            // etd-host-core rebuilds this exact text for key-bearing specs
            // (lifecycle::plan::portal_device_error); keep them in step.
            assert!(
                matches!(&err, CoreError::InvalidSpec(m) if m == "vpn_portal.devices[0].virtual_ipv4_cidr must be a free host address inside the network's IPv4 range"),
                "{refused}"
            );
            assert!(!err.to_string().contains(refused));
        }
        let dhcp = net(Some(Ipv4::Dhcp(true)), Some("10.126.0.0/24"));
        assert!(require_in_network(&row("10.126.0.9/24"), &dhcp).is_ok());
        assert!(require_in_network(&row("10.127.0.9/24"), &dhcp).is_err());
        for unknown in [net(Some(Ipv4::Dhcp(true)), None), net(None, None)] {
            assert!(matches!(
                require_in_network(&row("10.126.0.9/24"), &unknown),
                Err(CoreError::InvalidSpec(m)) if m == "vpn_portal.devices requires the network's ipv4_cidr, or dhcp_ipv4_cidr with DHCP"
            ));
        }
    }

    #[test]
    fn enabled_portal_needs_what_upstream_checks_at_start() {
        use etd_contract::v1::{AclDeclaration, AclPolicy};
        // topic#120 msg#4474: upstream exits 1 at portal start otherwise.
        let portal = PortalSpec {
            enabled: true,
            devices: vec![device("phone", "192.0.2.45/28")],
            ..Default::default()
        };
        let spec = |secret: Option<&str>, declared: &[&str]| NetworkSpec {
            network_secret: secret.map(str::to_owned),
            acl: (!declared.is_empty()).then(|| AclPolicy {
                declares: declared
                    .iter()
                    .map(|name| AclDeclaration {
                        name: (*name).into(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        for secret in [None, Some("")] {
            assert!(matches!(
                require_runtime_compatible(&portal, &spec(secret, &["office"])),
                Err(CoreError::InvalidSpec(m)) if m == "vpn_portal requires a nonempty network secret"
            ));
        }
        for declared in [&[][..], &["staff"][..]] {
            let err = require_runtime_compatible(&portal, &spec(Some("s3cret"), declared))
                .unwrap_err()
                .to_string();
            assert!(err.contains("vpn_portal.devices[0].groups[0] must name a group declared"));
            assert!(!err.contains("office") && !err.contains("s3cret"));
        }
        assert!(require_runtime_compatible(&portal, &spec(Some("s3cret"), &["office"])).is_ok());
        // A disabled draft is not started, so it is not held to these rules.
        let draft = PortalSpec {
            enabled: false,
            ..portal
        };
        assert!(require_runtime_compatible(&draft, &spec(None, &[])).is_ok());
    }

    /// topic#120 msg#4487: a draft saved before upstream's start rules were
    /// enforced still replays while disabled, and names the field once it is
    /// enabled.
    #[test]
    fn legacy_disabled_portals_still_replay() {
        use etd_contract::v1::network_spec::Ipv4;
        let draft = PortalSpec {
            listen_socket: "192.168.1.2:51820".into(),
            devices: vec![device("office_pc", "10.144.144.4/32")],
            ..Default::default()
        };
        let spec = |portal: PortalSpec| NetworkSpec {
            network_name: "test".into(),
            ipv4: Some(Ipv4::Ipv4Cidr("10.144.144.1/24".into())),
            vpn_portal: Some(portal),
            ..Default::default()
        };
        assert!(Settings::from_spec(&spec(draft.clone())).is_ok());
        let enabled = PortalSpec {
            enabled: true,
            ..draft.clone()
        };
        assert!(matches!(
            validate(&enabled),
            Err(CoreError::InvalidSpec(m)) if m.starts_with("vpn_portal.devices[0].name must be 1–63")
        ));
        let enabled = PortalSpec {
            devices: vec![device("office-pc", "10.144.144.4/32")],
            ..enabled
        };
        assert!(matches!(
            require_in_network(&enabled, &spec(draft).clone()),
            Err(CoreError::InvalidSpec(m)) if m.starts_with("vpn_portal.devices[0].virtual_ipv4_cidr must be a free host")
        ));
    }

    #[test]
    fn portal_devices_are_limited_like_upstream() {
        let row = |count: usize| PortalSpec {
            devices: (0..count)
                .map(|i| {
                    device(
                        &format!("d{i}"),
                        &format!("10.0.{}.{}/16", i / 200, i % 200 + 2),
                    )
                })
                .collect(),
            enabled: true,
            listen_socket: "192.168.1.2:51820".into(),
            ..Default::default()
        };
        assert!(validate(&row(64)).is_ok());
        // A disabled portal is not started: no limit (msg#4487).
        assert!(
            validate(&PortalSpec {
                enabled: false,
                ..row(65)
            })
            .is_ok()
        );
        assert!(matches!(
            validate(&row(65)),
            Err(CoreError::InvalidSpec(m)) if m == "vpn_portal.devices supports at most 64 devices"
        ));
    }

    #[test]
    fn public_planner_never_generates_a_portal_with_an_implicit_key() {
        let mut row = PortalSpec::default();
        assert!(validate(&row).is_ok());
        row.enabled = true;
        assert!(validate(&row).is_err());
        row.listen_socket = "127.0.0.1:0".into();
        assert!(validate(&row).is_err());
        row.listen_socket = "[fd00::7]:51820".into();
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
