//! Construct portable rows from the saved configuration. Only a fully accepted
//! row enters the document. Unrepresented material stays in the ledger.
use super::*;
use crate::lifecycle::logs::Secrets;

fn carries_secret(p: &TomlPatch, patterns: &[&[u8]]) -> bool {
    let found = |value: &str| {
        patterns.iter().any(|pattern| {
            value
                .as_bytes()
                .windows(pattern.len())
                .any(|s| s == *pattern)
        })
    };
    p.hostname.as_deref().is_some_and(found)
        || p.ipv6_cidr.as_deref().is_some_and(found)
        || matches!(&p.ipv4_mode, Some(toml_patch::Ipv4Mode::Ipv4Cidr(s)) if found(s))
        || [&p.peers, &p.listeners, &p.proxy_cidrs]
            .into_iter()
            .flatten()
            .flat_map(|l| &l.values)
            .any(|s| found(s))
        || p.port_forwards
            .iter()
            .flat_map(|l| &l.rules)
            .any(|r| found(&r.bind) || found(&r.destination))
}

pub(super) fn check_edit(
    s: &NetworkSpec,
    p: &TomlPatch,
    codec: &dyn PortableToml,
    secrets: &Secrets,
) -> Result<(), Status> {
    if carries_secret(p, &secrets.patterns()) {
        return Err(invalid_portable(PortableProblem::default()));
    }
    let (_, omitted) = project(s, codec, secrets);
    for (touched, path) in [
        (p.hostname.is_some(), "hostname"),
        (p.ipv4_mode.is_some(), "ipv4"),
        (p.ipv4_mode.is_some(), "dhcp"),
        (p.ipv6_cidr.is_some(), "ipv6"),
        (p.peers.is_some(), "peers"),
        (p.listeners.is_some(), "listeners"),
        (p.proxy_cidrs.is_some(), "proxy_cidrs"),
        (p.proxy_cidrs.is_some(), "proxy_networks"),
        (p.port_forwards.is_some(), "port_forwards"),
        (p.mtu.is_some(), "flags.mtu"),
    ] {
        if touched && omitted.iter().any(|r| r == path) {
            return Err(invalid_portable(PortableProblem {
                field: Some(if path == "proxy_networks" {
                    "proxy_cidrs"
                } else {
                    path
                }),
                row: None,
            }));
        }
    }
    Ok(())
}
pub(super) fn project(
    s: &NetworkSpec,
    codec: &dyn PortableToml,
    secrets: &Secrets,
) -> (TomlPatch, Vec<String>) {
    let patterns = secrets.patterns();
    let mut out = TomlPatch::default();
    let mut omitted = BTreeSet::new();
    macro_rules! row {
        ($field:ident,$path:expr,$value:expr) => {{
            let row = TomlPatch {
                $field: $value,
                ..Default::default()
            };
            if row.$field.is_some() {
                if codec.validate(&row).is_ok() && !carries_secret(&row, &patterns) {
                    out.$field = row.$field;
                } else {
                    omitted.insert($path);
                }
            }
        }};
    }
    row!(
        hostname,
        "hostname",
        (!s.hostname.is_empty()).then(|| s.hostname.clone())
    );
    match &s.ipv4 {
        Some(network_spec::Ipv4::Ipv4Cidr(ip)) => row!(
            ipv4_mode,
            "ipv4",
            Some(toml_patch::Ipv4Mode::Ipv4Cidr(ip.clone()))
        ),
        Some(network_spec::Ipv4::Dhcp(dhcp)) => {
            row!(ipv4_mode, "dhcp", Some(toml_patch::Ipv4Mode::Dhcp(*dhcp)))
        }
        None => {}
    }
    if s.ipv6_cidr.as_deref() == Some("") {
        omitted.insert("ipv6");
    } else {
        row!(ipv6_cidr, "ipv6", s.ipv6_cidr.clone());
    }
    row!(
        peers,
        "peers",
        Some(StringList {
            values: s.peers.clone()
        })
    );
    if s.no_listener && !s.listeners.is_empty() {
        omitted.insert("listeners");
    } else if s.no_listener || !s.listeners.is_empty() {
        row!(
            listeners,
            "listeners",
            Some(StringList {
                values: s.listeners.clone()
            })
        );
    }
    if s.proxy_networks.is_some() {
        omitted.insert("proxy_networks");
    } else {
        row!(
            proxy_cidrs,
            "proxy_cidrs",
            Some(StringList {
                values: s.proxy_cidrs.clone()
            })
        );
    }
    row!(
        port_forwards,
        "port_forwards",
        Some(TomlForwardList {
            rules: s.port_forwards.clone()
        })
    );
    row!(mtu, "flags.mtu", (s.mtu != 0).then_some(s.mtu));
    if let Some(flags) = &s.flags {
        out.disable_relay_data = Some(flags.disable_relay_data);
        out.prefer_peer_relay = Some(flags.prefer_peer_relay);
        let mut other = flags.clone();
        other.disable_relay_data = false;
        other.prefer_peer_relay = false;
        if other != NetworkFlags::default() {
            omitted.insert("flags");
        }
    }
    for (present, path) in [
        (!s.display_name.is_empty(), "display_name"),
        (!s.network_name.is_empty(), "network_name"),
        (
            s.network_secret.is_some() || s.network_secret_set,
            "network_secret",
        ),
        (s.secure_mode.is_some(), "secure_mode"),
        (s.managed_credentials.is_some(), "managed_credentials"),
        (s.acl.is_some(), "acl"),
        (s.vpn_portal.is_some(), "vpn_portal"),
        (s.dns.is_some(), "dns"),
        (s.console_log_level.is_some(), "console_log_level"),
        (s.dhcp_ipv4_cidr.is_some(), "dhcp_ipv4_cidr"),
        (!s.mapped_listeners.is_empty(), "mapped_listeners"),
        (s.stun_servers.is_some(), "stun_servers"),
        (s.stun_servers_v6.is_some(), "stun_servers_v6"),
        (s.tcp_stun_servers.is_some(), "tcp_stun_servers"),
        (
            s.relay_network_whitelist.is_some(),
            "relay_network_whitelist",
        ),
        (s.manual_routes.is_some(), "manual_routes"),
        (!s.tcp_whitelist.is_empty(), "tcp_whitelist"),
        (!s.udp_whitelist.is_empty(), "udp_whitelist"),
        (!s.exit_nodes.is_empty(), "exit_nodes"),
        (s.enable_exit_node, "enable_exit_node"),
        (s.no_tun, "no_tun"),
        (s.socks5_port != 0, "socks5_port"),
        (s.magic_dns, "magic_dns"),
        (s.public_ipv6_provider, "public_ipv6_provider"),
    ] {
        if present {
            omitted.insert(path);
        }
    }
    (out, omitted.into_iter().map(str::to_owned).collect())
}
