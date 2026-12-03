use super::{Endpoint, IP_SCHEMES, Ipv4Mode, Ipv4Net, parse_ipv4_net};
use easytier_core::config::{EncryptionAlgorithm, normalize_secure_mode_config};
use easytier_proto::common::SecureModeConfig;
use etd_contract::NetworkSpec;
use etd_contract::v1::{ManagedCredential, NetworkFlags, StringList, secure_mode::KeySource};
use etd_core_api::CoreError;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv6Addr},
};

fn invalid(field: &str, reason: &str) -> CoreError {
    // Never include input values: the new configuration can contain keys.
    CoreError::InvalidSpec(format!("{field}: {reason}"))
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(super) enum DhcpValue {
    Enabled(bool),
    Seed(String),
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct Proxy {
    cidr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mapped_cidr: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct Secure {
    enabled: bool,
    local_private_key: String,
    local_public_key: String,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct Managed {
    credential_id: String,
    credential_secret: String,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    expiry_unix: i64,
    reusable: bool,
}

// The untagged decimal string form preserves values outside signed TOML integers.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Rate {
    Integer(i64),
    Decimal(String),
}

impl From<u64> for Rate {
    fn from(value: u64) -> Self {
        match i64::try_from(value) {
            Ok(number) => Self::Integer(number),
            Err(_) => Self::Decimal(value.to_string()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Default, Serialize)]
pub(super) struct ExtraFlags {
    #[serde(skip_serializing_if = "Option::is_none")]
    default_protocol: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    p2p_only: bool,
    #[serde(skip_serializing_if = "is_false")]
    lazy_p2p: bool,
    #[serde(skip_serializing_if = "is_false")]
    need_p2p: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_tcp_hole_punching: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_sym_hole_punching: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub(super) disable_upnp: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_relay_data: bool,
    #[serde(skip_serializing_if = "is_false")]
    prefer_peer_relay: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_relay_kcp: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_relay_quic: bool,
    #[serde(skip_serializing_if = "is_false")]
    enable_relay_foreign_network_kcp: bool,
    #[serde(skip_serializing_if = "is_false")]
    enable_relay_foreign_network_quic: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    foreign_relay_bps_limit: Option<Rate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_recv_bps_limit: Option<Rate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_thread_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_algorithm: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    disable_kcp_input: bool,
    #[serde(skip_serializing_if = "is_false")]
    disable_quic_input: bool,
    #[serde(skip_serializing_if = "is_false")]
    enable_udp_fec: bool,
    #[serde(skip_serializing_if = "is_false")]
    enable_udp_fec_kcp: bool,
    #[serde(skip_serializing_if = "is_false")]
    enable_udp_fec_quic: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_network_whitelist: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Default, Serialize)]
pub(super) struct ExtraSettings {
    #[serde(skip)]
    pub dhcp_seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mapped_listeners: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers_v6: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_stun_servers: Option<Vec<String>>,
    #[serde(skip)]
    pub proxies: Option<Vec<Proxy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tcp_whitelist: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    udp_whitelist: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_mode: Option<Secure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_credentials: Option<Vec<Managed>>,
    #[serde(skip)]
    pub flags: ExtraFlags,
}

impl Proxy {
    pub(super) fn legacy(cidr: Ipv4Net) -> Self {
        Self {
            cidr: cidr.to_string(),
            mapped_cidr: None,
        }
    }
}

impl ExtraSettings {
    pub(super) fn from_spec(
        spec: &NetworkSpec,
        ipv4: Ipv4Mode,
        listeners: &[Endpoint],
        flags: &NetworkFlags,
    ) -> Result<Self, CoreError> {
        let dhcp_seed = spec
            .dhcp_ipv4_cidr
            .as_ref()
            .map(|value| {
                let net = parse_ipv4_net("dhcp_ipv4_cidr", value)
                    .map_err(|_| invalid("dhcp_ipv4_cidr", "invalid network"))?;
                if ipv4 != Ipv4Mode::Dhcp || net.len > 30 {
                    return Err(invalid(
                        "dhcp_ipv4_cidr",
                        "requires DHCP and prefix 0 through 30",
                    ));
                }
                Ok(net.to_string())
            })
            .transpose()?;
        let ipv6 = spec
            .ipv6_cidr
            .as_ref()
            .map(|value| {
                let (address, len) = parse_ipv6(value).ok_or_else(|| {
                    invalid(
                        "ipv6_cidr",
                        "requires global unicast or ULA with prefix 16 through 128",
                    )
                })?;
                if spec.no_tun || flags.disable_ipv6 {
                    return Err(invalid(
                        "ipv6_cidr",
                        "requires a unicast address, TUN and IPv6 enabled",
                    ));
                }
                Ok(format!("{address}/{len}"))
            })
            .transpose()?;
        let mapped_listeners = spec
            .mapped_listeners
            .iter()
            .map(|value| {
                let uri = url::Url::parse(value)
                    .map_err(|_| invalid("mapped_listeners", "invalid URL"))?;
                if spec.no_listener
                    || uri.host().is_none()
                    || !uri.username().is_empty()
                    || uri.password().is_some()
                    || !IP_SCHEMES.contains(&uri.scheme())
                    || uri.port_or_known_default().filter(|p| *p != 0).is_none()
                    || !listeners.iter().any(|entry| entry.scheme == uri.scheme())
                {
                    return Err(invalid(
                        "mapped_listeners",
                        "requires a supported listener protocol and an advertised host and port",
                    ));
                }
                Ok(uri.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let proxies = spec
            .proxy_networks
            .as_ref()
            .map(|wrapper| {
                if !spec.proxy_cidrs.is_empty() {
                    return Err(invalid(
                        "proxy_networks",
                        "cannot be combined with proxy_cidrs",
                    ));
                }
                let mut seen = Vec::new();
                let mut result = Vec::new();
                for net in &wrapper.values {
                    let real = parse_ipv4_net("proxy_networks", &net.cidr)
                        .map_err(|_| invalid("proxy_networks", "invalid IPv4 network"))?;
                    let mapped = net
                        .mapped_cidr
                        .as_ref()
                        .map(|mapped| {
                            parse_ipv4_net("proxy_networks.mapped_cidr", mapped).map_err(|_| {
                                invalid("proxy_networks.mapped_cidr", "invalid IPv4 network")
                            })
                        })
                        .transpose()?;
                    if mapped.is_some_and(|mapped| real.len != mapped.len) {
                        return Err(invalid(
                            "proxy_networks",
                            "mapped prefix length must match the real network",
                        ));
                    }
                    let target = mapped.unwrap_or(real);
                    if seen.iter().any(|other| overlaps(*other, target)) {
                        return Err(invalid("proxy_networks", "overlapping target networks"));
                    }
                    seen.push(target);
                    result.push(Proxy {
                        cidr: real.to_string(),
                        mapped_cidr: mapped.map(|n| n.to_string()),
                    });
                }
                Ok(result)
            })
            .transpose()?;
        let routes = spec
            .manual_routes
            .as_ref()
            .map(|wrapper| {
                if spec.no_tun {
                    return Err(invalid("manual_routes", "requires a TUN"));
                }
                wrapper
                    .values
                    .iter()
                    .map(|value| {
                        parse_ipv4_net("manual_routes", value)
                            .map_err(|_| invalid("manual_routes", "invalid IPv4 network"))
                    })
                    .collect::<Result<BTreeSet<_>, _>>()
                    .map(|nets| nets.into_iter().map(|net| net.to_string()).collect())
            })
            .transpose()?;
        let secure_mode = spec
            .secure_mode
            .as_ref()
            .map(|mode| match &mode.key_source {
                Some(KeySource::OwnKeys(keys)) => secure(
                    keys.private_key.as_deref(),
                    keys.public_key.as_deref(),
                    "secure_mode",
                ),
                Some(KeySource::Credential(join)) => {
                    if spec.network_secret.as_ref().is_some_and(|s| !s.is_empty()) {
                        return Err(invalid("credential", "network_secret must be cleared"));
                    }
                    secure(join.secret.as_deref(), None, "credential")
                }
                None => Err(invalid("secure_mode", "missing key source")),
            })
            .transpose()?;
        let managed_credentials = spec
            .managed_credentials
            .as_ref()
            .map(|wrapper| {
                if !wrapper.values.is_empty()
                    && (secure_mode.is_none()
                        || spec.network_secret.as_ref().is_none_or(String::is_empty))
                {
                    return Err(invalid(
                        "managed_credentials",
                        "requires secure mode and a network secret",
                    ));
                }
                let mut ids = BTreeSet::new();
                let mut public_keys = BTreeSet::new();
                wrapper
                    .values
                    .iter()
                    .map(|entry| {
                        if !ids.insert(entry.credential_id.trim())
                            || entry.credential_id.trim().is_empty()
                        {
                            return Err(invalid(
                                "managed_credentials",
                                "credential IDs must be nonempty and unique",
                            ));
                        }
                        let normalized = validate_managed(entry)?;
                        if !public_keys.insert(normalized.1) {
                            return Err(invalid(
                                "managed_credentials",
                                "credential keys must be unique",
                            ));
                        }
                        Ok(normalized.0)
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            dhcp_seed,
            ipv6,
            mapped_listeners,
            stun_servers: stun(spec.stun_servers.as_ref(), "stun_servers")?,
            stun_servers_v6: stun(spec.stun_servers_v6.as_ref(), "stun_servers_v6")?,
            tcp_stun_servers: stun(spec.tcp_stun_servers.as_ref(), "tcp_stun_servers")?,
            proxies,
            routes,
            tcp_whitelist: port_list(&spec.tcp_whitelist, "tcp_whitelist")?,
            udp_whitelist: port_list(&spec.udp_whitelist, "udp_whitelist")?,
            secure_mode,
            managed_credentials,
            flags: ExtraFlags::from_spec(spec, flags)?,
        })
    }
}

fn parse_ipv6(value: &str) -> Option<(Ipv6Addr, u8)> {
    let (addr, prefix) = value.split_once('/')?;
    let addr: Ipv6Addr = addr.parse().ok()?;
    let len: u8 = prefix.parse().ok()?;
    let first = addr.segments()[0];
    let global_unicast = first & 0xe000 == 0x2000;
    let unique_local = first & 0xfe00 == 0xfc00;
    ((16..=128).contains(&len) && (global_unicast || unique_local)).then_some((addr, len))
}

fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    let prefix = a.len.min(b.len);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(a.addr) & mask == u32::from(b.addr) & mask
}

pub(super) fn valid_net(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => parse_ipv4_net("allowed_proxy_cidrs", value).is_ok(),
        Ok(IpAddr::V6(address)) => {
            let Ok(len) = prefix.parse::<u8>() else {
                return false;
            };
            if len > 128 {
                return false;
            }
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(address) & !mask == 0
        }
        Err(_) => false,
    }
}

fn secure(private: Option<&str>, public: Option<&str>, field: &str) -> Result<Secure, CoreError> {
    let private = private
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(field, "private key required"))?;
    // Calling the upstream normalizer only with a private key makes this pure:
    // its random-key generation path is unreachable.
    let normalized = normalize_secure_mode_config(SecureModeConfig {
        enabled: true,
        local_private_key: Some(private.to_owned()),
        local_public_key: public
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned),
    })
    .map_err(|_| invalid(field, "invalid key or mismatched public key"))?;
    Ok(Secure {
        enabled: true,
        local_private_key: normalized
            .local_private_key
            .ok_or_else(|| invalid(field, "private key required"))?,
        local_public_key: normalized
            .local_public_key
            .ok_or_else(|| invalid(field, "public key derivation failed"))?,
    })
}

fn validate_managed(entry: &ManagedCredential) -> Result<(Managed, String), CoreError> {
    let secret = entry.credential_secret.as_deref().map(str::trim);
    let normalized = secure(secret, None, "managed_credentials.credential_secret")?;
    if entry.reusable == Some(false)
        || entry.expiry_unix <= 0
        || entry
            .groups
            .iter()
            .any(|g| g.trim().is_empty() || g.chars().any(char::is_control))
        || entry
            .allowed_proxy_cidrs
            .iter()
            .any(|cidr| !valid_net(cidr.trim()))
    {
        return Err(invalid(
            "managed_credentials",
            "requires reusable credentials, positive expiry and valid groups/networks",
        ));
    }
    Ok((
        Managed {
            credential_id: entry.credential_id.trim().to_owned(),
            credential_secret: normalized.local_private_key,
            groups: entry.groups.clone(),
            allow_relay: entry.allow_relay,
            allowed_proxy_cidrs: entry
                .allowed_proxy_cidrs
                .iter()
                .map(|value| value.trim().to_owned())
                .collect(),
            expiry_unix: entry.expiry_unix,
            reusable: true,
        },
        normalized.local_public_key,
    ))
}

fn stun(list: Option<&StringList>, field: &str) -> Result<Option<Vec<String>>, CoreError> {
    list.map(|list| {
        list.values
            .iter()
            .map(|value| {
                let address = value.strip_prefix("txt:").unwrap_or(value);
                if address.is_empty()
                    || address.chars().any(|c| c.is_whitespace() || c.is_control())
                    || address.contains(['/', '@', '?', '#'])
                {
                    return Err(invalid(field, "invalid STUN server"));
                }
                let url = url::Url::parse(&format!("udp://{address}")).ok();
                if address.parse::<IpAddr>().is_err()
                    && url
                        .as_ref()
                        .is_none_or(|uri| uri.host().is_none() || uri.port() == Some(0))
                {
                    return Err(invalid(field, "invalid STUN host or port"));
                }
                Ok(value.clone())
            })
            .collect::<Result<Vec<_>, _>>()
    })
    .transpose()
}

fn port_list(values: &[String], field: &str) -> Result<Vec<String>, CoreError> {
    let mut ranges = BTreeSet::new();
    for value in values {
        let (start, end) = value.split_once('-').unwrap_or((value, value));
        let start: u16 = start.parse().map_err(|_| invalid(field, "invalid port"))?;
        let end: u16 = end.parse().map_err(|_| invalid(field, "invalid port"))?;
        if start > end {
            return Err(invalid(field, "reversed range"));
        }
        ranges.insert((start, end));
    }
    Ok(ranges
        .into_iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect())
}

impl ExtraFlags {
    fn from_spec(spec: &NetworkSpec, flags: &NetworkFlags) -> Result<Self, CoreError> {
        let default_protocol = flags
            .default_protocol
            .as_ref()
            .map(|value| {
                let canonical = value.to_ascii_lowercase();
                if !IP_SCHEMES.contains(&canonical.as_str()) || canonical == "faketcp" {
                    return Err(invalid("default_protocol", "unsupported direct protocol"));
                }
                Ok(canonical)
            })
            .transpose()?;
        if flags.disable_p2p && (flags.p2p_only || flags.lazy_p2p || flags.need_p2p) {
            return Err(invalid("p2p_policy", "conflicts with disable_p2p"));
        }
        if flags.p2p_only && flags.prefer_peer_relay {
            return Err(invalid("prefer_peer_relay", "conflicts with p2p_only"));
        }
        for (name, rate) in [
            ("foreign_relay_bps_limit", flags.foreign_relay_bps_limit),
            ("instance_recv_bps_limit", flags.instance_recv_bps_limit),
        ] {
            if rate == Some(u64::MAX) {
                return Err(invalid(name, "omit the field for unlimited rate"));
            }
        }
        if flags
            .multi_thread_count
            .is_some_and(|count| !(2..=64).contains(&count) || flags.multi_thread == Some(false))
        {
            return Err(invalid(
                "multi_thread_count",
                "requires multi-threading and 2 through 64 workers",
            ));
        }
        let encryption_algorithm = flags
            .encryption_algorithm
            .as_ref()
            .map(|value| {
                let algo = value
                    .parse::<EncryptionAlgorithm>()
                    .map_err(|_| invalid("encryption_algorithm", "unknown algorithm"))?;
                if flags.disable_encryption || algo == EncryptionAlgorithm::Xor {
                    return Err(invalid(
                        "encryption_algorithm",
                        "algorithm is unavailable or encryption is disabled",
                    ));
                }
                Ok(algo.to_string())
            })
            .transpose()?;
        // The upstream FEC overhead is 16 bytes plus 28 when encrypted.
        // Normal MTU validation (at least 576) also covers that lower bound.
        let relay_network_whitelist = spec
            .relay_network_whitelist
            .as_ref()
            .map(|wrapper| {
                if wrapper.values.iter().any(|value| {
                    value.is_empty()
                        || value.contains(',')
                        || value.chars().any(|c| c.is_whitespace() || c.is_control())
                }) {
                    return Err(invalid(
                        "relay_network_whitelist",
                        "invalid network pattern",
                    ));
                }
                Ok(wrapper.values.join(" "))
            })
            .transpose()?;
        Ok(Self {
            default_protocol,
            p2p_only: flags.p2p_only,
            lazy_p2p: flags.lazy_p2p,
            need_p2p: flags.need_p2p,
            disable_tcp_hole_punching: flags.disable_tcp_hole_punching,
            disable_sym_hole_punching: flags.disable_sym_hole_punching,
            disable_upnp: flags.disable_upnp,
            disable_relay_data: flags.disable_relay_data,
            prefer_peer_relay: flags.prefer_peer_relay,
            disable_relay_kcp: flags.disable_relay_kcp,
            disable_relay_quic: flags.disable_relay_quic,
            enable_relay_foreign_network_kcp: flags.enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic: flags.enable_relay_foreign_network_quic,
            foreign_relay_bps_limit: flags.foreign_relay_bps_limit.map(Into::into),
            instance_recv_bps_limit: flags.instance_recv_bps_limit.map(Into::into),
            multi_thread_count: flags.multi_thread_count,
            encryption_algorithm,
            disable_kcp_input: flags.disable_kcp_input,
            disable_quic_input: flags.disable_quic_input,
            enable_udp_fec: flags.enable_udp_fec,
            enable_udp_fec_kcp: flags.enable_udp_fec_kcp,
            enable_udp_fec_quic: flags.enable_udp_fec_quic,
            relay_network_whitelist,
        })
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::parse_ipv6;

    #[test]
    fn static_ipv6_allows_global_unicast_and_ula_with_bounded_prefix() {
        for value in [
            "2001:db8::41/64",
            "2001:db8::41/16",
            "fd00::1/128",
            "fc00::1/64",
        ] {
            assert!(parse_ipv6(value).is_some(), "{value}");
        }
        for value in [
            "2001:db8::1/0",
            "2001:db8::1/15",
            "2001:db8::1/129",
            "::/64",
            "::1/128",
            "fe80::1/64",
            "ff02::1/64",
            "::ffff:192.0.2.1/128",
            "192.0.2.1/32",
            "bad/64",
        ] {
            assert!(parse_ipv6(value).is_none(), "{value}");
        }
    }
}
