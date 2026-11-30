//! The configuration editor's single row registry, independent of GPUI.
use crate::StateStore;
use etd_contract::{
    capability,
    v1::{CoreEntry, CoreSupport},
};

/// Editor sections, in document order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldGroup {
    Identity,
    Address,
    Listeners,
    Routes,
    Services,
    MagicDns,
    WireGuard,
    Access,
    Relay,
    P2p,
    Performance,
}

/// Disabled reasons are distinct from a rejected edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldState {
    Available,
    LockedInThisVersion,
    UnsupportedByCoreOrHost,
    RejectedByHost,
}

/// A row is either unrepresentable, part of the base contract, or gated by
/// capabilities. Extended capabilities require both the host and exact core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Locked,
    Base,
    Host(&'static str),
    Core(&'static str),
}

/// Stable row identifier and translation key; not a config value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldRow {
    pub id: &'static str,
    pub group: FieldGroup,
    pub i18n_key: &'static str,
    pub availability: Availability,
}

impl FieldRow {
    /// Resolve support without interpreting a version number. Pass structured
    /// ErrorDetail.features from the rejected edit, not arbitrary log text.
    pub fn state(
        &self,
        store: &StateStore,
        core: Option<&CoreEntry>,
        rejected: &[String],
    ) -> FieldState {
        use FieldState as S;
        if self.availability == Availability::Locked {
            return S::LockedInThisVersion;
        }
        if rejected
            .iter()
            .any(|feature| self.matches_rejection(feature))
        {
            return S::RejectedByHost;
        }
        if !store.has_capability(capability::INSTANCES) {
            return S::UnsupportedByCoreOrHost;
        }
        match self.availability {
            Availability::Base => S::Available,
            Availability::Host(name) if store.has_capability(name) => S::Available,
            Availability::Core(name)
                if store.has_capability(name)
                    && core.is_some_and(|entry| {
                        entry.support() == CoreSupport::Profiled
                            && entry.config_capabilities.iter().any(|cap| cap == name)
                    }) =>
            {
                S::Available
            }
            _ => S::UnsupportedByCoreOrHost,
        }
    }

    /// Host feature names may name an individual field or a capability group.
    pub fn matches_rejection(&self, feature: &str) -> bool {
        feature == self.id
            || feature.strip_prefix("flags.") == Some(self.id)
            || matches!(self.availability, Availability::Core(name) | Availability::Host(name) if name == feature)
            || (self.id == "magic_dns" && feature == "windows.magic_dns")
    }
}

macro_rules! row {
    ($group:ident, $id:literal, $rule:ident $(($cap:ident))?) => {
        FieldRow {
            id: $id,
            group: FieldGroup::$group,
            i18n_key: concat!("field.", $id),
            availability: Availability::$rule $( (capability::$cap) )?,
        }
    };
}

/// Includes every editable base and extended configuration row, plus the
/// design's currently unrepresentable rows (locked until contract support).
pub const FIELDS: &[FieldRow] = &[
    row!(Identity, "display_name", Base),
    row!(Identity, "network_name", Base),
    row!(Identity, "network_secret", Base),
    row!(Identity, "secure_mode", Core(CONFIG_SECURE_MODE)),
    row!(Identity, "private_key", Core(CONFIG_SECURE_MODE)),
    row!(Identity, "public_key", Core(CONFIG_SECURE_MODE)),
    row!(Identity, "credential", Core(CONFIG_CREDENTIAL)),
    row!(Address, "hostname", Base),
    row!(Address, "ipv4_cidr", Base),
    row!(Address, "dhcp", Base),
    row!(Address, "dhcp_ipv4_cidr", Core(CONFIG_DHCP_IPV4_CIDR)),
    row!(Address, "ipv6_cidr", Core(CONFIG_IPV6_CIDR)),
    row!(Address, "dhcpv6", Locked),
    row!(Address, "public_ipv6_provider", Base),
    row!(Address, "ipv6_public_addr_auto", Locked),
    row!(Address, "ipv6_public_addr_prefix", Locked),
    row!(Address, "mtu", Base),
    row!(Listeners, "peers", Base),
    row!(Listeners, "listeners", Base),
    row!(Listeners, "no_listener", Base),
    row!(Listeners, "mapped_listeners", Core(CONFIG_MAPPED_LISTENERS)),
    row!(Listeners, "default_protocol", Core(CONFIG_DEFAULT_PROTOCOL)),
    row!(Listeners, "stun_servers", Core(CONFIG_STUN_SERVERS)),
    row!(Listeners, "stun_servers_v6", Core(CONFIG_STUN_SERVERS)),
    row!(Listeners, "tcp_stun_servers", Core(CONFIG_STUN_SERVERS)),
    row!(Listeners, "socket_mark", Locked),
    row!(Listeners, "bind_device", Base),
    row!(Routes, "proxy_cidrs", Base),
    row!(Routes, "proxy_networks", Core(CONFIG_PROXY_NETWORK_MAPPING)),
    row!(Routes, "proxy_forward_by_system", Locked),
    row!(Routes, "manual_routes", Core(CONFIG_MANUAL_ROUTES)),
    row!(Routes, "exit_nodes", Base),
    row!(Routes, "enable_exit_node", Base),
    row!(Services, "socks5_port", Base),
    row!(Services, "port_forwards", Base),
    row!(Services, "udp_broadcast_relay", Locked),
    row!(MagicDns, "magic_dns", Base),
    row!(MagicDns, "magic_dns_domain", Locked),
    row!(MagicDns, "magic_dns_records", Locked),
    row!(WireGuard, "vpn_portal", Locked),
    row!(WireGuard, "vpn_portal_listen", Locked),
    row!(WireGuard, "vpn_portal_private_key", Locked),
    row!(WireGuard, "vpn_portal_clients", Locked),
    row!(Access, "acl", Locked),
    row!(Access, "tcp_whitelist", Core(CONFIG_PORT_WHITELIST)),
    row!(Access, "udp_whitelist", Core(CONFIG_PORT_WHITELIST)),
    row!(
        Access,
        "managed_credentials",
        Core(CONFIG_MANAGED_CREDENTIALS)
    ),
    row!(Relay, "relay_all_peer_rpc", Base),
    row!(Relay, "disable_relay_data", Core(CONFIG_DISABLE_RELAY_DATA)),
    row!(Relay, "prefer_peer_relay", Core(CONFIG_PREFER_PEER_RELAY)),
    row!(
        Relay,
        "relay_network_whitelist",
        Core(CONFIG_RELAY_NETWORK_WHITELIST)
    ),
    row!(
        Relay,
        "disable_relay_kcp",
        Core(CONFIG_FOREIGN_RELAY_CONTROLS)
    ),
    row!(
        Relay,
        "disable_relay_quic",
        Core(CONFIG_FOREIGN_RELAY_CONTROLS)
    ),
    row!(
        Relay,
        "enable_relay_foreign_network_kcp",
        Core(CONFIG_FOREIGN_RELAY_CONTROLS)
    ),
    row!(
        Relay,
        "enable_relay_foreign_network_quic",
        Core(CONFIG_FOREIGN_RELAY_CONTROLS)
    ),
    row!(
        Relay,
        "foreign_relay_bps_limit",
        Core(CONFIG_FOREIGN_RELAY_CONTROLS)
    ),
    row!(Relay, "private_mode", Base),
    row!(P2p, "disable_p2p", Base),
    row!(P2p, "disable_udp_hole_punching", Base),
    row!(
        P2p,
        "disable_tcp_hole_punching",
        Core(CONFIG_HOLE_PUNCHING_CONTROLS)
    ),
    row!(
        P2p,
        "disable_sym_hole_punching",
        Core(CONFIG_HOLE_PUNCHING_CONTROLS)
    ),
    row!(P2p, "p2p_only", Core(CONFIG_P2P_POLICY)),
    row!(P2p, "lazy_p2p", Core(CONFIG_P2P_POLICY)),
    row!(P2p, "need_p2p", Core(CONFIG_P2P_POLICY)),
    row!(P2p, "disable_upnp", Core(CONFIG_DISABLE_UPNP)),
    row!(Performance, "latency_first", Base),
    row!(Performance, "multi_thread", Base),
    row!(
        Performance,
        "multi_thread_count",
        Core(CONFIG_MULTI_THREAD_COUNT)
    ),
    row!(Performance, "disable_encryption", Base),
    row!(
        Performance,
        "encryption_algorithm",
        Core(CONFIG_ENCRYPTION_ALGORITHM)
    ),
    row!(Performance, "compression", Base),
    row!(Performance, "enable_kcp_proxy", Base),
    row!(
        Performance,
        "disable_kcp_input",
        Core(CONFIG_DISABLE_KCP_INPUT)
    ),
    row!(Performance, "enable_quic_proxy", Base),
    row!(
        Performance,
        "disable_quic_input",
        Core(CONFIG_DISABLE_QUIC_INPUT)
    ),
    row!(Performance, "enable_udp_fec", Core(CONFIG_UDP_FEC)),
    row!(Performance, "enable_udp_fec_kcp", Core(CONFIG_UDP_FEC)),
    row!(Performance, "enable_udp_fec_quic", Core(CONFIG_UDP_FEC)),
    row!(Performance, "use_smoltcp", Base),
    row!(Performance, "no_tun", Host(TUN)),
    row!(Performance, "disable_ipv6", Base),
    row!(
        Performance,
        "instance_recv_bps_limit",
        Core(CONFIG_INSTANCE_RECV_BPS_LIMIT)
    ),
];

/// Look up a stable id; unfamiliar fields remain unbound.
pub fn field(id: &str) -> Option<&'static FieldRow> {
    FIELDS.iter().find(|row| row.id == id)
}
