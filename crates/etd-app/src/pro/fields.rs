//! The configuration editor's single row registry, independent of GPUI.
use crate::{HostLink, StateStore, SyncState, pro::telemetry::LoadState};
use etd_contract::{
    capability,
    v1::{CoreEntry, CoreSupport},
};

/// The current exact selected core, not a cached selection from another host.
pub fn selected_config_core(store: &StateStore) -> Option<&CoreEntry> {
    if store.link != HostLink::Connected
        || store.sync != SyncState::Synced
        || store.unverified_host.is_some()
        || store.session_host_exited
    {
        return None;
    }
    let LoadState::Loaded(catalog) = &store.cores else {
        return None;
    };
    if catalog.default_version.is_empty() || catalog.default_version != store.default_core_version {
        return None;
    }
    let mut selected = catalog
        .cores
        .iter()
        .filter(|entry| entry.version == catalog.default_version);
    let core = selected.next()?;
    (selected.next().is_none() && core.support() == CoreSupport::Profiled).then_some(core)
}

/// Batch B's app encoding is independent of the corresponding UI packages.
/// Registry rows become Core-gated as their controls land; this capability
/// list also covers rows not yet present in the editor.
pub const BATCH_B_CONFIG_CAPABILITIES: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_VPN_PORTAL,
    capability::CONFIG_DNS,
];

pub fn understands_config_capability(name: &str) -> bool {
    name == capability::CONFIG_CONSOLE_LOG_LEVEL
        || BATCH_B_CONFIG_CAPABILITIES.contains(&name)
        || FIELDS
            .iter()
            .any(|row| matches!(row.availability, Availability::Core(cap) if cap == name))
}

/// The verified intersection of understood rows, current Welcome, and exact selected core.
pub fn available_config_capabilities(store: &StateStore) -> Vec<&'static str> {
    let core = selected_config_core(store);
    let mut available = Vec::new();
    for cap in FIELDS
        .iter()
        .filter_map(|row| match row.availability {
            Availability::Core(cap) => Some(cap),
            _ => None,
        })
        // Batch B's encoding order is independent of the editor row order.
        .filter(|cap| !BATCH_B_CONFIG_CAPABILITIES.contains(cap))
        .chain(BATCH_B_CONFIG_CAPABILITIES.iter().copied())
    {
        if !available.contains(&cap) && supports_config_capability(store, core, cap) {
            available.push(cap);
        }
    }
    // This saved-only row is owned by the log controls. It need not be
    // rendered in the general field registry to be understood by the app.
    if !available.contains(&capability::CONFIG_CONSOLE_LOG_LEVEL)
        && store.has_capability(capability::CONFIG_CONSOLE_LOG_LEVEL)
        && core.is_some_and(|core| {
            core.config_capabilities
                .iter()
                .any(|cap| cap == capability::CONFIG_CONSOLE_LOG_LEVEL)
        })
    {
        available.push(capability::CONFIG_CONSOLE_LOG_LEVEL);
    }
    available
}

fn supports_config_capability(store: &StateStore, core: Option<&CoreEntry>, name: &str) -> bool {
    store.has_capability(capability::INSTANCES)
        && store.has_capability(name)
        && (!BATCH_B_CONFIG_CAPABILITIES.contains(&name)
            || store
                .negotiated
                .as_ref()
                .is_some_and(|welcome| welcome.minor >= 2))
        && (name != capability::CONFIG_VPN_PORTAL
            || store.negotiated.as_ref().is_some_and(|welcome| {
                matches!(
                    welcome.host_mode,
                    etd_contract::HostMode::Service | etd_contract::HostMode::ElevatedSession
                )
            }))
        && core.is_some_and(|entry| {
            entry.support() == CoreSupport::Profiled
                && entry.config_capabilities.iter().any(|cap| cap == name)
        })
}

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
            Availability::Core(name) if supports_config_capability(store, core, name) => {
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
    row!(MagicDns, "magic_dns_domain", Core(CONFIG_DNS)),
    row!(MagicDns, "magic_dns_records", Core(CONFIG_DNS)),
    row!(WireGuard, "vpn_portal", Core(CONFIG_VPN_PORTAL)),
    row!(WireGuard, "vpn_portal_listen", Core(CONFIG_VPN_PORTAL)),
    row!(WireGuard, "vpn_portal_private_key", Locked),
    row!(WireGuard, "vpn_portal_clients", Core(CONFIG_VPN_PORTAL)),
    row!(Access, "acl", Core(CONFIG_ACL)),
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

#[cfg(test)]
mod capability_tests {
    use super::*;
    use etd_contract::{HostMode, HostPhase, Negotiated, Role, v1::ListCoresResponse};

    #[test]
    fn intersection_requires_current_exact_profile_and_privilege_advertisement() {
        let mut store = StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            default_core_version: "test-profile".into(),
            negotiated: Some(Negotiated {
                major: 1,
                minor: 1,
                role: Role::Control,
                host_mode: HostMode::User,
                host_phase: HostPhase::Serving,
                host_build: String::new(),
                stream_id: "fake".into(),
                capabilities: [capability::INSTANCES, capability::CONFIG_DEFAULT_PROTOCOL]
                    .map(str::to_owned)
                    .to_vec(),
            }),
            cores: LoadState::Loaded(ListCoresResponse {
                default_version: "test-profile".into(),
                cores: vec![CoreEntry {
                    version: "test-profile".into(),
                    support: CoreSupport::Profiled as i32,
                    config_capabilities: [
                        capability::CONFIG_DEFAULT_PROTOCOL,
                        capability::CONFIG_IPV6_CIDR,
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        assert_eq!(
            available_config_capabilities(&store),
            [capability::CONFIG_DEFAULT_PROTOCOL]
        );
        let n = store.negotiated.as_mut().unwrap();
        n.host_mode = HostMode::Service;
        n.capabilities.push(capability::CONFIG_IPV6_CIDR.into());
        n.capabilities.push(capability::CONFIG_DISABLE_UPNP.into());
        assert!(available_config_capabilities(&store).contains(&capability::CONFIG_IPV6_CIDR));
        assert!(!available_config_capabilities(&store).contains(&capability::CONFIG_DISABLE_UPNP));
        store.default_core_version = "unknown".into();
        assert!(available_config_capabilities(&store).is_empty());
        store.default_core_version = "test-profile".into();
        store.link = HostLink::Idle;
        assert!(available_config_capabilities(&store).is_empty());
    }
    #[test]
    fn batch_b_requires_minor_2_and_both_proofs_and_portal_requires_privileged_host() {
        let mut store = StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            default_core_version: "batch-b".into(),
            negotiated: Some(Negotiated {
                major: 1,
                minor: 1,
                role: Role::Control,
                host_mode: HostMode::Service,
                host_phase: HostPhase::Serving,
                host_build: "fake".into(),
                stream_id: "fake".into(),
                capabilities: [
                    capability::INSTANCES,
                    capability::CONFIG_ACL,
                    capability::CONFIG_VPN_PORTAL,
                    capability::CONFIG_DNS,
                ]
                .map(str::to_owned)
                .to_vec(),
            }),
            cores: LoadState::Loaded(ListCoresResponse {
                default_version: "batch-b".into(),
                cores: vec![CoreEntry {
                    version: "batch-b".into(),
                    support: CoreSupport::Profiled as i32,
                    config_capabilities: [capability::CONFIG_ACL, capability::CONFIG_VPN_PORTAL]
                        .map(str::to_owned)
                        .to_vec(),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        assert!(available_config_capabilities(&store).is_empty());
        store.negotiated.as_mut().unwrap().minor = 2;
        assert_eq!(
            available_config_capabilities(&store),
            [capability::CONFIG_ACL, capability::CONFIG_VPN_PORTAL]
        );
        store.negotiated.as_mut().unwrap().host_mode = HostMode::User;
        assert_eq!(
            available_config_capabilities(&store),
            [capability::CONFIG_ACL]
        );
        store
            .negotiated
            .as_mut()
            .unwrap()
            .capabilities
            .retain(|cap| cap != capability::CONFIG_ACL);
        assert!(available_config_capabilities(&store).is_empty());
        assert!(understands_config_capability(capability::CONFIG_DNS));
    }
}
