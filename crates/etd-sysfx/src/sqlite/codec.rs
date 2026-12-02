//! Versioned on-disk representations. Kept separate from the frozen public
//! interfaces and protobuf messages; exhaustive conversions catch model drift.
// The two representations have the same field names. Converting nested lists
// is the only difference. Destructure exhaustively in both directions so
// adding a wire field cannot silently drop it from the private ledger.
macro_rules! convert_fields {
    ($from:path => $to:path, [$($field:ident),*], [$($list:ident),*]) => {
        impl From<$from> for $to {
            fn from(value: $from) -> Self {
                let $from { $($field,)* $($list,)* } = value;
                Self { $($field,)* $($list: $list.into_iter().map(Into::into).collect(),)* }
            }
        }
    };
}

macro_rules! convert_record {
    ($wire:ident, $stored:ident, $fields:tt, $lists:tt) => {
        convert_fields!(v1::$wire => $stored, $fields, $lists);
        convert_fields!($stored => v1::$wire, $fields, $lists);
    };
}

mod acl;
mod dns;
mod portal;
use self::acl::StoredAcl;
use super::state::GenerationEntry;
use crate::*;
use etd_contract::{
    AllowEntry, CandidateDecision, Desired, DesiredInstance, InstanceId, NetworkSpec, OsPrincipal,
    Receipt, RequestId, v1,
};
use portal::StoredPortal;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spec {
    display_name: String,
    network_name: String,
    network_secret: Option<String>,
    network_secret_set: bool,
    hostname: String,
    peers: Vec<String>,
    listeners: Vec<String>,
    no_listener: bool,
    proxy_cidrs: Vec<String>,
    exit_nodes: Vec<String>,
    enable_exit_node: bool,
    mtu: u32,
    no_tun: bool,
    socks5_port: u32,
    port_forwards: Vec<Forward>,
    magic_dns: bool,
    public_ipv6_provider: bool,
    flags: Option<Flags>,
    ipv4: Option<Ipv4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secure_mode: Option<SecureMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dhcp_ipv4_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipv6_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mapped_listeners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stun_servers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stun_servers_v6: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_stun_servers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_network_whitelist: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy_networks: Option<Vec<ProxyNetwork>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manual_routes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tcp_whitelist: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    udp_whitelist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_credentials: Option<Vec<ManagedCredential>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acl: Option<StoredAcl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_portal: Option<StoredPortal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns: Option<dns::StoredDns>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_console_level"
    )]
    console_log_level: Option<i32>,
}
pub(super) fn valid_console_level(value: i32) -> bool {
    matches!(etd_contract::v1::KernelLogLevel::try_from(value), Ok(level) if level != etd_contract::v1::KernelLogLevel::Unspecified)
}
fn decode_console_level<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    let value = Option::<i32>::deserialize(d)?;
    if value.is_some_and(|v| !valid_console_level(v)) {
        return Err(serde::de::Error::custom("invalid stored console log level"));
    }
    Ok(value)
}
impl From<NetworkSpec> for Spec {
    fn from(value: NetworkSpec) -> Self {
        let NetworkSpec {
            display_name,
            network_name,
            network_secret,
            network_secret_set,
            hostname,
            peers,
            listeners,
            no_listener,
            proxy_cidrs,
            exit_nodes,
            enable_exit_node,
            mtu,
            no_tun,
            socks5_port,
            port_forwards,
            magic_dns,
            public_ipv6_provider,
            flags,
            ipv4,
            secure_mode,
            dhcp_ipv4_cidr,
            ipv6_cidr,
            mapped_listeners,
            stun_servers,
            stun_servers_v6,
            tcp_stun_servers,
            relay_network_whitelist,
            proxy_networks,
            manual_routes,
            tcp_whitelist,
            udp_whitelist,
            managed_credentials,
            acl,
            vpn_portal,
            dns,
            console_log_level,
        } = value;
        Self {
            display_name,
            network_name,
            network_secret,
            network_secret_set,
            hostname,
            peers,
            listeners,
            no_listener,
            proxy_cidrs,
            exit_nodes,
            enable_exit_node,
            mtu,
            no_tun,
            socks5_port,
            port_forwards: port_forwards.into_iter().map(Into::into).collect(),
            magic_dns,
            public_ipv6_provider,
            flags: flags.map(Into::into),
            ipv4: ipv4.map(Into::into),
            secure_mode: secure_mode.map(Into::into),
            acl: acl.map(Into::into),
            vpn_portal: vpn_portal.map(Into::into),
            dns: dns.map(Into::into),
            console_log_level,
            dhcp_ipv4_cidr,
            ipv6_cidr,
            mapped_listeners,
            stun_servers: stun_servers.map(|v1::StringList { values }| values),
            stun_servers_v6: stun_servers_v6.map(|v1::StringList { values }| values),
            tcp_stun_servers: tcp_stun_servers.map(|v1::StringList { values }| values),
            relay_network_whitelist: relay_network_whitelist
                .map(|v1::StringList { values }| values),
            proxy_networks: proxy_networks
                .map(|v1::ProxyNetworks { values }| values.into_iter().map(Into::into).collect()),
            manual_routes: manual_routes.map(|v1::StringList { values }| values),
            tcp_whitelist,
            udp_whitelist,
            managed_credentials: managed_credentials.map(|v1::ManagedCredentials { values }| {
                values.into_iter().map(Into::into).collect()
            }),
        }
    }
}
impl From<Spec> for NetworkSpec {
    fn from(value: Spec) -> Self {
        let Spec {
            display_name,
            network_name,
            network_secret,
            network_secret_set,
            hostname,
            peers,
            listeners,
            no_listener,
            proxy_cidrs,
            exit_nodes,
            enable_exit_node,
            mtu,
            no_tun,
            socks5_port,
            port_forwards,
            magic_dns,
            public_ipv6_provider,
            flags,
            ipv4,
            secure_mode,
            dhcp_ipv4_cidr,
            ipv6_cidr,
            mapped_listeners,
            stun_servers,
            stun_servers_v6,
            tcp_stun_servers,
            relay_network_whitelist,
            proxy_networks,
            manual_routes,
            tcp_whitelist,
            udp_whitelist,
            managed_credentials,
            acl,
            vpn_portal,
            dns,
            console_log_level,
        } = value;
        Self {
            display_name,
            network_name,
            network_secret,
            network_secret_set,
            hostname,
            peers,
            listeners,
            no_listener,
            proxy_cidrs,
            exit_nodes,
            enable_exit_node,
            mtu,
            no_tun,
            socks5_port,
            port_forwards: port_forwards.into_iter().map(Into::into).collect(),
            magic_dns,
            public_ipv6_provider,
            flags: flags.map(Into::into),
            ipv4: ipv4.map(Into::into),
            secure_mode: secure_mode.map(Into::into),
            dhcp_ipv4_cidr,
            ipv6_cidr,
            mapped_listeners,
            stun_servers: stun_servers.map(|values| v1::StringList { values }),
            stun_servers_v6: stun_servers_v6.map(|values| v1::StringList { values }),
            tcp_stun_servers: tcp_stun_servers.map(|values| v1::StringList { values }),
            relay_network_whitelist: relay_network_whitelist
                .map(|values| v1::StringList { values }),
            proxy_networks: proxy_networks.map(|values| v1::ProxyNetworks {
                values: values.into_iter().map(Into::into).collect(),
            }),
            manual_routes: manual_routes.map(|values| v1::StringList { values }),
            tcp_whitelist,
            udp_whitelist,
            acl: acl.map(Into::into),
            vpn_portal: vpn_portal.map(Into::into),
            dns: dns.map(Into::into),
            console_log_level,
            managed_credentials: managed_credentials.map(|values| v1::ManagedCredentials {
                values: values.into_iter().map(Into::into).collect(),
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Flags {
    latency_first: bool,
    disable_encryption: bool,
    enable_kcp_proxy: bool,
    enable_quic_proxy: bool,
    disable_p2p: bool,
    disable_udp_hole_punching: bool,
    relay_all_peer_rpc: bool,
    multi_thread: Option<bool>,
    private_mode: bool,
    disable_ipv6: bool,
    use_smoltcp: bool,
    bind_device: Option<bool>,
    compression: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    p2p_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    lazy_p2p: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    need_p2p: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_tcp_hole_punching: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_sym_hole_punching: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_upnp: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_relay_data: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    prefer_peer_relay: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_relay_kcp: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_relay_quic: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    enable_relay_foreign_network_kcp: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    enable_relay_foreign_network_quic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    foreign_relay_bps_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_recv_bps_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    multi_thread_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_kcp_input: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_quic_input: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    enable_udp_fec: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    enable_udp_fec_kcp: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    enable_udp_fec_quic: bool,
}
impl From<v1::NetworkFlags> for Flags {
    fn from(value: v1::NetworkFlags) -> Self {
        let v1::NetworkFlags {
            latency_first,
            disable_encryption,
            enable_kcp_proxy,
            enable_quic_proxy,
            disable_p2p,
            disable_udp_hole_punching,
            relay_all_peer_rpc,
            multi_thread,
            private_mode,
            disable_ipv6,
            use_smoltcp,
            bind_device,
            compression,
            default_protocol,
            p2p_only,
            lazy_p2p,
            need_p2p,
            disable_tcp_hole_punching,
            disable_sym_hole_punching,
            disable_upnp,
            disable_relay_data,
            prefer_peer_relay,
            disable_relay_kcp,
            disable_relay_quic,
            enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic,
            foreign_relay_bps_limit,
            instance_recv_bps_limit,
            multi_thread_count,
            encryption_algorithm,
            disable_kcp_input,
            disable_quic_input,
            enable_udp_fec,
            enable_udp_fec_kcp,
            enable_udp_fec_quic,
        } = value;
        Self {
            latency_first,
            disable_encryption,
            enable_kcp_proxy,
            enable_quic_proxy,
            disable_p2p,
            disable_udp_hole_punching,
            relay_all_peer_rpc,
            multi_thread,
            private_mode,
            disable_ipv6,
            use_smoltcp,
            bind_device,
            compression,
            default_protocol,
            p2p_only,
            lazy_p2p,
            need_p2p,
            disable_tcp_hole_punching,
            disable_sym_hole_punching,
            disable_upnp,
            disable_relay_data,
            prefer_peer_relay,
            disable_relay_kcp,
            disable_relay_quic,
            enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic,
            foreign_relay_bps_limit,
            instance_recv_bps_limit,
            multi_thread_count,
            encryption_algorithm,
            disable_kcp_input,
            disable_quic_input,
            enable_udp_fec,
            enable_udp_fec_kcp,
            enable_udp_fec_quic,
        }
    }
}
impl From<Flags> for v1::NetworkFlags {
    fn from(value: Flags) -> Self {
        let Flags {
            latency_first,
            disable_encryption,
            enable_kcp_proxy,
            enable_quic_proxy,
            disable_p2p,
            disable_udp_hole_punching,
            relay_all_peer_rpc,
            multi_thread,
            private_mode,
            disable_ipv6,
            use_smoltcp,
            bind_device,
            compression,
            default_protocol,
            p2p_only,
            lazy_p2p,
            need_p2p,
            disable_tcp_hole_punching,
            disable_sym_hole_punching,
            disable_upnp,
            disable_relay_data,
            prefer_peer_relay,
            disable_relay_kcp,
            disable_relay_quic,
            enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic,
            foreign_relay_bps_limit,
            instance_recv_bps_limit,
            multi_thread_count,
            encryption_algorithm,
            disable_kcp_input,
            disable_quic_input,
            enable_udp_fec,
            enable_udp_fec_kcp,
            enable_udp_fec_quic,
        } = value;
        Self {
            latency_first,
            disable_encryption,
            enable_kcp_proxy,
            enable_quic_proxy,
            disable_p2p,
            disable_udp_hole_punching,
            relay_all_peer_rpc,
            multi_thread,
            private_mode,
            disable_ipv6,
            use_smoltcp,
            bind_device,
            compression,
            default_protocol,
            p2p_only,
            lazy_p2p,
            need_p2p,
            disable_tcp_hole_punching,
            disable_sym_hole_punching,
            disable_upnp,
            disable_relay_data,
            prefer_peer_relay,
            disable_relay_kcp,
            disable_relay_quic,
            enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic,
            foreign_relay_bps_limit,
            instance_recv_bps_limit,
            multi_thread_count,
            encryption_algorithm,
            disable_kcp_input,
            disable_quic_input,
            enable_udp_fec,
            enable_udp_fec_kcp,
            enable_udp_fec_quic,
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecureMode {
    key_source: Option<SecureKeySource>,
}

#[derive(Serialize, Deserialize)]
enum SecureKeySource {
    OwnKeys(OwnKeys),
    Credential(CredentialJoin),
}

impl From<v1::SecureMode> for SecureMode {
    fn from(value: v1::SecureMode) -> Self {
        let v1::SecureMode { key_source } = value;
        Self {
            key_source: key_source.map(|source| match source {
                v1::secure_mode::KeySource::OwnKeys(keys) => SecureKeySource::OwnKeys(keys.into()),
                v1::secure_mode::KeySource::Credential(join) => {
                    SecureKeySource::Credential(join.into())
                }
            }),
        }
    }
}

impl From<SecureMode> for v1::SecureMode {
    fn from(value: SecureMode) -> Self {
        let SecureMode { key_source } = value;
        Self {
            key_source: key_source.map(|source| match source {
                SecureKeySource::OwnKeys(keys) => v1::secure_mode::KeySource::OwnKeys(keys.into()),
                SecureKeySource::Credential(join) => {
                    v1::secure_mode::KeySource::Credential(join.into())
                }
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnKeys {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    private_key_set: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    public_key_set: bool,
}
impl From<v1::OwnKeys> for OwnKeys {
    fn from(value: v1::OwnKeys) -> Self {
        let v1::OwnKeys {
            private_key,
            public_key,
            private_key_set,
            public_key_set,
        } = value;
        Self {
            private_key,
            public_key,
            private_key_set,
            public_key_set,
        }
    }
}
impl From<OwnKeys> for v1::OwnKeys {
    fn from(value: OwnKeys) -> Self {
        let OwnKeys {
            private_key,
            public_key,
            private_key_set,
            public_key_set,
        } = value;
        Self {
            private_key,
            public_key,
            private_key_set,
            public_key_set,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialJoin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    secret_set: bool,
}
impl From<v1::CredentialJoin> for CredentialJoin {
    fn from(value: v1::CredentialJoin) -> Self {
        let v1::CredentialJoin { secret, secret_set } = value;
        Self { secret, secret_set }
    }
}
impl From<CredentialJoin> for v1::CredentialJoin {
    fn from(value: CredentialJoin) -> Self {
        let CredentialJoin { secret, secret_set } = value;
        Self { secret, secret_set }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyNetwork {
    cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mapped_cidr: Option<String>,
}
impl From<v1::ProxyNetwork> for ProxyNetwork {
    fn from(value: v1::ProxyNetwork) -> Self {
        let v1::ProxyNetwork { cidr, mapped_cidr } = value;
        Self { cidr, mapped_cidr }
    }
}
impl From<ProxyNetwork> for v1::ProxyNetwork {
    fn from(value: ProxyNetwork) -> Self {
        let ProxyNetwork { cidr, mapped_cidr } = value;
        Self { cidr, mapped_cidr }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedCredential {
    credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    groups: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    allow_relay: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_proxy_cidrs: Vec<String>,
    expiry_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reusable: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    secret_set: bool,
}
impl From<v1::ManagedCredential> for ManagedCredential {
    fn from(value: v1::ManagedCredential) -> Self {
        let v1::ManagedCredential {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
            secret_set,
        } = value;
        Self {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
            secret_set,
        }
    }
}
impl From<ManagedCredential> for v1::ManagedCredential {
    fn from(value: ManagedCredential) -> Self {
        let ManagedCredential {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
            secret_set,
        } = value;
        Self {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
            secret_set,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Forward {
    protocol: i32,
    bind: String,
    destination: String,
}
impl From<v1::PortForward> for Forward {
    fn from(value: v1::PortForward) -> Self {
        let v1::PortForward {
            protocol,
            bind,
            destination,
        } = value;
        Self {
            protocol,
            bind,
            destination,
        }
    }
}
impl From<Forward> for v1::PortForward {
    fn from(value: Forward) -> Self {
        let Forward {
            protocol,
            bind,
            destination,
        } = value;
        Self {
            protocol,
            bind,
            destination,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Instance {
    pub(super) instance_id: String,
    spec: Option<Spec>,
    pub(super) desired: i32,
}
impl From<DesiredInstance> for Instance {
    fn from(value: DesiredInstance) -> Self {
        let DesiredInstance {
            instance_id,
            spec,
            desired,
        } = value;
        Self {
            instance_id,
            spec: spec.map(Into::into),
            desired,
        }
    }
}
impl From<Instance> for DesiredInstance {
    fn from(value: Instance) -> Self {
        let Instance {
            instance_id,
            spec,
            desired,
        } = value;
        Self {
            instance_id,
            spec: spec.map(Into::into),
            desired,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredReceipt {
    request_id: String,
    revision: u64,
    ticket: String,
    accepted_unix_ms: i64,
}
impl From<Receipt> for StoredReceipt {
    fn from(value: Receipt) -> Self {
        let Receipt {
            request_id,
            revision,
            ticket,
            accepted_unix_ms,
        } = value;
        Self {
            request_id,
            revision,
            ticket,
            accepted_unix_ms,
        }
    }
}
impl From<StoredReceipt> for Receipt {
    fn from(value: StoredReceipt) -> Self {
        let StoredReceipt {
            request_id,
            revision,
            ticket,
            accepted_unix_ms,
        } = value;
        Self {
            request_id,
            revision,
            ticket,
            accepted_unix_ms,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    candidate_id: String,
    action: i32,
}
impl From<CandidateDecision> for Decision {
    fn from(value: CandidateDecision) -> Self {
        let CandidateDecision {
            candidate_id,
            action,
        } = value;
        Self {
            candidate_id,
            action,
        }
    }
}
impl From<Decision> for CandidateDecision {
    fn from(value: Decision) -> Self {
        let Decision {
            candidate_id,
            action,
        } = value;
        Self {
            candidate_id,
            action,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Principal {
    id: Option<PrincipalId>,
}
impl From<OsPrincipal> for Principal {
    fn from(value: OsPrincipal) -> Self {
        let OsPrincipal { id } = value;
        Self {
            id: id.map(Into::into),
        }
    }
}
impl From<Principal> for OsPrincipal {
    fn from(value: Principal) -> Self {
        let Principal { id } = value;
        Self {
            id: id.map(Into::into),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Allow {
    principal: Option<Principal>,
    role: i32,
    display_name: String,
}
impl From<AllowEntry> for Allow {
    fn from(value: AllowEntry) -> Self {
        let AllowEntry {
            principal,
            role,
            display_name,
        } = value;
        Self {
            principal: principal.map(Into::into),
            role,
            display_name,
        }
    }
}
impl From<Allow> for AllowEntry {
    fn from(value: Allow) -> Self {
        let Allow {
            principal,
            role,
            display_name,
        } = value;
        Self {
            principal: principal.map(Into::into),
            role,
            display_name,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    allow_list: Vec<Allow>,
    selected_core: Option<String>,
}
impl From<HostSettings> for Settings {
    fn from(value: HostSettings) -> Self {
        let HostSettings {
            allow_list,
            selected_core,
        } = value;
        Self {
            allow_list: allow_list.into_iter().map(Into::into).collect(),
            selected_core,
        }
    }
}
impl From<Settings> for HostSettings {
    fn from(value: Settings) -> Self {
        let Settings {
            allow_list,
            selected_core,
        } = value;
        Self {
            allow_list: allow_list.into_iter().map(Into::into).collect(),
            selected_core,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Core {
    version: String,
    proto_revision: String,
    sha256: [u8; 32],
    binary: PathBuf,
    profile: Option<String>,
}
impl From<CoreRef> for Core {
    fn from(value: CoreRef) -> Self {
        let CoreRef {
            version,
            proto_revision,
            sha256,
            binary,
            profile,
        } = value;
        Self {
            version,
            proto_revision,
            sha256,
            binary,
            profile,
        }
    }
}
impl From<Core> for CoreRef {
    fn from(value: Core) -> Self {
        let Core {
            version,
            proto_revision,
            sha256,
            binary,
            profile,
        } = value;
        Self {
            version,
            proto_revision,
            sha256,
            binary,
            profile,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inputs {
    spec: Spec,
    spec_revision: u64,
    runtime_dir: PathBuf,
    interface_name: String,
    management: SocketAddr,
    privilege: StoredPrivilege,
    guard: Guard,
    core: Core,
}
impl From<LaunchInputs> for Inputs {
    fn from(value: LaunchInputs) -> Self {
        let LaunchInputs {
            spec,
            spec_revision,
            runtime_dir,
            interface_name,
            management,
            privilege,
            guard,
            core,
        } = value;
        Self {
            spec: spec.into(),
            spec_revision,
            runtime_dir,
            interface_name,
            management,
            privilege: privilege.into(),
            guard: guard.into(),
            core: core.into(),
        }
    }
}
impl From<Inputs> for LaunchInputs {
    fn from(value: Inputs) -> Self {
        let Inputs {
            spec,
            spec_revision,
            runtime_dir,
            interface_name,
            management,
            privilege,
            guard,
            core,
        } = value;
        Self {
            spec: spec.into(),
            spec_revision,
            runtime_dir,
            interface_name,
            management,
            privilege: privilege.into(),
            guard: guard.into(),
            core: core.into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Ipv4 {
    Ipv4Cidr(String),
    Dhcp(bool),
}
impl From<v1::network_spec::Ipv4> for Ipv4 {
    fn from(value: v1::network_spec::Ipv4) -> Self {
        match value {
            v1::network_spec::Ipv4::Ipv4Cidr(v) => Self::Ipv4Cidr(v),
            v1::network_spec::Ipv4::Dhcp(v) => Self::Dhcp(v),
        }
    }
}
impl From<Ipv4> for v1::network_spec::Ipv4 {
    fn from(value: Ipv4) -> Self {
        match value {
            Ipv4::Ipv4Cidr(v) => Self::Ipv4Cidr(v),
            Ipv4::Dhcp(v) => Self::Dhcp(v),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PrincipalId {
    WindowsUserSid(String),
    WindowsGroupSid(String),
    UnixUid(u32),
    UnixGid(u32),
}
impl From<v1::os_principal::Id> for PrincipalId {
    fn from(value: v1::os_principal::Id) -> Self {
        match value {
            v1::os_principal::Id::WindowsUserSid(v) => Self::WindowsUserSid(v),
            v1::os_principal::Id::WindowsGroupSid(v) => Self::WindowsGroupSid(v),
            v1::os_principal::Id::UnixUid(v) => Self::UnixUid(v),
            v1::os_principal::Id::UnixGid(v) => Self::UnixGid(v),
        }
    }
}
impl From<PrincipalId> for v1::os_principal::Id {
    fn from(value: PrincipalId) -> Self {
        match value {
            PrincipalId::WindowsUserSid(v) => Self::WindowsUserSid(v),
            PrincipalId::WindowsGroupSid(v) => Self::WindowsGroupSid(v),
            PrincipalId::UnixUid(v) => Self::UnixUid(v),
            PrincipalId::UnixGid(v) => Self::UnixGid(v),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredPrivilege {
    System,
    User,
}
impl From<Privilege> for StoredPrivilege {
    fn from(value: Privilege) -> Self {
        match value {
            Privilege::System => Self::System,
            Privilege::User => Self::User,
        }
    }
}
impl From<StoredPrivilege> for Privilege {
    fn from(value: StoredPrivilege) -> Self {
        match value {
            StoredPrivilege::System => Self::System,
            StoredPrivilege::User => Self::User,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Guard {
    Fence,
    DenyAll,
    Unguarded,
    LifecycleOnly,
}
impl From<ManagementGuard> for Guard {
    fn from(value: ManagementGuard) -> Self {
        match value {
            ManagementGuard::Fence => Self::Fence,
            ManagementGuard::DenyAll => Self::DenyAll,
            ManagementGuard::Unguarded => Self::Unguarded,
            ManagementGuard::LifecycleOnly => Self::LifecycleOnly,
        }
    }
}
impl From<Guard> for ManagementGuard {
    fn from(value: Guard) -> Self {
        match value {
            Guard::Fence => Self::Fence,
            Guard::DenyAll => Self::DenyAll,
            Guard::Unguarded => Self::Unguarded,
            Guard::LifecycleOnly => Self::LifecycleOnly,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Planned,
    Applied,
    Reclaiming,
    Reclaimed,
    Quarantined,
    Candidate,
    Conflict,
}
impl From<EffectState> for State {
    fn from(value: EffectState) -> Self {
        match value {
            EffectState::Planned => Self::Planned,
            EffectState::Applied => Self::Applied,
            EffectState::Reclaiming => Self::Reclaiming,
            EffectState::Reclaimed => Self::Reclaimed,
            EffectState::Quarantined => Self::Quarantined,
            EffectState::Candidate => Self::Candidate,
            EffectState::Conflict => Self::Conflict,
        }
    }
}
impl From<State> for EffectState {
    fn from(value: State) -> Self {
        match value {
            State::Planned => Self::Planned,
            State::Applied => Self::Applied,
            State::Reclaiming => Self::Reclaiming,
            State::Reclaimed => Self::Reclaimed,
            State::Quarantined => Self::Quarantined,
            State::Candidate => Self::Candidate,
            State::Conflict => Self::Conflict,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Scope {
    Instance { instance: String, epoch: Epoch },
    Product,
    CoreBinary { sha256: String },
}

impl From<EffectScope> for Scope {
    fn from(value: EffectScope) -> Self {
        match value {
            EffectScope::Instance { instance, epoch } => Self::Instance {
                instance: instance.0,
                epoch,
            },
            EffectScope::Product => Self::Product,
            EffectScope::CoreBinary { sha256 } => Self::CoreBinary { sha256 },
        }
    }
}
impl From<Scope> for EffectScope {
    fn from(value: Scope) -> Self {
        match value {
            Scope::Instance { instance, epoch } => Self::Instance {
                instance: instance.into(),
                epoch,
            },
            Scope::Product => Self::Product,
            Scope::CoreBinary { sha256 } => Self::CoreBinary { sha256 },
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredEffect {
    scope: Scope,
    kind: String,
    key: ObjectKey,
    undo: Undo,
    persistence: Persistence,
    state: State,
    boot: BootId,
    observation: Option<Observation>,
    failures: u32,
    last_error: Option<String>,
    recorded_at: jiff::Timestamp,
}
impl From<Effect> for StoredEffect {
    fn from(value: Effect) -> Self {
        let Effect {
            id: _,
            scope,
            kind,
            key,
            undo,
            persistence,
            state,
            boot,
            observation,
            failures,
            last_error,
            recorded_at,
        } = value;
        Self {
            scope: scope.into(),
            kind: kind.as_str().into(),
            key,
            undo,
            persistence,
            state: state.into(),
            boot,
            observation,
            failures,
            last_error,
            recorded_at,
        }
    }
}
impl StoredEffect {
    pub(super) fn into_effect(self, id: EffectId) -> Result<Effect, LedgerError> {
        let Self {
            scope,
            kind,
            key,
            undo,
            persistence,
            state,
            boot,
            observation,
            failures,
            last_error,
            recorded_at,
        } = self;
        let kind = kind
            .parse()
            .map_err(|_| LedgerError::Unreadable("unknown effect kind".into()))?;
        Ok(Effect {
            id,
            scope: scope.into(),
            kind,
            key,
            undo,
            persistence,
            state: state.into(),
            boot,
            observation,
            failures,
            last_error,
            recorded_at,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum StoredChange {
    PutInstance {
        instance: Box<Instance>,
        claims: Vec<String>,
    },
    SetDesired {
        instance: String,
        desired: i32,
    },
    RemoveInstance(String),
    RetryReclaim(String),
    RetryStart(String),
    ResolveCandidates(Vec<Decision>),
    SetAllowList(Vec<Allow>),
    SelectCore(Option<String>),
    PurgeAll,
}
impl From<Change> for StoredChange {
    fn from(value: Change) -> Self {
        match value {
            Change::PutInstance { instance, claims } => Self::PutInstance {
                instance: Box::new((*instance).into()),
                claims,
            },
            Change::SetDesired { instance, desired } => Self::SetDesired {
                instance: instance.0,
                desired: desired as i32,
            },
            Change::RemoveInstance(i) => Self::RemoveInstance(i.0),
            Change::RetryReclaim(i) => Self::RetryReclaim(i.0),
            Change::RetryStart(i) => Self::RetryStart(i.0),
            Change::ResolveCandidates(d) => {
                Self::ResolveCandidates(d.into_iter().map(Into::into).collect())
            }
            Change::SetAllowList(a) => Self::SetAllowList(a.into_iter().map(Into::into).collect()),
            Change::SelectCore(c) => Self::SelectCore(c),
            Change::PurgeAll => Self::PurgeAll,
        }
    }
}
impl TryFrom<StoredChange> for Change {
    type Error = LedgerError;
    fn try_from(value: StoredChange) -> Result<Self, Self::Error> {
        Ok(match value {
            StoredChange::PutInstance { instance, claims } => Self::PutInstance {
                instance: Box::new((*instance).into()),
                claims,
            },
            StoredChange::SetDesired { instance, desired } => Self::SetDesired {
                instance: instance.into(),
                desired: Desired::try_from(desired)
                    .map_err(|_| LedgerError::Unreadable("invalid desired state".into()))?,
            },
            StoredChange::RemoveInstance(i) => Self::RemoveInstance(i.into()),
            StoredChange::RetryReclaim(i) => Self::RetryReclaim(i.into()),
            StoredChange::RetryStart(i) => Self::RetryStart(i.into()),
            StoredChange::ResolveCandidates(d) => {
                Self::ResolveCandidates(d.into_iter().map(Into::into).collect())
            }
            StoredChange::SetAllowList(a) => {
                Self::SetAllowList(a.into_iter().map(Into::into).collect())
            }
            StoredChange::SelectCore(c) => Self::SelectCore(c),
            StoredChange::PurgeAll => Self::PurgeAll,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredRequest {
    caller: String,
    digest: [u8; 32],
    receipt: StoredReceipt,
    changes: Vec<StoredChange>,
    generations: Vec<(String, Epoch)>,
    done: bool,
}
impl StoredRequest {
    pub(super) fn from_pair(request: RequestRecord, ticket: Ticket) -> Self {
        Self {
            caller: request.caller,
            digest: request.digest.0,
            receipt: ticket.receipt.into(),
            changes: ticket.changes.into_iter().map(Into::into).collect(),
            generations: ticket
                .generations
                .into_iter()
                .map(|(i, e)| (i.0, e))
                .collect(),
            done: ticket.done,
        }
    }
    pub(super) fn into_pair(
        self,
        request_id: RequestId,
    ) -> Result<(RequestRecord, Ticket), LedgerError> {
        Ok((
            RequestRecord {
                request_id,
                caller: self.caller,
                digest: RequestDigest(self.digest),
            },
            Ticket {
                receipt: self.receipt.into(),
                changes: self
                    .changes
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<Result<_, _>>()?,
                generations: self
                    .generations
                    .into_iter()
                    .map(|(i, e)| (InstanceId(i), e))
                    .collect(),
                done: self.done,
            },
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredGenerationEntry {
    inputs: Inputs,
    claims: Vec<String>,
    shared: Vec<String>,
}
impl From<GenerationEntry> for StoredGenerationEntry {
    fn from(value: GenerationEntry) -> Self {
        Self {
            inputs: value.inputs.into(),
            claims: value.claims,
            shared: value.shared.into_iter().map(|id| id.0).collect(),
        }
    }
}
impl From<StoredGenerationEntry> for GenerationEntry {
    fn from(value: StoredGenerationEntry) -> Self {
        Self {
            inputs: value.inputs.into(),
            claims: value.claims,
            shared: value.shared.into_iter().map(EffectId).collect(),
        }
    }
}

#[cfg(test)]
mod optional_flag_format {
    use super::*;
    use serde_json::json;

    #[test]
    fn optional_flags_fixed_json_and_legacy_bool_decode() {
        let value = v1::NetworkFlags {
            multi_thread: None,
            bind_device: Some(false),
            ..Default::default()
        };
        let expected = json!({
            "latency_first": false, "disable_encryption": false,
            "enable_kcp_proxy": false, "enable_quic_proxy": false,
            "disable_p2p": false, "disable_udp_hole_punching": false,
            "relay_all_peer_rpc": false, "multi_thread": null,
            "private_mode": false, "disable_ipv6": false,
            "use_smoltcp": false, "bind_device": false, "compression": ""
        });
        assert_eq!(
            serde_json::to_value(Flags::from(value.clone())).unwrap(),
            expected
        );
        assert_eq!(
            v1::NetworkFlags::from(serde_json::from_value::<Flags>(expected.clone()).unwrap()),
            value
        );
        // Old fixed JSON wrote concrete bools. Preserve their exact behavior.
        let mut legacy = expected;
        legacy["multi_thread"] = json!(false);
        legacy["bind_device"] = json!(true);
        let decoded = v1::NetworkFlags::from(serde_json::from_value::<Flags>(legacy).unwrap());
        assert_eq!(decoded.multi_thread, Some(false));
        assert_eq!(decoded.bind_device, Some(true));
    }
}

#[cfg(test)]
mod extended_config_format {
    use super::*;
    // Exact 3516b37 persistence schemas. Older readers intentionally
    // reject any unknown field rather than dropping it during a rewrite.
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacySpec {
        display_name: String,
        network_name: String,
        network_secret: Option<String>,
        network_secret_set: bool,
        hostname: String,
        peers: Vec<String>,
        listeners: Vec<String>,
        no_listener: bool,
        proxy_cidrs: Vec<String>,
        exit_nodes: Vec<String>,
        enable_exit_node: bool,
        mtu: u32,
        no_tun: bool,
        socks5_port: u32,
        port_forwards: Vec<Forward>,
        magic_dns: bool,
        public_ipv6_provider: bool,
        flags: Option<LegacyFlags>,
        ipv4: Option<Ipv4>,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyFlags {
        latency_first: bool,
        disable_encryption: bool,
        enable_kcp_proxy: bool,
        enable_quic_proxy: bool,
        disable_p2p: bool,
        disable_udp_hole_punching: bool,
        relay_all_peer_rpc: bool,
        multi_thread: Option<bool>,
        private_mode: bool,
        disable_ipv6: bool,
        use_smoltcp: bool,
        bind_device: Option<bool>,
        compression: String,
    }

    #[test]
    fn inactive_fields_are_byte_identical_and_active_fields_refuse_legacy_decode() {
        let legacy = NetworkSpec {
            network_name: "legacy".into(),
            flags: Some(v1::NetworkFlags::default()),
            ..Default::default()
        };
        let bytes = serde_json::to_string(&Spec::from(legacy.clone())).unwrap();
        let old: LegacySpec = serde_json::from_str(&bytes).unwrap();
        assert_eq!(serde_json::to_string(&old).unwrap(), bytes);
        assert_eq!(
            NetworkSpec::from(serde_json::from_str::<Spec>(&bytes).unwrap()),
            legacy
        );

        let extended = NetworkSpec {
            flags: Some(v1::NetworkFlags {
                foreign_relay_bps_limit: Some(0),
                ..Default::default()
            }),
            ..legacy.clone()
        };
        let bytes = serde_json::to_string(&Spec::from(extended.clone())).unwrap();
        assert!(serde_json::from_str::<LegacySpec>(&bytes).is_err());
        assert_eq!(
            NetworkSpec::from(serde_json::from_str::<Spec>(&bytes).unwrap()),
            extended
        );
        let extended = NetworkSpec {
            manual_routes: Some(v1::StringList::default()),
            ..legacy
        };
        let bytes = serde_json::to_string(&Spec::from(extended.clone())).unwrap();
        assert!(serde_json::from_str::<LegacySpec>(&bytes).is_err());
        assert_eq!(
            NetworkSpec::from(serde_json::from_str::<Spec>(&bytes).unwrap()),
            extended
        );
    }

    #[test]
    fn all_extended_fields_round_trip_without_losing_presence() {
        let spec = NetworkSpec {
            network_name: "example".into(),
            secure_mode: Some(v1::SecureMode {
                key_source: Some(v1::secure_mode::KeySource::OwnKeys(v1::OwnKeys {
                    private_key: Some(String::new()),
                    public_key: Some(String::new()),
                    ..Default::default()
                })),
            }),
            dhcp_ipv4_cidr: Some("10.0.0.0/24".into()),
            ipv6_cidr: Some("fd00::2/64".into()),
            mapped_listeners: vec!["tcp://example.invalid:1".into()],
            stun_servers: Some(v1::StringList {
                values: vec!["example.invalid".into()],
            }),
            stun_servers_v6: Some(v1::StringList::default()),
            tcp_stun_servers: Some(v1::StringList::default()),
            relay_network_whitelist: Some(v1::StringList::default()),
            proxy_networks: Some(v1::ProxyNetworks {
                values: vec![v1::ProxyNetwork {
                    cidr: "10.1.0.0/16".into(),
                    mapped_cidr: Some("10.2.0.0/16".into()),
                }],
            }),
            manual_routes: Some(v1::StringList::default()),
            tcp_whitelist: vec!["80".into()],
            udp_whitelist: vec!["1000-1001".into()],
            managed_credentials: Some(v1::ManagedCredentials {
                values: vec![v1::ManagedCredential {
                    credential_id: "id".into(),
                    credential_secret: Some(String::new()),
                    groups: vec!["group".into()],
                    allow_relay: true,
                    allowed_proxy_cidrs: vec!["10.0.0.0/24".into()],
                    expiry_unix: 123,
                    reusable: Some(false),
                    secret_set: false,
                }],
            }),
            flags: Some(v1::NetworkFlags {
                default_protocol: Some("tcp".into()),
                p2p_only: true,
                lazy_p2p: true,
                need_p2p: true,
                disable_tcp_hole_punching: true,
                disable_sym_hole_punching: true,
                disable_upnp: true,
                disable_relay_data: true,
                prefer_peer_relay: true,
                disable_relay_kcp: true,
                disable_relay_quic: true,
                enable_relay_foreign_network_kcp: true,
                enable_relay_foreign_network_quic: true,
                foreign_relay_bps_limit: Some(0),
                instance_recv_bps_limit: Some(u64::MAX - 1),
                multi_thread_count: Some(2),
                encryption_algorithm: Some("aes-gcm".into()),
                disable_kcp_input: true,
                disable_quic_input: true,
                enable_udp_fec: true,
                enable_udp_fec_kcp: true,
                enable_udp_fec_quic: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let bytes = serde_json::to_string(&Spec::from(spec.clone())).unwrap();
        assert!(serde_json::from_str::<LegacySpec>(&bytes).is_err());
        assert_eq!(
            NetworkSpec::from(serde_json::from_str::<Spec>(&bytes).unwrap()),
            spec
        );
    }
}
