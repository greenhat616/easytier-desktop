//! Public desktop contract (`etd.v1`); never exposes kernel or transport types.
//!
//! The Protobuf files under `proto/` are the source of truth. This crate holds
//! the generated messages, version constants, capability names, the method to
//! role table read from the `(etd.v1.required_role)` method option, and a few
//! Rust-side identifier types. It depends on `prost` only.
pub mod v1 {
    #![allow(clippy::doc_lazy_continuation, clippy::large_enum_variant)]
    include!(concat!(env!("OUT_DIR"), "/etd.v1.rs"));
}
mod model;
mod roles;

pub use model::*;
pub use roles::{MethodRole, method_roles, required_role};
pub use v1::{
    AllowEntry, CandidateDecision, Desired, DesiredInstance, ErrorCode, ErrorDetail, Event,
    EventCursor, Hello, HostMode, HostPhase, HostSnapshot, InstanceState, InstanceStatus, LogLine,
    NetworkSpec, OsPrincipal, QueryKind, QueryResponse, Receipt, ReclaimReport, Role, Welcome,
};

/// Contract major version; must match exactly between client and host.
pub const VERSION_MAJOR: u32 = 1;
/// Contract minor version; minor versions only add.
pub const VERSION_MINOR: u32 = 2;
/// gRPC metadata key every call carries, value `"<major>.<minor>"`.
pub const VERSION_METADATA_KEY: &str = "etd-contract-version";
/// Fully qualified gRPC service name.
pub const SERVICE_NAME: &str = "etd.v1.HostService";
/// Field number of the `(etd.v1.required_role)` method option.
pub const REQUIRED_ROLE_OPTION: u32 = 50000;
/// Encoded `FileDescriptorSet` of every contract file.
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/host_descriptor.bin"));

/// The value of [`VERSION_METADATA_KEY`] for this build.
pub fn version_metadata_value() -> String {
    format!("{VERSION_MAJOR}.{VERSION_MINOR}")
}

/// Parses a [`VERSION_METADATA_KEY`] value into `(major, minor)`.
pub fn parse_version_metadata(value: &str) -> Option<(u32, u32)> {
    let (major, minor) = value.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Capability names a host may list in `Welcome.capabilities`. Clients switch
/// features on these names, never on version numbers. New names may appear in
/// later minor versions; unknown names must be ignored.
pub mod capability {
    /// Snapshot, Subscribe, Apply, SetDesired, RemoveInstance, GetReceipt.
    pub const INSTANCES: &str = "instances";
    /// Query with `QUERY_KIND_NODES`.
    pub const QUERY_NODES: &str = "query.nodes";
    /// Query with `QUERY_KIND_ROUTES`.
    pub const QUERY_ROUTES: &str = "query.routes";
    /// Query with `QUERY_KIND_TRAFFIC`.
    pub const QUERY_TRAFFIC: &str = "query.traffic";
    /// StreamLogs.
    pub const LOGS: &str = "logs";
    /// GetReclaimReport and RetryReclaim.
    pub const RECLAIM: &str = "reclaim";
    /// ResolveCandidates.
    pub const RECLAIM_CANDIDATES: &str = "reclaim.candidates";
    /// ReleaseLease (session-form hosts).
    pub const LEASE: &str = "lease";
    /// GetAllowList and SetAllowList.
    pub const ADMIN_ALLOW_LIST: &str = "admin.allow_list";
    /// ListCores and SelectCore.
    pub const ADMIN_CORES: &str = "admin.cores";
    /// PurgeAllData.
    pub const ADMIN_PURGE: &str = "admin.purge";
    /// TUN instances are possible (privileged host forms).
    pub const TUN: &str = "tun";
    /// Secure mode with a supported key source.
    pub const CONFIG_SECURE_MODE: &str = "config.secure_mode";
    /// Join with a credential instead of a network secret.
    pub const CONFIG_CREDENTIAL: &str = "config.credential";
    pub const CONFIG_DHCP_IPV4_CIDR: &str = "config.dhcp_ipv4_cidr";
    pub const CONFIG_IPV6_CIDR: &str = "config.ipv6_cidr";
    pub const CONFIG_MAPPED_LISTENERS: &str = "config.mapped_listeners";
    pub const CONFIG_DEFAULT_PROTOCOL: &str = "config.default_protocol";
    /// IPv4, IPv6 and TCP STUN lists.
    pub const CONFIG_STUN_SERVERS: &str = "config.stun_servers";
    pub const CONFIG_P2P_POLICY: &str = "config.p2p_policy";
    pub const CONFIG_HOLE_PUNCHING_CONTROLS: &str = "config.hole_punching_controls";
    pub const CONFIG_DISABLE_UPNP: &str = "config.disable_upnp";
    pub const CONFIG_DISABLE_RELAY_DATA: &str = "config.disable_relay_data";
    pub const CONFIG_PREFER_PEER_RELAY: &str = "config.prefer_peer_relay";
    pub const CONFIG_RELAY_NETWORK_WHITELIST: &str = "config.relay_network_whitelist";
    /// All four KCP/QUIC relay flags and the foreign relay rate limit.
    pub const CONFIG_FOREIGN_RELAY_CONTROLS: &str = "config.foreign_relay_controls";
    pub const CONFIG_INSTANCE_RECV_BPS_LIMIT: &str = "config.instance_recv_bps_limit";
    pub const CONFIG_MULTI_THREAD_COUNT: &str = "config.multi_thread_count";
    pub const CONFIG_ENCRYPTION_ALGORITHM: &str = "config.encryption_algorithm";
    pub const CONFIG_DISABLE_KCP_INPUT: &str = "config.disable_kcp_input";
    pub const CONFIG_DISABLE_QUIC_INPUT: &str = "config.disable_quic_input";
    pub const CONFIG_UDP_FEC: &str = "config.udp_fec";
    pub const CONFIG_PROXY_NETWORK_MAPPING: &str = "config.proxy_network_mapping";
    pub const CONFIG_MANUAL_ROUTES: &str = "config.manual_routes";
    pub const CONFIG_PORT_WHITELIST: &str = "config.port_whitelist";
    pub const CONFIG_MANAGED_CREDENTIALS: &str = "config.managed_credentials";
    // Structured ACL, portal and DNS configuration.
    pub const CONFIG_ACL: &str = "config.acl";
    pub const CONFIG_VPN_PORTAL: &str = "config.vpn_portal";
    pub const CONFIG_DNS: &str = "config.dns";
    pub const PORTAL_CLAIM_CLIENT: &str = "portal.claim_client";
    pub const PORTAL_REGENERATE_KEY: &str = "portal.regenerate_key";
    // Role-scoped network diagnostics.
    pub const QUERY_LOCAL_NODE: &str = "query.local_node";
    pub const QUERY_CONNECTIONS: &str = "query.connections";
    pub const QUERY_PROXY_SESSIONS: &str = "query.proxy_sessions";
    pub const QUERY_ACL_HITS: &str = "query.acl_hits";
    pub const QUERY_PORTAL_DEVICES: &str = "query.portal_devices";
    // Validation, runtime changes and realization status.
    pub const RUNTIME_VALIDATE: &str = "runtime.validate";
    pub const RUNTIME_APPLY: &str = "runtime.apply";
    pub const RUNTIME_STATUS: &str = "runtime.status";
    pub const RUNTIME_ACL: &str = "runtime.acl";
    pub const RUNTIME_PORT_FORWARDS: &str = "runtime.port_forwards";
    pub const RUNTIME_PORTAL_DEVICES: &str = "runtime.portal_devices";
    pub const RUNTIME_HOSTNAME: &str = "runtime.hostname";
    pub const CONFIG_CONSOLE_LOG_LEVEL: &str = "config.console_log_level";
    // Typed TOML import/export and the kernel timeline.
    pub const TOML_IMPORT: &str = "toml.import";
    pub const TOML_COMMIT: &str = "toml.commit";
    pub const TOML_EXPORT: &str = "toml.export";
    pub const EVENTS_KERNEL: &str = "events.kernel";
}
