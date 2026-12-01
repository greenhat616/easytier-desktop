//! Rust-side identifiers and the negotiated session summary. Wire messages
//! live in [`crate::v1`].
use crate::{HostMode, HostPhase, Role, Welcome};
use std::fmt;

/// Ledger revision of the desired state; increases with every committed
/// mutation.
pub type Revision = u64;

/// Client-generated instance identifier (a UUID string on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceId(pub String);

/// Client-generated request identifier; reused verbatim when retrying.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(pub String);

macro_rules! string_id {
    ($name:ident) => {
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }
        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
    };
}
string_id!(InstanceId);
string_id!(RequestId);

/// Outcome of the handshake as seen by a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    pub major: u32,
    pub minor: u32,
    pub capabilities: Vec<String>,
    pub role: Role,
    pub host_mode: HostMode,
    pub host_phase: HostPhase,
    pub host_build: String,
    pub stream_id: String,
}

impl Negotiated {
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities
            .iter()
            .any(|capability| capability == name)
    }
}

impl From<Welcome> for Negotiated {
    fn from(welcome: Welcome) -> Self {
        Self {
            major: welcome.major,
            minor: welcome.minor,
            role: welcome.role(),
            host_mode: welcome.host_mode(),
            host_phase: welcome.phase(),
            capabilities: welcome.capabilities,
            host_build: welcome.host_build,
            stream_id: welcome.stream_id,
        }
    }
}

/// Active configuration rows, including explicit presence of an empty wrapper
/// or optional default. The table is independent of any kernel implementation.
pub fn configured_capabilities(spec: &crate::NetworkSpec) -> Vec<&'static str> {
    use crate::{
        capability,
        v1::{NetworkFlags, secure_mode},
    };
    let empty_flags = NetworkFlags::default();
    let flags = spec.flags.as_ref().unwrap_or(&empty_flags);
    let rows = [
        (capability::CONFIG_ACL, spec.acl.is_some()),
        (capability::CONFIG_VPN_PORTAL, spec.vpn_portal.is_some()),
        (capability::CONFIG_DNS, spec.dns.is_some()),
        (
            capability::CONFIG_CONSOLE_LOG_LEVEL,
            spec.console_log_level.is_some(),
        ),
        (capability::CONFIG_SECURE_MODE, spec.secure_mode.is_some()),
        (
            capability::CONFIG_CREDENTIAL,
            matches!(
                spec.secure_mode
                    .as_ref()
                    .and_then(|mode| mode.key_source.as_ref()),
                Some(secure_mode::KeySource::Credential(_))
            ),
        ),
        (
            capability::CONFIG_DHCP_IPV4_CIDR,
            spec.dhcp_ipv4_cidr.is_some(),
        ),
        (capability::CONFIG_IPV6_CIDR, spec.ipv6_cidr.is_some()),
        (
            capability::CONFIG_MAPPED_LISTENERS,
            !spec.mapped_listeners.is_empty(),
        ),
        (
            capability::CONFIG_DEFAULT_PROTOCOL,
            flags.default_protocol.is_some(),
        ),
        (
            capability::CONFIG_STUN_SERVERS,
            spec.stun_servers.is_some()
                || spec.stun_servers_v6.is_some()
                || spec.tcp_stun_servers.is_some(),
        ),
        (
            capability::CONFIG_P2P_POLICY,
            flags.p2p_only || flags.lazy_p2p || flags.need_p2p,
        ),
        (
            capability::CONFIG_HOLE_PUNCHING_CONTROLS,
            flags.disable_tcp_hole_punching || flags.disable_sym_hole_punching,
        ),
        (capability::CONFIG_DISABLE_UPNP, flags.disable_upnp),
        (
            capability::CONFIG_DISABLE_RELAY_DATA,
            flags.disable_relay_data,
        ),
        (
            capability::CONFIG_PREFER_PEER_RELAY,
            flags.prefer_peer_relay,
        ),
        (
            capability::CONFIG_RELAY_NETWORK_WHITELIST,
            spec.relay_network_whitelist.is_some(),
        ),
        (
            capability::CONFIG_FOREIGN_RELAY_CONTROLS,
            flags.disable_relay_kcp
                || flags.disable_relay_quic
                || flags.enable_relay_foreign_network_kcp
                || flags.enable_relay_foreign_network_quic
                || flags.foreign_relay_bps_limit.is_some(),
        ),
        (
            capability::CONFIG_INSTANCE_RECV_BPS_LIMIT,
            flags.instance_recv_bps_limit.is_some(),
        ),
        (
            capability::CONFIG_MULTI_THREAD_COUNT,
            flags.multi_thread_count.is_some(),
        ),
        (
            capability::CONFIG_ENCRYPTION_ALGORITHM,
            flags.encryption_algorithm.is_some(),
        ),
        (
            capability::CONFIG_DISABLE_KCP_INPUT,
            flags.disable_kcp_input,
        ),
        (
            capability::CONFIG_DISABLE_QUIC_INPUT,
            flags.disable_quic_input,
        ),
        (
            capability::CONFIG_UDP_FEC,
            flags.enable_udp_fec || flags.enable_udp_fec_kcp || flags.enable_udp_fec_quic,
        ),
        (
            capability::CONFIG_PROXY_NETWORK_MAPPING,
            spec.proxy_networks.is_some(),
        ),
        (
            capability::CONFIG_MANUAL_ROUTES,
            spec.manual_routes.is_some(),
        ),
        (
            capability::CONFIG_PORT_WHITELIST,
            !spec.tcp_whitelist.is_empty() || !spec.udp_whitelist.is_empty(),
        ),
        (
            capability::CONFIG_MANAGED_CREDENTIALS,
            spec.managed_credentials.is_some(),
        ),
    ];
    rows.into_iter()
        .filter_map(|(name, active)| active.then_some(name))
        .collect()
}

/// Write-only material in extended configuration rows. The legacy network secret
/// is handled separately to preserve its deployed keep/clear semantics.
pub fn configuration_secrets(spec: &crate::NetworkSpec) -> Vec<&str> {
    use crate::v1::secure_mode::KeySource;
    let mut result = Vec::new();
    match spec
        .secure_mode
        .as_ref()
        .and_then(|mode| mode.key_source.as_ref())
    {
        Some(KeySource::OwnKeys(keys)) => {
            result.extend(keys.private_key.as_deref());
            result.extend(keys.public_key.as_deref());
        }
        Some(KeySource::Credential(join)) => result.extend(join.secret.as_deref()),
        None => {}
    }
    if let Some(list) = &spec.managed_credentials {
        result.extend(
            list.values
                .iter()
                .filter_map(|entry| entry.credential_secret.as_deref()),
        );
    }
    if let Some(acl) = &spec.acl {
        result.extend(
            acl.declares
                .iter()
                .filter_map(|group| group.secret.as_deref()),
        );
    }
    result
}

/// Strip write-only values and URI userinfo before publishing or retaining a client-side spec.
/// Preserve existing presence hints when the sender has already redacted it.
pub fn redact_config_secrets(spec: &mut crate::NetworkSpec) {
    use crate::v1::secure_mode::KeySource;
    match spec
        .secure_mode
        .as_mut()
        .and_then(|mode| mode.key_source.as_mut())
    {
        Some(KeySource::OwnKeys(keys)) => {
            if let Some(private) = keys.private_key.take() {
                keys.private_key_set = !private.is_empty();
                keys.public_key_set |= keys.private_key_set;
            }
            if let Some(public) = keys.public_key.take() {
                keys.public_key_set |= !public.is_empty();
            }
        }
        Some(KeySource::Credential(join)) => {
            if let Some(secret) = join.secret.take() {
                join.secret_set = !secret.is_empty();
            }
        }
        None => {}
    }
    if let Some(list) = &mut spec.managed_credentials {
        for entry in &mut list.values {
            if let Some(secret) = entry.credential_secret.take() {
                entry.secret_set = !secret.is_empty();
            }
        }
    }
    if let Some(acl) = &mut spec.acl {
        for group in &mut acl.declares {
            if let Some(secret) = group.secret.take() {
                group.secret_set = !secret.is_empty();
            }
        }
    }
    for uri in spec
        .peers
        .iter_mut()
        .chain(&mut spec.listeners)
        .chain(&mut spec.mapped_listeners)
    {
        *uri = without_uri_userinfo(uri);
    }
}

/// Removes userinfo from a URI's authority. Invalid credential-bearing
/// text with no usable scheme/host is discarded rather than reinterpreted
/// as a different endpoint on a subsequent redaction pass.
pub fn without_uri_userinfo(uri: &str) -> String {
    let malformed = || {
        if uri.contains('@') {
            String::new()
        } else {
            uri.to_owned()
        }
    };
    let Some((scheme, rest)) = uri.split_once("://") else {
        return malformed();
    };
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return malformed();
    }
    // Malformed special-scheme URLs can be normalized by their eventual
    // parser (for example, extra leading slashes). Do not keep credentials.
    let rest = rest.trim_start_matches(['/', '\\']);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if let Some((_, host)) = authority.rsplit_once('@') {
        if host.trim_matches('\\').is_empty() {
            return String::new();
        }
        format!("{scheme}://{host}{tail}")
    } else {
        uri.to_owned()
    }
}

/// These configurations can produce unrecognized secret representations in
/// diagnostics. Consumers must not publish opaque kernel/host text for them.
pub fn has_sensitive_config(spec: &crate::NetworkSpec) -> bool {
    spec.secure_mode.is_some()
        || spec.vpn_portal.is_some()
        || spec
            .acl
            .as_ref()
            .is_some_and(|acl| !acl.declares.is_empty())
        || spec
            .managed_credentials
            .as_ref()
            .is_some_and(|list| !list.values.is_empty())
        || spec
            .peers
            .iter()
            .chain(&spec.listeners)
            .chain(&spec.mapped_listeners)
            .any(|uri| without_uri_userinfo(uri) != *uri)
}

/// Clear output-only markers; they never supply values or affect launch plans.
pub fn clear_secret_hints(spec: &mut crate::NetworkSpec) {
    use crate::v1::secure_mode::KeySource;
    spec.network_secret_set = false;
    if let Some(acl) = &mut spec.acl {
        for group in &mut acl.declares {
            group.secret_set = false;
        }
    }
    match spec
        .secure_mode
        .as_mut()
        .and_then(|mode| mode.key_source.as_mut())
    {
        Some(KeySource::OwnKeys(keys)) => {
            keys.private_key_set = false;
            keys.public_key_set = false;
        }
        Some(KeySource::Credential(join)) => join.secret_set = false,
        None => {}
    }
    if let Some(list) = &mut spec.managed_credentials {
        for entry in &mut list.values {
            entry.secret_set = false;
        }
    }
}

// Avoid printing any caller-supplied field (including URI userinfo or a key
// accidentally copied into another field). This also protects enclosing messages.
macro_rules! secret_debug {
    ($($ty:ident),+ $(,)?) => {$ (
        impl fmt::Debug for crate::v1::$ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )+};
}
secret_debug!(
    NetworkSpec,
    OwnKeys,
    CredentialJoin,
    ManagedCredential,
    AclDeclaration,
    ClaimPortalClientResponse,
    ImportTomlRequest,
    ExportTomlResponse,
    TomlPatch
);

// prost's skip_debug for NetworkSpec also removes Debug from its oneof.
impl fmt::Debug for crate::v1::network_spec::Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4Cidr(_) => f.write_str("Ipv4Cidr(..)"),
            Self::Dhcp(value) => f.debug_tuple("Dhcp").field(value).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NetworkSpec,
        v1::{ManagedCredential, ManagedCredentials, OwnKeys, SecureMode, secure_mode::KeySource},
    };

    #[test]
    fn secure_values_are_absent_from_debug_and_redacted_messages() {
        let value = format!("synthetic-value-{}", 42);
        let mut spec = NetworkSpec {
            network_secret: Some(value.clone()),
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys {
                    private_key: Some(value.clone()),
                    public_key: Some(value.clone()),
                    ..Default::default()
                })),
            }),
            managed_credentials: Some(ManagedCredentials {
                values: vec![ManagedCredential {
                    credential_id: "example".into(),
                    credential_secret: Some(value.clone()),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        for debug in [
            format!("{spec:?}"),
            format!("{:?}", spec.secure_mode),
            format!("{:?}", spec.managed_credentials),
        ] {
            assert!(!debug.contains(&value));
        }
        redact_config_secrets(&mut spec);
        assert!(configuration_secrets(&spec).is_empty());
        let Some(KeySource::OwnKeys(keys)) = spec.secure_mode.as_ref().unwrap().key_source.as_ref()
        else {
            panic!("mode lost")
        };
        assert!(keys.private_key_set && keys.public_key_set);
        assert!(spec.managed_credentials.as_ref().unwrap().values[0].secret_set);
        let once = spec.clone();
        redact_config_secrets(&mut spec);
        assert_eq!(spec, once);
        clear_secret_hints(&mut spec);
        assert!(!spec.managed_credentials.as_ref().unwrap().values[0].secret_set);
    }

    #[test]
    fn acl_and_portal_material_is_private_and_empty_rows_require_capabilities() {
        let marker = format!("fixture-{}", 42);
        let declaration = crate::v1::AclDeclaration {
            secret: Some(marker.clone()),
            ..Default::default()
        };
        let claim = crate::v1::ClaimPortalClientResponse {
            client_config_utf8: marker.as_bytes().to_vec(),
            ..Default::default()
        };
        assert_eq!(format!("{claim:?}"), "ClaimPortalClientResponse { .. }");
        assert!(!format!("{declaration:?}").contains(&marker));
        let mut spec = NetworkSpec {
            acl: Some(crate::v1::AclPolicy {
                declares: vec![declaration],
                ..Default::default()
            }),
            vpn_portal: Some(crate::v1::PortalSpec::default()),
            dns: Some(crate::v1::DnsSpec::default()),
            ..Default::default()
        };
        assert_eq!(
            configured_capabilities(&spec),
            ["config.acl", "config.vpn_portal", "config.dns"]
        );
        assert_eq!(configuration_secrets(&spec), [marker.as_str()]);
        redact_config_secrets(&mut spec);
        assert!(configuration_secrets(&spec).is_empty());
        assert!(spec.acl.as_ref().unwrap().declares[0].secret_set);
        clear_secret_hints(&mut spec);
        assert!(!spec.acl.as_ref().unwrap().declares[0].secret_set);
    }

    #[test]
    fn outward_spec_drops_uri_credentials_without_changing_the_endpoint() {
        let mut spec = NetworkSpec {
            peers: vec!["https://synthetic%40name:synthetic%2Fvalue@example.invalid/path".into()],
            listeners: vec!["tcp://dummy@127.0.0.1:11010".into()],
            mapped_listeners: vec!["udp://dummy@127.0.0.1:11010".into()],
            ..Default::default()
        };
        redact_config_secrets(&mut spec);
        assert_eq!(spec.peers, ["https://example.invalid/path"]);
        assert_eq!(spec.listeners, ["tcp://127.0.0.1:11010"]);
        assert_eq!(spec.mapped_listeners, ["udp://127.0.0.1:11010"]);
    }

    #[test]
    fn uri_redaction_does_not_reinterpret_malformed_endpoints() {
        for input in [
            "/@/name@host",
            "https://@/name@host",
            "unknown@https://name@host",
            "https://user@host/path@name",
        ] {
            let once = without_uri_userinfo(input);
            assert_eq!(without_uri_userinfo(&once), once);
        }
        assert_eq!(
            without_uri_userinfo("https://user@host/path@name"),
            "https://host/path@name"
        );
    }
}
