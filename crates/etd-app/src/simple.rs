//! Simple-mode projection, network preset and interoperable room invitations.
//! The host owns the complete configuration and its write-only secret.
pub mod diagnose;
pub mod public_nodes;
pub mod room;
pub mod tray_model;
pub mod vm;

use crate::{ApplyDraft, Secret, SecretFreeSpec, SecretInput};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use etd_contract::{
    Desired, InstanceId, NetworkSpec,
    v1::{NetworkFlags, network_spec::Ipv4},
};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use std::io::Write;

/// Default public relay for a newly created room.
pub const DEFAULT_SERVER: &str = "tcp://public.easytier.top:11010";

/// Exactly the editable fields of simple mode. Passwords are separate,
/// write-only inputs and are never populated from a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleView {
    pub room_name: String,
    pub hostname: String,
    pub servers: Vec<String>,
    pub latency_first: bool,
    pub disable_p2p: bool,
    pub private_mode: bool,
}

impl SimpleView {
    /// Read the visible fields without replacing blank or custom values.
    pub fn from_spec(spec: &NetworkSpec) -> Self {
        Self {
            room_name: spec.network_name.clone(),
            hostname: spec.hostname.clone(),
            servers: spec.peers.clone(),
            latency_first: spec.flags.as_ref().is_some_and(|f| f.latency_first),
            disable_p2p: spec.flags.as_ref().is_some_and(|f| f.disable_p2p),
            private_mode: spec.flags.as_ref().is_some_and(|f| f.private_mode),
        }
    }

    /// New-room form with the caller-provided computer name and default relay.
    pub fn new_room(room_name: String, hostname: String) -> Self {
        Self {
            room_name,
            hostname,
            servers: vec![DEFAULT_SERVER.into()],
            latency_first: false,
            disable_p2p: false,
            private_mode: false,
        }
    }

    /// Merge into the latest full, redacted host snapshot spec. Only visible
    /// fields change; an empty password means keep the host's secret. The
    /// snapshot has presence hints, not write-only key material or credentials.
    /// Use `apply_draft` when sending an edit to the host.
    pub fn merge(
        &self,
        existing: &NetworkSpec,
        password: Option<Secret>,
    ) -> (NetworkSpec, SecretInput) {
        let mut spec = existing.clone();
        if spec.network_name != self.room_name {
            spec.network_name.clone_from(&self.room_name);
            spec.display_name.clone_from(&self.room_name);
        }
        spec.hostname.clone_from(&self.hostname);
        spec.peers.clone_from(&self.servers);
        spec.network_secret = None;
        etd_contract::redact_config_secrets(&mut spec);
        if spec.flags.is_some() || self.latency_first || self.disable_p2p || self.private_mode {
            let flags = spec.flags.get_or_insert_with(NetworkFlags::default);
            flags.latency_first = self.latency_first;
            flags.disable_p2p = self.disable_p2p;
            flags.private_mode = self.private_mode;
        }
        let secret = match password {
            Some(value) if !value.expose().is_empty() => SecretInput::Set(value),
            _ => SecretInput::Keep,
        };
        (spec, secret)
    }

    /// New configuration only: apply the online preset, then the user's fields.
    /// Existing instances must use `merge`, not this method.
    pub fn create_spec(&self, password: Option<Secret>) -> (NetworkSpec, SecretInput) {
        let (spec, secret) = self.merge(&online_preset(), password);
        // An empty new room has no secret to keep. Spell that explicitly so
        // a fresh room can never accidentally inherit a prior room's key.
        (
            spec,
            if secret == SecretInput::Keep {
                SecretInput::Clear
            } else {
                secret
            },
        )
    }

    /// Build an edit from the latest full snapshot. Only this constructor
    /// declares the extended rows it actually carried through; a legacy
    /// editor or incomplete source must not claim them.
    pub fn apply_draft(
        &self,
        instance_id: InstanceId,
        existing: &NetworkSpec,
        password: Option<Secret>,
        desired: Desired,
    ) -> ApplyDraft {
        let (spec, secret) = self.merge(existing, password);
        let extended_secrets = crate::ExtendedSecretInputs {
            acl: spec
                .acl
                .as_ref()
                .map(|policy| {
                    policy
                        .declares
                        .iter()
                        .map(|group| (group.name.clone(), crate::AclSecretInput::Keep))
                        .collect()
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        ApplyDraft {
            instance_id,
            spec: SecretFreeSpec::from_preserved_spec(spec),
            secret,
            extended_secrets,
            desired,
        }
    }
}

/// Gaming defaults for a new instance, limited to contract v1's options.
pub fn online_preset() -> NetworkSpec {
    NetworkSpec {
        ipv4: Some(Ipv4::Dhcp(true)),
        peers: vec![DEFAULT_SERVER.into()],
        listeners: vec!["tcp://0.0.0.0:11010".into(), "udp://0.0.0.0:11010".into()],
        flags: Some(NetworkFlags {
            enable_kcp_proxy: true,
            compression: "none".into(),
            relay_all_peer_rpc: true,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Generate a fresh room name without depending on system locale or time.
pub fn generate_room_name() -> String {
    let random = uuid::Uuid::new_v4().simple().to_string();
    // Use sixteen random hex digits, avoiding the UUID version and variant.
    format!(
        "room-{}-{}-{}-{}",
        &random[..4],
        &random[4..8],
        &random[8..12],
        &random[28..32]
    )
}

/// Room invitation data only. The password is masked in Debug and has no
/// serialization implementation; callers may show it in the password field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomShare {
    pub room_name: String,
    pub password: Secret,
    pub servers: Vec<String>,
}

impl RoomShare {
    /// Explicit password access for the import form, never for logging or storage.
    pub fn password_text(&self) -> &str {
        self.password.expose()
    }
}

/// Share input failure; errors never embed the supplied code, URL or password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    #[error("invalid room invitation")]
    Invalid,
    #[error("room invitation exceeds size limit")]
    TooLarge,
}

// A decoded invitation is small; cap both the pasted input and expanded data.
const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_INPUT: usize = MAX_PAYLOAD * 4;
const MAX_ROOM_NAME_CHARS: usize = 256;
const SHARE_URL: &str = "https://easytier.cn/comp_cfg";
/// The app's own URL scheme, which the installers register so that a web
/// page can open the join form: `easytierpp://join?cfg=<payload>`, where the
/// payload is the official link's `cfg`.
const APP_URL_SCHEME: &str = "easytierpp";

// The adapter supports these IP and peer-discovery schemes (plan/spec.rs).
// The upstream connectors may use scheme-specific default ports. Invitations
// additionally forbid userinfo and require a syntactically valid authority.
const PEER_SCHEMES: &[&str] = &[
    "tcp", "udp", "wg", "quic", "ws", "wss", "faketcp", "http", "https", "txt", "srv",
];

fn has_control_or_bidi(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fn validate_room_name(name: &str) -> Result<(), ShareError> {
    if name.trim().is_empty()
        || name.chars().count() > MAX_ROOM_NAME_CHARS
        || has_control_or_bidi(name)
    {
        return Err(ShareError::Invalid);
    }
    Ok(())
}

fn validate_servers(servers: &[String]) -> Result<(), ShareError> {
    for uri in servers {
        let (_, rest) = uri.split_once("://").ok_or(ShareError::Invalid)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || uri.contains('\\')
            || uri.chars().any(char::is_whitespace)
            || has_control_or_bidi(uri)
        {
            return Err(ShareError::Invalid);
        }
        let url = url::Url::parse(uri).map_err(|_| ShareError::Invalid)?;
        if !PEER_SCHEMES.contains(&url.scheme())
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(ShareError::Invalid);
        }
        // Validate the host even for non-special URL schemes, whose opaque
        // host parser otherwise accepts characters illegal in a DNS/IP host.
        let host = url.host_str().ok_or(ShareError::Invalid)?;
        url::Host::parse(host).map_err(|_| ShareError::Invalid)?;
    }
    Ok(())
}

// Upstream EasyTier c97f36b: api_manage.proto's NetworkConfig field IDs,
// encoded by easytier-ohrs/.../config/services/share_link_service.rs.
#[derive(Serialize, Deserialize)]
struct OfficialRoom {
    #[serde(rename = "6", alias = "network_name")]
    room: String,
    #[serde(rename = "7", alias = "network_secret", default)]
    password: String,
    // Server selection metadata: Manual (1) makes the official kernel use
    // peer_urls rather than its default PublicServer (0) mode.
    #[serde(rename = "8", alias = "networking_method", default)]
    networking_method: Option<i32>,
    #[serde(rename = "10", alias = "peer_urls", default)]
    servers: Vec<String>,
    #[serde(rename = "9", alias = "public_server_url", default, skip_serializing)]
    public_server: Option<String>,
    #[serde(rename = "68", alias = "peers", default, skip_serializing)]
    peers: Vec<OfficialPeer>,
}

#[derive(Deserialize)]
struct OfficialPeer {
    uri: String,
}

/// Encode the official comp_cfg format: zlib-compressed field-ID JSON,
/// unpadded URL-safe Base64. The link is sensitive (contains the password).
/// The caller supplies the password in memory. After a restart or reconnect
/// without it, ask the user to re-enter it; never read one from preferences or
/// the host (whose snapshots do not return secrets).
pub fn encode_share_link(share: &RoomShare) -> Result<String, ShareError> {
    validate_room_name(&share.room_name)?;
    validate_servers(&share.servers)?;
    let payload = serde_json::to_vec(&OfficialRoom {
        room: share.room_name.clone(),
        password: share.password.expose().into(),
        networking_method: Some(1),
        servers: share.servers.clone(),
        public_server: None,
        peers: Vec::new(),
    })
    .map_err(|_| ShareError::Invalid)?;
    if payload.len() > MAX_PAYLOAD {
        return Err(ShareError::TooLarge);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&payload)
        .map_err(|_| ShareError::Invalid)?;
    let compressed = encoder.finish().map_err(|_| ShareError::Invalid)?;
    Ok(format!(
        "{SHARE_URL}?cfg={}",
        URL_SAFE_NO_PAD.encode(compressed)
    ))
}

/// Import an official HTTPS comp_cfg link, its `easytierpp://join` form, or an
/// EasytierGame share code. Only room identity and servers are imported, never
/// local/professional settings.
pub fn decode_share(input: &str) -> Result<RoomShare, ShareError> {
    let input = input.trim();
    if input.len() > MAX_INPUT {
        return Err(ShareError::TooLarge);
    }
    let share = if input.contains("://") {
        decode_official(input)?
    } else {
        decode_game(input)?
    };
    validate_room_name(&share.room_name)?;
    validate_servers(&share.servers)?;
    Ok(share)
}

fn decode_official(input: &str) -> Result<RoomShare, ShareError> {
    let url = url::Url::parse(input).map_err(|_| ShareError::Invalid)?;
    let official = url.scheme() == "https"
        && url.host_str() == Some("easytier.cn")
        && url.path() == "/comp_cfg";
    // A browser may add a slash after the host.
    let ours = url.scheme() == APP_URL_SCHEME
        && url.host_str() == Some("join")
        && matches!(url.path(), "" | "/");
    if !(official || ours)
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ShareError::Invalid);
    }
    let mut pairs = url.query_pairs().filter(|(key, _)| key == "cfg");
    let (_, payload) = pairs.next().ok_or(ShareError::Invalid)?;
    if pairs.next().is_some() {
        return Err(ShareError::Invalid);
    }
    let compressed = URL_SAFE_NO_PAD
        .decode(payload.as_bytes())
        .map_err(|_| ShareError::Invalid)?;
    let mut decoded = vec![0; MAX_PAYLOAD + 1];
    let mut decoder = Decompress::new(true);
    let status = decoder
        .decompress(&compressed, &mut decoded, FlushDecompress::Finish)
        .map_err(|_| ShareError::Invalid)?;
    if decoder.total_out() > MAX_PAYLOAD as u64 {
        return Err(ShareError::TooLarge);
    }
    if status != Status::StreamEnd || decoder.total_in() != compressed.len() as u64 {
        return Err(ShareError::Invalid);
    }
    decoded.truncate(decoder.total_out() as usize);
    let room: OfficialRoom = serde_json::from_slice(&decoded).map_err(|_| ShareError::Invalid)?;
    // Match EasyTier c97f36b easytier-core/src/config/api_input.rs: structured
    // peers take precedence; public-server mode and standalone are distinct.
    let peers: Vec<_> = room.peers.into_iter().map(|p| p.uri).collect();
    let servers = match room.networking_method {
        Some(2) => Vec::new(),
        Some(0) => {
            if peers.is_empty() {
                vec![room.public_server.ok_or(ShareError::Invalid)?]
            } else {
                peers
            }
        }
        Some(1) => {
            if peers.is_empty() {
                room.servers
            } else {
                peers
            }
        }
        None => {
            if !peers.is_empty() {
                peers
            } else if let Some(server) = room.public_server.filter(|s| !s.is_empty()) {
                vec![server]
            } else {
                room.servers
            }
        }
        _ => return Err(ShareError::Invalid),
    };
    Ok(RoomShare {
        room_name: room.room,
        password: Secret::new(room.password),
        servers,
    })
}

// EasytierGame bc66a13 pages/index.vue: btoa(encodeURIComponent(JSON.stringify
// ({config: {...}}))). Protocol and serverUrl are combined as a Cartesian
// product (utils/index.ts mixedArray) when starting its kernel.
#[derive(Deserialize)]
struct GameDocument {
    config: GameConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GameConfig {
    network_name: String,
    #[serde(default)]
    network_password: String,
    protocol: Vec<String>,
    server_url: GameServers,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum GameServers {
    List(Vec<String>),
    Legacy(String),
}

fn decode_game(input: &str) -> Result<RoomShare, ShareError> {
    let encoded = STANDARD.decode(input).map_err(|_| ShareError::Invalid)?;
    // JS decodeURIComponent is strict, unlike form decoding (which replaces
    // invalid UTF-8 and interprets '+' as space). Never corrupt a password.
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.into_iter();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut hex = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or(ShareError::Invalid)
            };
            decoded.push((hex()? * 16 + hex()?) as u8);
        } else {
            decoded.push(byte);
        }
    }
    if decoded.len() > MAX_PAYLOAD {
        return Err(ShareError::TooLarge);
    }
    let GameDocument { config } =
        serde_json::from_slice(&decoded).map_err(|_| ShareError::Invalid)?;
    let addresses = match config.server_url {
        GameServers::List(values) => values,
        GameServers::Legacy(value) => value.split(',').map(str::trim).map(str::to_owned).collect(),
    };
    if addresses.iter().any(|address| address.trim().is_empty()) {
        return Err(ShareError::Invalid);
    }
    let mut servers = Vec::new();
    let mut total = 0;
    for protocol in &config.protocol {
        for address in &addresses {
            let uri = format!("{protocol}://{}", address.replace('\\', "/"));
            total += uri.len();
            if total > MAX_PAYLOAD {
                return Err(ShareError::TooLarge);
            }
            servers.push(uri);
        }
    }
    Ok(RoomShare {
        room_name: config.network_name,
        password: Secret::new(config.network_password),
        servers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StateStore, reducer::apply_snapshot};
    use etd_contract::v1::{
        CredentialJoin, InstanceView, ManagedCredential, ManagedCredentials, OwnKeys, PortForward,
        ProxyNetwork, ProxyNetworks, SecureMode, StringList, secure_mode::KeySource,
    };
    use etd_contract::{DesiredInstance, HostSnapshot};
    use flate2::read::ZlibDecoder;
    use proptest::prelude::*;

    fn strings() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(any::<String>(), 0..4)
    }

    fn string_list() -> impl Strategy<Value = Option<StringList>> {
        prop::option::of(strings().prop_map(|values| StringList { values }))
    }

    // Generate full snapshot metadata, never plaintext write-only material.
    fn secure_mode() -> impl Strategy<Value = Option<SecureMode>> {
        let keys = any::<(bool, bool)>().prop_map(|(private_key_set, public_key_set)| {
            KeySource::OwnKeys(OwnKeys {
                private_key: None,
                public_key: None,
                private_key_set,
                public_key_set,
            })
        });
        let credential = any::<bool>().prop_map(|secret_set| {
            KeySource::Credential(CredentialJoin {
                secret: None,
                secret_set,
            })
        });
        prop::option::of(
            prop::option::of(prop_oneof![keys, credential])
                .prop_map(|key_source| SecureMode { key_source }),
        )
    }

    fn managed_credentials() -> impl Strategy<Value = Option<ManagedCredentials>> {
        let credential = (
            any::<String>(),
            strings(),
            any::<bool>(),
            strings(),
            any::<i64>(),
            any::<Option<bool>>(),
            any::<bool>(),
        )
            .prop_map(
                |(
                    credential_id,
                    groups,
                    allow_relay,
                    allowed_proxy_cidrs,
                    expiry_unix,
                    reusable,
                    secret_set,
                )| {
                    ManagedCredential {
                        credential_id,
                        credential_secret: None,
                        groups,
                        allow_relay,
                        allowed_proxy_cidrs,
                        expiry_unix,
                        reusable,
                        secret_set,
                    }
                },
            );
        prop::option::of(
            prop::collection::vec(credential, 0..4)
                .prop_map(|values| ManagedCredentials { values }),
        )
    }

    fn proxy_networks() -> impl Strategy<Value = Option<ProxyNetworks>> {
        let network = (any::<String>(), any::<Option<String>>())
            .prop_map(|(cidr, mapped_cidr)| ProxyNetwork { cidr, mapped_cidr });
        prop::option::of(
            prop::collection::vec(network, 0..4).prop_map(|values| ProxyNetworks { values }),
        )
    }

    fn flags() -> impl Strategy<Value = NetworkFlags> {
        (
            (
                any::<[bool; 10]>(),
                any::<Option<bool>>(),
                any::<Option<bool>>(),
                any::<String>(),
            ),
            (
                any::<[bool; 17]>(),
                any::<Option<String>>(),
                any::<Option<u64>>(),
                any::<Option<u64>>(),
                any::<Option<u32>>(),
                any::<Option<String>>(),
            ),
        )
            .prop_map(
                |(
                    (b, multi_thread, bind_device, compression),
                    (
                        v11,
                        default_protocol,
                        foreign_relay_bps_limit,
                        instance_recv_bps_limit,
                        multi_thread_count,
                        encryption_algorithm,
                    ),
                )| NetworkFlags {
                    latency_first: b[0],
                    disable_encryption: b[1],
                    enable_kcp_proxy: b[2],
                    enable_quic_proxy: b[3],
                    disable_p2p: b[4],
                    disable_udp_hole_punching: b[5],
                    relay_all_peer_rpc: b[6],
                    multi_thread,
                    private_mode: b[7],
                    disable_ipv6: b[8],
                    use_smoltcp: b[9],
                    bind_device,
                    compression,
                    default_protocol,
                    p2p_only: v11[0],
                    lazy_p2p: v11[1],
                    need_p2p: v11[2],
                    disable_tcp_hole_punching: v11[3],
                    disable_sym_hole_punching: v11[4],
                    disable_upnp: v11[5],
                    disable_relay_data: v11[6],
                    prefer_peer_relay: v11[7],
                    disable_relay_kcp: v11[8],
                    disable_relay_quic: v11[9],
                    enable_relay_foreign_network_kcp: v11[10],
                    enable_relay_foreign_network_quic: v11[11],
                    foreign_relay_bps_limit,
                    instance_recv_bps_limit,
                    multi_thread_count,
                    encryption_algorithm,
                    disable_kcp_input: v11[12],
                    disable_quic_input: v11[13],
                    enable_udp_fec: v11[14],
                    enable_udp_fec_kcp: v11[15],
                    enable_udp_fec_quic: v11[16],
                },
            )
    }

    fn spec() -> impl Strategy<Value = NetworkSpec> {
        (
            (
                any::<String>(),
                any::<String>(),
                any::<String>(),
                any::<[bool; 6]>(),
            ),
            (
                prop::option::of(prop_oneof![
                    any::<bool>().prop_map(Ipv4::Dhcp),
                    any::<String>().prop_map(Ipv4::Ipv4Cidr)
                ]),
                strings(),
                strings(),
                strings(),
                strings(),
            ),
            (
                any::<u32>(),
                any::<u32>(),
                prop::collection::vec((any::<i32>(), any::<String>(), any::<String>()), 0..4),
                prop::option::of(flags()),
            ),
            (
                secure_mode(),
                any::<Option<String>>(),
                any::<Option<String>>(),
                strings(),
                string_list(),
                string_list(),
                string_list(),
            ),
            (
                string_list(),
                proxy_networks(),
                string_list(),
                strings(),
                strings(),
                managed_credentials(),
            ),
        )
            .prop_map(
                |(
                    (display_name, network_name, hostname, b),
                    (ipv4, peers, listeners, proxy_cidrs, exit_nodes),
                    (mtu, socks5_port, forwards, flags),
                    (
                        secure_mode,
                        dhcp_ipv4_cidr,
                        ipv6_cidr,
                        mapped_listeners,
                        stun_servers,
                        stun_servers_v6,
                        tcp_stun_servers,
                    ),
                    (
                        relay_network_whitelist,
                        proxy_networks,
                        manual_routes,
                        tcp_whitelist,
                        udp_whitelist,
                        managed_credentials,
                    ),
                )| NetworkSpec {
                    display_name,
                    network_name,
                    hostname,
                    network_secret: None,
                    network_secret_set: b[0],
                    ipv4,
                    peers,
                    listeners,
                    no_listener: b[1],
                    proxy_cidrs,
                    exit_nodes,
                    enable_exit_node: b[2],
                    mtu,
                    no_tun: b[3],
                    socks5_port,
                    port_forwards: forwards
                        .into_iter()
                        .map(|(protocol, bind, destination)| PortForward {
                            protocol,
                            bind,
                            destination,
                        })
                        .collect(),
                    magic_dns: b[4],
                    public_ipv6_provider: b[5],
                    flags,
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
                    acl: None,
                    vpn_portal: None,
                    dns: None,
                    console_log_level: None,
                },
            )
    }

    proptest! {
        #[test]
        fn merging_keeps_every_hidden_field(old in spec(), edits in spec()) {
            let mut old = old;
            let mut edits = edits;
            etd_contract::redact_config_secrets(&mut old);
            etd_contract::redact_config_secrets(&mut edits);
            let id = InstanceId("existing".into());
            let mut store = StateStore::default();
            apply_snapshot(&mut store, HostSnapshot {
                instances: vec![InstanceView {
                    desired: Some(DesiredInstance {
                        instance_id: id.0.clone(),
                        spec: Some(old.clone()),
                        desired: Desired::Running as i32,
                    }),
                    status: None,
                }],
                ..Default::default()
            });
            let snapshot_spec = store.instances[&id].desired.as_ref().unwrap().spec.as_ref().unwrap();
            prop_assert_eq!(snapshot_spec, &old);
            let view = SimpleView::from_spec(&edits);
            let (merged, secret) = view.merge(snapshot_spec, None);
            prop_assert_eq!(&secret, &SecretInput::Keep);
            prop_assert_eq!(&SimpleView::from_spec(&merged), &view);
            let expected_display_name = if old.network_name == edits.network_name {
                &old.display_name
            } else {
                &edits.network_name
            };
            prop_assert_eq!(&merged.display_name, expected_display_name);
            if old.flags.is_none() && !view.latency_first && !view.disable_p2p && !view.private_mode {
                prop_assert!(merged.flags.is_none());
            }

            // The real edit constructor strips output-only hints, but
            // otherwise must retain the full merged message.
            let draft = view.apply_draft(id, snapshot_spec, None, Desired::Running);
            let mut expected = merged.clone();
            etd_contract::clear_secret_hints(&mut expected);
            prop_assert_eq!(draft.spec.get(), &expected);

            // Restore only displayed fields. The entire remaining message must
            // compare equal, including flags' optional values and presence.
            let mut restored = merged;
            restored.display_name.clone_from(&old.display_name);
            restored.network_name.clone_from(&old.network_name);
            restored.hostname.clone_from(&old.hostname);
            restored.peers.clone_from(&old.peers);
            let original_flags = old.flags.clone().unwrap_or_default();
            if let Some(flags) = &mut restored.flags {
                flags.latency_first = original_flags.latency_first;
                flags.disable_p2p = original_flags.disable_p2p;
                flags.private_mode = original_flags.private_mode;
                if old.flags.is_none() {
                    prop_assert_eq!(&*flags, &NetworkFlags::default());
                    restored.flags = None;
                }
            }
            prop_assert_eq!(restored, old);
        }
    }

    #[test]
    fn preset_and_password_are_only_applied_as_intended() {
        let view = SimpleView::new_room(generate_room_name(), "computer".into());
        assert_ne!(view.room_name, generate_room_name());
        let (spec, input) = view.create_spec(Some(Secret::new("")));
        assert_eq!(input, SecretInput::Clear);
        assert_eq!(spec.ipv4, Some(Ipv4::Dhcp(true)));
        assert_eq!(spec.peers, [DEFAULT_SERVER]);
        assert_eq!(
            spec.listeners,
            ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
        );
        let flags = spec.flags.as_ref().unwrap();
        assert!(flags.enable_kcp_proxy && flags.relay_all_peer_rpc);
        assert_eq!(flags.compression, "none");
        let password = Secret::new(uuid::Uuid::new_v4().to_string());
        let (spec, input) = view.merge(&spec, Some(password.clone()));
        assert_eq!(input, SecretInput::Set(password));
        assert!(spec.network_secret.is_none());
    }

    #[test]
    fn custom_display_name_survives_until_the_room_is_renamed() {
        let old = NetworkSpec {
            network_name: "room".into(),
            display_name: "my custom label".into(),
            ..Default::default()
        };
        let mut view = SimpleView::from_spec(&old);
        view.hostname = "computer".into();
        let (merged, _) = view.merge(&old, None);
        assert_eq!(merged.display_name, old.display_name);
        view.room_name = "new room".into();
        let (renamed, _) = view.merge(&old, None);
        assert_eq!(renamed.display_name, view.room_name);
        assert_eq!(renamed.network_name, view.room_name);
        let (created, _) = view.create_spec(None);
        assert_eq!(created.display_name, view.room_name);
        assert_eq!(created.network_name, view.room_name);
    }

    #[test]
    fn share_round_trip_and_wire_fields() {
        let share = RoomShare {
            room_name: "联机 + ☃".into(),
            password: Secret::new(uuid::Uuid::new_v4().to_string()),
            servers: vec![DEFAULT_SERVER.into()],
        };
        let encoded = encode_share_link(&share).unwrap();
        assert_eq!(decode_share(&encoded).unwrap(), share);
        let compressed = URL_SAFE_NO_PAD
            .decode(encoded.split_once("cfg=").unwrap().1)
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_reader(ZlibDecoder::new(compressed.as_slice())).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert_eq!(value["6"], share.room_name);
        // Don't include the actual password in assertion diagnostics.
        assert!(value["7"].as_str() == Some(share.password_text()));
        assert_eq!(value["8"], 1);
        assert_eq!(value["10"], serde_json::json!([DEFAULT_SERVER]));
    }

    #[test]
    fn independently_encoded_official_and_game_samples() {
        // Non-secret sample generated with Python zlib + base64url from the
        // EasyTier c97f36b share_link_service.rs format, with hidden fields.
        let link = "https://easytier.cn/comp_cfg?cfg=eNodi0EKgDAQA_-Sc7Xdg1r2K9JDUVGhdYv1Jv7dVXIIZCY3ejBqzCUtzSmSYTDoouXBZEAOPOKaClubZIppk3oxkVMQDDp19_WQc5n1QvTJ5No_1iM8LwDUGWY";
        let share = decode_share(link).unwrap();
        assert_eq!(share.room_name, "sample-room");
        assert!(share.password_text().is_empty());
        assert_eq!(share.servers, ["tcp://localhost:11010"]);
        let current = SimpleView::new_room("old-room".into(), "local-host".into());
        let draft = room::RoomDraft::import(link, &current).unwrap();
        assert_eq!(draft.view.room_name, share.room_name);
        assert_eq!(draft.view.servers, share.servers);
        assert_eq!(draft.password, share.password);
        assert_eq!(draft.view.hostname, current.hostname);

        // EasytierGame bc66a13 pages/index.vue share_config, independently
        // encoded with Python quote + standard Base64; hidden fields ignored.
        let code = "JTdCJTIyY29uZmlnJTIyJTNBJTdCJTIybmV0d29ya05hbWUlMjIlM0ElMjJzYW1wbGUtcm9vbSUyMiUyQyUyMm5ldHdvcmtQYXNzd29yZCUyMiUzQSUyMiUyMiUyQyUyMnNlcnZlclVybCUyMiUzQSU1QiUyMmxvY2FsaG9zdCUzQTExMDEwJTIyJTVEJTJDJTIycHJvdG9jb2wlMjIlM0ElNUIlMjJ0Y3AlMjIlMkMlMjJ1ZHAlMjIlNUQlMkMlMjJob3N0bmFtZSUyMiUzQSUyMmlnbm9yZWQlMjIlMkMlMjJwcml2YXRlTW9kZSUyMiUzQXRydWUlN0QlN0Q=";
        let share = decode_share(code).unwrap();
        assert_eq!(share.room_name, "sample-room");
        assert!(share.password_text().is_empty());
        assert_eq!(
            share.servers,
            ["tcp://localhost:11010", "udp://localhost:11010"]
        );
        let draft = room::RoomDraft::import(code, &current).unwrap();
        assert_eq!(draft.view.room_name, share.room_name);
        assert_eq!(draft.view.servers, share.servers);
        assert_eq!(draft.password, share.password);
        assert_eq!(draft.view.hostname, current.hostname);
        assert!(!draft.view.private_mode); // the sample's hidden local option is ignored
    }

    #[test]
    fn the_app_scheme_carries_the_official_payload() {
        let share = RoomShare {
            room_name: "room".into(),
            password: Secret::new(uuid::Uuid::new_v4().to_string()),
            servers: vec![DEFAULT_SERVER.into()],
        };
        let official = encode_share_link(&share).unwrap();
        let cfg = official.split_once("?cfg=").unwrap().1;
        for link in [
            format!("easytierpp://join?cfg={cfg}"),
            format!("easytierpp://join/?cfg={cfg}"),
            format!("EasyTierPP://join?cfg={cfg}"),
        ] {
            assert!(decode_share(&link).unwrap() == share);
        }
        for link in [
            format!("easytierpp://other?cfg={cfg}"),
            format!("easytierpp://join/comp_cfg?cfg={cfg}"),
            format!("easytierpp://join:1?cfg={cfg}"),
            format!("easytierpp://user@join?cfg={cfg}"),
            format!("easytierpp://join?cfg={cfg}&cfg={cfg}"),
            format!("easytierpp:join?cfg={cfg}"),
            format!("https://join?cfg={cfg}"),
        ] {
            assert!(
                decode_share(&link) == Err(ShareError::Invalid),
                "{link:.40}"
            );
        }
    }

    #[test]
    fn malformed_and_oversized_inputs_are_rejected() {
        assert_eq!(
            decode_share("https://easytier.cn.example.org/comp_cfg?cfg=abc"),
            Err(ShareError::Invalid)
        );
        assert_eq!(decode_share("not base64"), Err(ShareError::Invalid));
        assert_eq!(
            decode_share(&"x".repeat(MAX_INPUT + 1)),
            Err(ShareError::TooLarge)
        );
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![b'a'; MAX_PAYLOAD + 1]).unwrap();
        let link = format!(
            "{SHARE_URL}?cfg={}",
            URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
        );
        assert_eq!(decode_share(&link), Err(ShareError::TooLarge));
    }

    #[test]
    fn invitations_validate_peer_authorities_and_supported_schemes() {
        let share = RoomShare {
            room_name: "room".into(),
            password: Secret::new(""),
            servers: [
                "tcp://relay.example:11010",
                "udp://[::1]:11010",
                "wg://relay.example",
                "quic://relay.example:11012",
                "ws://relay.example/socket",
                "wss://relay.example/socket",
                "faketcp://relay.example:11010",
                "http://relay.example/nodes",
                "https://relay.example/nodes",
                "txt://relay.example",
                "srv://_easytier._tcp.relay.example",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        };
        assert_eq!(
            decode_share(&encode_share_link(&share).unwrap()).unwrap(),
            share
        );

        // Check the export boundary and the real official import boundary for
        // the same invalid URIs, without using our exporter to create fixtures.
        for uri in [
            "",
            "relay.example:11010",
            "file://relay.example",
            "tcp://",
            "tcp:///path",
            "tcp://relay.example:bad",
            "tcp://relay.example:65536",
            "tcp://[::1",
            "tcp://user@relay.example:11010",
            "tcp://@relay.example:11010",
            "tcp://user:@relay.example:11010",
            "tcp://user%40relay.example:11010",
            "tcp://relay.example:11010\n",
            "https://relay.example\\path",
        ] {
            let invalid = RoomShare {
                servers: vec![uri.into()],
                ..share.clone()
            };
            assert_eq!(encode_share_link(&invalid), Err(ShareError::Invalid));
            let fields = serde_json::json!({"6":"room","8":1,"10":[uri]});
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
            serde_json::to_writer(&mut encoder, &fields).unwrap();
            let link = format!(
                "{SHARE_URL}?cfg={}",
                URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
            );
            assert_eq!(decode_share(&link), Err(ShareError::Invalid));
        }

        // Game codes construct URIs from protocol and address, then use the
        // same validation before returning any invitation data to the UI.
        for (protocol, address) in [
            ("tcp", "user@relay.example:11010"),
            ("file", "relay.example"),
            ("tcp", ""),
        ] {
            let payload = serde_json::json!({"config":{"networkName":"room","protocol":[protocol],"serverUrl":[address]}});
            let raw = serde_json::to_vec(&payload).unwrap();
            let code =
                STANDARD.encode(url::form_urlencoded::byte_serialize(&raw).collect::<String>());
            assert_eq!(decode_share(&code), Err(ShareError::Invalid));
        }
    }

    #[test]
    fn invitation_room_names_are_bounded_and_safe_to_display() {
        let share = RoomShare {
            room_name: "联机".repeat(MAX_ROOM_NAME_CHARS / 2),
            password: Secret::new(""),
            servers: Vec::new(),
        };
        assert_eq!(
            decode_share(&encode_share_link(&share).unwrap()).unwrap(),
            share
        );
        for name in [
            "".into(),
            "   ".into(),
            "room\nother".into(),
            "room\u{202e}name".into(),
            "room\u{2067}name".into(),
            "房".repeat(MAX_ROOM_NAME_CHARS + 1),
        ] {
            let invalid = RoomShare {
                room_name: name.clone(),
                ..share.clone()
            };
            assert_eq!(encode_share_link(&invalid), Err(ShareError::Invalid));
            let fields = serde_json::json!({"6":name,"8":1});
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
            serde_json::to_writer(&mut encoder, &fields).unwrap();
            let link = format!(
                "{SHARE_URL}?cfg={}",
                URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
            );
            assert_eq!(decode_share(&link), Err(ShareError::Invalid));
        }
    }

    #[test]
    fn official_server_modes_and_legacy_game_servers() {
        // Metadata controlling server selection is interpreted, not copied
        // into the destination spec; structured peers are authoritative.
        for (fields, expected) in [
            (
                serde_json::json!({"8":0,"9":"tcp://public:11010","10":["tcp://old:11010"]}),
                vec!["tcp://public:11010"],
            ),
            (
                serde_json::json!({"8":1,"10":["tcp://old:11010"],"68":[{"uri":"udp://current:11010"}]}),
                vec!["udp://current:11010"],
            ),
            (serde_json::json!({"8":2,"10":["tcp://old:11010"]}), vec![]),
        ] {
            let mut fields = fields;
            fields["6"] = serde_json::json!("sample-room");
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
            serde_json::to_writer(&mut encoder, &fields).unwrap();
            let link = format!(
                "{SHARE_URL}?cfg={}",
                URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
            );
            assert_eq!(decode_share(&link).unwrap().servers, expected);
        }

        // Explicit public-server mode must have a usable endpoint, not
        // silently become a standalone room when the server is missing.
        for fields in [
            serde_json::json!({"6":"room","8":0}),
            serde_json::json!({"6":"room","8":0,"9":""}),
        ] {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
            serde_json::to_writer(&mut encoder, &fields).unwrap();
            let link = format!(
                "{SHARE_URL}?cfg={}",
                URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
            );
            assert_eq!(decode_share(&link), Err(ShareError::Invalid));
        }

        let game_payload = br#"%7B%22config%22%3A%7B%22networkName%22%3A%22%E8%81%94%E6%9C%BA%22%2C%22serverUrl%22%3A%22one%3A11010%2Ctwo%3A11010%22%2C%22protocol%22%3A%5B%22tcp%22%5D%7D%7D"#;
        let room = decode_share(&STANDARD.encode(game_payload)).unwrap();
        assert_eq!(room.room_name, "联机");
        assert_eq!(room.servers, ["tcp://one:11010", "tcp://two:11010"]);
        assert_eq!(
            decode_share(&STANDARD.encode(b"%ZZ")),
            Err(ShareError::Invalid)
        );
        assert_eq!(
            decode_share(&STANDARD.encode(b"%FF")),
            Err(ShareError::Invalid)
        );
    }
}
