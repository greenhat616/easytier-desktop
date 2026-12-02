//! TOML-backed [`crate::ProfileStore`]: atomic replace, migration of older
//! layouts, original kept on write failure. Owned by A1.
//!
//! The file never contains a network secret: the stored layout has no field
//! for it, so one typed into the file by hand is ignored and disappears at
//! the next save. Error messages never quote file content for the same
//! reason.
//!
//! Layouts: version 2 adds extended configuration rows; legacy-only libraries
//! still use version 1. A file without a `version` key is the
//! pre-versioning layout (version 0); it is migrated in memory on load and
//! rewritten by the next save. A file from a newer version, or one that does
//! not parse, is never overwritten.
use crate::{Profile, ProfileError, ProfileStore};
use etd_contract::v1::{self, NetworkFlags, PortForward, network_spec::Ipv4};
use etd_contract::{InstanceId, NetworkSpec, configured_capabilities};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const PROFILE_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct TomlProfileStore {
    path: PathBuf,
}

/// Result of explicitly exporting a profile library. A snapshot may already
/// be redacted, so the notice applies even if no userinfo reached the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileExportReport {
    pub uri_userinfo_removed: bool,
    pub notice: &'static str,
}

impl TomlProfileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `profiles.toml` in the user's configuration directory; `None` when the
    /// system reports no home directory.
    pub fn default_path() -> Option<PathBuf> {
        directories::ProjectDirs::from("", "", "EasyTierDesk")
            .map(|dirs| dirs.config_dir().join("profiles.toml"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> Result<Option<Vec<Profile>>, ProfileError> {
        match fs::read_to_string(&self.path) {
            Ok(text) => parse(&text).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Err(ProfileError::Corrupt("not UTF-8 text".into()))
            }
            Err(error) => Err(io_error("read", &error)),
        }
    }
    /// Writes the portable, secret-free profile file and reports the loss of
    /// URI userinfo. The normal profile-store save shares this writer without
    /// changing the frozen trait.
    pub fn export(&self, profiles: &[Profile]) -> Result<ProfileExportReport, ProfileError> {
        // Refuses to replace a file this build cannot read completely.
        self.read()?;
        check_unique(profiles)?;
        let document = Document {
            version: if profiles
                .iter()
                .any(|p| !configured_capabilities(&p.spec).is_empty())
            {
                PROFILE_SCHEMA_VERSION
            } else {
                1
            },
            profile: profiles
                .iter()
                .map(StoredProfile::try_from)
                .collect::<Result<_, _>>()?,
        };
        let text = toml::to_string_pretty(&document)
            .map_err(|error| ProfileError::Io(format!("cannot encode profiles: {error}")))?;
        write_atomically(&self.path, text.as_bytes()).map_err(|error| io_error("write", &error))?;
        let uri_userinfo_removed = profiles.iter().any(|profile| {
            let spec = &profile.spec;
            spec.peers
                .iter()
                .chain(&spec.listeners)
                .chain(&spec.mapped_listeners)
                .any(|uri| etd_contract::without_uri_userinfo(uri) != *uri)
        });
        Ok(ProfileExportReport {
            uri_userinfo_removed,
            notice: "URI credentials are not included in exported profiles; importing a profile cannot recreate them.",
        })
    }
}

impl ProfileStore for TomlProfileStore {
    fn load(&self) -> Result<Vec<Profile>, ProfileError> {
        Ok(self.read()?.unwrap_or_default())
    }

    fn save(&self, profiles: &[Profile]) -> Result<(), ProfileError> {
        self.export(profiles).map(|_| ())
    }
}

fn io_error(action: &str, error: &io::Error) -> ProfileError {
    ProfileError::Io(format!("cannot {action} the profile library: {error}"))
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(directory)?;
    // Same directory, so the final rename stays on one file system. The
    // temporary file is private to the user and removed if anything fails.
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

fn check_unique(profiles: &[Profile]) -> Result<(), ProfileError> {
    let mut seen = HashSet::new();
    for profile in profiles {
        if profile.instance_id.0.is_empty() {
            return Err(ProfileError::Corrupt("a profile has no instance id".into()));
        }
        if !seen.insert(&profile.instance_id) {
            return Err(ProfileError::Corrupt(format!(
                "instance id {} appears twice",
                profile.instance_id
            )));
        }
    }
    Ok(())
}

/// The parser's message and line, without the source snippet it would print.
fn corrupt(text: &str, error: &toml::de::Error) -> ProfileError {
    let line = error.span().map(|span| {
        text.as_bytes()
            .iter()
            .take(span.start)
            .filter(|byte| **byte == b'\n')
            .count()
            + 1
    });
    ProfileError::Corrupt(match line {
        Some(line) => format!("line {line}: the file is not a valid profile library"),
        None => "the file is not a valid profile library".into(),
    })
}

fn parse(text: &str) -> Result<Vec<Profile>, ProfileError> {
    let table: toml::Table = toml::from_str(text).map_err(|error| corrupt(text, &error))?;
    let version = match table.get("version") {
        None => 0,
        Some(value) => value
            .as_integer()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| ProfileError::Corrupt("`version` is not a version number".into()))?,
    };
    let mut profiles = match version {
        0 => {
            let document: DocumentV0 =
                toml::from_str(text).map_err(|error| corrupt(text, &error))?;
            document
                .network
                .into_iter()
                .map(Profile::from)
                .collect::<Vec<_>>()
        }
        1 | PROFILE_SCHEMA_VERSION => {
            let document: Document = toml::from_str(text).map_err(|error| corrupt(text, &error))?;
            document
                .profile
                .into_iter()
                .map(Profile::try_from)
                .collect::<Result<_, _>>()?
        }
        found => {
            return Err(ProfileError::UnsupportedVersion {
                found,
                supported: PROFILE_SCHEMA_VERSION,
            });
        }
    };
    for profile in &mut profiles {
        etd_contract::redact_config_secrets(&mut profile.spec);
        etd_contract::clear_secret_hints(&mut profile.spec);
    }
    if version == 1
        && profiles
            .iter()
            .any(|p| !configured_capabilities(&p.spec).is_empty())
    {
        return Err(ProfileError::Corrupt(
            "extended configuration requires profile version 2".into(),
        ));
    }
    check_unique(&profiles)?;
    Ok(profiles)
}

// ------------------------------------------------------------ version 0

/// An empty file is an empty version 0 library. Any other unversioned file
/// must have `[[network]]` tables only, so that an unrelated or damaged file
/// is not mistaken for an empty library.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentV0 {
    #[serde(default)]
    network: Vec<NetworkV0>,
}

#[derive(Deserialize)]
struct NetworkV0 {
    id: String,
    #[serde(default)]
    name: String,
    network_name: String,
    /// "dhcp", "a.b.c.d/len", or absent.
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    peers: Vec<String>,
    #[serde(default)]
    listeners: Vec<String>,
}

impl From<NetworkV0> for Profile {
    fn from(old: NetworkV0) -> Self {
        Self {
            instance_id: InstanceId(old.id),
            spec: NetworkSpec {
                display_name: old.name,
                network_name: old.network_name,
                ipv4: old.ipv4.map(|value| {
                    if value == "dhcp" {
                        Ipv4::Dhcp(true)
                    } else {
                        Ipv4::Ipv4Cidr(value)
                    }
                }),
                peers: old.peers,
                listeners: old.listeners,
                ..NetworkSpec::default()
            },
            updated_at: jiff::Timestamp::UNIX_EPOCH,
        }
    }
}

// ------------------------------------------------------------ version 1

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    #[serde(default)]
    profile: Vec<StoredProfile>,
}

#[derive(Serialize, Deserialize)]
struct StoredProfile {
    instance_id: String,
    updated_at: String,
    network: StoredNetwork,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct StoredNetwork {
    display_name: String,
    network_name: String,
    hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv4_cidr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcp: Option<bool>,
    peers: Vec<String>,
    listeners: Vec<String>,
    no_listener: bool,
    proxy_cidrs: Vec<String>,
    exit_nodes: Vec<String>,
    enable_exit_node: bool,
    mtu: u32,
    no_tun: bool,
    socks5_port: u32,
    magic_dns: bool,
    public_ipv6_provider: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_mode: Option<StoredSecureMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcp_ipv4_cidr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6_cidr: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mapped_listeners: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers_v6: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_stun_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_network_whitelist: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manual_routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tcp_whitelist: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    udp_whitelist: Vec<String>,
    // Tables go last: TOML needs plain values first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    port_forwards: Vec<StoredPortForward>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<StoredFlags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_networks: Option<Vec<StoredProxyNetwork>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_credentials: Option<Vec<StoredManagedCredential>>,
}

#[derive(Serialize, Deserialize)]
struct StoredPortForward {
    /// The wire value, so that a protocol added later survives a rewrite.
    protocol: i32,
    bind: String,
    destination: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct StoredFlags {
    latency_first: bool,
    disable_encryption: bool,
    enable_kcp_proxy: bool,
    enable_quic_proxy: bool,
    disable_p2p: bool,
    disable_udp_hole_punching: bool,
    relay_all_peer_rpc: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_thread: Option<bool>,
    private_mode: bool,
    disable_ipv6: bool,
    use_smoltcp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bind_device: Option<bool>,
    compression: String,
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
    disable_upnp: bool,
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
    #[serde(skip_serializing_if = "Option::is_none", with = "optional_rate")]
    foreign_relay_bps_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional_rate")]
    instance_recv_bps_limit: Option<u64>,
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
}

// The conversions below name every contract field, without `..`, so that a
// field added to the contract cannot be silently dropped from profiles.

impl TryFrom<&Profile> for StoredProfile {
    type Error = ProfileError;
    fn try_from(profile: &Profile) -> Result<Self, Self::Error> {
        let mut spec = profile.spec.clone();
        etd_contract::redact_config_secrets(&mut spec);
        etd_contract::clear_secret_hints(&mut spec);
        let NetworkSpec {
            display_name,
            network_name,
            network_secret: _,
            network_secret_set: _,
            hostname,
            ipv4,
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
        } = spec;
        if acl.is_some() || vpn_portal.is_some() || dns.is_some() || console_log_level.is_some() {
            return Err(ProfileError::Corrupt(
                "profile format cannot store this configuration row".into(),
            ));
        }
        let (ipv4_cidr, dhcp) = match ipv4 {
            Some(Ipv4::Ipv4Cidr(cidr)) => (Some(cidr), None),
            Some(Ipv4::Dhcp(dhcp)) => (None, Some(dhcp)),
            None => (None, None),
        };
        Ok(Self {
            instance_id: profile.instance_id.0.clone(),
            updated_at: profile.updated_at.to_string(),
            network: StoredNetwork {
                display_name,
                network_name,
                hostname,
                ipv4_cidr,
                dhcp,
                peers,
                listeners,
                no_listener,
                proxy_cidrs,
                exit_nodes,
                enable_exit_node,
                mtu,
                no_tun,
                socks5_port,
                magic_dns,
                public_ipv6_provider,
                port_forwards: port_forwards.into_iter().map(Into::into).collect(),
                flags: flags.map(Into::into),
                secure_mode: secure_mode.map(StoredSecureMode::try_from).transpose()?,
                dhcp_ipv4_cidr,
                ipv6_cidr,
                mapped_listeners,
                stun_servers: stun_servers.map(|v1::StringList { values }| values),
                stun_servers_v6: stun_servers_v6.map(|v1::StringList { values }| values),
                tcp_stun_servers: tcp_stun_servers.map(|v1::StringList { values }| values),
                relay_network_whitelist: relay_network_whitelist
                    .map(|v1::StringList { values }| values),
                proxy_networks: proxy_networks.map(|v1::ProxyNetworks { values }| {
                    values.into_iter().map(Into::into).collect()
                }),
                manual_routes: manual_routes.map(|v1::StringList { values }| values),
                tcp_whitelist,
                udp_whitelist,
                managed_credentials: managed_credentials.map(
                    |v1::ManagedCredentials { values }| {
                        values.into_iter().map(Into::into).collect()
                    },
                ),
            },
        })
    }
}

impl TryFrom<StoredProfile> for Profile {
    type Error = ProfileError;

    fn try_from(stored: StoredProfile) -> Result<Self, Self::Error> {
        let updated_at = stored.updated_at.parse().map_err(|_| {
            ProfileError::Corrupt(format!(
                "profile {} has an invalid `updated_at`",
                stored.instance_id
            ))
        })?;
        let n = stored.network;
        let ipv4 = match (n.ipv4_cidr, n.dhcp) {
            (Some(_), Some(_)) => {
                return Err(ProfileError::Corrupt(format!(
                    "profile {} sets both `ipv4_cidr` and `dhcp`",
                    stored.instance_id
                )));
            }
            (Some(cidr), None) => Some(Ipv4::Ipv4Cidr(cidr)),
            (None, Some(dhcp)) => Some(Ipv4::Dhcp(dhcp)),
            (None, None) => None,
        };
        Ok(Self {
            instance_id: InstanceId(stored.instance_id),
            spec: NetworkSpec {
                display_name: n.display_name,
                network_name: n.network_name,
                network_secret: None,
                network_secret_set: false,
                hostname: n.hostname,
                ipv4,
                peers: n.peers,
                listeners: n.listeners,
                no_listener: n.no_listener,
                proxy_cidrs: n.proxy_cidrs,
                exit_nodes: n.exit_nodes,
                enable_exit_node: n.enable_exit_node,
                mtu: n.mtu,
                no_tun: n.no_tun,
                socks5_port: n.socks5_port,
                port_forwards: n.port_forwards.into_iter().map(Into::into).collect(),
                magic_dns: n.magic_dns,
                public_ipv6_provider: n.public_ipv6_provider,
                flags: n.flags.map(Into::into),
                secure_mode: n.secure_mode.map(Into::into),
                dhcp_ipv4_cidr: n.dhcp_ipv4_cidr,
                ipv6_cidr: n.ipv6_cidr,
                mapped_listeners: n.mapped_listeners,
                stun_servers: n.stun_servers.map(|values| v1::StringList { values }),
                stun_servers_v6: n.stun_servers_v6.map(|values| v1::StringList { values }),
                tcp_stun_servers: n.tcp_stun_servers.map(|values| v1::StringList { values }),
                relay_network_whitelist: n
                    .relay_network_whitelist
                    .map(|values| v1::StringList { values }),
                proxy_networks: n.proxy_networks.map(|values| v1::ProxyNetworks {
                    values: values.into_iter().map(Into::into).collect(),
                }),
                manual_routes: n.manual_routes.map(|values| v1::StringList { values }),
                tcp_whitelist: n.tcp_whitelist,
                udp_whitelist: n.udp_whitelist,
                acl: None,
                vpn_portal: None,
                dns: None,
                console_log_level: None,
                managed_credentials: n.managed_credentials.map(|values| v1::ManagedCredentials {
                    values: values.into_iter().map(Into::into).collect(),
                }),
            },
            updated_at,
        })
    }
}

impl From<PortForward> for StoredPortForward {
    fn from(forward: PortForward) -> Self {
        let PortForward {
            protocol,
            bind,
            destination,
        } = forward;
        Self {
            protocol,
            bind,
            destination,
        }
    }
}

impl From<StoredPortForward> for PortForward {
    fn from(stored: StoredPortForward) -> Self {
        Self {
            protocol: stored.protocol,
            bind: stored.bind,
            destination: stored.destination,
        }
    }
}

macro_rules! convert_flags {
    ($from:ident => $to:ident) => {
        impl From<$from> for $to {
            fn from(flags: $from) -> Self {
                let $from {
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
                } = flags;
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
    };
}
convert_flags!(NetworkFlags => StoredFlags);
convert_flags!(StoredFlags => NetworkFlags);

fn is_false(value: &bool) -> bool {
    !*value
}

// TOML integers are signed; use decimal text for full u64 precision.
mod optional_rate {
    use serde::{Deserialize, Deserializer, Serializer};
    pub(super) fn serialize<S: Serializer>(
        value: &Option<u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => serializer.serialize_str(&value.to_string()),
            None => serializer.serialize_none(),
        }
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| value.parse::<u64>().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredSecureMode {
    OwnKeys,
    Credential,
}
impl TryFrom<v1::SecureMode> for StoredSecureMode {
    type Error = ProfileError;
    fn try_from(mode: v1::SecureMode) -> Result<Self, Self::Error> {
        // The source is stored, never key material or presence hints.
        match mode.key_source {
            Some(v1::secure_mode::KeySource::OwnKeys(_)) => Ok(Self::OwnKeys),
            Some(v1::secure_mode::KeySource::Credential(_)) => Ok(Self::Credential),
            None => Err(ProfileError::Corrupt(
                "secure mode has no key source".into(),
            )),
        }
    }
}
impl From<StoredSecureMode> for v1::SecureMode {
    fn from(mode: StoredSecureMode) -> Self {
        Self {
            key_source: Some(match mode {
                StoredSecureMode::OwnKeys => {
                    v1::secure_mode::KeySource::OwnKeys(v1::OwnKeys::default())
                }
                StoredSecureMode::Credential => {
                    v1::secure_mode::KeySource::Credential(v1::CredentialJoin::default())
                }
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredProxyNetwork {
    cidr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mapped_cidr: Option<String>,
}
impl From<v1::ProxyNetwork> for StoredProxyNetwork {
    fn from(value: v1::ProxyNetwork) -> Self {
        let v1::ProxyNetwork { cidr, mapped_cidr } = value;
        Self { cidr, mapped_cidr }
    }
}
impl From<StoredProxyNetwork> for v1::ProxyNetwork {
    fn from(value: StoredProxyNetwork) -> Self {
        let StoredProxyNetwork { cidr, mapped_cidr } = value;
        Self { cidr, mapped_cidr }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredManagedCredential {
    credential_id: String,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    expiry_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reusable: Option<bool>,
}
impl From<v1::ManagedCredential> for StoredManagedCredential {
    fn from(value: v1::ManagedCredential) -> Self {
        // Persist metadata only, never secret values or presence hints.
        let v1::ManagedCredential {
            credential_id,
            credential_secret: _,
            secret_set: _,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = value;
        Self {
            credential_id,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        }
    }
}
impl From<StoredManagedCredential> for v1::ManagedCredential {
    fn from(value: StoredManagedCredential) -> Self {
        let StoredManagedCredential {
            credential_id,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = value;
        Self {
            credential_id,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
            credential_secret: None,
            secret_set: false,
        }
    }
}
