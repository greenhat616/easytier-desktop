//! Batch E typed portable configuration. Raw import text is not a preview,
//! and only a checked host allowlist export can leave this module.
use crate::{
    Failure, HostLink, StateStore, SyncState,
    pro::{fields::selected_config_core, telemetry::LoadState},
};
use etd_client::CallError;
use etd_contract::{
    Desired, ErrorCode, ErrorDetail, HostPhase, InstanceId, InstanceState, RequestId, Revision,
    Role, VERSION_MAJOR, capability,
    v1::{
        ExportTomlResponse, ImportTomlResponse, PortForward, TomlPatch, TransportProtocol,
        toml_patch,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    net::{IpAddr, SocketAddr},
};
use url::Url;

/// Owned transient file contents. Never shown in Debug or retained as a preview.
/// Clear initialized bytes on drop; external file buffers and transport copies
/// are not owned here and cannot be guaranteed overwritten.
#[derive(Clone, PartialEq, Eq)]
pub struct TomlInput(String);
impl TomlInput {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for TomlInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TomlInput(***)")
    }
}
impl Drop for TomlInput {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

pub const TOML_MAX_BYTES: usize = 1024 * 1024;
const MAX_ITEMS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TomlOperation {
    Import,
    Commit,
    Export,
}
impl TomlOperation {
    const fn capability(self) -> &'static str {
        match self {
            Self::Import => capability::TOML_IMPORT,
            Self::Commit => capability::TOML_COMMIT,
            Self::Export => capability::TOML_EXPORT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TomlUnavailable {
    HostNotReady,
    OlderHost,
    Role,
    HostUnsupported,
    InstanceNotFound,
    CatalogPending,
    CatalogFailed,
    CatalogUnavailable,
    CoreUnsupported,
    NotStopped,
    PreviewChanged,
    StructuredProxy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TomlGuard {
    pub instance: InstanceId,
    pub revision: Revision,
    pub generation: u64,
    pub stream_id: String,
    pub role: Role,
    pub core_version: String,
}

impl TomlGuard {
    pub(crate) fn capture(
        store: &StateStore,
        instance: &InstanceId,
        operation: TomlOperation,
    ) -> Result<Self, TomlUnavailable> {
        use TomlUnavailable as Why;
        if matches!(store.link, HostLink::UpgradeRequired { .. }) {
            return Err(Why::OlderHost);
        }
        let n = store.negotiated.as_ref().ok_or(Why::HostNotReady)?;
        if store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || store.unverified_host.is_some()
            || store.session_host_exited
            || store.phase != HostPhase::Serving
            || n.stream_id.is_empty()
            || store
                .cursor
                .as_ref()
                .is_none_or(|cursor| cursor.stream_id != n.stream_id)
        {
            return Err(Why::HostNotReady);
        }
        if n.major != VERSION_MAJOR || n.minor < 2 {
            return Err(Why::OlderHost);
        }
        if !matches!(n.role, Role::Control | Role::Admin) {
            return Err(Why::Role);
        }
        if !n.has_capability(operation.capability()) {
            return Err(Why::HostUnsupported);
        }
        let entry = store.instance(instance).ok_or(Why::InstanceNotFound)?;
        entry
            .desired
            .as_ref()
            .and_then(|desired| desired.spec.as_ref())
            .ok_or(Why::InstanceNotFound)?;
        // Stopped means reclaim completed in the authoritative host state.
        if operation == TomlOperation::Commit
            && (entry.desired_state() != Desired::Stopped
                || entry
                    .status
                    .as_ref()
                    .is_none_or(|status| status.state() != InstanceState::Stopped))
        {
            return Err(Why::NotStopped);
        }
        if !n.has_capability(capability::ADMIN_CORES) {
            return Err(Why::CatalogUnavailable);
        }
        match &store.cores {
            LoadState::Idle | LoadState::Loading => return Err(Why::CatalogPending),
            LoadState::Failed(_) => return Err(Why::CatalogFailed),
            LoadState::Loaded(_) => {}
        }
        let core = selected_config_core(store).ok_or(Why::CoreUnsupported)?;
        if !core
            .operation_capabilities
            .iter()
            .any(|cap| cap == operation.capability())
        {
            return Err(Why::CoreUnsupported);
        }
        Ok(Self {
            instance: instance.clone(),
            revision: store.revision,
            generation: store.connection_generation.ok_or(Why::HostNotReady)?,
            stream_id: n.stream_id.clone(),
            role: n.role,
            core_version: core.version.clone(),
        })
    }

    pub(crate) fn current(&self, store: &StateStore, operation: TomlOperation) -> bool {
        Self::capture(store, &self.instance, operation)
            .as_ref()
            .ok()
            == Some(self)
    }
}

pub fn toml_available(
    store: &StateStore,
    instance: &InstanceId,
    operation: TomlOperation,
) -> Result<(), TomlUnavailable> {
    TomlGuard::capture(store, instance, operation).map(|_| ())
}

/// Fixed, non-secret field identifiers. Aliases correspond to the allowed
/// upstream TOML keys and the contract's typed patch fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TomlField {
    Hostname,
    Ipv4,
    Dhcp,
    Ipv6,
    Peers,
    Listeners,
    ProxyCidrs,
    PortForwards,
    Mtu,
    DisableRelayData,
    PreferPeerRelay,
}
impl TomlField {
    fn parse(path: &str) -> Option<Self> {
        Some(match path {
            "hostname" => Self::Hostname,
            "ipv4" | "ipv4_cidr" => Self::Ipv4,
            "dhcp" => Self::Dhcp,
            "ipv6" | "ipv6_cidr" => Self::Ipv6,
            "peer" | "peers" => Self::Peers,
            "listeners" | "no_listener" => Self::Listeners,
            "proxy_network" | "proxy_cidrs" => Self::ProxyCidrs,
            "port_forward" | "port_forwards" => Self::PortForwards,
            "mtu" | "flags.mtu" => Self::Mtu,
            "disable_relay_data" | "flags.disable_relay_data" => Self::DisableRelayData,
            "prefer_peer_relay" | "flags.prefer_peer_relay" => Self::PreferPeerRelay,
            _ => return None,
        })
    }

    fn present(self, patch: &TomlPatch) -> bool {
        match self {
            Self::Hostname => patch.hostname.is_some(),
            Self::Ipv4 => matches!(patch.ipv4_mode, Some(toml_patch::Ipv4Mode::Ipv4Cidr(_))),
            Self::Dhcp => matches!(patch.ipv4_mode, Some(toml_patch::Ipv4Mode::Dhcp(true))),
            Self::Ipv6 => patch.ipv6_cidr.is_some(),
            Self::Peers => patch.peers.is_some(),
            Self::Listeners => patch.listeners.is_some(),
            Self::ProxyCidrs => patch.proxy_cidrs.is_some(),
            Self::PortForwards => patch.port_forwards.is_some(),
            Self::Mtu => patch.mtu.is_some(),
            Self::DisableRelayData => patch.disable_relay_data.is_some(),
            Self::PreferPeerRelay => patch.prefer_peer_relay.is_some(),
        }
    }
}

fn dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn cidr(value: &str, ipv6: Option<bool>) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    ipv6.is_none_or(|v6| v6 == addr.is_ipv6()) && prefix <= if addr.is_ipv6() { 128 } else { 32 }
}

fn safe_uri(value: &str) -> bool {
    if value.len() > 2048
        || value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || value.contains(['@', '%', '\\', '?', '#'])
    {
        return false;
    }
    // Validate the original path, not a URL-normalized path that may
    // silently remove dot segments containing unsupported characters.
    let Some((_, address)) = value.split_once("://") else {
        return false;
    };
    let authority = address.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return false;
    }
    if address.split_once('/').is_some_and(|(_, path)| {
        !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-'))
    }) {
        return false;
    }
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let safe_host = match host {
        url::Host::Domain(name) => dns_name(name),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => true,
    };
    matches!(
        uri.scheme(),
        "tcp" | "udp" | "quic" | "ws" | "wss" | "wg" | "kcp"
    ) && safe_host
        && uri.port_or_known_default().is_some_and(|port| port != 0)
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.query().is_none()
        && uri.fragment().is_none()
}

fn socket(value: &str) -> bool {
    value
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.port() != 0)
}

fn forward(rule: &PortForward) -> bool {
    matches!(
        rule.protocol(),
        TransportProtocol::Tcp | TransportProtocol::Udp
    ) && socket(&rule.bind)
        && socket(&rule.destination)
}

// Keep the same zero/default or 576..=65535 range as the kernel adapter.
fn valid_mtu(mtu: u32) -> bool {
    mtu == 0 || (576..=65535).contains(&mtu)
}

fn check_addresses<T>(
    items: &[T],
    field: TomlField,
    check: impl Fn(&T) -> bool,
) -> Result<(), TomlFailure> {
    if items.len() > MAX_ITEMS {
        return Err(TomlFailure::InvalidResponse);
    }
    for (index, item) in items.iter().enumerate() {
        if !check(item) {
            return Err(TomlFailure::UnsupportedAddress {
                field,
                row: index + 1,
            });
        }
    }
    Ok(())
}

fn check_patch(patch: &TomlPatch) -> Result<(), TomlFailure> {
    if let Some(peers) = &patch.peers {
        check_addresses(&peers.values, TomlField::Peers, |uri| safe_uri(uri))?;
    }
    if let Some(listeners) = &patch.listeners {
        check_addresses(&listeners.values, TomlField::Listeners, |uri| safe_uri(uri))?;
    }
    if let Some(proxies) = &patch.proxy_cidrs {
        check_addresses(&proxies.values, TomlField::ProxyCidrs, |cidr_value| {
            cidr(cidr_value, None)
        })?;
    }
    if let Some(forwards) = &patch.port_forwards {
        check_addresses(&forwards.rules, TomlField::PortForwards, forward)?;
    }
    if patch.mtu.is_some_and(|mtu| !valid_mtu(mtu)) {
        return Err(TomlFailure::InvalidMtu);
    }
    if !safe_patch_scalars(patch) {
        return Err(TomlFailure::InvalidResponse);
    }
    Ok(())
}

pub(crate) fn safe_patch(patch: &TomlPatch) -> bool {
    check_patch(patch).is_ok()
}

fn safe_patch_scalars(patch: &TomlPatch) -> bool {
    patch
        .hostname
        .as_deref()
        .is_none_or(|s| s.is_empty() || dns_name(s))
        && match &patch.ipv4_mode {
            None | Some(toml_patch::Ipv4Mode::Dhcp(true)) => true,
            Some(toml_patch::Ipv4Mode::Ipv4Cidr(s)) => cidr(s, Some(false)),
            _ => false,
        }
        && patch
            .ipv6_cidr
            .as_deref()
            .is_none_or(|s| s.is_empty() || cidr(s, Some(true)))
}

#[derive(Clone, PartialEq)]
pub struct ImportPreview {
    pub id: u64,
    pub instance: InstanceId,
    pub revision: Revision,
    /// Exact present fields from the host, never a reconstructed full spec.
    pub patch: TomlPatch,
    pub changed: Vec<TomlField>,
    guard: TomlGuard,
}
impl fmt::Debug for ImportPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportPreview")
            .field("id", &self.id)
            .field("instance", &self.instance)
            .field("revision", &self.revision)
            .field("changed", &self.changed)
            .finish_non_exhaustive()
    }
}
impl ImportPreview {
    pub(crate) fn from_response(
        id: u64,
        guard: &TomlGuard,
        response: ImportTomlResponse,
    ) -> Result<Self, TomlFailure> {
        let patch = response.patch.ok_or(TomlFailure::InvalidResponse)?;
        if response.revision != guard.revision || response.changed_paths.len() > 12 {
            return Err(TomlFailure::InvalidResponse);
        }
        check_patch(&patch)?;
        let mut seen = BTreeSet::new();
        let mut changed = Vec::new();
        for path in response.changed_paths {
            let field = TomlField::parse(&path).ok_or(TomlFailure::InvalidResponse)?;
            if !field.present(&patch) {
                return Err(TomlFailure::InvalidResponse);
            }
            if seen.insert(field) {
                changed.push(field);
            }
        }
        Ok(Self {
            id,
            instance: guard.instance.clone(),
            revision: guard.revision,
            patch,
            changed,
            guard: guard.clone(),
        })
    }

    pub fn commit_availability(&self, store: &StateStore) -> Result<(), TomlUnavailable> {
        if !self.guard.current(store, TomlOperation::Import) {
            return Err(TomlUnavailable::PreviewChanged);
        }
        let current = TomlGuard::capture(store, &self.instance, TomlOperation::Commit)?;
        if current != self.guard || !safe_patch(&self.patch) {
            return Err(TomlUnavailable::PreviewChanged);
        }
        if self.patch.proxy_cidrs.is_some()
            && !store
                .instance(&self.instance)
                .and_then(|entry| entry.desired.as_ref())
                .and_then(|desired| desired.spec.as_ref())
                .is_some_and(|spec| spec.proxy_networks.is_none())
        {
            return Err(TomlUnavailable::StructuredProxy);
        }
        Ok(())
    }

    pub fn can_commit(&self, store: &StateStore) -> bool {
        self.commit_availability(store).is_ok()
    }

    pub(crate) fn permits(&self, guard: &TomlGuard, store: &StateStore) -> bool {
        self.guard == *guard
            && self.instance == guard.instance
            && self.revision == guard.revision
            && self.can_commit(store)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ImportState {
    Loading {
        id: u64,
        instance: InstanceId,
    },
    Ready(Box<ImportPreview>),
    Submitted {
        instance: InstanceId,
        request_id: RequestId,
    },
    Unavailable(TomlUnavailable),
    Failed(TomlFailure),
}

#[derive(Clone, PartialEq)]
pub struct ExportPreview {
    pub id: u64,
    pub instance: InstanceId,
    pub revision: Revision,
    text: String,
    /// Verified fixed identifiers only; never arbitrary host strings.
    pub omitted_paths: Vec<String>,
}
impl ExportPreview {
    pub fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn from_response(
        id: u64,
        guard: &TomlGuard,
        response: ExportTomlResponse,
    ) -> Result<Self, TomlFailure> {
        if response.revision != guard.revision
            || response.toml.len() > TOML_MAX_BYTES
            || response.omitted_paths.len() > MAX_ITEMS
        {
            return Err(TomlFailure::InvalidResponse);
        }
        let document: PortableDocument =
            toml::from_str(&response.toml).map_err(|_| TomlFailure::InvalidResponse)?;
        document.validate()?;
        let mut omitted = BTreeSet::new();
        for path in response.omitted_paths {
            if !known_omission(&path) {
                return Err(TomlFailure::InvalidResponse);
            }
            omitted.insert(path);
        }
        // Re-render the validated fixed shape; arbitrary comments and any
        // rejected raw response are never retained or passed to the UI.
        let text = toml::to_string(&document).map_err(|_| TomlFailure::InvalidResponse)?;
        if text.len() > TOML_MAX_BYTES {
            return Err(TomlFailure::InvalidResponse);
        }
        Ok(Self {
            id,
            instance: guard.instance.clone(),
            revision: guard.revision,
            text,
            omitted_paths: omitted.into_iter().collect(),
        })
    }
}
impl fmt::Debug for ExportPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPreview")
            .field("id", &self.id)
            .field("instance", &self.instance)
            .field("revision", &self.revision)
            .field("omitted_paths", &self.omitted_paths)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, PartialEq)]
pub enum ExportState {
    Loading { id: u64, instance: InstanceId },
    Ready(ExportPreview),
    Unavailable(TomlUnavailable),
    Failed(TomlFailure),
}

// Only fixed strings from our registry and contract. No interpolation of
// unknown input, even when a host claims it is an omitted path.
fn known_omission(path: &str) -> bool {
    TomlField::parse(path).is_some()
        || matches!(
            path,
            "network_secret_set"
                | "network_secret"
                | "network_name"
                | "display_name"
                | "flags"
                | "acl"
                | "acl.declares"
                | "vpn_portal"
                | "dns"
                | "secure_mode"
                | "managed_credentials"
                | "proxy_networks"
                | "console_log_level"
                | "mapped_listeners"
                | "no_listener"
                | "credential"
                | "private_key"
                | "public_key"
        )
        || crate::pro::fields::FIELDS
            .iter()
            .any(|row| row.id == path || path.strip_prefix("flags.") == Some(row.id))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableDocument {
    hostname: Option<String>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    dhcp: Option<bool>,
    peer: Option<Vec<Peer>>,
    listeners: Option<Vec<String>>,
    proxy_network: Option<Vec<Proxy>>,
    port_forward: Option<Vec<Forward>>,
    flags: Option<Flags>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    uri: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proxy {
    cidr: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Forward {
    bind_addr: String,
    dst_addr: String,
    proto: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    mtu: Option<u32>,
    disable_relay_data: Option<bool>,
    prefer_peer_relay: Option<bool>,
}
impl PortableDocument {
    fn validate(&self) -> Result<(), TomlFailure> {
        // The host must omit the entire unrepresentable row; never silently
        // manufacture a partial list if the exported document violates that.
        if let Some(peers) = &self.peer {
            check_addresses(peers, TomlField::Peers, |peer| safe_uri(&peer.uri))?;
        }
        if let Some(listeners) = &self.listeners {
            check_addresses(listeners, TomlField::Listeners, |uri| safe_uri(uri))?;
        }
        if let Some(proxies) = &self.proxy_network {
            check_addresses(proxies, TomlField::ProxyCidrs, |proxy| {
                cidr(&proxy.cidr, None)
            })?;
        }
        if let Some(forwards) = &self.port_forward {
            check_addresses(forwards, TomlField::PortForwards, |f| {
                matches!(f.proto.as_str(), "tcp" | "udp")
                    && socket(&f.bind_addr)
                    && socket(&f.dst_addr)
            })?;
        }
        if self
            .flags
            .as_ref()
            .and_then(|flags| flags.mtu)
            .is_some_and(|mtu| !valid_mtu(mtu))
        {
            return Err(TomlFailure::InvalidMtu);
        }
        if !self.hostname.as_deref().is_none_or(dns_name)
            || !self
                .ipv4
                .as_deref()
                .is_none_or(|s| cidr(s, Some(false)) || s.parse::<std::net::Ipv4Addr>().is_ok())
            || !self
                .ipv6
                .as_deref()
                .is_none_or(|s| cidr(s, Some(true)) || s.parse::<std::net::Ipv6Addr>().is_ok())
            || !self.dhcp.is_none_or(|dhcp| dhcp && self.ipv4.is_none())
        {
            return Err(TomlFailure::InvalidResponse);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TomlFailure {
    TooLarge,
    InvalidResponse,
    /// One-based position in a typed address row; never the address text.
    UnsupportedAddress {
        field: TomlField,
        row: usize,
    },
    InvalidMtu,
    /// Safe optional coordinates supplied with a host InvalidSpec rejection.
    RejectedLocation {
        field: Option<TomlField>,
        row: Option<usize>,
    },
    Request(Failure),
}

fn error_coordinates(features: &[String]) -> (Option<(&str, TomlField)>, Option<usize>) {
    let mut fields = features.iter().filter_map(|feature| {
        let path = feature.strip_prefix("toml_field=")?;
        Some((path, TomlField::parse(path)?))
    });
    let mut rows = features.iter().filter_map(|feature| {
        let row = feature.strip_prefix("toml_row=")?;
        let number: usize = row.parse().ok()?;
        ((1..=4096).contains(&number) && number.to_string() == row).then_some(number)
    });
    let field = fields.next().filter(|_| fields.next().is_none());
    let row = rows.next().filter(|_| rows.next().is_none());
    (field, row)
}

fn safe_error_features(features: &[String]) -> Vec<String> {
    let (field, row) = error_coordinates(features);
    let mut result = Vec::new();
    if let Some((path, _)) = field {
        result.push(format!("toml_field={path}"));
    }
    if let Some(row) = row {
        result.push(format!("toml_row={row}"));
    }
    result
}

impl TomlFailure {
    pub(crate) fn from_request(failure: Failure) -> Self {
        if let Failure::Call(CallError::Rejected(detail)) = &failure
            && detail.code() == ErrorCode::InvalidSpec
        {
            let (field, row) = error_coordinates(&detail.features);
            if field.is_some() || row.is_some() {
                return Self::RejectedLocation {
                    field: field.map(|(_, field)| field),
                    row,
                };
            }
        }
        Self::Request(failure)
    }
}

// Also sanitize failures from injected clients; never put opaque parser
// context in app snapshots, receipts, notices or UI error banners.
pub(crate) fn safe_failure(failure: Failure, operation: &'static str) -> Failure {
    match failure {
        Failure::Call(error) => Failure::Call(match error {
            CallError::Rejected(detail) => CallError::Rejected(ErrorDetail {
                code: detail.code,
                current_revision: detail.current_revision,
                host_major: detail.host_major,
                host_minor: detail.host_minor,
                message: "portable configuration or timeline request rejected".into(),
                features: if matches!(operation, capability::TOML_IMPORT | capability::TOML_EXPORT)
                    && detail.code() == ErrorCode::InvalidSpec
                {
                    safe_error_features(&detail.features)
                } else {
                    Vec::new()
                },
                ..Default::default()
            }),
            CallError::Unavailable(_) => CallError::Unavailable(
                "portable configuration or timeline result unavailable".into(),
            ),
            CallError::Transport(_) => {
                CallError::Transport("portable configuration or timeline result unavailable".into())
            }
            CallError::Unsupported(_) => CallError::Unsupported(operation.into()),
            CallError::HostNotVerified(_) => {
                CallError::HostNotVerified("background service verification failed".into())
            }
            other => other,
        }),
        other => other,
    }
}

pub(crate) fn changed_failure() -> Failure {
    Failure::Call(CallError::Rejected(ErrorDetail {
        code: ErrorCode::RevisionConflict as i32,
        message: "review the import preview again".into(),
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstanceEntry;
    use etd_contract::{
        EventCursor, HostMode, Negotiated, VERSION_MINOR,
        v1::{
            CoreEntry, CoreSupport, DesiredInstance, InstanceStatus, ListCoresResponse, StringList,
        },
    };
    fn fixture() -> StateStore {
        let instance = InstanceId("fixture".into());
        let mut entry = InstanceEntry::new(instance.clone());
        entry.desired = Some(DesiredInstance {
            instance_id: instance.0.clone(),
            desired: Desired::Stopped as i32,
            spec: Some(Default::default()),
        });
        entry.status = Some(InstanceStatus {
            instance_id: instance.0.clone(),
            state: InstanceState::Stopped as i32,
            ..Default::default()
        });
        StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            phase: HostPhase::Serving,
            revision: 3,
            connection_generation: Some(7),
            default_core_version: "selected".into(),
            cursor: Some(EventCursor {
                stream_id: "fixture-stream".into(),
                seq: 1,
            }),
            negotiated: Some(Negotiated {
                major: VERSION_MAJOR,
                minor: VERSION_MINOR,
                role: Role::Control,
                host_mode: HostMode::Service,
                host_phase: HostPhase::Serving,
                host_build: "fixture".into(),
                stream_id: "fixture-stream".into(),
                capabilities: [
                    capability::ADMIN_CORES,
                    capability::TOML_IMPORT,
                    capability::TOML_COMMIT,
                    capability::TOML_EXPORT,
                ]
                .map(str::to_owned)
                .to_vec(),
            }),
            instances: [(instance, entry)].into_iter().collect(),
            cores: LoadState::Loaded(ListCoresResponse {
                default_version: "selected".into(),
                cores: vec![CoreEntry {
                    version: "selected".into(),
                    support: CoreSupport::Profiled as i32,
                    operation_capabilities: [
                        capability::TOML_IMPORT,
                        capability::TOML_COMMIT,
                        capability::TOML_EXPORT,
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        }
    }

    #[test]
    fn toml_import_preserves_presence_and_requires_exact_stopped_confirm() {
        let mut store = fixture();
        let id = InstanceId("fixture".into());
        let guard = TomlGuard::capture(&store, &id, TomlOperation::Import).unwrap();
        let patch = TomlPatch {
            listeners: Some(StringList { values: vec![] }),
            mtu: Some(0),
            disable_relay_data: Some(false),
            ..Default::default()
        };
        let response = ImportTomlResponse {
            patch: Some(patch.clone()),
            changed_paths: vec![
                "listeners".into(),
                "flags.mtu".into(),
                "flags.disable_relay_data".into(),
            ],
            revision: 3,
        };
        let preview = ImportPreview::from_response(1, &guard, response.clone()).unwrap();
        assert_eq!(preview.patch, patch);
        assert!(preview.can_commit(&store));
        let mut invalid = response;
        invalid.changed_paths.push("unknown-field".into());
        assert_eq!(
            ImportPreview::from_response(1, &guard, invalid),
            Err(TomlFailure::InvalidResponse)
        );
        store
            .instances
            .get_mut(&id)
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .state = InstanceState::Reclaiming as i32;
        assert_eq!(
            preview.commit_availability(&store),
            Err(TomlUnavailable::NotStopped)
        );
        store
            .instances
            .get_mut(&id)
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .state = InstanceState::Stopped as i32;
        store.revision += 1;
        assert_eq!(
            preview.commit_availability(&store),
            Err(TomlUnavailable::PreviewChanged)
        );
        store.revision -= 1;
        store.negotiated.as_mut().unwrap().role = Role::Viewer;
        assert_eq!(
            toml_available(&store, &id, TomlOperation::Export),
            Err(TomlUnavailable::Role)
        );
    }

    #[test]
    fn toml_preview_changed_paths_match_the_ipv4_mode() {
        let store = fixture();
        let guard =
            TomlGuard::capture(&store, &InstanceId("fixture".into()), TomlOperation::Import)
                .unwrap();
        for (mode, correct, wrong) in [
            (
                toml_patch::Ipv4Mode::Ipv4Cidr("192.0.2.1/24".into()),
                "ipv4",
                "dhcp",
            ),
            (toml_patch::Ipv4Mode::Dhcp(true), "dhcp", "ipv4_cidr"),
        ] {
            for paths in [vec![], vec![correct.into()]] {
                let response = ImportTomlResponse {
                    revision: guard.revision,
                    patch: Some(TomlPatch {
                        ipv4_mode: Some(mode.clone()),
                        ..Default::default()
                    }),
                    changed_paths: paths,
                };
                assert!(ImportPreview::from_response(1, &guard, response).is_ok());
            }
            for paths in [vec![wrong.into()], vec![correct.into(), wrong.into()]] {
                let response = ImportTomlResponse {
                    revision: guard.revision,
                    patch: Some(TomlPatch {
                        ipv4_mode: Some(mode.clone()),
                        ..Default::default()
                    }),
                    changed_paths: paths,
                };
                assert_eq!(
                    ImportPreview::from_response(1, &guard, response),
                    Err(TomlFailure::InvalidResponse)
                );
            }
        }
    }

    #[test]
    fn toml_preview_rejects_unsafe_typed_values_and_opaque_proxy_replacement() {
        let mut store = fixture();
        let id = InstanceId("fixture".into());
        let guard = TomlGuard::capture(&store, &id, TomlOperation::Import).unwrap();
        let response = |patch| ImportTomlResponse {
            patch: Some(patch),
            revision: guard.revision,
            ..Default::default()
        };
        let unsafe_patch = TomlPatch {
            peers: Some(StringList {
                values: vec!["tcp://example.test:1234?query=1".into()],
            }),
            ..Default::default()
        };
        assert_eq!(
            ImportPreview::from_response(1, &guard, response(unsafe_patch)),
            Err(TomlFailure::UnsupportedAddress {
                field: TomlField::Peers,
                row: 1
            })
        );
        for invalid in [
            "wss://example.test:443/unsupported:segment/../ws",
            "wss:////example.test:443/ws",
        ] {
            let patch = TomlPatch {
                peers: Some(StringList {
                    values: vec![invalid.into()],
                }),
                ..Default::default()
            };
            assert_eq!(
                ImportPreview::from_response(1, &guard, response(patch)),
                Err(TomlFailure::UnsupportedAddress {
                    field: TomlField::Peers,
                    row: 1
                })
            );
        }
        assert!(safe_patch(&TomlPatch {
            peers: Some(StringList {
                values: vec!["wss://relay.example.test:443/ws".into()]
            }),
            mtu: Some(65535),
            ..Default::default()
        }));
        assert_eq!(
            check_patch(&TomlPatch {
                mtu: Some(575),
                ..Default::default()
            }),
            Err(TomlFailure::InvalidMtu)
        );
        assert_eq!(
            check_patch(&TomlPatch {
                mtu: Some(65536),
                ..Default::default()
            }),
            Err(TomlFailure::InvalidMtu)
        );
        assert!(!safe_patch(&TomlPatch {
            ipv4_mode: Some(toml_patch::Ipv4Mode::Dhcp(false)),
            ..Default::default()
        }));
        assert!(!safe_patch(&TomlPatch {
            peers: Some(StringList {
                values: vec!["tcp://example.test:1234".into(); MAX_ITEMS + 1]
            }),
            ..Default::default()
        }));
        store
            .instances
            .get_mut(&id)
            .unwrap()
            .desired
            .as_mut()
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .proxy_networks = Some(Default::default());
        let preview = ImportPreview::from_response(
            2,
            &guard,
            response(TomlPatch {
                proxy_cidrs: Some(StringList { values: vec![] }),
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(
            preview.commit_availability(&store),
            Err(TomlUnavailable::StructuredProxy)
        );
    }

    #[test]
    fn toml_export_reconstructs_only_safe_known_fields_and_omissions() {
        let store = fixture();
        let id = InstanceId("fixture".into());
        let guard = TomlGuard::capture(&store, &id, TomlOperation::Export).unwrap();
        let text = r#"hostname = "fixture"
listeners = []
# arbitrary comment
[flags]
mtu = 0
disable_relay_data = false
"#;
        let response = |text: &str, omitted: &[&str]| ExportTomlResponse {
            toml: text.into(),
            omitted_paths: omitted.iter().map(|s| (*s).into()).collect(),
            revision: 3,
        };
        let export = ExportPreview::from_response(
            1,
            &guard,
            response(text, &["network_secret", "secure_mode"]),
        )
        .unwrap();
        assert!(!export.text().contains("arbitrary comment"));
        let decoded: PortableDocument = toml::from_str(export.text()).unwrap();
        assert_eq!(decoded.listeners, Some(vec![]));
        assert_eq!(decoded.flags.unwrap().disable_relay_data, Some(false));
        assert_eq!(export.omitted_paths.len(), 2);
        assert!(!format!("{export:?}").contains("hostname ="));
        for invalid in [
            r#"unexpected = "fixture""#,
            "[flags]
unknown = false",
        ] {
            assert_eq!(
                ExportPreview::from_response(1, &guard, response(invalid, &[])),
                Err(TomlFailure::InvalidResponse)
            );
        }
        for invalid in [
            r#"listeners = ["tcp://example.test:1234?query=1"]"#,
            r#"listeners = ["tcp://[fe80::1%25zone]:1234"]"#,
            r#"listeners = ["faketcp://example.test:1234"]"#,
            r#"listeners = ["wss://example.test:443/unsupported:segment/../ws"]"#,
            r#"listeners = ["wss:////example.test:443/ws"]"#,
        ] {
            assert_eq!(
                ExportPreview::from_response(1, &guard, response(invalid, &[])),
                Err(TomlFailure::UnsupportedAddress {
                    field: TomlField::Listeners,
                    row: 1
                })
            );
        }
        let plain_path = r#"[[peer]]
uri = "wss://relay.example.test:443/ws""#;
        assert!(
            ExportPreview::from_response(1, &guard, response(plain_path, &["listeners"])).is_ok()
        );
        assert_eq!(
            ExportPreview::from_response(
                1,
                &guard,
                response(
                    "[flags]
mtu = 65536",
                    &[]
                )
            ),
            Err(TomlFailure::InvalidMtu)
        );
        assert_eq!(
            ExportPreview::from_response(1, &guard, response(text, &["unknown-field"])),
            Err(TomlFailure::InvalidResponse)
        );
    }
}
