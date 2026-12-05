//! Professional editor state and registry-driven configuration groups.
pub(crate) mod acl;
pub(crate) mod address;
mod dirty;
pub(crate) mod dns;
mod extended;
pub(crate) mod identity;
pub(crate) mod p2p;
pub(crate) mod peers;
pub(crate) mod performance;
pub(crate) mod relay;
pub(crate) mod routes;
mod runtime;
pub(crate) mod services;
pub(crate) mod transfer;
pub(crate) mod wireguard;

use crate::{
    i18n::{self, t},
    kit::{
        controls::{Handler, combo_box, combo_box_disabled},
        field::{FieldState as InputStatus, field, number_field},
        layout::{
            ScrollSize, expander, expander_items_described, scroll_handle, scroll_viewer_area,
        },
        secret_field::SecretField,
        theme_transition::Move,
        toc::table_of_contents,
        token_input::TokenInput,
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, fluent_switch},
        url_input::UrlInput,
    },
    shell::MainView,
};
use etd_app::{
    ApplyDraft, Secret, SecretFreeSpec, SecretInput, new_instance_id,
    pro::fields::{Availability, FIELDS, FieldGroup, FieldRow, FieldState},
};
use etd_contract::{
    Desired, InstanceId, NetworkSpec,
    v1::{NetworkFlags, PortForward, TransportProtocol, network_spec::Ipv4},
};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, EntityId, InteractiveElement as _,
    IntoElement as _, ParentElement as _, Role, ScrollHandle, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant, input::InputState},
    div, px,
};
use std::{collections::BTreeMap, net::SocketAddr, rc::Rc};

/// A host-held network secret is never prefilled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMode {
    Keep,
    Set,
    Clear,
}

pub(super) struct EndpointRow {
    pub value: Entity<InputState>,
    pub original: Option<String>,
    pub clear: bool,
    pub added_at: Option<std::time::Instant>,
}

pub(super) struct ForwardRow {
    pub protocol: Option<usize>,
    pub bind: Entity<InputState>,
    pub destination: Entity<InputState>,
    pub added_at: Option<std::time::Instant>,
}

const COMPRESSION: [&str; 4] = ["", "none", "zstd", "lzo"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ChoiceTarget {
    Compression,
    ConsoleLogLevel,
    Forward(EntityId),
    Extended(&'static str),
}

/// The Fluent ComboBox is the select control; its lightweight trigger keeps
/// nested rows within the Windows main-thread stack budget.
#[inline(never)]
pub(super) fn select_choice(
    view: &MainView,
    target: ChoiceTarget,
    label: &'static str,
    selected: Option<usize>,
    writable: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let compression = [t!("UI3-editor.value_default"), "none", "zstd", "lzo"];
    let protocols = ["TCP", "UDP"];
    let levels = super::logs::level_options();
    let direct = [
        t!("UI3-editor.value_default"),
        "tcp",
        "udp",
        "wg",
        "quic",
        "ws",
        "wss",
    ];
    let encryption = [
        t!("UI3-editor.value_default"),
        "aes-gcm",
        "aes-256-gcm",
        "chacha20",
    ];
    let (id, options): (SharedString, &[&'static str]) = match target {
        ChoiceTarget::ConsoleLogLevel => ("editor-console-log-level".into(), &levels),
        ChoiceTarget::Compression => ("editor-compression".into(), &compression),
        ChoiceTarget::Extended("default_protocol") => ("editor-default-protocol".into(), &direct),
        ChoiceTarget::Extended("encryption_algorithm") => {
            ("editor-encryption-algorithm".into(), &encryption)
        }
        ChoiceTarget::Extended(_) => unreachable!("registered extended choice"),
        ChoiceTarget::Forward(key) => (
            format!("editor-forward-protocol-{key:?}").into(),
            &protocols,
        ),
    };
    if !writable {
        let value = selected
            .and_then(|index| options.get(index))
            .copied()
            .unwrap_or(t!("UI3-editor.value_unset"));
        return combo_box_disabled(id, Some(label), value, 142., cx);
    }
    let weak = cx.weak_entity();
    let dismiss = weak.clone();
    combo_box(
        id,
        Some(label),
        options,
        selected.unwrap_or(usize::MAX),
        view.editor.choice_open == Some(target),
        142.,
        cx.listener(move |this, _, _, cx| {
            if can_edit(this, cx) {
                this.editor.choice_open = if this.editor.choice_open == Some(target) {
                    None
                } else {
                    Some(target)
                };
                cx.notify();
            }
        }),
        move |index, window, app| {
            let _ = weak.update(app, |this, cx| {
                if can_edit(this, cx) && this.editor.choice_open == Some(target) {
                    match target {
                        ChoiceTarget::Compression if index < COMPRESSION.len() => {
                            this.editor.compression = Some(index)
                        }
                        ChoiceTarget::ConsoleLogLevel
                            if index < levels.len()
                                && etd_app::pro::fields::field("console_log_level")
                                    .is_some_and(|r| locked_reason(r, this, cx).is_none()) =>
                        {
                            this.editor.log_level = Some((index != 0).then_some(index as i32));
                        }
                        ChoiceTarget::Extended(id) => {
                            if FIELDS
                                .iter()
                                .find(|row| row.id == id)
                                .is_some_and(|row| locked_reason(row, this, cx).is_none())
                            {
                                this.editor.extended.choose(id, index, window, cx);
                            }
                        }
                        ChoiceTarget::Forward(key) if index < 2 => {
                            if let Some(row) = this
                                .editor
                                .forwards
                                .iter_mut()
                                .find(|row| row.bind.entity_id() == key)
                            {
                                row.protocol = Some(index);
                            }
                        }
                        _ => {}
                    }
                    this.editor.choice_open = None;
                    cx.notify();
                }
            });
        },
        move |_, app| {
            let _ = dismiss.update(app, |this, cx| {
                if this.editor.choice_open == Some(target) {
                    this.editor.choice_open = None;
                    cx.notify();
                }
            });
        },
        cx,
    )
}

#[derive(Clone, Copy)]
pub(super) struct ListMotion {
    movement: Move,
    generation: u64,
}

impl ListMotion {
    fn new() -> Self {
        Self {
            movement: Move::make_room(),
            generation: 0,
        }
    }

    fn change(&mut self, movement: Move) {
        self.movement = movement;
        self.generation = self.generation.wrapping_add(1);
    }
}

/// The verified connection and selected core that own the write-only inputs.
#[derive(PartialEq, Eq)]
struct SecretScope {
    generation: Option<u64>,
    stream_id: String,
    mode: etd_contract::HostMode,
    role: etd_contract::Role,
    core_version: String,
}
impl SecretScope {
    fn current(store: &etd_app::StateStore) -> Option<Self> {
        if store.link != etd_app::HostLink::Connected
            || store.unverified_host.is_some()
            || store.session_host_exited
        {
            return None;
        }
        let welcome = store.negotiated.as_ref()?;
        Some(Self {
            generation: store.connection_generation,
            stream_id: welcome.stream_id.clone(),
            mode: welcome.host_mode,
            role: welcome.role,
            core_version: store.default_core_version.clone(),
        })
    }
}

/// The unsaved form owns all input buffers. Only its scrubbed spec enters the store.
pub struct NetworkEditorState {
    pub editing_instance: Option<InstanceId>,
    pub(crate) new_draft_id: InstanceId,
    pub host_has_secret: bool,
    pub secret: SecretField,
    pub validation_error: Option<String>,
    pub(super) host_backed: bool,
    original: NetworkSpec,
    draft_baseline: Vec<SharedString>,
    draft_observers: dirty::DraftObservers,
    extended: extended::ExtendedEditor,
    dns: dns::DnsEditor,
    wireguard: wireguard::WireGuardEditor,
    wg_host_issue: Option<wireguard::HostIssue>,
    secret_scope: Option<SecretScope>,
    text: BTreeMap<&'static str, Entity<InputState>>,
    toggles: BTreeMap<&'static str, bool>,
    pub(super) peers: Vec<EndpointRow>,
    pub(super) listeners: Vec<EndpointRow>,
    pub(super) forwards: Vec<ForwardRow>,
    pub(super) proxy_cidrs: Entity<TokenInput>,
    pub(super) exit_nodes: Entity<TokenInput>,
    pub(super) peer_composer: Entity<UrlInput>,
    pub(super) show_peer_composer: bool,
    acl: acl::AclEditor,
    pub(super) peer_motion: ListMotion,
    pub(super) listener_motion: ListMotion,
    pub(super) forward_motion: ListMotion,
    pub(crate) wide_toc: bool,
    compression: Option<usize>,
    log_level: Option<Option<i32>>,
    live_review: Option<runtime::Review>,
    pub(crate) form_focus: gpui_kit::FocusHandle,
    pub(crate) composer_focus: gpui_kit::FocusHandle,
    review_focus: gpui_kit::FocusHandle,
    choice_open: Option<ChoiceTarget>,
    expanded: [bool; 11],
    toc_open: bool,
    scroll: ScrollHandle,
}

fn input(value: impl Into<SharedString>, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    let value = value.into();
    cx.new(|cx| InputState::new(window, cx).default_value(value))
}

fn tokens(
    id: &'static str,
    values: &[String],
    window: &mut Window,
    cx: &mut App,
) -> Entity<TokenInput> {
    cx.new(|cx| {
        TokenInput::new(
            id,
            values.iter().map(|v| v.clone().into()).collect(),
            window,
            cx,
        )
    })
}

fn peer_composer(window: &mut Window, cx: &mut App) -> Entity<UrlInput> {
    cx.new(|cx| {
        UrlInput::new(
            "editor-peer-composer",
            ["tcp", "udp", "wg", "quic", "ws", "wss"]
                .map(SharedString::from)
                .to_vec(),
            "".into(),
            Some(11010),
            window,
            cx,
        )
    })
}

fn endpoint_row(
    value: &str,
    existing: bool,
    added: bool,
    window: &mut Window,
    cx: &mut App,
) -> EndpointRow {
    let value = etd_contract::without_uri_userinfo(value);
    EndpointRow {
        value: input(value.clone(), window, cx),
        original: existing.then_some(value),
        clear: false,
        added_at: added.then(|| cx.background_executor().now()),
    }
}

fn forward_row(forward: Option<&PortForward>, window: &mut Window, cx: &mut App) -> ForwardRow {
    ForwardRow {
        protocol: match forward.map(|f| f.protocol()) {
            None | Some(TransportProtocol::Tcp) => Some(0),
            Some(TransportProtocol::Udp) => Some(1),
            _ => None,
        },
        bind: input(forward.map_or("", |f| &f.bind), window, cx),
        destination: input(forward.map_or("", |f| &f.destination), window, cx),
        added_at: forward.is_none().then(|| cx.background_executor().now()),
    }
}

impl NetworkEditorState {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        let mut state = Self {
            editing_instance: None,
            new_draft_id: new_instance_id(),
            host_has_secret: false,
            host_backed: false,
            secret: SecretField::default(),
            validation_error: None,
            original: NetworkSpec::default(),
            draft_baseline: Vec::new(),
            draft_observers: Default::default(),
            extended: extended::ExtendedEditor::load(&NetworkSpec::default(), window, cx),
            dns: dns::DnsEditor::load(None, window, cx),
            wireguard: wireguard::WireGuardEditor::load(None, window, cx),
            wg_host_issue: None,
            secret_scope: None,
            text: BTreeMap::new(),
            toggles: BTreeMap::new(),
            peers: Vec::new(),
            listeners: Vec::new(),
            forwards: Vec::new(),
            proxy_cidrs: tokens("editor-proxy-cidrs", &[], window, cx),
            exit_nodes: tokens("editor-exit-nodes", &[], window, cx),
            peer_composer: peer_composer(window, cx),
            show_peer_composer: false,
            acl: acl::AclEditor::load(None, false, window, cx),
            peer_motion: ListMotion::new(),
            listener_motion: ListMotion::new(),
            forward_motion: ListMotion::new(),
            wide_toc: false,
            compression: Some(0),
            log_level: None,
            live_review: None,
            form_focus: cx.focus_handle(),
            composer_focus: cx.focus_handle(),
            review_focus: cx.focus_handle(),
            choice_open: None,
            expanded: [true; 11],
            toc_open: false,
            scroll: ScrollHandle::new(),
        };
        state.load_new(true, window, cx);
        state
    }

    pub fn load_new(&mut self, tun_available: bool, window: &mut Window, cx: &mut App) {
        let spec = NetworkSpec {
            ipv4: Some(Ipv4::Dhcp(true)),
            no_tun: !tun_available,
            ..Default::default()
        };
        self.load(None, &spec, false, window, cx);
        // A new network needs only the basic card; the groups start folded.
        self.expanded = [false; 11];
    }

    /// Opens every group after a failed save. Validation messages do not name
    /// their group, so a field they point at must not stay folded.
    pub(crate) fn reveal_groups(&mut self) {
        self.expanded = [true; 11];
    }

    pub fn load_existing(
        &mut self,
        id: InstanceId,
        spec: &NetworkSpec,
        host_backed: bool,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.load(Some(id), spec, host_backed, window, cx);
    }

    fn load(
        &mut self,
        id: Option<InstanceId>,
        spec: &NetworkSpec,
        host_backed: bool,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.editing_instance = id;
        self.new_draft_id = new_instance_id();
        self.host_backed = host_backed;
        self.host_has_secret = host_backed && spec.network_secret_set;
        self.clear_secret(window, cx);
        self.validation_error = None;
        self.original = spec.clone();
        etd_app::scrub_secret(&mut self.original);
        self.acl = acl::AclEditor::load(self.original.acl.as_ref(), host_backed, window, cx);
        self.extended = extended::ExtendedEditor::load(&self.original, window, cx);
        self.dns = dns::DnsEditor::load(self.original.dns.as_ref(), window, cx);
        self.wg_host_issue = None;
        self.wireguard =
            wireguard::WireGuardEditor::load(self.original.vpn_portal.as_ref(), window, cx);
        self.expanded = [true; 11];
        self.toc_open = false;
        self.scroll = ScrollHandle::new();
        self.peer_composer = peer_composer(window, cx);
        self.show_peer_composer = false;
        self.peer_motion = ListMotion::new();
        self.listener_motion = ListMotion::new();
        self.forward_motion = ListMotion::new();
        self.log_level = None;
        self.live_review = None;
        self.compression = COMPRESSION.iter().position(|option| {
            *option
                == spec
                    .flags
                    .as_ref()
                    .map_or("", |flags| flags.compression.as_str())
        });
        self.choice_open = None;
        let cidr = match &spec.ipv4 {
            Some(Ipv4::Ipv4Cidr(s)) => s.as_str(),
            _ => "",
        };
        let f = spec.flags.as_ref();
        for (key, value) in [
            ("display_name", spec.display_name.clone()),
            ("network_name", spec.network_name.clone()),
            ("hostname", spec.hostname.clone()),
            ("ipv4_cidr", cidr.into()),
            (
                "mtu",
                if spec.mtu == 0 {
                    String::new()
                } else {
                    spec.mtu.to_string()
                },
            ),
            (
                "socks5_port",
                if spec.socks5_port == 0 {
                    String::new()
                } else {
                    spec.socks5_port.to_string()
                },
            ),
        ] {
            self.text.insert(key, input(value, window, cx));
        }
        for (key, value) in [
            ("dhcp", matches!(spec.ipv4, Some(Ipv4::Dhcp(true)))),
            ("no_listener", spec.no_listener),
            ("enable_exit_node", spec.enable_exit_node),
            ("no_tun", spec.no_tun),
            ("magic_dns", spec.magic_dns),
            ("public_ipv6_provider", spec.public_ipv6_provider),
            ("latency_first", f.is_some_and(|f| f.latency_first)),
            (
                "disable_encryption",
                f.is_some_and(|f| f.disable_encryption),
            ),
            ("enable_kcp_proxy", f.is_some_and(|f| f.enable_kcp_proxy)),
            ("enable_quic_proxy", f.is_some_and(|f| f.enable_quic_proxy)),
            ("disable_p2p", f.is_some_and(|f| f.disable_p2p)),
            (
                "disable_udp_hole_punching",
                f.is_some_and(|f| f.disable_udp_hole_punching),
            ),
            (
                "relay_all_peer_rpc",
                f.is_some_and(|f| f.relay_all_peer_rpc),
            ),
            ("private_mode", f.is_some_and(|f| f.private_mode)),
            ("disable_ipv6", f.is_some_and(|f| f.disable_ipv6)),
            ("use_smoltcp", f.is_some_and(|f| f.use_smoltcp)),
            (
                "multi_thread",
                f.and_then(|f| f.multi_thread).unwrap_or(true),
            ),
            ("bind_device", f.and_then(|f| f.bind_device).unwrap_or(true)),
        ] {
            self.toggles.insert(key, value);
        }
        self.peers = spec
            .peers
            .iter()
            .map(|s| endpoint_row(s, host_backed, false, window, cx))
            .collect();
        self.listeners = spec
            .listeners
            .iter()
            .map(|s| endpoint_row(s, host_backed, false, window, cx))
            .collect();
        self.forwards = spec
            .port_forwards
            .iter()
            .map(|f| forward_row(Some(f), window, cx))
            .collect();
        self.proxy_cidrs = tokens("editor-proxy-cidrs", &spec.proxy_cidrs, window, cx);
        self.exit_nodes = tokens("editor-exit-nodes", &spec.exit_nodes, window, cx);
        self.capture_draft_baseline(cx);
    }

    pub(crate) fn reconcile_secret_capabilities(&mut self, store: &etd_app::StateStore) {
        use etd_app::{SyncState, pro::telemetry::LoadState};
        let scope = SecretScope::current(store);
        if scope.is_none() || scope != self.secret_scope {
            self.extended.clear_secrets();
            self.acl.clear_secrets();
            self.secret_scope = scope;
        }
        if self.secret_scope.is_none() {
            return;
        }
        // A resync or inventory read temporarily locks the controls. Keep the
        // buffers only within this same verified connection and core, and
        // still clear any capability explicitly removed from Welcome.
        let caps = if store.sync == SyncState::Stale || matches!(store.cores, LoadState::Loading) {
            if store.has_capability(etd_contract::capability::INSTANCES) {
                store
                    .negotiated
                    .as_ref()
                    .map(|welcome| welcome.capabilities.iter().map(String::as_str).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            etd_app::pro::fields::available_config_capabilities(store)
        };
        self.extended.clear_unavailable(&caps);
        if !caps.contains(&etd_contract::capability::CONFIG_ACL) {
            self.acl.clear_secrets();
        }
    }

    pub(crate) fn show_access_section(&self) {
        if let Some(index) = groups().iter().position(|(id, _, _)| *id == "editor-acl") {
            // The basic card is the scroll container's first section.
            self.scroll.scroll_to_top_of_item(index + 1);
        }
    }

    pub fn clear_secret(&mut self, window: &mut Window, cx: &mut App) {
        self.live_review = None;
        self.secret = SecretField::default();
        self.extended.clear_secrets();
        self.acl.clear_secrets();
        if !self.host_backed {
            self.secret.select(SecretMode::Set, window, cx);
        }
    }

    pub(super) fn checked(&self, key: &str) -> bool {
        self.toggles.get(key).copied().unwrap_or(false)
    }
    pub(super) fn value(&self, key: &str, cx: &App) -> String {
        self.text.get(key).map_or_else(String::new, |input| {
            input.read(cx).value().trim().to_owned()
        })
    }

    pub(crate) fn profile_spec(
        &self,
        existing: Option<&NetworkSpec>,
        cx: &App,
    ) -> Result<(InstanceId, SecretFreeSpec), String> {
        let mut spec = self.collect_spec(existing, cx)?;
        if self.acl.cleared {
            spec.acl = None;
        }
        if self.dns.cleared {
            spec.dns = None;
        }
        if let Some(level) = self.log_level {
            spec.console_log_level = level;
        }
        if self.wireguard.cleared {
            spec.vpn_portal = None;
        }
        Ok((
            self.editing_instance
                .clone()
                .unwrap_or_else(|| self.new_draft_id.clone()),
            SecretFreeSpec::new(spec),
        ))
    }

    fn collect_spec(
        &self,
        existing: Option<&NetworkSpec>,
        cx: &App,
    ) -> Result<NetworkSpec, String> {
        let mut spec = existing.unwrap_or(&self.original).clone();
        spec.network_name = self.value("network_name", cx);
        if spec.network_name.is_empty() {
            return Err(t!("UI3-editor.network_name_is_required").into());
        }
        spec.display_name = self.value("display_name", cx);
        spec.hostname = self.value("hostname", cx);
        let num = |key, label| parse_optional_u32(&self.value(key, cx), label);
        spec.mtu = num("mtu", t!("UI3-editor.mtu"))?;
        spec.socks5_port = num("socks5_port", t!("UI3-editor.socks5_port"))?;
        if spec.socks5_port > u16::MAX as u32 {
            return Err(t!("UI3-editor.port_out_of_range").into());
        }
        let cidr = self.value("ipv4_cidr", cx);
        spec.ipv4 = if self.checked("dhcp") {
            Some(Ipv4::Dhcp(true))
        } else if !cidr.is_empty() {
            Some(Ipv4::Ipv4Cidr(cidr))
        } else if matches!(self.original.ipv4, Some(Ipv4::Dhcp(false))) {
            Some(Ipv4::Dhcp(false))
        } else {
            None
        };
        spec.peers = endpoint_values(&self.peers, cx)?;
        spec.no_listener = self.checked("no_listener");
        spec.listeners = if spec.no_listener {
            Vec::new()
        } else {
            endpoint_values(&self.listeners, cx)?
        };
        if spec.proxy_networks.is_none() {
            spec.proxy_cidrs = self.proxy_cidrs.read(cx).values_for_submit(cx);
        }
        spec.exit_nodes = self.exit_nodes.read(cx).values_for_submit(cx);
        spec.enable_exit_node = self.checked("enable_exit_node");
        spec.no_tun = self.checked("no_tun");
        spec.magic_dns = self.checked("magic_dns");
        spec.public_ipv6_provider = self.checked("public_ipv6_provider");
        spec.port_forwards = self
            .forwards
            .iter()
            .map(|row| {
                let protocol = match row.protocol {
                    Some(0) => TransportProtocol::Tcp,
                    Some(1) => TransportProtocol::Udp,
                    _ => return Err(t!("UI3-editor.forward_protocol_invalid").into()),
                };
                let bind = row.bind.read(cx).value().trim().to_owned();
                let destination = row.destination.read(cx).value().trim().to_owned();
                if bind.parse::<SocketAddr>().is_err() || destination.parse::<SocketAddr>().is_err()
                {
                    return Err(t!("UI3-editor.forward_address_invalid").into());
                }
                Ok(PortForward {
                    protocol: protocol as i32,
                    bind,
                    destination,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let old = self.original.flags.as_ref();
        let flags = spec.flags.get_or_insert_default();
        flags.latency_first = self.checked("latency_first");
        flags.disable_encryption = self.checked("disable_encryption");
        flags.enable_kcp_proxy = self.checked("enable_kcp_proxy");
        flags.enable_quic_proxy = self.checked("enable_quic_proxy");
        flags.disable_p2p = self.checked("disable_p2p");
        flags.disable_udp_hole_punching = self.checked("disable_udp_hole_punching");
        flags.relay_all_peer_rpc = self.checked("relay_all_peer_rpc");
        flags.private_mode = self.checked("private_mode");
        flags.disable_ipv6 = self.checked("disable_ipv6");
        flags.use_smoltcp = self.checked("use_smoltcp");
        flags.compression = self
            .compression
            .and_then(|index| COMPRESSION.get(index))
            .ok_or_else(|| t!("UI3-editor.compression_invalid").to_owned())?
            .to_string();
        if self.checked("multi_thread") != old.and_then(|f| f.multi_thread).unwrap_or(true) {
            flags.multi_thread = Some(self.checked("multi_thread"));
        }
        if self.checked("bind_device") != old.and_then(|f| f.bind_device).unwrap_or(true) {
            flags.bind_device = Some(self.checked("bind_device"));
        }
        if self.original.flags.is_none() && *flags == NetworkFlags::default() {
            spec.flags = None;
        }
        Ok(spec)
    }

    /// First Apply never keeps a secret for an instance absent from the host.
    pub fn build_draft(
        &mut self,
        desired: Desired,
        host_spec: Option<&NetworkSpec>,
        tun_available: bool,
        available_caps: &[&str],
        window: &mut Window,
        cx: &mut App,
    ) -> Result<ApplyDraft, String> {
        let draft = self.collect_draft(desired, host_spec, tun_available, available_caps, cx)?;
        self.clear_secret(window, cx);
        self.validation_error = None;
        Ok(draft)
    }

    fn portal_has_secret(&self, stored: Option<&NetworkSpec>, cx: &App) -> bool {
        match self.secret.mode() {
            SecretMode::Keep => {
                self.host_backed
                    && stored.is_some_and(|spec| {
                        spec.network_secret_set
                            && spec.network_name == self.value("network_name", cx)
                    })
            }
            SecretMode::Set => self
                .secret
                .replacement()
                .is_some_and(|s| !s.read(cx).value().is_empty()),
            SecretMode::Clear => false,
        }
    }

    fn collect_draft(
        &mut self,
        desired: Desired,
        host_spec: Option<&NetworkSpec>,
        tun_available: bool,
        available_caps: &[&str],
        cx: &App,
    ) -> Result<ApplyDraft, String> {
        if let Some(rows) = extended_apply_locked_rows(&self.original, host_spec) {
            let rows = rows
                .into_iter()
                .filter(|row| {
                    let Availability::Core(cap) = row.availability else {
                        return false;
                    };
                    !available_caps.contains(&cap)
                        && !(cap == etd_contract::capability::CONFIG_CONSOLE_LOG_LEVEL
                            && self.log_level == Some(None))
                        && !(cap == etd_contract::capability::CONFIG_ACL && self.acl.cleared)
                        && !(cap == etd_contract::capability::CONFIG_DNS && self.dns.cleared)
                        && !(cap == etd_contract::capability::CONFIG_VPN_PORTAL
                            && self.wireguard.cleared)
                })
                .collect::<Vec<_>>();
            if !rows.is_empty() {
                let settings = rows
                    .into_iter()
                    .map(field_label)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(t!("UI3-editor.extended_apply_locked", settings = settings));
            }
        }
        let instance_id = self
            .editing_instance
            .clone()
            .unwrap_or_else(|| self.new_draft_id.clone());
        let mut clean = self.collect_spec(host_spec, cx)?;
        if let Some(level) = self.log_level {
            if self.host_backed
                && self.original.console_log_level
                    != host_spec.and_then(|spec| spec.console_log_level)
            {
                return Err(t!("error.revision_conflict").into());
            }
            if level.is_some()
                && !available_caps.contains(&etd_contract::capability::CONFIG_CONSOLE_LOG_LEVEL)
            {
                return Err(t!("CA-ui.awaiting_verification").into());
            }
            clean.console_log_level = level;
        }
        if !tun_available {
            clean.no_tun = true;
        }
        let same_identity = self.host_backed
            && host_spec.is_some_and(|current| current.network_name == clean.network_name)
            && self.secret.mode() == SecretMode::Keep;
        self.dns.collect(&mut clean, available_caps, cx)?;
        let mut extended_secrets =
            self.extended
                .collect(&mut clean, available_caps, same_identity, cx)?;
        if self.host_backed && host_spec.and_then(|s| s.acl.as_ref()) != self.original.acl.as_ref()
        {
            return Err(t!("CB-acl.changed").into());
        }
        if self.acl.cleared {
            clean.acl = None;
        } else if self.acl.present {
            if !available_caps.contains(&etd_contract::capability::CONFIG_ACL) {
                return Err(t!("CA-ui.awaiting_verification").into());
            }
            let (policy, secrets) = self.acl.collect(same_identity, cx)?;
            clean.acl = policy;
            extended_secrets.acl = secrets;
        }
        let has_secret = self.portal_has_secret(host_spec, cx);
        self.wireguard
            .collect(&mut clean, available_caps, has_secret, cx)?;
        if clean.proxy_networks.is_none() {
            clean.proxy_cidrs = self.proxy_cidrs.read(cx).values_for_submit(cx);
        }
        let mut needed = etd_contract::configured_capabilities(&clean);
        if self.acl.cleared {
            needed.push(etd_contract::capability::CONFIG_ACL);
        }
        needed.extend(etd_contract::configured_capabilities(&self.original));
        if let Some(current) = host_spec {
            needed.extend(etd_contract::configured_capabilities(current));
        }
        let mut spec = SecretFreeSpec::new(clean);
        if !spec.declare_understood_capabilities(&needed) {
            return Err(t!("CA-ui.awaiting_verification").into());
        }
        for row in &self.peers {
            if row.clear {
                let value = row.value.read(cx).value();
                let peer = value.trim();
                if row.original.as_deref() != Some(peer)
                    || !host_spec.is_some_and(|current| {
                        current
                            .peers
                            .iter()
                            .filter(|uri| uri.as_str() == peer)
                            .count()
                            == 1
                    })
                    || !spec.request_peer_credential_clear(peer)
                {
                    return Err(t!("UI3-editor.clear_endpoint_changed").into());
                }
            }
        }
        let secret = match self.secret.mode() {
            SecretMode::Keep if self.host_backed && host_spec.is_some() => SecretInput::Keep,
            SecretMode::Keep => return Err(t!("UI3-editor.first_secret_choice").into()),
            SecretMode::Clear => SecretInput::Clear,
            SecretMode::Set => {
                let raw = self
                    .secret
                    .replacement()
                    .map(|input| input.read(cx).value().to_string())
                    .unwrap_or_default();
                if raw.is_empty() {
                    return Err(t!("UI3-editor.secret_required_new").into());
                }
                SecretInput::Set(Secret::new(raw))
            }
        };
        Ok(ApplyDraft {
            instance_id,
            spec,
            secret,
            extended_secrets,
            desired,
        })
    }
}

fn endpoint_values(rows: &[EndpointRow], cx: &App) -> Result<Vec<String>, String> {
    rows.iter()
        .filter_map(|row| {
            let uri = row.value.read(cx).value().trim().to_owned();
            (!uri.is_empty()).then(|| {
                if etd_contract::without_uri_userinfo(&uri) != uri {
                    Err(t!("UI3-editor.uri_credentials_locked").into())
                } else {
                    Ok(uri)
                }
            })
        })
        .collect()
}

fn parse_optional_u32(raw: &str, label: &str) -> Result<u32, String> {
    if raw.trim().is_empty() {
        return Ok(0);
    }
    raw.parse::<u32>()
        .map_err(|_| t!("UI3-editor.nonnegative_required", label = label))
}

pub(super) fn is_local(view: &MainView, cx: &App) -> bool {
    view.controller
        .model
        .read(cx)
        .can_save_local_profile(view.editor.editing_instance.as_ref())
}

pub(super) fn can_edit(view: &MainView, cx: &App) -> bool {
    let model = view.controller.model.read(cx);
    model.can_save_local_profile(view.editor.editing_instance.as_ref())
        || model.can_apply_editor(view.editor.editing_instance.as_ref())
}

fn can_clear(v: &MainView, cx: &App) -> bool {
    let model = v.controller.model.read(cx);
    let id = v.editor.editing_instance.as_ref();
    model.can_save_local_profile(id)
        || (model.can_apply_editor(id)
            && model
                .store
                .negotiated
                .as_ref()
                .is_some_and(|welcome| welcome.minor >= 2))
}

pub(super) fn field_label(row: &FieldRow) -> &'static str {
    // Resolve the registry's stable translation keys through literal calls so
    // the exact-use catalog check can validate them.
    match row.i18n_key {
        "field.display_name" => t!("UI3-editor.field.display_name"),
        "field.network_name" => t!("UI3-editor.field.network_name"),
        "field.network_secret" => t!("UI3-editor.field.network_secret"),
        "field.secure_mode" => t!("UI3-editor.field.secure_mode"),
        "field.private_key" => t!("UI3-editor.field.private_key"),
        "field.public_key" => t!("UI3-editor.field.public_key"),
        "field.credential" => t!("UI3-editor.field.credential"),
        "field.hostname" => t!("UI3-editor.field.hostname"),
        "field.ipv4_cidr" => t!("UI3-editor.field.ipv4_cidr"),
        "field.dhcp" => t!("UI3-editor.field.dhcp"),
        "field.dhcp_ipv4_cidr" => t!("UI3-editor.field.dhcp_ipv4_cidr"),
        "field.ipv6_cidr" => t!("UI3-editor.field.ipv6_cidr"),
        "field.dhcpv6" => t!("UI3-editor.field.dhcpv6"),
        "field.public_ipv6_provider" => t!("UI3-editor.field.public_ipv6_provider"),
        "field.ipv6_public_addr_auto" => t!("UI3-editor.field.ipv6_public_addr_auto"),
        "field.ipv6_public_addr_prefix" => t!("UI3-editor.field.ipv6_public_addr_prefix"),
        "field.mtu" => t!("UI3-editor.field.mtu"),
        "field.peers" => t!("UI3-editor.field.peers"),
        "field.listeners" => t!("UI3-editor.field.listeners"),
        "field.no_listener" => t!("UI3-editor.field.no_listener"),
        "field.mapped_listeners" => t!("UI3-editor.field.mapped_listeners"),
        "field.default_protocol" => t!("UI3-editor.field.default_protocol"),
        "field.stun_servers" => t!("UI3-editor.field.stun_servers"),
        "field.stun_servers_v6" => t!("UI3-editor.field.stun_servers_v6"),
        "field.tcp_stun_servers" => t!("UI3-editor.field.tcp_stun_servers"),
        "field.socket_mark" => t!("UI3-editor.field.socket_mark"),
        "field.bind_device" => t!("UI3-editor.field.bind_device"),
        "field.proxy_cidrs" => t!("UI3-editor.field.proxy_cidrs"),
        "field.proxy_networks" => t!("UI3-editor.field.proxy_networks"),
        "field.proxy_forward_by_system" => t!("UI3-editor.field.proxy_forward_by_system"),
        "field.manual_routes" => t!("UI3-editor.field.manual_routes"),
        "field.exit_nodes" => t!("UI3-editor.field.exit_nodes"),
        "field.enable_exit_node" => t!("UI3-editor.field.enable_exit_node"),
        "field.socks5_port" => t!("UI3-editor.field.socks5_port"),
        "field.port_forwards" => t!("UI3-editor.field.port_forwards"),
        "field.udp_broadcast_relay" => t!("UI3-editor.field.udp_broadcast_relay"),
        "field.magic_dns" => t!("UI3-editor.field.magic_dns"),
        "field.magic_dns_domain" => t!("UI3-editor.field.magic_dns_domain"),
        "field.magic_dns_records" => t!("UI3-editor.field.magic_dns_records"),
        "field.vpn_portal" => t!("UI3-editor.field.vpn_portal"),
        "field.vpn_portal_listen" => t!("UI3-editor.field.vpn_portal_listen"),
        "field.vpn_portal_private_key" => t!("UI3-editor.field.vpn_portal_private_key"),
        "field.vpn_portal_clients" => t!("UI3-editor.field.vpn_portal_clients"),
        "field.acl" => t!("UI3-editor.field.acl"),
        "field.tcp_whitelist" => t!("UI3-editor.field.tcp_whitelist"),
        "field.udp_whitelist" => t!("UI3-editor.field.udp_whitelist"),
        "field.managed_credentials" => t!("UI3-editor.field.managed_credentials"),
        "field.relay_all_peer_rpc" => t!("UI3-editor.field.relay_all_peer_rpc"),
        "field.disable_relay_data" => t!("UI3-editor.field.disable_relay_data"),
        "field.prefer_peer_relay" => t!("UI3-editor.field.prefer_peer_relay"),
        "field.relay_network_whitelist" => t!("UI3-editor.field.relay_network_whitelist"),
        "field.disable_relay_kcp" => t!("UI3-editor.field.disable_relay_kcp"),
        "field.disable_relay_quic" => t!("UI3-editor.field.disable_relay_quic"),
        "field.enable_relay_foreign_network_kcp" => {
            t!("UI3-editor.field.enable_relay_foreign_network_kcp")
        }
        "field.enable_relay_foreign_network_quic" => {
            t!("UI3-editor.field.enable_relay_foreign_network_quic")
        }
        "field.foreign_relay_bps_limit" => t!("UI3-editor.field.foreign_relay_bps_limit"),
        "field.private_mode" => t!("UI3-editor.field.private_mode"),
        "field.disable_p2p" => t!("UI3-editor.field.disable_p2p"),
        "field.disable_udp_hole_punching" => t!("UI3-editor.field.disable_udp_hole_punching"),
        "field.disable_tcp_hole_punching" => t!("UI3-editor.field.disable_tcp_hole_punching"),
        "field.disable_sym_hole_punching" => t!("UI3-editor.field.disable_sym_hole_punching"),
        "field.p2p_only" => t!("UI3-editor.field.p2p_only"),
        "field.lazy_p2p" => t!("UI3-editor.field.lazy_p2p"),
        "field.need_p2p" => t!("UI3-editor.field.need_p2p"),
        "field.disable_upnp" => t!("UI3-editor.field.disable_upnp"),
        "field.latency_first" => t!("UI3-editor.field.latency_first"),
        "field.multi_thread" => t!("UI3-editor.field.multi_thread"),
        "field.multi_thread_count" => t!("UI3-editor.field.multi_thread_count"),
        "field.disable_encryption" => t!("UI3-editor.field.disable_encryption"),
        "field.encryption_algorithm" => t!("UI3-editor.field.encryption_algorithm"),
        "field.console_log_level" => t!("UI3-editor.field.console_log_level"),
        "field.compression" => t!("UI3-editor.field.compression"),
        "field.enable_kcp_proxy" => t!("UI3-editor.field.enable_kcp_proxy"),
        "field.disable_kcp_input" => t!("UI3-editor.field.disable_kcp_input"),
        "field.enable_quic_proxy" => t!("UI3-editor.field.enable_quic_proxy"),
        "field.disable_quic_input" => t!("UI3-editor.field.disable_quic_input"),
        "field.enable_udp_fec" => t!("UI3-editor.field.enable_udp_fec"),
        "field.enable_udp_fec_kcp" => t!("UI3-editor.field.enable_udp_fec_kcp"),
        "field.enable_udp_fec_quic" => t!("UI3-editor.field.enable_udp_fec_quic"),
        "field.use_smoltcp" => t!("UI3-editor.field.use_smoltcp"),
        "field.no_tun" => t!("UI3-editor.field.no_tun"),
        "field.disable_ipv6" => t!("UI3-editor.field.disable_ipv6"),
        "field.instance_recv_bps_limit" => t!("UI3-editor.field.instance_recv_bps_limit"),
        _ => row.i18n_key,
    }
}

fn field_help(id: &str) -> Option<&'static str> {
    Some(match id {
        "display_name" => t!("UI3-editor.help.display_name"),
        "network_name" => t!("UI3-editor.help.network_name"),
        _ => return None,
    })
}

fn switch_help(id: &str) -> Option<&'static str> {
    Some(match id {
        "dhcp" => t!("UI3-editor.help.dhcp"),
        "no_listener" => t!("UI3-editor.help.no_listener"),
        "enable_exit_node" => t!("UI3-editor.help.enable_exit_node"),
        "no_tun" => t!("UI3-editor.help.no_tun"),
        "magic_dns" => t!("UI3-editor.help.magic_dns"),
        "public_ipv6_provider" => t!("UI3-editor.help.public_ipv6_provider"),
        "latency_first" => t!("UI3-editor.help.latency_first"),
        "disable_encryption" => t!("UI3-editor.help.disable_encryption"),
        "enable_kcp_proxy" => t!("UI3-editor.help.enable_kcp_proxy"),
        "enable_quic_proxy" => t!("UI3-editor.help.enable_quic_proxy"),
        "disable_p2p" => t!("UI3-editor.help.disable_p2p"),
        "disable_udp_hole_punching" => t!("UI3-editor.help.disable_udp_hole_punching"),
        "relay_all_peer_rpc" => t!("UI3-editor.help.relay_all_peer_rpc"),
        "private_mode" => t!("UI3-editor.help.private_mode"),
        "disable_ipv6" => t!("UI3-editor.help.disable_ipv6"),
        "use_smoltcp" => t!("UI3-editor.help.use_smoltcp"),
        "multi_thread" => t!("UI3-editor.help.multi_thread"),
        "bind_device" => t!("UI3-editor.help.bind_device"),
        _ => return None,
    })
}

fn editor_label(row: &FieldRow, view: &MainView, cx: &App) -> &'static str {
    if row.id == "network_name"
        && view
            .editor
            .editing_instance
            .as_ref()
            .is_some_and(|id| view.controller.model.read(cx).simple_instance.as_ref() == Some(id))
    {
        t!("UI3-editor.room_network_name")
    } else {
        field_label(row)
    }
}

fn extended_apply_locked_rows(
    original: &NetworkSpec,
    host_spec: Option<&NetworkSpec>,
) -> Option<Vec<&'static FieldRow>> {
    let original_caps = etd_contract::configured_capabilities(original);
    let current_caps = host_spec
        .map(etd_contract::configured_capabilities)
        .unwrap_or_default();
    if original_caps.is_empty() && current_caps.is_empty() {
        return None;
    }
    Some(FIELDS.iter().filter(|row| {
        matches!(row.availability, Availability::Core(cap) if original_caps.contains(&cap) || current_caps.contains(&cap))
            && (locked_value(original, row.id).is_some_and(|(_, active)| active)
                || host_spec.and_then(|spec| locked_value(spec, row.id)).is_some_and(|(_, active)| active))
    }).collect())
}

// Only typed, non-secret values are displayed. Write-only fields expose presence
// hints, never the material itself. The active bit distinguishes an explicit
// setting (including an empty list/default) from an inherited default.
fn locked_value(spec: &NetworkSpec, id: &str) -> Option<(String, bool)> {
    use etd_contract::v1::secure_mode::KeySource;
    let empty = NetworkFlags::default();
    let flags = spec.flags.as_ref().unwrap_or(&empty);
    let toggle = |value: bool| {
        (
            if value {
                t!("UI3-editor.value_on")
            } else {
                t!("UI3-editor.value_off")
            }
            .to_owned(),
            value,
        )
    };
    let presence = |value: bool| {
        (
            if value {
                t!("UI3-editor.value_set")
            } else {
                t!("UI3-editor.value_unset")
            }
            .to_owned(),
            value,
        )
    };
    let none = || t!("UI3-editor.value_default").to_owned();
    let opt = |value: Option<&str>| {
        (
            value.map_or_else(none, |value| {
                if value.is_empty() {
                    t!("UI3-editor.value_empty").to_owned()
                } else {
                    value.to_owned()
                }
            }),
            value.is_some(),
        )
    };
    let list = |value: &[String], active: bool| {
        let values = value
            .iter()
            .map(|value| etd_contract::without_uri_userinfo(value))
            .collect::<Vec<_>>();
        (
            if !active {
                none()
            } else if values.is_empty() {
                t!("UI3-editor.value_empty").to_owned()
            } else {
                values.join(", ")
            },
            active,
        )
    };
    let key = spec
        .secure_mode
        .as_ref()
        .and_then(|mode| mode.key_source.as_ref());
    let keys = match key {
        Some(KeySource::OwnKeys(keys)) => Some(keys),
        _ => None,
    };
    macro_rules! number {
        ($field:ident) => {{
            let value = flags.$field;
            (value.map_or_else(none, |v| v.to_string()), value.is_some())
        }};
    }
    macro_rules! wrapped {
        ($field:ident) => {{
            let value = spec.$field.as_ref();
            list(
                value.map_or(&[], |value| value.values.as_slice()),
                value.is_some(),
            )
        }};
    }
    Some(match id {
        "acl" => (
            spec.acl.as_ref().map_or_else(none, |a| {
                t!(
                    "CB-acl.counts",
                    chains = a.chains.len(),
                    rules = a.chains.iter().map(|c| c.rules.len()).sum::<usize>(),
                    groups = a.declares.len()
                )
            }),
            spec.acl.is_some(),
        ),
        "console_log_level" => (
            super::logs::level_label(spec.console_log_level).into(),
            spec.console_log_level.is_some(),
        ),
        "secure_mode" => toggle(spec.secure_mode.is_some()),
        "private_key" => presence(keys.is_some_and(|keys| keys.private_key_set)),
        "public_key" => presence(keys.is_some_and(|keys| keys.public_key_set)),
        "credential" => (
            presence(matches!(key, Some(KeySource::Credential(value)) if value.secret_set)).0,
            matches!(key, Some(KeySource::Credential(_))),
        ),
        "dhcp_ipv4_cidr" => opt(spec.dhcp_ipv4_cidr.as_deref()),
        "ipv6_cidr" => opt(spec.ipv6_cidr.as_deref()),
        "mapped_listeners" => list(&spec.mapped_listeners, !spec.mapped_listeners.is_empty()),
        "default_protocol" => opt(flags.default_protocol.as_deref()),
        "stun_servers" => wrapped!(stun_servers),
        "stun_servers_v6" => wrapped!(stun_servers_v6),
        "tcp_stun_servers" => wrapped!(tcp_stun_servers),
        "proxy_networks" => {
            let active = spec.proxy_networks.is_some();
            let value = spec
                .proxy_networks
                .as_ref()
                .map(|networks| {
                    networks
                        .values
                        .iter()
                        .map(|network| match &network.mapped_cidr {
                            Some(mapped) => format!("{} → {mapped}", network.cidr),
                            None => network.cidr.clone(),
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            list(&value, active)
        }
        "magic_dns_domain" => (
            spec.dns
                .as_ref()
                .and_then(|dns| dns.domain.clone())
                .unwrap_or_else(none),
            spec.dns.is_some(),
        ),
        "magic_dns_records" => (
            spec.dns.as_ref().map_or_else(none, |dns| {
                t!("UI3-editor.value_count", count = dns.zones.len())
            }),
            spec.dns.is_some(),
        ),
        "vpn_portal" => (
            spec.vpn_portal
                .as_ref()
                .map_or_else(none, |portal| toggle(portal.enabled).0),
            spec.vpn_portal.is_some(),
        ),
        "vpn_portal_listen" => (
            spec.vpn_portal
                .as_ref()
                .map_or_else(none, |portal| portal.listen_socket.clone()),
            spec.vpn_portal.is_some(),
        ),
        "vpn_portal_clients" => (
            spec.vpn_portal.as_ref().map_or_else(none, |portal| {
                t!("UI3-editor.value_count", count = portal.devices.len())
            }),
            spec.vpn_portal.is_some(),
        ),
        "manual_routes" => wrapped!(manual_routes),
        "tcp_whitelist" => list(&spec.tcp_whitelist, !spec.tcp_whitelist.is_empty()),
        "udp_whitelist" => list(&spec.udp_whitelist, !spec.udp_whitelist.is_empty()),
        "managed_credentials" => {
            let active = spec.managed_credentials.is_some();
            let count = spec
                .managed_credentials
                .as_ref()
                .map_or(0, |value| value.values.len());
            (
                if active {
                    t!("UI3-editor.value_count", count = count)
                } else {
                    none()
                },
                active,
            )
        }
        "relay_network_whitelist" => wrapped!(relay_network_whitelist),
        "foreign_relay_bps_limit" => number!(foreign_relay_bps_limit),
        "instance_recv_bps_limit" => number!(instance_recv_bps_limit),
        "multi_thread_count" => number!(multi_thread_count),
        "encryption_algorithm" => opt(flags.encryption_algorithm.as_deref()),
        "p2p_only" => toggle(flags.p2p_only),
        "lazy_p2p" => toggle(flags.lazy_p2p),
        "need_p2p" => toggle(flags.need_p2p),
        "disable_tcp_hole_punching" => toggle(flags.disable_tcp_hole_punching),
        "disable_sym_hole_punching" => toggle(flags.disable_sym_hole_punching),
        "disable_upnp" => toggle(flags.disable_upnp),
        "disable_relay_data" => toggle(flags.disable_relay_data),
        "prefer_peer_relay" => toggle(flags.prefer_peer_relay),
        "disable_relay_kcp" => toggle(flags.disable_relay_kcp),
        "disable_relay_quic" => toggle(flags.disable_relay_quic),
        "enable_relay_foreign_network_kcp" => toggle(flags.enable_relay_foreign_network_kcp),
        "enable_relay_foreign_network_quic" => toggle(flags.enable_relay_foreign_network_quic),
        "disable_kcp_input" => toggle(flags.disable_kcp_input),
        "disable_quic_input" => toggle(flags.disable_quic_input),
        "enable_udp_fec" => toggle(flags.enable_udp_fec),
        "enable_udp_fec_kcp" => toggle(flags.enable_udp_fec_kcp),
        "enable_udp_fec_quic" => toggle(flags.enable_udp_fec_quic),
        _ => return None,
    })
}

pub(super) fn locked_reason(row: &FieldRow, view: &MainView, cx: &App) -> Option<&'static str> {
    match row.availability {
        Availability::Locked => Some(t!("UI3-editor.lock_contract")),
        Availability::Core(_) if is_local(view, cx) => Some(t!("CA-ui.awaiting_verification")),
        Availability::Core(_) => {
            let store = &view.controller.model.read(cx).store;
            (row.state(
                store,
                etd_app::pro::fields::selected_config_core(store),
                &[],
            ) != FieldState::Available)
                .then(|| t!("CA-ui.awaiting_verification"))
        }
        _ if is_local(view, cx) => None,
        _ => {
            let store = &view.controller.model.read(cx).store;
            match row.state(store, None, &[]) {
                FieldState::UnsupportedByCoreOrHost => Some(t!("UI3-editor.lock_capability")),
                _ => None,
            }
        }
    }
}

/// Rows shown in the basic card ahead of the groups; their groups omit them.
const BASIC_ROWS: [&str; 6] = [
    "display_name",
    "network_name",
    "network_secret",
    "ipv4_cidr",
    "dhcp",
    "peers",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Basic,
    Rest,
}

/// A group's rows outside the basic card.
pub(super) fn rows(
    group: FieldGroup,
    view: &MainView,
    cx: &mut Context<MainView>,
    custom: impl FnMut(&'static FieldRow, &MainView, &mut Context<MainView>) -> Option<AnyElement>,
) -> Vec<AnyElement> {
    rows_part(group, Part::Rest, view, cx, custom)
}

#[inline(never)]
pub(super) fn rows_part(
    group: FieldGroup,
    part: Part,
    view: &MainView,
    cx: &mut Context<MainView>,
    mut custom: impl FnMut(&'static FieldRow, &MainView, &mut Context<MainView>) -> Option<AnyElement>,
) -> Vec<AnyElement> {
    let mut result = Vec::new();
    for row in FIELDS
        .iter()
        .filter(|row| row.group == group && BASIC_ROWS.contains(&row.id) == (part == Part::Basic))
    {
        let model = view.controller.model.read(cx);
        // A text row shows a host rejection as its own invalid message; any
        // other row gets a compact InfoBar.
        let mut rejected = view
            .editor
            .editing_instance
            .as_ref()
            .or(Some(&view.editor.new_draft_id))
            .and_then(|id| model.apply_field_rejections.get(id))
            .filter(|rejection| {
                row.state(&model.store, None, &rejection.fields) == FieldState::RejectedByHost
            })
            .map(|rejection| {
                let reason = rejection
                    .acl
                    .as_ref()
                    .filter(|_| row.id == "acl")
                    .map_or_else(
                        || i18n::host::error_summary(rejection.code).to_owned(),
                        |issue| issue.message(),
                    );
                SharedString::from(t!("UI3-editor.rejected_by_host", reason = reason))
            });
        if row.id == "managed_credentials" && locked_reason(row, view, cx).is_none() {
            result.extend(extended::render_managed(row, view, cx));
            result.extend(rejected.map(|message| rejection_bar(row, message, cx)));
            continue;
        }
        let control =
            custom(row, view, cx).unwrap_or_else(|| standard_row(row, view, &mut rejected, cx));
        let rejection = rejected.map(|message| rejection_bar(row, message, cx));
        if matches!(
            row.id,
            "network_secret" | "peers" | "listeners" | "port_forwards"
        ) {
            result.push(control);
            result.extend(rejection);
            continue;
        }
        let wrapper = div()
            .id(SharedString::from(format!("editor-row-{}", row.id)))
            .test_support()
            .aria_label(editor_label(row, view, cx));
        let wrapper = if row.id == "acl" {
            wrapper.children(rejection).child(control)
        } else {
            wrapper.child(control).children(rejection)
        };
        result.push(wrapper.into_any_element());
    }
    result
}

#[inline(never)]
fn rejection_bar(row: &FieldRow, message: SharedString, cx: &App) -> AnyElement {
    FluentInfoBar::new(
        SharedString::from(format!("editor-rejected-{}", row.id)),
        InfoSeverity::Error,
        message,
    )
    .render(cx)
}

#[inline(never)]
fn standard_row(
    row: &'static FieldRow,
    view: &MainView,
    rejected: &mut Option<SharedString>,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let label = editor_label(row, view, cx);
    let locked = locked_reason(row, view, cx);
    let writable = can_edit(view, cx);
    if locked.is_none()
        && let Some(element) = extended::ExtendedEditor::render(row, view, rejected, cx)
    {
        return element;
    }
    if row.id == "compression" {
        return select_choice(
            view,
            ChoiceTarget::Compression,
            label,
            view.editor.compression,
            writable && locked.is_none(),
            cx,
        );
    }
    if let Some(input) = view.editor.text.get(row.id) {
        let id = SharedString::from(format!("editor-{}", row.id.replace('_', "-")));
        let help = field_help(row.id).map(SharedString::from);
        let status = if let Some(reason) = locked {
            InputStatus::Locked(reason.into())
        } else if !writable || (row.id == "ipv4_cidr" && view.editor.checked("dhcp")) {
            InputStatus::ReadOnly
        } else if let Some(message) = rejected.take() {
            InputStatus::Invalid(message)
        } else {
            InputStatus::Editable
        };
        // Whole numbers are NumberBoxes; save still validates what is typed.
        let range = match row.id {
            "mtu" => Some((0., f64::from(u32::MAX))),
            "socks5_port" => Some((0., f64::from(u16::MAX))),
            _ => None,
        };
        return match range {
            Some(range) => number_field(id, label, help, input, status, range, cx),
            None => field(id, label, help, input, status, cx),
        };
    }
    if view.editor.toggles.contains_key(row.id) {
        let id = row.id;
        let checked = view.editor.checked(id) || (id == "no_tun" && locked.is_some());
        let switch = fluent_switch(
            SharedString::from(format!("editor-{}", id.replace('_', "-"))),
            label,
            checked,
            !writable || locked.is_some(),
            cx.listener(move |this, value, _, cx| {
                if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                    this.editor.toggles.insert(id, *value);
                    cx.notify();
                }
            }),
        );
        return div()
            .flex()
            .flex_col()
            .gap_1()
            .child(switch)
            .children(switch_help(row.id).map(|help| {
                div()
                    .text_sm()
                    .text_color(crate::theme::text_secondary(cx))
                    .child(help)
            }))
            .children(locked.map(|reason| {
                div()
                    .text_sm()
                    .text_color(crate::theme::text_secondary(cx))
                    .child(reason)
            }))
            .into_any_element();
    }
    let model = view.controller.model.read(cx);
    let current = view
        .editor
        .editing_instance
        .as_ref()
        .and_then(|id| model.store.instance(id))
        .and_then(|entry| entry.desired.as_ref())
        .and_then(|desired| desired.spec.as_ref())
        .unwrap_or(&view.editor.original);
    let value = locked_value(current, row.id).map(|(value, _)| value);
    locked_row(
        row,
        locked.unwrap_or(t!("UI3-editor.lock_contract")),
        value,
        cx,
    )
}

pub(super) fn locked_row(
    row: &FieldRow,
    reason: &'static str,
    value: Option<String>,
    cx: &App,
) -> AnyElement {
    use gpui_kit::component::{Icon, Sizable as _};
    let value = value
        .map(SharedString::from)
        .unwrap_or_else(|| t!("UI3-editor.value_default").into());
    div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    Icon::default()
                        .path("fluent/person-lock.svg")
                        .with_size(Size::Small),
                )
                .child(div().flex_1().min_w_0().child(field_label(row))),
        )
        .child(
            div()
                .id(SharedString::from(format!("editor-current-{}", row.id)))
                .test_support()
                .aria_label(value.clone())
                .text_sm()
                .child(value),
        )
        .child(
            div()
                .text_sm()
                .text_color(crate::theme::text_secondary(cx))
                .child(reason),
        )
        .into_any_element()
}

type GroupRender = fn(&MainView, &mut Context<MainView>) -> Vec<AnyElement>;
fn groups() -> [(&'static str, &'static str, GroupRender); 11] {
    [
        (
            "editor-identity",
            t!("UI3-editor.group.identity"),
            identity::render,
        ),
        (
            "editor-address",
            t!("UI3-editor.group.address"),
            address::render,
        ),
        (
            "editor-peers-group",
            t!("UI3-editor.group.listeners"),
            peers::render,
        ),
        (
            "editor-routes",
            t!("UI3-editor.group.routes"),
            routes::render,
        ),
        (
            "editor-services",
            t!("UI3-editor.group.services"),
            services::render,
        ),
        ("editor-dns", t!("UI3-editor.group.dns"), dns::render),
        (
            "editor-wireguard",
            t!("UI3-editor.group.wireguard"),
            wireguard::render,
        ),
        ("editor-acl", t!("UI3-editor.group.access"), acl::render),
        ("editor-relay", t!("UI3-editor.group.relay"), relay::render),
        ("editor-p2p", t!("UI3-editor.group.p2p"), p2p::render),
        (
            "editor-performance",
            t!("UI3-editor.group.performance"),
            performance::render,
        ),
    ]
}

#[inline(never)]
pub fn render_editor(
    view: &MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let model = view.controller.model.read(cx);
    let local = model.can_save_local_profile(view.editor.editing_instance.as_ref());
    let can_apply = model.can_apply_editor(view.editor.editing_instance.as_ref());
    let is_edit = view.editor.editing_instance.is_some();
    let title = if is_edit {
        t!("UI3-editor.edit_network_configuration")
    } else {
        t!("UI3-editor.new_network_configuration")
    };
    let header = render_editor_header(title, view.editor.host_backed, local, can_apply, cx);
    let groups = groups();
    let mut names = vec![t!("UI3-editor.basic")];
    names.extend(groups.iter().map(|(_, title, _)| *title));
    let toc = table_of_contents(
        "editor-toc",
        t!("UI3-editor.contents"),
        &names,
        &view.editor.scroll,
        cx,
    );
    let toc_toggle: Handler = Rc::new(cx.listener(|this, _, _, cx| {
        this.editor.toc_open = !this.editor.toc_open;
        cx.notify();
    }));
    let (top_toc, left_toc) = if view.editor.wide_toc {
        (
            None,
            Some(
                scroll_viewer_area(
                    "editor-toc-rail",
                    ScrollSize::Fill,
                    &scroll_handle("editor-toc-rail", window, cx),
                    div().p_2().child(toc),
                    cx,
                )
                .w(px(184.))
                .flex_none()
                .into_any_element(),
            ),
        )
    } else {
        (
            Some(expander(
                "editor-toc-expander",
                t!("UI3-editor.contents"),
                scroll_viewer_area(
                    "editor-toc-scroll",
                    ScrollSize::Fit(Some(200.)),
                    &scroll_handle("editor-toc-scroll", window, cx),
                    div().child(toc),
                    cx,
                )
                .into_any_element(),
                view.editor.toc_open,
                toc_toggle,
                cx,
            )),
            None,
        )
    };
    let rejected = view
        .editor
        .editing_instance
        .as_ref()
        .or(Some(&view.editor.new_draft_id))
        .is_some_and(|id| {
            view.controller
                .model
                .read(cx)
                .apply_field_rejections
                .contains_key(id)
        });
    let mut sections = vec![render_basic(view, cx)];
    for (i, (id, title, render)) in groups.into_iter().enumerate() {
        let toggle: Handler = Rc::new(cx.listener(move |this, _, _, cx| {
            this.editor.expanded[i] = !this.editor.expanded[i];
            if id == "editor-peers-group" {
                for row in this
                    .editor
                    .peers
                    .iter_mut()
                    .chain(&mut this.editor.listeners)
                {
                    row.added_at = None;
                }
            } else if id == "editor-services" {
                for row in &mut this.editor.forwards {
                    row.added_at = None;
                }
            }
            cx.notify();
        }));
        // A host rejection marks its field inline, so its group cannot stay folded.
        let expanded = view.editor.expanded[i] || rejected;
        sections.push(expander_items_described(
            id,
            title,
            (!expanded).then(|| group_summary(id, view, cx)).flatten(),
            render(view, cx),
            12.,
            expanded,
            toggle,
            cx,
        ));
    }
    // The form keeps a plain scrolling div: a ScrollViewer frame adds a
    // layout level on the editor's deepest path and overflows the 768 KiB
    // main-thread stack budget (ui3_shell constrained-stack test).
    let form = div()
        .id("network-editor-scroll")
        .test_support()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_y_scroll()
        .track_scroll(&view.editor.scroll)
        .track_focus(&view.editor.form_focus)
        .capture_any_mouse_down(cx.listener(|v, _, _, cx| v.resume_editor_input(cx)))
        .flex()
        .flex_col()
        .gap_3()
        .p_3()
        .children(sections);
    let composer =
        (view.editor.show_peer_composer && can_edit(view, cx)).then(|| peers::composer(view, cx));
    let form = if let Some(rail) = left_toc {
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(rail)
            .child(form)
            .into_any_element()
    } else {
        form.into_any_element()
    };
    div()
        .id("network-editor-view")
        .test_support()
        .aria_label(title)
        .flex()
        .flex_col()
        .size_full()
        .overflow_hidden()
        .child(header)
        .children(runtime::render(view, window, cx))
        // TOML import and export act on a saved network, never on a new draft.
        .children(is_edit.then(|| transfer::toolbar(view, cx)))
        .children(
            view.editor
                .validation_error
                .as_ref()
                .map(|error| render_validation_error(error, cx)),
        )
        .children(composer)
        .children(top_toc)
        .child(form)
        .children(transfer::dialog(view, window, cx))
        .into_any_element()
}

/// The fields every network needs, ahead of the folded groups. The "More
/// settings" heading closes this section so the contents list keeps one
/// entry per scroll section.
#[inline(never)]
fn render_basic(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let mut rows = identity::render_basic(view, cx);
    rows.extend(address::render_basic(view, cx));
    rows.extend(peers::render_basic(view, cx));
    let heading = |id: &'static str, text: &'static str| {
        div()
            .id(id)
            .test_support()
            .role(Role::Heading)
            .aria_label(text)
            .text_size(px(14.))
            .line_height(px(20.))
            .font_semibold()
            .child(text)
    };
    div()
        .id("editor-basic")
        .test_support()
        .flex()
        .flex_col()
        .gap_2()
        .child(heading("editor-basic-heading", t!("UI3-editor.basic")))
        .child(
            crate::kit::layout::card("editor-basic-card", cx)
                .flex()
                .flex_col()
                .gap(px(12.))
                .children(rows),
        )
        .child(div().pt_2().child(heading(
            "editor-more-heading",
            t!("UI3-editor.more_settings"),
        )))
        .into_any_element()
}

/// One line of current values for a folded group, where the editor already
/// holds them; other groups show no summary.
fn group_summary(id: &str, view: &MainView, cx: &App) -> Option<SharedString> {
    let editor = &view.editor;
    let text = match id {
        "editor-peers-group" if editor.checked("no_listener") => {
            t!("UI3-editor.summary.no_listeners").to_owned()
        }
        "editor-peers-group" if editor.listeners.is_empty() => {
            t!("UI3-editor.summary.not_set").to_owned()
        }
        "editor-peers-group" => {
            let ports: std::collections::BTreeSet<String> = editor
                .listeners
                .iter()
                .filter_map(|row| {
                    let value = row.value.read(cx).value();
                    value.rsplit_once(':').map(|(_, port)| port.to_owned())
                })
                .collect();
            t!(
                "UI3-editor.summary.listeners",
                count = editor.listeners.len(),
                ports = ports.into_iter().collect::<Vec<_>>().join(", ")
            )
        }
        "editor-routes" => {
            let proxies = editor.proxy_cidrs.read(cx).values_for_submit(cx).len();
            let exits = editor.exit_nodes.read(cx).values_for_submit(cx).len();
            if proxies == 0 && exits == 0 {
                t!("UI3-editor.summary.not_set").to_owned()
            } else {
                t!(
                    "UI3-editor.summary.routes",
                    proxies = proxies,
                    exits = exits
                )
            }
        }
        "editor-services" if editor.forwards.is_empty() => {
            t!("UI3-editor.summary.not_set").to_owned()
        }
        "editor-services" => t!("UI3-editor.summary.forwards", count = editor.forwards.len()),
        _ => return None,
    };
    Some(text.into())
}

#[inline(never)]
fn render_editor_header(
    title: &'static str,
    is_edit: bool,
    local: bool,
    can_apply: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let border = cx.theme().border;
    let fg = cx.theme().foreground;
    let save_desired = if is_edit {
        Desired::Unspecified
    } else {
        Desired::Stopped
    };

    let cancel_btn = action_button(
        "editor-cancel",
        t!("UI3-editor.cancel"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Small),
        cx.listener(|this, _, window, cx| {
            this.cancel_editor(window, cx);
        }),
    );
    let save_btn = action_button(
        if local {
            "editor-save-local"
        } else {
            "editor-submit-save"
        },
        if local {
            t!("UI3-shell.save_locally")
        } else {
            t!("UI3-editor.save")
        },
        BtnStyle::new(ButtonVariant::Secondary, Size::Small).disabled(!local && !can_apply),
        cx.listener(move |this, _, window, cx| {
            if local {
                this.save_local_profile(window, cx);
            } else if can_apply {
                this.submit_editor(save_desired, window, cx);
            }
        }),
    );
    let start_btn = action_button(
        "editor-submit-start",
        t!("UI3-editor.save_start"),
        BtnStyle::new(ButtonVariant::Primary, Size::Small).disabled(!can_apply),
        cx.listener(move |this, _, window, cx| {
            if can_apply {
                this.submit_editor(Desired::Running, window, cx);
            }
        }),
    );

    div()
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_2()
        .items_center()
        .justify_between()
        .px_5()
        .py_3()
        .border_b_1()
        .border_color(border)
        .child(div().text_lg().font_semibold().text_color(fg).child(title))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(cancel_btn)
                .child(save_btn)
                .child(start_btn),
        )
        .into_any_element()
}

#[inline(never)]
fn render_validation_error(error: &str, cx: &Context<MainView>) -> AnyElement {
    FluentInfoBar::new(
        "editor-validation-error",
        InfoSeverity::Error,
        error.to_owned(),
    )
    .render(cx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registry_label_resolves_to_its_catalog_entry() {
        for row in FIELDS {
            assert_eq!(
                Some(field_label(row)),
                i18n::lookup(&format!("UI3-editor.{}", row.i18n_key)),
                "missing literal resolver for {}",
                row.id,
            );
        }
    }

    #[test]
    fn every_configured_capability_names_a_setting_in_the_apply_refusal() {
        use etd_contract::{
            capability::*,
            v1::{SecureMode, secure_mode::KeySource},
        };
        use std::collections::BTreeSet;
        macro_rules! spec {
            ($cap:ident, $field:ident: $value:expr) => {
                (
                    $cap,
                    NetworkSpec {
                        $field: $value,
                        ..Default::default()
                    },
                )
            };
        }
        macro_rules! flag {
            ($cap:ident, $field:ident: $value:expr) => {
                spec!($cap, flags: Some(NetworkFlags { $field: $value, ..Default::default() }))
            };
        }
        let cases = [
            spec!(CONFIG_ACL, acl: Some(Default::default())),
            spec!(CONFIG_CONSOLE_LOG_LEVEL, console_log_level: Some(4)),
            spec!(CONFIG_SECURE_MODE, secure_mode: Some(SecureMode::default())),
            spec!(CONFIG_CREDENTIAL, secure_mode: Some(SecureMode {
                key_source: Some(KeySource::Credential(Default::default())),
            })),
            spec!(CONFIG_DHCP_IPV4_CIDR, dhcp_ipv4_cidr: Some("192.0.2.0/24".into())),
            spec!(CONFIG_IPV6_CIDR, ipv6_cidr: Some("fd00::/64".into())),
            spec!(CONFIG_MAPPED_LISTENERS, mapped_listeners: vec!["tcp://127.0.0.1:11010".into()]),
            flag!(CONFIG_DEFAULT_PROTOCOL, default_protocol: Some("tcp".into())),
            spec!(CONFIG_STUN_SERVERS, stun_servers: Some(Default::default())),
            flag!(CONFIG_P2P_POLICY, p2p_only: true),
            flag!(CONFIG_HOLE_PUNCHING_CONTROLS, disable_tcp_hole_punching: true),
            flag!(CONFIG_DISABLE_UPNP, disable_upnp: true),
            flag!(CONFIG_DISABLE_RELAY_DATA, disable_relay_data: true),
            flag!(CONFIG_PREFER_PEER_RELAY, prefer_peer_relay: true),
            spec!(CONFIG_RELAY_NETWORK_WHITELIST, relay_network_whitelist: Some(Default::default())),
            flag!(CONFIG_FOREIGN_RELAY_CONTROLS, foreign_relay_bps_limit: Some(0)),
            flag!(CONFIG_INSTANCE_RECV_BPS_LIMIT, instance_recv_bps_limit: Some(0)),
            flag!(CONFIG_MULTI_THREAD_COUNT, multi_thread_count: Some(2)),
            flag!(CONFIG_ENCRYPTION_ALGORITHM, encryption_algorithm: Some("aes-gcm".into())),
            flag!(CONFIG_DISABLE_KCP_INPUT, disable_kcp_input: true),
            flag!(CONFIG_DISABLE_QUIC_INPUT, disable_quic_input: true),
            flag!(CONFIG_UDP_FEC, enable_udp_fec: true),
            spec!(CONFIG_PROXY_NETWORK_MAPPING, proxy_networks: Some(Default::default())),
            spec!(CONFIG_MANUAL_ROUTES, manual_routes: Some(Default::default())),
            spec!(CONFIG_PORT_WHITELIST, tcp_whitelist: vec!["80".into()]),
            spec!(CONFIG_MANAGED_CREDENTIALS, managed_credentials: Some(Default::default())),
            spec!(CONFIG_DNS, dns: Some(Default::default())),
            spec!(CONFIG_VPN_PORTAL, vpn_portal: Some(Default::default())),
        ];
        let covered = cases.iter().map(|(cap, _)| *cap).collect::<BTreeSet<_>>();
        let registered = FIELDS
            .iter()
            .filter_map(|row| match row.availability {
                Availability::Core(cap) => Some(cap),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(covered, registered);

        let empty = NetworkSpec::default();
        assert!(extended_apply_locked_rows(&empty, None).is_none());
        for (cap, spec) in cases {
            let configured = etd_contract::configured_capabilities(&spec);
            // Selecting a credential necessarily also selects secure mode.
            assert_eq!(
                configured,
                if cap == CONFIG_CREDENTIAL {
                    vec![CONFIG_SECURE_MODE, CONFIG_CREDENTIAL]
                } else {
                    vec![cap]
                }
            );
            for rows in [
                extended_apply_locked_rows(&spec, None).unwrap(),
                extended_apply_locked_rows(&empty, Some(&spec)).unwrap(),
            ] {
                assert!(
                    rows.iter()
                        .any(|row| row.availability == Availability::Core(cap)
                            && !field_label(row).is_empty()),
                    "{cap} names no setting"
                );
            }
        }
    }

    #[test]
    fn every_extended_row_has_a_readonly_representation() {
        for row in FIELDS
            .iter()
            .filter(|row| matches!(row.availability, Availability::Core(_)))
        {
            assert!(
                locked_value(&NetworkSpec::default(), row.id).is_some(),
                "missing {}",
                row.id
            );
        }
    }

    #[test]
    fn readonly_key_rows_show_only_presence() {
        use etd_contract::v1::{OwnKeys, SecureMode, secure_mode::KeySource};
        let synthetic = new_instance_id().0;
        let spec = NetworkSpec {
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys {
                    private_key: Some(synthetic.clone()),
                    private_key_set: true,
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };
        let (value, active) = locked_value(&spec, "private_key").unwrap();
        assert!(active);
        assert!(!value.contains(&synthetic));
        assert_eq!(value, t!("UI3-editor.value_set"));
    }
}
