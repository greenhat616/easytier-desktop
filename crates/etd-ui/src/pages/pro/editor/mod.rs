//! Professional editor state and registry-driven configuration groups.
pub(crate) mod acl;
pub(crate) mod address;
pub(crate) mod dns;
pub(crate) mod identity;
pub(crate) mod p2p;
pub(crate) mod peers;
pub(crate) mod performance;
pub(crate) mod relay;
pub(crate) mod routes;
pub(crate) mod services;
pub(crate) mod wireguard;

use crate::{
    i18n::{self, t},
    kit::{
        controls::Handler,
        field::{FieldState as InputStatus, field},
        layout::expander,
        secret_field::SecretField,
        theme_transition::Move,
        toc::table_of_contents,
        token_input::TokenInput,
        ui::{BtnStyle, action_button, fluent_switch},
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
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement as _,
    ParentElement as _, Role, ScrollHandle, SharedString, StatefulInteractiveElement as _,
    Styled as _, TestSupportExt as _, Window,
    component::{
        ActiveTheme as _, Size, StyledExt as _,
        button::ButtonVariant,
        input::{InputState, TextareaState},
    },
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
    pub added: bool,
}

pub(super) struct ForwardRow {
    pub protocol: Entity<InputState>,
    pub bind: Entity<InputState>,
    pub destination: Entity<InputState>,
    pub added: bool,
}

/// The unsaved form owns all input buffers. Only its scrubbed spec enters the store.
pub struct NetworkEditorState {
    pub editing_instance: Option<InstanceId>,
    pub host_has_secret: bool,
    pub secret: SecretField,
    pub validation_error: Option<String>,
    pub(super) host_backed: bool,
    original: NetworkSpec,
    text: BTreeMap<&'static str, Entity<InputState>>,
    toggles: BTreeMap<&'static str, bool>,
    pub(super) peers: Vec<EndpointRow>,
    pub(super) listeners: Vec<EndpointRow>,
    pub(super) forwards: Vec<ForwardRow>,
    pub(super) proxy_cidrs: Entity<TokenInput>,
    pub(super) exit_nodes: Entity<TokenInput>,
    pub(super) peer_composer: Entity<UrlInput>,
    pub(super) show_peer_composer: bool,
    pub(super) acl_example: Entity<TextareaState>,
    pub(super) movement: Move,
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

fn endpoint_row(value: &str, existing: bool, window: &mut Window, cx: &mut App) -> EndpointRow {
    let value = etd_contract::without_uri_userinfo(value);
    EndpointRow {
        value: input(value.clone(), window, cx),
        original: existing.then_some(value),
        clear: false,
        added: !existing,
    }
}

fn forward_row(forward: Option<&PortForward>, window: &mut Window, cx: &mut App) -> ForwardRow {
    ForwardRow {
        protocol: input(
            if forward.is_some_and(|f| f.protocol() == TransportProtocol::Udp) {
                "udp"
            } else {
                "tcp"
            },
            window,
            cx,
        ),
        bind: input(forward.map_or("", |f| &f.bind), window, cx),
        destination: input(forward.map_or("", |f| &f.destination), window, cx),
        added: forward.is_none(),
    }
}

impl NetworkEditorState {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        let mut state = Self {
            editing_instance: None,
            host_has_secret: false,
            host_backed: false,
            secret: SecretField::default(),
            validation_error: None,
            original: NetworkSpec::default(),
            text: BTreeMap::new(),
            toggles: BTreeMap::new(),
            peers: Vec::new(),
            listeners: Vec::new(),
            forwards: Vec::new(),
            proxy_cidrs: tokens("editor-proxy-cidrs", &[], window, cx),
            exit_nodes: tokens("editor-exit-nodes", &[], window, cx),
            peer_composer: peer_composer(window, cx),
            show_peer_composer: false,
            acl_example: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .rows(4)
                    .default_value(t!("UI3-editor.acl_placeholder"))
            }),
            movement: Move::make_room(),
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
        self.host_backed = host_backed;
        self.host_has_secret = host_backed && spec.network_secret_set;
        self.clear_secret(window, cx);
        self.validation_error = None;
        self.original = spec.clone();
        etd_app::scrub_secret(&mut self.original);
        self.expanded = [true; 11];
        self.toc_open = false;
        self.scroll = ScrollHandle::new();
        self.peer_composer = peer_composer(window, cx);
        self.show_peer_composer = false;
        self.movement = Move::make_room();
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
            (
                "compression",
                f.map_or("", |f| f.compression.as_str()).into(),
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
            .map(|s| endpoint_row(s, host_backed, window, cx))
            .collect();
        self.listeners = spec
            .listeners
            .iter()
            .map(|s| endpoint_row(s, host_backed, window, cx))
            .collect();
        self.forwards = spec
            .port_forwards
            .iter()
            .map(|f| forward_row(Some(f), window, cx))
            .collect();
        self.proxy_cidrs = tokens("editor-proxy-cidrs", &spec.proxy_cidrs, window, cx);
        self.exit_nodes = tokens("editor-exit-nodes", &spec.exit_nodes, window, cx);
    }

    pub fn clear_secret(&mut self, window: &mut Window, cx: &mut App) {
        self.secret = SecretField::default();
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
        let spec = self.collect_spec(existing, cx)?;
        Ok((
            self.editing_instance
                .clone()
                .unwrap_or_else(new_instance_id),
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
        spec.proxy_cidrs = self.proxy_cidrs.read(cx).values_for_submit(cx);
        spec.exit_nodes = self.exit_nodes.read(cx).values_for_submit(cx);
        spec.enable_exit_node = self.checked("enable_exit_node");
        spec.no_tun = self.checked("no_tun");
        spec.magic_dns = self.checked("magic_dns");
        spec.public_ipv6_provider = self.checked("public_ipv6_provider");
        spec.port_forwards = self
            .forwards
            .iter()
            .map(|row| {
                let protocol = match row
                    .protocol
                    .read(cx)
                    .value()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "tcp" => TransportProtocol::Tcp,
                    "udp" => TransportProtocol::Udp,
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
        flags.compression = self.value("compression", cx);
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
        window: &mut Window,
        cx: &mut App,
    ) -> Result<ApplyDraft, String> {
        if !etd_contract::configured_capabilities(&self.original).is_empty()
            || host_spec.is_some_and(|spec| !etd_contract::configured_capabilities(spec).is_empty())
        {
            return Err(t!("UI3-editor.extended_apply_locked").into());
        }
        let instance_id = self
            .editing_instance
            .clone()
            .unwrap_or_else(new_instance_id);
        let mut clean = self.collect_spec(host_spec, cx)?;
        if !tun_available {
            clean.no_tun = true;
        }
        let mut spec = SecretFreeSpec::new(clean);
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
        self.clear_secret(window, cx);
        self.validation_error = None;
        Ok(ApplyDraft {
            instance_id,
            spec,
            secret,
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

pub(super) fn field_label(row: &FieldRow) -> &'static str {
    i18n::lookup(&format!("UI3-editor.{}", row.i18n_key)).unwrap_or(row.i18n_key)
}

pub(super) fn locked_reason(row: &FieldRow, view: &MainView, cx: &App) -> Option<&'static str> {
    match row.availability {
        Availability::Locked => Some(t!("UI3-editor.lock_contract")),
        Availability::Core(_) => Some(t!("UI3-editor.lock_extended")),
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

#[inline(never)]
pub(super) fn rows(
    group: FieldGroup,
    view: &MainView,
    cx: &mut Context<MainView>,
    mut custom: impl FnMut(&'static FieldRow, &MainView, &mut Context<MainView>) -> Option<AnyElement>,
) -> AnyElement {
    let mut result = div().flex().flex_col().gap_3().min_w_0();
    for row in FIELDS.iter().filter(|row| row.group == group) {
        let control = custom(row, view, cx).unwrap_or_else(|| standard_row(row, view, cx));
        result = result.child(
            div()
                .id(SharedString::from(format!("editor-row-{}", row.id)))
                .test_support()
                .aria_label(field_label(row))
                .child(control),
        );
    }
    result.into_any_element()
}

#[inline(never)]
fn standard_row(row: &'static FieldRow, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let label = field_label(row);
    let locked = locked_reason(row, view, cx);
    let writable = can_edit(view, cx);
    if let Some(input) = view.editor.text.get(row.id) {
        return field(
            SharedString::from(format!("editor-{}", row.id.replace('_', "-"))),
            label,
            None,
            input,
            if let Some(reason) = locked {
                InputStatus::Locked(reason.into())
            } else if !writable || (row.id == "ipv4_cidr" && view.editor.checked("dhcp")) {
                InputStatus::ReadOnly
            } else {
                InputStatus::Editable
            },
            cx,
        );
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
            .children(locked.map(|reason| {
                div()
                    .text_sm()
                    .text_color(crate::theme::text_secondary(cx))
                    .child(reason)
            }))
            .into_any_element();
    }
    locked_row(row, locked.unwrap_or(t!("UI3-editor.lock_contract")), cx)
}

pub(super) fn locked_row(row: &FieldRow, reason: &'static str, cx: &App) -> AnyElement {
    use gpui_kit::component::{Icon, Sizable as _};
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
                .text_sm()
                .text_color(crate::theme::text_secondary(cx))
                .child(reason),
        )
        .into_any_element()
}

type GroupRender = fn(&MainView, &mut Context<MainView>) -> AnyElement;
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

pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    render_editor(view, cx)
}

#[inline(never)]
pub fn render_editor(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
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
    let names = groups.map(|(_, title, _)| title);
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
    let toc = expander(
        "editor-toc-expander",
        t!("UI3-editor.contents"),
        div()
            .id("editor-toc-scroll")
            .test_support()
            .overflow_y_scroll()
            .max_h(px(200.))
            .child(toc)
            .into_any_element(),
        view.editor.toc_open,
        toc_toggle,
        cx,
    );
    let mut sections = Vec::new();
    for (i, (id, title, render)) in groups.into_iter().enumerate() {
        let toggle: Handler = Rc::new(cx.listener(move |this, _, _, cx| {
            this.editor.expanded[i] = !this.editor.expanded[i];
            cx.notify();
        }));
        sections.push(expander(
            id,
            title,
            render(view, cx),
            view.editor.expanded[i],
            toggle,
            cx,
        ));
    }
    let form = div()
        .id("network-editor-scroll")
        .test_support()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .track_scroll(&view.editor.scroll)
        .flex()
        .flex_col()
        .gap_3()
        .p_3()
        .children(sections);
    let composer =
        (view.editor.show_peer_composer && can_edit(view, cx)).then(|| peers::composer(view, cx));
    div()
        .id("network-editor-view")
        .test_support()
        .aria_label(title)
        .flex()
        .flex_col()
        .size_full()
        .overflow_hidden()
        .child(header)
        .children(
            view.editor
                .validation_error
                .as_ref()
                .map(|error| render_validation_error(error, cx)),
        )
        .children(composer)
        .child(toc)
        .child(form)
        .into_any_element()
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
    let danger = cx.theme().danger;
    div()
        .id("editor-validation-error")
        .role(Role::Alert)
        .test_support()
        .aria_label(SharedString::from(error.to_owned()))
        .px_3()
        .py_2()
        .rounded_md()
        .border_1()
        .border_color(danger)
        .bg(danger.opacity(0.12))
        .text_color(danger)
        .text_sm()
        .child(error.to_owned())
        .into_any_element()
}
