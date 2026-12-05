//! Typed contract 1.1 editor controls and encoding.
use super::{SecretMode, can_edit, field_label, input, locked_reason, tokens};
use crate::{
    i18n::t,
    kit::{
        controls::fluent_radio_group,
        date_picker::DatePicker,
        field::{FieldState, field, number_field},
        secret_field::{SecretField, SecretFieldOptions},
        token_input::TokenInput,
        ui::fluent_switch,
    },
    shell::MainView,
};
use etd_app::{
    ExtendedSecretInputs, Secret, SecretInput,
    pro::fields::{Availability, FIELDS, FieldRow},
};
use etd_contract::{
    NetworkSpec,
    v1::{
        CredentialJoin, ManagedCredential, ManagedCredentials, OwnKeys, ProxyNetwork,
        ProxyNetworks, SecureMode, StringList, secure_mode::KeySource,
    },
};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, IntoElement as _, ParentElement as _,
    SharedString, Styled as _, Window, component::input::InputState, div,
};
use jiff::{Span, Timestamp, civil::Date, tz::TimeZone};
use std::{collections::BTreeMap, net::Ipv6Addr};

pub(super) struct ExtendedEditor {
    text: BTreeMap<&'static str, Entity<InputState>>,
    toggles: BTreeMap<&'static str, bool>,
    lists: BTreeMap<&'static str, Entity<TokenInput>>,
    present: BTreeMap<&'static str, bool>,
    source: usize,
    original_source: usize,
    keys: [SecretField; 3],
    managed: Vec<ManagedRow>,
    selected_managed: Option<gpui_kit::EntityId>,
}

struct ManagedRow {
    id: Entity<InputState>,
    groups: Entity<TokenInput>,
    proxies: Entity<TokenInput>,
    expiry: Entity<DatePicker>,
    reusable: bool,
    original_reusable: Option<bool>,
    relay: bool,
    secret: SecretField,
    original_id: String,
    original_expiry: i64,
    original_date: Option<Date>,
}

fn tomorrow() -> Date {
    jiff::ZonedDateTime::now()
        .date()
        .checked_add(Span::new().days(1))
        .unwrap_or(Date::MAX)
}

fn expiry_seconds(
    date: Option<Date>,
    original_date: Option<Date>,
    original: i64,
    minimum: Date,
    zone: TimeZone,
) -> Result<i64, String> {
    if date.is_some() && date == original_date {
        return Ok(original);
    }
    date.filter(|date| *date >= minimum)
        .and_then(|date| date.at(0, 0, 0, 0).to_zoned_datetime(zone).ok())
        .map(|zoned| zoned.timestamp().as_second())
        .ok_or_else(|| t!("CA-ui.expiry_invalid").into())
}

impl ManagedRow {
    fn new(entry: Option<&ManagedCredential>, window: &mut Window, cx: &mut App) -> Self {
        let entry = entry.cloned().unwrap_or_default();
        let date = Timestamp::from_second(entry.expiry_unix)
            .ok()
            .filter(|_| entry.expiry_unix != 0)
            .map(|time| time.to_zoned_datetime(TimeZone::system()).date());
        Self {
            id: input(entry.credential_id.clone(), window, cx),
            groups: tokens("editor-managed-groups", &entry.groups, window, cx),
            proxies: tokens(
                "editor-managed-proxies",
                &entry.allowed_proxy_cidrs,
                window,
                cx,
            ),
            expiry: cx.new(|_| {
                DatePicker::new(
                    "editor-managed-expiry",
                    t!("CA-ui.expiry"),
                    date,
                    Some(tomorrow()),
                    None,
                )
            }),
            reusable: entry.reusable.unwrap_or(true),
            original_reusable: entry.reusable,
            relay: entry.allow_relay,
            secret: SecretField::default(),
            original_id: entry.credential_id,
            original_expiry: entry.expiry_unix,
            original_date: date,
        }
    }
}

fn available(id: &str, caps: &[&str]) -> bool {
    FIELDS.iter().any(|row| {
        row.id == id && matches!(row.availability, Availability::Core(cap) if caps.contains(&cap))
    })
}
fn optional(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}
fn number<T: std::str::FromStr>(value: String) -> Result<Option<T>, String> {
    optional(value)
        .map(|v| v.parse().map_err(|_| t!("CA-ui.number_invalid").into()))
        .transpose()
}
fn choice(field: &SecretField, allow_keep: bool, cx: &App) -> Result<SecretInput, String> {
    match field.mode() {
        SecretMode::Keep if allow_keep => Ok(SecretInput::Keep),
        SecretMode::Keep => Err(t!("UI3-editor.first_secret_choice").into()),
        SecretMode::Clear => Ok(SecretInput::Clear),
        SecretMode::Set => field
            .replacement()
            .map(|value| value.read(cx).value().to_string())
            .filter(|value| !value.is_empty())
            .map(|value| SecretInput::Set(Secret::new(value)))
            .ok_or_else(|| t!("UI3-editor.secret_required_new").into()),
    }
}
fn ipv6_valid(cidr: &str) -> bool {
    cidr.split_once('/').is_some_and(|(addr, prefix)| {
        addr.parse::<Ipv6Addr>().is_ok_and(|addr| {
            let first = addr.octets()[0];
            first & 0xe0 == 0x20 || first & 0xfe == 0xfc
        }) && prefix.parse::<u8>().is_ok_and(|p| (16..=128).contains(&p))
    })
}

macro_rules! flag_fields {
    ($m:ident) => {
        $m!(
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
            disable_kcp_input,
            disable_quic_input,
            enable_udp_fec,
            enable_udp_fec_kcp,
            enable_udp_fec_quic
        );
    };
}
macro_rules! list_fields {
    ($m:ident) => {
        $m!(
            stun_servers,
            stun_servers_v6,
            tcp_stun_servers,
            relay_network_whitelist,
            manual_routes
        );
    };
}
macro_rules! repeated_fields {
    ($m:ident) => {
        $m!(mapped_listeners, tcp_whitelist, udp_whitelist);
    };
}

impl ExtendedEditor {
    pub(super) fn dhcp_ipv4_range(&self, cx: &App) -> String {
        self.text["dhcp_ipv4_cidr"]
            .read(cx)
            .value()
            .trim()
            .to_owned()
    }

    pub(super) fn scan_draft(&self, scan: &mut super::dirty::DraftScan, cx: &App) {
        scan.scalar(self.text.len());
        for (key, input) in &self.text {
            scan.scalar(key);
            scan.input(input, cx);
        }
        scan.scalar(&self.toggles);
        scan.scalar(&self.present);
        scan.scalar(self.lists.len());
        for (key, tokens) in &self.lists {
            scan.scalar(key);
            scan.tokens(tokens, cx);
        }
        scan.scalar(self.source);
        for field in &self.keys {
            scan.scalar(field.mode());
        }
        scan.scalar(self.managed.len());
        for row in &self.managed {
            scan.input(&row.id, cx);
            scan.tokens(&row.groups, cx);
            scan.tokens(&row.proxies, cx);
            scan.date(&row.expiry, cx);
            scan.scalar(row.reusable);
            scan.scalar(row.relay);
            scan.scalar(row.secret.mode());
            scan.scalar(&row.original_id);
            scan.scalar(row.original_reusable);
            scan.scalar(row.original_expiry);
        }
    }

    pub(super) fn load(spec: &NetworkSpec, window: &mut Window, cx: &mut App) -> Self {
        let flags = spec.flags.clone().unwrap_or_default();
        let mut text = BTreeMap::new();
        let mut toggles = BTreeMap::new();
        let mut lists = BTreeMap::new();
        let mut present = BTreeMap::new();
        macro_rules! texts {
            ($owner:ident; $($name:ident),*) => { $(text.insert(stringify!($name), input($owner.$name.as_ref().map(ToString::to_string).unwrap_or_default(), window, cx));)* }
        }
        texts!(spec; dhcp_ipv4_cidr, ipv6_cidr);
        texts!(flags; default_protocol, encryption_algorithm, foreign_relay_bps_limit, instance_recv_bps_limit, multi_thread_count);
        macro_rules! load_flags { ($($name:ident),*) => { $(toggles.insert(stringify!($name), flags.$name);)* } }
        flag_fields!(load_flags);
        macro_rules! load_lists { ($($name:ident),*) => { $(
            present.insert(stringify!($name), spec.$name.is_some());
            lists.insert(stringify!($name), tokens(concat!("editor-", stringify!($name)), spec.$name.as_ref().map_or(&[], |list| list.values.as_slice()), window, cx));
        )* } }
        list_fields!(load_lists);
        macro_rules! load_repeated { ($($name:ident),*) => { $(
            lists.insert(stringify!($name), tokens(concat!("editor-", stringify!($name)), &spec.$name, window, cx));
        )* } }
        repeated_fields!(load_repeated);
        present.insert("proxy_networks", spec.proxy_networks.is_some());
        let mappings = spec
            .proxy_networks
            .as_ref()
            .map(|list| {
                list.values
                    .iter()
                    .map(|entry| match &entry.mapped_cidr {
                        Some(mapped) => format!("{}={mapped}", entry.cidr),
                        None => entry.cidr.clone(),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        lists.insert(
            "proxy_networks",
            tokens("editor-proxy-networks", &mappings, window, cx),
        );
        present.insert("managed_credentials", spec.managed_credentials.is_some());
        let managed: Vec<ManagedRow> = spec
            .managed_credentials
            .as_ref()
            .map(|list| {
                list.values
                    .iter()
                    .map(|entry| ManagedRow::new(Some(entry), window, cx))
                    .collect()
            })
            .unwrap_or_default();
        let source = match spec
            .secure_mode
            .as_ref()
            .and_then(|mode| mode.key_source.as_ref())
        {
            Some(KeySource::OwnKeys(_)) => 1,
            Some(KeySource::Credential(_)) => 2,
            None => 0,
        };
        let selected_managed = managed.first().map(|row| row.id.entity_id());
        Self {
            text,
            toggles,
            lists,
            present,
            source,
            original_source: source,
            keys: Default::default(),
            managed,
            selected_managed,
        }
    }

    pub(super) fn clear_secrets(&mut self) {
        self.keys = Default::default();
        for row in &mut self.managed {
            row.secret = SecretField::default();
        }
    }

    pub(super) fn clear_unavailable(&mut self, caps: &[&str]) {
        if !available("secure_mode", caps) {
            self.keys = Default::default();
        } else if !available("credential", caps) {
            self.keys[2] = SecretField::default();
        }
        if !available("managed_credentials", caps) {
            for row in &mut self.managed {
                row.secret = SecretField::default();
            }
        }
    }

    pub(super) fn collect(
        &self,
        spec: &mut NetworkSpec,
        caps: &[&str],
        same_identity: bool,
        cx: &App,
    ) -> Result<ExtendedSecretInputs, String> {
        let read = |id| self.text[id].read(cx).value().trim().to_owned();
        let list = |id| self.lists[id].read(cx).values_for_submit(cx);
        macro_rules! strings { ($owner:ident; $($name:ident),*) => { $(if available(stringify!($name), caps) { $owner.$name = optional(read(stringify!($name))); })* } }
        strings!(spec; dhcp_ipv4_cidr, ipv6_cidr);
        if available("ipv6_cidr", caps)
            && spec
                .ipv6_cidr
                .as_deref()
                .is_some_and(|cidr| !ipv6_valid(cidr))
        {
            return Err(t!("CA-ui.ipv6_invalid").into());
        }
        let flags = spec.flags.get_or_insert_default();
        strings!(flags; default_protocol, encryption_algorithm);
        macro_rules! numbers { ($($name:ident),*) => { $(if available(stringify!($name), caps) { flags.$name = number(read(stringify!($name)))?; })* } }
        numbers!(
            foreign_relay_bps_limit,
            instance_recv_bps_limit,
            multi_thread_count
        );
        macro_rules! collect_flags { ($($name:ident),*) => { $(if available(stringify!($name), caps) { flags.$name = self.toggles[stringify!($name)]; })* } }
        flag_fields!(collect_flags);
        macro_rules! collect_lists { ($($name:ident),*) => { $(if available(stringify!($name), caps) { spec.$name = self.present[stringify!($name)].then(|| StringList { values: list(stringify!($name)) }); })* } }
        list_fields!(collect_lists);
        macro_rules! collect_repeated { ($($name:ident),*) => { $(if available(stringify!($name), caps) { spec.$name = list(stringify!($name)); })* } }
        repeated_fields!(collect_repeated);
        if available("mapped_listeners", caps)
            && spec
                .mapped_listeners
                .iter()
                .any(|uri| etd_contract::without_uri_userinfo(uri) != *uri)
        {
            return Err(t!("UI3-editor.uri_credentials_locked").into());
        }
        if available("proxy_networks", caps) {
            spec.proxy_networks = self.present["proxy_networks"].then(|| ProxyNetworks {
                values: list("proxy_networks")
                    .into_iter()
                    .map(|value| match value.split_once('=') {
                        Some((cidr, mapped)) => ProxyNetwork {
                            cidr: cidr.trim().into(),
                            mapped_cidr: Some(mapped.trim().into()),
                        },
                        None => ProxyNetwork {
                            cidr: value,
                            mapped_cidr: None,
                        },
                    })
                    .collect(),
            });
            if spec.proxy_networks.is_some() {
                spec.proxy_cidrs.clear();
            }
        }
        let mut secrets = ExtendedSecretInputs::default();
        if available("secure_mode", caps) {
            let keep = same_identity && self.source == self.original_source;
            spec.secure_mode = match self.source {
                0 => None,
                1 => {
                    secrets.private_key = Some(choice(&self.keys[0], keep, cx)?);
                    secrets.public_key = Some(choice(
                        &self.keys[1],
                        keep && self.keys[0].mode() == SecretMode::Keep,
                        cx,
                    )?);
                    Some(SecureMode {
                        key_source: Some(KeySource::OwnKeys(OwnKeys::default())),
                    })
                }
                2 if available("credential", caps) => {
                    secrets.credential = Some(choice(&self.keys[2], keep, cx)?);
                    Some(SecureMode {
                        key_source: Some(KeySource::Credential(CredentialJoin::default())),
                    })
                }
                _ => return Err(t!("CA-ui.awaiting_verification").into()),
            };
        }
        if available("managed_credentials", caps) {
            spec.managed_credentials = if self.present["managed_credentials"] {
                let mut values = Vec::new();
                for row in &self.managed {
                    let id = row.id.read(cx).value().trim().to_owned();
                    if id.is_empty() || secrets.managed.contains_key(&id) {
                        return Err(t!("CA-ui.credential_id_invalid").into());
                    }
                    secrets.managed.insert(
                        id.clone(),
                        choice(
                            &row.secret,
                            same_identity
                                && self.source == self.original_source
                                && id == row.original_id,
                            cx,
                        )?,
                    );
                    values.push(ManagedCredential {
                        credential_id: id,
                        groups: row.groups.read(cx).values_for_submit(cx),
                        allowed_proxy_cidrs: row.proxies.read(cx).values_for_submit(cx),
                        allow_relay: row.relay,
                        expiry_unix: expiry_seconds(
                            row.expiry.read(cx).value(),
                            row.original_date,
                            row.original_expiry,
                            tomorrow(),
                            TimeZone::system(),
                        )?,
                        reusable: if row.reusable == row.original_reusable.unwrap_or(true) {
                            row.original_reusable
                        } else {
                            Some(row.reusable)
                        },
                        ..Default::default()
                    });
                }
                Some(ManagedCredentials { values })
            } else if spec.managed_credentials.is_some() {
                // The host interprets absent as Keep for the same identity.
                Some(ManagedCredentials { values: Vec::new() })
            } else {
                None
            };
        }
        if spec
            .flags
            .as_ref()
            .is_some_and(|flags| *flags == Default::default())
        {
            spec.flags = None;
        }
        Ok(secrets)
    }

    pub(super) fn choose(&mut self, id: &str, index: usize, window: &mut Window, cx: &mut App) {
        let values: &[&str] = match id {
            "default_protocol" => &["", "tcp", "udp", "wg", "quic", "ws", "wss"],
            "encryption_algorithm" => &["", "aes-gcm", "aes-256-gcm", "chacha20"],
            _ => return,
        };
        if let Some(value) = values.get(index) {
            self.text[id].update(cx, |input, cx| input.set_value(*value, window, cx));
        }
    }

    pub(super) fn render(
        row: &'static FieldRow,
        view: &MainView,
        rejected: &mut Option<SharedString>,
        cx: &mut Context<MainView>,
    ) -> Option<AnyElement> {
        let e = &view.editor.extended;
        let label = field_label(row);
        let writable = can_edit(view, cx);
        let id = row.id;
        if matches!(id, "default_protocol" | "encryption_algorithm") {
            let raw = e.text[id].read(cx).value().to_ascii_lowercase();
            let values: &[&str] = if id == "default_protocol" {
                &["", "tcp", "udp", "wg", "quic", "ws", "wss"]
            } else {
                &["", "aes-gcm", "aes-256-gcm", "chacha20"]
            };
            let canonical = match raw.as_str() {
                "openssl-aes-gcm" => "aes-gcm",
                "openssl-aes-256-gcm" => "aes-256-gcm",
                "chacha20-poly1305" | "openssl-chacha20" => "chacha20",
                value => value,
            };
            return Some(super::select_choice(
                view,
                super::ChoiceTarget::Extended(id),
                label,
                values.iter().position(|v| *v == canonical),
                writable,
                cx,
            ));
        }
        if let Some(input) = e.text.get(id) {
            let field_id = SharedString::from(format!("editor-{}", id.replace('_', "-")));
            let status = if !writable {
                FieldState::ReadOnly
            } else if let Some(message) = rejected.take() {
                FieldState::Invalid(message)
            } else {
                FieldState::Editable
            };
            // Whole numbers are NumberBoxes; save still validates what is typed.
            let range = match id {
                // 2^53: the largest whole number a step keeps exact.
                "foreign_relay_bps_limit" | "instance_recv_bps_limit" => {
                    Some((0., 9_007_199_254_740_992.))
                }
                "multi_thread_count" => Some((0., f64::from(u32::MAX))),
                _ => None,
            };
            return Some(match range {
                Some(range) => number_field(field_id, label, None, input, status, range, cx),
                None => field(field_id, label, None, input, status, cx),
            });
        }
        if let Some(value) = e.toggles.get(id) {
            return Some(
                fluent_switch(
                    SharedString::from(format!("editor-{}", id.replace('_', "-"))),
                    label,
                    *value,
                    !writable,
                    cx.listener(move |this, checked, _, cx| {
                        if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                            this.editor.extended.toggles.insert(id, *checked);
                            cx.notify();
                        }
                    }),
                )
                .into_any_element(),
            );
        }
        if let Some(input) = e.lists.get(id) {
            let enabled = e.present.get(id).copied().unwrap_or(true);
            return Some(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(label)
                    .children(
                        e.present
                            .get(id)
                            .map(|value| presence_switch(row, *value, writable, cx)),
                    )
                    .children((id == "proxy_networks").then(|| t!("CA-ui.mapping_hint")))
                    .children(enabled.then(|| {
                        if writable {
                            input.clone().into_any_element()
                        } else {
                            div()
                                .child(input.read(cx).values_for_submit(cx).join(", "))
                                .into_any_element()
                        }
                    }))
                    .into_any_element(),
            );
        }
        if id == "secure_mode" {
            let credential = FIELDS
                .iter()
                .find(|r| r.id == "credential")
                .is_some_and(|r| locked_reason(r, view, cx).is_none());
            let labels = [
                t!("CA-ui.secure_off"),
                t!("CA-ui.secure_keys"),
                t!("CA-ui.secure_credential"),
            ];
            return Some(
                fluent_radio_group(
                    "editor-secure-source",
                    label,
                    &labels[..if credential { 3 } else { 2 }],
                    e.source,
                    !writable,
                    cx.listener(move |this, value, _, cx| {
                        if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                            this.editor.extended.source = *value;
                            this.editor.extended.clear_secrets();
                            cx.notify();
                        }
                    }),
                    cx,
                )
                .into_any_element(),
            );
        }
        if let Some(index) = ["private_key", "public_key", "credential"]
            .iter()
            .position(|name| *name == id)
        {
            let active = e.source == if index == 2 { 2 } else { 1 };
            if !active {
                return Some(
                    div()
                        .child(label)
                        .child(t!("CA-ui.source_inactive"))
                        .into_any_element(),
                );
            }
            let allow_keep = view.editor.host_backed
                && e.original_source == e.source
                && view.editor.secret.mode() == SecretMode::Keep
                && (index != 1 || e.keys[0].mode() == SecretMode::Keep);
            let weak = cx.weak_entity();
            return Some(e.keys[index].render_options(
                id,
                label,
                SecretFieldOptions {
                    allow_keep,
                    disabled: !writable,
                },
                move |mode, window, app| {
                    let _ = weak.update(app, |this, cx| {
                        if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                            this.editor.extended.keys[index].select(mode, window, cx);
                            cx.notify();
                        }
                    });
                },
                cx,
            ));
        }
        None
    }
}

fn presence_switch(
    row: &'static FieldRow,
    value: bool,
    writable: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    fluent_switch(
        SharedString::from(format!("editor-{}-override", row.id)),
        t!("CA-ui.override_default"),
        value,
        !writable,
        cx.listener(move |this, checked, _, cx| {
            if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                this.editor.extended.present.insert(row.id, *checked);
                if row.id == "managed_credentials" && !checked {
                    for entry in &mut this.editor.extended.managed {
                        entry.secret = SecretField::default();
                    }
                }
                cx.notify();
            }
        }),
    )
    .into_any_element()
}

/// Keep the credential edit panel shallow, like the editor's peer rows. Only
/// the selected credential has a DatePicker and masked input mounted.
#[inline(never)]
pub(super) fn render_managed(
    row: &'static FieldRow,
    view: &MainView,
    cx: &mut Context<MainView>,
) -> Vec<AnyElement> {
    use crate::kit::{
        list::{list_view, list_view_item},
        ui::{BtnStyle, action_button},
    };
    use gpui_kit::{
        InteractiveElement as _, StatefulInteractiveElement as _, TestSupportExt as _,
        component::{Size, button::ButtonVariant},
    };
    let e = &view.editor.extended;
    let writable = can_edit(view, cx);
    let mut elements = vec![
        div()
            .id("editor-row-managed_credentials")
            .test_support()
            .aria_label(field_label(row))
            .flex()
            .flex_col()
            .gap_1()
            .child(field_label(row))
            .child(presence_switch(row, e.present[row.id], writable, cx))
            .into_any_element(),
    ];
    if !e.present[row.id] {
        return elements;
    }
    let keys: Vec<_> = e.managed.iter().map(|entry| entry.id.entity_id()).collect();
    let pick = |key| {
        cx.listener(move |this: &mut MainView, _: &(), _: &mut Window, cx| {
            if locked_reason(row, this, cx).is_none() {
                this.editor.extended.selected_managed = Some(key);
                cx.notify();
            }
        })
    };
    let mut items = Vec::with_capacity(keys.len());
    for (entry, &key) in e.managed.iter().zip(&keys) {
        let name = entry.id.read(cx).value().to_string();
        let label: SharedString = if name.is_empty() {
            t!("CA-ui.credential_id").into()
        } else {
            name.into()
        };
        let select = pick(key);
        items.push(list_view_item(
            SharedString::from(format!("select-managed-{key:?}")),
            label,
            Vec::new(),
            e.selected_managed == Some(key),
            Vec::new(),
            move |window, cx| select(&(), window, cx),
            cx,
        ));
    }
    let picks: Vec<_> = keys.iter().map(|&key| pick(key)).collect();
    elements.push(list_view(
        "editor-managed-list",
        field_label(row),
        items,
        keys.iter().position(|key| e.selected_managed == Some(*key)),
        std::rc::Rc::new(move |ix, window, cx| {
            if let Some(select) = picks.get(ix) {
                select(&(), window, cx);
            }
        }),
    ));
    if let Some(entry) = e
        .managed
        .iter()
        .find(|entry| Some(entry.id.entity_id()) == e.selected_managed)
    {
        elements.extend(render_managed_entry(row, view, entry, writable, cx));
    }
    elements.push(
        action_button(
            "editor-managed-add",
            t!("CA-ui.add"),
            BtnStyle::new(ButtonVariant::Secondary, Size::Small).disabled(!writable),
            cx.listener(move |this, _, window, cx| {
                if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                    let entry = ManagedRow::new(None, window, cx);
                    this.editor.extended.selected_managed = Some(entry.id.entity_id());
                    this.editor.extended.managed.push(entry);
                    cx.notify();
                }
            }),
        )
        .into_any_element(),
    );
    elements
}

#[inline(never)]
fn render_managed_entry(
    row: &'static FieldRow,
    view: &MainView,
    entry: &ManagedRow,
    writable: bool,
    cx: &mut Context<MainView>,
) -> Vec<AnyElement> {
    use crate::kit::ui::{BtnStyle, action_button};
    use gpui_kit::component::{Size, button::ButtonVariant};
    let e = &view.editor.extended;
    let key = entry.id.entity_id();
    let allow_keep = view.editor.host_backed
        && e.source == e.original_source
        && view.editor.secret.mode() == SecretMode::Keep
        && entry.id.read(cx).value().as_ref() == entry.original_id;
    let weak = cx.weak_entity();
    let state = if writable {
        FieldState::Editable
    } else {
        FieldState::ReadOnly
    };
    let toggle = |reusable: bool, value, cx: &mut Context<MainView>| {
        fluent_switch(
            SharedString::from(format!("editor-managed-{reusable}")),
            if reusable {
                t!("CA-ui.reusable")
            } else {
                t!("CA-ui.allow_relay")
            },
            value,
            !writable,
            cx.listener(move |this, checked, _, cx| {
                if can_edit(this, cx)
                    && locked_reason(row, this, cx).is_none()
                    && let Some(entry) = this
                        .editor
                        .extended
                        .managed
                        .iter_mut()
                        .find(|entry| entry.id.entity_id() == key)
                {
                    if reusable {
                        entry.reusable = *checked;
                    } else {
                        entry.relay = *checked;
                    }
                    cx.notify();
                }
            }),
        )
        .into_any_element()
    };
    vec![
        field(
            "editor-managed-id",
            t!("CA-ui.credential_id"),
            None,
            &entry.id,
            state,
            cx,
        ),
        div().child(t!("CA-ui.groups")).into_any_element(),
        if writable {
            entry.groups.clone().into_any_element()
        } else {
            div()
                .child(entry.groups.read(cx).values_for_submit(cx).join(", "))
                .into_any_element()
        },
        div().child(t!("CA-ui.allowed_proxies")).into_any_element(),
        if writable {
            entry.proxies.clone().into_any_element()
        } else {
            div()
                .child(entry.proxies.read(cx).values_for_submit(cx).join(", "))
                .into_any_element()
        },
        if writable {
            entry.expiry.clone().into_any_element()
        } else {
            div()
                .child(
                    entry
                        .expiry
                        .read(cx)
                        .value()
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                )
                .into_any_element()
        },
        toggle(true, entry.reusable, cx),
        toggle(false, entry.relay, cx),
        entry.secret.render_options(
            "editor-managed-secret",
            t!("CA-ui.credential_secret"),
            SecretFieldOptions {
                allow_keep,
                disabled: !writable,
            },
            move |mode, window, app| {
                let _ = weak.update(app, |this, cx| {
                    if can_edit(this, cx)
                        && locked_reason(row, this, cx).is_none()
                        && let Some(entry) = this
                            .editor
                            .extended
                            .managed
                            .iter_mut()
                            .find(|entry| entry.id.entity_id() == key)
                    {
                        entry.secret.select(mode, window, cx);
                        cx.notify();
                    }
                });
            },
            cx,
        ),
        action_button(
            "editor-managed-remove",
            t!("CA-ui.remove"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small).disabled(!writable),
            cx.listener(move |this, _, _, cx| {
                if can_edit(this, cx) && locked_reason(row, this, cx).is_none() {
                    let editor = &mut this.editor.extended;
                    editor.managed.retain(|entry| entry.id.entity_id() != key);
                    editor.selected_managed =
                        editor.managed.first().map(|entry| entry.id.entity_id());
                    cx.notify();
                }
            }),
        )
        .into_any_element(),
    ]
}

pub(super) fn proxy_mapping_active(view: &MainView, cx: &App) -> bool {
    let row = FIELDS
        .iter()
        .find(|row| row.id == "proxy_networks")
        .unwrap();
    if locked_reason(row, view, cx).is_some() {
        view.editor.original.proxy_networks.is_some()
    } else {
        view.editor.extended.present["proxy_networks"]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv6_validation_matches_global_and_ula_prefix_rule() {
        for cidr in ["2001:db8::/16", "3fff::1/128", "fc00::1/64", "fd00::1/128"] {
            assert!(ipv6_valid(cidr), "{cidr}");
        }
        for cidr in [
            "fe80::/64",
            "::1/128",
            "ff00::/64",
            "2001:db8::/15",
            "2001:db8::/129",
            "bad",
        ] {
            assert!(!ipv6_valid(cidr), "{cidr}");
        }
    }
    #[test]
    fn expiry_uses_local_civil_date_preserves_unchanged_timestamp_and_requires_tomorrow() {
        let minimum = jiff::civil::date(2030, 1, 2);
        let zone = TimeZone::fixed(jiff::tz::Offset::constant(8));
        let seconds = expiry_seconds(Some(minimum), None, 0, minimum, zone.clone()).unwrap();
        assert_eq!(
            Timestamp::from_second(seconds)
                .unwrap()
                .to_zoned_datetime(zone.clone())
                .date(),
            minimum
        );
        assert_eq!(
            expiry_seconds(
                Some(minimum),
                Some(minimum),
                seconds + 123,
                minimum,
                zone.clone()
            )
            .unwrap(),
            seconds + 123
        );
        assert!(
            expiry_seconds(Some(jiff::civil::date(2030, 1, 1)), None, 0, minimum, zone).is_err()
        );
    }
}
