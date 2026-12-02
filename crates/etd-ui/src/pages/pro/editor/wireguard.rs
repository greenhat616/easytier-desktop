//! Public WireGuard configuration only. Server keys stay with the background service.
use super::{
    ListMotion, can_edit, field_label, input, is_local, locked_reason, locked_row, rows, tokens,
};
use crate::{
    i18n::t,
    kit::{
        field::{FieldState, field},
        theme_transition::{Move, reposition_scrolled},
        token_input::TokenInput,
        ui::{BtnStyle, action_button, fluent_switch},
    },
    shell::MainView,
};
use etd_app::pro::fields::{FieldGroup, FieldRow};
use etd_contract::{
    HostMode, NetworkSpec, capability,
    v1::{PortalDevice, PortalSpec, network_spec::Ipv4},
};
use gpui_kit::{
    AnyElement, App, Context, Entity, EntityId, InteractiveElement as _, IntoElement as _,
    ParentElement as _, Role, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    Window,
    component::{Size, button::ButtonVariant, input::InputState},
    div,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};

pub(super) struct WireGuardEditor {
    pub(super) cleared: bool,
    present: bool,
    enabled: bool,
    listen: Entity<InputState>,
    devices: Vec<DeviceDraft>,
    selected: Option<EntityId>,
    motion: ListMotion,
}
struct DeviceDraft {
    name: Entity<InputState>,
    address: Entity<InputState>,
    groups: Entity<TokenInput>,
    added: Option<Instant>,
}
impl DeviceDraft {
    fn new(device: Option<&PortalDevice>, window: &mut Window, cx: &mut App) -> Self {
        Self {
            name: input(device.map_or("", |d| d.name.as_str()), window, cx),
            address: input(
                device.map_or("", |d| d.virtual_ipv4_cidr.as_str()),
                window,
                cx,
            ),
            groups: tokens(
                "editor-wg-device-groups",
                device.map_or(&[], |d| d.groups.as_slice()),
                window,
                cx,
            ),
            added: device.is_none().then(|| cx.background_executor().now()),
        }
    }
}
fn value(entity: &Entity<InputState>, cx: &App) -> String {
    entity.read(cx).value().trim().to_owned()
}

impl WireGuardEditor {
    pub(super) fn scan_draft(&self, scan: &mut super::dirty::DraftScan, cx: &App) {
        scan.scalar(self.present);
        scan.scalar(self.cleared);
        scan.scalar(self.enabled);
        scan.input(&self.listen, cx);
        scan.scalar(self.devices.len());
        for device in &self.devices {
            scan.input(&device.name, cx);
            scan.input(&device.address, cx);
            scan.tokens(&device.groups, cx);
        }
    }

    pub(super) fn load(portal: Option<&PortalSpec>, window: &mut Window, cx: &mut App) -> Self {
        let devices: Vec<_> = portal.map_or_else(Vec::new, |portal| {
            portal
                .devices
                .iter()
                .map(|device| DeviceDraft::new(Some(device), window, cx))
                .collect()
        });
        let selected = devices.first().map(|device| device.name.entity_id());
        Self {
            cleared: false,
            present: portal.is_some(),
            enabled: portal.is_some_and(|p| p.enabled),
            listen: input(portal.map_or("", |p| p.listen_socket.as_str()), window, cx),
            devices,
            selected,
            motion: ListMotion::new(),
        }
    }
    pub(super) fn collect(
        &mut self,
        spec: &mut NetworkSpec,
        caps: &[&str],
        cx: &App,
    ) -> Result<(), String> {
        if self.cleared {
            spec.vpn_portal = None;
            return Ok(());
        }
        if !self.present {
            return Ok(());
        }
        if !caps.contains(&capability::CONFIG_VPN_PORTAL) {
            return Err(t!("CA-ui.awaiting_verification").into());
        }
        let listen_socket = value(&self.listen, cx);
        if !valid_listen(&listen_socket, self.enabled) {
            return Err(if self.enabled {
                t!("CB-wg-ui.listen_reachable")
            } else {
                t!("CB-wg-ui.listen_socket")
            }
            .into());
        }
        let (range, dhcp) = match &spec.ipv4 {
            Some(Ipv4::Ipv4Cidr(cidr)) => (cidr.as_str(), false),
            Some(Ipv4::Dhcp(true)) => (spec.dhcp_ipv4_cidr.as_deref().unwrap_or_default(), true),
            _ => ("", false),
        };
        let mut devices = Vec::with_capacity(self.devices.len());
        let mut names = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for (i, device) in self.devices.iter().enumerate() {
            let name = value(&device.name, cx);
            let virtual_ipv4_cidr = value(&device.address, cx);
            let groups = device.groups.read(cx).values_for_submit(cx);
            let invalid = if !valid_name(&name) {
                Some(t!("CB-wg-ui.name_invalid"))
            } else if !names.insert(name.clone()) {
                Some(t!("CB-wg-ui.duplicate_name"))
            } else {
                match virtual_address(&virtual_ipv4_cidr) {
                    None => Some(t!("CB-wg-ui.virtual_invalid")),
                    Some(ip) if !addresses.insert(ip) => Some(t!("CB-wg-ui.duplicate_address")),
                    Some(ip) => address_problem(ip, range, dhcp),
                }
            };
            if let Some(reason) = invalid {
                self.selected = Some(device.name.entity_id());
                return Err(t!("CB-wg-ui.device_error", device = i + 1, reason = reason));
            }
            let mut seen = BTreeSet::new();
            if groups.iter().any(|group| {
                group.is_empty()
                    || group.trim() != group
                    || group.len() > 256
                    || group.chars().any(char::is_control)
                    || !seen.insert(group)
            }) {
                return Err(t!(
                    "CB-wg-ui.device_error",
                    device = i + 1,
                    reason = t!("CB-wg-ui.groups_invalid")
                ));
            }
            devices.push(PortalDevice {
                name,
                virtual_ipv4_cidr,
                groups,
            });
        }
        spec.vpn_portal = Some(PortalSpec {
            enabled: self.enabled,
            listen_socket,
            devices,
            key_generation: 0,
        });
        Ok(())
    }
}

// Mirror the public syntax checks only; the host verifies actual ownership,
// reachability and cleanup. A disabled draft may retain a wildcard address.
fn valid_listen(raw: &str, enabled: bool) -> bool {
    if !enabled && raw.is_empty() {
        return true;
    }
    let Ok(socket) = raw.parse::<SocketAddr>() else {
        return false;
    };
    if socket.port() == 0 || socket.ip().is_multicast() {
        return false;
    }
    if !enabled {
        return true;
    }
    !matches!(socket,SocketAddr::V6(address) if address.scope_id()!=0)
        && match socket.ip() {
            IpAddr::V4(ip) => {
                ip.octets()[0] != 0
                    && ip.octets()[0] < 224
                    && !ip.is_documentation()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
            }
            IpAddr::V6(ip) => {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_unicast_link_local()
                    && !ip.is_multicast()
                    && ip.to_ipv4().is_none()
            }
        }
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
fn virtual_address(raw: &str) -> Option<Ipv4Addr> {
    let (ip, _) = ipv4_cidr(raw)?;
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()).then_some(ip)
}

fn ipv4_cidr(raw: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip, prefix) = raw.split_once('/')?;
    let prefix = prefix.parse().ok().filter(|p| *p <= 32)?;
    Some((ip.parse().ok()?, prefix))
}

fn address_problem(device: Ipv4Addr, range: &str, dhcp: bool) -> Option<&'static str> {
    let Some((base, prefix)) = ipv4_cidr(range) else {
        return Some(if dhcp {
            t!("CB-wg-ui.dhcp_range_required")
        } else {
            t!("CB-wg-ui.network_required")
        });
    };
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    let first = base.to_bits() & mask;
    let last = first | !mask;
    let ip = device.to_bits();
    if ip & mask != first {
        Some(t!("CB-wg-ui.outside_network"))
    } else if !dhcp && device == base {
        Some(t!("CB-wg-ui.host_address"))
    } else if prefix < 31 && (ip == first || ip == last) {
        Some(t!("CB-wg-ui.reserved_address"))
    } else {
        None
    }
}
fn can_write(view: &MainView, cx: &App) -> bool {
    can_edit(view, cx)
        && !is_local(view, cx)
        && etd_app::pro::fields::available_config_capabilities(
            &view.controller.model.read(cx).store,
        )
        .contains(&capability::CONFIG_VPN_PORTAL)
}
fn can_clear(view: &MainView, cx: &App) -> bool {
    can_edit(view, cx)
        && (is_local(view, cx)
            || view
                .controller
                .model
                .read(cx)
                .store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.minor >= 2))
}
fn unavailable_reason(row: &FieldRow, view: &MainView, cx: &App) -> Option<&'static str> {
    if !is_local(view, cx)
        && view
            .controller
            .model
            .read(cx)
            .store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.host_mode == HostMode::User)
    {
        Some(t!("CB-wg-ui.privileged_only"))
    } else {
        locked_reason(row, view, cx)
    }
}
fn locked(row: &FieldRow, reason: &'static str, view: &MainView, cx: &App) -> AnyElement {
    locked_row(
        row,
        reason,
        super::locked_value(&view.editor.original, row.id).map(|(value, _)| value),
        cx,
    )
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::WireGuard, view, cx, |row, view, cx| {
        match row.id {
            "vpn_portal" => Some(render_presence(row, view, cx)),
            "vpn_portal_listen" => Some(render_listen(row, view, cx)),
            "vpn_portal_private_key" => Some(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(field_label(row))
                    .child(note(
                        "editor-wg-managed-key",
                        t!("CB-wg-ui.managed_key"),
                        cx,
                    ))
                    .into_any_element(),
            ),
            "vpn_portal_clients" => Some(render_devices(row, view, cx)),
            _ => None,
        }
    })
}
#[inline(never)]
fn note(id: &'static str, text: &'static str, cx: &App) -> AnyElement {
    div()
        .id(id)
        .test_support()
        .role(Role::Note)
        .aria_label(text)
        .text_sm()
        .text_color(crate::theme::text_secondary(cx))
        .child(text)
        .into_any_element()
}

#[inline(never)]
fn render_presence(row: &FieldRow, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let wg = &view.editor.wireguard;
    let reason = unavailable_reason(row, view, cx);
    let control = if let Some(reason) = reason {
        locked(row, reason, view, cx)
    } else if wg.present {
        fluent_switch(
            "editor-wg-enabled",
            t!("CB-wg-ui.enabled"),
            wg.enabled,
            !can_write(view, cx),
            cx.listener(|this, value, _, cx| {
                if can_write(this, cx) {
                    this.editor.wireguard.enabled = *value;
                    cx.notify();
                }
            }),
        )
    } else {
        div()
            .child(field_label(row))
            .child(note(
                "editor-wg-not-configured",
                t!("CB-wg-ui.not_configured"),
                cx,
            ))
            .into_any_element()
    };
    let mut result = div().flex().flex_col().gap_2().child(control);
    if wg.present && can_clear(view, cx) {
        result = result.child(action_button(
            "editor-wg-clear",
            t!("CB-wg-ui.clear"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|this, _, window, cx| {
                if can_clear(this, cx) && this.editor.wireguard.present {
                    this.editor.wireguard = WireGuardEditor::load(None, window, cx);
                    this.editor.wireguard.cleared = true;
                    cx.notify();
                }
            }),
        ));
    } else if !wg.present && !wg.cleared && can_write(view, cx) {
        result = result.child(action_button(
            "editor-wg-configure",
            t!("CB-wg-ui.configure"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|this, _, _, cx| {
                if can_write(this, cx) {
                    this.editor.wireguard.present = true;
                    cx.notify();
                }
            }),
        ));
    }
    if wg.cleared {
        let mut pending = div().flex().flex_wrap().items_center().gap_2().child(note(
            "editor-wg-clear-pending",
            t!("CB-wg-ui.clear_pending"),
            cx,
        ));
        if can_edit(view, cx) {
            pending = pending.child(action_button(
                "editor-wg-undo-clear",
                t!("CB-wg-ui.undo_clear"),
                BtnStyle::new(ButtonVariant::Default, Size::Small),
                cx.listener(|this, _, window, cx| {
                    if can_edit(this, cx) && this.editor.wireguard.cleared {
                        this.editor.wireguard = WireGuardEditor::load(
                            this.editor.original.vpn_portal.as_ref(),
                            window,
                            cx,
                        );
                        cx.notify();
                    }
                }),
            ));
        }
        result = result.child(pending);
    }
    if wg.present || reason.is_none() {
        result = result.child(note("editor-wg-restart", t!("CB-wg-ui.restart"), cx));
    }
    result.into_any_element()
}
#[inline(never)]
fn render_listen(row: &FieldRow, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    if let Some(reason) = unavailable_reason(row, view, cx) {
        return locked(row, reason, view, cx);
    }
    if !view.editor.wireguard.present {
        return div()
            .child(field_label(row))
            .child(note(
                "editor-wg-listen-absent",
                t!("CB-wg-ui.not_configured"),
                cx,
            ))
            .into_any_element();
    }
    field(
        "editor-wg-listen",
        t!("CB-wg-ui.listen"),
        Some(t!("CB-wg-ui.listen_help").into()),
        &view.editor.wireguard.listen,
        if can_write(view, cx) {
            FieldState::Editable
        } else {
            FieldState::ReadOnly
        },
        cx,
    )
}

#[inline(never)]
fn render_devices(row: &FieldRow, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    if let Some(reason) = unavailable_reason(row, view, cx) {
        return locked(row, reason, view, cx);
    }
    let wg = &view.editor.wireguard;
    let writable = can_write(view, cx);
    let mut result = div().flex().flex_col().gap_2().child(field_label(row));
    if !wg.present {
        return result
            .child(note(
                "editor-wg-devices-absent",
                t!("CB-wg-ui.not_configured"),
                cx,
            ))
            .into_any_element();
    }
    for (i, device) in wg.devices.iter().enumerate() {
        let key = device.name.entity_id();
        let name = value(&device.name, cx);
        let label = if name.is_empty() {
            t!("CB-wg-ui.device", device = i + 1)
        } else {
            name
        };
        let mut line = div()
            .flex()
            .items_center()
            .gap_2()
            .child(action_button(
                format!("editor-wg-device-{i}-select"),
                label,
                BtnStyle::new(
                    if wg.selected == Some(key) {
                        ButtonVariant::Primary
                    } else {
                        ButtonVariant::Default
                    },
                    Size::Small,
                ),
                cx.listener(move |this, _, _, cx| {
                    if this
                        .editor
                        .wireguard
                        .devices
                        .iter()
                        .any(|d| d.name.entity_id() == key)
                    {
                        this.editor.wireguard.selected = Some(key);
                        cx.notify();
                    }
                }),
            ))
            .child(value(&device.address, cx));
        if writable {
            line = line.child(action_button(
                format!("editor-wg-device-{i}-remove"),
                t!("CB-wg-ui.remove_device"),
                BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/delete.svg"),
                cx.listener(move |this, _, _, cx| {
                    if can_write(this, cx) {
                        let editor = &mut this.editor.wireguard;
                        editor.devices.retain(|d| d.name.entity_id() != key);
                        if editor.selected == Some(key) {
                            editor.selected = editor.devices.first().map(|d| d.name.entity_id());
                        }
                        editor.motion.change(Move::close_gap());
                        cx.notify();
                    }
                }),
            ));
        }
        let mut card = div().flex().flex_col().gap_2().child(line);
        if wg.selected == Some(key) {
            card = card.child(render_device_editor(view, i, device, cx));
        }
        result = result.child(reposition_scrolled(
            format!("wg-device-{key:?}"),
            wg.motion.movement,
            card.border_1()
                .border_color(crate::theme::card_stroke(cx))
                .rounded_md()
                .p_3()
                .into_any_element(),
            &view.editor.scroll,
            wg.motion.generation,
            device.added,
        ));
    }
    if writable {
        result = result.child(action_button(
            "editor-wg-add-device",
            t!("CB-wg-ui.add_device"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).icon("fluent/add.svg"),
            cx.listener(|this, _, window, cx| {
                if can_write(this, cx) && this.editor.wireguard.present {
                    let device = DeviceDraft::new(None, window, cx);
                    let editor = &mut this.editor.wireguard;
                    editor.selected = Some(device.name.entity_id());
                    editor.devices.push(device);
                    editor.motion.change(Move::make_room());
                    cx.notify();
                }
            }),
        ));
    }
    result.into_any_element()
}
#[inline(never)]
fn render_device_editor(
    view: &MainView,
    i: usize,
    device: &DeviceDraft,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let writable = can_write(view, cx);
    let status = || {
        if writable {
            FieldState::Editable
        } else {
            FieldState::ReadOnly
        }
    };
    let mut address_status = status();
    if writable && let Some(ip) = virtual_address(&value(&device.address, cx)) {
        let dhcp = view.editor.checked("dhcp");
        let range = if dhcp {
            view.editor.extended.dhcp_ipv4_range(cx)
        } else {
            view.editor.value("ipv4_cidr", cx)
        };
        if let Some(reason) = address_problem(ip, &range, dhcp) {
            address_status = FieldState::Invalid(reason.into());
        }
    }
    let groups = if writable {
        device.groups.clone().into_any_element()
    } else {
        div()
            .child(device.groups.read(cx).values_for_submit(cx).join(", "))
            .into_any_element()
    };
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(field(
            format!("editor-wg-device-{i}-name"),
            t!("CB-wg-ui.name"),
            Some(t!("CB-wg-ui.name_help").into()),
            &device.name,
            status(),
            cx,
        ))
        .child(field(
            format!("editor-wg-device-{i}-address"),
            t!("CB-wg-ui.virtual"),
            Some(t!("CB-wg-ui.virtual_help").into()),
            &device.address,
            address_status,
            cx,
        ))
        .child(t!("CB-wg-ui.groups"))
        .child(groups)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_range_matches_static_and_dhcp_host_rules() {
        let problem = |ip: &str, cidr, dhcp| address_problem(ip.parse().unwrap(), cidr, dhcp);
        for ip in ["10.0.1.1", "10.0.0.0", "10.0.0.255", "10.0.0.1"] {
            assert!(problem(ip, "10.0.0.1/24", false).is_some());
        }
        assert!(problem("10.0.0.1", "10.0.0.1/24", true).is_none());
        assert!(problem("10.0.0.1", "10.0.0.0/31", false).is_none());
        assert!(problem("10.0.0.1", "10.0.0.1/32", false).is_some());
        assert!(problem("10.0.0.1", "10.0.0.1/32", true).is_none());
        assert!(problem("10.0.0.1", "", true).is_some());
        assert!(problem("10.0.0.1", "0.0.0.0/0", false).is_none());
    }

    #[test]
    fn enabled_listener_requires_concrete_reachable_address_and_port() {
        for address in [
            "0.0.0.0:51820",
            "127.0.0.1:51820",
            "169.254.2.3:51820",
            "[::]:51820",
            "[::1]:51820",
            "[fe80::1]:51820",
            "192.0.2.2:51820",
            "192.168.1.5:0",
            "224.0.0.1:51820",
        ] {
            assert!(!valid_listen(address, true), "{address}");
        }
        assert!(valid_listen("192.168.1.5:51820", true));
        assert!(valid_listen("[fd00::5]:51820", true));
        for disabled in ["", "0.0.0.0:51820", "127.0.0.1:51820", "[::]:51820"] {
            assert!(valid_listen(disabled, false));
        }
    }
    #[test]
    fn device_fields_follow_host_syntax() {
        assert!(valid_name("laptop_1"));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(virtual_address("10.1.2.3/32").is_some());
        assert!(virtual_address("10.1.2.3/33").is_none());
        assert!(virtual_address("0.0.0.0/32").is_none());
    }
}
