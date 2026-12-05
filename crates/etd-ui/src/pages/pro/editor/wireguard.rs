//! Public WireGuard configuration only. Server keys stay with the background service.
use super::{ListMotion, can_edit, field_label, input, is_local, locked_reason, locked_row, rows};
use crate::{
    i18n::{
        portal::{reason, summary},
        t,
    },
    kit::{
        controls::fluent_checkbox,
        field::{FieldState, field},
        layout::card,
        list::{list_view, list_view_item},
        theme_transition::{Move, reposition_scrolled},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, fluent_switch},
    },
    shell::MainView,
};
use etd_app::{
    Failure, OperationKind, OperationStatus,
    pro::{
        fields::{FieldGroup, FieldRow},
        portal::rules::{self, Field, Issue, Reason},
    },
};
use etd_client::CallError;
use etd_contract::{
    HostMode, NetworkSpec, RequestId, capability,
    v1::{PortalDevice, PortalSpec, network_spec::Ipv4},
};
use gpui_kit::{
    AnyElement, App, Context, Entity, EntityId, InteractiveElement as _, IntoElement as _,
    ParentElement as _, Role, StatefulInteractiveElement as _, Styled as _, Subscription,
    TestSupportExt as _, Window,
    base::CheckboxState,
    component::{
        Size,
        button::ButtonVariant,
        input::{InputEvent, InputState},
    },
    div,
};
use std::{
    net::{IpAddr, SocketAddr},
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
    groups: Vec<String>,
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
            groups: device.map(|d| d.groups.clone()).unwrap_or_default(),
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
            scan.scalar(&device.groups);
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
    fn public_devices(&self, cx: &App) -> Vec<PortalDevice> {
        self.devices
            .iter()
            .map(|device| PortalDevice {
                name: device.name.read(cx).value().to_string(),
                virtual_ipv4_cidr: value(&device.address, cx),
                groups: device.groups.clone(),
            })
            .collect()
    }

    fn listen_issue(&self, cx: &App) -> Option<Issue> {
        (!valid_listen(&value(&self.listen, cx), self.enabled)).then_some(Issue(
            Field::Listen,
            if self.enabled {
                Reason::ListenReachable
            } else {
                Reason::Listen
            },
        ))
    }

    pub(super) fn collect(
        &mut self,
        spec: &mut NetworkSpec,
        caps: &[&str],
        has_secret: bool,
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
        let (range, dhcp) = match &spec.ipv4 {
            Some(Ipv4::Ipv4Cidr(cidr)) => (cidr.as_str(), false),
            Some(Ipv4::Dhcp(true)) => (spec.dhcp_ipv4_cidr.as_deref().unwrap_or_default(), true),
            _ => ("", false),
        };
        let devices = self.public_devices(cx);
        let declared: Vec<_> = spec
            .acl
            .iter()
            .flat_map(|acl| &acl.declares)
            .map(|d| d.name.clone())
            .collect();
        if let Some(issue) =
            rules::issues(&devices, self.enabled, has_secret, &declared, range, dhcp)
                .into_iter()
                .next()
                .or_else(|| self.listen_issue(cx))
        {
            if let Some(i) = issue.device() {
                self.selected = Some(self.devices[i].name.entity_id());
            }
            return Err(summary(issue));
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
// Retain only public control identities and choices. A change event from the
// secret input dismisses its error without reading or retaining its contents.
#[derive(PartialEq)]
enum FieldAnchor {
    Input(EntityId),
    Devices(usize),
    Groups(EntityId, Vec<String>),
    Secret(super::SecretMode, Option<EntityId>, bool),
}
pub(super) struct HostIssue {
    request: RequestId,
    visible: Option<Issue>,
    anchor: Option<FieldAnchor>,
    _subscription: Option<Subscription>,
}

fn field_anchor(
    view: &MainView,
    field: Field,
    cx: &App,
) -> Option<(FieldAnchor, Option<Entity<InputState>>)> {
    let wg = &view.editor.wireguard;
    if !wg.present {
        return None;
    }
    let input = match field {
        Field::Listen => &wg.listen,
        Field::Name(i) => &wg.devices.get(i)?.name,
        Field::Address(i) => &wg.devices.get(i)?.address,
        Field::Devices => return Some((FieldAnchor::Devices(wg.devices.len()), None)),
        Field::Groups(i) => {
            let device = wg.devices.get(i)?;
            return Some((
                FieldAnchor::Groups(device.name.entity_id(), device.groups.clone()),
                None,
            ));
        }
        Field::NetworkSecret => {
            let secret = &view.editor.secret;
            let input = secret.replacement();
            return Some((
                FieldAnchor::Secret(
                    secret.mode(),
                    input.map(Entity::entity_id),
                    has_secret(view, cx),
                ),
                input.cloned(),
            ));
        }
    };
    Some((FieldAnchor::Input(input.entity_id()), Some(input.clone())))
}

fn host_rejection(view: &MainView, cx: &App) -> Option<(RequestId, Issue)> {
    let editor = &view.editor;
    let id = editor
        .editing_instance
        .as_ref()
        .unwrap_or(&editor.new_draft_id);
    let op = view
        .controller
        .model
        .read(cx)
        .store
        .operations
        .iter()
        .rev()
        .find(|op| op.instance.as_ref() == Some(id) && op.kind == OperationKind::Apply)?;
    let OperationStatus::Failed(Failure::Call(CallError::Rejected(detail))) = &op.status else {
        return None;
    };
    Some((op.request_id.clone(), Issue::host(detail)?))
}

pub(crate) fn observe_host_issue(view: &mut MainView, cx: &mut Context<MainView>) {
    let Some((request, issue)) = host_rejection(view, cx) else {
        view.editor.wg_host_issue = None;
        return;
    };
    let previous = view
        .editor
        .wg_host_issue
        .as_ref()
        .filter(|last| last.request == request);
    if previous.is_some_and(|last| last.visible.is_none()) {
        return;
    }
    let (anchor, input) = field_anchor(view, issue.0, cx)
        .map_or((None, None), |(anchor, input)| (Some(anchor), input));
    if let Some(last) = previous {
        if last.anchor != anchor {
            view.editor.wg_host_issue.as_mut().unwrap().visible = None;
        }
        return;
    }
    let subscription = input.map(|input| {
        let observed = request.clone();
        cx.subscribe(&input, move |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(last) = &mut this.editor.wg_host_issue
                && last.request == observed
            {
                last.visible = None;
                cx.notify();
            }
        })
    });
    view.editor.wg_host_issue = Some(HostIssue {
        request,
        visible: anchor.is_some().then_some(issue),
        anchor,
        _subscription: subscription,
    });
}

fn last_host_issue(view: &MainView) -> Option<Issue> {
    let issue = view.editor.wg_host_issue.as_ref()?.visible?;
    Some(
        if view.editor.wireguard.enabled && issue.1 == Reason::DraftName {
            Issue(issue.0, Reason::Name)
        } else {
            issue
        },
    )
}

fn has_secret(view: &MainView, cx: &App) -> bool {
    let stored = view
        .editor
        .editing_instance
        .as_ref()
        .and_then(|id| view.controller.model.read(cx).store.instance(id))
        .and_then(|entry| entry.desired.as_ref()?.spec.as_ref());
    view.editor.portal_has_secret(stored, cx)
}

pub(super) fn secret_issue(view: &MainView, cx: &App) -> bool {
    let wg = &view.editor.wireguard;
    wg.present
        && wg.enabled
        && can_write(view, cx)
        && (!has_secret(view, cx)
            || last_host_issue(view).is_some_and(|i| i.0 == Field::NetworkSecret))
}

fn inline_error(id: impl Into<gpui_kit::ElementId>, text: &'static str, cx: &App) -> AnyElement {
    FluentInfoBar::new(id, InfoSeverity::Error, text).render(cx)
}
pub(super) fn secret_error(cx: &App) -> AnyElement {
    inline_error("editor-wg-secret-error", reason(Reason::NetworkSecret), cx)
}

fn status(writable: bool, issues: &[Issue], field: Field) -> FieldState {
    if !writable {
        FieldState::ReadOnly
    } else if let Some(issue) = issues.iter().find(|i| i.0 == field) {
        FieldState::Invalid(reason(issue.1).into())
    } else {
        FieldState::Editable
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
        {
            let wg = &view.editor.wireguard;
            let issues: Vec<_> = wg
                .listen_issue(cx)
                .into_iter()
                .chain(last_host_issue(view))
                .collect();
            status(can_write(view, cx), &issues, Field::Listen)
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
    let declared = view.editor.acl.declared_names(cx);
    let dhcp = view.editor.checked("dhcp");
    let range = if dhcp {
        view.editor.extended.dhcp_ipv4_range(cx)
    } else {
        view.editor.value("ipv4_cidr", cx)
    };
    let mut issues = rules::issues(
        &wg.public_devices(cx),
        wg.enabled,
        has_secret(view, cx),
        &declared,
        &range,
        dhcp,
    );
    issues.extend(last_host_issue(view));
    if let Some(issue) = issues.iter().find(|i| i.0 == Field::Devices) {
        result = result.child(inline_error("editor-wg-devices-error", reason(issue.1), cx));
    }
    let keys: Vec<EntityId> = wg.devices.iter().map(|d| d.name.entity_id()).collect();
    let pick = |key: EntityId| {
        cx.listener(move |this: &mut MainView, _: &(), _: &mut Window, cx| {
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
        })
    };
    let mut items = Vec::with_capacity(keys.len());
    for (i, (device, &key)) in wg.devices.iter().zip(&keys).enumerate() {
        let name = value(&device.name, cx);
        let label = if name.is_empty() {
            t!("CB-wg-ui.device", device = i + 1)
        } else {
            name
        };
        let mut secondary = vec![value(&device.address, cx).into_any_element()];
        if wg.selected != Some(key)
            && let Some(issue) = issues.iter().find(|issue| issue.device() == Some(i))
        {
            secondary.push(inline_error(
                format!("editor-wg-device-{i}-error"),
                reason(issue.1),
                cx,
            ));
        }
        let remove = writable.then(|| {
            action_button(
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
            )
        });
        let select = pick(key);
        let item = list_view_item(
            format!("editor-wg-device-{i}-select"),
            label,
            secondary,
            wg.selected == Some(key),
            remove.into_iter().collect(),
            move |window, cx| select(&(), window, cx),
            cx,
        );
        items.push(reposition_scrolled(
            format!("wg-device-{key:?}"),
            wg.motion.movement,
            item,
            &view.editor.scroll,
            wg.motion.generation,
            device.added,
        ));
    }
    let selected = keys.iter().position(|key| wg.selected == Some(*key));
    let picks: Vec<_> = keys.iter().map(|&key| pick(key)).collect();
    result = result.child(list_view(
        "editor-wg-devices",
        t!("CB-wg-ui.devices"),
        items,
        selected,
        std::rc::Rc::new(move |ix, window, cx| {
            if let Some(select) = picks.get(ix) {
                select(&(), window, cx);
            }
        }),
    ));
    if let Some(i) = selected {
        result = result.child(render_device_editor(
            view,
            i,
            &wg.devices[i],
            &declared,
            &issues,
            cx,
        ));
    }
    if writable {
        if wg.enabled && wg.devices.len() == rules::MAX_DEVICES {
            result = result.child(note("editor-wg-limit", reason(Reason::DeviceLimit), cx));
        }
        result = result.child(action_button(
            "editor-wg-add-device",
            t!("CB-wg-ui.add_device"),
            BtnStyle::new(ButtonVariant::Default, Size::Small)
                .icon("fluent/add.svg")
                .disabled(wg.enabled && wg.devices.len() >= rules::MAX_DEVICES),
            cx.listener(|this, _, window, cx| {
                if can_write(this, cx)
                    && this.editor.wireguard.present
                    && (!this.editor.wireguard.enabled
                        || this.editor.wireguard.devices.len() < rules::MAX_DEVICES)
                {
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
    declared: &[String],
    issues: &[Issue],
    cx: &mut Context<MainView>,
) -> AnyElement {
    let writable = can_write(view, cx);
    let groups = render_groups(i, device, declared, writable, cx);
    card(format!("editor-wg-device-{i}-card"), cx)
        .flex()
        .flex_col()
        .gap_2()
        .child(field(
            format!("editor-wg-device-{i}-name"),
            t!("CB-wg-ui.name"),
            Some(t!("CB-wg-ui.name_help").into()),
            &device.name,
            status(writable, issues, Field::Name(i)),
            cx,
        ))
        .child(field(
            format!("editor-wg-device-{i}-address"),
            t!("CB-wg-ui.virtual"),
            Some(t!("CB-wg-ui.virtual_help").into()),
            &device.address,
            status(writable, issues, Field::Address(i)),
            cx,
        ))
        .child(t!("CB-wg-ui.groups"))
        .child(groups)
        .children(
            issues
                .iter()
                .find(|issue| issue.0 == Field::Groups(i))
                .map(|issue| inline_error("editor-wg-groups-error", reason(issue.1), cx)),
        )
        .into_any_element()
}

#[inline(never)]
fn render_groups(
    i: usize,
    device: &DeviceDraft,
    declared: &[String],
    writable: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    if !writable {
        return div().child(device.groups.join(", ")).into_any_element();
    }
    let mut choices = div().flex().flex_wrap().gap_2();
    // Keep an old or renamed group visible so it can be removed explicitly.
    let names: std::collections::BTreeSet<_> = declared.iter().chain(&device.groups).collect();
    if names.is_empty() {
        return note("editor-wg-groups-empty", t!("CB-wg-ui.declare_groups"), cx);
    }
    for (n, name) in names.into_iter().enumerate() {
        let key = device.name.entity_id();
        let selected = device.groups.contains(name);
        let group = name.clone();
        choices = choices.child(fluent_checkbox(
            format!("editor-wg-device-{i}-group-{n}"),
            name.clone(),
            if selected {
                CheckboxState::Checked
            } else {
                CheckboxState::Unchecked
            },
            false,
            cx.listener(move |this, state: &CheckboxState, _, cx| {
                let on = *state == CheckboxState::Checked;
                if !can_write(this, cx)
                    || (on && !this.editor.acl.declared_names(cx).contains(&group))
                {
                    return;
                }
                if let Some(device) = this
                    .editor
                    .wireguard
                    .devices
                    .iter_mut()
                    .find(|d| d.name.entity_id() == key)
                {
                    if on {
                        if !device.groups.contains(&group) {
                            device.groups.push(group.clone());
                        }
                    } else {
                        device.groups.retain(|g| g != &group);
                    }
                    cx.notify();
                }
            }),
            cx,
        ));
    }
    choices.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
