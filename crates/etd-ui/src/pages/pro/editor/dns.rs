//! Capability-gated typed DNS editor. The host remains the authoritative DNS validator.
use super::{ListMotion, can_edit, field_label, input, is_local, locked_reason, locked_row, rows};
use crate::{
    i18n::t,
    kit::{
        controls::combo_box,
        field::{FieldState, field},
        theme_transition::{Move, reposition_scrolled},
        ui::{BtnStyle, action_button},
    },
    shell::MainView,
};
use etd_app::{Failure, OperationKind, OperationStatus, pro::fields::FieldGroup};
use etd_client::CallError;
use etd_contract::{
    ErrorCode, ErrorDetail, capability,
    v1::{DnsSpec, DnsZone, ZoneRecord, ZoneRecordType},
};
use gpui_kit::{
    AnyElement, App, Context, Entity, EntityId, InteractiveElement as _, IntoElement as _,
    ParentElement as _, Role, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, button::ButtonVariant, input::InputState},
    div, px,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Instant,
};

const TYPES: [ZoneRecordType; 3] = [
    ZoneRecordType::A,
    ZoneRecordType::Aaaa,
    ZoneRecordType::Cname,
];
const TYPE_LABELS: [&str; 3] = ["A", "AAAA", "CNAME"];

pub(super) struct DnsEditor {
    pub(super) cleared: bool,
    present: bool,
    domain: Entity<InputState>,
    zones: Vec<ZoneDraft>,
    motion: ListMotion,
    type_open: Option<EntityId>,
    problem: Option<Problem>,
}

struct ZoneDraft {
    origin: Entity<InputState>,
    ttl: Entity<InputState>,
    records: Vec<RecordDraft>,
    motion: ListMotion,
    added: Option<Instant>,
}

struct RecordDraft {
    owner: Entity<InputState>,
    kind: Option<usize>,
    value: Entity<InputState>,
    ttl: Entity<InputState>,
    added: Option<Instant>,
}

fn ttl_text(ttl: Option<u32>) -> String {
    ttl.map(|value| value.to_string()).unwrap_or_default()
}
fn value(state: &Entity<InputState>, cx: &App) -> String {
    state.read(cx).value().trim().to_owned()
}

impl ZoneDraft {
    fn new(zone: Option<&DnsZone>, window: &mut Window, cx: &mut App) -> Self {
        Self {
            origin: input(zone.map_or("", |zone| zone.origin.as_str()), window, cx),
            ttl: input(ttl_text(zone.and_then(|zone| zone.ttl_seconds)), window, cx),
            records: zone.map_or_else(Vec::new, |zone| {
                zone.records
                    .iter()
                    .map(|record| RecordDraft::new(Some(record), window, cx))
                    .collect()
            }),
            motion: ListMotion::new(),
            added: zone.is_none().then(|| cx.background_executor().now()),
        }
    }
}
impl RecordDraft {
    fn new(record: Option<&ZoneRecord>, window: &mut Window, cx: &mut App) -> Self {
        Self {
            owner: input(
                record.map_or("", |record| record.owner.as_str()),
                window,
                cx,
            ),
            kind: record.map_or(Some(0), |record| {
                TYPES.iter().position(|kind| *kind as i32 == record.r#type)
            }),
            value: input(
                record.map_or("", |record| record.value.as_str()),
                window,
                cx,
            ),
            ttl: input(
                ttl_text(record.and_then(|record| record.ttl_seconds)),
                window,
                cx,
            ),
            added: record.is_none().then(|| cx.background_executor().now()),
        }
    }
}
impl DnsEditor {
    pub(super) fn scan_draft(&self, scan: &mut super::dirty::DraftScan, cx: &App) {
        scan.scalar(self.present);
        scan.scalar(self.cleared);
        scan.input(&self.domain, cx);
        scan.scalar(self.zones.len());
        for zone in &self.zones {
            scan.input(&zone.origin, cx);
            scan.input(&zone.ttl, cx);
            scan.scalar(zone.records.len());
            for record in &zone.records {
                scan.input(&record.owner, cx);
                scan.scalar(record.kind);
                scan.input(&record.value, cx);
                scan.input(&record.ttl, cx);
            }
        }
    }

    pub(super) fn load(spec: Option<&DnsSpec>, window: &mut Window, cx: &mut App) -> Self {
        Self {
            cleared: false,
            present: spec.is_some(),
            domain: input(
                spec.and_then(|spec| spec.domain.as_deref())
                    .unwrap_or_default(),
                window,
                cx,
            ),
            zones: spec.map_or_else(Vec::new, |spec| {
                spec.zones
                    .iter()
                    .map(|zone| ZoneDraft::new(Some(zone), window, cx))
                    .collect()
            }),
            motion: ListMotion::new(),
            type_open: None,
            problem: None,
        }
    }

    // A locked row is never silently dropped or rewritten. Only an explicit
    // clear may modify it without current proof, and the common editor adds
    // the understood marker for both old and new rows.
    pub(super) fn collect(
        &mut self,
        spec: &mut etd_contract::NetworkSpec,
        caps: &[&str],
        cx: &App,
    ) -> Result<(), String> {
        self.problem = None;
        if self.cleared {
            spec.dns = None;
            return Ok(());
        }
        if !self.present {
            return Ok(());
        }
        if !caps.contains(&capability::CONFIG_DNS) {
            return Err(t!("CA-ui.awaiting_verification").into());
        }
        match self.parse(spec.magic_dns, cx) {
            Ok(dns) => {
                spec.dns = Some(dns);
                Ok(())
            }
            Err(problem) => {
                self.problem = Some(problem);
                Err(problem.summary())
            }
        }
    }

    fn parse(&self, magic_dns: bool, cx: &App) -> Result<DnsSpec, Problem> {
        if !magic_dns {
            return Err(Problem::new(Location::General, Reason::MagicOff));
        }
        let domain = value(&self.domain, cx);
        if !domain.is_empty() {
            suffix(&domain, Location::Domain)?;
        }
        let mut zones = Vec::with_capacity(self.zones.len());
        for (z, zone) in self.zones.iter().enumerate() {
            let origin = value(&zone.origin, cx);
            suffix(&origin, Location::Origin(z))?;
            let ttl_seconds = ttl(&value(&zone.ttl, cx), Location::ZoneTtl(z))?;
            let mut records = Vec::with_capacity(zone.records.len());
            for (r, record) in zone.records.iter().enumerate() {
                let owner = value(&record.owner, cx);
                if owner.is_empty() {
                    return Err(Problem::new(Location::Owner(z, r), Reason::OwnerRequired));
                }
                let kind = record
                    .kind
                    .and_then(|index| TYPES.get(index))
                    .ok_or_else(|| Problem::new(Location::Type(z, r), Reason::Type))?;
                let data = value(&record.value, cx);
                let error = match kind {
                    ZoneRecordType::A if data.parse::<Ipv4Addr>().is_err() => Some(Reason::Ipv4),
                    ZoneRecordType::Aaaa if data.parse::<Ipv6Addr>().is_err() => Some(Reason::Ipv6),
                    ZoneRecordType::Cname
                        if data.is_empty()
                            || data.chars().any(|c| c.is_whitespace() || c.is_control()) =>
                    {
                        Some(Reason::Cname)
                    }
                    _ => None,
                };
                if let Some(reason) = error {
                    return Err(Problem::new(Location::Value(z, r), reason));
                }
                records.push(ZoneRecord {
                    owner,
                    r#type: *kind as i32,
                    value: data,
                    ttl_seconds: ttl(&value(&record.ttl, cx), Location::RecordTtl(z, r))?,
                });
            }
            zones.push(DnsZone {
                origin,
                ttl_seconds,
                records,
            });
        }
        Ok(DnsSpec {
            domain: (!domain.is_empty()).then_some(domain),
            zones,
        })
    }

    fn choose(&mut self, key: EntityId, index: usize) {
        if index < TYPES.len()
            && let Some(record) = self
                .zones
                .iter_mut()
                .flat_map(|zone| &mut zone.records)
                .find(|row| row.owner.entity_id() == key)
        {
            record.kind = Some(index);
            self.problem = None;
        }
        self.type_open = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Location {
    General,
    Domain,
    Origin(usize),
    ZoneTtl(usize),
    Owner(usize, usize),
    Type(usize, usize),
    Value(usize, usize),
    RecordTtl(usize, usize),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    SystemResolver,
    ResolverName,
    RecordValue,
    MagicOff,
    Suffix,
    Labels,
    Ttl,
    OwnerRequired,
    Owner,
    Type,
    Ipv4,
    Ipv6,
    Cname,
    DuplicateRecord,
    SameTtl,
    DuplicateOrigin,
    CnameOnly,
    OutsideZone,
    Invalid,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Problem {
    location: Location,
    reason: Reason,
}
impl Problem {
    fn new(location: Location, reason: Reason) -> Self {
        Self { location, reason }
    }
    fn reason(self) -> &'static str {
        match self.reason {
            Reason::ResolverName => t!("CB-dns-ui.resolver_name"),
            Reason::RecordValue => t!("CB-dns-ui.invalid_value"),
            Reason::SystemResolver => t!("CB-dns-ui.system_resolver"),
            Reason::MagicOff => t!("CB-dns-ui.magic_required"),
            Reason::Suffix => t!("CB-dns-ui.invalid_suffix"),
            Reason::Labels => t!("CB-dns-ui.two_labels"),
            Reason::Ttl => t!("CB-dns-ui.ttl_range"),
            Reason::OwnerRequired => t!("CB-dns-ui.owner_required"),
            Reason::Owner => t!("CB-dns-ui.invalid_owner"),
            Reason::Type => t!("CB-dns-ui.invalid_type"),
            Reason::Ipv4 => t!("CB-dns-ui.ipv4"),
            Reason::Ipv6 => t!("CB-dns-ui.ipv6"),
            Reason::Cname => t!("CB-dns-ui.cname"),
            Reason::DuplicateRecord => t!("CB-dns-ui.duplicate_record"),
            Reason::SameTtl => t!("CB-dns-ui.same_ttl"),
            Reason::DuplicateOrigin => t!("CB-dns-ui.duplicate_origin"),
            Reason::CnameOnly => t!("CB-dns-ui.cname_only"),
            Reason::OutsideZone => t!("CB-dns-ui.outside_zone"),
            Reason::Invalid => t!("CB-dns-ui.invalid_config"),
        }
    }
    pub(crate) fn summary(self) -> String {
        let location = match self.location {
            Location::General => return self.reason().into(),
            Location::Domain => t!("CB-dns-ui.domain").to_owned(),
            Location::Origin(z) | Location::ZoneTtl(z) => {
                let field = if matches!(self.location, Location::Origin(_)) {
                    t!("CB-dns-ui.origin")
                } else {
                    t!("CB-dns-ui.ttl")
                };
                t!(
                    "CB-dns-ui.zone_field",
                    zone = z.saturating_add(1),
                    field = field
                )
            }
            Location::Owner(z, r)
            | Location::Type(z, r)
            | Location::Value(z, r)
            | Location::RecordTtl(z, r) => {
                let field = match self.location {
                    Location::Owner(..) => t!("CB-dns-ui.owner"),
                    Location::Type(..) => t!("CB-dns-ui.type"),
                    Location::Value(..) => t!("CB-dns-ui.value"),
                    _ => t!("CB-dns-ui.ttl"),
                };
                t!(
                    "CB-dns-ui.record_field",
                    zone = z.saturating_add(1),
                    record = r.saturating_add(1),
                    field = field
                )
            }
        };
        t!(
            "CB-dns-ui.problem",
            location = location,
            reason = self.reason()
        )
    }
}

fn suffix(name: &str, location: Location) -> Result<(), Problem> {
    let labels = name
        .strip_suffix('.')
        .unwrap_or(name)
        .split('.')
        .collect::<Vec<_>>();
    if labels
        .iter()
        .any(|label| label.is_empty() || label.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(Problem::new(location, Reason::Suffix));
    }
    if labels.len() < 2 {
        return Err(Problem::new(location, Reason::Labels));
    }
    Ok(())
}
fn ttl(raw: &str, location: Location) -> Result<Option<u32>, Problem> {
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<u32>()
        .ok()
        .filter(|seconds| *seconds <= i32::MAX as u32)
        .map(Some)
        .ok_or_else(|| Problem::new(location, Reason::Ttl))
}

// The host adapter sends fixed, sanitized paths and reasons. Use only
// recognized labels and indexes; never show opaque input as a field error.
fn indexed(path: &str) -> Option<(usize, &str)> {
    let (digits, rest) = path.split_once("].")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, rest))
}
fn host_location(path: &str) -> Option<Location> {
    if path == "dns" {
        return Some(Location::General);
    }
    if path == "dns.domain" {
        return Some(Location::Domain);
    }
    let (zone, field) = indexed(path.strip_prefix("dns.zones[")?)?;
    match field {
        "origin" => Some(Location::Origin(zone)),
        "ttl_seconds" => Some(Location::ZoneTtl(zone)),
        field => {
            let (record, field) = indexed(field.strip_prefix("records[")?)?;
            match field {
                "owner" => Some(Location::Owner(zone, record)),
                "type" => Some(Location::Type(zone, record)),
                "value" => Some(Location::Value(zone, record)),
                "ttl_seconds" => Some(Location::RecordTtl(zone, record)),
                _ => None,
            }
        }
    }
}
// The service also rejects config.dns for other prerequisites, including host form.
pub(crate) fn resolver_problem(message: &str) -> Option<Problem> {
    (message == "config.dns: requires systemd-resolved in the system DNS query path")
        .then_some(Problem::new(Location::General, Reason::SystemResolver))
}

pub(crate) fn host_problem(detail: &ErrorDetail) -> Option<Problem> {
    if detail.code() == ErrorCode::FeatureRejected
        && matches!(detail.features.as_slice(), [row] if row == capability::CONFIG_DNS)
    {
        return resolver_problem(&detail.message);
    }
    if detail.code() != ErrorCode::InvalidSpec {
        return None;
    }
    let message = detail
        .message
        .strip_prefix("invalid network spec: ")
        .unwrap_or(&detail.message);
    if let Some(path) = message.strip_suffix(" exceeds 2147483647") {
        return host_location(path).map(|location| Problem::new(location, Reason::Ttl));
    }
    if let Some(path) = message.strip_suffix(" must be A, AAAA or CNAME")
        && let Some(location @ Location::Type(..)) = host_location(path)
    {
        return Some(Problem::new(location, Reason::Type));
    }
    let (path, reason) = message.split_once(": ")?;
    let location = match host_location(path) {
        Some(location) => location,
        None if path.starts_with("dns.") => {
            return Some(Problem::new(Location::General, Reason::Invalid));
        }
        None => return None,
    };
    let reason = match reason {
        "not usable as a macOS resolver file name"
            if matches!(location, Location::Domain | Location::Origin(_)) =>
        {
            Reason::ResolverName
        }
        "invalid DNS record value" => Reason::RecordValue,
        "Magic DNS must be on" => Reason::MagicOff,
        "DNS suffix must have at least two labels" => Reason::Labels,
        "invalid DNS suffix" | "invalid zone origin" => Reason::Suffix,
        "invalid DNS TTL" => Reason::Ttl,
        "record owner is required" => Reason::OwnerRequired,
        "invalid DNS record owner" => Reason::Owner,
        "invalid DNS record type" | "must be A, AAAA or CNAME" => Reason::Type,
        "expected one IPv4 address" => Reason::Ipv4,
        "expected one IPv6 address" => Reason::Ipv6,
        "expected one CNAME target name" => Reason::Cname,
        "duplicate record" => Reason::DuplicateRecord,
        "records with the same owner and type must have the same TTL" => Reason::SameTtl,
        "duplicate zone origin" => Reason::DuplicateOrigin,
        "a CNAME must be the only record at its owner" => Reason::CnameOnly,
        "record owner is outside the zone" => Reason::OutsideZone,
        _ => Reason::Invalid,
    };
    Some(Problem::new(location, reason))
}

fn current_dns_problem(view: &MainView, cx: &App) -> Option<Problem> {
    let id = view
        .editor
        .editing_instance
        .as_ref()
        .unwrap_or(&view.editor.new_draft_id);
    let op = view
        .controller
        .model
        .read(cx)
        .store
        .operations
        .iter()
        .rev()
        .find(|op| op.instance.as_ref() == Some(id) && op.kind == OperationKind::Apply)?;
    if let OperationStatus::Failed(Failure::Call(CallError::Rejected(detail))) = &op.status {
        host_problem(detail)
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
        .contains(&capability::CONFIG_DNS)
}
// Clearing an existing row is supported on 1.2 even when its capability has
// been withdrawn. Older services cannot understand the marker at all.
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
                .is_some_and(|welcome| welcome.minor >= 2))
}

fn field_problem(view: &MainView, cx: &App, location: Location) -> Option<Problem> {
    view.editor
        .dns
        .problem
        .filter(|p| p.location == location)
        .or_else(|| current_dns_problem(view, cx).filter(|p| p.location == location))
}

fn status(view: &MainView, cx: &App, location: Location) -> FieldState {
    if !can_write(view, cx) {
        FieldState::ReadOnly
    } else if let Some(problem) = field_problem(view, cx, location) {
        FieldState::Invalid(problem.reason().into())
    } else {
        FieldState::Editable
    }
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::MagicDns, view, cx, |row, view, cx| {
        match row.id {
            "magic_dns_domain" => Some(render_domain(row, view, cx)),
            "magic_dns_records" => Some(render_zones(row, view, cx)),
            _ => None,
        }
    })
}

#[inline(never)]
fn note(
    id: impl Into<SharedString>,
    text: impl Into<SharedString>,
    danger: bool,
    cx: &App,
) -> AnyElement {
    let text = text.into();
    div()
        .id(id.into())
        .test_support()
        .role(if danger { Role::Alert } else { Role::Note })
        .aria_label(text.clone())
        .text_sm()
        .text_color(if danger {
            cx.theme().danger
        } else {
            crate::theme::text_secondary(cx)
        })
        .child(text)
        .into_any_element()
}

#[inline(never)]
fn render_domain(
    row: &'static etd_app::pro::fields::FieldRow,
    view: &MainView,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let dns = &view.editor.dns;
    let locked = locked_reason(row, view, cx);
    let control = if let Some(reason) = locked {
        locked_row(
            row,
            reason,
            super::locked_value(&view.editor.original, row.id).map(|(value, _)| value),
            cx,
        )
    } else if dns.present {
        field(
            "editor-dns-domain",
            t!("CB-dns-ui.domain"),
            Some(t!("CB-dns-ui.domain_help").into()),
            &dns.domain,
            status(view, cx, Location::Domain),
            cx,
        )
    } else {
        div()
            .child(field_label(row))
            .child(note(
                "editor-dns-not-configured",
                t!("CB-dns-ui.not_configured"),
                false,
                cx,
            ))
            .into_any_element()
    };
    let action = if dns.present && can_clear(view, cx) {
        Some(action_button(
            "editor-dns-clear",
            t!("CB-dns-ui.clear"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|this, _, window, cx| {
                if can_clear(this, cx) && this.editor.dns.present {
                    this.editor.dns = DnsEditor::load(None, window, cx);
                    this.editor.dns.cleared = true;
                    cx.notify();
                }
            }),
        ))
    } else if !dns.present && !dns.cleared && can_write(view, cx) {
        Some(action_button(
            "editor-dns-configure",
            t!("CB-dns-ui.configure"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|this, _, _, cx| {
                if can_write(this, cx) {
                    this.editor.dns.present = true;
                    this.editor.dns.cleared = false;
                    cx.notify();
                }
            }),
        ))
    } else {
        None
    };
    let problem = current_dns_problem(view, cx);
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(control)
        .children(action)
        .children(dns.cleared.then(|| {
            let mut pending = div().flex().flex_wrap().items_center().gap_2().child(note(
                "editor-dns-clear-pending",
                t!("CB-dns-ui.clear_pending"),
                false,
                cx,
            ));
            if can_edit(view, cx) {
                pending = pending.child(action_button(
                    "editor-dns-undo-clear",
                    t!("CB-dns-ui.undo_clear"),
                    BtnStyle::new(ButtonVariant::Default, Size::Small),
                    cx.listener(|this, _, window, cx| {
                        if can_edit(this, cx) && this.editor.dns.cleared {
                            this.editor.dns =
                                DnsEditor::load(this.editor.original.dns.as_ref(), window, cx);
                            cx.notify();
                        }
                    }),
                ));
            }
            pending.into_any_element()
        }))
        .children((dns.present || locked.is_none()).then(|| {
            note(
                "editor-dns-suffix-warning",
                t!("CB-dns-ui.suffix_warning"),
                false,
                cx,
            )
        }))
        .children(
            (dns.present || locked.is_none())
                .then(|| note("editor-dns-restart", t!("CB-dns-ui.restart"), false, cx)),
        )
        .children((dns.present && !view.editor.checked("magic_dns")).then(|| {
            note(
                "editor-dns-magic-required",
                t!("CB-dns-ui.magic_required"),
                true,
                cx,
            )
        }))
        .children(problem.map(|problem| note("editor-dns-host-error", problem.summary(), true, cx)))
        .into_any_element()
}

#[inline(never)]
fn render_zones(
    row: &'static etd_app::pro::fields::FieldRow,
    view: &MainView,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let dns = &view.editor.dns;
    if let Some(reason) = locked_reason(row, view, cx) {
        return locked_row(
            row,
            reason,
            super::locked_value(&view.editor.original, row.id).map(|(value, _)| value),
            cx,
        );
    }
    let mut result = div().flex().flex_col().gap_3().child(field_label(row));
    if !dns.present {
        return result
            .child(note(
                "editor-dns-zones-empty",
                t!("CB-dns-ui.not_configured"),
                false,
                cx,
            ))
            .into_any_element();
    }
    for (index, zone) in dns.zones.iter().enumerate() {
        let content = render_zone(view, index, zone, cx);
        result = result.child(reposition_scrolled(
            format!("dns-zone-{:?}", zone.origin.entity_id()),
            dns.motion.movement,
            content,
            &view.editor.scroll,
            dns.motion.generation,
            zone.added,
        ));
    }
    if can_write(view, cx) {
        result = result.child(action_button(
            "editor-dns-add-zone",
            t!("CB-dns-ui.add_zone"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).icon("fluent/add.svg"),
            cx.listener(|this, _, window, cx| {
                if can_write(this, cx) && this.editor.dns.present {
                    this.editor.dns.zones.push(ZoneDraft::new(None, window, cx));
                    this.editor.dns.motion.change(Move::make_room());
                    this.editor.dns.problem = None;
                    cx.notify();
                }
            }),
        ));
    }
    result.into_any_element()
}

#[inline(never)]
fn paired_fields(left: AnyElement, right: AnyElement) -> AnyElement {
    div()
        .flex()
        .flex_wrap()
        .items_start()
        .gap_3()
        .child(div().flex_1().min_w(px(180.)).child(left))
        .child(div().flex_1().min_w(px(180.)).child(right))
        .into_any_element()
}

#[inline(never)]
fn render_zone(
    view: &MainView,
    z: usize,
    zone: &ZoneDraft,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let key = zone.origin.entity_id();
    let writable = can_write(view, cx);
    let mut header = div()
        .flex()
        .items_center()
        .justify_between()
        .child(t!("CB-dns-ui.zone", zone = z + 1));
    if writable {
        header = header.child(action_button(
            format!("editor-dns-zone-{z}-remove"),
            t!("CB-dns-ui.remove_zone"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/delete.svg"),
            cx.listener(move |this, _, _, cx| {
                if can_write(this, cx) {
                    this.editor
                        .dns
                        .zones
                        .retain(|zone| zone.origin.entity_id() != key);
                    this.editor.dns.motion.change(Move::close_gap());
                    this.editor.dns.problem = None;
                    cx.notify();
                }
            }),
        ));
    }
    let mut content = div()
        .flex()
        .flex_col()
        .gap_2()
        .min_w_0()
        .child(header)
        .child(paired_fields(
            field(
                format!("editor-dns-zone-{z}-origin"),
                t!("CB-dns-ui.origin"),
                Some(t!("CB-dns-ui.origin_help").into()),
                &zone.origin,
                status(view, cx, Location::Origin(z)),
                cx,
            ),
            render_ttl(
                view,
                Location::ZoneTtl(z),
                format!("editor-dns-zone-{z}-ttl"),
                &zone.ttl,
                t!("CB-dns-ui.zone_ttl_help"),
                cx,
            ),
        ));
    for (r, record) in zone.records.iter().enumerate() {
        let element = render_record(view, z, r, key, record, cx);
        content = content.child(reposition_scrolled(
            format!("dns-record-{:?}", record.owner.entity_id()),
            zone.motion.movement,
            element,
            &view.editor.scroll,
            zone.motion.generation,
            record.added,
        ));
    }
    if writable {
        content = content.child(action_button(
            format!("editor-dns-zone-{z}-add-record"),
            t!("CB-dns-ui.add_record"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).icon("fluent/add.svg"),
            cx.listener(move |this, _, window, cx| {
                if can_write(this, cx)
                    && let Some(zone) = this
                        .editor
                        .dns
                        .zones
                        .iter_mut()
                        .find(|zone| zone.origin.entity_id() == key)
                {
                    zone.records.push(RecordDraft::new(None, window, cx));
                    zone.motion.change(Move::make_room());
                    this.editor.dns.problem = None;
                    cx.notify();
                }
            }),
        ));
    }
    content
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .rounded_md()
        .p_3()
        .into_any_element()
}

#[inline(never)]
fn render_record(
    view: &MainView,
    z: usize,
    r: usize,
    zone_key: EntityId,
    record: &RecordDraft,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let key = record.owner.entity_id();
    let mut header = div()
        .flex()
        .items_center()
        .justify_between()
        .child(t!("CB-dns-ui.record", record = r + 1));
    if can_write(view, cx) {
        header = header.child(action_button(
            format!("editor-dns-zone-{z}-record-{r}-remove"),
            t!("CB-dns-ui.remove_record"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/delete.svg"),
            cx.listener(move |this, _, _, cx| {
                if can_write(this, cx)
                    && let Some(zone) = this
                        .editor
                        .dns
                        .zones
                        .iter_mut()
                        .find(|zone| zone.origin.entity_id() == zone_key)
                {
                    zone.records
                        .retain(|record| record.owner.entity_id() != key);
                    zone.motion.change(Move::close_gap());
                    this.editor.dns.problem = None;
                    cx.notify();
                }
            }),
        ));
    }
    div()
        .flex()
        .flex_col()
        .gap_2()
        .min_w_0()
        .child(header)
        .child(paired_fields(
            field(
                format!("editor-dns-zone-{z}-record-{r}-owner"),
                t!("CB-dns-ui.owner"),
                Some(t!("CB-dns-ui.owner_help").into()),
                &record.owner,
                status(view, cx, Location::Owner(z, r)),
                cx,
            ),
            render_type(view, z, r, record, cx),
        ))
        .child(paired_fields(
            field(
                format!("editor-dns-zone-{z}-record-{r}-value"),
                t!("CB-dns-ui.value"),
                None,
                &record.value,
                status(view, cx, Location::Value(z, r)),
                cx,
            ),
            render_ttl(
                view,
                Location::RecordTtl(z, r),
                format!("editor-dns-zone-{z}-record-{r}-ttl"),
                &record.ttl,
                t!("CB-dns-ui.record_ttl_help"),
                cx,
            ),
        ))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .rounded_md()
        .p_3()
        .into_any_element()
}

#[inline(never)]
fn render_type(
    view: &MainView,
    z: usize,
    r: usize,
    record: &RecordDraft,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let id = format!("editor-dns-zone-{z}-record-{r}-type");
    if !can_write(view, cx) {
        return div()
            .child(t!("CB-dns-ui.type"))
            .child(note(
                format!("{id}-readonly"),
                record
                    .kind
                    .and_then(|i| TYPE_LABELS.get(i))
                    .copied()
                    .unwrap_or(t!("CB-dns-ui.invalid_type")),
                false,
                cx,
            ))
            .into_any_element();
    }
    let key = record.owner.entity_id();
    let weak = cx.weak_entity();
    let dismiss = weak.clone();
    let control = combo_box(
        id,
        Some(t!("CB-dns-ui.type")),
        &TYPE_LABELS,
        record.kind.unwrap_or(usize::MAX),
        view.editor.dns.type_open == Some(key),
        142.,
        cx.listener(move |this, _, _, cx| {
            if can_write(this, cx) {
                this.editor.dns.type_open = if this.editor.dns.type_open == Some(key) {
                    None
                } else {
                    Some(key)
                };
                cx.notify();
            }
        }),
        move |index, _, app| {
            let _ = weak.update(app, |this, cx| {
                if can_write(this, cx) && this.editor.dns.type_open == Some(key) {
                    this.editor.dns.choose(key, index);
                    cx.notify();
                }
            });
        },
        move |_, app| {
            let _ = dismiss.update(app, |this, cx| {
                if this.editor.dns.type_open == Some(key) {
                    this.editor.dns.type_open = None;
                    cx.notify();
                }
            });
        },
        cx,
    );
    if let Some(problem) = field_problem(view, cx, Location::Type(z, r)) {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(control)
            .child(note(
                format!("editor-dns-zone-{z}-record-{r}-type-error"),
                problem.reason(),
                true,
                cx,
            ))
            .into_any_element()
    } else {
        control
    }
}

#[inline(never)]
fn render_ttl(
    view: &MainView,
    location: Location,
    id: String,
    state: &Entity<InputState>,
    help: &'static str,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let field_id = SharedString::from(id.clone());
    let mut result = div().flex().flex_col().gap_1().child(field(
        field_id,
        t!("CB-dns-ui.ttl"),
        Some(help.into()),
        state,
        status(view, cx, location),
        cx,
    ));
    if can_write(view, cx) {
        let state = state.clone();
        result = result.child(action_button(
            format!("{id}-300"),
            t!("CB-dns-ui.ttl_300"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(move |this, _, window, cx| {
                if can_write(this, cx) {
                    state.update(cx, |state, cx| state.set_value("300", window, cx));
                    this.editor.dns.problem = None;
                    cx.notify();
                }
            }),
        ));
    }
    result.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_and_ttl_validation_preserve_presence_and_explicit_zero() {
        for raw in ["com", "com."] {
            assert_eq!(
                suffix(raw, Location::Domain),
                Err(Problem::new(Location::Domain, Reason::Labels))
            );
        }
        for raw in ["", "a..b", "a. b"] {
            assert!(suffix(raw, Location::Origin(1)).is_err());
        }
        assert!(suffix("lab.example.", Location::Domain).is_ok());
        assert_eq!(ttl("", Location::ZoneTtl(0)), Ok(None));
        assert_eq!(ttl("0", Location::ZoneTtl(0)), Ok(Some(0)));
        assert_eq!(ttl("300", Location::ZoneTtl(0)), Ok(Some(300)));
        for raw in ["-1", "1.5", "2147483648"] {
            assert_eq!(
                ttl(raw, Location::RecordTtl(0, 1)),
                Err(Problem::new(Location::RecordTtl(0, 1), Reason::Ttl))
            );
        }
    }

    #[test]
    fn maps_only_known_host_paths_and_safe_product_reasons() {
        let detail = |message: &str| ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: message.into(),
            ..Default::default()
        };
        assert_eq!(
            host_problem(&detail("invalid network spec: dns: Magic DNS must be on")),
            Some(Problem::new(Location::General, Reason::MagicOff))
        );
        assert_eq!(
            host_problem(&detail(
                "invalid network spec: dns.zones[1].records[2].ttl_seconds exceeds 2147483647"
            )),
            Some(Problem::new(Location::RecordTtl(1, 2), Reason::Ttl))
        );
        assert_eq!(
            host_problem(&detail(
                "invalid network spec: dns.zones[0].records[1].value: expected one IPv6 address"
            )),
            Some(Problem::new(Location::Value(0, 1), Reason::Ipv6))
        );
        assert_eq!(
            host_problem(&detail(
                "invalid network spec: dns.zones[0].records[1].type must be A, AAAA or CNAME"
            )),
            Some(Problem::new(Location::Type(0, 1), Reason::Type))
        );
        for (path, location) in [
            ("dns.domain", Location::Domain),
            ("dns.zones[1].origin", Location::Origin(1)),
        ] {
            assert_eq!(
                host_problem(&detail(&format!(
                    "{path}: not usable as a macOS resolver file name"
                ))),
                Some(Problem::new(location, Reason::ResolverName))
            );
        }
        let problem = host_problem(&detail(
            "invalid network spec: dns.zones[1].records[2].value: opaque unrecognized text",
        ))
        .unwrap();
        assert_eq!(
            problem,
            Problem::new(Location::Value(1, 2), Reason::Invalid)
        );
        assert!(!problem.summary().contains("opaque unrecognized text"));
        assert!(problem.summary().contains('2') && problem.summary().contains('3'));
        assert_eq!(
            host_problem(&detail(
                "invalid network spec: dns.zones[name].origin: invalid zone origin"
            )),
            Some(Problem::new(Location::General, Reason::Invalid))
        );
    }
}
