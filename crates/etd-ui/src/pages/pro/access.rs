//! The system service's administrator-only allow list.
use std::rc::Rc;

use super::admin::{BOUND_WRITES, page_visible};
use crate::{
    MainView, UiController,
    i18n::t,
    kit::{
        controls::fluent_radio_group,
        dialogs::{self, DialogButtons, DialogResult},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, text_field},
    },
    model::Section,
    theme,
};
use etd_app::{
    HostLink, StateStore, SyncState, UserCommand,
    pro::{telemetry::LoadState, vm::AdminGuard},
};
use etd_contract::{
    AllowEntry, HostMode, OsPrincipal, Role, capability,
    v1::{GetAllowListResponse, os_principal::Id},
};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, RenderOnce, SharedString, StatefulInteractiveElement as _,
    Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant, input::InputState},
    div,
};

const ROLES: [Role; 3] = [Role::Viewer, Role::Control, Role::Admin];

fn role_label(value: i32) -> &'static str {
    match Role::try_from(value) {
        Ok(Role::Viewer) => t!("UI3-shell.status.role_viewer"),
        Ok(Role::Control) => t!("UI3-shell.status.role_control"),
        Ok(Role::Admin) => t!("UI3-shell.status.role_admin"),
        _ => t!("UI3-shell.status.role_unknown"),
    }
}

fn principal_label(entry: &AllowEntry) -> String {
    match entry
        .principal
        .as_ref()
        .and_then(|principal| principal.id.as_ref())
    {
        Some(Id::WindowsUserSid(id)) => t!("UI3-admin.access.user_sid", id = id),
        Some(Id::WindowsGroupSid(id)) => t!("UI3-admin.access.group_sid", id = id),
        Some(Id::UnixUid(id)) => t!("UI3-admin.access.uid", id = id),
        Some(Id::UnixGid(id)) => t!("UI3-admin.access.gid", id = id),
        None => t!("UI3-admin.access.unknown_principal").to_owned(),
    }
}

fn display(entry: &AllowEntry) -> String {
    if entry.display_name.trim().is_empty() {
        principal_label(entry)
    } else {
        entry.display_name.clone()
    }
}

#[derive(PartialEq)]
struct Target {
    guard: AdminGuard,
    list: GetAllowListResponse,
}

impl Target {
    fn capture(store: &StateStore) -> Option<Self> {
        let LoadState::Loaded(list) = &store.allow_list else {
            return None;
        };
        if store
            .operations
            .iter()
            .any(|op| op.kind == etd_app::OperationKind::SetAllowList && !op.status.is_finished())
            || list.revision != store.revision
            || store.session_host_exited
            || !store.has_capability(capability::ADMIN_ALLOW_LIST)
            || store.negotiated.as_ref()?.host_mode != HostMode::Service
        {
            return None;
        }
        Some(Self {
            guard: AdminGuard::capture(store)?,
            list: list.clone(),
        })
    }

    fn current(&self, store: &StateStore) -> bool {
        Self::capture(store).is_some_and(|target| target == *self)
    }
}

#[derive(Clone, Copy)]
enum Action {
    Add,
    Edit(usize),
    Remove(usize),
}

struct Form {
    target: Rc<Target>,
    action: Action,
    role: Role,
    group: bool,
    identity: Entity<InputState>,
    name: Entity<InputState>,
}

struct Review {
    target: Rc<Target>,
    entries: Vec<AllowEntry>,
    summary: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Seed {
    LocalSystem,
    Administrators,
    Root,
}

impl Seed {
    fn requirement(self) -> &'static str {
        match self {
            Self::LocalSystem => t!("UI3-admin.access.keep_system"),
            Self::Administrators => t!("UI3-admin.access.keep_administrators"),
            Self::Root => t!("UI3-admin.access.keep_root"),
        }
    }

    fn identify(id: Option<&Id>) -> Option<Self> {
        match id {
            Some(Id::UnixUid(0)) => Some(Self::Root),
            Some(Id::WindowsUserSid(s)) if s.eq_ignore_ascii_case("S-1-5-18") => {
                Some(Self::LocalSystem)
            }
            Some(Id::WindowsGroupSid(s)) if s.eq_ignore_ascii_case("S-1-5-32-544") => {
                Some(Self::Administrators)
            }
            _ => None,
        }
    }
}

/// UI and service share a local endpoint, so the build target identifies the host platform.
fn required_seeds() -> &'static [Seed] {
    if cfg!(windows) {
        &[Seed::LocalSystem, Seed::Administrators]
    } else {
        &[Seed::Root]
    }
}

/// The caller presents the exact proposed list, then checks the same host,
/// revision and source entries again at the final button.
impl Review {
    fn blocked_reason(&self) -> Option<&'static str> {
        if !self.entries.iter().any(|e| e.role() == Role::Admin) {
            return Some(t!("UI3-admin.access.keep_admin"));
        }
        for required in required_seeds() {
            let mut present = false;
            for entry in &self.entries {
                let id = entry.principal.as_ref().and_then(|p| p.id.as_ref());
                if Seed::identify(id).as_ref() == Some(required) {
                    if entry.role() != Role::Admin {
                        return Some(required.requirement());
                    }
                    present = true;
                }
            }
            if !present {
                return Some(required.requirement());
            }
        }
        for entry in &self.entries {
            let id = entry.principal.as_ref().and_then(|p| p.id.as_ref());
            let broad = match id {
                Some(Id::WindowsGroupSid(s) | Id::WindowsUserSid(s)) => {
                    s.eq_ignore_ascii_case("S-1-1-0")
                        || s.eq_ignore_ascii_case("S-1-5-11")
                        || s.eq_ignore_ascii_case("S-1-5-32-545")
                }
                Some(Id::UnixGid(12)) => cfg!(target_os = "macos"),
                _ => false,
            };
            if broad && matches!(entry.role(), Role::Control | Role::Admin) {
                return Some(t!("UI3-admin.access.broad_view_only"));
            }
        }
        None
    }

    fn command(&self, store: &StateStore, allowed: bool) -> Option<UserCommand> {
        (allowed && self.target.current(store) && self.blocked_reason().is_none()).then(|| {
            UserCommand::SetAllowList {
                guard: self.target.guard.clone(),
                entries: self.entries.clone(),
            }
        })
    }
}

enum Dialog {
    Edit(Form),
    Confirm(Rc<Review>),
}

fn new_principal(input: &str, group: bool) -> Option<OsPrincipal> {
    let input = input.trim();
    #[cfg(windows)]
    let id = {
        // The first release accepts numeric SIDs, as returned by the service.
        let mut parts = input
            .strip_prefix("S-1-")
            .or_else(|| input.strip_prefix("s-1-"))?
            .split('-');
        let authority = parts.next()?.parse::<u64>().ok()?;
        let sub = parts
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if authority >= 1 << 48 || sub.is_empty() || sub.len() > 15 {
            return None;
        }
        let sid = format!(
            "S-1-{authority}-{}",
            sub.into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join("-")
        );
        if group {
            Id::WindowsGroupSid(sid)
        } else {
            Id::WindowsUserSid(sid)
        }
    };
    #[cfg(not(windows))]
    let id = {
        let number = input.parse::<u32>().ok()?;
        if group {
            Id::UnixGid(number)
        } else {
            Id::UnixUid(number)
        }
    };
    Some(OsPrincipal { id: Some(id) })
}

impl Form {
    fn review(&self, cx: &App) -> Result<Review, &'static str> {
        self.target.review(
            self.action,
            self.role,
            self.group,
            &self.identity.read(cx).value(),
            &self.name.read(cx).value(),
        )
    }
}

impl Target {
    fn review(
        self: &Rc<Self>,
        action: Action,
        role: Role,
        group: bool,
        identity: &str,
        name: &str,
    ) -> Result<Review, &'static str> {
        let mut entries = self.list.entries.clone();
        let summary = match action {
            Action::Add => {
                let principal = new_principal(identity, group)
                    .ok_or(t!("UI3-admin.access.invalid_principal"))?;
                if entries
                    .iter()
                    .any(|e| e.principal.as_ref() == Some(&principal))
                {
                    return Err(t!("UI3-admin.access.duplicate"));
                }
                let entry = AllowEntry {
                    principal: Some(principal),
                    display_name: name.trim().to_owned(),
                    role: role as i32,
                };
                let message = t!(
                    "UI3-admin.access.add_summary",
                    name = display(&entry),
                    id = principal_label(&entry),
                    role = role_label(entry.role)
                );
                entries.push(entry);
                message
            }
            Action::Edit(index) => {
                let entry = entries
                    .get_mut(index)
                    .ok_or(t!("UI3-admin.session_changed"))?;
                if entry.role == role as i32 {
                    return Err(t!("UI3-admin.access.unchanged"));
                }
                let message = t!(
                    "UI3-admin.access.edit_summary",
                    name = display(entry),
                    id = principal_label(entry),
                    before = role_label(entry.role),
                    after = role_label(role as i32)
                );
                entry.role = role as i32;
                message
            }
            Action::Remove(index) => {
                let entry = entries.get(index).ok_or(t!("UI3-admin.session_changed"))?;
                let message = t!(
                    "UI3-admin.access.remove_summary",
                    name = display(entry),
                    id = principal_label(entry),
                    role = role_label(entry.role)
                );
                entries.remove(index);
                message
            }
        };
        Ok(Review {
            target: self.clone(),
            entries,
            summary,
        })
    }
}

pub(crate) fn render(view: &MainView, _: &mut Context<MainView>) -> AnyElement {
    AccessPanel(view.controller.clone()).into_any_element()
}

#[derive(IntoElement)]
struct AccessPanel(UiController);

impl RenderOnce for AccessPanel {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        window.use_keyed_state("pro-access-state", cx, |_, cx| {
            cx.observe(&self.0.model, |this: &mut AccessPage, _, cx| {
                let target = match &this.dialog {
                    Some(Dialog::Edit(f)) => Some(&f.target),
                    Some(Dialog::Confirm(r)) => Some(&r.target),
                    None => None,
                };
                if target.is_some_and(|t| !this.valid(t, cx)) {
                    this.dialog = None;
                    this.notice = Some(t!("UI3-admin.session_changed"));
                }
                cx.notify();
            })
            .detach();
            AccessPage {
                controller: self.0,
                dialog: None,
                notice: None,
            }
        })
    }
}

struct AccessPage {
    controller: UiController,
    dialog: Option<Dialog>,
    notice: Option<&'static str>,
}

impl AccessPage {
    fn valid(&self, target: &Target, cx: &App) -> bool {
        BOUND_WRITES
            && page_visible(&self.controller, Section::Access, cx)
            && target.current(&self.controller.model.read(cx).store)
    }

    fn start(
        &mut self,
        target: Option<&Rc<Target>>,
        action: Action,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = target else {
            return;
        };
        if !BOUND_WRITES
            || self.dialog.is_some()
            || !page_visible(&self.controller, Section::Access, cx)
        {
            return;
        }
        if !target.current(&self.controller.model.read(cx).store) {
            self.notice = Some(t!("UI3-admin.session_changed"));
            cx.notify();
            return;
        }
        let role = match action {
            Action::Edit(i) => target
                .list
                .entries
                .get(i)
                .and_then(|e| Role::try_from(e.role).ok())
                .unwrap_or(Role::Viewer),
            _ => Role::Viewer,
        };
        let form = Form {
            target: target.clone(),
            action,
            role,
            group: false,
            identity: cx.new(|cx| InputState::new(window, cx)),
            name: cx.new(|cx| InputState::new(window, cx)),
        };
        self.notice = None;
        self.dialog = if matches!(action, Action::Remove(_)) {
            form.review(cx).ok().map(|r| Dialog::Confirm(Rc::new(r)))
        } else {
            Some(Dialog::Edit(form))
        };
        cx.notify();
    }

    fn edit_button(
        &self,
        target: &Option<Rc<Target>>,
        action: Action,
        cx: &Context<Self>,
    ) -> AnyElement {
        let (id, label) = match action {
            Action::Add => ("access-add".to_owned(), t!("UI3-admin.access.add")),
            Action::Edit(i) => (format!("access-edit-{i}"), t!("UI3-admin.access.edit")),
            Action::Remove(i) => (format!("access-remove-{i}"), t!("UI3-admin.access.remove")),
        };
        let target = target.clone();
        action_button(
            SharedString::from(id),
            label,
            BtnStyle::new(ButtonVariant::Secondary, Size::Small)
                .disabled(!BOUND_WRITES || target.is_none()),
            cx.listener(move |this, _, window, cx| this.start(target.as_ref(), action, window, cx)),
        )
    }

    #[inline(never)]
    fn entry_row(
        &self,
        i: usize,
        entry: &AllowEntry,
        target: &Option<Rc<Target>>,
        cx: &Context<Self>,
    ) -> AnyElement {
        let name = display(entry);
        let id = principal_label(entry);
        let role = role_label(entry.role);
        div()
            .id(SharedString::from(format!("access-row-{i}")))
            .test_support()
            .aria_label(format!("{name} · {id} · {role}"))
            .border_1()
            .rounded_md()
            .border_color(theme::card_stroke(cx))
            .bg(theme::card_fill(cx))
            .p_3()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().font_semibold().child(name))
                    .children((!entry.display_name.trim().is_empty()).then(|| {
                        div()
                            .text_sm()
                            .text_color(theme::text_secondary(cx))
                            .child(id)
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .items_center()
                    .child(role)
                    .child(self.edit_button(target, Action::Edit(i), cx))
                    .child(self.edit_button(target, Action::Remove(i), cx)),
            )
            .into_any_element()
    }

    #[inline(never)]
    fn edit_form(&self, form: &Form, cx: &Context<Self>) -> AnyElement {
        let mut body = div().flex().flex_col().gap_3();
        if matches!(form.action, Action::Add) {
            let identity = if cfg!(windows) {
                t!("UI3-admin.access.sid_field")
            } else {
                t!("UI3-admin.access.unix_field")
            };
            body = body
                .child(fluent_radio_group(
                    "access-principal-kind",
                    t!("UI3-admin.access.principal_kind"),
                    &[t!("UI3-admin.access.user"), t!("UI3-admin.access.group")],
                    usize::from(form.group),
                    false,
                    cx.listener(|this, ix: &usize, _, cx| {
                        if let Some(Dialog::Edit(f)) = &mut this.dialog {
                            f.group = *ix == 1;
                            cx.notify();
                        }
                    }),
                    cx,
                ))
                .child(text_field(
                    identity,
                    "access-identity",
                    identity,
                    &form.identity,
                    false,
                    cx,
                ))
                .child(text_field(
                    t!("UI3-admin.access.display_name"),
                    "access-name",
                    t!("UI3-admin.access.display_name"),
                    &form.name,
                    false,
                    cx,
                ));
        } else if let Action::Edit(i) = form.action
            && let Some(entry) = form.target.list.entries.get(i)
        {
            body = body.child(display(entry)).child(principal_label(entry));
        }
        let role = ROLES.iter().position(|r| *r == form.role).unwrap_or(0);
        body = body
            .child(fluent_radio_group(
                "access-role",
                t!("UI3-admin.access.role"),
                &ROLES.map(|r| role_label(r as i32)),
                role,
                false,
                cx.listener(|this, ix: &usize, _, cx| {
                    if let Some(Dialog::Edit(f)) = &mut this.dialog
                        && let Some(role) = ROLES.get(*ix)
                    {
                        f.role = *role;
                        cx.notify();
                    }
                }),
                cx,
            ))
            .children(self.notice.map(|s| {
                div()
                    .id("access-form-error")
                    .test_support()
                    .aria_label(s)
                    .text_color(cx.theme().danger)
                    .child(s)
            }));
        let page = cx.entity().downgrade();
        let target = form.target.clone();
        dialogs::content_dialog(
            "access-editor",
            true,
            t!("UI3-admin.access.editor"),
            body.into_any_element(),
            DialogButtons {
                primary: Some(t!("UI3-admin.access.review")),
                secondary: None,
                close: t!("control.close"),
                default: DialogResult::None,
            },
            Rc::new(move |result, _, cx| {
                let _ = page.update(cx, |this, cx| {
                    let Some(Dialog::Edit(f)) = &this.dialog else {
                        return;
                    };
                    if !Rc::ptr_eq(&target, &f.target) {
                        return;
                    }
                    if result != DialogResult::Primary {
                        this.dialog = None;
                        this.notice = None;
                    } else if !this.valid(&target, cx) {
                        this.dialog = None;
                        this.notice = Some(t!("UI3-admin.session_changed"));
                    } else {
                        match f.review(cx) {
                            Ok(r) => {
                                this.dialog = Some(Dialog::Confirm(Rc::new(r)));
                                this.notice = None;
                            }
                            Err(msg) => this.notice = Some(msg),
                        }
                    }
                    cx.notify();
                });
            }),
        )
    }

    #[inline(never)]
    fn confirmation(&self, review: &Rc<Review>, cx: &Context<Self>) -> AnyElement {
        let blocked = review.blocked_reason();
        let body = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(review.summary.clone())
            .children(blocked.map(|reason| {
                FluentInfoBar::new("access-policy-reason", InfoSeverity::Warning, reason)
                    .status()
                    .render(cx)
            }));
        let review = review.clone();
        let page = cx.entity().downgrade();
        dialogs::content_dialog(
            "access-confirm",
            true,
            t!("UI3-admin.access.confirm"),
            body.into_any_element(),
            DialogButtons {
                primary: (BOUND_WRITES && blocked.is_none()).then(|| t!("UI3-admin.access.apply")),
                secondary: None,
                close: t!("control.close"),
                default: DialogResult::None,
            },
            Rc::new(move |result, _, cx| {
                let _ = page.update(cx, |this, cx| {
                    if !matches!(&this.dialog, Some(Dialog::Confirm(r)) if Rc::ptr_eq(&review,r)) {
                        return;
                    }
                    if result == DialogResult::Primary {
                        let eligible =
                            BOUND_WRITES && page_visible(&this.controller, Section::Access, cx);
                        let Some(command) =
                            review.command(&this.controller.model.read(cx).store, eligible)
                        else {
                            this.notice = Some(t!("UI3-admin.session_changed"));
                            this.dialog = None;
                            cx.notify();
                            return;
                        };
                        if let Err(error) = this.controller.queue_command(command) {
                            this.notice = Some(super::admin::queue_error(error));
                        }
                    }
                    this.dialog = None;
                    cx.notify();
                });
            }),
        )
    }
}

impl Render for AccessPage {
    #[inline(never)]
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let model = self.controller.model.read(cx);
        let store = &model.store;
        let mut page = div()
            .id("page-access")
            .test_support()
            .size_full()
            .min_h_0()
            .overflow_y_scroll()
            .p_5()
            .flex()
            .flex_col()
            .gap_3();
        if !model
            .pro_vm()
            .system_pages
            .contains(&etd_app::pro::vm::SystemPage::Access)
        {
            return page;
        }
        if store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || store.unverified_host.is_some()
            || store.session_host_exited
        {
            return page.child(
                FluentInfoBar::new(
                    "access-stale",
                    InfoSeverity::Informational,
                    t!("UI3-admin.session_changed"),
                )
                .status()
                .render(cx),
            );
        }
        let target = Target::capture(store).map(Rc::new);
        let toolbar = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_base()
                    .font_semibold()
                    .child(t!("UI3-admin.access.heading")),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .child(action_button(
                        "access-refresh",
                        t!("host.refresh"),
                        BtnStyle::new(ButtonVariant::Secondary, Size::Small)
                            .disabled(matches!(store.allow_list, LoadState::Loading)),
                        cx.listener(|this, _, _, cx| {
                            this.controller.refresh_admin_page(Section::Access, cx)
                        }),
                    ))
                    .child(self.edit_button(&target, Action::Add, cx)),
            );
        page = page.child(toolbar);
        if !BOUND_WRITES {
            page = page.child(
                div()
                    .id("access-safety-note")
                    .test_support()
                    .role(gpui_kit::Role::Status)
                    .aria_label(t!("UI3-admin.safety_update"))
                    .text_sm()
                    .text_color(theme::text_secondary(cx))
                    .child(t!("UI3-admin.safety_update")),
            );
        }
        if self.dialog.is_none()
            && let Some(msg) = self.notice
        {
            page = page.child(
                FluentInfoBar::new("access-notice", InfoSeverity::Warning, msg)
                    .status()
                    .render(cx),
            );
        }
        match &store.allow_list {
            LoadState::Idle | LoadState::Loading => {
                page = page.child(
                    div()
                        .id("access-loading")
                        .test_support()
                        .aria_label(t!("UI3-admin.access.loading"))
                        .child(t!("UI3-admin.access.loading")),
                )
            }
            LoadState::Failed(failure) => {
                let diag = crate::i18n::host::failure(failure);
                page = page.child(
                    FluentInfoBar::new("access-error", InfoSeverity::Error, diag.summary)
                        .details(diag.details)
                        .render(cx),
                );
            }
            LoadState::Loaded(list) => {
                let mut rows = div()
                    .id("access-list")
                    .test_support()
                    .flex()
                    .flex_col()
                    .gap_2();
                if list.entries.is_empty() {
                    rows = rows.child(
                        div()
                            .id("access-empty")
                            .test_support()
                            .aria_label(t!("UI3-admin.access.empty"))
                            .child(t!("UI3-admin.access.empty")),
                    );
                }
                for (i, entry) in list.entries.iter().enumerate() {
                    rows = rows.child(self.entry_row(i, entry, &target, cx));
                }
                page = page.child(rows);
            }
        }
        match &self.dialog {
            Some(Dialog::Edit(f)) => page.child(self.edit_form(f, cx)),
            Some(Dialog::Confirm(r)) => page.child(self.confirmation(r, cx)),
            None => page,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::{EventCursor, HostPhase, v1::Welcome};

    fn entry(id: Id, role: Role) -> AllowEntry {
        AllowEntry {
            principal: Some(OsPrincipal { id: Some(id) }),
            role: role as i32,
            ..Default::default()
        }
    }

    fn admin_store() -> StateStore {
        let welcome = Welcome {
            host_mode: HostMode::Service as i32,
            role: Role::Admin as i32,
            stream_id: "service-run".into(),
            capabilities: vec![
                capability::INSTANCES.into(),
                capability::ADMIN_ALLOW_LIST.into(),
            ],
            phase: HostPhase::Serving as i32,
            ..Default::default()
        };
        StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            phase: HostPhase::Serving,
            connection_generation: Some(1),
            cursor: Some(EventCursor {
                stream_id: "service-run".into(),
                seq: 1,
            }),
            negotiated: Some(welcome.into()),
            revision: 7,
            allow_list: LoadState::Loaded(GetAllowListResponse {
                revision: 7,
                entries: if cfg!(windows) {
                    vec![
                        entry(Id::WindowsUserSid("S-1-5-18".into()), Role::Admin),
                        entry(Id::WindowsGroupSid("S-1-5-32-544".into()), Role::Admin),
                    ]
                } else {
                    vec![entry(Id::UnixUid(0), Role::Admin)]
                },
            }),
            ..Default::default()
        }
    }

    #[test]
    fn proposed_changes_preserve_other_principals_and_review_the_specific_role() {
        let store = admin_store();
        let target = Rc::new(Target::capture(&store).unwrap());
        let index = target.list.entries.len();
        let id = if cfg!(windows) {
            "S-1-5-21-9-8-7-2002"
        } else {
            "420"
        };
        #[cfg(windows)]
        assert_eq!(
            new_principal("s-1-5-21-9-8-7-2002", true),
            new_principal(id, true)
        );
        let added = target
            .review(Action::Add, Role::Viewer, true, id, "Readers")
            .unwrap();
        assert_eq!(added.entries[0], target.list.entries[0]);
        assert_eq!(added.entries[index].role, Role::Viewer as i32);
        assert_eq!(added.entries[index].principal, new_principal(id, true));
        assert!(added.summary.contains("Readers") && added.summary.contains(id));
        let mut updated = store.clone();
        if let LoadState::Loaded(list) = &mut updated.allow_list {
            list.entries = added.entries.clone();
        }
        let updated = Rc::new(Target::capture(&updated).unwrap());
        assert!(
            updated
                .review(Action::Add, Role::Control, true, id, "Duplicate")
                .is_err()
        );
        let edit = updated
            .review(Action::Edit(index), Role::Control, false, "", "")
            .unwrap();
        assert_eq!(edit.entries[0], added.entries[0]);
        assert_eq!(
            edit.entries[index].principal,
            added.entries[index].principal
        );
        assert_eq!(edit.entries[index].role, Role::Control as i32);
        assert!(edit.summary.contains(id));
        let removed = updated
            .review(Action::Remove(index), Role::Viewer, false, "", "")
            .unwrap();
        assert_eq!(removed.entries, target.list.entries);
        assert!(removed.summary.contains(id));
    }

    #[test]
    fn seeded_administrators_are_protected_even_with_another_administrator() {
        let mut store = admin_store();
        let LoadState::Loaded(list) = &mut store.allow_list else {
            unreachable!()
        };
        let seed_count = list.entries.len();
        list.entries.push(entry(Id::UnixUid(1001), Role::Admin));
        let target = Rc::new(Target::capture(&store).unwrap());
        for index in 0..seed_count {
            for (action, role) in [
                (Action::Remove(index), Role::Viewer),
                (Action::Edit(index), Role::Control),
            ] {
                let review = target.review(action, role, false, "", "").unwrap();
                assert_eq!(
                    review.blocked_reason(),
                    Some(required_seeds()[index].requirement())
                );
                assert!(review.command(&store, true).is_none());
            }
        }
        let mut duplicate = target.list.entries[0].clone();
        duplicate.role = Role::Viewer as i32;
        let mut review = target
            .review(Action::Remove(seed_count), Role::Viewer, false, "", "")
            .unwrap();
        review.entries.push(duplicate);
        assert_eq!(
            review.blocked_reason(),
            Some(required_seeds()[0].requirement())
        );
    }

    #[test]
    fn last_administrator_cannot_be_removed_or_demoted() {
        let mut store = admin_store();
        let LoadState::Loaded(list) = &mut store.allow_list else {
            unreachable!()
        };
        list.entries = vec![entry(Id::UnixUid(1001), Role::Admin)];
        let target = Rc::new(Target::capture(&store).unwrap());
        for action in [Action::Remove(0), Action::Edit(0)] {
            let review = target.review(action, Role::Viewer, false, "", "").unwrap();
            assert_eq!(
                review.blocked_reason(),
                Some(t!("UI3-admin.access.keep_admin"))
            );
            assert!(review.command(&store, true).is_none());
        }
    }

    #[test]
    fn broad_principals_cannot_receive_control_or_admin() {
        for id in [
            Id::WindowsGroupSid("s-1-1-0".into()),
            Id::WindowsGroupSid("S-1-5-11".into()),
            Id::WindowsUserSid("S-1-1-0".into()),
            Id::WindowsGroupSid("s-1-5-32-545".into()),
            Id::UnixGid(12),
        ] {
            let restricted = !matches!(id, Id::UnixGid(_)) || cfg!(target_os = "macos");
            let mut store = admin_store();
            let LoadState::Loaded(list) = &mut store.allow_list else {
                unreachable!()
            };
            let index = list.entries.len();
            list.entries.push(AllowEntry {
                principal: Some(OsPrincipal { id: Some(id) }),
                role: Role::Viewer as i32,
                ..Default::default()
            });
            let target = Rc::new(Target::capture(&store).unwrap());
            for role in [Role::Control, Role::Admin] {
                let review = target
                    .review(Action::Edit(index), role, false, "", "")
                    .unwrap();
                assert_eq!(
                    review.blocked_reason(),
                    restricted.then(|| t!("UI3-admin.access.broad_view_only"))
                );
                assert_eq!(review.command(&store, true).is_none(), restricted);
            }
            assert!(
                target
                    .review(Action::Remove(index), Role::Viewer, false, "", "")
                    .unwrap()
                    .command(&store, true)
                    .is_some()
            );
        }
    }

    #[test]
    fn confirmation_requires_original_host_revision_and_complete_list() {
        let store = admin_store();
        let target = Rc::new(Target::capture(&store).unwrap());
        let review = Review {
            target: target.clone(),
            entries: target.list.entries.clone(),
            summary: String::new(),
        };
        assert!(review.command(&store, false).is_none());
        assert_eq!(
            review.command(&store, true),
            Some(UserCommand::SetAllowList {
                entries: target.list.entries.clone(),
                guard: target.guard.clone()
            })
        );
        let mut changed = store.clone();
        changed.connection_generation = Some(2);
        assert!(review.command(&changed, true).is_none());
        changed = store.clone();
        changed.revision += 1;
        assert!(review.command(&changed, true).is_none());
        changed = store.clone();
        if let LoadState::Loaded(list) = &mut changed.allow_list {
            list.entries[0].role = Role::Viewer as i32;
        }
        assert!(review.command(&changed, true).is_none());
        changed = store.clone();
        changed.negotiated.as_mut().unwrap().role = Role::Viewer;
        assert!(review.command(&changed, true).is_none());
        changed = store.clone();
        changed.phase = HostPhase::DiagnosticOnly;
        assert!(review.command(&changed, true).is_none());
        changed = store;
        changed.negotiated.as_mut().unwrap().host_mode = HostMode::ElevatedSession;
        assert!(review.command(&changed, true).is_none());
    }
}
