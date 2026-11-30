//! Selected professional network, its lifecycle controls, and capability-gated tabs.

use crate::{
    i18n::{Diagnostic, t},
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    model::{DetailTab, Section, UiModel},
    shell::MainView,
};
use etd_app::{
    InstanceCondition, InstanceEntry, Profile, StateStore, UserCommand,
    pro::vm::{NetworkAction, NetworkRow, NetworkTab, read_only_reason},
};
use etd_contract::{Desired, InstanceId, QueryKind, capability, v1::ManagementAccess};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

pub(super) fn selected_entry(model: &UiModel) -> Option<&InstanceEntry> {
    model.store.instance(model.selected_instance.as_ref()?)
}

pub(super) fn empty_selection(cx: &Context<MainView>) -> AnyElement {
    div()
        .id("detail-empty")
        .test_support()
        .aria_label(t!("UI3-detail.network.select_instance"))
        .p_6()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .child(t!("UI3-detail.network.select_hint"))
        .into_any_element()
}

#[inline(never)]
pub fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let Some(id) = &model.selected_instance else {
        if model.store.instances.is_empty() && model.store.profiles.is_empty() {
            return div()
                .id("instance-list-empty")
                .test_support()
                .aria_label(t!("UI3-detail.network.no_instances_configured"))
                .p_4()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI3-detail.network.empty_help"))
                .into_any_element();
        }
        return empty_selection(cx);
    };
    let vm = model.pro_vm();
    let Some(entry) = selected_entry(model).cloned() else {
        return if let Some(profile) = model
            .store
            .profiles
            .iter()
            .find(|p| &p.instance_id == id)
            .cloned()
        {
            render_profile(
                &profile,
                model.can_save_local_profile(Some(id)),
                can_change(model, id),
                model.detail_tab,
                &vm.tabs,
                cx,
            )
        } else {
            div()
                .id("detail-missing")
                .p_6()
                .text_sm()
                .child(t!("UI3-detail.network.instance_gone"))
                .into_any_element()
        };
    };
    let Some(row) = vm.networks.iter().find(|r| r.id == entry.id) else {
        return empty_selection(cx);
    };
    let active = model.detail_tab;
    let mutable = can_change(model, id);
    let reclaim = model.store.has_capability(capability::RECLAIM);
    let header = render_header(&entry, row, mutable, reclaim, cx);
    let tabs = render_tabs(active, &vm.tabs, cx);
    let body = match active {
        DetailTab::Overview => super::overview::render(view, cx),
        DetailTab::Nodes if vm.tabs.contains(&NetworkTab::Nodes) => super::nodes::render(view, cx),
        DetailTab::Routes if vm.tabs.contains(&NetworkTab::Routes) => {
            super::routes::render(view, cx)
        }
        DetailTab::Traffic if vm.tabs.contains(&NetworkTab::Traffic) => {
            super::traffic::render(view, cx)
        }
        DetailTab::Logs if vm.tabs.contains(&NetworkTab::Logs) => div()
            .id("page-network-logs")
            .flex()
            .flex_col()
            .gap_2()
            .child(t!("UI3-shell.logs"))
            .child(super::logs::render(view, cx))
            .into_any_element(),
        DetailTab::Configuration => {
            let mut config = div().id("page-configuration").flex().flex_col().gap_2();
            if let Some(spec) = entry.desired.as_ref().and_then(|d| d.spec.as_ref()) {
                config = config.children(super::overview::config_rows(spec, true, cx));
            } else {
                config = config.child(t!("UI3-shell.configuration_unavailable"));
            }
            config.into_any_element()
        }
        _ => super::overview::render(view, cx),
    };
    div()
        .id("instance-detail-pane")
        .size_full()
        .overflow_y_scroll()
        .p_4()
        .flex()
        .flex_col()
        .gap_4()
        .child(header)
        .child(tabs)
        .child(body)
        .into_any_element()
}

fn can_change(model: &UiModel, id: &InstanceId) -> bool {
    model.mode == Some(etd_app::ui_prefs::UiMode::Pro)
        && model.active_section == Section::Instances
        && model.selected_instance.as_ref() == Some(id)
        && !model.store.session_host_exited
        && read_only_reason(&model.store).is_none()
        && !model
            .store
            .operations
            .iter()
            .any(|op| op.instance.as_ref() == Some(id) && !op.status.is_finished())
}

#[inline(never)]
fn render_tabs(
    active: DetailTab,
    available: &[NetworkTab],
    cx: &mut Context<MainView>,
) -> AnyElement {
    let buttons = available.iter().map(|tab| {
        let (tab, id, label) = match tab {
            NetworkTab::Overview => (
                DetailTab::Overview,
                "tab-overview",
                t!("UI3-detail.network.overview"),
            ),
            NetworkTab::Nodes => (
                DetailTab::Nodes,
                "tab-nodes",
                t!("UI3-detail.network.nodes"),
            ),
            NetworkTab::Routes => (
                DetailTab::Routes,
                "tab-routes",
                t!("UI3-detail.network.routes"),
            ),
            NetworkTab::Traffic => (
                DetailTab::Traffic,
                "tab-traffic",
                t!("UI3-detail.network.traffic"),
            ),
            NetworkTab::Logs => (DetailTab::Logs, "tab-logs", t!("UI3-shell.logs")),
            NetworkTab::Configuration => (
                DetailTab::Configuration,
                "tab-configuration",
                t!("UI3-shell.configuration"),
            ),
        };
        let variant = if active == tab {
            ButtonVariant::Primary
        } else {
            ButtonVariant::Secondary
        };
        action_button(
            id,
            label,
            BtnStyle::new(variant, Size::Small),
            cx.listener(move |this, _, _, cx| this.controller.select_detail_tab(tab, cx)),
        )
    });
    div()
        .id("detail-tabs")
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_2()
        .children(buttons)
        .into_any_element()
}

#[inline(never)]
fn render_header(
    entry: &InstanceEntry,
    row: &NetworkRow,
    mutable: bool,
    reclaim: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let id = &entry.id;
    let condition = entry.condition();
    let state_id = match condition {
        InstanceCondition::Waiting => format!("state-waiting-{}", id.0),
        InstanceCondition::GaveUp => format!("state-gave-up-{}", id.0),
        InstanceCondition::CutUnconfirmed => format!("state-cut-unconfirmed-{}", id.0),
        _ => format!("state-badge-{}", id.0),
    };
    let label = UiModel::condition_label(condition);
    let color = match condition {
        InstanceCondition::Running | InstanceCondition::RunningBasic => cx.theme().success,
        InstanceCondition::GaveUp
        | InstanceCondition::Quarantined
        | InstanceCondition::CutUnconfirmed => cx.theme().danger,
        InstanceCondition::Waiting | InstanceCondition::Backoff | InstanceCondition::Unknown => {
            cx.theme().warning
        }
        _ => cx.theme().secondary_foreground,
    };
    let mut header = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().text_lg().font_semibold().child(row.name.clone()))
                .child(
                    div()
                        .id(SharedString::from(state_id))
                        .role(Role::Status)
                        .test_support()
                        .aria_label(label)
                        .text_xs()
                        .text_color(color)
                        .child(label),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI3-detail.network.instance_id", id = id.0)),
        );
    if row.simple {
        header = header.child(div().text_xs().child(t!("UI3-shell.simple_badge")));
    }
    if let Some(reason) = render_card_status_detail(entry, cx) {
        header = header.child(reason);
    }
    header
        .child(render_actions(entry, row, mutable, reclaim, cx))
        .into_any_element()
}

#[inline(never)]
fn render_actions(
    entry: &InstanceEntry,
    row: &NetworkRow,
    mutable: bool,
    reclaim: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let mut buttons = Vec::new();
    // Keep controls visible during read-only and pending states. ProVm decides
    // whether the displayed lifecycle action can dispatch on the current host.
    let action = match entry.condition() {
        InstanceCondition::Stopped if entry.desired_state() == Desired::Running => {
            NetworkAction::Stop
        }
        InstanceCondition::Stopped => NetworkAction::Start,
        InstanceCondition::Starting
        | InstanceCondition::RunningBasic
        | InstanceCondition::Running
        | InstanceCondition::Backoff
        | InstanceCondition::Waiting => NetworkAction::Stop,
        InstanceCondition::GaveUp => NetworkAction::RetryStart,
        InstanceCondition::Quarantined => NetworkAction::RetryReclaim,
        InstanceCondition::CutUnconfirmed => NetworkAction::RetryConfirmStop,
        _ => NetworkAction::None,
    };
    let id = entry.id.clone();
    let control = match action {
        NetworkAction::Start => Some((
            "btn-start",
            t!("UI3-detail.network.start"),
            ButtonVariant::Primary,
            UserCommand::SetDesired {
                instance: id.clone(),
                desired: Desired::Running,
            },
        )),
        NetworkAction::Stop => Some((
            "btn-stop",
            t!("UI3-detail.network.stop"),
            ButtonVariant::Secondary,
            UserCommand::SetDesired {
                instance: id.clone(),
                desired: Desired::Stopped,
            },
        )),
        NetworkAction::RetryStart => Some((
            "btn-retry-start",
            t!("UI3-detail.network.retry_start"),
            ButtonVariant::Warning,
            UserCommand::RetryStart(id.clone()),
        )),
        NetworkAction::RetryReclaim => Some((
            "btn-retry-reclaim",
            t!("UI3-detail.network.retry_cleanup"),
            ButtonVariant::Warning,
            UserCommand::RetryReclaim(id.clone()),
        )),
        NetworkAction::RetryConfirmStop => Some((
            "btn-retry-confirm",
            t!("UI3-detail.network.retry_confirm"),
            ButtonVariant::Danger,
            UserCommand::RetryConfirmStop(id.clone()),
        )),
        NetworkAction::None => None,
    };
    if let Some((tag, label, variant, command)) = control {
        let target = id.clone();
        buttons.push(action_button(
            SharedString::from(format!("{tag}-{}", id.0)),
            label,
            BtnStyle::new(variant, Size::XSmall).disabled(
                !mutable
                    || action != row.action
                    || (action == NetworkAction::RetryReclaim && !reclaim),
            ),
            cx.listener(move |this, _, _, cx| {
                let model = this.controller.model.read(cx);
                if can_change(model, &target)
                    && (action != NetworkAction::RetryReclaim
                        || model.store.has_capability(capability::RECLAIM))
                    && model
                        .pro_vm()
                        .networks
                        .iter()
                        .any(|r| r.id == target && r.action == action)
                {
                    this.controller.send_command(command.clone());
                }
            }),
        ));
    }
    if entry.condition() == InstanceCondition::Quarantined && reclaim {
        buttons.push(action_button(
            SharedString::from(format!("btn-open-reclaim-{}", id.0)),
            t!("UI3-detail.network.view_report"),
            BtnStyle::new(ButtonVariant::Ghost, Size::XSmall),
            cx.listener(|this, _, _, cx| this.controller.select_section(Section::Reclaim, cx)),
        ));
    }
    if entry
        .desired
        .as_ref()
        .and_then(|d| d.spec.as_ref())
        .is_some()
    {
        let target = id.clone();
        buttons.push(action_button(
            SharedString::from(format!("btn-edit-{}", id.0)),
            t!("UI3-detail.network.edit"),
            BtnStyle::new(ButtonVariant::Default, Size::XSmall)
                .outline()
                .disabled(!mutable),
            cx.listener(move |this, _, w, cx| {
                let model = this.controller.model.read(cx);
                if can_change(model, &target)
                    && let Some(spec) =
                        selected_entry(model).and_then(|e| e.desired.as_ref()?.spec.clone())
                {
                    this.open_edit_editor(target.clone(), &spec, w, cx);
                }
            }),
        ));
    }
    buttons.push(action_button(
        SharedString::from(format!("btn-remove-{}", id.0)),
        t!("UI3-detail.network.remove"),
        BtnStyle::new(ButtonVariant::Ghost, Size::XSmall).disabled(!mutable),
        cx.listener(move |this, _, _, cx| {
            if can_change(this.controller.model.read(cx), &id)
                && this.controller.model.read(cx).store.instance(&id).is_some()
            {
                this.controller.send_command(UserCommand::Remove {
                    instance: id.clone(),
                    forget_profile: true,
                });
            }
        }),
    ));
    div()
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_1()
        .children(buttons)
        .into_any_element()
}

#[inline(never)]
fn render_profile(
    profile: &Profile,
    local: bool,
    host_writable: bool,
    active: DetailTab,
    tabs: &[NetworkTab],
    cx: &mut Context<MainView>,
) -> AnyElement {
    let id = profile.instance_id.clone();
    let updated_at = profile.updated_at;
    let target = id.clone();
    let edit = action_button(
        SharedString::from(format!("btn-load-profile-{}", id.0)),
        if local {
            t!("UI3-shell.edit_local")
        } else {
            t!("UI3-detail.network.edit_apply")
        },
        BtnStyle::new(ButtonVariant::Default, Size::XSmall)
            .outline()
            .disabled(!local && !host_writable),
        cx.listener(move |this, _, w, cx| {
            let model = this.controller.model.read(cx);
            if let Some(profile) =
                editable_profile(model, &target, local).filter(|p| p.updated_at == updated_at)
            {
                let spec = profile.spec.clone();
                this.open_edit_editor(target.clone(), &spec, w, cx);
            }
        }),
    );
    let target = id.clone();
    let delete = action_button(
        SharedString::from(format!("btn-delete-profile-{}", id.0)),
        t!("UI3-detail.network.delete"),
        BtnStyle::new(ButtonVariant::Ghost, Size::XSmall).disabled(!local && !host_writable),
        cx.listener(move |this, _, _, cx| {
            if editable_profile(this.controller.model.read(cx), &target, local)
                .is_some_and(|p| p.updated_at == updated_at)
            {
                this.controller
                    .send_command(UserCommand::DeleteProfile(target.clone()));
            }
        }),
    );
    let name = [&profile.spec.display_name, &profile.spec.network_name]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or(&id.0)
        .clone();
    let body = if active == DetailTab::Configuration {
        div()
            .id("page-configuration")
            .flex()
            .flex_col()
            .gap_2()
            .children(super::overview::config_rows(&profile.spec, false, cx))
            .into_any_element()
    } else {
        div()
            .id("page-overview")
            .flex()
            .flex_col()
            .gap_2()
            .child(t!("UI3-editor.network_name_label"))
            .child(profile.spec.network_name.clone())
            .into_any_element()
    };
    div()
        .id(SharedString::from(format!("profile-row-{}", id.0)))
        .test_support()
        .aria_label(SharedString::from(name.clone()))
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .child(div().text_lg().font_semibold().child(name))
        .child(
            div()
                .text_xs()
                .child(t!("UI3-detail.network.instance_id", id = id.0)),
        )
        .child(render_tabs(active, tabs, cx))
        .child(body)
        .child(div().flex().flex_row().gap_2().child(edit).child(delete))
        .into_any_element()
}

fn editable_profile<'a>(
    model: &'a UiModel,
    target: &InstanceId,
    local: bool,
) -> Option<&'a Profile> {
    let permitted = if local {
        model.can_save_local_profile(Some(target))
    } else {
        can_change(model, target)
    };
    if permitted
        && model.active_section == Section::Instances
        && !model.simple_settings
        && model.store.instance(target).is_none()
    {
        model
            .store
            .profiles
            .iter()
            .find(|p| &p.instance_id == target)
    } else {
        None
    }
}

#[inline(never)]
fn render_card_status_detail(entry: &InstanceEntry, cx: &Context<MainView>) -> Option<AnyElement> {
    let danger = cx.theme().danger;
    let id = &entry.id;
    match entry.condition() {
        InstanceCondition::Waiting => {
            let detail = entry
                .notice
                .as_ref()
                .filter(|notice| !notice.message.is_empty())
                .map(crate::i18n::host::notice)
                .unwrap_or_else(|| {
                    Diagnostic::new(
                        t!("UI3-detail.network.start_deferred"),
                        entry.status.as_ref().map_or("", |s| s.message.as_str()),
                    )
                });
            Some(
                FluentInfoBar::new(
                    SharedString::from(format!("waiting-detail-{}", id.0)),
                    InfoSeverity::Warning,
                    detail.summary,
                )
                .details(detail.details)
                .status()
                .render(cx),
            )
        }
        InstanceCondition::GaveUp => {
            let attempts = entry.status.as_ref().map_or(0, |s| s.restart_attempt);
            let detail = t!("UI3-detail.network.breaker_tripped", attempts = attempts);
            Some(
                div()
                    .id(SharedString::from(format!("gave-up-detail-{}", id.0)))
                    .test_support()
                    .aria_label(SharedString::from(detail.clone()))
                    .text_xs()
                    .text_color(danger)
                    .child(detail)
                    .into_any_element(),
            )
        }
        InstanceCondition::CutUnconfirmed => Some(
            div()
                .text_xs()
                .text_color(danger)
                .child(t!("UI3-detail.network.retry_stop_hint"))
                .into_any_element(),
        ),
        _ => entry
            .status
            .as_ref()
            .filter(|s| !s.message.is_empty())
            .map(|s| {
                FluentInfoBar::new(
                    SharedString::from(format!("status-detail-{}", id.0)),
                    InfoSeverity::Informational,
                    t!("UI3-detail.network.status_updated"),
                )
                .details(Some(s.message.clone()))
                .status()
                .render(cx)
            }),
    }
}

#[inline(never)]
pub(super) fn render_management_unavailable(
    page_id: &'static str,
    entry: &InstanceEntry,
    cx: &Context<MainView>,
) -> AnyElement {
    let theme = cx.theme();
    let reason = entry
        .status
        .as_ref()
        .map(|s| match s.management() {
            ManagementAccess::DenyAll => {
                t!("UI3-detail.network.management_denied")
            }
            ManagementAccess::LifecycleOnly => {
                t!("UI3-detail.network.management_unsupported")
            }
            ManagementAccess::Pending => t!("UI3-detail.network.management_pending"),
            _ => t!("UI3-detail.network.management_unavailable"),
        })
        .unwrap_or(t!("UI3-detail.network.management_unavailable"));
    div()
        .id(page_id)
        .test_support()
        .aria_label(SharedString::from(reason))
        .p_4()
        .rounded_md()
        .border_1()
        .border_color(theme.border)
        .text_sm()
        .text_color(theme.muted_foreground)
        .child(reason)
        .into_any_element()
}

pub(super) fn query_error_for(
    store: &StateStore,
    id: &etd_contract::InstanceId,
    kind: QueryKind,
) -> Option<Diagnostic> {
    store
        .watched
        .as_ref()
        .filter(|w| &w.id == id)
        .and_then(|w| {
            w.errors
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, failure)| crate::i18n::host::failure(failure))
        })
}
