//! Selected professional network, its lifecycle controls, and capability-gated tabs.

use crate::{
    i18n::{Diagnostic, t},
    kit::connected::connected,
    kit::feedback::{Status, status_badge},
    kit::layout::{ScrollSize, scroll_handle, scroll_viewer_area},
    kit::menus::{BarCommand, BarOverflow, MenuEntry, MenuItem, command_bar, menu_flyout},
    kit::navigation::keyed_selector_bar,
    kit::page_transition::{PageTransition, page_frame},
    kit::progress::empty_state,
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
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::rc::Rc;

pub(super) fn selected_entry(model: &UiModel) -> Option<&InstanceEntry> {
    model.store.instance(model.selected_instance.as_ref()?)
}

pub(super) fn empty_selection(cx: &Context<MainView>) -> AnyElement {
    empty_state(
        "detail-empty",
        "fluent/globe.svg",
        t!("UI3-detail.network.select_instance"),
        t!("UI3-detail.network.select_hint"),
        None,
        cx,
    )
}

#[inline(never)]
pub fn render(view: &mut MainView, window: &mut Window, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let Some(id) = &model.selected_instance else {
        if model.store.instances.is_empty() && model.store.profiles.is_empty() {
            return empty_state(
                "instance-list-empty",
                "fluent/globe.svg",
                t!("UI3-detail.network.no_instances_configured"),
                t!("UI3-detail.network.empty_help"),
                None,
                cx,
            );
        }
        return empty_selection(cx);
    };
    let vm = model.pro_vm();
    let active = model.detail_tab;
    let back = (active as usize) < std::mem::replace(&mut view.last_detail_tab, active) as usize;
    let frame = detail_frame(id.clone(), &vm.tabs, active, back, cx);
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
                render_tabs(active, &vm.tabs, cx),
                frame,
                window,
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
    let mutable = can_change(model, id);
    let reclaim = model.store.has_capability(capability::RECLAIM);
    let show_nodes = vm.tabs.contains(&NetworkTab::Nodes);
    let status_detail = render_card_status_detail(&entry, &model.store, cx);
    let actions = render_actions(&entry, row, mutable, reclaim, view.network_more_open, cx);
    let header = render_header(&entry, row, actions, show_nodes, status_detail, cx);
    let tabs = render_tabs(active, &vm.tabs, cx);
    let pane = div()
        .p_4()
        .flex()
        .flex_col()
        .gap_4()
        .child(header)
        .children(super::timeline::catalog_retry(view, cx))
        .child(tabs)
        .child(frame);
    let handle = scroll_handle("instance-detail-pane", window, cx);
    scroll_viewer_area("instance-detail-pane", ScrollSize::Full, &handle, pane, cx)
        .into_any_element()
}

fn detail_frame(
    target: InstanceId,
    tabs: &[NetworkTab],
    active: DetailTab,
    back: bool,
    cx: &Context<MainView>,
) -> AnyElement {
    let entity = cx.entity();
    let tabs_in_scope = tabs.to_vec();
    let frame = page_frame(
        format!("detail-frame-{}", target.0),
        active as usize,
        PageTransition::SlideFromRight,
        back,
        move |page, window, cx| {
            entity.update(cx, |view, cx| {
                let model = view.controller.model.read(cx);
                if model.selected_instance.as_ref() != Some(&target) {
                    return div().into_any_element();
                }
                // Only mount pages available on this host. A capability can disappear
                // while an outgoing tab is still on screen.
                let Some(tab) = tabs_in_scope
                    .iter()
                    .copied()
                    .map(DetailTab::from)
                    .find(|tab| *tab as usize == page)
                else {
                    return div().into_any_element();
                };
                let content = render_tab_body(view, tab, window, cx);
                let id = SharedString::from(format!("detail-scroll-{page}"));
                let handle = scroll_handle(id.clone(), window, cx);
                scroll_viewer_area(id, ScrollSize::Full, &handle, div().child(content), cx)
                    .into_any_element()
            })
        },
    );
    div()
        .flex_1()
        .min_h(gpui_kit::px(150.))
        .child(frame)
        .into_any_element()
}

#[inline(never)]
fn render_tab_body(
    view: &MainView,
    active: DetailTab,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let model = view.controller.model.read(cx);
    if selected_entry(model).is_none() {
        return model
            .store
            .profiles
            .iter()
            .find(|profile| Some(&profile.instance_id) == model.selected_instance.as_ref())
            .map_or_else(
                || empty_selection(cx),
                |profile| profile_tab_body(profile, active, cx),
            );
    }
    match active {
        DetailTab::Overview => super::overview::render(view, cx),
        DetailTab::Nodes => super::nodes::render(view, cx),
        DetailTab::Routes => super::routes::render(view, cx),
        DetailTab::Traffic => super::traffic::render(view, cx),
        DetailTab::Logs => div()
            .id("page-network-logs")
            .flex()
            .flex_col()
            .gap_2()
            .child(t!("UI3-shell.logs"))
            .child(super::logs::render(view, cx))
            .into_any_element(),
        DetailTab::WireGuard => super::wireguard::render(view, cx),
        DetailTab::Timeline => super::timeline::render(view, window, cx),
        DetailTab::Configuration => {
            let mut config = div().id("page-configuration").flex().flex_col().gap_2();
            if let Some(spec) = selected_entry(view.controller.model.read(cx))
                .and_then(|entry| entry.desired.as_ref()?.spec.as_ref())
            {
                config = config.child(super::overview::config_list(spec, true, cx));
            } else {
                config = config.child(t!("UI3-shell.configuration_unavailable"));
            }
            config.into_any_element()
        }
    }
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
    let tabs: Vec<_> = available.iter().copied().map(DetailTab::from).collect();
    let selected = tabs
        .iter()
        .position(|&tab| tab == active)
        .unwrap_or_default();
    let items = tabs
        .iter()
        .map(|&tab| {
            let (id, label) = match tab {
                DetailTab::Overview => ("tab-overview", t!("UI3-detail.network.overview")),
                DetailTab::Nodes => ("tab-nodes", t!("UI3-detail.network.nodes")),
                DetailTab::Routes => ("tab-routes", t!("UI3-detail.network.routes")),
                DetailTab::Traffic => ("tab-traffic", t!("UI3-detail.network.traffic")),
                DetailTab::Logs => ("tab-logs", t!("UI3-shell.logs")),
                DetailTab::Configuration => ("tab-configuration", t!("UI3-shell.configuration")),
                DetailTab::WireGuard => ("tab-wireguard", t!("CB-wg-ui.title")),
                DetailTab::Timeline => ("tab-timeline", t!("CE-ui.timeline")),
            };
            (id.into(), label.into())
        })
        .collect::<Vec<_>>();
    let view = cx.entity().downgrade();
    keyed_selector_bar(
        "detail-tabs",
        items,
        selected,
        Rc::new(move |index, _, cx| {
            if let Some(&tab) = tabs.get(index) {
                let _ = view.update(cx, |view, cx| view.controller.select_detail_tab(tab, cx));
            }
        }),
        cx,
    )
}

pub(crate) fn title_key(id: &InstanceId) -> SharedString {
    format!("network-title-{}", id.0).into()
}

fn detail_title(id: &InstanceId, name: &str) -> AnyElement {
    let name = SharedString::from(name.to_owned());
    div()
        .min_w_0()
        .h(gpui_kit::px(28.))
        .child(connected(title_key(id), move |_, _| {
            div()
                .truncate()
                .text_lg()
                .font_semibold()
                .child(name.clone())
                .into_any_element()
        }))
        .into_any_element()
}

#[inline(never)]
fn render_header(
    entry: &InstanceEntry,
    row: &NetworkRow,
    actions: AnyElement,
    show_nodes: bool,
    status_detail: Option<AnyElement>,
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
    let status = match condition {
        InstanceCondition::Running | InstanceCondition::RunningBasic => Status::Success,
        InstanceCondition::GaveUp
        | InstanceCondition::Quarantined
        | InstanceCondition::CutUnconfirmed => Status::Critical,
        InstanceCondition::Waiting | InstanceCondition::Backoff | InstanceCondition::Unknown => {
            Status::Caution
        }
        _ => Status::Neutral,
    };
    let mut identifiers = Vec::new();
    if let Some(spec) = entry.desired.as_ref().and_then(|d| d.spec.as_ref())
        && !spec.network_name.is_empty()
        && spec.network_name != row.name
    {
        identifiers.push(spec.network_name.clone());
    }
    identifiers.push(t!("UI3-detail.network.instance_id", id = id.0));
    if let Some(status) = entry.status.as_ref().filter(|s| s.epoch > 0) {
        identifiers.push(t!(
            "UI3-detail.network.generation_number",
            epoch = status.epoch
        ));
    }
    let title = div()
        .flex_1()
        .min_w(gpui_kit::px(190.))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().min_w_0().child(detail_title(id, &row.name)))
                .child(status_badge(
                    SharedString::from(state_id),
                    status,
                    label,
                    cx,
                ))
                .children(row.simple.then(|| {
                    status_badge(
                        SharedString::from(format!("simple-badge-{}", id.0)),
                        Status::Neutral,
                        t!("UI3-shell.simple_badge"),
                        cx,
                    )
                })),
        )
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(identifiers.join(" · ")),
        );
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_3()
                .child(title)
                .child(actions)
                .children(show_nodes.then(|| {
                    let id = entry.id.clone();
                    action_button(
                        "pro-open-members",
                        t!("UI3-detail.nodes.pop_out"),
                        BtnStyle::new(ButtonVariant::Secondary, Size::Small),
                        cx.listener(move |this, _, _, cx| {
                            this.controller.open_pro_members(&id, cx)
                        }),
                    )
                })),
        )
        .children(status_detail)
        .into_any_element()
}

#[inline(never)]
fn render_actions(
    entry: &InstanceEntry,
    row: &NetworkRow,
    mutable: bool,
    reclaim: bool,
    open: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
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
            "fluent/play.svg",
            UserCommand::SetDesired {
                instance: id.clone(),
                desired: Desired::Running,
            },
        )),
        NetworkAction::Stop => Some((
            "btn-stop",
            t!("UI3-detail.network.stop"),
            "fluent/stop.svg",
            UserCommand::SetDesired {
                instance: id.clone(),
                desired: Desired::Stopped,
            },
        )),
        NetworkAction::RetryStart => Some((
            "btn-retry-start",
            t!("UI3-detail.network.retry_start"),
            "fluent/arrow-clockwise.svg",
            UserCommand::RetryStart(id.clone()),
        )),
        NetworkAction::RetryReclaim => Some((
            "btn-retry-reclaim",
            t!("UI3-detail.network.retry_cleanup"),
            "fluent/broom.svg",
            UserCommand::RetryReclaim(id.clone()),
        )),
        NetworkAction::RetryConfirmStop => Some((
            "btn-retry-confirm",
            t!("UI3-detail.network.retry_confirm"),
            "fluent/arrow-clockwise.svg",
            UserCommand::RetryConfirmStop(id.clone()),
        )),
        NetworkAction::None => None,
    };
    if let Some((tag, label, icon, command)) = control {
        let target = id.clone();
        primary.push(BarCommand::Button {
            id: SharedString::from(format!("{tag}-{}", id.0)),
            label: label.into(),
            icon,
            toggled: None,
            disabled: !mutable
                || action != row.action
                || (action == NetworkAction::RetryReclaim && !reclaim),
            on_click: Rc::new(cx.listener(move |this, _, _, cx| {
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
            })),
        });
    }
    if entry.condition() == InstanceCondition::Quarantined && reclaim {
        secondary.push(MenuEntry::Item(
            MenuItem::new(
                format!("btn-open-reclaim-{}", id.0),
                t!("UI3-detail.network.view_report"),
            )
            .icon("fluent/document-text.svg")
            .on_click(cx.listener(|this, _, _, cx| {
                this.network_more_open = false;
                this.controller.select_section(Section::Reclaim, cx);
            })),
        ));
    }
    if entry
        .desired
        .as_ref()
        .and_then(|d| d.spec.as_ref())
        .is_some()
    {
        let target = id.clone();
        primary.push(BarCommand::Button {
            id: SharedString::from(format!("btn-edit-{}", id.0)),
            label: t!("UI3-detail.network.edit").into(),
            icon: "fluent/edit.svg",
            toggled: None,
            disabled: !mutable,
            on_click: Rc::new(cx.listener(move |this, _, w, cx| {
                let model = this.controller.model.read(cx);
                if can_change(model, &target)
                    && let Some(spec) =
                        selected_entry(model).and_then(|e| e.desired.as_ref()?.spec.clone())
                {
                    this.open_edit_editor(target.clone(), &spec, w, cx);
                }
            })),
        });
    }
    let remove = id.clone();
    secondary.push(MenuEntry::Item(
        MenuItem::new(
            format!("btn-remove-{}", id.0),
            t!("UI3-detail.network.remove"),
        )
        .icon("fluent/delete.svg")
        .disabled(!mutable)
        .on_click(cx.listener(move |this, _, _, cx| {
            this.network_more_open = false;
            if can_change(this.controller.model.read(cx), &remove)
                && this
                    .controller
                    .model
                    .read(cx)
                    .store
                    .instance(&remove)
                    .is_some()
            {
                this.controller.send_command(UserCommand::Remove {
                    instance: remove.clone(),
                    forget_profile: true,
                });
            }
        })),
    ));
    let menu = menu_flyout(
        "network-more-menu",
        open,
        secondary,
        None,
        {
            let view = cx.entity().downgrade();
            move |_, cx| {
                let _ = view.update(cx, |view, cx| {
                    view.network_more_open = false;
                    cx.notify();
                });
            }
        },
        cx,
    );
    command_bar(
        format!("network-commands-{}", id.0),
        primary,
        Some(BarOverflow {
            open,
            on_more: Rc::new(cx.listener(|view, _, _, cx| {
                view.network_more_open = !view.network_more_open;
                cx.notify();
            })),
            menu,
        }),
        true,
        cx,
    )
}

#[inline(never)]
fn render_profile(
    profile: &Profile,
    local: bool,
    host_writable: bool,
    tabs: AnyElement,
    frame: AnyElement,
    window: &mut Window,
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
    let view = div()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .child(detail_title(&id, &name))
        .child(
            div()
                .text_xs()
                .child(t!("UI3-detail.network.instance_id", id = id.0)),
        )
        .child(div().flex().flex_row().gap_2().child(edit).child(delete))
        .child(tabs)
        .child(frame);
    let scroll = SharedString::from(format!("profile-row-{}", id.0));
    let handle = scroll_handle(scroll.clone(), window, cx);
    scroll_viewer_area(scroll, ScrollSize::Full, &handle, view, cx)
        .aria_label(SharedString::from(name))
        .into_any_element()
}

fn profile_tab_body(profile: &Profile, active: DetailTab, cx: &Context<MainView>) -> AnyElement {
    if active == DetailTab::Configuration {
        div()
            .id("page-configuration")
            .flex()
            .flex_col()
            .gap_2()
            .child(super::overview::config_list(&profile.spec, false, cx))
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
    }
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
fn render_card_status_detail(
    entry: &InstanceEntry,
    store: &StateStore,
    cx: &Context<MainView>,
) -> Option<AnyElement> {
    let id = &entry.id;
    match entry.condition() {
        InstanceCondition::Waiting => {
            let waiting = entry
                .status
                .as_ref()
                .and_then(|s| crate::i18n::host::start_wait(&s.message, store));
            let detail = waiting
                .map(|summary| Diagnostic::new(summary, ""))
                .or_else(|| {
                    entry
                        .notice
                        .as_ref()
                        .filter(|notice| !notice.message.is_empty())
                        .map(|n| crate::i18n::host::network_notice(n, store))
                })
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
                FluentInfoBar::new(
                    SharedString::from(format!("gave-up-detail-{}", id.0)),
                    InfoSeverity::Error,
                    detail,
                )
                .render(cx),
            )
        }
        InstanceCondition::CutUnconfirmed => Some(
            FluentInfoBar::new(
                SharedString::from(format!("cut-unconfirmed-detail-{}", id.0)),
                InfoSeverity::Error,
                t!("UI3-detail.network.retry_stop_hint"),
            )
            .render(cx),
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
    cx: &gpui_kit::App,
) -> AnyElement {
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
    if page_id == "page-nodes" {
        let message = crate::pages::simple::members::management_reason(
            entry.status.as_ref().map(|s| s.management()),
        );
        return div()
            .id(page_id)
            .test_support()
            .aria_label(reason)
            .child(
                FluentInfoBar::new(
                    "nodes-management-unavailable",
                    InfoSeverity::Informational,
                    message,
                )
                .details(Some(reason.to_owned()))
                .status()
                .render(cx),
            )
            .into_any_element();
    }
    FluentInfoBar::new(page_id, InfoSeverity::Informational, reason)
        .status()
        .render(cx)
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
