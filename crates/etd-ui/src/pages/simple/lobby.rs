//! The single-room lobby. The app view model owns state and allowed actions,
//! while this view owns editing, disclosure and translations.
#[path = "banner.rs"]
pub(super) mod banner;
#[path = "form.rs"]
mod form;

pub(crate) use form::RoomForm;

use std::time::Duration;

use etd_app::{
    UserCommand,
    simple::{
        SimpleView,
        vm::{SimpleAction, SimpleBanner, SimpleJoinFailure, SimplePhase, SimpleVm},
    },
};
use etd_contract::{Desired, HostMode};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div, px,
};

use crate::{
    i18n::t,
    kit::{
        connected::{ConnectedConfig, connected, prepare},
        theme_transition::{Arrival, arrive},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, progress_ring},
    },
    shell::MainView,
};

const ROOM_TITLE: &str = "simple-room-title";

#[inline(never)]
pub(crate) fn render(
    view: &mut MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let model = view.controller.model.read(cx);
    let vm = model.simple_vm();
    let instance = model.simple_instance.clone();
    let spec = instance
        .as_ref()
        .and_then(|id| model.store.instance(id))
        .and_then(|entry| entry.desired.as_ref()?.spec.as_ref());
    // A per-connection service may be offline at startup. Its last saved
    // profile restores the editable fields, but cannot report password status.
    let (fields, password_hint) = if let Some(spec) = spec {
        (
            Some(SimpleView::from_spec(spec)),
            spec.network_secret_set
                .then(|| t!("UI2-lobby.keep_password")),
        )
    } else if let Some(profile) = model
        .store
        .profiles
        .iter()
        .find(|profile| Some(&profile.instance_id) == instance.as_ref())
    {
        (
            Some(SimpleView::from_spec(&profile.spec)),
            Some(t!("UI2-lobby.keep_password_if_set")),
        )
    } else {
        (None, None)
    };
    view.simple_form.sync(
        instance,
        fields.as_ref(),
        fresh_confirmation(&vm),
        window,
        cx,
    );
    let connected_now = vm.phase == SimplePhase::Connected;
    if connected_now && !view.simple_form.was_connected {
        view.simple_form.clear_password(window, cx);
        prepare(ROOM_TITLE, ConnectedConfig::Direct, cx);
    }
    view.simple_form.was_connected = connected_now;
    super::invite::sync(view, cx);
    let mut body = div()
        .id("simple-lobby")
        .test_support()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_3();
    if let Some((id, text)) = view.controller.join_feedback() {
        let dismiss = action_button(
            "simple-join-feedback-dismiss",
            t!("host.dismiss"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small)
                .icon("fluent/dismiss.svg")
                .icon_only(),
            cx.listener(|view, _, _, cx| view.controller.dismiss_join_feedback(cx)),
        );
        body = body.child(arrive(
            id,
            Arrival::Content,
            FluentInfoBar::new(id, InfoSeverity::Warning, text)
                .close(dismiss)
                .render(cx),
        ));
    }
    let model = view.controller.model.read(cx);
    if model.unowned_room_notice.is_some()
        && model.unowned_room_notice == model.simple_instance
        && vm.action == SimpleAction::Disconnect
    {
        let dismiss = action_button(
            "simple-room-not-owned-dismiss",
            t!("host.dismiss"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small)
                .icon("fluent/dismiss.svg")
                .icon_only(),
            cx.listener(|view, _, _, cx| {
                view.controller.model.update(cx, |m, cx| {
                    m.unowned_room_notice = None;
                    cx.notify();
                });
            }),
        );
        body = body.child(
            FluentInfoBar::new(
                "simple-room-not-owned",
                InfoSeverity::Informational,
                t!("UI3-shell.room_not_owned"),
            )
            .status()
            .close(dismiss)
            .render(cx),
        );
    }
    if let Some(state) = vm.banner.as_ref() {
        body = body.child(banner::status(state, view, cx));
    }
    // A single outstanding timer updates the retry countdown only while a
    // backoff banner is actually rendered. Closing the window ends the task.
    if matches!(vm.banner, Some(SimpleBanner::Backoff { next_restart_unix_ms }) if banner::retry_seconds(next_restart_unix_ms) > 0)
        && !view.simple_form.timer_pending
    {
        view.simple_form.timer_pending = true;
        let entity = cx.entity().downgrade();
        let timer = cx.background_executor().timer(Duration::from_secs(1));
        window
            .spawn(cx, async move |cx| {
                timer.await;
                entity
                    .update(cx, |view, cx| {
                        view.simple_form.timer_pending = false;
                        cx.notify();
                    })
                    .ok();
            })
            .detach();
    }
    body = body
        .children(banner::maintenance(view, cx))
        .children(banner::notice(view, cx));
    if !vm.other_running.is_empty() || view.simple_form.stop_plan.is_some() {
        body = body.child(other_networks(view, &vm, cx));
    }
    if vm.advanced_settings != 0 {
        body = body.child(
            FluentInfoBar::new(
                "simple-advanced",
                InfoSeverity::Informational,
                t!("UI2-lobby.advanced", count = vm.advanced_settings),
            )
            .status()
            .render(cx),
        );
    }
    if let Some(prompt) = acl_prompt(view, cx) {
        body = body.child(prompt);
    }
    if let Some(error) = &view.simple_form.error {
        body = body.child(
            FluentInfoBar::new(
                match error {
                    form::RoomError::Invitation(_) | form::RoomError::NoInvitation => {
                        "simple-import-error"
                    }
                    _ => "simple-validation",
                },
                InfoSeverity::Error,
                error.message(),
            )
            .render(cx),
        );
    }
    let show_form = !connected_now
        && (vm.room_name.is_none()
            || matches!(vm.action, SimpleAction::Connect)
            || vm.phase == SimplePhase::Lobby);
    let entered_name = view.simple_form.room.read(cx).value();
    let recent = view.simple_form.recent_index.filter(|&index| {
        show_form
            && !view.simple_form.creating
            && view
                .controller
                .model
                .read(cx)
                .recent_rooms
                .get(index)
                .is_some_and(|name| name == entered_name.as_ref())
    });
    let title = if recent.is_some() {
        entered_name.to_string()
    } else if vm.phase == SimplePhase::Connecting {
        vm.room_name
            .as_deref()
            .or_else(|| (!entered_name.trim().is_empty()).then_some(entered_name.trim()))
            .unwrap_or_else(|| t!("UI2-lobby.join_room"))
            .to_owned()
    } else if show_form && view.simple_form.creating {
        t!("UI2-lobby.create_tab").to_owned()
    } else {
        vm.room_name
            .as_deref()
            .filter(|_| !show_form)
            .unwrap_or_else(|| t!("UI2-lobby.join_room"))
            .to_owned()
    };
    let title_key = recent.map_or_else(|| SharedString::from(ROOM_TITLE), super::recent::key);
    let heading = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(room_title(title_key, title))
        .children((vm.phase == SimplePhase::Connecting).then(|| {
            if cx.reduce_motion() {
                div()
                    .id("simple-connecting-ring")
                    .test_support()
                    .role(gpui_kit::Role::ProgressIndicator)
                    .aria_label(t!("host.connecting"))
                    .size(px(20.))
                    .rounded_full()
                    .border_2()
                    .border_color(cx.theme().primary)
                    .into_any_element()
            } else {
                progress_ring(
                    "simple-connecting-ring",
                    t!("host.connecting"),
                    Size::Medium,
                )
            }
        }));
    let mut content = div()
        .flex()
        .flex_col()
        .gap_3()
        .flex_shrink_0()
        .child(entrance(
            "simple-heading-entrance",
            0,
            heading.into_any_element(),
        ));
    if show_form {
        content = content.child(super::create::render(view, cx));
        let password_hint = if fresh_confirmation(&vm) {
            view.simple_form
                .password
                .read(cx)
                .value()
                .is_empty()
                .then(|| t!("UI2-lobby.fresh_password_hint"))
        } else {
            password_hint
                .filter(|_| view.simple_form.preserving_password(fields.as_ref(), cx))
                .or_else(|| recent.map(|_| t!("UI2-lobby.recent_password_hint")))
        };
        content = content.child(entrance(
            "simple-fields-entrance",
            1,
            form::fields(view, vm.action != SimpleAction::Connect, password_hint, cx),
        ));
    } else if connected_now {
        content = content.child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-lobby.connected")),
        );
    }
    content = content.child(entrance(
        "simple-action-entrance",
        2,
        primary(&vm, view, cx),
    ));
    if show_form {
        content = content.child(entrance(
            "simple-identity-entrance",
            3,
            form::identity(&view.simple_form, vm.action != SimpleAction::Connect, cx),
        ));
    }
    if show_form {
        content = content.child(super::recent::render(view, cx));
    }
    content = content.child(super::invite::render(view, cx));
    if connected_now {
        content = content
            .child(action_button(
                "simple-open-members",
                t!("UI2-lobby.pop_members"),
                BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
                cx.listener(|view, _, _, cx| view.controller.open_members(cx)),
            ))
            .child(super::members::list(&view.controller.model, cx));
    }
    if matches!(vm.banner, Some(SimpleBanner::HostReconnecting)) {
        content = content.opacity(0.65);
    }
    body.child(content).into_any_element()
}

fn entrance(id: &'static str, order: usize, content: AnyElement) -> AnyElement {
    arrive(
        id,
        Arrival::Entrance {
            order,
            stagger: true,
        },
        content,
    )
}

fn room_title(key: SharedString, label: String) -> AnyElement {
    div()
        .h(px(36.))
        .flex_1()
        .min_w_0()
        .child(connected(key, move |_, _| {
            div()
                .flex()
                .size_full()
                .items_center()
                .text_lg()
                .font_semibold()
                .child(label.clone())
                .into_any_element()
        }))
        .into_any_element()
}

fn fresh_confirmation(vm: &SimpleVm) -> bool {
    vm.action == SimpleAction::Connect
        && matches!(
            vm.banner,
            Some(SimpleBanner::JoinNotApplied(
                SimpleJoinFailure::RoomIdentityChanged
            ))
        )
}

#[inline(never)]
fn primary(vm: &SimpleVm, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let id = model.simple_instance.clone();
    let host = model.simple_host();
    let action = vm.action.clone();
    let fresh = fresh_confirmation(vm);
    let label = match &action {
        SimpleAction::Connect if fresh => t!("UI2-lobby.confirm_new"),
        SimpleAction::Connect if view.simple_form.creating => t!("UI2-lobby.create_connect"),
        SimpleAction::Connect
            if matches!(
                vm.banner,
                Some(SimpleBanner::LaunchFailed(_) | SimpleBanner::SessionExited)
            ) =>
        {
            t!("host.retry")
        }
        SimpleAction::Connect => t!("UI2-lobby.connect"),
        SimpleAction::Disconnect => t!("UI2-lobby.disconnect"),
        SimpleAction::RetryStart | SimpleAction::RetryOperation(_) => t!("host.retry"),
        SimpleAction::RetryReclaim => t!("operation.retry_reclaim"),
        SimpleAction::RetryConfirmStop => t!("UI3-detail.network.retry_confirm"),
        SimpleAction::None => match vm.phase {
            SimplePhase::Connecting => t!("host.connecting"),
            SimplePhase::Disconnecting => t!("UI2-lobby.disconnecting"),
            SimplePhase::Connected => t!("UI2-lobby.disconnect"),
            _ => t!("UI2-lobby.connect"),
        },
    };
    let mut style = BtnStyle::new(ButtonVariant::Primary, Size::Medium)
        .full_width()
        .disabled(action == SimpleAction::None);
    if action == SimpleAction::Connect
        && host == Some(HostMode::ElevatedSession)
        && !model
            .store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.host_mode == HostMode::ElevatedSession)
    {
        style = style.icon("fluent/shield.svg");
    }
    action_button(
        if fresh {
            "simple-confirm-fresh"
        } else {
            "simple-primary"
        },
        label,
        style,
        cx.listener(move |view, _, _, cx| {
            // A snapshot can change between a paint and the activation event.
            let model = view.controller.model.read(cx);
            let current = model.simple_vm();
            if model.simple_instance != id
                || current.action != action
                || fresh_confirmation(&current) != fresh
            {
                return;
            }
            if action == SimpleAction::Connect {
                if model.needs_service_selection() {
                    // Recover the service snapshot before allocating a room.
                    view.controller
                        .send_command(UserCommand::Connect(HostMode::Service));
                    return;
                }
                if let Some((fields, password)) = view.simple_form.submit(cx) {
                    if !fresh
                        && !view.simple_form.creating
                        && let Some((scope, spec)) = acl_room(view, cx)
                        && (spec.network_name != fields.room_name || password.is_some())
                    {
                        view.simple_form.acl_prompt = Some(scope);
                        cx.notify();
                        return;
                    }
                    view.simple_form.acl_prompt = None;
                    view.controller.join_room(fields, password, fresh, cx);
                    // The first join allocates its instance here. This is the same
                    // room, even if UAC is declined before any Apply took place.
                    view.simple_form.selected =
                        view.controller.model.read(cx).simple_instance.clone();
                }
                cx.notify();
                return;
            }
            if let SimpleAction::RetryOperation(request) = &action {
                view.controller
                    .send_command(UserCommand::RetryOperation(request.clone()));
                return;
            }
            let Some(instance) = id.clone() else { return };
            let command = match action {
                SimpleAction::Disconnect => UserCommand::SetDesired {
                    instance,
                    desired: Desired::Stopped,
                },
                SimpleAction::RetryStart => UserCommand::RetryStart(instance),
                SimpleAction::RetryReclaim => UserCommand::RetryReclaim(instance),
                SimpleAction::RetryConfirmStop => UserCommand::RetryConfirmStop(instance),
                _ => return,
            };
            view.controller.send_command(command);
        }),
    )
}

type RoomScope = (etd_contract::InstanceId, Option<u64>, String);
fn acl_room<'a>(
    v: &MainView,
    cx: &'a gpui_kit::App,
) -> Option<(RoomScope, &'a etd_contract::NetworkSpec)> {
    let m = v.controller.model.read(cx);
    let id = m.simple_instance.as_ref()?;
    let spec = m.store.instance(id)?.desired.as_ref()?.spec.as_ref()?;
    let welcome = m.store.negotiated.as_ref()?;
    if m.store.link != etd_app::HostLink::Connected
        || m.store.sync != etd_app::SyncState::Synced
        || m.store.unverified_host.is_some()
        || m.store.session_host_exited
        || spec.acl.as_ref().is_none_or(|a| a.declares.is_empty())
    {
        return None;
    }
    Some((
        (
            id.clone(),
            m.store.connection_generation,
            welcome.stream_id.clone(),
        ),
        spec,
    ))
}

#[inline(never)]
fn acl_prompt(v: &MainView, cx: &mut Context<MainView>) -> Option<AnyElement> {
    let (scope, _) = acl_room(v, cx)?;
    if v.simple_form.acl_prompt.as_ref() != Some(&scope) || v.simple_form.creating {
        return None;
    }
    let open = action_button(
        "simple-acl-open",
        t!("CB-acl.open_editor"),
        BtnStyle::new(ButtonVariant::Default, Size::Small),
        cx.listener(move |v, _, w, cx| {
            let m = v.controller.model.read(cx);
            if m.mode != Some(etd_app::ui_prefs::UiMode::Simple)
                || m.simple_settings
                || m.choosing_privilege
                || m.simple_vm().action != SimpleAction::Connect
                || etd_app::pro::vm::read_only_reason(&m.store).is_some()
            {
                return;
            }
            let Some((now, spec)) = acl_room(v, cx) else {
                return;
            };
            if now != scope
                || v.simple_form.acl_prompt.as_ref() != Some(&scope)
                || v.simple_form.creating
            {
                return;
            }
            let spec = spec.clone();
            let Some((fields, pass)) = v.simple_form.submit(cx) else {
                cx.notify();
                return;
            };
            if fields.room_name == spec.network_name && pass.is_none() {
                v.simple_form.acl_prompt = None;
                cx.notify();
                return;
            }
            let password = pass
                .is_some()
                .then(|| v.simple_form.password.read(cx).value().to_string());
            let (merged, _) = fields.merge(&spec, None);
            v.controller
                .select_mode(etd_app::ui_prefs::UiMode::Pro, w, cx);
            v.controller.select_instance(Some(scope.0.clone()), cx);
            if !v.controller.model.read(cx).can_apply_editor(Some(&scope.0)) {
                return;
            }
            v.open_edit_editor(scope.0.clone(), &merged, w, cx);
            if let Some(raw) = password {
                v.editor.secret.select(
                    if raw.is_empty() {
                        crate::SecretMode::Clear
                    } else {
                        crate::SecretMode::Set
                    },
                    w,
                    cx,
                );
                if let Some(input) = v.editor.secret.replacement() {
                    input.update(cx, |s, cx| s.set_value(raw, w, cx));
                }
            }
            v.editor.show_access_section();
            v.simple_form.clear_password(w, cx);
            cx.notify();
        }),
    );
    Some(
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                FluentInfoBar::new(
                    "simple-acl-prompt",
                    InfoSeverity::Warning,
                    t!("CB-acl.room_prompt"),
                )
                .render(cx),
            )
            .child(open)
            .into_any_element(),
    )
}

fn other_networks(view: &MainView, vm: &SimpleVm, cx: &mut Context<MainView>) -> AnyElement {
    if let Some(plan) = &view.simple_form.stop_plan {
        let store = &view.controller.model.read(cx).store;
        let networks = plan
            .ids()
            .iter()
            .map(
                |id| match store.instance(id).map(|entry| entry.display_name()) {
                    Some(name) if !name.is_empty() && name != id.as_str() => {
                        format!("{name} ({})", id.as_str())
                    }
                    _ => id.as_str().to_owned(),
                },
            )
            .collect::<Vec<_>>()
            .join("\n");
        let cancel = action_button(
            "simple-stop-cancel",
            t!("UI3-editor.cancel"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|view, _, _, cx| {
                view.simple_form.stop_plan = None;
                cx.notify();
            }),
        );
        let confirm = action_button(
            "simple-stop-confirm",
            t!("UI2-lobby.stop_all"),
            BtnStyle::new(ButtonVariant::Primary, Size::Small),
            cx.listener(|view, _, _, cx| {
                if let Some(plan) = view.simple_form.stop_plan.take() {
                    view.controller
                        .send_command(UserCommand::StopOtherNetworks(plan));
                }
                cx.notify();
            }),
        );
        return FluentInfoBar::new(
            "simple-stop-plan",
            InfoSeverity::Warning,
            t!("UI2-lobby.stop_confirm", networks = networks),
        )
        .actions([cancel, confirm])
        .render(cx);
    }
    let count = vm.other_running.len();
    let stop = action_button(
        "simple-stop-others",
        t!("UI2-lobby.stop_all"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .outline()
            .disabled(!vm.can_stop_other_networks),
        cx.listener(|view, _, _, cx| {
            let model = view.controller.model.read(cx);
            view.simple_form.stop_plan = etd_app::simple::vm::confirm_stop_other_networks(
                &model.store,
                model.simple_instance.as_ref(),
            );
            cx.notify();
        }),
    );
    FluentInfoBar::new(
        "simple-other-networks",
        InfoSeverity::Informational,
        t!("UI2-lobby.others", count = count),
    )
    .actions([stop])
    .status()
    .render(cx)
}
