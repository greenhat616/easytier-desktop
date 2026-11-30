//! Explicit sharing for the currently connected room.
use std::rc::Rc;

use etd_app::{
    HostLink, InstanceCondition, Secret, SyncState,
    simple::{
        ShareError, SimpleView,
        room::{InviteLink, invite_link},
    },
    ui_prefs::UiMode,
};
use etd_contract::{Desired, HostMode, HostPhase, InstanceId, Role};
use gpui_kit::{
    AnyElement, AppContext as _, ClipboardItem, Context, Entity, InteractiveElement as _,
    IntoElement, ParentElement as _, Styled as _, TestSupportExt as _, Window,
    component::{Size, button::ButtonVariant, input::InputState},
    div,
};

use crate::{
    i18n::t,
    kit::{
        dialogs::{DialogButtons, DialogResult, content_dialog, teaching_tip},
        motion::{PopupKind, PopupMotion},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, password_input},
    },
    shell::MainView,
    vm::model::UiModel,
};

// Neither the target nor the dialog implements Debug. The re-entry field is
// dropped with the dialog, including its edit history.
#[derive(Default)]
pub(crate) struct InviteState(Option<Dialog>);

struct Dialog {
    room: Rc<Target>,
    stage: Stage,
}

enum Stage {
    Enter {
        field: Entity<InputState>,
        missing: bool,
    },
    Ready(InviteLink),
    Failed(ShareError),
}

#[derive(PartialEq, Eq)]
struct Target {
    instance: InstanceId,
    host: HostMode,
    generation: u64,
    stream: String,
    revision: u64,
    epoch: u64,
    room: SimpleView,
    has_password: bool,
}

impl Target {
    fn current(model: &UiModel) -> Option<Self> {
        let store = &model.store;
        let host = store.negotiated.as_ref()?;
        let id = model.simple_instance.as_ref()?;
        let entry = store.instance(id)?;
        if model.mode != Some(UiMode::Simple)
            || model.simple_settings
            || model.choosing_privilege
            || store.session_host_exited
            || store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || store.unverified_host.is_some()
            || store.phase != HostPhase::Serving
            || !matches!(
                host.host_mode,
                HostMode::Service | HostMode::ElevatedSession
            )
            || !matches!(host.role, Role::Control | Role::Admin)
            || model.simple_host() != Some(host.host_mode)
            || !matches!(
                entry.condition(),
                InstanceCondition::Running | InstanceCondition::RunningBasic
            )
            || entry.desired_state() != Desired::Running
        {
            return None;
        }
        let cursor = store.cursor.as_ref()?;
        if cursor.stream_id.is_empty() || cursor.stream_id != host.stream_id {
            return None;
        }
        let spec = entry.desired.as_ref()?.spec.as_ref()?;
        Some(Self {
            instance: id.clone(),
            host: host.host_mode,
            generation: store.connection_generation?,
            stream: cursor.stream_id.clone(),
            revision: store.revision,
            epoch: entry.status.as_ref()?.epoch,
            room: SimpleView::from_spec(spec),
            has_password: spec.network_secret_set,
        })
    }
}

pub(crate) fn sync(view: &mut MainView, cx: &Context<MainView>) {
    let open = &mut view.simple_form.invite.0;
    if open.as_ref().is_some_and(|dialog| {
        Target::current(view.controller.model.read(cx)).as_ref() != Some(dialog.room.as_ref())
    }) {
        *open = None;
    }
}

fn generated(link: Result<InviteLink, ShareError>) -> Stage {
    match link {
        Ok(link) => Stage::Ready(link),
        Err(error) => Stage::Failed(error),
    }
}

fn open(view: &mut MainView, displayed: &Target, window: &mut Window, cx: &mut Context<MainView>) {
    let Some(room) =
        Target::current(view.controller.model.read(cx)).filter(|room| room == displayed)
    else {
        return;
    };
    let stage = if let Some(link) = view.controller.room_invitation(cx) {
        Stage::Ready(link)
    } else if room.has_password {
        Stage::Enter {
            field: cx.new(|cx| InputState::new(window, cx).masked(true)),
            missing: false,
        }
    } else {
        // Only the verified, live host snapshot can confirm a passwordless room.
        generated(invite_link(&room.room, &Secret::new("")))
    };
    view.simple_form.invite.0 = Some(Dialog {
        room: Rc::new(room),
        stage,
    });
    if view.controller.model.read(cx).first_connect_tip {
        view.controller.dismiss_first_connect_tip(cx);
    }
    cx.notify();
}

fn respond(
    view: &mut MainView,
    target: &Rc<Target>,
    offered_copy: bool,
    result: DialogResult,
    cx: &mut Context<MainView>,
) {
    // Verify again on release; the room can change during a pointer press.
    sync(view, cx);
    let open = &mut view.simple_form.invite.0;
    let Some(dialog) = open else { return };
    if !Rc::ptr_eq(target, &dialog.room) {
        return;
    }
    if result != DialogResult::Primary {
        *open = None;
    } else {
        match &mut dialog.stage {
            Stage::Ready(link) if offered_copy => {
                cx.write_to_clipboard(ClipboardItem::new_string(link.as_str().to_owned()));
                *open = None;
            }
            Stage::Enter { field, missing } if !offered_copy => {
                let value = field.read(cx).value();
                if value.is_empty() {
                    *missing = true;
                } else {
                    dialog.stage = generated(invite_link(
                        &dialog.room.room,
                        &Secret::new(value.to_string()),
                    ));
                }
            }
            _ => {}
        }
    }
    cx.notify();
}

fn modal(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let dialog = view.simple_form.invite.0.as_ref();
    let mut body = div().w_full().min_w_0().flex().flex_col().gap_2();
    let primary = match dialog.map(|d| &d.stage) {
        Some(Stage::Ready(link)) => {
            body = body.child(
                div()
                    .id("simple-invite-link")
                    .test_support()
                    .min_w_0()
                    .truncate()
                    .child(link.as_str().to_owned()),
            );
            Some(t!("UI2-lobby.copy_invite"))
        }
        Some(Stage::Enter { field, missing }) => {
            body = body
                .child(t!("UI2-lobby.invite_enter_password"))
                .child(password_input(
                    "simple-invite-password",
                    t!("UI2-lobby.password"),
                    field,
                    false,
                ));
            if *missing {
                body = body.child(
                    FluentInfoBar::new(
                        "simple-invite-error",
                        InfoSeverity::Warning,
                        t!("UI2-lobby.invite_password_required"),
                    )
                    .render(cx),
                );
            }
            Some(t!("UI2-lobby.generate_invite"))
        }
        Some(Stage::Failed(error)) => {
            let message = match error {
                ShareError::Invalid => t!("UI2-lobby.invite_invalid"),
                ShareError::TooLarge => t!("UI2-lobby.invite_export_too_large"),
            };
            body = body.child(
                FluentInfoBar::new("simple-invite-error", InfoSeverity::Error, message).render(cx),
            );
            None
        }
        None => None,
    };
    if dialog.is_some() {
        body = body.child(t!("UI2-lobby.invite_warning"));
    }
    let weak = cx.entity().downgrade();
    let target = dialog.map(|d| (d.room.clone(), matches!(d.stage, Stage::Ready(_))));
    content_dialog(
        "simple-invite-dialog",
        dialog.is_some(),
        t!("UI2-lobby.invite_friends"),
        body.into_any_element(),
        DialogButtons {
            primary,
            secondary: None,
            close: t!("control.close"),
            default: if dialog.is_some_and(|d| matches!(d.stage, Stage::Enter { .. })) {
                DialogResult::Primary
            } else {
                DialogResult::None
            },
        },
        Rc::new(move |result, _, cx| {
            if let Some((room, offered_copy)) = &target {
                let _ = weak.update(cx, |view, cx| {
                    respond(view, room, *offered_copy, result, cx)
                });
            }
        }),
    )
}

pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let mut group = div().w_full().min_w_0().flex().flex_col();
    if let Some(room) = Target::current(m) {
        group = group.child(action_button(
            "simple-invite-open",
            t!("UI2-lobby.invite_friends"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
            cx.listener(move |view, _, window, cx| open(view, &room, window, cx)),
        ));
        let tip_open = m.first_connect_tip && view.simple_form.invite.0.is_none();
        let motion = PopupMotion::new("simple-invite-tip", tip_open, PopupKind::Popup);
        let ctrl = view.controller.clone();
        let tip = teaching_tip(
            "simple-invite-tip",
            t!("UI2-lobby.invite_tip_title"),
            t!("UI2-lobby.invite_tip_body"),
            None,
            move |_, cx| {
                if tip_open {
                    ctrl.dismiss_first_connect_tip(cx);
                }
            },
            cx,
        );
        group = group.child(motion.gate(motion.animate("simple-invite-tip-motion", tip)));
    }
    group.child(modal(view, cx)).into_any_element()
}
