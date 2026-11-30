//! Joining or creating a room edits only the in-memory form. Connecting is
//! always a separate, explicit action after the player reviews the fields.
use std::rc::Rc;

use crate::{
    i18n::t,
    kit::{
        navigation::selector_bar,
        theme_transition::{Arrival, CONTENT_FADE, arrive, leaving_opacity},
        ui::{BtnStyle, action_button},
    },
    shell::MainView,
};
use etd_app::simple::vm::SimpleAction;
use gpui_kit::{
    AnyElement, Context, IntoElement as _, ParentElement as _, Styled as _,
    component::{Size, button::ButtonVariant},
    div,
};

fn editable(view: &MainView, cx: &gpui_kit::App) -> bool {
    view.controller.model.read(cx).simple_vm().action == SimpleAction::Connect
}

pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let creating = view.simple_form.creating;
    let disabled = !editable(view, cx);
    let entity = cx.entity().downgrade();
    let tabs = selector_bar(
        "simple-room-tabs",
        &[t!("UI2-lobby.join_tab"), t!("UI2-lobby.create_tab")],
        usize::from(creating),
        Rc::new(move |index, window, cx| {
            let _ = entity.update(cx, |view, cx| {
                if editable(view, cx) {
                    view.simple_form.set_creating(index == 1, window, cx);
                    cx.notify();
                }
            });
        }),
        cx,
    );
    let label = if creating {
        t!("UI2-lobby.regenerate")
    } else {
        t!("UI2-lobby.paste_invite")
    };
    let action = action_button(
        if creating {
            "simple-generate-room"
        } else {
            "simple-paste-invite"
        },
        label,
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .outline()
            .disabled(disabled),
        cx.listener(move |view, _, window, cx| {
            if view.simple_form.creating != creating || !editable(view, cx) {
                return;
            }
            if creating {
                view.simple_form.regenerate(window, cx);
            } else {
                view.simple_form.paste_invitation(window, cx);
            }
            cx.notify();
        }),
    );
    let mut content = div().relative().child(arrive(
        if creating {
            "simple-create-content"
        } else {
            "simple-join-content"
        },
        Arrival::Content,
        action,
    ));
    if let Some(since) = view.simple_form.tab_changed
        && !cx.reduce_motion()
        && let Some(opacity) = leaving_opacity(
            cx.background_executor()
                .now()
                .saturating_duration_since(since),
            CONTENT_FADE,
        )
    {
        let previous = if creating {
            t!("UI2-lobby.paste_invite")
        } else {
            t!("UI2-lobby.regenerate")
        };
        content = content.child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .px_2()
                .opacity(opacity)
                .child(previous),
        );
    }
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(tabs)
        .child(content)
        .into_any_element()
}
