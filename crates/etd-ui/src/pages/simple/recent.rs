//! Recent rooms contain names only. Choosing one fills the form; it never
//! launches a host or reuses a password left in the previous room's input.
use crate::{
    i18n::t,
    kit::{
        connected::{ConnectedConfig, connected, prepare},
        ui::keyboard_focus,
    },
    shell::MainView,
};
use etd_app::simple::vm::SimpleAction;
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::ActiveTheme as _, div, px,
};

pub(super) fn key(index: usize) -> SharedString {
    format!("simple-recent-label-{index}").into()
}

pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    if model.recent_rooms.is_empty()
        || view.simple_form.creating
        || model.simple_vm().action != SimpleAction::Connect
    {
        return div().into_any_element();
    }
    let mut rows = Vec::new();
    let hover = crate::theme::card_fill(cx);
    for (index, name) in model.recent_rooms.iter().enumerate() {
        if view.simple_form.recent_index == Some(index)
            && view.simple_form.room.read(cx).value().as_ref() == name
        {
            continue;
        }
        let id = SharedString::from(format!("simple-recent-{index}"));
        let name = name.clone();
        let visual = name.clone();
        let label = connected(key(index), move |_, _| {
            div().text_sm().child(visual.clone()).into_any_element()
        });
        let row = div()
            .id(id.clone())
            .test_support()
            .role(Role::Button)
            .aria_label(name.clone())
            .min_w_0()
            .w_full()
            .h(px(32.))
            .flex()
            .items_center()
            .px_2()
            .rounded_sm()
            .child(div().w_full().h(px(20.)).child(label))
            .hover(move |s| s.bg(hover))
            .on_click(cx.listener(move |view, _, window, cx| {
                let model = view.controller.model.read(cx);
                if model.simple_vm().action != SimpleAction::Connect
                    || model.recent_rooms.get(index) != Some(&name)
                {
                    return;
                }
                prepare(key(index), ConnectedConfig::Direct, cx);
                view.simple_form.select_recent(index, &name, window, cx);
                cx.notify();
            }));
        rows.push(keyboard_focus(id, move |focus| {
            row.track_focus(focus).into_any_element()
        }));
    }
    if rows.is_empty() {
        return div().into_any_element();
    }
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-lobby.recent_rooms")),
        )
        .children(rows)
        .into_any_element()
}
