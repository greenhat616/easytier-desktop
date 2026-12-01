//! Fluent text field with inline help, validation and capability explanations.
use crate::{
    i18n::t,
    kit::feedback::{Status, status_colors},
    theme,
};
use gpui_kit::{
    AnyElement, App, ElementId, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Role, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{
        Icon, Sizable as _, Size,
        input::{Input, InputState},
    },
    div, px,
};

pub enum FieldState {
    Editable,
    Invalid(SharedString),
    ReadOnly,
    Locked(SharedString),
}

pub fn field(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    help: Option<SharedString>,
    state: &Entity<InputState>,
    status: FieldState,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let label = label.into();
    let mut header = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(label.clone());
    if matches!(status, FieldState::Locked(_)) {
        header = header.child(
            Icon::default()
                .path("fluent/person-lock.svg")
                .with_size(Size::Small),
        );
    }
    let mut column = div().flex().flex_col().gap_1().min_w_0().child(header);
    if let Some(help) = help {
        column = column.child(
            div()
                .text_sm()
                .text_color(theme::text_secondary(cx))
                .child(help),
        );
    }
    let input = Input::new(state)
        .id(id.clone())
        .aria_label(label)
        .readonly(matches!(
            status,
            FieldState::ReadOnly | FieldState::Locked(_)
        ))
        .into_any_element();
    // Only invalid fields need a positioning wrapper for the red underline.
    // Avoid an extra layout stack frame for ordinary nested editor inputs.
    let frame = if matches!(status, FieldState::Invalid(_)) {
        let color = status_colors(Status::Critical, cx).0;
        div()
            .relative()
            .child(input)
            .child(
                div()
                    .absolute()
                    .bottom_0()
                    .left_0()
                    .right_0()
                    .h(px(2.))
                    .bg(color),
            )
            .into_any_element()
    } else {
        input
    };
    let message = match status {
        FieldState::Editable => None,
        FieldState::Invalid(message) => {
            let color = status_colors(Status::Critical, cx).0;
            Some((message, color, Role::Alert))
        }
        FieldState::ReadOnly => Some((
            t!("kit.read_only").into(),
            theme::text_secondary(cx),
            Role::Note,
        )),
        FieldState::Locked(reason) => Some((reason, theme::text_secondary(cx), Role::Note)),
    };
    column
        .child(frame)
        .children(message.map(|(message, color, role)| {
            div()
                .id((id, "message"))
                .test_support()
                .role(role)
                .aria_label(message.clone())
                .text_sm()
                .text_color(color)
                .child(message)
        }))
        .into_any_element()
}
