//! Fluent text field with inline help, validation and capability explanations.
use crate::{
    i18n::t,
    kit::feedback::{Status, status_colors},
    kit::{
        controls::{StepHandler, spin_buttons, step_keys},
        ui::FluentInput,
    },
    theme,
};
use gpui_kit::{
    AnyElement, App, ElementId, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Role, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{Icon, Sizable as _, Size, input::InputState},
    div,
};
use std::rc::Rc;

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
    field_with(id.into(), label.into(), help, state, status, None, cx)
}

/// [`field`] as a WinUI NumberBox: inline spin buttons, and Up/Down, step
/// the whole-number value by one within `min..=max` while it is editable.
/// Typed text is still validated by the owner on save.
pub fn number_field(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    help: Option<SharedString>,
    state: &Entity<InputState>,
    status: FieldState,
    (min, max): (f64, f64),
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let editable = matches!(status, FieldState::Editable | FieldState::Invalid(_));
    let stepper = editable.then(|| {
        let state = state.clone();
        let on_step: StepHandler = Rc::new(move |dir, window, cx| {
            state.update(cx, |input, cx| {
                let current = input.value().trim().parse::<f64>().unwrap_or(min);
                let next = (current.trunc() + dir).clamp(min, max);
                input.set_value(next.to_string(), window, cx);
            });
        });
        on_step
    });
    let element = field_with(
        id.clone().into(),
        label.into(),
        help,
        state,
        status,
        stepper
            .clone()
            .map(|on_step| spin_buttons(&id, on_step, cx)),
        cx,
    );
    match stepper {
        Some(on_step) => div()
            .capture_key_down(step_keys(on_step))
            .child(element)
            .into_any_element(),
        None => element,
    }
}

#[inline(never)]
fn field_with(
    id: ElementId,
    label: SharedString,
    help: Option<SharedString>,
    state: &Entity<InputState>,
    status: FieldState,
    suffix: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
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
    let mut frame = FluentInput::new(id.clone(), label, state)
        .readonly(matches!(
            status,
            FieldState::ReadOnly | FieldState::Locked(_)
        ))
        .invalid(matches!(status, FieldState::Invalid(_)));
    if let Some(suffix) = suffix {
        frame = frame.suffix(suffix);
    }
    let frame = frame.into_any_element();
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
