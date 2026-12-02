//! Performance, encryption and stack options.
use super::{
    ChoiceTarget, can_clear, can_edit, editor_label, locked_reason, locked_row, rows, select_choice,
};
use crate::{
    i18n::t,
    kit::ui::{BtnStyle, action_button},
    shell::MainView,
};
use etd_app::pro::fields::{FieldGroup, FieldRow};
use gpui_kit::{
    AnyElement, Context, IntoElement as _, ParentElement as _, Styled as _,
    component::{Size, button::ButtonVariant},
    div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Performance, view, cx, |row, view, cx| {
        (row.id == "console_log_level").then(|| console_log_level(row, view, cx))
    })
}

#[inline(never)]
fn console_log_level(row: &FieldRow, view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let saved = view.editor.original.console_log_level;
    let value = view.editor.log_level.unwrap_or(saved);
    let Some(reason) = locked_reason(row, view, cx) else {
        return select_choice(
            view,
            ChoiceTarget::ConsoleLogLevel,
            editor_label(row, view, cx),
            usize::try_from(value.unwrap_or(0)).ok(),
            can_edit(view, cx),
            cx,
        );
    };
    let cleared = view.editor.log_level == Some(None);
    let control = locked_row(
        row,
        reason,
        Some(super::super::logs::level_label(if cleared { None } else { saved }).into()),
        cx,
    );
    if saved.is_none() || !can_clear(view, cx) {
        return control;
    }
    let caption = if cleared {
        t!("CD-ui.undo_clear_level")
    } else {
        t!("CD-ui.clear_level")
    };
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(control)
        .child(action_button(
            "editor-console-log-level-clear",
            caption,
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(move |this, _, _, cx| {
                if can_clear(this, cx) && this.editor.original.console_log_level == saved {
                    this.editor.log_level = if cleared { None } else { Some(None) };
                    cx.notify();
                }
            }),
        ))
        .into_any_element()
}
