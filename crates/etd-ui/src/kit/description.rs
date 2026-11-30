//! Read-only label/value pairs and overview statistics.
use crate::theme;
use gpui_kit::{
    AnyElement, App, InteractiveElement as _, IntoElement, ParentElement as _, Role, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, component::StyledExt as _,
    div, px,
};

pub fn description_list(
    id: &'static str,
    fields: impl IntoIterator<Item = (SharedString, SharedString)>,
    cx: &App,
) -> AnyElement {
    let mut list = div()
        .id(id)
        .test_support()
        .role(Role::List)
        .flex()
        .flex_col();
    for (ix, (label, value)) in fields.into_iter().enumerate() {
        list = list.child(
            div()
                .id((id, ix))
                .role(Role::ListItem)
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .py_2()
                .border_b_1()
                .border_color(theme::card_stroke(cx))
                .child(
                    div()
                        .id(("field-label", ix))
                        .test_support()
                        .min_w(px(120.))
                        .flex_1()
                        .text_color(theme::text_secondary(cx))
                        .child(label),
                )
                .child(div().min_w(px(120.)).flex_1().child(value)),
        );
    }
    list.into_any_element()
}

pub fn stat_card(
    id: &'static str,
    label: SharedString,
    value: SharedString,
    cx: &App,
) -> AnyElement {
    stat_card_with_note(id, label, value, None, cx)
}

pub(crate) fn stat_card_with_note(
    id: &'static str,
    label: SharedString,
    value: SharedString,
    note: Option<SharedString>,
    cx: &App,
) -> AnyElement {
    let summary = match &note {
        Some(note) => format!("{label} · {value} · {note}"),
        None => format!("{label} · {value}"),
    };
    let content = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_size(px(28.)).font_semibold().child(value))
        .children(note.map(|note| {
            div()
                .text_xs()
                .text_color(theme::text_secondary(cx))
                .child(note)
        }));
    stat_card_content(id, label, summary, content, cx)
}

pub(crate) fn stat_card_content(
    id: &'static str,
    label: SharedString,
    summary: String,
    content: impl IntoElement,
    cx: &App,
) -> AnyElement {
    div()
        .id(id)
        .test_support()
        .aria_label(summary)
        .min_w(px(140.))
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .p_4()
        .rounded(px(8.))
        .border_1()
        .border_color(theme::card_stroke(cx))
        .bg(theme::card_fill(cx))
        .child(
            div()
                .text_sm()
                .text_color(theme::text_secondary(cx))
                .child(label),
        )
        .child(content)
        .into_any_element()
}
