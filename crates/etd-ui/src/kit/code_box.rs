//! Multiline text and plain source input, sharing native editing and clipboard behavior.
use gpui_kit::{
    AnyElement, App, Entity, IntoElement, Styled as _,
    component::{
        ActiveTheme as _,
        input::{Textarea, TextareaState},
    },
    px,
};

pub enum TextStyle {
    Prose,
    Code,
}

pub fn code_box(
    id: &'static str,
    label: &'static str,
    state: &Entity<TextareaState>,
    style: TextStyle,
    cx: &App,
) -> AnyElement {
    code_box_readonly(id, label, state, style, false, cx)
}

pub fn code_box_readonly(
    id: &'static str,
    label: &'static str,
    state: &Entity<TextareaState>,
    style: TextStyle,
    readonly: bool,
    cx: &App,
) -> AnyElement {
    let input = Textarea::new(state)
        .accessibility_id(id)
        .aria_label(label)
        .readonly(readonly)
        .rounded(px(4.))
        .h(px(144.));
    match style {
        TextStyle::Prose => input,
        // TODO(batch E / CE-ui): add TOML syntax highlighting with the approved grammar.
        TextStyle::Code => input.font_family(cx.theme().mono_font_family.clone()),
    }
    .into_any_element()
}
