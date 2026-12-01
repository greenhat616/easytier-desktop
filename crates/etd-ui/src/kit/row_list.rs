//! Ordered editor rows. The caller owns row identity and the individual editors.
use crate::{
    i18n::t,
    kit::ui::{BtnStyle, action_button},
};
use gpui_kit::{
    AnyElement, App, ClickEvent, ElementId, IntoElement, ParentElement as _, SharedString,
    Styled as _, Window,
    component::{Size, button::ButtonVariant},
    div,
};
use std::rc::Rc;

pub struct EditorRow {
    pub key: ElementId,
    pub label: SharedString,
    pub editor: AnyElement,
}

pub fn row_list(
    id: &'static str,
    rows: impl IntoIterator<Item = EditorRow>,
    add_label: &'static str,
    on_add: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_remove: impl Fn(&ElementId, &mut Window, &mut App) + 'static,
) -> AnyElement {
    row_list_impl(id, rows, add_label, on_add, on_remove, false)
}

/// Editor roots which already fill the row do not need another flex wrapper.
pub fn row_list_inlined(
    id: &'static str,
    rows: impl IntoIterator<Item = EditorRow>,
    add_label: &'static str,
    on_add: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_remove: impl Fn(&ElementId, &mut Window, &mut App) + 'static,
) -> AnyElement {
    row_list_impl(id, rows, add_label, on_add, on_remove, true)
}

fn row_list_impl(
    id: &'static str,
    rows: impl IntoIterator<Item = EditorRow>,
    add_label: &'static str,
    on_add: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_remove: impl Fn(&ElementId, &mut Window, &mut App) + 'static,
    editor_fills_row: bool,
) -> AnyElement {
    let remove = Rc::new(on_remove);
    let mut list = div().flex().flex_col().gap_2();
    for row in rows {
        let remove = remove.clone();
        let key = row.key;
        let button = action_button(
            (key.clone(), "remove"),
            t!("kit.remove_item", item = row.label),
            BtnStyle::new(ButtonVariant::Ghost, Size::Small)
                .icon("fluent/delete.svg")
                .icon_only(),
            move |_, w, c| remove(&key, w, c),
        );
        list = list.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(if editor_fills_row {
                    row.editor
                } else {
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(row.editor)
                        .into_any_element()
                })
                .child(button),
        );
    }
    list.child(div().flex().child(action_button(
        id,
        add_label,
        BtnStyle::new(ButtonVariant::Default, Size::Small).icon("fluent/add.svg"),
        on_add,
    )))
    .into_any_element()
}
