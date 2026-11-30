//! Network services and port forwarding.
use super::{can_edit, field_label, forward_row, rows};
use crate::{
    i18n::t,
    kit::{
        row_list::{EditorRow, row_list},
        theme_transition::{Move, reposition_scrolled},
    },
    shell::MainView,
};
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{
    AnyElement, Context, ElementId, Entity, IntoElement as _, ParentElement as _, Styled as _,
    component::input::{Input, InputState},
    div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    rows(FieldGroup::Services, view, cx, |row, view, cx| {
        if row.id != "port_forwards" {
            return None;
        }
        let writable = can_edit(view, cx);
        let entries = view
            .editor
            .forwards
            .iter()
            .map(|forward| {
                let key = ElementId::from(("forward", forward.protocol.entity_id()));
                let content = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(t!("UI3-editor.forward_protocol"))
                    .child(forward_input(
                        (key.clone(), "protocol"),
                        t!("UI3-editor.forward_protocol"),
                        &forward.protocol,
                        writable,
                    ))
                    .child(t!("UI3-editor.forward_bind"))
                    .child(forward_input(
                        (key.clone(), "bind"),
                        t!("UI3-editor.forward_bind"),
                        &forward.bind,
                        writable,
                    ))
                    .child(t!("UI3-editor.forward_destination"))
                    .child(forward_input(
                        (key.clone(), "destination"),
                        t!("UI3-editor.forward_destination"),
                        &forward.destination,
                        writable,
                    ))
                    .into_any_element();
                let id = format!("editor-forward-{:?}", forward.protocol.entity_id());
                EditorRow {
                    key,
                    label: field_label(row).into(),
                    editor: reposition_scrolled(
                        id,
                        view.editor.movement,
                        content,
                        &view.editor.scroll,
                        forward.added,
                    ),
                }
            })
            .collect::<Vec<_>>();
        let weak = cx.weak_entity();
        let content = if writable {
            row_list(
                "editor-add-forward",
                entries,
                t!("UI3-editor.add_forward"),
                cx.listener(|this, _, window, cx| {
                    if can_edit(this, cx) {
                        this.editor.forwards.push(forward_row(None, window, cx));
                        this.editor.movement = Move::make_room();
                        cx.notify();
                    }
                }),
                move |key, _, app| {
                    let _ = weak.update(app, |this, cx| {
                        if can_edit(this, cx) {
                            this.editor.forwards.retain(|row| {
                                ElementId::from(("forward", row.protocol.entity_id())) != *key
                            });
                            this.editor.movement = Move::close_gap();
                            cx.notify();
                        }
                    });
                },
            )
        } else {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .children(entries.into_iter().map(|row| row.editor))
                .into_any_element()
        };
        Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(field_label(row))
                .child(content)
                .into_any_element(),
        )
    })
}

#[inline(never)]
fn forward_input(
    id: impl Into<ElementId>,
    label: &'static str,
    state: &Entity<InputState>,
    writable: bool,
) -> AnyElement {
    Input::new(state)
        .id(id)
        .aria_label(label)
        .readonly(!writable)
        .into_any_element()
}
