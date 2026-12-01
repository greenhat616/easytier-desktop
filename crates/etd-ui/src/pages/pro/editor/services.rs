//! Network services and port forwarding.
use super::{ChoiceTarget, can_edit, field_label, forward_row, rows, select_choice};
use crate::{
    i18n::t,
    kit::{
        row_list::{EditorRow, row_list_inlined},
        theme_transition::{Move, reposition_scrolled},
    },
    shell::MainView,
};
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{
    AnyElement, Context, ElementId, Entity, InteractiveElement as _, IntoElement as _,
    ParentElement as _, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _,
    component::input::{Input, InputState},
    div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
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
                let key = ElementId::from(("forward", forward.bind.entity_id()));
                let content = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(select_choice(
                        view,
                        ChoiceTarget::Forward(forward.bind.entity_id()),
                        t!("UI3-editor.forward_protocol"),
                        forward.protocol,
                        writable,
                        cx,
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
                let id = format!("editor-forward-{:?}", forward.bind.entity_id());
                EditorRow {
                    key,
                    label: field_label(row).into(),
                    editor: reposition_scrolled(
                        id,
                        view.editor.forward_motion.movement,
                        content,
                        &view.editor.scroll,
                        view.editor.forward_motion.generation,
                        forward.added_at,
                    ),
                }
            })
            .collect::<Vec<_>>();
        let weak = cx.weak_entity();
        let content = if writable {
            row_list_inlined(
                "editor-add-forward",
                entries,
                t!("UI3-editor.add_forward"),
                cx.listener(|this, _, window, cx| {
                    if can_edit(this, cx) {
                        this.editor.forwards.push(forward_row(None, window, cx));
                        this.editor.forward_motion.change(Move::make_room());
                        cx.notify();
                    }
                }),
                move |key, _, app| {
                    let _ = weak.update(app, |this, cx| {
                        if can_edit(this, cx) {
                            let before = this.editor.forwards.len();
                            this.editor.forwards.retain(|row| {
                                ElementId::from(("forward", row.bind.entity_id())) != *key
                            });
                            if this.editor.forwards.len() != before {
                                this.editor.forward_motion.change(Move::close_gap());
                            }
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
                .id(SharedString::from(format!("editor-row-{}", row.id)))
                .test_support()
                .aria_label(field_label(row))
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
