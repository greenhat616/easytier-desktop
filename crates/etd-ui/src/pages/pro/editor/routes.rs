//! Ordered proxy and exit routing lists.
use super::{can_edit, field_label, rows};
use crate::shell::MainView;
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context, IntoElement as _, ParentElement as _, Styled as _, div};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Routes, view, cx, |row, view, cx| {
        let input = match row.id {
            "proxy_cidrs" => &view.editor.proxy_cidrs,
            "exit_nodes" => &view.editor.exit_nodes,
            _ => return None,
        };
        let control = if can_edit(view, cx)
            && (row.id != "proxy_cidrs" || !super::extended::proxy_mapping_active(view, cx))
        {
            input.clone().into_any_element()
        } else {
            div()
                .child(input.read(cx).values_for_submit(cx).join(", "))
                .into_any_element()
        };
        Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(field_label(row))
                .child(control)
                .into_any_element(),
        )
    })
}
