//! Access policy; advanced ACL and managed credentials are not writable yet.
use super::{locked_row, rows};
use crate::{
    i18n::t,
    kit::code_box::{TextStyle, code_box_readonly},
    shell::MainView,
};
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{AnyElement, Context, IntoElement as _, ParentElement as _, Styled as _, div};
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Access, view, cx, |row, view, cx| {
        (row.id == "acl").then(|| {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(locked_row(row, t!("UI3-editor.lock_contract"), None, cx))
                .child(code_box_readonly(
                    "editor-acl-example",
                    t!("UI3-editor.field.acl"),
                    &view.editor.acl_example,
                    TextStyle::Code,
                    true,
                    cx,
                ))
                .into_any_element()
        })
    })
}
