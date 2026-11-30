//! Identity and the write-only network secret.
use super::{can_edit, field_label, is_local, rows};
use crate::{i18n::t, kit::secret_field::SecretFieldOptions, shell::MainView};
use etd_app::pro::fields::FieldGroup;
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    rows(FieldGroup::Identity, view, cx, |row, view, cx| {
        if row.id != "network_secret" {
            return None;
        }
        let local = is_local(view, cx);
        let allow_keep = view.editor.host_backed
            && view
                .editor
                .editing_instance
                .as_ref()
                .is_some_and(|id| view.controller.model.read(cx).store.instance(id).is_some());
        let disabled = local || !can_edit(view, cx);
        let hint = if local {
            t!("UI3-editor.local_secret_hint")
        } else if allow_keep && view.editor.host_has_secret {
            t!("UI3-editor.secret_stored")
        } else if allow_keep {
            t!("UI3-editor.secret_absent")
        } else {
            t!("UI3-editor.first_secret_choice")
        };
        let weak = cx.weak_entity();
        let control = view.editor.secret.render_options(
            "secret-mode",
            field_label(row),
            SecretFieldOptions {
                allow_keep,
                disabled,
            },
            move |mode, window, app| {
                let _ = weak.update(app, |this, cx| {
                    if can_edit(this, cx)
                        && !is_local(this, cx)
                        && (mode != super::SecretMode::Keep || allow_keep)
                    {
                        this.editor.secret.select(mode, window, cx);
                        cx.notify();
                    }
                });
            },
            cx,
        );
        Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .id("editor-secret-hint")
                        .test_support()
                        .aria_label(hint)
                        .text_sm()
                        .text_color(crate::theme::text_secondary(cx))
                        .child(hint),
                )
                .child(control)
                .into_any_element(),
        )
    })
}
