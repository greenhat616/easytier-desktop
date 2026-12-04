//! Identity and the write-only network secret.
use super::{Part, can_edit, field_label, is_local, rows, rows_part};
use crate::{
    i18n::t,
    kit::secret_field::{SecretFieldDecoration, SecretFieldOptions},
    shell::MainView,
};
use etd_app::pro::fields::{FieldGroup, FieldRow};
use gpui_kit::{AnyElement, Context, IntoElement as _, ParentElement as _, Styled as _, div};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Identity, view, cx, secret)
}

/// The display name, network name and secret lead the editor's basic card.
#[inline(never)]
pub(super) fn render_basic(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows_part(FieldGroup::Identity, Part::Basic, view, cx, secret)
}

fn secret(row: &FieldRow, view: &MainView, cx: &mut Context<MainView>) -> Option<AnyElement> {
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
    let control = view.editor.secret.render_decorated(
        "secret-mode",
        field_label(row),
        SecretFieldOptions {
            allow_keep,
            disabled,
        },
        Some(SecretFieldDecoration {
            row_id: "editor-row-network_secret",
            hint_id: "editor-secret-hint",
            hint,
        }),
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
    if super::wireguard::secret_issue(view, cx) {
        Some(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(control)
                .child(super::wireguard::secret_error(cx))
                .into_any_element(),
        )
    } else {
        Some(control)
    }
}
