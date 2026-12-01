//! Keep, replace or explicitly clear a host-held secret. Only replacement has an input buffer.
use crate::{SecretMode, i18n::t, kit::controls::fluent_radio_group};
use gpui_kit::{
    AnyElement, App, AppContext as _, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    component::input::{Input, InputContentType, InputState},
    div,
};

pub struct SecretField {
    mode: SecretMode,
    replacement: Option<Entity<InputState>>,
}

/// Presentation policy; secret ownership remains with the field.
pub struct SecretFieldOptions {
    pub allow_keep: bool,
    pub disabled: bool,
}

pub(crate) struct SecretFieldDecoration {
    pub row_id: &'static str,
    pub hint_id: &'static str,
    pub hint: &'static str,
}

impl Default for SecretField {
    fn default() -> Self {
        Self {
            mode: SecretMode::Keep,
            replacement: None,
        }
    }
}

impl SecretField {
    pub fn mode(&self) -> SecretMode {
        self.mode
    }
    pub fn replacement(&self) -> Option<&Entity<InputState>> {
        self.replacement.as_ref()
    }
    pub fn select(&mut self, mode: SecretMode, window: &mut Window, cx: &mut App) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        // Discard the replacement's undo history and reveal state along with its text.
        self.replacement = (mode == SecretMode::Set).then(|| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .masked(true)
                    .placeholder(t!("kit.enter_new_secret"))
            })
        });
    }
    pub fn render(
        &self,
        id: &'static str,
        label: &'static str,
        on_select: impl Fn(SecretMode, &mut Window, &mut App) + 'static,
        cx: &App,
    ) -> AnyElement {
        self.render_options(
            id,
            label,
            SecretFieldOptions {
                allow_keep: true,
                disabled: false,
            },
            on_select,
            cx,
        )
    }

    /// A new network cannot keep a host-held secret. A local-only draft
    /// disables all choices and hides the replacement buffer.
    pub fn render_options(
        &self,
        id: &'static str,
        label: &'static str,
        options: SecretFieldOptions,
        on_select: impl Fn(SecretMode, &mut Window, &mut App) + 'static,
        cx: &App,
    ) -> AnyElement {
        self.render_decorated(id, label, options, None, on_select, cx)
    }

    /// Attach row semantics and help to the field itself rather than nesting
    /// the password input in additional editor layout wrappers.
    pub(crate) fn render_decorated(
        &self,
        id: &'static str,
        label: &'static str,
        options: SecretFieldOptions,
        decoration: Option<SecretFieldDecoration>,
        on_select: impl Fn(SecretMode, &mut Window, &mut App) + 'static,
        cx: &App,
    ) -> AnyElement {
        let SecretFieldOptions {
            allow_keep,
            disabled,
        } = options;
        let all_modes = [SecretMode::Keep, SecretMode::Set, SecretMode::Clear];
        let all_labels = [
            t!("kit.keep_existing"),
            if allow_keep {
                t!("kit.replace_secret")
            } else {
                t!("kit.enter_new_secret")
            },
            t!("kit.clear_secret"),
        ];
        let from = usize::from(!allow_keep);
        let modes = &all_modes[from..];
        let selected = modes
            .iter()
            .position(|mode| *mode == self.mode)
            .unwrap_or(usize::MAX);
        let choices = fluent_radio_group(
            id,
            label,
            &all_labels[from..],
            selected,
            disabled,
            move |ix, w, c| {
                if !disabled && let Some(mode) = all_modes.get(from + *ix) {
                    on_select(*mode, w, c);
                }
            },
            cx,
        );
        div()
            .id(decoration.as_ref().map_or_else(
                || SharedString::from(format!("{id}-field")),
                |d| d.row_id.into(),
            ))
            .test_support()
            .aria_label(label)
            .flex()
            .flex_col()
            .gap_2()
            .children(decoration.map(|d| {
                div()
                    .id(d.hint_id)
                    .test_support()
                    .aria_label(d.hint)
                    .text_sm()
                    .text_color(crate::theme::text_secondary(cx))
                    .child(d.hint)
            }))
            .child(choices)
            .children((!disabled).then(|| self.render_replacement(id)).flatten())
            .into_any_element()
    }

    /// Keep the mask-toggle widget in a shallow panel when the caller embeds
    /// the mode choices inside a deeply nested editor.
    #[inline(never)]
    fn render_replacement(&self, id: &'static str) -> Option<AnyElement> {
        self.replacement.as_ref().map(|input| {
            Input::new(input)
                .id(format!("{id}-replacement"))
                .aria_label(t!("kit.enter_new_secret"))
                .content_type(InputContentType::Password)
                .mask_toggle()
                .into_any_element()
        })
    }
}
