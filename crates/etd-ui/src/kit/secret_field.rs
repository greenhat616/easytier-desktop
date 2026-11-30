//! Keep, replace or explicitly clear a host-held secret. Only replacement has an input buffer.
use crate::{SecretMode, i18n::t, kit::controls::fluent_radio_group};
use gpui_kit::{
    AnyElement, App, AppContext as _, Entity, IntoElement, ParentElement as _, Styled as _, Window,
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
            .flex()
            .flex_col()
            .gap_2()
            .child(choices)
            .children(
                self.replacement
                    .as_ref()
                    .filter(|_| !disabled)
                    .map(|input| {
                        Input::new(input)
                            .id(format!("{id}-replacement"))
                            .aria_label(t!("kit.enter_new_secret"))
                            .content_type(InputContentType::Password)
                            .mask_toggle()
                    }),
            )
            .into_any_element()
    }
}
