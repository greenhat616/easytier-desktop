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
        let modes = [SecretMode::Keep, SecretMode::Set, SecretMode::Clear];
        let selected = match self.mode {
            SecretMode::Keep => 0,
            SecretMode::Set => 1,
            SecretMode::Clear => 2,
        };
        let choices = fluent_radio_group(
            id,
            label,
            &[
                t!("kit.keep_existing"),
                t!("kit.replace_secret"),
                t!("kit.clear_secret"),
            ],
            selected,
            false,
            move |ix, w, c| on_select(modes[*ix], w, c),
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(choices)
            .children(self.replacement.as_ref().map(|input| {
                Input::new(input)
                    .id(format!("{id}-replacement"))
                    .aria_label(t!("kit.enter_new_secret"))
                    .content_type(InputContentType::Password)
                    .mask_toggle()
            }))
            .into_any_element()
    }
}
