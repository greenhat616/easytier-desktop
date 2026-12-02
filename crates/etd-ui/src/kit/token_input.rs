//! Ordered, individually removable tokens. Enter commits the current draft.
use crate::{
    i18n::t,
    kit::ui::{BtnStyle, action_button},
    theme,
};
use gpui_kit::{
    AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, SharedString,
    Styled as _, Window,
    component::{
        Size,
        button::ButtonVariant,
        input::{Input, InputEvent, InputState},
    },
    div, px,
};

pub struct TokenInput {
    id: &'static str,
    draft: Entity<InputState>,
    values: Vec<SharedString>,
}
impl TokenInput {
    pub fn new(
        id: &'static str,
        values: Vec<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let draft = cx.new(|cx| InputState::new(window, cx));
        cx.subscribe_in(&draft, window, |this, _, event: &InputEvent, window, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.commit(window, cx)
            }
        })
        .detach();
        Self { id, draft, values }
    }
    /// Pending token text is part of the editor draft even before Enter.
    pub(crate) fn draft_input(&self) -> &Entity<InputState> {
        &self.draft
    }

    pub fn values(&self) -> &[SharedString] {
        &self.values
    }
    /// Include a nonempty pending token if the user submits the enclosing form.
    pub fn values_for_submit(&self, cx: &gpui_kit::App) -> Vec<String> {
        let mut values: Vec<_> = self.values.iter().map(ToString::to_string).collect();
        let pending = self.draft.read(cx).value();
        if !pending.trim().is_empty() {
            values.push(pending.trim().to_owned());
        }
        values
    }
    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let value = self.draft.read(cx).value();
        if value.trim().is_empty() {
            return;
        }
        self.values.push(value.trim().to_owned().into());
        self.draft.update(cx, |input, cx| {
            input.set_value("", window, cx);
            input.focus(window, cx);
        });
        cx.notify();
    }
}
impl Render for TokenInput {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut chips = div().flex().flex_row().flex_wrap().gap_2();
        for (index, value) in self.values.iter().enumerate() {
            let token = value.clone();
            let remove = action_button(
                (self.id, index),
                t!("kit.remove_item", item = value),
                BtnStyle::new(ButtonVariant::Ghost, Size::Small)
                    .icon("fluent/dismiss.svg")
                    .icon_only(),
                cx.listener(move |this, _, window, cx| {
                    if this.values.get(index) != Some(&token) {
                        return;
                    }
                    this.values.remove(index);
                    this.draft.update(cx, |input, cx| input.focus(window, cx));
                    cx.notify();
                }),
            );
            chips = chips.child(
                div()
                    .flex()
                    .flex_row()
                    .max_w_full()
                    .items_center()
                    .gap_1()
                    .pl_2()
                    .rounded(px(4.))
                    .bg(theme::card_fill(cx))
                    .border_1()
                    .border_color(theme::card_stroke(cx))
                    .child(value.clone())
                    .child(remove),
            );
        }
        div().flex().flex_col().gap_2().child(chips).child(
            div()
                .flex()
                .flex_row()
                .gap_2()
                .child(
                    div().flex_1().min_w_0().child(
                        Input::new(&self.draft)
                            .id(self.id)
                            .aria_label(t!("kit.new_token")),
                    ),
                )
                .child(action_button(
                    format!("{}-add", self.id),
                    t!("kit.add_token"),
                    BtnStyle::new(ButtonVariant::Default, Size::Small),
                    cx.listener(|this, _, w, c| this.commit(w, c)),
                )),
        )
    }
}
