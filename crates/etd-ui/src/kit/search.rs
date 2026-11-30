//! Query input shared by local filters. The owner observes the input state.
use gpui_kit::{
    AnyElement, Entity, IntoElement, SharedString,
    component::{
        IconName,
        input::{Input, InputState},
    },
};

pub fn search_box(
    id: &'static str,
    label: impl Into<SharedString>,
    state: &Entity<InputState>,
) -> AnyElement {
    Input::new(state)
        .id(id)
        .aria_label(label)
        .prefix(IconName::Search)
        .cleanable(true)
        .into_any_element()
}
