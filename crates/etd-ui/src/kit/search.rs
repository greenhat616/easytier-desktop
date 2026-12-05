//! Query input shared by local filters. The owner observes the input state.
use crate::kit::ui::FluentInput;
use gpui_kit::{
    AnyElement, Entity, IntoElement, SharedString,
    component::{IconName, input::InputState},
};

pub fn search_box(
    id: &'static str,
    label: impl Into<SharedString>,
    state: &Entity<InputState>,
) -> AnyElement {
    FluentInput::new(id, label, state)
        .prefix(IconName::Search)
        .cleanable()
        .into_any_element()
}
