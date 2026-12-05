//! In-page navigation to measured sections of a scroll container.
use crate::kit::navigation::{nav_selection_indicator, nav_view_item};
use gpui_kit::{
    AnyElement, App, InteractiveElement as _, IntoElement, ParentElement as _, Role, ScrollHandle,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, div,
};

/// Sections must be direct children of the container tracked by `scroll`.
/// The section at the top of the container is the selected item, drawn
/// like NavigationView's selected item: the `SubtleFillColorSecondary`
/// fill and the 3×16 accent pill ([`nav_selection_indicator`]).
pub fn table_of_contents(
    id: &'static str,
    label: &'static str,
    sections: &[&'static str],
    scroll: &ScrollHandle,
    cx: &App,
) -> AnyElement {
    let current = scroll.top_item().min(sections.len().saturating_sub(1));
    let mut nav = div()
        .id(id)
        .test_support()
        .role(Role::Navigation)
        .aria_label(label)
        .relative()
        .flex()
        .flex_col();
    for (index, &title) in sections.iter().enumerate() {
        let scroll = scroll.clone();
        nav = nav.child(nav_view_item(
            SharedString::from(format!("{id}-{index}")),
            None,
            title,
            0,
            index == current,
            None,
            move |window, _| {
                scroll.scroll_to_top_of_item(index);
                window.refresh();
            },
            cx,
        ));
    }
    if !sections.is_empty() {
        nav = nav.child(nav_selection_indicator(
            "toc-selection",
            0.,
            current,
            current,
            cx,
        ));
    }
    nav.into_any_element()
}
