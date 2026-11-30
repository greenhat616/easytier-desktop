//! A virtualized ListView with a single tab stop and arrow-key selection.
use crate::{
    kit::{navigation::IndexHandler, ui::keyboard_focus},
    theme,
};
use gpui_kit::{
    AnyElement, App, InteractiveElement as _, IntoElement, KeyDownEvent, ListState,
    ParentElement as _, Pixels, Role, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, div, list, px,
};
use std::rc::Rc;

pub struct ListRow {
    pub title: SharedString,
    pub secondary: SharedString,
}

/// Keep `state` with the owning view. Remeasure it when replacing rows of different heights.
pub fn selectable_list(
    id: &'static str,
    rows: Rc<[ListRow]>,
    selected: Option<usize>,
    state: &ListState,
    height: Pixels,
    on_select: IndexHandler,
) -> AnyElement {
    let count = rows.len();
    if state.item_count() != count {
        state.reset(count);
    }
    let scroll = state.clone();
    let select = on_select.clone();
    let virtual_state = state.clone();
    keyboard_focus(id, move |focus| {
        let list_focus = focus.clone();
        div()
            .id(id)
            .test_support()
            .role(Role::ListBox)
            .track_focus(focus)
            .on_key_down(move |event: &KeyDownEvent, window, cx| {
                if count == 0 {
                    return;
                }
                let last = count - 1;
                let index = match event.keystroke.key.as_str() {
                    "up" => selected.map_or(last, |i| i.saturating_sub(1).min(last)),
                    "down" => selected.map_or(0, |i| i.saturating_add(1).min(last)),
                    "home" => 0,
                    "end" => last,
                    _ => return,
                };
                scroll.scroll_to_reveal_item(index);
                on_select(index, window, cx);
                cx.stop_propagation();
            })
            .child(
                list(virtual_state, move |ix, _, cx: &mut App| {
                    let row = &rows[ix];
                    let selected = selected == Some(ix);
                    let on_select = select.clone();
                    let focus = list_focus.clone();
                    let (fill, _) = crate::kit::ui::list_selection_surface(selected, cx);
                    let hover = theme::subtle_fill_secondary(cx);
                    div()
                        .id((id, ix))
                        .test_support()
                        .role(Role::ListBoxOption)
                        .aria_label(row.title.clone())
                        .aria_selected(selected)
                        .relative()
                        .rounded(px(4.))
                        .bg(fill)
                        .hover(move |s| s.bg(hover))
                        .px(px(16.))
                        .py(px(6.))
                        .flex()
                        .flex_col()
                        .child(row.title.clone())
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme::text_secondary(cx))
                                .child(row.secondary.clone()),
                        )
                        .children(selected.then(|| {
                            div()
                                .absolute()
                                .left(px(3.))
                                .top(px(10.))
                                .w(px(3.))
                                .h(px(16.))
                                .rounded(px(2.))
                                .bg(theme::accent_fill(theme::ControlState::Rest, cx))
                        }))
                        .on_click(move |_, window, cx| {
                            focus.focus(window, cx);
                            on_select(ix, window, cx);
                        })
                        .into_any_element()
                })
                .w_full()
                .h(height),
            )
            .into_any_element()
    })
}
