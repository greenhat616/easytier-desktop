//! WinUI ListView: a virtualized list and a short eager one, each with a
//! single tab stop and arrow-key selection.
use crate::{
    kit::{navigation::IndexHandler, ui::keyboard_focus},
    theme,
};
use gpui_kit::{
    AnyElement, App, ElementId, InteractiveElement as _, IntoElement, KeyDownEvent, ListState,
    ParentElement as _, Pixels, Role, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window, div, list, px,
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

/// One ListViewItem of a [`list_view`], drawn like the rows of
/// [`selectable_list`] (ListViewItem_themeresources.xaml: 4 px corners,
/// 16,6 padding, `SubtleFillColorSecondary` on hover and the 3×16 accent
/// pill 3 px from the start edge when selected). `secondary` lines sit
/// under the title in `TextFillColorSecondary`; `trailing` controls, such
/// as a delete button, sit at the end of the row and keep their own focus.
#[inline(never)]
pub fn list_view_item(
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    secondary: Vec<AnyElement>,
    selected: bool,
    trailing: Vec<AnyElement>,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let title = title.into();
    let (fill, _) = crate::kit::ui::list_selection_surface(selected, cx);
    let hover = theme::subtle_fill_secondary(cx);
    div()
        .id(id)
        .test_support()
        .role(Role::ListBoxOption)
        .aria_label(title.clone())
        .aria_selected(selected)
        .relative()
        .rounded(px(4.))
        .bg(fill)
        .hover(move |s| s.bg(hover))
        .px(px(16.))
        .py(px(6.))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(title)
                .children(secondary.into_iter().map(|line| {
                    div()
                        .text_sm()
                        .text_color(theme::text_secondary(cx))
                        .child(line)
                })),
        )
        .children(trailing)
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
        .on_click(move |_, window, cx| on_click(window, cx))
        .into_any_element()
}

/// A short WinUI ListView in single selection mode, laid out without
/// virtualization so each row keeps its own element id and can carry
/// trailing actions or reorder motion. Like [`selectable_list`] it is one
/// Tab stop: Up, Down, Home and End select another row (selection follows
/// focus). `items` are [`list_view_item`]s, possibly wrapped.
#[inline(never)]
pub fn list_view(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    items: Vec<AnyElement>,
    selected: Option<usize>,
    on_select: IndexHandler,
) -> AnyElement {
    let id = id.into();
    let label = label.into();
    let count = items.len();
    let key = id.clone();
    keyboard_focus(key, move |focus| {
        div()
            .id(id)
            .test_support()
            .role(Role::ListBox)
            .aria_label(label)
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
                on_select(index, window, cx);
                cx.stop_propagation();
            })
            .flex()
            .flex_col()
            .gap(px(2.))
            .children(items)
            .into_any_element()
    })
}
