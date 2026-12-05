//! WinUI ListView: a virtualized list and a short eager one, each with a
//! single tab stop and arrow-key selection, and a virtualized read-only
//! list in its own ScrollViewer for long event logs.
use crate::{
    kit::{navigation::IndexHandler, ui::keyboard_focus},
    theme,
};
use gpui_kit::{
    AnyElement, App, Div, ElementId, InteractiveElement as _, IntoElement, KeyDownEvent, ListState,
    ParentElement as _, Pixels, Role, SharedString, Stateful, StatefulInteractiveElement as _,
    Styled as _, TestSupportExt as _, UniformListScrollHandle, Window, base::ObservedElement,
    component::scroll::Scrollbar, div, list, px, uniform_list,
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

/// The scroll position a [`virtual_list_view`] named `id` keeps between
/// frames.
pub fn virtual_list_handle(
    id: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) -> UniformListScrollHandle {
    let id: SharedString = id.into();
    window
        .use_keyed_state(
            SharedString::from(format!("{id}-list-scroll")),
            cx,
            |_, _| UniformListScrollHandle::new(),
        )
        .read(cx)
        .clone()
}

/// A WinUI ListView with `SelectionMode="None"` over a long item source,
/// such as an event log. Like ListView's ItemsStackPanel it realizes only
/// the rows in view, so every row is `item_height` tall; `item` builds row
/// `index` (a [`virtual_list_item`]). The list is as tall as its rows up to
/// `max_height`, then scrolls inside a ScrollViewer with the Fluent bar
/// ([`crate::kit::layout::fluent_bar`]). The frame is `id` with the List
/// role, the scrolling list `{id}-area` and the bar `{id}-bar`; `handle`
/// comes from [`virtual_list_handle`] or the owner.
#[allow(
    clippy::too_many_arguments,
    reason = "a list's parts; a struct would add a render level"
)]
#[inline(never)]
pub fn virtual_list_view(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    count: usize,
    item_height: f32,
    max_height: f32,
    handle: &UniformListScrollHandle,
    item: impl Fn(usize, &mut App) -> AnyElement + 'static,
    cx: &App,
) -> AnyElement {
    let id: SharedString = id.into();
    let height = (count as f32 * item_height).min(max_height);
    div()
        .id(id.clone())
        .test_support()
        .role(Role::List)
        .aria_label(label)
        .relative()
        .w_full()
        .h(px(height))
        .child(
            uniform_list(
                SharedString::from(format!("{id}-area")),
                count,
                move |range, _, cx| range.map(|index| item(index, cx)).collect::<Vec<_>>(),
            )
            .track_scroll(handle)
            .size_full(),
        )
        .child(
            div()
                .absolute()
                .inset_0()
                .child(crate::kit::layout::fluent_bar(
                    Scrollbar::vertical(handle),
                    &id,
                    cx,
                )),
        )
        .into_any_element()
}

/// One row of a [`virtual_list_view`]: a full-width ListViewItem
/// (ListViewItem_themeresources.xaml: 4 px corners, 16 px start and end
/// padding, `SubtleFillColorSecondary` on hover) of the list's
/// `item_height`, content centred vertically. The caller adds the
/// content; text should truncate, since every row keeps one height.
pub fn virtual_list_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    height: f32,
    cx: &App,
) -> ObservedElement<Stateful<Div>> {
    let hover = theme::subtle_fill_secondary(cx);
    div()
        .id(id)
        .test_support()
        .role(Role::ListItem)
        .aria_label(label)
        .w_full()
        .h(px(height))
        .rounded(px(4.))
        .hover(move |s| s.bg(hover))
        .px(px(16.))
        .flex()
        .flex_col()
        .justify_center()
        .overflow_hidden()
}
