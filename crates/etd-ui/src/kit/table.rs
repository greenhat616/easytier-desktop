//! Sortable columns and virtualized, variable-height row details, and a
//! short table whose cells are elements.
use crate::{
    kit::{
        layout::scroll_viewer_horizontal,
        theme_transition::{self, DELETE_FADE, Move},
        ui::keyboard_focus,
    },
    theme,
};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement, KeyDownEvent, ListAlignment,
    ListState, ParentElement as _, Pixels, Render, RenderOnce, Role, ScrollHandle, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window, div, list, px,
};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

pub(crate) fn table_header(
    id: impl Into<gpui_kit::ElementId>,
    cx: &gpui_kit::App,
) -> gpui_kit::Stateful<gpui_kit::Div> {
    div()
        .id(id)
        .role(Role::Row)
        .text_color(theme::text_secondary(cx))
        .border_b_1()
        .border_color(theme::card_stroke(cx))
        .flex()
        .flex_row()
}

const CELL_PADDING: Pixels = px(8.);
const SORT_GLYPH: Pixels = px(12.);
const SORT_GAP: Pixels = px(4.);

/// Include both cell insets and leave room for layout rounding.
pub(crate) fn padded_text_width(text: &SharedString, window: &Window) -> Pixels {
    let style = window.text_style();
    let run = style.to_run(text.len());
    let size = style.font_size.to_pixels(window.rem_size());
    let line = window
        .text_system()
        .shape_line(text.clone(), size, &[run], None);
    line.width.ceil() + CELL_PADDING * 2. + px(1.)
}

#[derive(PartialEq)]
pub struct Column {
    pub label: SharedString,
    pub width: Pixels,
}

#[derive(PartialEq)]
pub struct Row {
    pub cells: Vec<SharedString>,
    pub details: Option<SharedString>,
}

/// Optional metadata for a live table with responsive columns and changing peers.
/// Stable column names keep sorting attached to the same field across resizes.
#[derive(PartialEq)]
pub(crate) struct Presentation {
    pub columns: Vec<&'static str>,
    pub rows: Vec<RowStyle>,
    pub movement: Move,
}

#[derive(PartialEq)]
pub(crate) struct RowStyle {
    pub accent: bool,
    pub leaving: Option<Instant>,
    pub numeric: Vec<Option<u64>>,
}

pub struct DataTable {
    id: &'static str,
    columns: Vec<Column>,
    rows: Vec<Row>,
    row_ids: Vec<SharedString>,
    added_at: HashMap<SharedString, Instant>,
    presentation: Option<Presentation>,
    order: Vec<usize>,
    sort: Option<(usize, bool)>,
    selected: Option<usize>,
    expanded: Option<usize>,
    hovered: Option<usize>,
    list: ListState,
    /// The horizontal ScrollViewer around the header and body.
    columns_scroll: ScrollHandle,
    height: Pixels,
}

impl DataTable {
    pub fn new(id: &'static str, columns: Vec<Column>, rows: Vec<Row>, height: Pixels) -> Self {
        Self {
            id,
            columns,
            order: (0..rows.len()).collect(),
            sort: None,
            selected: (!rows.is_empty()).then_some(0),
            expanded: None,
            hovered: None,
            list: ListState::new(rows.len(), ListAlignment::Top, px(40.)),
            columns_scroll: ScrollHandle::new(),
            rows,
            row_ids: vec![],
            added_at: HashMap::new(),
            presentation: None,
            height,
        }
    }

    // Track insertion in the data set, independently of row virtualization.
    // The first snapshot and reduced-motion updates carry no arrival times.
    fn update_arrivals(&mut self, ids: &[SharedString], now: Instant, reduced: bool) {
        if self.presentation.is_none() || reduced {
            self.added_at.clear();
            return;
        }
        if ids == self.row_ids {
            return;
        }
        let previous: HashSet<_> = self.row_ids.iter().collect();
        self.added_at = ids
            .iter()
            .filter_map(|id| {
                let added_at = self
                    .added_at
                    .get(id)
                    .copied()
                    .or_else(|| (!previous.contains(id)).then_some(now))?;
                Some((id.clone(), added_at))
            })
            .collect();
    }

    fn sort_column(&mut self, col: usize) {
        let descending = self.sort == Some((col, false));
        self.sort = Some((col, descending));
        self.apply_sort();
        self.list.remeasure();
        if let Some(pos) = self.order.iter().position(|ix| Some(*ix) == self.selected) {
            self.list.scroll_to_reveal_item(pos);
        }
    }

    fn apply_sort(&mut self) {
        let Some((col, descending)) = self.sort else {
            return;
        };
        self.order.sort_by(|&left, &right| {
            let number = |row: usize| {
                self.presentation
                    .as_ref()?
                    .rows
                    .get(row)?
                    .numeric
                    .get(col)?
                    .as_ref()
                    .copied()
            };
            let cmp = match (number(left), number(right)) {
                (Some(a), Some(b)) => a.cmp(&b),
                _ => self.rows[left]
                    .cells
                    .get(col)
                    .cmp(&self.rows[right].cells.get(col)),
            };
            if descending { cmp.reverse() } else { cmp }
        });
    }

    // A click may belong to a frame rendered before the latest host poll.
    fn current_row(&self, index: usize, key: Option<&SharedString>) -> Option<usize> {
        match key {
            Some(key) if self.row_ids.get(index) != Some(key) => {
                self.row_ids.iter().position(|current| current == key)
            }
            _ => (index < self.rows.len()).then_some(index),
        }
    }

    fn toggle(&mut self, row: usize) {
        if self.rows[row].details.is_some() {
            self.expanded = (self.expanded != Some(row)).then_some(row);
            self.list.remeasure();
        }
        self.selected = Some(row);
    }

    fn key_down(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(pos) = self.order.iter().position(|ix| Some(*ix) == self.selected) else {
            return;
        };
        let last = self.order.len() - 1;
        let next = match ev.keystroke.key.as_str() {
            "up" => pos.saturating_sub(1),
            "down" => (pos + 1).min(last),
            "home" => 0,
            "end" => last,
            "enter" | "space" => {
                self.toggle(self.order[pos]);
                pos
            }
            _ => return,
        };
        self.selected = Some(self.order[next]);
        self.list.scroll_to_reveal_item(next);
        cx.stop_propagation();
        cx.notify();
    }

    fn row(
        &self,
        row: usize,
        widths: &[Pixels],
        focus: &gpui_kit::FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let data = &self.rows[row];
        let expanded = self.expanded == Some(row);
        let selected = self.selected == Some(row);
        let style = self.presentation.as_ref().and_then(|p| p.rows.get(row));
        let key = self.row_ids.get(row).cloned();
        let mut cells = div().flex().flex_row().items_center();
        for (ix, width) in widths.iter().copied().enumerate() {
            let mut cell = div()
                .w(width)
                .flex_shrink_0()
                .px(CELL_PADDING)
                .py_2()
                .flex()
                .flex_row()
                .gap_2()
                .items_center();
            if ix == 0 && data.details.is_some() {
                cell = cell.child(super::navigation::glyph(
                    if expanded {
                        "fluent/chevron-down.svg"
                    } else {
                        "fluent/chevron-right.svg"
                    },
                    12.,
                    theme::text_secondary(cx),
                ));
            }
            let cell_id = self
                .presentation
                .as_ref()
                .and_then(|p| p.columns.get(ix))
                .zip(key.as_ref())
                .map(|(column, key)| gpui_kit::ElementId::from(format!("{key}-{column}")))
                .unwrap_or_else(|| ("cell", ix).into());
            let value = data.cells.get(ix).cloned().unwrap_or_default();
            cells = cells.child(
                cell.id(cell_id)
                    .test_support()
                    .role(Role::Cell)
                    .aria_label(value.clone())
                    .child(div().min_w_0().truncate().child(value)),
            );
        }
        let handle = focus.clone();
        let fill = if style.is_some_and(|r| r.accent) {
            use gpui_kit::component::ActiveTheme as _;
            cx.theme().primary.opacity(if self.hovered == Some(row) {
                0.18
            } else {
                0.10
            })
        } else if selected || self.hovered == Some(row) {
            theme::subtle_fill_secondary(cx)
        } else {
            gpui_kit::transparent_black()
        };
        let fill = super::implicit::background(
            (
                key.clone()
                    .map(gpui_kit::ElementId::from)
                    .unwrap_or_else(|| (self.id, row).into()),
                "fill",
            ),
            fill,
            window,
            cx,
        );
        let id = self
            .row_ids
            .get(row)
            .cloned()
            .map(gpui_kit::ElementId::from)
            .unwrap_or_else(|| (self.id, row).into());
        let click_key = key.clone();
        let hover_key = key.clone();
        let mut item = div()
            .id(id)
            .test_support()
            .role(Role::Row)
            .aria_selected(selected)
            .bg(fill)
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                let Some(row) = this.current_row(row, hover_key.as_ref()) else {
                    return;
                };
                if *hovered {
                    this.hovered = Some(row);
                } else if this.hovered == Some(row) {
                    this.hovered = None;
                }
                cx.notify();
            }))
            .border_b_1()
            .border_color(theme::card_stroke(cx))
            .on_click(cx.listener(move |this, _, window, cx| {
                let Some(row) = this.current_row(row, click_key.as_ref()) else {
                    return;
                };
                handle.focus(window, cx);
                this.toggle(row);
                cx.notify();
            }))
            .child(cells);
        if !self.row_ids.is_empty() {
            item = item.aria_label(
                data.cells
                    .iter()
                    .map(|s| s.as_ref())
                    .collect::<Vec<&str>>()
                    .join(" · "),
            );
        }
        if data.details.is_some() {
            item = item.aria_expanded(expanded);
        }
        if let (Some(key), Some(presentation), Some(style)) = (key, &self.presentation, style) {
            if let Some(details) = data.details.clone() {
                let details_id = SharedString::from(format!("{key}-details"));
                let body = div()
                    .id(details_id.clone())
                    .test_support()
                    .px_4()
                    .pb_2()
                    .text_sm()
                    .child(details);
                item = item.child(super::motion::expander_content(
                    details_id,
                    expanded,
                    body.into_any_element(),
                ));
            }
            let item = item.into_any_element();
            if cx.reduce_motion() {
                return item;
            }
            let (item, added_at) = if let Some(left) = style.leaving {
                window.request_animation_frame();
                let age = cx
                    .background_executor()
                    .now()
                    .saturating_duration_since(left);
                let fading = div()
                    .opacity(theme_transition::leaving_opacity(age, DELETE_FADE).unwrap_or(0.))
                    .child(item);
                (fading.into_any_element(), None)
            } else {
                (item, self.added_at.get(&key).copied())
            };
            return theme_transition::reposition_row(key, presentation.movement, item, added_at);
        }
        if expanded {
            item = item.child(div().px_4().pb_2().text_sm().children(data.details.clone()));
        }
        item.into_any_element()
    }
}

/// A column of an [`element_table`]: a fixed `width`, or `None` to share
/// what the fixed columns leave.
pub(crate) struct ElementColumn {
    pub label: SharedString,
    pub width: Option<Pixels>,
}

/// A table whose cells are elements, such as a pick-one decision, for a
/// short list that needs no virtualization, sorting or row selection. It
/// draws like [`DataTable`] (the WinUI Community Toolkit DataGrid look:
/// a `TextFillColorSecondary` header row, 8 px cell insets and
/// `CardStrokeColorDefault` separators under each row) and sits in a
/// horizontal ScrollViewer once its column is narrower than `min_width`.
/// The frame is `id` with the Table role; `rows` are [`element_table_row`]s,
/// which the caller may wrap (to fade one out, say). Controls in the cells
/// keep their own Tab stops in reading order.
#[inline(never)]
pub(crate) fn element_table(
    id: &str,
    label: impl Into<SharedString>,
    columns: &[ElementColumn],
    min_width: Pixels,
    rows: Vec<AnyElement>,
    handle: &ScrollHandle,
    cx: &App,
) -> AnyElement {
    let mut header = table_header(SharedString::from(format!("{id}-header")), cx).min_w(min_width);
    for (ix, column) in columns.iter().enumerate() {
        header = header.child(
            element_cell(
                SharedString::from(format!("{id}-column-{ix}")),
                Role::ColumnHeader,
                column.width,
                column.label.clone().into_any_element(),
            )
            .whitespace_nowrap(),
        );
    }
    scroll_viewer_horizontal(
        id.to_owned(),
        handle,
        div().child(header).children(rows),
        cx,
    )
    .role(Role::Table)
    .aria_label(label)
    .into_any_element()
}

/// One row of an [`element_table`], `cells` in `columns` order.
#[inline(never)]
pub(crate) fn element_table_row(
    id: impl Into<gpui_kit::ElementId>,
    label: impl Into<SharedString>,
    columns: &[ElementColumn],
    min_width: Pixels,
    cells: Vec<AnyElement>,
    cx: &App,
) -> gpui_kit::base::ObservedElement<gpui_kit::Stateful<gpui_kit::Div>> {
    div()
        .id(id)
        .test_support()
        .role(Role::Row)
        .aria_label(label)
        .min_w(min_width)
        .flex()
        .flex_row()
        .border_b_1()
        .border_color(theme::card_stroke(cx))
        .children(
            columns
                .iter()
                .zip(cells)
                .enumerate()
                .map(|(ix, (column, cell))| {
                    element_cell(("cell", ix), Role::Cell, column.width, cell)
                }),
        )
}

fn element_cell(
    id: impl Into<gpui_kit::ElementId>,
    role: Role,
    width: Option<Pixels>,
    content: AnyElement,
) -> gpui_kit::Stateful<gpui_kit::Div> {
    let cell = div()
        .id(id)
        .role(role)
        .px(CELL_PADDING)
        .py_2()
        .min_w_0()
        .child(content);
    match width {
        Some(width) => cell.w(width).flex_shrink_0(),
        None => cell.flex_1(),
    }
}

/// A polled table retains its sorting and selected row across data updates.
/// Each scope identifies a distinct data set, such as a network's routes.
#[derive(IntoElement)]
pub(crate) struct LiveTable {
    pub id: &'static str,
    pub scope: SharedString,
    pub columns: Vec<Column>,
    pub rows: Vec<(SharedString, Row)>,
    pub height: Pixels,
    pub presentation: Presentation,
}

impl RenderOnce for LiveTable {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let presentation = Some(self.presentation);
        let table = window.use_keyed_state(format!("{}-{}", self.id, self.scope), cx, |_, _| {
            DataTable::new(self.id, vec![], vec![], self.height)
        });
        let (ids, rows): (Vec<_>, Vec<_>) = self.rows.into_iter().unzip();
        let old = table.read(cx);
        let reduced = cx.reduce_motion();
        if (reduced && !old.added_at.is_empty())
            || old.rows != rows
            || old.row_ids != ids
            || old.columns != self.columns
            || old.presentation != presentation
            || old.height != self.height
        {
            table.update(cx, |t, cx| {
                let remap = |current: Option<usize>| {
                    current
                        .and_then(|i| t.row_ids.get(i))
                        .and_then(|id| ids.iter().position(|next| next == id))
                };
                let selected = remap(t.selected);
                let expanded = remap(t.expanded);
                let hovered = remap(t.hovered);
                t.selected = selected.or((!rows.is_empty()).then_some(0));
                t.expanded = expanded;
                t.hovered = hovered;
                if let (Some(old), Some(next)) = (&t.presentation, &presentation) {
                    t.sort = t.sort.and_then(|(index, descending)| {
                        let key = old.columns.get(index)?;
                        next.columns
                            .iter()
                            .position(|c| c == key)
                            .map(|col| (col, descending))
                    });
                }
                t.update_arrivals(&ids, cx.background_executor().now(), reduced);
                t.presentation = presentation;
                if t.rows.len() != rows.len() {
                    t.list.reset(rows.len());
                } else {
                    t.list.remeasure();
                }
                t.height = self.height;
                t.columns = self.columns;
                t.order = (0..rows.len()).collect();
                t.rows = rows;
                t.row_ids = ids;
                t.apply_sort();
                cx.notify();
            });
        }
        table
    }
}

impl Render for DataTable {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let id = self.id;
        let mut header = table_header((gpui_kit::ElementId::from(id), "header"), cx);
        // Size the header and virtualized body from one set of widths. The
        // sorted header reserves the glyph even before the first click.
        let widths = self
            .columns
            .iter()
            .map(|col| {
                col.width
                    .max(padded_text_width(&col.label, window) + SORT_GLYPH + SORT_GAP)
            })
            .collect::<Vec<_>>();
        let total_width = widths
            .iter()
            .copied()
            .fold(px(0.), |sum, width| sum + width);
        for (ix, (col, &width)) in self.columns.iter().zip(&widths).enumerate() {
            let key = self
                .presentation
                .as_ref()
                .and_then(|p| p.columns.get(ix))
                .map(|slug| SharedString::from(format!("{id}-header-{slug}")))
                .unwrap_or_else(|| SharedString::from(format!("{id}-column-{ix}")));
            let mut button = div()
                .id(key.clone())
                .test_support()
                .role(Role::ColumnHeader)
                .aria_label(col.label.clone())
                .flex()
                .flex_row()
                .items_center()
                .gap(SORT_GAP)
                .px(CELL_PADDING)
                .py_2()
                .w(width)
                .flex_shrink_0()
                .whitespace_nowrap()
                .child(col.label.clone())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.sort_column(ix);
                    cx.notify();
                }));
            if let Some((sort_col, descending)) = self.sort
                && sort_col == ix
            {
                button = button.child(super::navigation::glyph(
                    if descending {
                        "fluent/chevron-down.svg"
                    } else {
                        "fluent/chevron-up.svg"
                    },
                    12.,
                    theme::text_secondary(cx),
                ));
            }
            header = header.child(keyboard_focus(key, move |f| {
                button.track_focus(f).into_any_element()
            }));
        }
        let view = cx.entity();
        let state = self.list.clone();
        let height = self.height;
        let key_down = cx.listener(Self::key_down);
        let body = keyboard_focus(id, move |focus| {
            let handle = focus.clone();
            div()
                .id(id)
                .test_support()
                .min_w(total_width)
                .track_focus(focus)
                .on_key_down(key_down)
                .child(
                    list(state, move |pos, window, cx| {
                        view.update(cx, |this, cx| {
                            this.row(this.order[pos], &widths, &handle, window, cx)
                        })
                    })
                    .w_full()
                    .h(height),
                )
                .into_any_element()
        });
        scroll_viewer_horizontal(
            format!("{id}-scroll"),
            &self.columns_scroll,
            div().child(header.min_w(total_width)).child(body),
            cx,
        )
        .role(Role::Table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn arrivals_follow_inserted_ids_across_polls_and_reordering() {
        let mut table = DataTable::new("table", vec![], vec![], px(100.));
        let first = Instant::now();
        let later = first + Duration::from_secs(1);
        let mut snapshot = |ids: &[&'static str], at, reduced| {
            let ids: Vec<SharedString> = ids.iter().copied().map(Into::into).collect();
            table.update_arrivals(&ids, at, reduced);
            table.presentation.get_or_insert_with(|| Presentation {
                columns: vec![],
                rows: vec![],
                movement: Move::make_room(),
            });
            table.row_ids = ids;
            table.added_at.clone()
        };
        assert!(snapshot(&["a", "b"], first, false).is_empty());
        assert!(snapshot(&["b", "a"], first, false).is_empty());
        let inserted = HashMap::from([(SharedString::from("c"), first)]);
        assert_eq!(snapshot(&["c", "b", "a"], first, false), inserted);
        assert_eq!(snapshot(&["b", "a", "c"], later, false), inserted);
        assert!(snapshot(&["b"], later, false).is_empty());
        assert_eq!(
            snapshot(&["b", "c"], later, false).get(&SharedString::from("c")),
            Some(&later)
        );
        assert!(snapshot(&["b", "c", "d"], later, true).is_empty());
        assert!(snapshot(&["b", "c", "d"], later, false).is_empty());
        assert!(snapshot(&[], later, false).is_empty());
        assert_eq!(
            snapshot(&["a"], later, false).get(&SharedString::from("a")),
            Some(&later)
        );
    }
}
