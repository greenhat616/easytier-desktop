//! Sortable columns and virtualized, variable-height row details.
use crate::{kit::ui::keyboard_focus, theme};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, KeyDownEvent, ListAlignment,
    ListState, ParentElement as _, Pixels, Render, Role, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window, div, list, px,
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

pub struct Column {
    pub label: SharedString,
    pub width: Pixels,
}

pub struct Row {
    pub cells: Vec<SharedString>,
    pub details: Option<SharedString>,
}

pub struct DataTable {
    id: &'static str,
    columns: Vec<Column>,
    rows: Vec<Row>,
    order: Vec<usize>,
    sort: Option<(usize, bool)>,
    selected: Option<usize>,
    expanded: Option<usize>,
    hovered: Option<usize>,
    list: ListState,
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
            rows,
            height,
        }
    }

    fn sort_column(&mut self, col: usize) {
        let descending = self.sort == Some((col, false));
        self.order.sort_by(|&left, &right| {
            let cmp = self.rows[left]
                .cells
                .get(col)
                .cmp(&self.rows[right].cells.get(col));
            if descending { cmp.reverse() } else { cmp }
        });
        self.sort = Some((col, descending));
        self.list.remeasure();
        if let Some(pos) = self.order.iter().position(|ix| Some(*ix) == self.selected) {
            self.list.scroll_to_reveal_item(pos);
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
        focus: &gpui_kit::FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let data = &self.rows[row];
        let expanded = self.expanded == Some(row);
        let selected = self.selected == Some(row);
        let mut cells = div().flex().flex_row().items_center();
        for (ix, col) in self.columns.iter().enumerate() {
            let mut cell = div()
                .w(col.width)
                .flex_shrink_0()
                .px_2()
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
            cells = cells.child(
                cell.id(("cell", ix))
                    .role(Role::Cell)
                    .children(data.cells.get(ix).cloned()),
            );
        }
        let handle = focus.clone();
        let fill = if selected || self.hovered == Some(row) {
            theme::subtle_fill_secondary(cx)
        } else {
            gpui_kit::transparent_black()
        };
        let fill = super::implicit::background(
            (gpui_kit::ElementId::from((self.id, row)), "fill"),
            fill,
            window,
            cx,
        );
        let mut item = div()
            .id((self.id, row))
            .test_support()
            .role(Role::Row)
            .aria_selected(selected)
            .bg(fill)
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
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
                handle.focus(window, cx);
                this.toggle(row);
                cx.notify();
            }))
            .child(cells);
        if data.details.is_some() {
            item = item.aria_expanded(expanded);
        }
        if expanded {
            item = item.child(div().px_4().pb_2().text_sm().children(data.details.clone()));
        }
        item.into_any_element()
    }
}

impl Render for DataTable {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let id = self.id;
        let mut header = table_header((gpui_kit::ElementId::from(id), "header"), cx);
        for (ix, col) in self.columns.iter().enumerate() {
            let key = SharedString::from(format!("{id}-column-{ix}"));
            let mut button = div()
                .id(key.clone())
                .test_support()
                .role(Role::ColumnHeader)
                .aria_label(col.label.clone())
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_2()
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
            header = header.child(
                div()
                    .w(col.width)
                    .flex_shrink_0()
                    .child(keyboard_focus(key, move |f| {
                        button.track_focus(f).into_any_element()
                    })),
            );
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
                .track_focus(focus)
                .on_key_down(key_down)
                .child(
                    list(state, move |pos, window, cx| {
                        view.update(cx, |this, cx| {
                            this.row(this.order[pos], &handle, window, cx)
                        })
                    })
                    .w_full()
                    .h(height),
                )
                .into_any_element()
        });
        let width = self.columns.iter().fold(px(0.), |sum, col| sum + col.width);
        div()
            .id((gpui_kit::ElementId::from(id), "scroll"))
            .role(Role::Table)
            .overflow_x_scroll()
            .w_full()
            .child(div().min_w(width).child(header).child(body))
    }
}
