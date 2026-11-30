//! A virtualized view of display-ready log lines from one host or instance stream.
use std::ops::Range;

use crate::{
    i18n::t,
    kit::{
        feedback::{Status, copy_button_with, fluent_tooltip, status_colors},
        search::search_box,
        ui::{BtnStyle, action_button, fluent_switch, keyboard_focus},
    },
    theme,
};
use etd_contract::v1::{LogLine, LogSource};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, HighlightStyle, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, Role, ScrollStrategy, SharedString,
    StatefulInteractiveElement as _, Styled as _, StyledText, TestSupportExt as _,
    UniformListScrollHandle, Window,
    component::{
        ActiveTheme as _, Size,
        button::ButtonVariant,
        input::{InputEvent, InputState},
    },
    div, px, uniform_list,
};

const ROW_HEIGHT: f32 = 30.;
const VISIBLE_ROWS: usize = 12;

#[derive(Clone, Copy)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}
impl LogLevel {
    fn label(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
    fn color(self, cx: &App) -> gpui_kit::Hsla {
        match self {
            Self::Trace | Self::Debug => theme::text_secondary(cx),
            Self::Info => status_colors(Status::Informational, cx).0,
            Self::Warn => status_colors(Status::Caution, cx).0,
            Self::Error => status_colors(Status::Critical, cx).0,
        }
    }
}

enum Row {
    Generation(u64),
    Line(Option<LogLevel>, LogLine),
}

fn source_name(source: LogSource) -> &'static str {
    match source {
        LogSource::Host => t!("kit.log_host"),
        LogSource::CoreStdout => "stdout",
        LogSource::CoreStderr => "stderr",
        LogSource::Unspecified => t!("kit.unknown_source"),
    }
}

fn time(ms: i64) -> String {
    let sec = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", sec / 3600, sec / 60 % 60, sec % 60)
}

fn formatted_line(timestamp: &str, level: Option<LogLevel>, source: &str, message: &str) -> String {
    match level {
        Some(level) => format!("{timestamp} UTC  {}  {source}  {message}", level.label()),
        None => format!("{timestamp} UTC  {source}  {message}"),
    }
}

// ASCII case folding preserves UTF-8 byte offsets; other scripts match literally.
fn highlights(text: &str, folded_query: &str) -> Vec<Range<usize>> {
    if folded_query.is_empty() {
        return Vec::new();
    }
    text.to_ascii_lowercase()
        .match_indices(folded_query)
        .map(|(start, hit)| start..start + hit.len())
        .collect()
}

pub struct LogView {
    rows: Vec<Row>,
    search: Entity<InputState>,
    query: String,
    hits: Vec<usize>,
    current_hit: Option<usize>,
    follow: bool,
    scroll: UniformListScrollHandle,
}

impl LogView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder(t!("kit.search_logs")));
        cx.subscribe(&search, |this, input, event: &InputEvent, cx| {
            match event {
                InputEvent::Change => {
                    let query = input.read(cx).value().to_ascii_lowercase();
                    if query == this.query {
                        return;
                    }
                    this.query = query;
                    this.hits = this
                        .rows
                        .iter()
                        .enumerate()
                        .filter_map(|(i, row)| this.matches(row).then_some(i))
                        .collect();
                    this.current_hit = None;
                }
                InputEvent::PressEnter { .. } => this.next_match(),
                _ => return,
            }
            cx.notify();
        })
        .detach();
        Self {
            rows: Vec::new(),
            search,
            query: String::new(),
            hits: Vec::new(),
            current_hit: None,
            follow: true,
            scroll: UniformListScrollHandle::new(),
        }
    }

    fn matches(&self, row: &Row) -> bool {
        !self.query.is_empty()
            && matches!(row, Row::Line(_,line) if line.text.to_ascii_lowercase().contains(&self.query))
    }

    /// Append a chronological batch. A stream without generation information uses epoch zero.
    pub fn append(
        &mut self,
        lines: impl IntoIterator<Item = (LogLevel, LogLine)>,
        cx: &mut Context<Self>,
    ) {
        let previous_len = self.rows.len();
        for (level, line) in lines {
            self.push(Some(level), line);
        }
        if self.rows.len() != previous_len {
            self.follow_tail();
            cx.notify();
        }
    }

    /// Synchronize a rolling window of wire log lines, which carry no severity.
    /// Keep the controls and scroll handle when a filter changes or old lines expire.
    pub(crate) fn sync_lines<'a>(
        &mut self,
        lines: impl Iterator<Item = &'a LogLine> + Clone,
    ) -> bool {
        let mut remaining = lines.clone();
        let prefix_matches = self.rows.iter().all(|row| match row {
            Row::Generation(_) => true,
            Row::Line(None, old) => remaining.next() == Some(old),
            Row::Line(Some(_), _) => false,
        });
        if prefix_matches && remaining.clone().next().is_none() {
            return false;
        }
        if !prefix_matches {
            self.rows.clear();
            self.hits.clear();
            self.current_hit = None;
            remaining = lines;
        }
        for line in remaining {
            self.push(None, line.clone());
        }
        self.follow_tail();
        true
    }

    fn push(&mut self, level: Option<LogLevel>, line: LogLine) {
        let same_generation =
            matches!(self.rows.last(), Some(Row::Line(_, last)) if last.epoch == line.epoch);
        if line.epoch != 0 && !same_generation {
            self.rows.push(Row::Generation(line.epoch));
        }
        let row = Row::Line(level, line);
        if self.matches(&row) {
            self.hits.push(self.rows.len());
        }
        self.rows.push(row);
    }

    fn follow_tail(&self) {
        if self.follow && !self.rows.is_empty() {
            self.scroll.scroll_to_bottom();
        }
    }

    fn next_match(&mut self) {
        if self.hits.is_empty() {
            return;
        }
        let hit = self.current_hit.map_or(0, |i| (i + 1) % self.hits.len());
        self.current_hit = Some(hit);
        self.follow = false;
        self.scroll
            .scroll_to_item_strict(self.hits[hit], ScrollStrategy::Center);
    }

    fn copy_text(&self) -> Option<SharedString> {
        (!self.rows.is_empty()).then(|| {
            self.rows
                .iter()
                .map(|row| match row {
                    Row::Generation(epoch) => t!("kit.log_generation", epoch = epoch),
                    Row::Line(level, line) => formatted_line(
                        &time(line.at_unix_ms),
                        *level,
                        source_name(line.source()),
                        &line.text,
                    ),
                })
                .collect::<Vec<_>>()
                .join("\n")
                .into()
        })
    }

    fn row(&self, index: usize, cx: &App) -> AnyElement {
        let base = div()
            .id(("log-row", index))
            .test_support()
            .h(px(ROW_HEIGHT))
            .w_full()
            .px_3()
            .flex()
            .items_center()
            .gap_3()
            .overflow_hidden()
            .whitespace_nowrap();
        match &self.rows[index] {
            Row::Generation(epoch) => {
                let label = t!("kit.log_generation", epoch = epoch);
                base.role(Role::Heading)
                    .aria_label(label.clone())
                    .bg(theme::card_fill_secondary(cx))
                    .text_color(theme::text_secondary(cx))
                    .child(label)
                    .into_any_element()
            }
            Row::Line(level, line) => {
                let src = line.source();
                let timestamp = time(line.at_unix_ms);
                let source = source_name(src);
                let summary = formatted_line(&timestamp, *level, source, &line.text);
                let style = HighlightStyle {
                    background_color: Some(cx.theme().selection),
                    ..Default::default()
                };
                let text = StyledText::new(line.text.clone()).with_highlights(
                    highlights(&line.text, &self.query)
                        .into_iter()
                        .map(|r| (r, style)),
                );
                let mut row = base
                    .role(Role::ListItem)
                    .tooltip(fluent_tooltip(summary.clone()))
                    .aria_label(summary)
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_sm();
                if self.current_hit.is_some_and(|i| self.hits[i] == index) {
                    row = row.bg(theme::subtle_fill_secondary(cx));
                }
                let color = match src {
                    LogSource::Host => cx.theme().chart_3,
                    LogSource::CoreStdout => cx.theme().chart_2,
                    LogSource::CoreStderr => cx.theme().chart_4,
                    LogSource::Unspecified => theme::text_secondary(cx),
                };
                row.child(
                    div()
                        .flex_shrink_0()
                        .text_color(theme::text_secondary(cx))
                        .child(format!("{timestamp}Z")),
                )
                .children(level.map(|level| {
                    div()
                        .w(px(52.))
                        .flex_shrink_0()
                        .text_color(level.color(cx))
                        .child(level.label())
                }))
                .child(
                    div()
                        .w(px(72.))
                        .flex_shrink_0()
                        .text_color(color)
                        .child(source),
                )
                .child(text)
                .into_any_element()
            }
        }
    }
}

impl Render for LogView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity();
        let list = uniform_list("log-list", self.rows.len(), move |range, _, cx| {
            let view = view.read(cx);
            range.map(|i| view.row(i, cx)).collect()
        })
        .track_scroll(&self.scroll)
        .size_full();
        let owner = cx.weak_entity();
        let mut tools = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_3()
            .child(div().flex_1().min_w(px(180.)).child(search_box(
                "log-query",
                t!("kit.search_logs"),
                &self.search,
            )))
            .child(action_button(
                "log-next",
                t!("kit.next_match"),
                BtnStyle::new(ButtonVariant::Default, Size::Small).disabled(self.hits.is_empty()),
                cx.listener(|this, _, _, cx| {
                    this.next_match();
                    cx.notify();
                }),
            ))
            .child(fluent_switch(
                "log-follow",
                t!("kit.follow_tail"),
                self.follow,
                false,
                cx.listener(|this, follow, _, cx| {
                    this.follow = *follow;
                    if *follow && !this.rows.is_empty() {
                        this.scroll.scroll_to_bottom();
                    }
                    cx.notify();
                }),
            ))
            .child(copy_button_with(
                "log-copy",
                t!("kit.copy_log"),
                t!("kit.log_copied"),
                move |cx| owner.upgrade()?.read(cx).copy_text(),
            ));
        if !self.query.is_empty() {
            let count = t!("kit.matching_lines", count = self.hits.len());
            tools = tools.child(
                div()
                    .id("log-matches")
                    .test_support()
                    .role(Role::Status)
                    .aria_label(count.clone())
                    .text_sm()
                    .child(count),
            );
        }
        let scroll_keys = cx.listener(|this, event: &gpui_kit::KeyDownEvent, _, cx| {
            let Some(last) = this.rows.len().checked_sub(1) else {
                return;
            };
            let offset = this.scroll.0.borrow().base_handle.offset().y;
            let top = (-offset / px(ROW_HEIGHT)).floor() as usize;
            let index = match event.keystroke.key.as_str() {
                "home" => 0,
                "end" => last,
                "up" => top.saturating_sub(1),
                "down" => (top + 1).min(last),
                "pageup" => top.saturating_sub(VISIBLE_ROWS),
                "pagedown" => (top + VISIBLE_ROWS).min(last),
                _ => return,
            };
            this.follow = event.keystroke.key == "end";
            this.scroll
                .scroll_to_item_strict(index, ScrollStrategy::Top);
            cx.stop_propagation();
            cx.notify();
        });
        let fill = theme::card_fill(cx);
        let stroke = theme::card_stroke(cx);
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(tools)
            .child(keyboard_focus("log-viewport", move |focus| {
                div()
                    .id("log-viewport")
                    .test_support()
                    .role(Role::Log)
                    .aria_label(t!("kit.logs_utc"))
                    .track_focus(focus)
                    .on_key_down(scroll_keys)
                    .w_full()
                    .h(px(ROW_HEIGHT * VISIBLE_ROWS as f32))
                    .overflow_hidden()
                    .bg(fill)
                    .rounded(px(6.))
                    .border_1()
                    .border_color(stroke)
                    .child(list)
                    .into_any_element()
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_stay_on_utf8_boundaries() {
        let text = "路由 Peer 与 PEER";
        let found = highlights(text, "peer")
            .into_iter()
            .map(|r| &text[r])
            .collect::<Vec<_>>();
        assert_eq!(found, ["Peer", "PEER"]);
        assert_eq!(
            highlights(text, "路由").as_slice(),
            std::slice::from_ref(&(0..6))
        );
        assert!(highlights(text, "").is_empty());
    }
}
