//! Offline, deterministic specimens for FL9 charts and logs.
use super::{Gallery, Page};
use crate::{
    i18n::t,
    kit::{
        chart::{NodeTraffic, ThroughputSample, throughput_chart, traffic_chart},
        log_view::{LogLevel, LogView},
        ui::{BtnStyle, action_button},
    },
};
use etd_contract::v1::{LogLine, LogSource};
use gpui_kit::{
    AnyElement, AppContext as _, Context, Entity, IntoElement, ParentElement as _, Styled as _,
    Window,
    component::{Size, button::ButtonVariant},
    div,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Specimen {
    Index,
    Throughput,
    Traffic,
    Logs,
}
impl Specimen {
    const PAGES: [(Self, &'static str); 3] = [
        (Self::Throughput, "data-throughput"),
        (Self::Traffic, "data-traffic"),
        (Self::Logs, "data-logs"),
    ];
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Index => t!("kit.charts_logs"),
            Self::Throughput => t!("kit.throughput"),
            Self::Traffic => t!("kit.node_traffic"),
            Self::Logs => t!("kit.log_view"),
        }
    }
}

pub(super) struct Demo {
    logs: Entity<LogView>,
    next: usize,
}

fn entry(index: usize) -> (LogLevel, LogLine) {
    let node = ["atlas", "cedar", "juniper"][index % 3];
    let (level, source, text) = match index % 5 {
        0 => (
            LogLevel::Info,
            LogSource::Host,
            t!("kit.sample_connected", node = node),
        ),
        1 => (
            LogLevel::Debug,
            LogSource::CoreStdout,
            t!("kit.sample_probe", node = node),
        ),
        2 => (
            LogLevel::Warn,
            LogSource::CoreStderr,
            t!("kit.sample_retry", node = node),
        ),
        3 => (
            LogLevel::Error,
            LogSource::CoreStderr,
            t!("kit.sample_timeout", node = node),
        ),
        _ => (
            LogLevel::Info,
            LogSource::CoreStdout,
            t!("kit.sample_route", node = node),
        ),
    };
    (
        level,
        LogLine {
            at_unix_ms: 50_400_000 + index as i64 * 1_000,
            instance_id: "gallery".into(),
            epoch: if index < 36 { 1 } else { 2 },
            source: source as i32,
            text,
        },
    )
}

impl Demo {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Gallery>) -> Self {
        let next = 42;
        Self {
            logs: cx.new(|cx| {
                let mut logs = LogView::new(window, cx);
                logs.append((0..next).map(entry), cx);
                logs
            }),
            next,
        }
    }
}

fn rates() -> Vec<ThroughputSample> {
    // Ten-second samples from 14:00 through 14:05.
    let received = [
        72, 78, 75, 83, 96, 120, 146, 138, 144, 112, 100, 92, 95, 110, 130, 142, 126, 100, 108,
        115, 121, 148, 167, 157, 146, 155, 161, 140, 128, 132, 138,
    ];
    let sent = [
        30, 34, 32, 39, 45, 52, 66, 62, 56, 58, 46, 51, 45, 41, 43, 55, 71, 69, 62, 51, 47, 52, 64,
        73, 78, 71, 62, 58, 57, 61, 65,
    ];
    received
        .into_iter()
        .zip(sent)
        .enumerate()
        .map(|(i, (rx, tx))| ThroughputSample {
            time: format!("14:{:02}:{:02}", i / 6, (i % 6) * 10).into(),
            received_kib_s: rx,
            sent_kib_s: tx,
        })
        .collect()
}

pub(super) fn page(view: &Gallery, page: Specimen, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    match page {
        Specimen::Index => Specimen::PAGES
            .into_iter()
            .map(|(p, id)| {
                action_button(
                    id,
                    p.title(),
                    BtnStyle::new(ButtonVariant::Link, Size::Medium),
                    cx.listener(move |this, _, w, c| {
                        this.kit.content_focus.focus(w, c);
                        this.page = Page::Data(p);
                        c.notify();
                    }),
                )
            })
            .collect(),
        Specimen::Throughput => vec![throughput_chart("throughput-chart", &rates(), cx)],
        Specimen::Traffic => {
            let data = [
                ("atlas", 84),
                ("cedar", 62),
                ("juniper", 41),
                ("maple", 30),
                ("pine", 19),
            ]
            .map(|(name, mib)| NodeTraffic {
                node: name.into(),
                mib,
            });
            vec![traffic_chart("traffic-chart", &data, cx)]
        }
        Specimen::Logs => vec![
            view.data.logs.clone().into_any_element(),
            div()
                .flex()
                .child(action_button(
                    "log-append",
                    t!("kit.append_sample"),
                    BtnStyle::new(ButtonVariant::Default, Size::Small),
                    cx.listener(|this, _, _, c| {
                        let next = this.data.next;
                        this.data
                            .logs
                            .update(c, |logs, cx| logs.append([entry(next)], cx));
                        this.data.next += 1;
                    }),
                ))
                .into_any_element(),
        ],
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(super) fn capture_screenshots(
    cx: &mut gpui_kit::HeadlessAppContext,
    handle: gpui_kit::AnyWindowHandle,
    theme: &str,
    output: &std::path::Path,
) {
    use gpui_kit::test::TestWindowExt as _;
    for (page, id) in Specimen::PAGES {
        cx.update_window(handle, |_, w, c| {
            w.click("gallery-nav-data", c);
            w.render_frame(c);
            w.click(id, c);
            w.render_frame(c);
            if page == Specimen::Logs {
                w.click("log-query", c);
                w.input("cedar", c);
            }
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, w, c| {
            w.render_frame(c);
            let id = match page {
                Specimen::Throughput => "throughput-chart",
                Specimen::Traffic => "traffic-chart",
                Specimen::Logs => "log-matches",
                Specimen::Index => unreachable!(),
            };
            assert!(w.find(id).visible());
        })
        .unwrap();
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("gallery-{id}-{theme}.png")))
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::tests::tab_to;
    use gpui_kit::{
        AnyWindowHandle, App, Bounds, TestAppContext, WindowBounds, WindowOptions, px, size,
        test::TestWindowExt as _,
    };
    fn open_gallery(cx: &mut TestAppContext) -> AnyWindowHandle {
        cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            cx.set_reduce_motion(true);
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds {
                        origin: Default::default(),
                        size: size(px(1200.), px(1000.)),
                    })),
                    ..Default::default()
                },
                cx,
                |w, c| c.new(|cx| Gallery::new(w, cx)),
            )
            .unwrap()
            .0
        })
    }
    fn open(id: &'static str, w: &mut Window, cx: &mut App) {
        w.click("gallery-nav-data", cx);
        w.render_frame(cx);
        tab_to(w, id, cx);
        w.press("enter", cx);
        w.render_frame(cx);
    }

    #[gpui_kit::test]
    fn log_search_follow_and_copy_work_with_virtual_rows(cx: &mut TestAppContext) {
        let window = open_gallery(cx);
        cx.update_window(window, |_, w, c| {
            w.render_frame(c);
            open("data-logs", w, c);
            assert!(w.find(("log-row", 43usize)).visible());
            assert!(w.try_find(("log-row", 2usize)).is_none());
            tab_to(w, "log-query", c);
            w.input("CEDAR", c);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, w, c| {
            w.render_frame(c);
            assert_eq!(
                w.find("log-matches").label(),
                Some(t!("kit.matching_lines", count = 14).as_str())
            );
            w.press("enter", c);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, w, c| {
            w.render_frame(c);
            assert_eq!(w.find("log-follow").checked(), Some(false));
            assert!(w.find(("log-row", 2usize)).visible());
            assert!(w.try_find(("log-row", 43usize)).is_none());
            w.click("log-append", c);
            w.render_frame(c);
            assert!(w.try_find(("log-row", 44usize)).is_none());
            tab_to(w, "log-follow", c);
            w.press("space", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 44usize)).visible());
            w.click("log-append", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 45usize)).visible());
            tab_to(w, "log-viewport", c);
            w.press("home", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 0usize)).visible());
            assert_eq!(w.find("log-follow").checked(), Some(false));
            w.press("pagedown", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 13usize)).visible());
            assert!(w.try_find(("log-row", 2usize)).is_none());
            w.press("pageup", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 1usize)).visible());
            w.press("end", c);
            w.render_frame(c);
            assert!(w.find(("log-row", 45usize)).visible());
            assert_eq!(w.find("log-follow").checked(), Some(true));
            w.click("log-copy", c);
            let text = c
                .read_from_clipboard()
                .and_then(|item| item.text())
                .unwrap();
            assert_eq!(text.lines().count(), 46);
            assert!(text.contains(&t!("kit.log_generation", epoch = 2)));
            assert!(text.contains("14:00:43 UTC"));
        })
        .unwrap();
    }
    #[gpui_kit::test]
    fn charts_and_logs_are_reachable_with_expanded_labels(cx: &mut TestAppContext) {
        let window = open_gallery(cx);
        cx.update_window(window, |_, w, c| {
            w.render_frame(c);
            w.click("gallery-pseudo", c);
            for (page, id) in Specimen::PAGES {
                w.click("gallery-nav-data", c);
                w.render_frame(c);
                let label = page.title();
                let node = w.find(id);
                assert!(label.starts_with('['));
                assert_eq!(node.label(), Some(label));
                let run = w.text_style().to_run(label.len());
                let width = w
                    .text_system()
                    .shape_line(label.into(), px(14.), &[run], None)
                    .width;
                assert!(width + px(22.) <= node.bounds().size.width + px(1.));
                tab_to(w, id, c);
                w.press("enter", c);
                w.render_frame(c);
                let id = match page {
                    Specimen::Throughput => "throughput-chart",
                    Specimen::Traffic => "traffic-chart",
                    Specimen::Logs => "log-viewport",
                    Specimen::Index => unreachable!(),
                };
                assert!(w.find(id).visible());
                assert!(w.find(id).label().unwrap().starts_with('['));
            }
            w.click("gallery-pseudo", c);
        })
        .unwrap();
    }
}
