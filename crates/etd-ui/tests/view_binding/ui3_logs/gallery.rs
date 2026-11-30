//! Offscreen captures of the product log pages from a single in-memory session.
use super::{PageWindow, connected_store, line, network};
use crate::harness::make_entry;
use etd_app::{
    StateStore,
    pro::telemetry::{LogBuffer, LogTarget},
    reducer::{Reduced, apply_event},
};
use etd_contract::{
    capability,
    v1::{Event, EventCursor, InstanceExited, LogSource, Notice, event::Payload},
};
use etd_ui::UiModel;
use gpui_kit::{
    AppContext as _, Bounds, HeadlessAppContext, WindowBounds, WindowOptions,
    component::{Theme, ThemeMode},
    platform::{current_headless_renderer, current_platform},
    px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const ROOM: &str = "weekend-lan";
const START: i64 = 1_782_552_000_000;

fn snapshot(target: &LogTarget) -> StateStore {
    let mut store = connected_store(&[capability::LOGS]);
    let room = make_entry(
        ROOM,
        "Weekend LAN",
        etd_contract::InstanceState::ReadyFull,
        etd_contract::v1::ManagementAccess::Available,
        false,
    );
    store.instances.insert(room.id.clone(), room);
    let mut lines = match target {
        LogTarget::Host => vec![
            line("", 0, LogSource::Host, "Starting background service"),
            line("", 0, LogSource::Host, "Checking managed network adapters"),
            line("", 0, LogSource::Host, "Self-check complete"),
            line("", 0, LogSource::Host, "Local client connected"),
        ],
        LogTarget::Instance(id) => vec![
            line(&id.0, 4, LogSource::CoreStdout, "Connected to the relay"),
            line(&id.0, 4, LogSource::CoreStderr, "Listener unavailable"),
            line(&id.0, 5, LogSource::Host, "Starting network"),
            line(
                &id.0,
                5,
                LogSource::CoreStdout,
                "Management connection ready",
            ),
        ],
    };
    for (i, line) in lines.iter_mut().enumerate() {
        line.at_unix_ms = START + i as i64 * 1000;
    }
    store.logs = Some(LogBuffer {
        target: target.clone(),
        lines: lines.into(),
        error: None,
    });
    for (i, payload) in [
        Payload::Notice(Notice {
            code: "selfcheck.complete".into(),
            message: "Managed adapters checked.".into(),
            ..Default::default()
        }),
        Payload::Notice(Notice {
            instance_id: ROOM.into(),
            code: "core.listener_failed".into(),
            message: "Listener unavailable.".into(),
            ..Default::default()
        }),
        Payload::InstanceExited(InstanceExited {
            instance_id: ROOM.into(),
            epoch: 4,
            exit: Some(etd_contract::v1::ExitInfo {
                code: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        }),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            apply_event(
                &mut store,
                Event {
                    cursor: Some(EventCursor {
                        stream_id: "gallery".into(),
                        seq: i as u64 + 1
                    }),
                    at_unix_ms: START + i as i64 * 1000,
                    payload: Some(payload),
                }
            ),
            Reduced::Changed
        );
    }
    store
}

fn exercise(output: Option<&Path>) {
    for (locale, width, height) in [("en", 960., 580.), ("zh-CN", 440., 660.)] {
        for (theme, mode) in [("light", ThemeMode::Light), ("dark", ThemeMode::Dark)] {
            let assets = Arc::new(etd_ui::assets::FluentAssets);
            let mut app = if output.is_some() {
                HeadlessAppContext::with_platform(
                    current_platform(true).text_system(),
                    assets,
                    current_headless_renderer,
                )
            } else {
                HeadlessAppContext::with_asset_source(Arc::new(gpui_kit::NoopTextSystem), assets)
            };
            let (window, page) = app.update(|cx| {
                gpui_kit::init(cx);
                etd_ui::theme::install_palette(cx);
                cx.set_reduce_motion(true);
                etd_ui::i18n::init(Some(locale));
                Theme::change(mode, None, cx);
                let target = network(ROOM);
                let model = cx.new(|_| {
                    let mut model = UiModel::new(false);
                    model.apply_store(snapshot(&target));
                    model
                });
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            Default::default(),
                            size(px(width), px(height)),
                        ))),
                        focus: false,
                        show: false,
                        ..Default::default()
                    },
                    cx,
                    |_, cx| cx.new(|_| PageWindow { model, target }),
                )
                .unwrap()
            });
            for name in ["network", "host", "events"] {
                if name == "host" {
                    app.update(|cx| {
                        page.update(cx, |p, cx| {
                            p.target = LogTarget::Host;
                            p.model.update(cx, |m, cx| {
                                m.apply_store(snapshot(&p.target));
                                cx.notify();
                            });
                            cx.notify();
                        })
                    });
                }
                app.run_until_parked();
                app.update_window(window, |_, w, cx| {
                    w.render_frame(cx);
                    if name == "events" {
                        w.click("logs-events", cx);
                        w.render_frame(cx);
                        assert!(w.find(("session-event", 2usize)).visible());
                        for index in [0usize, 1] {
                            let row = w.find(("session-event", index));
                            assert!(row.label().unwrap().contains(" ·  Weekend LAN\n"));
                        }
                    } else {
                        let last_row = if name == "host" { 3 } else { 5 };
                        assert!(w.find(("log-row", last_row as usize)).visible());
                        assert!(w.find("log-copy").visible());
                    }
                })
                .unwrap();
                if let Some(folder) = output {
                    app.capture_screenshot(window)
                        .unwrap()
                        .save(folder.join(format!("pro-logs-{name}-{locale}-{theme}.png")))
                        .unwrap();
                }
            }
        }
    }
}

#[test]
fn log_gallery_renders_all_pages_at_both_widths() {
    exercise(None);
}

#[test]
#[ignore = "requires the offscreen renderer and GALLERY_SCREENSHOT_DIR"]
fn capture_log_pages() {
    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    exercise(Some(&output));
}
