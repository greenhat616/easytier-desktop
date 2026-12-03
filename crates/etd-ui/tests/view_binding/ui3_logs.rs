//! The professional log pages with an in-memory store and GPUI's test clipboard.
#[path = "ui3_logs/gallery.rs"]
mod gallery;

use super::harness::connected_store;
use etd_app::{
    StateStore,
    pro::telemetry::{LOG_LIMIT, LogBuffer, LogTarget},
    reducer::{Reduced, apply_event},
};
use etd_contract::{
    InstanceId,
    v1::{Event, EventCursor, InstanceExited, LogLine, LogSource, Notice, event::Payload},
};
use etd_ui::{UiModel, pages::LogPage};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, Bounds, Context, Entity, IntoElement,
    ParentElement as _, Render, Styled as _, TestAppContext, Window, WindowBounds, WindowOptions,
    component::ActiveTheme as _, div, px, size, test::TestWindowExt as _,
};

struct PageWindow {
    model: Entity<UiModel>,
    target: LogTarget,
}

impl Render for PageWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .p_4()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(LogPage::new(self.model.clone(), self.target.clone()))
    }
}

fn open(
    cx: &mut TestAppContext,
    store: StateStore,
    target: LogTarget,
) -> (AnyWindowHandle, Entity<PageWindow>) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        etd_ui::theme::install_palette(cx);
        cx.set_reduce_motion(true);
        let model = cx.new(|_| {
            let mut model = UiModel::new(false);
            model.apply_store(store);
            model
        });
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds {
                    origin: Default::default(),
                    size: size(px(1000.), px(800.)),
                })),
                ..Default::default()
            },
            cx,
            |_, cx| cx.new(|_| PageWindow { model, target }),
        )
        .unwrap()
    })
}

fn network(id: &str) -> LogTarget {
    LogTarget::Instance(InstanceId(id.into()))
}

fn line(id: &str, epoch: u64, source: LogSource, text: &str) -> LogLine {
    LogLine {
        instance_id: id.into(),
        epoch,
        source: source as i32,
        text: text.into(),
        ..Default::default()
    }
}

fn copy(w: &mut Window, cx: &mut App) -> String {
    w.render_frame(cx);
    w.click("log-copy", cx);
    cx.read_from_clipboard()
        .and_then(|clip| clip.text())
        .unwrap()
}

#[gpui_kit::test]
fn filter_copy_and_target_switch_use_only_the_visible_snapshot(cx: &mut TestAppContext) {
    let mut store = connected_store(&[]);
    store.logs = Some(LogBuffer {
        target: network("a"),
        lines: [
            line("a", 5, LogSource::CoreStdout, "route ready"),
            line("a", 6, LogSource::CoreStderr, "retry transport"),
        ]
        .into(),
        error: None,
    });
    let (window, page) = open(cx, store, network("a"));
    cx.update_window(window, |_, w, cx| {
        let text = copy(w, cx);
        assert!(text.contains("Run 5") && text.contains("Run 6"));
        assert!(text.contains("stdout  route ready") && text.contains("stderr  retry transport"));
        assert!(!text.contains("INFO") && !text.contains("ERROR"));
        w.click("logs-source", cx);
        w.click("logs-source-item-3", cx);
        let text = copy(w, cx);
        assert!(text.contains("retry transport"));
        assert!(!text.contains("route ready") && !text.contains("Run 5"));
        page.update(cx, |p, cx| {
            p.target = LogTarget::Host;
            cx.notify();
        });
        w.render_frame(cx);
        assert!(w.try_find(("log-row", 0usize)).is_none());
        page.read(cx).model.clone().update(cx, |m, cx| {
            m.store.logs = Some(LogBuffer {
                target: LogTarget::Host,
                lines: [line("", 0, LogSource::Host, "host ready")].into(),
                error: None,
            });
            cx.notify();
        });
        let text = copy(w, cx);
        assert!(text.contains("host ready"));
        assert!(!text.contains("Run ") && !text.contains("transport"));
    })
    .unwrap();
}

#[gpui_kit::test]
fn kernel_source_explains_empty_logs_for_saved_managed_credentials(cx: &mut TestAppContext) {
    use etd_contract::v1::{InstanceState, ManagedCredentials, ManagementAccess};

    let mut store = connected_store(&[etd_contract::capability::LOGS]);
    let mut entry = super::harness::make_entry(
        "a",
        "Workshop",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    entry
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .managed_credentials = Some(ManagedCredentials {
        values: vec![Default::default()],
    });
    store.instances.insert(entry.id.clone(), entry);
    store.logs = Some(LogBuffer {
        target: network("a"),
        lines: [line("a", 1, LogSource::Host, "network ready")].into(),
        error: None,
    });
    let (window, page) = open(cx, store, network("a"));
    cx.update_window(window, |_, w, cx| {
        for (locale, expected) in [
            (
                "en",
                "This network carries keys, so only background service events are shown, not raw kernel output",
            ),
            (
                "zh-CN",
                "这个网络含密钥，只显示后台服务事件，不显示内核原始输出",
            ),
        ] {
            etd_ui::i18n::init(Some(locale));
            for item in ["logs-source-item-2", "logs-source-item-3"] {
                w.render_frame(cx);
                w.click("logs-source", cx);
                w.click(item, cx);
                w.render_frame(cx);
                assert_eq!(w.find("logs-empty").label(), Some(expected));
                assert!(w.try_find("logs-key-network").is_none());
            }
            w.click("logs-source", cx);
            w.click("logs-source-item-1", cx);
            assert!(copy(w, cx).contains("network ready"));
            assert!(w.try_find("logs-empty").is_none());
        }
        etd_ui::i18n::init(Some("en"));
        page.read(cx).model.clone().update(cx, |m, cx| {
            m.store.instances.clear();
            cx.notify();
        });
        w.click("logs-source", cx);
        w.click("logs-source-item-2", cx);
        w.render_frame(cx);
        assert_eq!(
            w.find("logs-empty").label(),
            Some("No lines from this source.")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn rolling_buffer_replaces_expired_lines_and_preserves_paused_follow(cx: &mut TestAppContext) {
    let mut store = connected_store(&[]);
    store.logs = Some(LogBuffer {
        target: LogTarget::Host,
        lines: (0..LOG_LIMIT)
            .map(|i| line("", 0, LogSource::Host, &format!("entry {i}.")))
            .collect(),
        error: None,
    });
    let (window, page) = open(cx, store, LogTarget::Host);
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        w.click("log-follow", cx);
        page.read(cx).model.clone().update(cx, |m, cx| {
            let lines = &mut m.store.logs.as_mut().unwrap().lines;
            lines.pop_front();
            lines.push_back(line("", 0, LogSource::Host, "newest entry"));
            cx.notify();
        });
        let text = copy(w, cx);
        assert_eq!(text.lines().count(), LOG_LIMIT);
        assert!(!text.contains("entry 0."));
        assert!(text.ends_with("newest entry"));
        assert_eq!(w.find("log-follow").checked(), Some(false));
    })
    .unwrap();
}

#[gpui_kit::test]
fn network_events_show_its_notices_and_every_exit_and_host_events_include_all(
    cx: &mut TestAppContext,
) {
    let mut store = connected_store(&[]);
    store.profiles.push(etd_app::Profile {
        instance_id: InstanceId("a".into()),
        spec: etd_contract::NetworkSpec {
            display_name: "Saved room".into(),
            ..Default::default()
        },
        updated_at: jiff::Timestamp::UNIX_EPOCH,
    });
    for (seq, payload) in [
        Payload::InstanceExited(InstanceExited {
            instance_id: "a".into(),
            epoch: 4,
            ..Default::default()
        }),
        Payload::Notice(Notice {
            instance_id: "a".into(),
            message: "listener busy".into(),
            ..Default::default()
        }),
        Payload::InstanceExited(InstanceExited {
            instance_id: "a".into(),
            epoch: 5,
            ..Default::default()
        }),
        Payload::Notice(Notice {
            instance_id: "b".into(),
            message: "another network".into(),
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
                        stream_id: "s".into(),
                        seq: seq as u64 + 1
                    }),
                    at_unix_ms: (seq as i64 + 1) * 1000,
                    payload: Some(payload),
                }
            ),
            Reduced::Changed
        );
    }
    let (window, page) = open(cx, store, network("a"));
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        w.click("logs-events", cx);
        w.render_frame(cx);
        for (i, expected) in ["Run 5 exited", "listener busy", "Run 4 exited"]
            .iter()
            .enumerate()
        {
            let row = w.find(("session-event", i));
            let label = row.label().unwrap();
            assert!(label.contains(" ·  Saved room\n"));
            assert!(label.contains(expected));
        }
        assert!(w.try_find(("session-event", 3usize)).is_none());
        page.update(cx, |p, cx| {
            p.target = LogTarget::Host;
            cx.notify();
        });
        w.render_frame(cx);
        w.click("logs-events", cx);
        w.render_frame(cx);
        assert!(
            w.find(("session-event", 0usize))
                .label()
                .unwrap()
                .contains(" ·  b\n")
        );
        assert!(
            w.find(("session-event", 3usize))
                .label()
                .unwrap()
                .contains("Run 4 exited")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn diagnostic_host_shows_stream_error_with_retained_tail_and_clears_on_disconnect(
    cx: &mut TestAppContext,
) {
    let mut store = connected_store(&[etd_contract::capability::LOGS]);
    store.phase = etd_contract::HostPhase::DiagnosticOnly;
    store.logs = Some(LogBuffer {
        target: LogTarget::Host,
        lines: [line("", 0, LogSource::Host, "self-check started")].into(),
        error: Some(etd_app::Failure::Call(etd_client::CallError::Unavailable(
            "the host did not answer in time".into(),
        ))),
    });
    let (window, page) = open(cx, store, LogTarget::Host);
    cx.update_window(window, |_, w, cx| {
        w.render_frame(cx);
        assert!(
            w.find("logs-error")
                .label()
                .unwrap()
                .contains("Log stream interrupted")
        );
        w.click("infobar-details-toggle", cx);
        w.render_frame(cx);
        assert!(
            w.find("infobar-details-text")
                .label()
                .unwrap()
                .contains("host did not answer in time")
        );
        assert!(copy(w, cx).contains("self-check started"));
        page.read(cx).model.clone().update(cx, |m, cx| {
            m.store.logs = None;
            m.store.link = etd_app::HostLink::Reconnecting { attempt: 1 };
            cx.notify();
        });
        w.render_frame(cx);
        assert!(w.try_find(("log-row", 0usize)).is_none());
        assert!(w.try_find("logs-error").is_none());
        assert_eq!(
            w.find("logs-empty").label(),
            Some("Logs are available when the background service is connected.")
        );
    })
    .unwrap();
}
