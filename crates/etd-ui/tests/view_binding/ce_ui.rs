//! CE UI against verified, fake application previews and public metadata.
use super::harness::{
    FakeInstaller, FakeTray, StaticFactory, TestHarness, make_entry, negotiated_with,
};
use etd_app::{
    AppBridge, AppRuntime, AppServices, BridgeConfig, ExitSteps, HostLink, StateStore, SyncState,
    UserCommand,
    pro::{
        telemetry::LoadState,
        timeline::{KernelTimeline, TimelineEntry, TimelineFailure},
        toml_transfer::{ExportState, ImportState, TomlFailure, TomlField, TomlInput},
    },
};
use etd_client::ConnectionState;
use etd_contract::{
    Desired, HostMode, HostPhase, HostSnapshot, InstanceId, InstanceState, RequestId, Role,
    capability,
    v1::{
        CoreEntry, CoreSupport, ExportTomlResponse, GapReason, ImportTomlResponse, InstanceView,
        KernelCursor, KernelTimelineEvent, KernelTimelineItem, ListCoresResponse, ManagementAccess,
        TimelineGap, TimelineKind, TomlPatch, kernel_timeline_item::Payload,
    },
};
use etd_testkit::fakes::{
    host::FakeHostClient, launcher::FakeHostLauncher, profiles::FakeProfileStore,
};
use gpui_kit::{AppContext as _, ClipboardItem, TestAppContext, test::TestWindowExt as _};
use std::{sync::Arc, time::Duration};

const NETWORK: &str = "ce-demo";
const CORE: &str = "2.7.1";
const SOURCE: &str = "hostname = 'public-fixture'\n";

struct Fixtures {
    baseline: StateStore,
    import: StateStore,
    export: StateStore,
}

// Ask the real CE-app actor to validate fake host responses. The UI doesn't
// gain a constructor that could bypass validation for a preview or export.
fn fixtures() -> Fixtures {
    let host = Arc::new(FakeHostClient::new(HostMode::Service));
    let caps = [
        capability::INSTANCES,
        capability::TUN,
        capability::ADMIN_CORES,
        capability::TOML_IMPORT,
        capability::TOML_COMMIT,
        capability::TOML_EXPORT,
        capability::EVENTS_KERNEL,
    ];
    host.set_connection(ConnectionState::Connected(Box::new(negotiated_with(
        HostMode::Service,
        Role::Control,
        &caps,
    ))));
    let entry = make_entry(
        NETWORK,
        "Office mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    host.set_snapshot(HostSnapshot {
        revision: 7,
        phase: HostPhase::Serving as i32,
        default_core_version: CORE.into(),
        instances: vec![InstanceView {
            desired: entry.desired,
            status: entry.status,
        }],
        ..Default::default()
    });
    host.set_cores(ListCoresResponse {
        default_version: CORE.into(),
        cores: vec![CoreEntry {
            version: CORE.into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: caps.map(str::to_owned).to_vec(),
            ..Default::default()
        }],
    });
    host.set_import_toml(Ok(ImportTomlResponse {
        revision: 7,
        patch: Some(TomlPatch {
            hostname: Some("public-fixture".into()),
            mtu: Some(1400),
            ..Default::default()
        }),
        changed_paths: vec!["hostname".into(), "flags.mtu".into()],
    }));
    host.set_export_toml(Ok(ExportTomlResponse {
        revision: 7,
        toml: "hostname = 'public-fixture'\n[flags]\nmtu = 1400\n".into(),
        omitted_paths: vec!["network_secret".into(), "vpn_portal".into(), "acl".into()],
    }));
    let (bridge, mut runtime) = AppRuntime::start(
        AppServices {
            clients: Arc::new(StaticFactory(host)),
            launcher: Arc::new(FakeHostLauncher::default()),
            profiles: Arc::new(FakeProfileStore::default()),
        },
        BridgeConfig::default(),
    )
    .unwrap();
    fn wait(bridge: &AppBridge, predicate: impl Fn(&StateStore) -> bool) -> StateStore {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let state = bridge.states.recv().await.unwrap();
                    if predicate(&state) {
                        return state;
                    }
                }
            })
            .await
            .expect("fake state publication")
        })
    }
    bridge
        .commands
        .try_send(UserCommand::Connect(HostMode::Service))
        .unwrap();
    wait(&bridge, |s| {
        s.link == HostLink::Connected && s.sync == SyncState::Synced
    });
    bridge.commands.try_send(UserCommand::LoadCores).unwrap();
    let baseline = wait(&bridge, |s| matches!(s.cores, LoadState::Loaded(_)));
    bridge
        .commands
        .try_send(UserCommand::PreviewTomlImport {
            instance: InstanceId(NETWORK.into()),
            text: TomlInput::new(SOURCE),
        })
        .unwrap();
    let import = wait(&bridge, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    });
    bridge
        .commands
        .try_send(UserCommand::CancelTomlImport)
        .unwrap();
    bridge
        .commands
        .try_send(UserCommand::ExportToml(InstanceId(NETWORK.into())))
        .unwrap();
    let export = wait(&bridge, |s| {
        matches!(s.toml_export, Some(ExportState::Ready(_)))
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(runtime.stop_runtime())
        .unwrap();
    Fixtures {
        baseline,
        import,
        export,
    }
}

fn harness(cx: &mut TestAppContext, store: StateStore, editor: bool) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-ce-demo", cx);
        if editor {
            w.click("btn-edit-ce-demo", cx);
        }
        w.render_frame(cx);
    })
    .unwrap();
    let _ = h.drain_commands();
    h
}

fn paste(h: &TestHarness, cx: &mut TestAppContext) {
    cx.update_window(h.window, |_, w, cx| {
        cx.write_to_clipboard(ClipboardItem::new_string(SOURCE.into()));
        w.click("editor-toml-import", cx);
        w.click("toml-paste", cx);
        w.render_frame(cx);
    })
    .unwrap();
}

#[gpui_kit::test]
fn import_uses_masked_source_fresh_preview_and_only_confirmed_id(cx: &mut TestAppContext) {
    let f = fixtures();
    let mut locked = f.baseline.clone();
    locked
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|cap| cap != capability::TOML_IMPORT);
    let h = harness(cx, locked, true);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("editor-toml-import").disabled(), Some(true));
        assert!(w.find("editor-toml-import-locked").visible());
    })
    .unwrap();
    h.push_store(f.baseline.clone(), cx);
    paste(&h, cx);
    let commands = h.drain_commands();
    assert!(commands.iter().any(|cmd| matches!(cmd, UserCommand::PreviewTomlImport { instance, text } if instance.0 == NETWORK && text == &TomlInput::new(SOURCE))));
    assert!(!format!("{commands:?}").contains(SOURCE));
    assert!(
        !commands
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ConfirmTomlImport(_)))
    );
    let Some(ImportState::Ready(preview)) = &f.import.toml_import else {
        panic!("fixture")
    };
    let id = preview.id;
    let mut running = f.import.clone();
    let entry = running.instances.values_mut().next().unwrap();
    entry.status.as_mut().unwrap().state = InstanceState::ReadyFull as i32;
    entry.desired.as_mut().unwrap().desired = Desired::Running as i32;
    h.push_store(running, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("toml-import-preview").visible());
        assert!(w.find("toml-commit-locked").visible());
        assert!(w.try_find("toml-transfer-primary").is_none());
    })
    .unwrap();
    h.push_store(f.import.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("toml-change-0").visible());
        assert!(w.find("toml-change-1").visible());
        assert!(w.find("toml-transfer-primary").visible());
    })
    .unwrap();

    let mut stale = f.import.clone();
    stale.revision += 1;
    h.push_store(stale, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("toml-transfer-primary").is_none());
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::CancelTomlImport))
    );
    h.push_store(f.baseline.clone(), cx);
    paste(&h, cx);
    h.push_store(f.import.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("toml-transfer-primary", cx);
        assert!(w.try_find("toml-transfer-primary").is_none());
    })
    .unwrap();
    assert_eq!(
        h.drain_commands()
            .iter()
            .filter(|cmd| matches!(cmd, UserCommand::ConfirmTomlImport(value) if *value == id))
            .count(),
        1
    );
    let mut submitted = f.baseline;
    submitted.toml_import = Some(ImportState::Submitted {
        instance: InstanceId(NETWORK.into()),
        request_id: RequestId("fixture-receipt".into()),
    });
    h.push_store(submitted, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("network-editor-view").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn typed_import_failure_and_revocation_cancel_preview(cx: &mut TestAppContext) {
    let f = fixtures();
    let h = harness(cx, f.baseline.clone(), true);
    paste(&h, cx);
    let mut failed = f.baseline.clone();
    failed.toml_import = Some(ImportState::Failed(TomlFailure::UnsupportedAddress {
        field: TomlField::Peers,
        row: 2,
    }));
    h.push_store(failed, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("toml-import-failure").visible());
        assert!(w.try_find("toml-transfer-primary").is_none());
    })
    .unwrap();
    let mut revoked = f.baseline;
    revoked.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(revoked, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("toml-import-failure").is_none());
        assert_eq!(w.find("editor-toml-import").disabled(), Some(true));
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::CancelTomlImport))
    );
}

#[gpui_kit::test]
fn export_is_explicit_new_file_and_preserves_preview_on_open_failure(cx: &mut TestAppContext) {
    let f = fixtures();
    let h = harness(cx, f.baseline, true);
    cx.update_window(h.window, |_, w, cx| {
        w.click("editor-toml-export", cx);
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ExportToml(id) if id.0 == NETWORK))
    );
    let Some(ExportState::Ready(preview)) = &f.export.toml_export else {
        panic!("fixture")
    };
    let expected = preview.text().to_owned();
    h.push_store(f.export, cx);
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("existing.toml");
    std::fs::write(&old, b"existing").unwrap();
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("toml-export-preview").visible());
        assert!(w.find("toml-export-omitted").visible());
        w.click("toml-transfer-primary", cx);
    })
    .unwrap();
    cx.simulate_new_path_selection(|_| Some(old.clone()));
    cx.run_until_parked();
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("toml-local-notice").visible());
        assert!(w.find("toml-transfer-primary").visible());
        w.click("toml-transfer-primary", cx);
    })
    .unwrap();
    assert_eq!(std::fs::read(&old).unwrap(), b"existing");
    let new = dir.path().join("new.toml");
    cx.simulate_new_path_selection(|_| Some(new.clone()));
    cx.run_until_parked();
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("toml-export-saved").visible());
        assert!(w.try_find("toml-export-text").is_none());
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(new).unwrap(), expected);
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::CancelTomlExport))
    );
}

fn timeline_store(mut store: StateStore) -> StateStore {
    store.negotiated.as_mut().unwrap().role = Role::Viewer;
    let entry = store.instances.values_mut().next().unwrap();
    let status = entry.status.as_mut().unwrap();
    status.state = InstanceState::ReadyFull as i32;
    status.management = ManagementAccess::Available as i32;
    entry.desired.as_mut().unwrap().desired = Desired::Running as i32;
    let cursor = |seq| KernelCursor {
        stream_id: store.negotiated.as_ref().unwrap().stream_id.clone(),
        instance_id: NETWORK.into(),
        epoch: 3,
        seq,
    };
    let event = |seq, kind, peer| {
        TimelineEntry::Item(KernelTimelineItem {
            cursor: Some(cursor(seq)),
            payload: Some(Payload::Event(KernelTimelineEvent {
                kind: kind as i32,
                peer_id: peer,
                at_unix_ms: 1_700_000_000_000 + seq as i64 * 1000,
            })),
        })
    };
    store.kernel_timeline = Some(KernelTimeline {
        instance: InstanceId(NETWORK.into()),
        cursor: Some(cursor(5)),
        connected: true,
        truncated: true,
        error: None,
        entries: [
            TimelineEntry::CursorReset,
            event(1, TimelineKind::InterfaceReady, None),
            event(2, TimelineKind::PeerUp, Some(10)),
            TimelineEntry::Item(KernelTimelineItem {
                cursor: Some(cursor(4)),
                payload: Some(Payload::Gap(TimelineGap {
                    reason: GapReason::Retention as i32,
                })),
            }),
            event(5, TimelineKind::ConnectionUp, Some(10)),
        ]
        .into(),
    });
    store
}

#[gpui_kit::test]
fn viewer_timeline_retains_watch_through_refresh_but_clears_on_revocation(cx: &mut TestAppContext) {
    let f = fixtures();
    let state = timeline_store(f.baseline);
    let h = harness(cx, state.clone(), false);
    cx.update_window(h.window, |_, w, cx| {
        w.click("tab-timeline", cx);
        w.render_frame(cx);
        assert!(w.find("page-timeline").visible());
        assert!(w.find("timeline-gap-1").visible());
        assert!(w.find("timeline-truncated").visible());
    })
    .unwrap();
    assert!(
        h.drain_commands().iter().any(
            |cmd| matches!(cmd, UserCommand::WatchKernelTimeline(Some(id)) if id.0 == NETWORK)
        )
    );
    let mut stale = state.clone();
    stale.sync = SyncState::Stale;
    h.push_store(stale, cx);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("tab-timeline").selected(), Some(true));
        assert!(w.find("timeline-unavailable").visible());
        assert!(w.try_find("timeline-row-0").is_none());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::WatchKernelTimeline(None)))
    );
    let mut failed = state.clone();
    let timeline = failed.kernel_timeline.as_mut().unwrap();
    timeline.connected = false;
    timeline.error = Some(TimelineFailure::Ended);
    h.push_store(failed, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("timeline-error").visible());
        w.click("timeline-retry", cx);
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::RetryKernelTimeline))
    );
    let mut revoked = state;
    revoked
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|cap| cap != capability::EVENTS_KERNEL);
    h.push_store(revoked, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("tab-timeline").is_none());
        assert!(w.try_find("timeline-row-0").is_none());
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::WatchKernelTimeline(None)))
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn capture_ce_screenshots() {
    use super::harness::click_scrolled;
    use etd_ui::{MainView, UiController};
    use gpui_kit::{
        Bounds, HeadlessAppContext, WindowBounds, WindowOptions,
        platform::{current_headless_renderer, current_platform},
        px, size,
    };
    use std::path::PathBuf;
    let f = fixtures();
    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    for locale in ["en", "zh-CN"] {
        for theme in ["light", "dark"] {
            let mut cx = HeadlessAppContext::with_platform(
                current_platform(true).text_system(),
                Arc::new(etd_ui::assets::FluentAssets),
                current_headless_renderer,
            );
            let (cmd_tx, _cmd_rx) = async_channel::unbounded();
            let (_state_tx, state_rx) = async_channel::bounded(1);
            let (tray, _, _) = FakeTray::available();
            let (installer, _) = FakeInstaller::ok();
            let (handle, controller) = cx.update(|cx| {
                gpui_kit::init(cx);
                etd_ui::i18n::init(Some(locale));
                etd_ui::theme::install_palette(cx);
                let controller = UiController::new_for_window(
                    AppBridge {
                        commands: cmd_tx,
                        states: state_rx,
                    },
                    None,
                    Box::new(tray),
                    installer,
                    false,
                    std::rc::Rc::new(|_| {}),
                    cx,
                );
                controller.apply_store(f.baseline.clone(), cx);
                cx.set_reduce_motion(true);
                let ctrl = controller.clone();
                let (handle, _) = gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds {
                            origin: Default::default(),
                            size: size(px(1300.), px(1000.)),
                        })),
                        focus: false,
                        show: false,
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| MainView::new(ctrl, window, cx)),
                )
                .unwrap();
                (handle, controller)
            });
            cx.update_window(handle, |_, w, cx| {
                w.render_frame(cx);
                w.click("pro-settings", cx);
                click_scrolled(
                    w,
                    "pro-settings-page",
                    if theme == "dark" {
                        "theme-dark"
                    } else {
                        "theme-light"
                    },
                    cx,
                );
                assert_eq!(
                    gpui_kit::component::Theme::global(cx).is_dark(),
                    theme == "dark"
                );
                if w.try_find("pro-back-networks").is_some() {
                    w.click("pro-back-networks", cx);
                }
                w.click("btn-select-instance-ce-demo", cx);
                w.click("btn-edit-ce-demo", cx);
                w.render_frame(cx);
                cx.write_to_clipboard(ClipboardItem::new_string(SOURCE.into()));
                w.click("editor-toml-import", cx);
                w.click("toml-paste", cx);
                controller.apply_store(f.import.clone(), cx);
                w.render_frame(cx);
                assert!(w.find("toml-import-preview").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("ce-import-preview-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("toml-transfer-close", cx);
                controller.apply_store(f.baseline.clone(), cx);
                w.render_frame(cx);
                w.click("editor-toml-import", cx);
                w.click("toml-paste", cx);
                let mut failed = f.baseline.clone();
                failed.toml_import = Some(ImportState::Failed(TomlFailure::UnsupportedAddress {
                    field: TomlField::Peers,
                    row: 2,
                }));
                controller.apply_store(failed, cx);
                w.render_frame(cx);
                assert!(w.find("toml-import-failure").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("ce-import-failure-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("toml-transfer-close", cx);
                controller.apply_store(f.baseline.clone(), cx);
                w.render_frame(cx);
                w.click("editor-toml-export", cx);
                controller.apply_store(f.export.clone(), cx);
                w.render_frame(cx);
                assert!(w.find("toml-export-preview").visible());
                assert!(w.find("toml-export-omitted").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("ce-export-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("toml-transfer-close", cx);
                w.click("btn-select-instance-ce-demo", cx);
                controller.apply_store(timeline_store(f.baseline.clone()), cx);
                w.render_frame(cx);
                w.click("tab-timeline", cx);
                w.render_frame(cx);
                assert!(w.find("timeline-gap-1").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("ce-timeline-{locale}-{theme}.png")))
                .unwrap();
        }
    }
}
