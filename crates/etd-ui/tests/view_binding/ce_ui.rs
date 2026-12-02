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
        omitted_paths: vec![
            "network_secret".into(),
            "vpn_portal".into(),
            "acl".into(),
            "proxy_networks".into(),
            "dns".into(),
            "console_log_level".into(),
            "flags".into(),
        ],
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
        .try_send(UserCommand::PreviewTomlImportTagged {
            instance: InstanceId(NETWORK.into()),
            text: TomlInput::new(SOURCE),
            tag: RequestId("fixture-import".into()),
        })
        .unwrap();
    let import = wait(&bridge, |s| {
        matches!(s.toml_import, Some(ImportState::Ready(_)))
    });
    assert_eq!(
        import.toml_import_tag.as_ref(),
        Some(&RequestId("fixture-import".into()))
    );
    bridge
        .commands
        .try_send(UserCommand::CancelTomlImport)
        .unwrap();
    wait(&bridge, |s| {
        s.toml_import.is_none() && s.toml_import_tag.is_none()
    });
    bridge
        .commands
        .try_send(UserCommand::ExportTomlTagged {
            instance: InstanceId(NETWORK.into()),
            tag: RequestId("fixture-export".into()),
        })
        .unwrap();
    let export = wait(&bridge, |s| {
        matches!(s.toml_export, Some(ExportState::Ready(_)))
    });
    assert_eq!(
        export.toml_export_tag.as_ref(),
        Some(&RequestId("fixture-export".into()))
    );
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

fn import_tag(commands: &[UserCommand]) -> RequestId {
    commands
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::PreviewTomlImportTagged {
                instance,
                tag,
                text,
            } if instance.0 == NETWORK => {
                assert_eq!(text, &TomlInput::new(SOURCE));
                Some(tag.clone())
            }
            _ => None,
        })
        .expect("import command tag")
}

fn export_tag(commands: &[UserCommand]) -> RequestId {
    commands
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::ExportTomlTagged { instance, tag } if instance.0 == NETWORK => {
                Some(tag.clone())
            }
            _ => None,
        })
        .expect("export command tag")
}

fn bind_import(mut state: StateStore, tag: &RequestId) -> StateStore {
    state.toml_import_tag = Some(tag.clone());
    state
}

fn bind_export(mut state: StateStore, tag: &RequestId) -> StateStore {
    state.toml_export_tag = Some(tag.clone());
    state
}

#[gpui_kit::test]
fn unsaved_editor_changes_disable_import_until_discarded(cx: &mut TestAppContext) {
    let f = fixtures();
    let h = harness(cx, f.baseline, true);
    cx.update_window(h.window, |_, w, cx| {
        let enabled = |w: &mut gpui_kit::Window| {
            assert_ne!(w.find("editor-toml-import").disabled(), Some(true));
        };
        let dirty = |w: &mut gpui_kit::Window| {
            assert_eq!(w.find("editor-toml-import").disabled(), Some(true));
            assert!(w.find("editor-toml-unsaved").visible());
            assert_ne!(w.find("editor-toml-export").disabled(), Some(true));
        };
        enabled(w);
        super::harness::click_scrolled(w, "network-editor-scroll", "editor-hostname", cx);
        w.input("draft-hostname", cx);
        w.render_frame(cx);
        dirty(w);
        w.click("editor-toml-import", cx);
        assert!(w.try_find("toml-paste").is_none());
        w.click("editor-cancel", cx);
        w.click("btn-edit-ce-demo", cx);
        w.render_frame(cx);
        enabled(w);
        // Pending tokens count even before Enter adds a chip.
        super::harness::click_scrolled(w, "network-editor-scroll", "editor-proxy-cidrs", cx);
        w.input("10.23.0.0/24", cx);
        w.render_frame(cx);
        dirty(w);
        w.click("editor-cancel", cx);
        w.click("btn-edit-ce-demo", cx);
        w.render_frame(cx);
        enabled(w);
        // A write-only mode counts without reading any replacement material.
        super::harness::click_scrolled(w, "network-editor-scroll", "secret-mode-1", cx);
        w.render_frame(cx);
        dirty(w);
        super::harness::click_scrolled(w, "network-editor-scroll", "secret-mode-0", cx);
        w.render_frame(cx);
        enabled(w);
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::PreviewTomlImportTagged { .. }))
    );
}

#[gpui_kit::test]
fn wireguard_and_log_level_drafts_also_lock_import(cx: &mut TestAppContext) {
    let mut store = fixtures().baseline;
    let caps = [
        capability::CONFIG_VPN_PORTAL,
        capability::CONFIG_CONSOLE_LOG_LEVEL,
    ];
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .extend(caps.map(str::to_owned));
    let LoadState::Loaded(cores) = &mut store.cores else {
        panic!("fixture catalog")
    };
    cores.cores[0]
        .config_capabilities
        .extend(caps.map(str::to_owned));
    let spec = store
        .instances
        .values_mut()
        .next()
        .unwrap()
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap();
    spec.vpn_portal = Some(etd_contract::v1::PortalSpec {
        enabled: true,
        listen_socket: "192.0.2.1:51820".into(),
        ..Default::default()
    });
    let h = harness(cx, store, true);
    cx.update_window(h.window, |_, w, cx| {
        assert_ne!(w.find("editor-toml-import").disabled(), Some(true));
        super::harness::click_scrolled(w, "network-editor-scroll", "editor-wg-listen", cx);
        w.input("192.0.2.2:51820", cx);
        w.render_frame(cx);
        assert_eq!(w.find("editor-toml-import").disabled(), Some(true));
        w.click("editor-cancel", cx);
        w.click("btn-edit-ce-demo", cx);
        w.render_frame(cx);
        assert_ne!(w.find("editor-toml-import").disabled(), Some(true));
        super::harness::click_scrolled(w, "network-editor-scroll", "editor-console-log-level", cx);
        w.click("editor-console-log-level-item-3", cx);
        w.render_frame(cx);
        assert_eq!(w.find("editor-toml-import").disabled(), Some(true));
        super::harness::click_scrolled(w, "network-editor-scroll", "editor-console-log-level", cx);
        w.click("editor-console-log-level-item-0", cx);
        w.render_frame(cx);
        assert_ne!(w.find("editor-toml-import").disabled(), Some(true));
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
    let tag = import_tag(&commands);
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
    let mut import = bind_import(f.import.clone(), &tag);
    let mut running = import.clone();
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
    h.push_store(import.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("toml-change-0").visible());
        assert!(w.find("toml-change-1").visible());
        assert!(w.find("toml-transfer-primary").visible());
    })
    .unwrap();

    let mut stale = import.clone();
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
    let new_tag = import_tag(&h.drain_commands());
    assert_ne!(tag, new_tag);
    import.toml_import_tag = Some(new_tag.clone());
    h.push_store(import.clone(), cx);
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
    submitted.toml_import_tag = Some(new_tag);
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
    let tag = import_tag(&h.drain_commands());
    let mut failed = bind_import(f.baseline.clone(), &tag);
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
    let tag = export_tag(&h.drain_commands());
    let Some(ExportState::Ready(preview)) = &f.export.toml_export else {
        panic!("fixture")
    };
    let expected = preview.text().to_owned();
    h.push_store(bind_export(f.export, &tag), cx);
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

// Dispatch an actual last-rendered button's press/release without drawing the
// new model between them. A fresh render is not a fresh user confirmation.
fn release_after_replacement(h: &TestHarness, replacement: StateStore, cx: &mut TestAppContext) {
    use gpui_kit::{InputEvent as _, MouseButton, MouseDownEvent, MouseUpEvent};
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        let position = w.find("toml-transfer-primary").bounds().center();
        let button = MouseButton::Left;
        let modifiers = w.modifiers();
        w.dispatch_event(
            MouseDownEvent {
                button,
                position,
                modifiers,
                click_count: 1,
                first_mouse: false,
            }
            .to_platform_input(),
            cx,
        );
        h.controller.model.update(cx, |m, cx| {
            m.store = replacement;
            cx.notify();
        });
        w.dispatch_event(
            MouseUpEvent {
                button,
                position,
                modifiers,
                click_count: 1,
            }
            .to_platform_input(),
            cx,
        );
        w.render_frame(cx);
    })
    .unwrap();
}

#[gpui_kit::test]
fn import_reopen_ignores_late_tag_and_old_rendered_confirm_id(cx: &mut TestAppContext) {
    let f = fixtures();
    let h = harness(cx, f.baseline.clone(), true);
    paste(&h, cx);
    let old_tag = import_tag(&h.drain_commands());
    let old = bind_import(f.import.clone(), &old_tag);
    // Close before the first tagged response arrived.
    cx.update_window(h.window, |_, w, cx| w.click("toml-transfer-close", cx))
        .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::CancelTomlImport))
    );
    paste(&h, cx);
    let tag = import_tag(&h.drain_commands());
    assert_ne!(tag, old_tag);
    h.push_store(old, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("toml-import-loading").visible());
        assert!(w.try_find("toml-import-preview").is_none());
        assert!(w.try_find("toml-transfer-primary").is_none());
    })
    .unwrap();
    let a = bind_import(f.import, &tag);
    let mut b = a.clone();
    let Some(ImportState::Ready(preview)) = b.toml_import.as_mut() else {
        panic!("fixture")
    };
    preview.id += 1;
    let b_id = preview.id;
    h.push_store(a, cx);
    release_after_replacement(&h, b, cx);
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ConfirmTomlImport(_)))
    );
    // B now has been drawn, so a separate explicit click can confirm B.
    cx.update_window(h.window, |_, w, cx| w.click("toml-transfer-primary", cx))
        .unwrap();
    assert_eq!(
        h.drain_commands()
            .iter()
            .filter(|cmd| matches!(cmd, UserCommand::ConfirmTomlImport(id) if *id == b_id))
            .count(),
        1
    );
}

#[gpui_kit::test]
fn export_requires_same_rendered_id_and_picker_return_id(cx: &mut TestAppContext) {
    let f = fixtures();
    let h = harness(cx, f.baseline, true);
    cx.update_window(h.window, |_, w, cx| w.click("editor-toml-export", cx))
        .unwrap();
    let tag = export_tag(&h.drain_commands());
    let a = bind_export(f.export, &tag);
    let mut b = a.clone();
    let Some(ExportState::Ready(preview)) = b.toml_export.as_mut() else {
        panic!("fixture")
    };
    preview.id += 1;
    h.push_store(a, cx);
    release_after_replacement(&h, b.clone(), cx);
    assert!(!cx.did_prompt_for_new_path());
    cx.update_window(h.window, |_, w, cx| w.click("toml-transfer-primary", cx))
        .unwrap();
    assert!(cx.did_prompt_for_new_path());
    let mut c = b;
    let Some(ExportState::Ready(preview)) = c.toml_export.as_mut() else {
        panic!("fixture")
    };
    preview.id += 1;
    h.push_store(c, cx);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stale.toml");
    cx.simulate_new_path_selection(|_| Some(path.clone()));
    cx.run_until_parked();
    assert!(!path.exists());
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("toml-export-preview").visible());
        assert!(w.find("toml-transfer-primary").visible());
    })
    .unwrap();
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
fn initial_catalog_failure_has_visible_retry_before_timeline_tab(cx: &mut TestAppContext) {
    let f = fixtures();
    let ready = timeline_store(f.baseline);
    let mut pending = ready.clone();
    pending.cores = LoadState::Idle;
    let h = harness(cx, pending.clone(), false);
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::LoadCores))
    );
    pending.cores = LoadState::Failed(etd_app::Failure::Local(etd_app::LocalFailure::Timeout));
    h.push_store(pending, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("tab-timeline").is_none());
        assert!(w.find("timeline-catalog-retry").visible());
        w.click("timeline-catalog-retry", cx);
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::LoadCores))
    );
    h.push_store(ready, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("timeline-catalog-retry").is_none());
        assert!(w.find("tab-timeline").visible());
    })
    .unwrap();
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
            let (cmd_tx, cmd_rx) = async_channel::unbounded();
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
                let commands: Vec<_> = std::iter::from_fn(|| cmd_rx.try_recv().ok()).collect();
                let tag = import_tag(&commands);
                controller.apply_store(bind_import(f.import.clone(), &tag), cx);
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
                let commands: Vec<_> = std::iter::from_fn(|| cmd_rx.try_recv().ok()).collect();
                let tag = import_tag(&commands);
                let mut failed = bind_import(f.baseline.clone(), &tag);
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
                let commands: Vec<_> = std::iter::from_fn(|| cmd_rx.try_recv().ok()).collect();
                let tag = export_tag(&commands);
                controller.apply_store(bind_export(f.export.clone(), &tag), cx);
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
