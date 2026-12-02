//! Live change controls use the fake store and the normal editor buttons.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, make_entry,
};
use etd_app::{
    Failure, LocalFailure, StateStore, UserCommand,
    pro::{
        runtime::{
            RuntimeChange, RuntimeChangeState, RuntimeFailure, RuntimeField, RuntimePreview,
            RuntimePreviewState,
        },
        telemetry::LoadState,
    },
};
use etd_contract::{
    ErrorCode, EventCursor, InstanceId, InstanceState, Receipt, RequestId, capability,
    v1::{ChangeMode, CoreEntry, CoreSupport, KernelLogLevel, ListCoresResponse, ManagementAccess},
};
use gpui_kit::{App, AppContext as _, TestAppContext, Window, test::TestWindowExt as _};

const SCROLL: &str = "network-editor-scroll";
fn id() -> InstanceId {
    InstanceId("workshop".into())
}
fn use_network_key(s: &mut StateStore, source: etd_contract::v1::secure_mode::KeySource) {
    s.instances
        .get_mut(&id())
        .unwrap()
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .secure_mode = Some(etd_contract::v1::SecureMode {
        key_source: Some(source),
    });
}
fn store() -> StateStore {
    use capability::*;
    let mut s = connected_store(&[
        INSTANCES,
        TUN,
        LOGS,
        ADMIN_CORES,
        RUNTIME_VALIDATE,
        RUNTIME_APPLY,
        RUNTIME_STATUS,
        RUNTIME_HOSTNAME,
        CONFIG_CONSOLE_LOG_LEVEL,
    ]);
    s.connection_generation = Some(2);
    s.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    s.revision = 11;
    s.default_core_version = "2.7.1".into();
    s.cores = LoadState::Loaded(ListCoresResponse {
        default_version: s.default_core_version.clone(),
        cores: vec![CoreEntry {
            version: s.default_core_version.clone(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: vec![CONFIG_CONSOLE_LOG_LEVEL.into()],
            operation_capabilities: vec![RUNTIME_HOSTNAME.into()],
            ..Default::default()
        }],
    });
    let mut e = make_entry(
        "workshop",
        "Workshop",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        true,
    );
    let spec = e.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.hostname = "design-laptop".into();
    spec.peers = vec!["tcp://192.0.2.5:11010".into()];
    spec.console_log_level = Some(KernelLogLevel::Debug as i32);
    e.status.as_mut().unwrap().effective_console_log_level = Some(KernelLogLevel::Info as i32);
    s.instances.insert(id(), e);
    s
}
fn result(s: &mut StateStore, mode: ChangeMode, key: u64) {
    s.runtime_preview = Some(RuntimePreviewState::Ready(RuntimePreview {
        id: key,
        instance: id(),
        revision: s.revision,
        epoch: 3,
        mode,
        validated_by_host: mode == ChangeMode::Live,
        live_field: (mode == ChangeMode::Live).then_some(RuntimeField::Hostname),
    }))
}
fn open(w: &mut Window, cx: &mut App) {
    w.render_frame(cx);
    w.click("btn-select-instance-workshop", cx);
    w.click("btn-edit-workshop", cx);
    w.render_frame(cx)
}
fn check_name(w: &mut Window, cx: &mut App) {
    click_scrolled(w, SCROLL, "editor-hostname", cx);
    w.press(
        if cfg!(target_os = "macos") {
            "cmd-a"
        } else {
            "ctrl-a"
        },
        cx,
    );
    w.input("studio-laptop", cx);
    w.click("runtime-check", cx);
    w.render_frame(cx)
}
fn harness(cx: &mut TestAppContext, s: StateStore) -> TestHarness {
    let h = TestHarness::new(
        cx,
        Box::new(FakeTray::available().0),
        FakeInstaller::ok().0,
        false,
    );
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| open(w, cx)).unwrap();
    h
}
#[gpui_kit::test]
fn confirms_the_checked_draft_once_without_ordinary_apply(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, cx| check_name(w, cx))
        .unwrap();
    let requested = h
        .drain_commands()
        .into_iter()
        .find_map(|c| {
            if let UserCommand::PreviewRuntime(d) = c {
                Some(d)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(requested.spec.get().hostname, "studio-laptop");
    result(&mut s, ChangeMode::Live, 9);
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("runtime-confirm", cx);
        assert!(w.try_find("runtime-confirm").is_none());
    })
    .unwrap();
    let cmds = h.drain_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c,UserCommand::ConfirmRuntime{preview:9,draft} if *draft==requested))
    );
    assert!(!cmds.iter().any(|c| matches!(c, UserCommand::Apply(_))));
}
#[gpui_kit::test]
fn changed_draft_revision_or_session_needs_a_new_check(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, cx| check_name(w, cx))
        .unwrap();
    result(&mut s, ChangeMode::Live, 2);
    h.push_store(s.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("runtime-confirm").visible());
        click_scrolled(w, SCROLL, "editor-hostname", cx);
        w.input("-2", cx);
        w.render_frame(cx);
        if w.try_find("runtime-confirm").is_some() {
            w.click("runtime-confirm", cx);
        }
        assert!(w.try_find("runtime-confirm").is_none());
        w.click("runtime-check", cx);
    })
    .unwrap();
    result(&mut s, ChangeMode::Live, 3);
    h.push_store(s.clone(), cx);
    s.revision += 1;
    h.push_store(s.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("runtime-confirm").is_none());
        w.click("runtime-check", cx);
    })
    .unwrap();
    result(&mut s, ChangeMode::Live, 4);
    h.push_store(s.clone(), cx);
    s.connection_generation = Some(8);
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("runtime-confirm").is_none())
    })
    .unwrap();
    assert!(!h.drain_commands().iter().any(|c| matches!(
        c,
        UserCommand::ConfirmRuntime { .. } | UserCommand::Apply(_)
    )));
}
#[gpui_kit::test]
fn losing_live_capability_removes_confirm(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, cx| check_name(w, cx))
        .unwrap();
    result(&mut s, ChangeMode::Live, 10);
    h.push_store(s.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("runtime-confirm").is_some())
    })
    .unwrap();
    s.negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|c| c != capability::RUNTIME_HOSTNAME);
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("runtime-confirm").is_none())
    })
    .unwrap();
}

#[gpui_kit::test]
fn unproved_saved_console_level_can_only_be_cleared_explicitly(cx: &mut TestAppContext) {
    let mut s = store();
    let negotiated = s.negotiated.as_mut().unwrap();
    negotiated
        .capabilities
        .retain(|cap| cap != capability::CONFIG_CONSOLE_LOG_LEVEL);
    negotiated.minor = 1;
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("editor-console-log-level-clear").is_none());
    })
    .unwrap();
    s.negotiated.as_mut().unwrap().minor = 2;
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-console-log-level").is_none());
        assert!(
            w.find("editor-current-console_log_level")
                .label()
                .unwrap()
                .contains("Debug")
        );
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, SCROLL, "editor-console-log-level-clear", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let draft = h
        .drain_commands()
        .into_iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("explicit clear from the editor");
    let spec = draft.spec.get();
    assert_eq!(spec.console_log_level, None);
    assert_eq!(spec.hostname, "design-laptop");
    let mut expected = etd_app::SecretFreeSpec::new(spec.clone());
    assert!(expected.declare_understood_capabilities(&[capability::CONFIG_CONSOLE_LOG_LEVEL]));
    assert_eq!(draft.spec, expected);
}

#[gpui_kit::test]
fn local_log_level_change_keeps_ordinary_save(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, SCROLL, "editor-console-log-level", cx);
        w.click("editor-console-log-level-item-3", cx);
        w.click("runtime-check", cx);
    })
    .unwrap();
    result(&mut s, ChangeMode::DeferredNextEpoch, 2);
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        let msg = w.find("runtime-preview");
        assert!(msg.label().unwrap().contains("Checked on this device"));
        assert!(w.try_find("runtime-confirm").is_none());
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    assert!(h.drain_commands().iter().any(|c|matches!(c,UserCommand::Apply(d) if d.spec.get().console_log_level==Some(KernelLogLevel::Warn as i32))));
}
fn change(s: &mut StateStore, stage: &str) {
    let receipt = Receipt {
        request_id: "change".into(),
        revision: 12,
        ticket: "saved".into(),
        ..Default::default()
    };
    let failure = || RuntimeFailure(Failure::Local(LocalFailure::Timeout));
    let state = match stage {
        "submitting" => RuntimeChangeState::Submitting,
        "accepted" => RuntimeChangeState::Accepted(receipt),
        "pending" => RuntimeChangeState::PendingCheck {
            receipt,
            error: None,
        },
        "applied" => RuntimeChangeState::Applied(receipt),
        "reconcile" => RuntimeChangeState::NeedsReconcile {
            receipt,
            error: ErrorCode::InvalidSpec,
        },
        "superseded" => RuntimeChangeState::Superseded(receipt),
        "unconfirmed" => RuntimeChangeState::Unconfirmed(failure()),
        "failed" => RuntimeChangeState::Failed(failure()),
        _ => panic!("unknown fixture"),
    };
    let key = RequestId("change".into());
    s.runtime_changes.insert(
        key.clone(),
        RuntimeChange {
            request_id: key,
            instance: id(),
            epoch: 3,
            expected_revision: 11,
            stream_id: "stream-1".into(),
            state,
        },
    );
}
const STAGES: [&str; 8] = [
    "submitting",
    "accepted",
    "pending",
    "applied",
    "reconcile",
    "superseded",
    "unconfirmed",
    "failed",
];
#[gpui_kit::test]
fn accepted_is_distinct_from_verification_and_all_other_outcomes(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    let mut labels = std::collections::BTreeSet::new();
    for stage in STAGES {
        change(&mut s, stage);
        h.push_store(s.clone(), cx);
        cx.update_window(h.window, |_, w, _| {
            let bar = w.find("runtime-status-change");
            let label = bar.label().unwrap();
            assert_eq!(label.contains("took effect"), stage == "applied");
            assert!(labels.insert(label.to_owned()));
        })
        .unwrap();
    }
}
#[gpui_kit::test]
fn local_classifications_expire_when_editing_resumes_including_passwords(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update_window(h.window, |_, w, cx| w.click("runtime-check", cx))
        .unwrap();
    result(&mut s, ChangeMode::NoChange, 1);
    h.push_store(s.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(
            w.find("runtime-preview")
                .label()
                .unwrap()
                .contains("already match")
        );
        click_scrolled(w, SCROLL, "editor-hostname", cx);
        w.input("-edited", cx);
        assert!(w.try_find("runtime-preview").is_none());
    })
    .unwrap();
    // Keep the replacement input present during validation, then return to it.
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, SCROLL, "secret-mode-1", cx);
        click_scrolled(w, SCROLL, "secret-mode-replacement", cx);
        w.input(&etd_app::new_instance_id().0, cx);
        w.click("runtime-check", cx);
    })
    .unwrap();
    result(&mut s, ChangeMode::Restart, 2);
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(
            w.find("runtime-preview")
                .label()
                .unwrap()
                .contains("restart")
        );
        click_scrolled(w, SCROLL, "secret-mode-replacement", cx);
        w.input("x", cx);
        assert!(w.try_find("runtime-preview").is_none());
    })
    .unwrap();
}
#[gpui_kit::test]
fn verified_reconnect_shows_earlier_receipt_and_target_switch_drops_it(cx: &mut TestAppContext) {
    let mut s = store();
    change(&mut s, "pending");
    let h = harness(cx, s.clone());
    s.connection_generation = Some(3);
    s.negotiated.as_mut().unwrap().stream_id = "reconnected".into();
    s.cursor.as_mut().unwrap().stream_id = "reconnected".into();
    change(&mut s, "superseded");
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, _| {
        let bar = w.find("runtime-status-change");
        let text = bar.label().unwrap();
        assert!(text.contains("Earlier network run") && text.contains("replaced"));
    })
    .unwrap();
    // Target switches reset the actor's target-owned StateStore; a new target
    // with the same instance ID cannot inherit the old target's receipt.
    h.push_store(StateStore::default(), cx);
    h.push_store(store(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("runtime-status-change").is_none())
    })
    .unwrap();
}

#[gpui_kit::test]
fn shows_saved_and_effective_levels_independently(cx: &mut TestAppContext) {
    let mut s = store();
    let h = harness(cx, s.clone());
    cx.update(|cx| {
        h.controller.select_instance(Some(id()), cx);
        h.controller.select_detail_tab(etd_ui::DetailTab::Logs, cx)
    });
    cx.update_window(h.window, |_, w, _| {
        assert!(
            w.find("logs-console-levels")
                .label()
                .unwrap()
                .contains("Debug")
        );
        assert!(
            w.find("logs-console-levels")
                .label()
                .unwrap()
                .contains("Information")
        );
        assert!(
            w.find("logs-console-levels")
                .label()
                .unwrap()
                .contains("next time")
        );
    })
    .unwrap();
    s.instances
        .get_mut(&id())
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .effective_console_log_level = None;
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("logs-key-network").is_none())
    })
    .unwrap();
    use etd_contract::v1::secure_mode::KeySource;
    for source in [
        KeySource::OwnKeys(Default::default()),
        KeySource::Credential(Default::default()),
    ] {
        use_network_key(&mut s, source);
        h.push_store(s.clone(), cx);
        cx.update_window(h.window, |_, w, _| {
            assert!(w.find("logs-key-network").visible())
        })
        .unwrap();
    }
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(
            w.find("logs-console-levels")
                .label()
                .unwrap()
                .contains("Unknown")
        )
    })
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn capture(
    app: &mut gpui_kit::HeadlessAppContext,
    handle: gpui_kit::AnyWindowHandle,
    ctrl: &etd_ui::UiController,
    out: &std::path::Path,
    theme: &str,
) {
    for locale in ["en", "zh-CN"] {
        etd_ui::i18n::init(Some(locale));
        let mut s = store();
        app.update(|cx| {
            ctrl.apply_store(s.clone(), cx);
            ctrl.select_instance(None, cx);
            cx.refresh_windows()
        });
        app.update_window(handle, |_, w, cx| {
            open(w, cx);
            check_name(w, cx)
        })
        .unwrap();
        for (scene, mode, key) in [
            ("live", ChangeMode::Live, 1),
            ("local", ChangeMode::Restart, 2),
        ] {
            result(&mut s, mode, key);
            app.update(|cx| ctrl.apply_store(s.clone(), cx));
            app.update_window(handle, |_, w, cx| {
                w.render_frame(cx);
                assert!(w.find("runtime-preview").visible());
                assert_eq!(w.try_find("runtime-confirm").is_some(), scene == "live")
            })
            .unwrap();
            app.capture_screenshot(handle)
                .unwrap()
                .save(out.join(format!("cd-{scene}-{locale}-{theme}.png")))
                .unwrap();
        }
        app.update_window(handle, |_, w, cx| w.click("runtime-dismiss", cx))
            .unwrap();
        s.runtime_preview = None;
        for stage in STAGES {
            change(&mut s, stage);
            if stage == "superseded" {
                s.runtime_changes
                    .get_mut(&RequestId("change".into()))
                    .unwrap()
                    .stream_id = "earlier-run".into();
            }
            app.update(|cx| ctrl.apply_store(s.clone(), cx));
            app.update_window(handle, |_, w, cx| {
                w.render_frame(cx);
                assert!(w.find("runtime-status-change").visible())
            })
            .unwrap();
            app.capture_screenshot(handle)
                .unwrap()
                .save(out.join(format!("cd-{stage}-{locale}-{theme}.png")))
                .unwrap();
        }
        s.runtime_changes.clear();
        app.update(|cx| ctrl.apply_store(s.clone(), cx));
        app.update_window(handle, |_, w, cx| {
            click_scrolled(w, SCROLL, "editor-console-log-level", cx);
            assert!(w.find("editor-console-log-level-item-4").visible());
        })
        .unwrap();
        app.capture_screenshot(handle)
            .unwrap()
            .save(out.join(format!("cd-level-{locale}-{theme}.png")))
            .unwrap();
        app.update(|cx| {
            ctrl.select_instance(Some(id()), cx);
            ctrl.select_detail_tab(etd_ui::DetailTab::Logs, cx)
        });
        app.update_window(handle, |_, w, cx| {
            w.render_frame(cx);
            assert!(w.find("logs-console-levels").visible())
        })
        .unwrap();
        app.capture_screenshot(handle)
            .unwrap()
            .save(out.join(format!("cd-logs-{locale}-{theme}.png")))
            .unwrap();
        use_network_key(
            &mut s,
            etd_contract::v1::secure_mode::KeySource::OwnKeys(Default::default()),
        );
        app.update(|cx| ctrl.apply_store(s, cx));
        app.update_window(handle, |_, w, cx| {
            w.render_frame(cx);
            assert!(w.find("logs-key-network").visible());
        })
        .unwrap();
        app.capture_screenshot(handle)
            .unwrap()
            .save(out.join(format!("polish-key-logs-{locale}-{theme}.png")))
            .unwrap();
    }
    etd_ui::i18n::init(Some("en"));
    app.update(|cx| cx.refresh_windows());
}
