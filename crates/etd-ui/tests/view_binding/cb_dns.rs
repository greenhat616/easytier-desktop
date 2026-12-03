//! Magic DNS editor against the real shell with fake host proof only.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, make_entry,
};
use etd_app::{
    Failure, Operation, OperationKind, OperationStatus, SecretFreeSpec, StateStore, UserCommand,
    pro::telemetry::LoadState,
};
use etd_client::CallError;
use etd_contract::{
    ErrorCode, ErrorDetail, InstanceId, InstanceState, RequestId, capability,
    v1::{
        CoreEntry, CoreSupport, DnsSpec, DnsZone, ListCoresResponse, ManagementAccess, ZoneRecord,
        ZoneRecordType,
    },
};
use gpui_kit::{
    AppContext as _, TestAppContext,
    test::{TestQueryExt as _, TestWindowExt as _},
};

fn sample_dns() -> DnsSpec {
    DnsSpec {
        domain: Some("office.example".into()),
        zones: vec![DnsZone {
            origin: "office.example".into(),
            ttl_seconds: None,
            records: vec![
                ZoneRecord {
                    owner: "desktop".into(),
                    r#type: ZoneRecordType::A as i32,
                    value: "192.0.2.10".into(),
                    ttl_seconds: None,
                },
                ZoneRecord {
                    owner: "desktop".into(),
                    r#type: ZoneRecordType::Aaaa as i32,
                    value: "2001:db8::10".into(),
                    ttl_seconds: Some(0),
                },
                ZoneRecord {
                    owner: "files".into(),
                    r#type: ZoneRecordType::Cname as i32,
                    value: "desktop.office.example.".into(),
                    ttl_seconds: Some(300),
                },
            ],
        }],
    }
}

fn store(welcome: bool, core: bool, dns: Option<DnsSpec>) -> StateStore {
    let mut caps = vec![
        capability::INSTANCES,
        capability::TUN,
        capability::ADMIN_CORES,
    ];
    if welcome {
        caps.push(capability::CONFIG_DNS);
    }
    let mut store = connected_store(&caps);
    store.default_core_version = "dns-fake".into();
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: "dns-fake".into(),
        cores: vec![CoreEntry {
            version: "dns-fake".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: if core {
                vec![capability::CONFIG_DNS.into()]
            } else {
                Vec::new()
            },
            ..Default::default()
        }],
    });
    let mut entry = make_entry(
        "dns-demo",
        "Office mesh",
        InstanceState::Stopped,
        ManagementAccess::Pending,
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.magic_dns = true;
    spec.dns = dns;
    spec.peers = vec!["tcp://relay.example.invalid:11010".into()];
    spec.mtu = 1400;
    store.instances.insert(entry.id.clone(), entry);
    store
}

fn harness(cx: &mut TestAppContext, store: StateStore) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    h.push_store(store, cx);
    let _ = h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-dns-demo", cx);
        w.click("btn-edit-dns-demo", cx);
        w.render_frame(cx);
    })
    .unwrap();
    h
}

fn apply(h: &TestHarness) -> Box<etd_app::ApplyDraft> {
    h.drain_commands()
        .into_iter()
        .find_map(|cmd| match cmd {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .expect("Apply draft")
}

#[gpui_kit::test]
fn dns_rows_require_welcome_and_exact_profile_and_clear_without_proof(cx: &mut TestAppContext) {
    let dns = sample_dns();
    let h = harness(cx, store(false, true, Some(dns.clone())));
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("editor-dns-domain").is_none());
        assert!(w.try_find("editor-dns-add-zone").is_none());
        assert!(w.try_find("editor-current-magic_dns_domain").is_some());
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    h.push_store(store(true, false, Some(dns.clone())), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-dns-domain").is_none());
    })
    .unwrap();
    let mut legacy = store(true, true, Some(dns.clone()));
    legacy.negotiated.as_mut().unwrap().minor = 1;
    h.push_store(legacy, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-dns-domain").is_none());
    })
    .unwrap();
    h.push_store(store(true, true, Some(dns.clone())), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-dns-domain").is_some());
        assert!(w.try_find("editor-dns-zone-0-record-2-value").is_some());
        assert!(w.try_find("editor-dns-suffix-warning").is_some());
        assert!(w.try_find("editor-dns-restart").is_some());
    })
    .unwrap();
    // Withdrawal locks all editing again, but removing the stored row is safe.
    h.push_store(store(false, false, Some(dns)), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-dns-domain").is_none());
        click_scrolled(w, "network-editor-scroll", "editor-dns-clear", cx);
        assert!(w.try_find("editor-dns-clear-pending").is_some());
        click_scrolled(w, "network-editor-scroll", "editor-dns-undo-clear", cx);
        assert!(w.try_find("editor-dns-clear-pending").is_none());
        assert!(w.try_find("editor-dns-clear").is_some());
        assert!(w.try_find("editor-dns-domain").is_none());
        click_scrolled(w, "network-editor-scroll", "editor-dns-clear", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let draft = apply(&h);
    assert!(draft.spec.get().dns.is_none());
    assert!(draft.spec.get().magic_dns);
    assert_eq!(draft.spec.get().mtu, 1400);
    assert_eq!(
        draft.spec.get().peers,
        ["tcp://relay.example.invalid:11010"]
    );
    let mut expected = SecretFreeSpec::new(draft.spec.get().clone());
    assert!(expected.declare_understood_capabilities(&[capability::CONFIG_DNS]));
    assert_eq!(
        draft.spec, expected,
        "clear must send the understood marker"
    );
}

#[gpui_kit::test]
fn dns_roundtrip_ttl_and_add_remove_preserve_typed_records(cx: &mut TestAppContext) {
    let mut expected = sample_dns();
    let h = harness(cx, store(true, true, Some(expected.clone())));
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-dns-clear", cx);
        click_scrolled(w, "network-editor-scroll", "editor-dns-undo-clear", cx);
        click_scrolled(w, "network-editor-scroll", "editor-dns-zone-0-ttl-300", cx);
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-add-record",
            cx,
        );
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-record-3-owner",
            cx,
        );
        w.input("alias", cx);
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-record-3-type",
            cx,
        );
        w.click("editor-dns-zone-0-record-3-type-item-2", cx);
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-record-3-value",
            cx,
        );
        w.input("desktop.office.example.", cx);
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-record-3-ttl-300",
            cx,
        );
        click_scrolled(
            w,
            "network-editor-scroll",
            "editor-dns-zone-0-record-2-remove",
            cx,
        );
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    expected.zones[0].ttl_seconds = Some(300);
    expected.zones[0].records[2].owner = "alias".into();
    let draft = apply(&h);
    assert_eq!(draft.spec.get().dns.as_ref(), Some(&expected));
    assert_eq!(draft.spec.get().mtu, 1400);
    assert_eq!(
        draft.spec.get().peers,
        ["tcp://relay.example.invalid:11010"]
    );
    let mut marker = SecretFreeSpec::new(draft.spec.get().clone());
    marker.declare_understood_capabilities(&[capability::CONFIG_DNS]);
    assert_eq!(draft.spec, marker);
}

#[gpui_kit::test]
fn dns_bare_suffix_and_magic_off_do_not_send_apply(cx: &mut TestAppContext) {
    let h = harness(cx, store(true, true, None));
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-dns-configure", cx);
        click_scrolled(w, "network-editor-scroll", "editor-dns-add-zone", cx);
        click_scrolled(w, "network-editor-scroll", "editor-dns-zone-0-origin", cx);
        w.input("com", cx);
        w.click("editor-submit-save", cx);
        assert!(w.try_find("editor-validation-error").is_some());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-magic-dns", cx);
        w.click("editor-submit-save", cx);
        assert!(w.try_find("editor-dns-magic-required").is_some());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
}

#[gpui_kit::test]
fn dns_fixed_host_reason_is_visible_at_editor_location(cx: &mut TestAppContext) {
    let mut state = store(true, true, Some(sample_dns()));
    state.operations.push(Operation {
        request_id: RequestId("dns-apply".into()),
        kind: OperationKind::Apply,
        instance: Some(InstanceId("dns-demo".into())),
        status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "invalid network spec: dns.zones[0].records[2].value: expected one CNAME target name".into(),
            ..Default::default()
        }))),
    });
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-dns-host-error").is_some());
        assert!(w.try_find_by_label("Enter one DNS target name.").is_some());
    })
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn capture_dns_screenshots() {
    use etd_app::AppBridge;
    use etd_ui::{MainView, UiController};
    use gpui_kit::{
        Bounds, HeadlessAppContext, WindowBounds, WindowOptions,
        platform::{current_headless_renderer, current_platform},
        px, size,
    };
    use std::{path::PathBuf, sync::Arc};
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
            let handle = cx.update(|cx| {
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
                controller.apply_store(store(true, true, Some(sample_dns())), cx);
                cx.set_reduce_motion(true);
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
                    |window, cx| cx.new(|cx| MainView::new(controller, window, cx)),
                )
                .unwrap();
                handle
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
                w.click("btn-select-instance-dns-demo", cx);
                w.click("btn-edit-dns-demo", cx);
                w.render_frame(cx);
                let anchor = "editor-dns-header";
                for _ in 0..8 {
                    let viewport = w.find("network-editor-scroll").bounds();
                    let bounds = w.find(anchor).bounds();
                    let delta = viewport.origin.y + px(12.) - bounds.origin.y;
                    if delta.abs() < px(2.) {
                        break;
                    }
                    w.scroll(
                        "network-editor-scroll",
                        gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), delta)),
                        cx,
                    );
                    w.render_frame(cx);
                }
                assert!(w.find(anchor).visible());
                assert!(w.find("editor-dns-domain").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-dns-editor-{locale}-{theme}.png")))
                .unwrap();
            // Capture the records below the fold as well, with all their typed values.
            cx.update_window(handle, |_, w, cx| {
                let anchor = "editor-dns-zone-0-record-0-owner";
                for _ in 0..8 {
                    let viewport = w.find("network-editor-scroll").bounds();
                    let bounds = w.find(anchor).bounds();
                    let delta = viewport.origin.y + px(12.) - bounds.origin.y;
                    if delta.abs() < px(2.) {
                        break;
                    }
                    w.scroll(
                        "network-editor-scroll",
                        gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), delta)),
                        cx,
                    );
                    w.render_frame(cx);
                }
                assert!(w.find(anchor).visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-dns-records-{locale}-{theme}.png")))
                .unwrap();
        }
    }
}
