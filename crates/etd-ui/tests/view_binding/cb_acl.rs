//! Access policy editing against a verified fake kernel and in-memory room.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, make_entry,
};
use etd_app::{
    AclSecretInput, Failure, Operation, OperationKind, OperationStatus, StateStore, UserCommand,
    pro::telemetry::LoadState, ui_prefs::UiMode,
};
use etd_client::CallError;
use etd_contract::{
    ErrorCode, InstanceId, InstanceState, RequestId, capability,
    v1::{
        AclChain, AclDeclaration, AclDirection, AclPolicy, AclProtocol, AclRule, AclVerdict,
        CoreEntry, CoreSupport, ErrorDetail, ListCoresResponse, ManagementAccess, PortRange,
    },
};
use gpui_kit::{
    App, AppContext as _, ScrollDelta, TestAppContext, Window, point, px, test::TestWindowExt as _,
};
const SCROLL: &str = "network-editor-scroll";
const ID: &str = "access-lab";
fn id() -> InstanceId {
    InstanceId(ID.into())
}
fn rules() -> AclPolicy {
    AclPolicy {
        chains: vec![AclChain {
            name: "Office inbound".into(),
            direction: AclDirection::In as i32,
            enabled: true,
            default_action: AclVerdict::Drop as i32,
            rules: vec![
                AclRule {
                    name: "Office HTTPS".into(),
                    priority: Some(100),
                    enabled: true,
                    protocol: AclProtocol::Tcp as i32,
                    action: AclVerdict::Allow as i32,
                    destination_ports: vec![PortRange {
                        first: 443,
                        last: 443,
                    }],
                    source_cidrs: vec!["192.0.2.0/24".into()],
                    packets_per_second: 250,
                    burst: 50,
                    stateful: true,
                    ..Default::default()
                },
                AclRule {
                    name: "Block other traffic".into(),
                    priority: Some(10),
                    enabled: true,
                    protocol: AclProtocol::Any as i32,
                    action: AclVerdict::Drop as i32,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        declares: vec![AclDeclaration {
            name: "office".into(),
            secret_set: true,
            ..Default::default()
        }],
        members: vec!["office".into()],
    }
}
fn fixture(supported: bool, policy: Option<AclPolicy>) -> StateStore {
    let caps = if supported {
        vec![capability::CONFIG_ACL.into()]
    } else {
        vec![]
    };
    let mut s = connected_store(&[
        capability::INSTANCES,
        capability::ADMIN_CORES,
        capability::TUN,
        capability::CONFIG_ACL,
    ]);
    s.default_core_version = "2.7.1".into();
    s.connection_generation = Some(1);
    s.cores = LoadState::Loaded(ListCoresResponse {
        default_version: "2.7.1".into(),
        cores: vec![CoreEntry {
            version: "2.7.1".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: caps,
            ..Default::default()
        }],
    });
    let mut e = make_entry(
        ID,
        "Office mesh",
        InstanceState::Stopped,
        ManagementAccess::Available,
        true,
    );
    let spec = e.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.acl = policy;
    spec.network_name = "office".into();
    spec.peers = vec!["tcp://192.0.2.2:11010".into()];
    s.instances.insert(id(), e);
    s
}
fn rejection(s: &mut StateStore) {
    s.operations.push(Operation {
        request_id: RequestId("acl-error".into()),
        kind: OperationKind::Apply,
        instance: Some(id()),
        status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "invalid spec: acl.chains[0].rules[1].priority duplicates rules[0].priority"
                .into(),
            ..Default::default()
        }))),
    });
}
fn open(w: &mut Window, cx: &mut App) {
    w.render_frame(cx);
    w.click("btn-select-instance-access-lab", cx);
    w.click("btn-edit-access-lab", cx);
    w.render_frame(cx);
}
fn reveal(w: &mut Window, scroll: &'static str, anchor: &'static str, cx: &mut App) {
    w.render_frame(cx);
    let top = w.find(scroll).bounds().top().max(px(0.));
    let delta = top - w.find(anchor).bounds().top();
    w.scroll(scroll, ScrollDelta::Pixels(point(px(0.), delta)), cx);
    w.render_frame(cx);
}
fn setup(cx: &mut TestAppContext, s: StateStore) -> TestHarness {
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
fn reordering_changes_effective_priority_and_keeps_host_group(cx: &mut TestAppContext) {
    let h = setup(cx, fixture(true, Some(rules())));
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, SCROLL, "acl-down", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let draft = h
        .drain_commands()
        .into_iter()
        .find_map(|c| {
            if let UserCommand::Apply(d) = c {
                Some(d)
            } else {
                None
            }
        })
        .unwrap();
    let p = draft.spec.get().acl.as_ref().unwrap();
    let first = &p.chains[0].rules[0];
    assert_eq!(
        (first.name.as_str(), first.priority),
        ("Block other traffic", Some(100))
    );
    assert!(matches!(
        draft.extended_secrets.acl.get("office"),
        Some(AclSecretInput::Keep)
    ));
    assert!(p.declares[0].secret.is_none());
}
#[gpui_kit::test]
fn locked_policy_can_be_explicitly_removed(cx: &mut TestAppContext) {
    let h = setup(cx, fixture(false, Some(rules())));
    cx.update_window(h.window, |_, w, cx| {
        reveal(w, SCROLL, "editor-row-acl", cx);
        assert!(w.try_find("acl-add-rule").is_none());
        click_scrolled(w, SCROLL, "acl-clear", cx);
        click_scrolled(w, SCROLL, "acl-undo-clear", cx);
        assert!(w.try_find("acl-add-rule").is_none());
        click_scrolled(w, SCROLL, "acl-clear", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let draft = h
        .drain_commands()
        .into_iter()
        .find_map(|c| {
            if let UserCommand::Apply(d) = c {
                Some(d)
            } else {
                None
            }
        })
        .unwrap();
    assert!(draft.spec.get().acl.is_none());
    assert!(draft.extended_secrets.acl.is_empty());
    let mut expected = etd_app::SecretFreeSpec::new(draft.spec.get().clone());
    assert!(expected.declare_understood_capabilities(&[capability::CONFIG_ACL]));
    assert_eq!(draft.spec, expected);
}
#[gpui_kit::test]
fn legacy_host_has_no_clear_action(cx: &mut TestAppContext) {
    let mut s = fixture(true, Some(rules()));
    s.negotiated.as_mut().unwrap().minor = 1;
    let h = setup(cx, s);
    cx.update_window(h.window, |_, w, cx| {
        reveal(w, SCROLL, "editor-row-acl", cx);
        assert!(w.try_find("acl-clear").is_none());
        assert!(w.try_find("acl-add-rule").is_none());
    })
    .unwrap();
}
#[gpui_kit::test]
fn new_rule_starts_disabled_until_explicitly_enabled(cx: &mut TestAppContext) {
    let h = setup(cx, fixture(true, Some(rules())));
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, SCROLL, "acl-add-rule", cx);
        reveal(w, SCROLL, "acl-rule-enabled", cx);
        assert_eq!(w.find("acl-rule-enabled").checked(), Some(false));
        w.click("acl-rule-enabled", cx);
        assert_eq!(w.find("acl-rule-enabled").checked(), Some(true));
    })
    .unwrap();
}
#[gpui_kit::test]
fn located_host_rejection_uses_chain_and_rule_numbers(cx: &mut TestAppContext) {
    let mut s = fixture(true, Some(rules()));
    rejection(&mut s);
    let h = setup(cx, s);
    cx.update_window(h.window, |_, w, cx| {
        reveal(w, SCROLL, "editor-rejected-acl", cx);
        let error = w.find("editor-rejected-acl");
        let msg = error.label().unwrap();
        assert!(msg.contains("Chain 1, rule 2"));
        assert!(msg.contains("different priority"));
        assert!(!msg.contains("acl."));
    })
    .unwrap();
}
#[gpui_kit::test]
fn changed_room_prompts_then_opens_same_network_draft(cx: &mut TestAppContext) {
    let h = super::simple::harness(cx);
    cx.update(|cx| {
        h.controller.model.update(cx, |m, cx| {
            m.simple_instance = Some(id());
            cx.notify();
        })
    });
    h.push_store(fixture(true, Some(rules())), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-room", cx);
        w.press("ctrl-a", cx);
        w.input("office-next", cx);
        w.click("simple-primary", cx);
        assert!(w.try_find("simple-acl-prompt").is_some());
        w.click("simple-acl-open", cx);
        w.render_frame(cx);
        assert_eq!(h.view.read(cx).editor.editing_instance, Some(id()));
        assert_eq!(h.controller.model.read(cx).mode, Some(UiMode::Pro));
        w.click("editor-submit-save", cx);
        assert!(
            h.view
                .read(cx)
                .editor
                .validation_error
                .as_ref()
                .unwrap()
                .contains("1")
        );
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::Apply(_) | UserCommand::ConnectSimple { .. }))
    );
}
#[gpui_kit::test]
fn imported_groups_require_a_fresh_secret_or_explicit_removal(cx: &mut TestAppContext) {
    use gpui_kit::test::TestQueryExt as _;
    let h = TestHarness::new(
        cx,
        Box::new(FakeTray::available().0),
        FakeInstaller::ok().0,
        false,
    );
    let mut s = fixture(true, None);
    s.instances.clear();
    let mut policy = rules();
    policy.members.clear();
    s.profiles.push(etd_app::Profile {
        instance_id: id(),
        spec: etd_contract::NetworkSpec {
            network_name: "import".into(),
            acl: Some(policy),
            ..Default::default()
        },
        updated_at: Default::default(),
    });
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-load-profile-access-lab", cx);
        click_scrolled(w, SCROLL, "secret-mode-1", cx);
        w.click("editor-submit-save", cx);
        assert!(h.view.read(cx).editor.validation_error.is_some());
        reveal(w, SCROLL, "acl-add-group", cx);
        assert!(
            w.within("editor-row-acl")
                .try_find_by_label("Keep existing")
                .is_none()
        );
        let remove = w
            .find_by_label("Remove declaration")
            .path()
            .last()
            .unwrap()
            .clone();
        let top = w.find(SCROLL).bounds().top();
        w.scroll(
            SCROLL,
            ScrollDelta::Pixels(point(px(0.), top - w.find(remove.clone()).bounds().top())),
            cx,
        );
        w.click(remove, cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let d = h
        .drain_commands()
        .into_iter()
        .find_map(|c| {
            if let UserCommand::Apply(d) = c {
                Some(d)
            } else {
                None
            }
        })
        .unwrap();
    assert!(d.extended_secrets.acl.is_empty());
    assert!(d.spec.get().acl.as_ref().unwrap().declares.is_empty());
}
#[gpui_kit::test]
fn editor_locks_on_downgrade_and_recovers_a_redacted_rule_list(cx: &mut TestAppContext) {
    let mut s = fixture(true, Some(rules()));
    let h = setup(cx, s.clone());
    s.negotiated.as_mut().unwrap().role = etd_contract::Role::Viewer;
    h.push_store(s, cx);
    cx.update_window(h.window, |_, w, cx| {
        reveal(w, SCROLL, "acl-rule-enabled", cx);
        assert_eq!(w.find("acl-rule-enabled").disabled(), Some(true));
        assert!(w.try_find("acl-clear").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn group_replacement_is_one_shot_and_drop_refuses_a_shared_rate(cx: &mut TestAppContext) {
    let h = setup(cx, fixture(true, Some(rules())));
    let synthetic = etd_app::new_instance_id().0;
    cx.update_window(h.window, |_, w, cx| {
        reveal(w, SCROLL, "acl-rule-enabled", cx);
        w.click(("acl-verdict", AclVerdict::Drop as usize), cx);
        assert!(
            h.view
                .read(cx)
                .editor
                .validation_error
                .as_ref()
                .unwrap()
                .contains("Drop")
        );
        reveal(w, SCROLL, "acl-add-group", cx);
        let replace = w
            .within("editor-row-acl")
            .find_by_label("Enter the new secret")
            .path()
            .last()
            .unwrap()
            .clone();
        click_element(w, replace, cx);
        let field = w.within("editor-row-acl").find_by_label("Group secret");
        assert!(field.value().is_none());
        let input = field.path().iter().find(|id| matches!(id, gpui_kit::ElementId::NamedInteger(name, _) if name.as_ref() == "acl-group-secret")).unwrap().clone();
        click_element(w, input, cx);
        w.input(&synthetic, cx);
        assert!(
            w.within("editor-row-acl")
                .find_by_label("Group secret")
                .value()
                .is_none()
        );
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let d = h
        .drain_commands()
        .into_iter()
        .find_map(|c| {
            if let UserCommand::Apply(d) = c {
                Some(d)
            } else {
                None
            }
        })
        .unwrap();
    assert!(
        matches!(d.extended_secrets.acl.get("office"),Some(AclSecretInput::Set(v)) if v==&etd_app::Secret::new(synthetic))
    );
    assert!(
        d.spec.get().acl.as_ref().unwrap().declares[0]
            .secret
            .is_none()
    );
}

fn click_element(w: &mut Window, id: gpui_kit::ElementId, cx: &mut App) {
    let top = w.find(SCROLL).bounds().top();
    w.scroll(
        SCROLL,
        ScrollDelta::Pixels(point(px(0.), top - w.find(id.clone()).bounds().top())),
        cx,
    );
    w.click(id, cx);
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
        for (state, anchor) in [
            ("empty", "acl-create"),
            ("rules", "acl-chain-name"),
            ("reorder", "acl-down"),
            ("error", "editor-rejected-acl"),
            ("viewer", "acl-chain-name"),
            ("locked", "editor-row-acl"),
        ] {
            let mut s = fixture(state != "locked", (state != "empty").then(rules));
            if state == "error" {
                rejection(&mut s);
            }
            app.update(|cx| {
                ctrl.apply_store(StateStore::default(), cx);
                ctrl.apply_store(s.clone(), cx);
                ctrl.select_instance(None, cx);
                cx.refresh_windows();
            });
            app.update_window(handle, |_, w, cx| open(w, cx)).unwrap();
            if state == "viewer" {
                s.negotiated.as_mut().unwrap().role = etd_contract::Role::Viewer;
                app.update(|cx| ctrl.apply_store(s, cx));
            }
            app.update_window(handle, |_, w, cx| {
                if state == "reorder" {
                    click_scrolled(w, SCROLL, "acl-down", cx);
                }
                reveal(w, SCROLL, "editor-row-acl", cx);
                w.scroll(SCROLL, ScrollDelta::Pixels(point(px(0.), px(62.))), cx);
                w.render_frame(cx);
                assert!(w.find(anchor).visible(), "{state} {locale} {theme}");
            })
            .unwrap();
            app.capture_screenshot(handle)
                .unwrap()
                .save(out.join(format!("acl-{state}-{locale}-{theme}.png")))
                .unwrap();
        }
        app.update(|cx| {
            ctrl.model.update(cx, |m, cx| {
                m.mode = Some(UiMode::Simple);
                m.simple_settings = false;
                m.service_installed = true;
                m.simple_instance = Some(id());
                cx.notify();
            });
            ctrl.apply_store(fixture(true, Some(rules())), cx);
        });
        app.update_window(handle, |_, w, cx| {
            w.render_frame(cx);
            w.click("simple-room", cx);
            w.press("ctrl-a", cx);
            w.input("office-next", cx);
            w.click("simple-primary", cx);
            w.render_frame(cx);
            assert!(w.find("simple-acl-prompt").visible());
        })
        .unwrap();
        app.capture_screenshot(handle)
            .unwrap()
            .save(out.join(format!("acl-room-{locale}-{theme}.png")))
            .unwrap();
        app.update(|cx| {
            ctrl.model.update(cx, |m, cx| {
                m.mode = Some(UiMode::Pro);
                m.simple_settings = false;
                cx.notify();
            })
        });
    }
    etd_ui::i18n::init(Some("en"));
    app.update(|cx| cx.refresh_windows());
}
