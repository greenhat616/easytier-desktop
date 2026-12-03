//! WireGuard editor and device actions using public fake inventory only.
use super::harness::{
    FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store, make_entry,
};
use etd_app::{SecretFreeSpec, StateStore, UserCommand, pro::telemetry::LoadState};
use etd_contract::{
    EventCursor, HostMode, InstanceState, Role, capability,
    v1::{CoreEntry, CoreSupport, ListCoresResponse, ManagementAccess, PortalDevice, PortalSpec},
};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

fn store(welcome: bool, core: bool, running: bool) -> StateStore {
    let mut caps = vec![
        capability::INSTANCES,
        capability::TUN,
        capability::ADMIN_CORES,
        capability::PORTAL_CLAIM_CLIENT,
        capability::PORTAL_REGENERATE_KEY,
    ];
    if welcome {
        caps.push(capability::CONFIG_VPN_PORTAL);
    }
    let mut store = connected_store(&caps);
    store.connection_generation = Some(1);
    store.cursor = Some(EventCursor {
        stream_id: "stream-1".into(),
        ..Default::default()
    });
    store.default_core_version = "2.7.1".into();
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: "2.7.1".into(),
        cores: vec![CoreEntry {
            version: "2.7.1".into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: if core {
                vec![capability::CONFIG_VPN_PORTAL.into()]
            } else {
                Vec::new()
            },
            operation_capabilities: vec![
                capability::PORTAL_CLAIM_CLIENT.into(),
                capability::PORTAL_REGENERATE_KEY.into(),
            ],
            ..Default::default()
        }],
    });
    let mut entry = make_entry(
        "wg-demo",
        "Office mesh",
        if running {
            InstanceState::ReadyFull
        } else {
            InstanceState::Stopped
        },
        if running {
            ManagementAccess::Available
        } else {
            ManagementAccess::Pending
        },
        true,
    );
    let spec = entry.desired.as_mut().unwrap().spec.as_mut().unwrap();
    spec.ipv4 = Some(etd_contract::v1::network_spec::Ipv4::Ipv4Cidr(
        "10.20.0.1/24".into(),
    ));
    spec.vpn_portal = Some(PortalSpec {
        enabled: true,
        listen_socket: "192.168.50.2:51820".into(),
        key_generation: 2,
        devices: vec![
            PortalDevice {
                name: "laptop".into(),
                virtual_ipv4_cidr: "10.20.0.10/24".into(),
                groups: Vec::new(),
            },
            PortalDevice {
                name: "tablet".into(),
                virtual_ipv4_cidr: "10.20.0.11/24".into(),
                groups: Vec::new(),
            },
        ],
    });
    store.instances.insert(entry.id.clone(), entry);
    store
}

fn desired_spec(state: &mut StateStore) -> &mut etd_contract::NetworkSpec {
    state
        .instances
        .values_mut()
        .next()
        .unwrap()
        .desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
}

fn harness(cx: &mut TestAppContext, store: StateStore) -> TestHarness {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store, cx);
    let _ = h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-select-instance-wg-demo", cx);
        w.render_frame(cx);
    })
    .unwrap();
    h
}

#[gpui_kit::test]
fn saving_selects_the_out_of_network_device_and_marks_its_address(cx: &mut TestAppContext) {
    let mut state = store(true, true, false);
    let spec = desired_spec(&mut state);
    spec.vpn_portal.as_mut().unwrap().devices[1].virtual_ipv4_cidr = "10.21.0.11/32".into();
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-device-1-address").is_some());
        assert!(
            w.within("editor-row-vpn_portal_clients")
                .try_find_by_label("Choose a device address inside this network’s IPv4 range.")
                .is_some()
        );
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-address", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input("10.20.0.11/24", cx);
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
        .expect("corrected device can be saved");
    assert_eq!(
        draft.spec.get().vpn_portal.as_ref().unwrap().devices[1].virtual_ipv4_cidr,
        "10.20.0.11/24"
    );
}

#[gpui_kit::test]
fn legacy_device_fields_are_marked_when_enabled_and_preserved_when_disabled(
    cx: &mut TestAppContext,
) {
    let mut state = store(true, true, false);
    let portal = desired_spec(&mut state).vpn_portal.as_mut().unwrap();
    portal.enabled = false;
    let device = &mut portal.devices[1];
    device.name = "office_pc".into();
    device.virtual_ipv4_cidr = "10.20.0.11/32".into();
    device.groups = vec!["old-group".into()];
    let legacy_device = device.clone();
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        click_scrolled(w, "network-editor-scroll", "editor-wg-enabled", cx);
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-device-1-name").is_some());
        let row = w.within("editor-row-vpn_portal_clients");
        assert!(row.try_find_by_label("Use 1–63 ASCII letters, digits or hyphens. Start and end with a letter or digit.").is_some());
        assert!(row.try_find_by_label("Choose an address between the network and broadcast addresses of the device’s prefix. /31 and /32 leave no usable address.").is_some());
        assert!(w.try_find("editor-wg-groups-error").is_some());
    }).unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-wg-enabled", cx);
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
        .expect("disabled portal keeps the legacy inventory");
    let portal = draft.spec.get().vpn_portal.as_ref().unwrap();
    assert!(!portal.enabled);
    assert_eq!(portal.devices[1], legacy_device);
}

#[gpui_kit::test]
fn host_name_refusal_marks_the_named_device_with_the_enabled_rule(cx: &mut TestAppContext) {
    use etd_app::{Failure, Operation, OperationKind, OperationStatus};
    use etd_client::CallError;
    use etd_contract::{ErrorCode, ErrorDetail, InstanceId, RequestId};
    let mut state = store(true, true, false);
    state.operations.push(Operation {
        request_id: RequestId("device-name".into()),
        instance: Some(InstanceId("wg-demo".into())),
        kind: OperationKind::Apply,
        status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "invalid network spec: vpn_portal.devices[1].name must contain 1–64 ASCII letters, digits, dots, underscores or hyphens".into(),
            ..Default::default()
        }))),
    });
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-device-1-error").is_some());
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-select", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-device-1-name").is_some());
        assert!(w.within("editor-row-vpn_portal_clients").try_find_by_label(
            "Use 1–63 ASCII letters, digits or hyphens. Start and end with a letter or digit."
        ).is_some());
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-address", cx);
        w.press("end", cx);
        w.input("0", cx);
        w.render_frame(cx);
        let name_error =
            "Use 1–63 ASCII letters, digits or hyphens. Start and end with a letter or digit.";
        assert!(
            w.within("editor-row-vpn_portal_clients")
                .try_find_by_label(name_error)
                .is_some()
        );
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-name", cx);
        w.press("end", cx);
        w.input("2", cx);
        assert!(
            w.find("editor-wg-device-1-name")
                .value()
                .is_some_and(|v| v.contains('2'))
        );
    })
    .unwrap();
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.within("editor-row-vpn_portal_clients").try_find_by_label(
            "Use 1–63 ASCII letters, digits or hyphens. Start and end with a letter or digit."
        ).is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn an_oversized_enabled_inventory_can_be_reduced_and_saved(cx: &mut TestAppContext) {
    let mut state = store(true, true, false);
    let portal = desired_spec(&mut state).vpn_portal.as_mut().unwrap();
    portal.devices = (0..65)
        .map(|i| PortalDevice {
            name: format!("client-{i}"),
            virtual_ipv4_cidr: format!("10.20.0.{}/24", i + 2),
            groups: Vec::new(),
        })
        .collect();
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        assert_eq!(w.find("editor-wg-add-device").disabled(), Some(true));
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-devices-error").is_some());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-0-remove", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-devices-error").is_none());
        assert!(w.try_find("editor-wg-limit").is_some());
        assert_eq!(w.find("editor-wg-add-device").disabled(), Some(true));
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
        .expect("64 devices can be saved");
    assert_eq!(
        draft.spec.get().vpn_portal.as_ref().unwrap().devices.len(),
        64
    );
}

#[gpui_kit::test]
fn enabling_wireguard_requires_an_effective_network_secret(cx: &mut TestAppContext) {
    let mut state = store(true, true, false);
    desired_spec(&mut state).network_secret_set = false;
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        w.click("editor-submit-save", cx);
        assert!(w.try_find("editor-wg-secret-error").is_some());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::Apply(_)))
    );
    cx.update_window(h.window, |_, w, cx| {
        click_scrolled(w, "network-editor-scroll", "secret-mode-1", cx);
        click_scrolled(w, "network-editor-scroll", "secret-mode-replacement", cx);
        w.input(&etd_app::new_instance_id().0, cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    assert!(
        h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::Apply(_)))
    );
}

#[gpui_kit::test]
fn renaming_the_network_requires_a_new_secret_for_wireguard(cx: &mut TestAppContext) {
    let h = harness(cx, store(true, true, false));
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-secret-error").is_none());
        click_scrolled(w, "network-editor-scroll", "editor-network-name", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input("renamed-office", cx);
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-secret-error").is_some());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::Apply(_)))
    );
}

#[gpui_kit::test]
fn a_removed_group_can_be_replaced_with_a_declared_acl_group(cx: &mut TestAppContext) {
    let mut state = store(true, true, false);
    let acl = capability::CONFIG_ACL;
    state
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .push(acl.into());
    let LoadState::Loaded(catalog) = &mut state.cores else {
        unreachable!()
    };
    catalog.cores[0].config_capabilities.push(acl.into());
    let spec = desired_spec(&mut state);
    spec.acl = Some(etd_contract::v1::AclPolicy {
        declares: vec![etd_contract::v1::AclDeclaration {
            name: "office".into(),
            secret_set: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    spec.vpn_portal.as_mut().unwrap().devices[1].groups = vec!["removed".into()];
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        w.click("editor-submit-save", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-groups-error").is_some());
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-group-1", cx);
        click_scrolled(w, "network-editor-scroll", "editor-wg-device-1-group-0", cx);
        w.click("editor-submit-save", cx);
    })
    .unwrap();
    let draft = h
        .drain_commands()
        .into_iter()
        .find_map(|c| match c {
            UserCommand::Apply(draft) => Some(draft),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        draft.spec.get().vpn_portal.as_ref().unwrap().devices[1].groups,
        ["office"]
    );
}

#[gpui_kit::test]
fn correcting_the_dhcp_range_validates_devices_against_the_new_value(cx: &mut TestAppContext) {
    let mut state = store(true, true, false);
    let cap = capability::CONFIG_DHCP_IPV4_CIDR;
    state
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .push(cap.into());
    let LoadState::Loaded(catalog) = &mut state.cores else {
        unreachable!()
    };
    catalog.cores[0].config_capabilities.push(cap.into());
    let spec = desired_spec(&mut state);
    spec.ipv4 = Some(etd_contract::v1::network_spec::Ipv4::Dhcp(true));
    spec.dhcp_ipv4_cidr = Some("10.21.0.0/24".into());
    let h = harness(cx, state);
    cx.update_window(h.window, |_, w, cx| {
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        click_scrolled(w, "network-editor-scroll", "editor-dhcp-ipv4-cidr", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input("10.20.0.0/24", cx);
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
        .expect("devices fit the edited DHCP network");
    assert_eq!(
        draft.spec.get().dhcp_ipv4_cidr.as_deref(),
        Some("10.20.0.0/24")
    );
    assert_eq!(
        draft.spec.get().vpn_portal.as_ref().unwrap().devices.len(),
        2
    );
}

#[gpui_kit::test]
fn editor_requires_proof_and_clear_is_understood_after_withdrawal(cx: &mut TestAppContext) {
    let h = harness(cx, store(false, true, false));
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("tab-wireguard").is_none());
        w.click("btn-edit-wg-demo", cx);
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-listen").is_none());
    })
    .unwrap();
    h.push_store(store(true, false, false), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-listen").is_none());
    })
    .unwrap();
    h.push_store(store(true, true, false), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-listen").is_some());
        assert!(w.try_find("editor-wg-add-device").is_some());
    })
    .unwrap();
    let mut user = store(true, true, false);
    user.negotiated.as_mut().unwrap().host_mode = HostMode::User;
    h.push_store(user, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("editor-wg-listen").is_none());
    })
    .unwrap();
    h.push_store(store(false, false, false), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        click_scrolled(w, "network-editor-scroll", "editor-wg-clear", cx);
        assert!(w.try_find("editor-wg-clear-pending").is_some());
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
        .expect("apply");
    assert!(draft.spec.get().vpn_portal.is_none());
    let mut understood = SecretFreeSpec::new(draft.spec.get().clone());
    assert!(understood.declare_understood_capabilities(&[capability::CONFIG_VPN_PORTAL]));
    assert_eq!(draft.spec, understood);
}

#[gpui_kit::test]
fn claim_confirmation_is_session_bound_and_only_admin_can_send(cx: &mut TestAppContext) {
    let h = harness(cx, store(true, true, true));
    cx.update_window(h.window, |_, w, cx| {
        w.click("tab-wireguard", cx);
        w.render_frame(cx);
        w.click("wireguard-claim-0", cx);
        assert!(w.find("wireguard-confirmation-primary").visible());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ClaimPortalClient { .. }))
    );
    let mut revoked = store(true, true, true);
    revoked.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(revoked, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("wireguard-confirmation-primary").is_none());
        w.click("wireguard-claim-0", cx);
        assert!(w.try_find("wireguard-confirmation-primary").is_none());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ClaimPortalClient { .. }))
    );
    h.push_store(store(true, true, true), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        w.click("wireguard-claim-0", cx);
        w.click("wireguard-confirmation-primary", cx);
        w.click("tab-overview", cx);
        w.render_frame(cx);
        assert!(w.try_find("wireguard-config-preview").is_none());
    })
    .unwrap();
    let commands = h.drain_commands();
    assert_eq!(
        commands
            .iter()
            .filter(|cmd| matches!(cmd, UserCommand::ClaimPortalClient { .. }))
            .count(),
        1
    );
}

#[gpui_kit::test]
fn rotation_confirmation_requires_stopped_clean_network(cx: &mut TestAppContext) {
    let h = harness(cx, store(true, true, false));
    cx.update_window(h.window, |_, w, cx| {
        w.click("tab-wireguard", cx);
        w.render_frame(cx);
        w.click("wireguard-rotate", cx);
        assert!(w.find("wireguard-confirmation-primary").visible());
    })
    .unwrap();
    let mut dirty = store(true, true, false);
    dirty
        .instances
        .values_mut()
        .next()
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .open_residues = 1;
    h.push_store(dirty, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("wireguard-confirmation-primary").is_none());
        w.click("wireguard-rotate", cx);
        assert!(w.try_find("wireguard-confirmation-primary").is_none());
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::RegeneratePortalServerKey { .. }))
    );
    h.push_store(store(true, true, false), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        w.click("wireguard-rotate", cx);
        w.click("wireguard-confirmation-primary", cx);
    })
    .unwrap();
    assert_eq!(
        h.drain_commands()
            .iter()
            .filter(|cmd| matches!(cmd, UserCommand::RegeneratePortalServerKey { .. }))
            .count(),
        1
    );
}

#[gpui_kit::test]
fn claim_refresh_keeps_the_page_but_hides_actions_and_revocation_clears_delivery(
    cx: &mut TestAppContext,
) {
    let h = harness(cx, store(true, true, true));
    cx.update_window(h.window, |_, w, cx| {
        w.click("tab-wireguard", cx);
        w.click("wireguard-claim-0", cx);
        w.click("wireguard-confirmation-primary", cx);
    })
    .unwrap();
    // Retain the fake actor's sender without returning any configuration.
    let commands = h.drain_commands();
    assert!(
        commands
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ClaimPortalClient { .. }))
    );
    let mut refreshing = store(true, true, true);
    refreshing.sync = etd_app::SyncState::Stale;
    h.push_store(refreshing.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("tab-wireguard").selected(), Some(true));
        assert!(w.find("page-wireguard").visible());
        assert!(w.try_find("wireguard-claim-0").is_none());
        assert!(w.try_find("wireguard-config-preview").is_none());
    })
    .unwrap();
    h.push_store(store(true, true, true), cx);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("wireguard-claim-0").disabled(), Some(true));
    })
    .unwrap();
    refreshing.negotiated.as_mut().unwrap().role = Role::Viewer;
    h.push_store(refreshing, cx);
    // A synchronized administrative view may issue a new confirmation, never
    // restore the abandoned one-time delivery.
    h.push_store(store(true, true, true), cx);
    cx.update_window(h.window, |_, w, _| {
        assert_ne!(w.find("wireguard-claim-0").disabled(), Some(true));
        assert!(w.try_find("wireguard-config-preview").is_none());
    })
    .unwrap();
    drop(commands);
}

#[gpui_kit::test]
fn revoked_claim_can_check_only_receipt_after_admin_returns(cx: &mut TestAppContext) {
    use etd_app::{Failure, Operation, OperationKind, OperationStatus};
    use etd_client::CallError;
    use etd_contract::{InstanceId, Receipt, RequestId};
    let mut state = store(true, true, true);
    state.negotiated.as_mut().unwrap().role = Role::Viewer;
    state.operations.push(Operation {
        request_id: RequestId("receipt-only".into()),
        instance: Some(InstanceId("wg-demo".into())),
        kind: OperationKind::ClaimPortalClient,
        status: OperationStatus::Unconfirmed(Failure::Call(CallError::PermissionDenied {
            required: Role::Admin,
        })),
    });
    let h = harness(cx, state.clone());
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("btn-op-retry-receipt-only").disabled(), Some(true));
    })
    .unwrap();
    state.negotiated.as_mut().unwrap().role = Role::Admin;
    h.push_store(state.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert_ne!(w.find("btn-op-retry-receipt-only").disabled(), Some(true));
        w.click("btn-op-retry-receipt-only", cx);
    })
    .unwrap();
    let commands = h.drain_commands();
    assert!(
        commands
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::RetryOperation(id) if id.0 == "receipt-only"))
    );
    assert!(
        !commands
            .iter()
            .any(|cmd| matches!(cmd, UserCommand::ClaimPortalClient { .. }))
    );
    state.operations[0].status = OperationStatus::Accepted(Receipt {
        request_id: "receipt-only".into(),
        ..Default::default()
    });
    h.push_store(state, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("operation-receipt-only").visible());
        assert!(w.try_find("btn-op-retry-receipt-only").is_none());
        assert!(w.try_find("wireguard-config-preview").is_none());
    })
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn capture_wg_screenshots() {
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
                controller.apply_store(store(true, true, true), cx);
                cx.set_reduce_motion(true);
                let view_controller = controller.clone();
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
                    |window, cx| cx.new(|cx| MainView::new(view_controller, window, cx)),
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
                w.click("btn-select-instance-wg-demo", cx);
                w.click("btn-edit-wg-demo", cx);
                w.render_frame(cx);
                let anchor = "editor-wireguard-header";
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
                assert!(w.find("editor-wg-listen").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-wg-editor-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("btn-select-instance-wg-demo", cx);
                w.render_frame(cx);
                w.click("tab-wireguard", cx);
                w.render_frame(cx);
                assert!(w.find("wireguard-claim-0").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-wg-devices-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("wireguard-claim-0", cx);
                w.render_frame(cx);
                assert!(w.find("wireguard-confirmation-primary").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-wg-confirm-{locale}-{theme}.png")))
                .unwrap();
            cx.update_window(handle, |_, w, cx| {
                w.click("wireguard-confirmation-close", cx);
                controller.apply_store(store(true, true, false), cx);
                w.render_frame(cx);
                w.click("wireguard-rotate", cx);
                w.render_frame(cx);
                assert!(w.find("wireguard-confirmation-primary").visible());
            })
            .unwrap();
            cx.capture_screenshot(handle)
                .unwrap()
                .save(output.join(format!("cb-wg-rotate-{locale}-{theme}.png")))
                .unwrap();
        }
    }
}
