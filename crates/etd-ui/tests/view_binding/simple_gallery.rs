//! Offscreen captures of the product at its simple-mode window sizes.
//! Store snapshots drive the real views. The native tray cannot open in this
//! renderer, so S6 draws the menu received by the fake backend as a Fluent menu.
use super::harness::{FakeInstaller, FakeTray, connected_store, make_entry};
use etd_app::{
    AppBridge, Failure, HostLink, LaunchFailure, LaunchFailureKind, Operation, OperationKind,
    OperationStatus, StateStore, SyncState, TrayMenu, WatchedInstance,
    launcher_session::{HostChoice, UiElevation},
    simple::SimpleView,
};
use etd_contract::{
    ErrorCode, ErrorDetail, HostMode, HostPhase, InstanceId, InstanceState, RequestId, capability,
    v1::{ManagementAccess, Node},
};
use etd_ui::{
    MainView, UiController,
    kit::menus::{MenuEntry, MenuItem, menu_content},
};
use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, ClipboardItem, Context, HeadlessAppContext,
    IntoElement, ParentElement as _, Render, Styled as _, Window, WindowBounds, WindowOptions,
    component::ActiveTheme as _,
    div,
    platform::{current_headless_renderer, current_platform},
    px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
};

const ROOM_ID: &str = "34efaac9-5534-4527-9aae-85f6a974b10a";
const ROOM_NAME: &str = "Weekend LAN";

fn room_store(state: InstanceState) -> StateStore {
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    let access = if state == InstanceState::ReadyBasic {
        ManagementAccess::Pending
    } else {
        ManagementAccess::Available
    };
    let mut room = make_entry(ROOM_ID, ROOM_NAME, state, access, false);
    let form = SimpleView::new_room(ROOM_NAME.into(), "Desk".into());
    room.desired.as_mut().unwrap().spec = Some(form.create_spec(None).0);
    let status = room.status.as_mut().unwrap();
    status.interface_name = "etd0".into();
    status.addresses = if matches!(state, InstanceState::ReadyBasic | InstanceState::ReadyFull) {
        vec!["10.126.126.3/24".into()]
    } else {
        Vec::new()
    };
    store.instances.insert(room.id.clone(), room);
    if state == InstanceState::ReadyFull {
        let mut watched = WatchedInstance::new(InstanceId(ROOM_ID.into()));
        watched.nodes = Some(
            [
                ("Desk", 3, 0, 0),
                ("Luna", 5, 1, 18_000),
                ("Kai", 7, 2, 42_000),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (name, ip, cost, latency_us))| Node {
                peer_id: i as u32 + 1,
                hostname: name.into(),
                ipv4_cidr: format!("10.126.126.{ip}/24"),
                cost,
                latency_us,
                is_self: i == 0,
                tunnels: if cost == 1 {
                    vec!["udp".into()]
                } else {
                    Vec::new()
                },
                ..Default::default()
            })
            .collect(),
        );
        store.watched = Some(watched);
    }
    store
}

fn no_host() -> StateStore {
    StateStore {
        link: HostLink::NoHost,
        ..Default::default()
    }
}

fn window_options(width: f32, height: f32) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
            Default::default(),
            size(px(width), px(height)),
        ))),
        focus: false,
        show: false,
        ..Default::default()
    }
}

struct TrayPreview(TrayMenu);

impl Render for TrayPreview {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entries = self
            .0
            .items
            .iter()
            .map(|item| {
                MenuEntry::Item(
                    MenuItem::new(item.id.clone(), item.label.clone()).disabled(!item.enabled),
                )
            })
            .collect();
        div().size_full().bg(cx.theme().popover).child(menu_content(
            "simple-gallery-tray",
            entries,
            320.,
            cx,
        ))
    }
}

struct Capture<'a> {
    app: HeadlessAppContext,
    main: AnyWindowHandle,
    controller: UiController,
    // The bridge stays connected, but no actor or host runs for a capture.
    _commands: async_channel::Receiver<etd_app::UserCommand>,
    tray: Arc<Mutex<TrayMenu>>,
    output: Option<&'a Path>,
    locale: &'a str,
}

impl<'a> Capture<'a> {
    fn new(locale: &'a str, output: Option<&'a Path>) -> Self {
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
        let (commands, commands_rx) = async_channel::unbounded();
        let (_states_tx, states) = async_channel::bounded(1);
        let (fake_tray, _, _) = FakeTray::available();
        let tray = fake_tray.menu.clone();
        let (installer, _) = FakeInstaller::ok();
        let (controller, main) = app.update(|cx| {
            gpui_kit::init(cx);
            etd_ui::theme::install_palette(cx);
            cx.set_reduce_motion(true);
            let language = if locale == "zh-CN" { locale } else { "en" };
            etd_ui::i18n::init(Some(language));
            etd_ui::i18n::pseudo::set(locale == "pseudo");
            let controller = UiController::new_for_window(
                AppBridge { commands, states },
                None,
                Box::new(fake_tray),
                installer,
                false,
                Rc::new(|_| {}),
                cx,
            );
            controller.model.update(cx, |m, _| {
                m.mode = None;
                m.ui_elevation = Some(UiElevation::Limited);
            });
            controller.apply_store(no_host(), cx);
            let (main, _) = gpui_kit::open_window(window_options(360., 620.), cx, |window, cx| {
                cx.new(|cx| MainView::new(controller.clone(), window, cx))
            })
            .unwrap();
            (controller, main)
        });
        Self {
            app,
            main,
            controller,
            _commands: commands_rx,
            tray,
            output,
            locale,
        }
    }

    fn click(&mut self, id: &'static str) {
        self.app
            .update_window(self.main, |_, window, cx| {
                window.render_frame(cx);
                window.click(id, cx);
            })
            .unwrap();
        self.app.run_until_parked();
    }

    fn store(&mut self, store: StateStore) {
        self.app.update(|cx| self.controller.apply_store(store, cx));
    }

    fn save(&mut self, handle: AnyWindowHandle, state: &str, marker: &'static str) {
        self.app.run_until_parked();
        self.app
            .update_window(handle, |_, window, cx| {
                window.render_frame(cx);
                assert!(window.find(marker).visible(), "{state}: missing {marker}");
            })
            .unwrap();
        if let Some(folder) = self.output {
            self.app
                .capture_screenshot(handle)
                .unwrap()
                .save(folder.join(format!("simple-{}-{state}.png", self.locale)))
                .unwrap();
        }
    }

    fn page(&mut self, state: &str, marker: &'static str) {
        self.save(self.main, state, marker);
    }

    fn scroll_settings_to(&mut self, marker: &'static str) {
        self.scroll_simple_to(4, marker);
    }

    fn scroll_simple_to(&mut self, page: usize, marker: &'static str) {
        self.app
            .update_window(self.main, |_, window, cx| {
                window.render_frame(cx);
                let scroll = gpui_kit::SharedString::from(format!("simple-scroll-{page}"));
                let viewport = window.find(scroll.clone()).bounds();
                let target = window.find(marker).bounds();
                window.scroll(
                    scroll,
                    gpui_kit::ScrollDelta::Pixels(gpui_kit::point(
                        px(0.),
                        viewport.center().y - target.center().y,
                    )),
                    cx,
                );
                assert!(
                    window.find(marker).visible(),
                    "simple page marker {marker} not visible"
                );
            })
            .unwrap();
    }

    fn tray_preview(&mut self, name: &str, connected: bool) {
        use etd_app::simple::tray_model::{COPY_IP_ID, DISCONNECT_ID};
        let menu = self.tray.lock().unwrap().clone();
        assert_eq!(
            menu.items.iter().any(|i| i.id == COPY_IP_ID && i.enabled),
            connected
        );
        let disconnect = menu.items.iter().find(|i| i.id == DISCONNECT_ID).unwrap();
        assert_eq!(disconnect.enabled, connected);
        let height = (menu.items.len() * 40 + 8) as f32;
        let (handle, _) = self.app.update(|cx| {
            gpui_kit::open_window(window_options(340., height), cx, |_, cx| {
                cx.new(|_| TrayPreview(menu))
            })
            .unwrap()
        });
        self.save(handle, name, "simple-gallery-tray");
        self.app
            .update_window(handle, |_, window, _| window.remove_window())
            .unwrap();
    }
}

fn capture_room_tools(c: &mut Capture<'_>) {
    c.click("simple-room-tabs-1");
    c.app
        .update_window(c.main, |_, window, cx| {
            // Use a stable public room label and leave the generated password masked.
            let select_all = if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            };
            window.click("simple-room", cx);
            window.press(select_all, cx);
            window.input(ROOM_NAME, cx);
            assert!(window.find("simple-password").value().is_none());
        })
        .unwrap();
    c.page("s2-create", "simple-generate-room");
    c.click("simple-room-tabs-0");
    c.app.update(|cx| {
        c.controller.model.update(cx, |m, cx| {
            m.recent_rooms = vec!["Home".into()];
            cx.notify();
        });
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    });
    c.page("s2-recent", "simple-recent-0");
    c.click("simple-recent-0");
    c.click("simple-paste-invite");
    c.page("s2-import-error", "simple-import-error");
}

fn capture_invite(c: &mut Capture<'_>) {
    let mut store = room_store(InstanceState::ReadyFull);
    store.connection_generation = Some(1);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: "stream-1".into(),
        seq: 1,
    });
    // The live host reports protection; the renderer receives no password or link.
    let room = store
        .instances
        .get_mut(&InstanceId(ROOM_ID.into()))
        .unwrap();
    room.desired
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .network_secret_set = true;
    c.store(store);
    c.app.update(|cx| {
        c.controller.model.update(cx, |m, cx| {
            m.first_connect_tip = true;
            cx.notify();
        })
    });
    c.page("s2-first-connect-tip", "simple-invite-tip");
    c.click("simple-invite-tip-close");
    c.click("simple-invite-open");
    c.app
        .update_window(c.main, |_, window, cx| {
            window.render_frame(cx);
            assert!(window.try_find("simple-invite-link").is_none());
            assert!(window.find("simple-invite-password").value().is_none());
        })
        .unwrap();
    c.page("s2-invite-password", "simple-invite-password");
    c.click("simple-invite-dialog-primary");
    c.page("s2-invite-empty-password", "simple-invite-error");
    c.click("simple-invite-dialog-close");
}

fn capture_members(c: &mut Capture<'_>) {
    c.click("simple-open-members");
    let members = c
        .controller
        .members_window()
        .expect("members window opened");
    c.save(members, "s3-members", "simple-members-window");
    for (name, access) in [
        ("s3-pending", ManagementAccess::Pending),
        ("s3-lifecycle-only", ManagementAccess::LifecycleOnly),
        ("s3-denied", ManagementAccess::DenyAll),
    ] {
        let mut store = room_store(InstanceState::ReadyBasic);
        store
            .instances
            .values_mut()
            .next()
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .management = access as i32;
        c.store(store);
        c.save(members, name, "simple-members-empty");
    }
    let mut store = room_store(InstanceState::ReadyFull);
    store.watched = None;
    c.store(store);
    c.save(members, "s3-loading", "simple-members-loading");
    let mut store = room_store(InstanceState::ReadyFull);
    store.watched.as_mut().unwrap().nodes = Some(vec![]);
    c.store(store);
    c.save(members, "s3-empty", "simple-members-list");
    let mut store = room_store(InstanceState::ReadyFull);
    store
        .negotiated
        .as_mut()
        .unwrap()
        .capabilities
        .retain(|cap| cap != capability::QUERY_NODES);
    c.store(store);
    c.save(members, "s3-unsupported", "simple-members-empty");
    let mut store = room_store(InstanceState::ReadyFull);
    store.watched.as_mut().unwrap().errors.push((
        etd_contract::QueryKind::Nodes,
        Failure::Call(etd_client::CallError::Unavailable(
            "The host did not answer the member query".into(),
        )),
    ));
    c.store(store);
    c.save(members, "s3-query-failed", "simple-members-error");
    c.store(room_store(InstanceState::ReadyFull));
    c.app
        .update_window(members, |_, window, cx| {
            window.click("simple-members-title-close", cx)
        })
        .unwrap();
}

fn capture_failures(c: &mut Capture<'_>) {
    for (name, state) in [
        ("s1-connecting", InstanceState::Starting),
        ("s3-members-pending", InstanceState::ReadyBasic),
        ("s5-disconnecting", InstanceState::Stopping),
        ("s5-reclaiming", InstanceState::Reclaiming),
        ("s5-backoff", InstanceState::Backoff),
        ("s5-gave-up", InstanceState::GaveUp),
        ("s5-quarantined", InstanceState::Quarantined),
        ("s5-cut-unconfirmed", InstanceState::CutUnconfirmed),
        ("s5-waiting", InstanceState::Waiting),
    ] {
        c.store(room_store(state));
        c.page(name, "simple-lobby");
    }
    use etd_app::simple::vm::SimpleJoinFailure;
    for (name, reason) in [
        (
            "s5-join-privileged",
            SimpleJoinFailure::PrivilegedHostRequired,
        ),
        ("s5-join-session", SimpleJoinFailure::ActiveSession),
        ("s5-join-access", SimpleJoinFailure::HostOrRoleMismatch),
        ("s5-join-active", SimpleJoinFailure::RoomAlreadyActive),
    ] {
        let mut store = room_store(InstanceState::ReadyFull);
        store.simple_join_failure = Some((InstanceId(ROOM_ID.into()), reason));
        c.store(store);
        c.page(name, "simple-status-banner");
    }
    for (name, phase) in [
        ("s5-self-check", HostPhase::SelfCheck),
        ("s5-diagnostic", HostPhase::DiagnosticOnly),
        ("s5-shutting-down", HostPhase::ShuttingDown),
    ] {
        let mut store = room_store(InstanceState::Stopped);
        store.phase = phase;
        store.negotiated.as_mut().unwrap().host_phase = phase;
        c.store(store);
        c.page(name, "simple-status-banner");
    }
    let mut store = room_store(InstanceState::ReadyFull);
    store.link = HostLink::Reconnecting { attempt: 2 };
    store.sync = SyncState::Stale;
    c.store(store);
    c.page("s5-reconnecting", "simple-status-banner");

    let mut store = room_store(InstanceState::ReadyFull);
    store.notices.push_back(etd_app::NoticeEntry {
        at_unix_ms: 1,
        notice: etd_contract::v1::Notice {
            code: "reclaim.note".into(),
            message: "sweep failed: indeterminate: Windows sweep class firewall failed: fw_timeout"
                .into(),
            level: etd_contract::v1::NoticeLevel::Warning as i32,
            instance_id: ROOM_ID.into(),
        },
    });
    c.store(store);
    c.page("s5-notice", "simple-notice");

    for (name, store) in [
        (
            "s5-permission",
            StateStore {
                link: HostLink::LaunchFailed(LaunchFailure {
                    mode: Some(HostMode::ElevatedSession),
                    kind: LaunchFailureKind::ElevationDenied,
                    message: "Elevation request declined".into(),
                }),
                ..Default::default()
            },
        ),
        (
            "s5-session-exited",
            StateStore {
                session_host_exited: true,
                ..no_host()
            },
        ),
        (
            "s5-upgrade",
            StateStore {
                link: HostLink::UpgradeRequired {
                    host_major: 2,
                    host_minor: 0,
                },
                ..Default::default()
            },
        ),
        (
            "s5-unverified",
            StateStore {
                unverified_host: Some("Host identity verification failed".into()),
                ..no_host()
            },
        ),
    ] {
        c.store(store);
        c.page(name, "simple-status-banner");
    }
    let mut store = room_store(InstanceState::Stopped);
    store.operations.push(Operation {
        instance: Some(InstanceId(ROOM_ID.into())),
        kind: OperationKind::Apply,
        request_id: RequestId("sample-apply".into()),
        status: OperationStatus::Failed(Failure::Call(etd_client::CallError::Rejected(
            ErrorDetail {
                code: ErrorCode::CoreUnavailable as i32,
                message: "The bundled kernel could not be opened".into(),
                ..Default::default()
            },
        ))),
    });
    c.store(store);
    c.page("s5-core-unavailable", "simple-status-banner");
    let mut store = room_store(InstanceState::CutUnconfirmed);
    store.operations.push(Operation {
        instance: Some(InstanceId(ROOM_ID.into())),
        kind: OperationKind::Stop,
        request_id: RequestId("sample-stop".into()),
        status: OperationStatus::Unconfirmed(Failure::Call(etd_client::CallError::Unavailable(
            "The stop reply was lost".into(),
        ))),
    });
    c.store(store);
    c.page("s5-operation-unconfirmed", "simple-status-banner");
    let mut store = room_store(InstanceState::Stopped);
    store.negotiated.as_mut().unwrap().role = etd_contract::Role::Viewer;
    c.store(store);
    c.page("s5-read-only", "simple-status-banner");
}

#[test]
#[ignore = "requires the Linux or macOS offscreen renderer and GALLERY_SCREENSHOT_DIR"]
fn capture_simple_screenshots() {
    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    exercise_states(Some(&output));
}

#[test]
fn simple_states_render_in_the_narrow_window_in_each_locale() {
    exercise_states(None);
}

fn capture_diagnosis(c: &mut Capture<'_>) {
    c.store(no_host());
    c.click("simple-diagnose");
    c.page("s5-diagnose-blocked", "diagnose-host");
    c.click("diagnose-back");

    let mut empty = room_store(InstanceState::ReadyFull);
    empty
        .watched
        .as_mut()
        .unwrap()
        .nodes
        .as_mut()
        .unwrap()
        .retain(|node| node.is_self);
    c.store(empty.clone());
    c.app.advance_clock(std::time::Duration::from_secs(16));
    c.store(empty);
    c.click("simple-diagnose");
    c.scroll_simple_to(9, "diagnose-members");
    c.page("s5-diagnose-empty", "diagnose-members");
    c.click("diagnose-back");

    let mut store = room_store(InstanceState::ReadyFull);
    store.reclaim.candidates.push(etd_contract::v1::Candidate {
        candidate_id: "pending-diagnosis".into(),
        kind: "tun.interface".into(),
        identity: "old room adapter".into(),
        ..Default::default()
    });
    c.store(store);
    c.click("simple-diagnose");
    c.page("s5-diagnose-connection", "diagnose-summary");
    c.scroll_simple_to(9, "diagnose-members");
    c.page("s5-diagnose-members", "diagnose-members");
    c.scroll_simple_to(9, "diagnose-cleanup");
    c.page("s5-diagnose-cleanup", "diagnose-cleanup");
    c.click("diagnose-cleanup");
    c.page("s5-diagnose-cleanup-report", "diagnose-back");
    c.click("diagnose-back");
    c.click("diagnose-back");
}
fn exercise_states(output: Option<&Path>) {
    for locale in ["en", "zh-CN", "pseudo"] {
        let mut c = Capture::new(locale, output);
        c.page("s0-mode", "onboarding-next");
        c.click("onboarding-next");
        c.page("s0-privilege", "onboarding-service");
        c.click("onboarding-session");

        c.app.update(|cx| {
            c.controller.model.update(cx, |m, _| {
                m.simple_instance = Some(InstanceId(ROOM_ID.into()));
                m.service_installed = true;
                m.host_choice = Some(HostChoice::Service);
            })
        });
        c.store(room_store(InstanceState::Stopped));
        c.page("s1-lobby", "simple-primary");
        c.tray_preview("s6-disconnected-menu-preview", false);
        c.click("simple-more-header");
        c.page("s1-options", "simple-more-content");
        c.click("simple-more-header");
        capture_room_tools(&mut c);
        capture_invite(&mut c);
        c.page("s1-connected", "simple-open-members");
        capture_members(&mut c);
        c.tray_preview("s6-connected-menu-preview", true);
        let mut store = room_store(InstanceState::ReadyFull);
        let entry = store.instances.values_mut().next().unwrap();
        entry
            .desired
            .as_mut()
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .enable_exit_node = true;
        let other = make_entry(
            "59873aea-843b-434f-a602-b32540ed5fd2",
            "Home",
            InstanceState::ReadyFull,
            ManagementAccess::Available,
            false,
        );
        store.connection_generation = Some(1);
        store.cursor = Some(etd_contract::EventCursor {
            stream_id: "stream-1".into(),
            seq: 1,
        });
        store.instances.insert(other.id.clone(), other);
        c.store(store);
        c.page("s1-pro-networks", "simple-other-networks");
        c.click("simple-stop-others");
        c.page("s1-stop-confirmation", "simple-stop-plan");
        c.click("simple-stop-cancel");
        let mut cleanup = c.app.update(|cx| c.controller.model.read(cx).store.clone());
        cleanup
            .reclaim
            .candidates
            .push(etd_contract::v1::Candidate {
                candidate_id: "pending-cleanup".into(),
                kind: "tun.interface".into(),
                identity: "old room adapter".into(),
                ..Default::default()
            });
        c.store(cleanup);
        c.click("simple-settings");
        c.page("s4-settings", "simple-settings-back");
        // All four switches share their card title as an accessible name;
        // the visible switch must reserve only track width in the narrow page.
        c.app
            .update_window(c.main, |_, window, cx| {
                window.render_frame(cx);
                for (switch_id, card_id) in [
                    ("settings-launch-at-login", "settings-login-card"),
                    ("settings-reconnect-on-start", "settings-reconnect-card"),
                    ("simple-disconnect-on-exit", "settings-disconnect-card"),
                    (
                        "settings-member-notifications",
                        "settings-notification-card",
                    ),
                ] {
                    let switch = window.find(switch_id);
                    let card = window.find(card_id);
                    assert_eq!(switch.label(), card.label());
                    assert!(switch.label().is_some_and(|title| !title.is_empty()));
                    assert!(
                        switch.bounds().size.width <= px(52.),
                        "{locale}: {switch_id} uses too much settings-row width: {:?}",
                        switch.bounds()
                    );
                }
            })
            .unwrap();
        c.click("settings-name");
        c.page("s4-name", "settings-name-input");
        c.click("simple-settings-back");
        c.click("settings-servers");
        c.page("s4-servers", "simple-servers");
        c.app
            .update_window(c.main, |_, window, cx| {
                window.render_frame(cx);
                window.click(("simple-server-more", 0usize), cx);
            })
            .unwrap();
        c.page("s4-server-menu", "simple-server-template");
        c.click("simple-server-template");
        c.page("s4-server-dialog", "simple-server-dialog-primary");
        c.click("simple-server-dialog-close");
        use etd_app::simple::public_nodes::{PublicNode, PublicNodesError, PublicNodesState};
        {
            c.app.update(MainView::enable_public_nodes_fixture);
            let base = c.app.update(|cx| c.controller.model.read(cx).store.clone());
            c.click("public-nodes-open");
            let mut directory = base.clone();
            directory.public_nodes = PublicNodesState::Loading;
            c.store(directory.clone());
            c.page("s4-public-servers-loading", "public-nodes-loading");
            directory.public_nodes = PublicNodesState::Failed(PublicNodesError::Unavailable);
            c.store(directory.clone());
            c.page("s4-public-servers-error", "public-nodes-error");
            directory.public_nodes = PublicNodesState::Ready(vec![]);
            c.store(directory.clone());
            c.page("s4-public-servers-empty", "public-nodes-empty");
            directory.public_nodes = PublicNodesState::Ready(vec![
                PublicNode {
                    name: "Community relay".into(),
                    uri: "tcp://relay.example.invalid:11010".into(),
                    region: Some("East".into()),
                    allow_relay: true,
                    load_percent: Some(20),
                    latency_ms: Some(19),
                },
                PublicNode {
                    name: "IPv6 relay".into(),
                    uri: "wss://[2001:db9::1]:443".into(),
                    region: None,
                    allow_relay: false,
                    load_percent: None,
                    latency_ms: None,
                },
            ]);
            c.store(directory);
            c.page("s4-public-servers-ready", "public-node-select-0");
            c.click("public-nodes-back");
            c.store(base);
        }
        c.click("simple-settings-back");
        c.scroll_settings_to("settings-reconnect-card");
        c.page("s4-settings-startup", "settings-reconnect-card");
        c.scroll_settings_to("settings-notification-card");
        c.page("s4-settings-notifications", "settings-notification-card");
        c.scroll_settings_to("simple-switch-pro");
        c.page("s4-settings-appearance", "simple-switch-pro");
        c.scroll_settings_to("settings-open-logs");
        c.page("s4-settings-maintenance", "settings-open-logs");
        c.scroll_settings_to("settings-service");
        c.click("settings-service");
        c.page("s4-service", "settings-uninstall-service");
        c.click("settings-uninstall-service");
        c.page(
            "s4-uninstall-confirmation",
            "settings-uninstall-confirmation",
        );
        c.click("settings-cancel-uninstall");
        let previous = c.app.update(|cx| c.controller.model.read(cx).store.clone());
        c.app.update(|cx| {
            c.controller.model.update(cx, |m, cx| {
                m.service_installed = false;
                m.host_choice = Some(HostChoice::ElevatedSession);
                cx.notify();
            })
        });
        c.store(no_host());
        c.page("s4-service-absent", "settings-install-service");
        c.app.update(|cx| {
            c.controller.model.update(cx, |m, cx| {
                m.service_installed = true;
                m.host_choice = Some(HostChoice::Service);
                cx.notify();
            })
        });
        c.store(previous);
        c.click("simple-settings-back");
        c.scroll_settings_to("settings-cleanup");
        c.click("settings-cleanup");
        c.page("s4-cleanup-report", "simple-settings-back");
        c.click("simple-settings-back");
        c.click("simple-settings-back");

        capture_diagnosis(&mut c);
        capture_failures(&mut c);

        // A service network already running in Professional mode remains
        // running when Simple mode merely selects it. The note is dismissible.
        c.store(room_store(InstanceState::ReadyFull));
        c.click("simple-settings");
        c.scroll_settings_to("simple-switch-pro");
        c.click("simple-switch-pro");
        c.click("pro-settings");
        c.click("pro-simple-mode");
        c.page("s5-preexisting-room", "simple-room-not-owned");
        c.click("simple-room-not-owned-dismiss");
        // The receiver belongs to the fake bridge only. Capture the single
        // global error after every other interaction has finished.
        c._commands.close();
        c.page("s5-background-stopped", "background-stopped");
        etd_ui::i18n::pseudo::set(false);
    }
}
