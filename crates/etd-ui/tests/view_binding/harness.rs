//! Shared fake ports, headless window and host-state fixtures.
use etd_app::{
    AppBridge, HostClientFactory, HostLink, HostTarget, StateStore, SyncState, TrayBackend,
    TrayError, TrayEvent, TrayIndicator, TrayMenu, UserCommand,
};
use etd_client::HostClient;
use etd_contract::v1::{ManagementAccess, Notice, NoticeLevel};
use etd_contract::{
    Desired, DesiredInstance, HostMode, HostPhase, InstanceId, InstanceState, InstanceStatus,
    Negotiated, NetworkSpec, Role, VERSION_MAJOR, VERSION_MINOR,
};
use etd_testkit::fakes::host::FakeHostClient;
use etd_ui::{MainView, ServiceInstaller, UiController};
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{
    AppContext as _, Bounds, Point, TestAppContext, WindowBounds, WindowOptions, px, size,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type TrayUpdates = Arc<Mutex<Vec<(TrayIndicator, String)>>>;

#[derive(Default)]
pub(super) struct FakeTray {
    unavailable: bool,
    installed: Arc<AtomicBool>,
    removed: Arc<AtomicUsize>,
    updates: TrayUpdates,
    pub(super) menu: Arc<Mutex<TrayMenu>>,
    pub(super) events: Arc<Mutex<VecDeque<TrayEvent>>>,
}

impl FakeTray {
    pub(super) fn available() -> (Self, Arc<AtomicUsize>, TrayUpdates) {
        let removed = Arc::new(AtomicUsize::new(0));
        let updates = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                unavailable: false,
                installed: Arc::new(AtomicBool::new(false)),
                removed: removed.clone(),
                updates: updates.clone(),
                menu: Default::default(),
                events: Default::default(),
            },
            removed,
            updates,
        )
    }

    pub(super) fn unavailable() -> Self {
        Self {
            unavailable: true,
            ..Self::default()
        }
    }
}

impl TrayBackend for FakeTray {
    fn install(&mut self, _: &str, menu: &TrayMenu) -> Result<(), TrayError> {
        if self.unavailable {
            return Err(TrayError::Unavailable("no tray on test desktop".into()));
        }
        self.installed.store(true, Ordering::SeqCst);
        *self.menu.lock().unwrap() = menu.clone();
        Ok(())
    }

    fn set_indicator(&mut self, indicator: TrayIndicator, tooltip: &str) -> Result<(), TrayError> {
        if !self.installed.load(Ordering::SeqCst) {
            return Err(TrayError::Unavailable("not installed".into()));
        }
        self.updates
            .lock()
            .expect("tray updates lock")
            .push((indicator, tooltip.to_owned()));
        Ok(())
    }

    fn set_menu(&mut self, menu: &TrayMenu) -> Result<(), TrayError> {
        *self.menu.lock().unwrap() = menu.clone();
        Ok(())
    }

    fn try_next_event(&mut self) -> Option<TrayEvent> {
        self.events.lock().unwrap().pop_front()
    }

    fn remove(&mut self) {
        if self.installed.swap(false, Ordering::SeqCst) {
            self.removed.fetch_add(1, Ordering::SeqCst);
        }
    }
}

pub(super) struct FakeInstaller {
    calls: Arc<AtomicUsize>,
    result: Result<(), String>,
}

impl FakeInstaller {
    pub(super) fn ok() -> (Arc<Self>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(Self {
                calls: calls.clone(),
                result: Ok(()),
            }),
            calls,
        )
    }
}

impl ServiceInstaller for FakeInstaller {
    fn install(&self) -> Result<(), etd_ui::i18n::Diagnostic> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result
            .clone()
            .map_err(|reason| etd_ui::i18n::Diagnostic {
                summary: "Installation failed".into(),
                details: Some(reason),
            })
    }
}

pub(super) struct StaticFactory(pub(super) Arc<FakeHostClient>);
impl HostClientFactory for StaticFactory {
    fn connect(&self, _: &HostTarget) -> Arc<dyn HostClient> {
        self.0.clone()
    }
}

pub(super) struct TestHarness {
    pub(super) window: gpui_kit::AnyWindowHandle,
    pub(super) view: gpui_kit::Entity<MainView>,
    pub(super) controller: UiController,
    commands_rx: async_channel::Receiver<UserCommand>,
}

impl TestHarness {
    pub(super) fn new(
        cx: &mut TestAppContext,
        tray: Box<dyn TrayBackend>,
        installer: Arc<dyn ServiceInstaller>,
        is_elevated: bool,
    ) -> Self {
        Self::with_commands(cx, tray, installer, is_elevated, async_channel::unbounded())
    }

    pub(super) fn with_commands(
        cx: &mut TestAppContext,
        tray: Box<dyn TrayBackend>,
        installer: Arc<dyn ServiceInstaller>,
        is_elevated: bool,
        (cmd_tx, cmd_rx): (
            async_channel::Sender<UserCommand>,
            async_channel::Receiver<UserCommand>,
        ),
    ) -> Self {
        cx.update(|cx| {
            gpui_kit::init(cx);
            etd_ui::theme::install_palette(cx);
        });
        let (_state_tx, state_rx) = async_channel::bounded(1);
        let bridge = AppBridge {
            commands: cmd_tx,
            states: state_rx,
        };
        let (controller, window, view) = cx.update(|cx| {
            let controller = UiController::new_for_window(
                bridge,
                None,
                tray,
                installer,
                is_elevated,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            let ctrl = controller.clone();
            let bounds = Bounds {
                origin: Point::default(),
                size: size(px(1200.), px(900.)),
            };
            let (window, view) = gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| MainView::new(ctrl, window, cx)),
            )
            .expect("open test window");
            (controller, window, view)
        });
        Self {
            window,
            view,
            controller,
            commands_rx: cmd_rx,
        }
    }

    pub(super) fn push_store(&self, store: StateStore, cx: &mut TestAppContext) {
        cx.update(|cx| {
            self.controller.apply_store(store, cx);
        });
        cx.update_window(self.window, |_, window, cx| {
            window.render_frame(cx);
        })
        .unwrap();
    }

    pub(super) fn drain_commands(&self) -> Vec<UserCommand> {
        let mut out = Vec::new();
        while let Ok(cmd) = self.commands_rx.try_recv() {
            out.push(cmd);
        }
        out
    }
}

/// Bring a control's center into the visible part of its scroll container before clicking it.
/// A new network's editor starts with its groups folded. Open every group,
/// without motion, so a test can reach and render all of their rows.
pub(super) fn expand_editor_groups(window: &mut gpui_kit::Window, cx: &mut gpui_kit::App) {
    cx.set_reduce_motion(true);
    for id in [
        "editor-identity-header",
        "editor-address-header",
        "editor-peers-group-header",
        "editor-routes-header",
        "editor-services-header",
        "editor-dns-header",
        "editor-wireguard-header",
        "editor-acl-header",
        "editor-relay-header",
        "editor-p2p-header",
        "editor-performance-header",
    ] {
        window.render_frame(cx);
        if window.find(id).expanded() == Some(false) {
            click_scrolled(window, "network-editor-scroll", id, cx);
        }
    }
    window.render_frame(cx);
}

pub(super) fn click_scrolled(
    window: &mut gpui_kit::Window,
    scroll: &'static str,
    control: &'static str,
    cx: &mut gpui_kit::App,
) {
    window.render_frame(cx);
    for _ in 0..8 {
        let viewport = window.find(scroll).bounds();
        let top = viewport.origin.y.max(px(0.));
        let bottom = (viewport.origin.y + viewport.size.height).min(window.viewport_size().height);
        let target = window.find(control);
        let y = target.bounds().center().y;
        if target.visible() && y >= top && y < bottom {
            window.click(control, cx);
            return;
        }
        let delta = (top + bottom) * 0.5 - y;
        window.scroll(
            scroll,
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), delta)),
            cx,
        );
    }
    let target = window.find(control);
    panic!(
        "could not scroll {control} ({:?}, visible={}) into {scroll} ({:?}), window {:?}",
        target.bounds(),
        target.visible(),
        window.find(scroll).bounds(),
        window.viewport_size()
    );
}

pub(super) fn negotiated_with(mode: HostMode, role: Role, caps: &[&str]) -> Negotiated {
    Negotiated {
        major: VERSION_MAJOR,
        minor: VERSION_MINOR,
        capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        role,
        host_mode: mode,
        host_phase: HostPhase::Serving,
        host_build: "test".into(),
        stream_id: "stream-1".into(),
    }
}

pub(super) fn connected_store(caps: &[&str]) -> StateStore {
    StateStore {
        link: HostLink::Connected,
        negotiated: Some(negotiated_with(HostMode::Service, Role::Admin, caps)),
        sync: SyncState::Synced,
        phase: HostPhase::Serving,
        ..StateStore::default()
    }
}

pub(super) fn make_entry(
    id: &str,
    name: &str,
    state: InstanceState,
    management: ManagementAccess,
    secret_set: bool,
) -> etd_app::InstanceEntry {
    etd_app::InstanceEntry {
        id: InstanceId(id.to_owned()),
        desired: Some(DesiredInstance {
            instance_id: id.to_owned(),
            spec: Some(NetworkSpec {
                display_name: name.to_owned(),
                network_name: format!("net-{id}"),
                network_secret: None,
                network_secret_set: secret_set,
                ..NetworkSpec::default()
            }),
            desired: if matches!(
                state,
                InstanceState::Stopped | InstanceState::CutUnconfirmed
            ) {
                Desired::Stopped as i32
            } else {
                Desired::Running as i32
            },
        }),
        status: Some(InstanceStatus {
            instance_id: id.to_owned(),
            state: state as i32,
            epoch: 3,
            management: management as i32,
            restart_attempt: if state == InstanceState::GaveUp { 5 } else { 0 },
            interface_name: format!("etd-{id}"),
            addresses: vec!["10.144.144.1/24".into()],
            core_version: "2.7.1".into(),
            ..InstanceStatus::default()
        }),
        last_exit: None,
        notice: if state == InstanceState::Waiting {
            Some(Notice {
                level: NoticeLevel::Warning as i32,
                code: "SINGLE_WRITER_DEFERRED".into(),
                message: "Waiting for Magic DNS held by inst-run".into(),
                instance_id: id.to_owned(),
            })
        } else {
            None
        },
    }
}

/// The simple room's server URIs in list order, from the rows' labels.
pub(super) fn room_servers(window: &mut gpui_kit::Window) -> Vec<String> {
    (0..)
        .map_while(|index: usize| window.try_find(("simple-server-row", index)))
        .map(|row| row.label().unwrap_or_default().to_owned())
        .collect()
}

/// Replaces the simple room's servers with `tcp://<host>:11010` through the
/// row menus and the add dialog, as a user would.
pub(super) fn replace_room_servers(
    window: &mut gpui_kit::Window,
    host: &str,
    cx: &mut gpui_kit::App,
) {
    while window.try_find(("simple-server-row", 0usize)).is_some() {
        window.click(("simple-server-more", 0usize), cx);
        window.click("simple-server-delete", cx);
    }
    window.click("simple-server-add", cx);
    window.click("simple-server-endpoint-host", cx);
    window.input(host, cx);
    window.click("simple-server-dialog-primary", cx);
}
