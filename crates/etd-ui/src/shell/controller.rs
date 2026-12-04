//! Main-thread UI controller coordinating `AppBridge`, `WindowTray`, `TrayDriver`,
//! `ExitGate`, window generation tracking, and service installation.

mod launch;
mod notify;
mod pro;
mod rooms;
mod settings;
mod simple;
mod tray;
use crate::i18n::t;
use etd_app::ui_prefs::UiMode;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use etd_app::launcher_session::{HostChoice, HostChoiceFile, UiElevation};
use etd_app::{
    AppBridge, AppRuntime, ExitDeadlines, ExitGate, ExitSteps, TrayBackend, UserCommand,
    window_tray::{ExitReason, TrayDriver, WindowAction, WindowInput, WindowTray, tray_menu},
};
use etd_contract::{HostMode, InstanceId, v1::LeaseRelease};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, AsyncApp, Bounds, Entity, TitlebarOptions, WindowBounds,
    WindowOptions, px, size,
};

use crate::{
    composition::{ServiceInstaller, SessionCleaner},
    model::{CleanupStatus, InstallStatus, UiModel},
    shell::MainView,
};

/// Upper bound for the exit gate when the operating system ends the session.
/// The gate's own step deadlines keep it under five seconds; this only stops a
/// wedged step from holding the main thread for longer.
const SESSION_END_LIMIT: Duration = Duration::from_secs(5);

/// Optional test/runtime hook invoked when the UI finishes the exit sequence
/// (defaults to `cx.quit()`).
pub type ExitHook = Rc<dyn Fn(&mut App)>;

struct BoxedTray(Box<dyn TrayBackend>);

impl TrayBackend for BoxedTray {
    fn install(
        &mut self,
        tooltip: &str,
        menu: &etd_app::TrayMenu,
    ) -> std::result::Result<(), etd_app::TrayError> {
        self.0.install(tooltip, menu)
    }

    fn set_indicator(
        &mut self,
        indicator: etd_app::TrayIndicator,
        tooltip: &str,
    ) -> std::result::Result<(), etd_app::TrayError> {
        self.0.set_indicator(indicator, tooltip)
    }

    fn set_menu(
        &mut self,
        menu: &etd_app::TrayMenu,
    ) -> std::result::Result<(), etd_app::TrayError> {
        self.0.set_menu(menu)
    }

    fn try_next_event(&mut self) -> Option<etd_app::TrayEvent> {
        self.0.try_next_event()
    }

    fn remove(&mut self) {
        self.0.remove();
    }
}

/// Owns the main-thread UI coordination state. Cheaply cloneable (`Rc<RefCell<...>>`).
#[derive(Clone)]
pub struct UiController {
    pub model: Entity<UiModel>,
    bridge: AppBridge,
    _command_close_watch: Rc<gpui_kit::Task<()>>,
    installer: Arc<dyn ServiceInstaller>,
    desktop_platform: Rc<RefCell<Arc<dyn super::platform::DesktopPlatform>>>,
    startup_reconnect: Rc<Cell<settings::StartupReconnect>>,
    cleaner: Rc<RefCell<Option<Arc<dyn SessionCleaner>>>>,
    choice_file: Rc<RefCell<Option<HostChoiceFile>>>,
    runtime: Rc<RefCell<Option<AppRuntime>>>,
    window_tray: Rc<RefCell<WindowTray>>,
    tray_driver: Rc<RefCell<TrayDriver<BoxedTray>>>,
    active_window: Rc<RefCell<Option<(u64, AnyWindowHandle)>>>,
    members_window: Rc<RefCell<Option<AnyWindowHandle>>>,
    rooms: Rc<RefCell<rooms::RoomSession>>,
    member_close_subscription: Rc<RefCell<Option<gpui_kit::Subscription>>>,
    watched_members: Rc<RefCell<Option<InstanceId>>>,
    pro_watches: Rc<RefCell<pro::ProWatches>>,
    shown_menu: Rc<RefCell<Option<etd_app::TrayMenu>>>,
    exit_gate: ExitGate,
    exit_hook: ExitHook,
}

// The production channel is unbounded. Observe its terminal closure once,
// even when the actor stopped before a user action or a view is hidden.
fn watch_command_close(
    bridge: &AppBridge,
    model: &Entity<UiModel>,
    cx: &mut App,
) -> Rc<gpui_kit::Task<()>> {
    let commands = bridge.commands.clone();
    let model = model.downgrade();
    Rc::new(cx.spawn(async move |cx| {
        commands.closed().await;
        let _ = model.update(cx, |model, cx| {
            model.background_stopped = true;
            cx.notify();
        });
    }))
}

impl UiController {
    /// Creates a controller and opens the initial window according to [`WindowTray::new`].
    pub fn start(
        bridge: AppBridge,
        runtime: Option<AppRuntime>,
        tray_backend: Box<dyn TrayBackend>,
        tray_wake: Option<async_channel::Receiver<()>>,
        installer: Arc<dyn ServiceInstaller>,
        is_elevated: bool,
        cx: &mut App,
    ) -> Result<Self> {
        Self::start_with_exit_hook(
            bridge,
            runtime,
            tray_backend,
            tray_wake,
            installer,
            is_elevated,
            Rc::new(|cx| cx.quit()),
            cx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_exit_hook(
        bridge: AppBridge,
        runtime: Option<AppRuntime>,
        tray_backend: Box<dyn TrayBackend>,
        tray_wake: Option<async_channel::Receiver<()>>,
        installer: Arc<dyn ServiceInstaller>,
        is_elevated: bool,
        exit_hook: ExitHook,
        cx: &mut App,
    ) -> Result<Self> {
        let mut ui = UiModel::new(is_elevated);
        if let Some(prefs) = crate::theme::desktop_preferences(cx) {
            ui.mode = prefs.mode;
            ui.language = prefs.language;
            ui.recent_rooms.clone_from(&prefs.recent_rooms);
            ui.simple_instance = prefs.simple_instance.map(|id| InstanceId(id.to_string()));
            ui.pick_on_entry = ui.simple_instance.is_none();
            ui.disconnect_on_exit = prefs.disconnect_on_exit;
            ui.launch_at_login = prefs.launch_at_login;
            ui.reconnect_on_start = prefs.reconnect_at_boot;
            ui.member_notifications = prefs.member_notifications;
            ui.service_installed =
                crate::composition::installed_service_binary().is_some_and(|p| p.is_file());
        }
        let model = cx.new(|_| ui);
        let command_close_watch = watch_command_close(&bridge, &model, cx);

        let (window_tray, initial_action) = WindowTray::new();
        let mut tray_driver = TrayDriver::new(BoxedTray(tray_backend));
        let availability = tray_driver.install(&tray_menu(
            t!("shell.open_easytier_desktop"),
            t!("host.exit"),
        ));
        let tray_available = matches!(availability, WindowInput::TrayAvailability(true));

        model.update(cx, |m, cx| {
            m.tray_available = tray_available;
            cx.notify();
        });

        let controller = Self {
            model,
            bridge: bridge.clone(),
            _command_close_watch: command_close_watch,
            installer,
            desktop_platform: Rc::new(RefCell::new(Arc::new(
                super::platform::UnavailableDesktop::Pending,
            ))),
            startup_reconnect: Default::default(),
            cleaner: Rc::new(RefCell::new(None)),
            choice_file: Rc::new(RefCell::new(None)),
            runtime: Rc::new(RefCell::new(runtime)),
            window_tray: Rc::new(RefCell::new(window_tray)),
            tray_driver: Rc::new(RefCell::new(tray_driver)),
            active_window: Rc::new(RefCell::new(None)),
            members_window: Default::default(),
            rooms: Default::default(),
            member_close_subscription: Default::default(),
            watched_members: Default::default(),
            pro_watches: Default::default(),
            shown_menu: Default::default(),
            exit_gate: ExitGate::new(ExitDeadlines::default()),
            exit_hook,
        };

        // Feed initial tray availability before opening the first window.
        controller.handle_window_input(availability, cx);
        controller.perform_window_action(initial_action, cx)?;

        // Pump StateStore snapshots from the background Tokio bridge into GPUI.
        let state_ctrl = controller.clone();
        let states_rx = bridge.states.clone();
        cx.spawn(async move |cx| {
            while let Ok(store) = states_rx.recv().await {
                cx.update(|cx| {
                    state_ctrl.apply_store(store, cx);
                });
            }
        })
        .detach();

        // Pump tray events reactively when the global tray handler signals activity.
        if let Some(wake_rx) = tray_wake {
            let tray_ctrl = controller.clone();
            cx.spawn(async move |cx| {
                while wake_rx.recv().await.is_ok() {
                    cx.update(|cx| {
                        tray_ctrl.poll_tray(cx);
                    });
                }
            })
            .detach();
        }

        // Logoff, shutdown or a platform quit end the GPUI event loop without
        // our exit command: run the gate from GPUI's quit hook then.
        let session_ctrl = controller.clone();
        cx.on_app_quit(move |cx| {
            session_ctrl.end_session(cx);
            async {}
        })
        .detach();

        // Kick off auto-connect probe against installed service or running user host.
        let m = controller.model.read(cx);
        if m.mode == Some(UiMode::Pro) {
            controller.send_command(UserCommand::AutoConnect);
        } else if m.mode == Some(UiMode::Simple) {
            controller.connect_if_idle(cx);
        }
        controller.sync_simple(cx);
        controller.begin_startup_reconnect(cx);

        Ok(controller)
    }

    /// Creates a lightweight controller bound to a single test window without
    /// spawning background OS tray loops.
    pub fn new_for_window(
        bridge: AppBridge,
        runtime: Option<AppRuntime>,
        tray_backend: Box<dyn TrayBackend>,
        installer: Arc<dyn ServiceInstaller>,
        is_elevated: bool,
        exit_hook: ExitHook,
        cx: &mut App,
    ) -> Self {
        let model = cx.new(|_| UiModel::new(is_elevated));
        let command_close_watch = watch_command_close(&bridge, &model, cx);
        let (mut window_tray, _first) = WindowTray::new();
        let mut tray_driver = TrayDriver::new(BoxedTray(tray_backend));
        let availability = tray_driver.install(&tray_menu(
            t!("shell.open_easytier_desktop"),
            t!("host.exit"),
        ));
        let tray_available = matches!(availability, WindowInput::TrayAvailability(true));
        let _ = window_tray.handle(availability);
        model.update(cx, |m, cx| {
            m.tray_available = tray_available;
            cx.notify();
        });
        Self {
            model,
            bridge,
            _command_close_watch: command_close_watch,
            installer,
            desktop_platform: Rc::new(RefCell::new(Arc::new(
                super::platform::UnavailableDesktop::Pending,
            ))),
            startup_reconnect: Default::default(),
            cleaner: Rc::new(RefCell::new(None)),
            choice_file: Rc::new(RefCell::new(None)),
            runtime: Rc::new(RefCell::new(runtime)),
            window_tray: Rc::new(RefCell::new(window_tray)),
            tray_driver: Rc::new(RefCell::new(tray_driver)),
            active_window: Rc::new(RefCell::new(None)),
            members_window: Default::default(),
            rooms: Default::default(),
            member_close_subscription: Default::default(),
            watched_members: Default::default(),
            pro_watches: Default::default(),
            shown_menu: Default::default(),
            exit_gate: ExitGate::new(ExitDeadlines::default()),
            exit_hook,
        }
    }

    pub fn send_command(&self, command: UserCommand) {
        self.try_send_command(command);
    }

    pub(crate) fn try_send_command(&self, command: UserCommand) -> bool {
        self.queue_command(command)
    }

    pub(crate) fn queue_command(&self, command: UserCommand) -> bool {
        match self.bridge.commands.try_send(command) {
            Ok(()) => true,
            Err(error) => {
                // Closure wakes the single model watcher above. The caller
                // only needs success/failure to preserve its local draft.
                tracing::warn!(%error, "failed to send command to background runtime");
                false
            }
        }
    }

    pub(crate) fn background_stopped(&self, cx: &App) -> bool {
        !self.is_exiting()
            && !self.window_tray.borrow().is_exiting()
            && (self.model.read(cx).background_stopped || self.bridge.commands.is_closed())
    }

    /// Updates [`UiModel`] and refreshes the tray indicator/tooltip when connected.
    pub fn apply_store(&self, store: etd_app::StateStore, cx: &mut App) {
        self.notify_member_changes(&store, cx);

        self.model.update(cx, |m, cx| {
            m.apply_store(store);
            cx.notify();
        });

        self.sync_pro_watches(cx);
        self.sync_simple(cx);
        self.observe_rooms(cx);
        self.maybe_startup_reconnect(cx);
    }

    /// Drains any pending tray events from [`TrayDriver`] into [`WindowTray`].
    pub fn poll_tray(&self, cx: &mut App) {
        let inputs = self.tray_driver.borrow_mut().poll();
        for input in inputs {
            if let WindowInput::Tray(etd_app::TrayEvent::Menu(id)) = &input
                && (self.handle_pro_tray(id, cx) || self.handle_simple_tray(id, cx))
            {
                continue;
            }
            self.handle_window_input(input, cx);
        }
    }

    pub fn dismiss_keep_window_notice(&self, cx: &mut App) {
        self.model.update(cx, |m, cx| {
            m.keep_window_notice = false;
            cx.notify();
        });
    }

    /// Enables the elevated session form (Windows): the clean-up, the
    /// first-run choice and this UI's elevation.
    pub fn with_session_support(
        self,
        cleaner: Arc<dyn SessionCleaner>,
        choice_file: Option<HostChoiceFile>,
        elevation: Option<UiElevation>,
        cx: &mut App,
    ) -> Self {
        let choice = choice_file.as_ref().and_then(HostChoiceFile::load);
        *self.cleaner.borrow_mut() = Some(cleaner);
        *self.choice_file.borrow_mut() = choice_file;
        self.model.update(cx, |m, cx| {
            m.ui_elevation = elevation;
            m.host_choice = choice;
            cx.notify();
        });
        self.maybe_startup_reconnect(cx);
        self
    }

    /// Runs the session clean-up off the UI thread (one UAC prompt when
    /// unelevated). The user connects again afterwards.
    pub fn request_session_cleanup(&self, all_users: bool, cx: &mut App) {
        let Some(cleaner) = self.cleaner.borrow().clone() else {
            return;
        };
        if matches!(
            self.model.read(cx).cleanup_status,
            Some(CleanupStatus::InProgress)
        ) {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.cleanup_status = Some(CleanupStatus::InProgress);
            cx.notify();
        });
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            // Its own thread, not GPUI's pool: the UAC call needs a COM STA
            // and may wait for the user indefinitely.
            let result =
                etd_app::launcher_session::on_own_thread("etd-session-cleanup", move || {
                    cleaner.clean_up(all_users)
                })
                .await
                .map_err(etd_app::launcher_session::CleanupError::from)
                .and_then(|result| result);
            if let Err(error) = &result {
                tracing::warn!(%error, "the elevated session clean-up failed");
            }
            cx.update(|cx| {
                ctrl.model.update(cx, |m, cx| {
                    m.cleanup_status = Some(CleanupStatus::Finished(result));
                    cx.notify();
                });
            });
        })
        .detach();
    }

    /// Invokes [`ServiceInstaller::install`] off the UI thread; on success connects
    /// to [`HostMode::Service`].
    pub fn request_service_install(&self, cx: &mut App) {
        if self.model.read(cx).settings_read_only()
            || matches!(
                self.model.read(cx).install_status,
                Some(InstallStatus::InProgress)
            )
            || matches!(
                self.model.read(cx).uninstall_status,
                Some(InstallStatus::InProgress)
            )
        {
            return;
        }
        self.model.update(cx, |m, cx| {
            m.install_status = Some(InstallStatus::InProgress);
            m.uninstall_status = None;
            cx.notify();
        });

        let installer = self.installer.clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move { installer.install() })
                .await;
            cx.update(|cx| match result {
                Ok(()) => {
                    ctrl.model.update(cx, |m, cx| {
                        m.service_installed = true;
                        m.install_status = Some(InstallStatus::Succeeded);
                        cx.notify();
                    });
                    if ctrl.model.read(cx).choosing_privilege {
                        ctrl.remember_host(HostChoice::Service, cx);
                        ctrl.finish_mode(cx);
                        ctrl.sync_simple(cx);
                        if let Some((_, h)) = *ctrl.active_window.borrow() {
                            let _ = h.update(cx, |_, window, cx| ctrl.resize_for_mode(window, cx));
                        }
                    } else if ctrl.model.read(cx).mode == Some(UiMode::Simple) {
                        ctrl.connect_if_idle(cx);
                    } else {
                        ctrl.send_command(UserCommand::Connect(HostMode::Service));
                    }
                }
                Err(message) => {
                    ctrl.model.update(cx, |m, cx| {
                        m.install_status = Some(InstallStatus::Failed(message));
                        cx.notify();
                    });
                }
            });
        })
        .detach();
    }

    /// Requests an ordered exit through [`WindowTray`] and [`ExitGate`].
    pub fn request_exit(&self, reason: ExitReason, cx: &mut App) {
        self.handle_window_input(WindowInput::ExitRequested(reason), cx);
    }

    /// Feeds a [`WindowInput`] into the [`WindowTray`] state table and performs the
    /// resulting [`WindowAction`], returning the action taken.
    pub fn handle_window_input(&self, input: WindowInput, cx: &mut App) -> Option<WindowAction> {
        if let WindowInput::TrayAvailability(available) = input {
            self.model.update(cx, |m, cx| {
                m.tray_available = available;
                if available {
                    m.keep_window_notice = false;
                }
                cx.notify();
            });
        }
        let action = self.next_window_action(input, cx);
        if let Some(action) = action
            && let Err(error) = self.perform_window_action(action, cx)
        {
            tracing::warn!(?action, %error, "window action failed");
        }
        self.sync_pro_watches(cx);
        self.sync_members(cx);
        action
    }

    fn next_window_action(&self, input: WindowInput, cx: &mut App) -> Option<WindowAction> {
        let action = self.window_tray.borrow_mut().handle(input);
        if matches!(action, Some(WindowAction::BeginExit(_))) {
            self.prepare_simple_exit(cx);
        }
        action
    }

    pub fn window_tray_snapshot(&self) -> WindowTray {
        self.window_tray.borrow().clone()
    }

    pub fn is_exiting(&self) -> bool {
        self.exit_gate.is_triggered()
    }

    fn perform_window_action(&self, action: WindowAction, cx: &mut App) -> Result<()> {
        match action {
            WindowAction::OpenWindow { generation } => self.open_window(generation, cx),
            WindowAction::FocusWindow { .. } => {
                let handle = self.active_window.borrow().map(|(_, h)| h);
                if let Some(handle) = handle {
                    let _ = handle.update(cx, |_, window, _| {
                        window.activate_window();
                    });
                }
                Ok(())
            }
            WindowAction::CloseWindow { generation } => {
                let handle = {
                    let mut slot = self.active_window.borrow_mut();
                    if slot.is_some_and(|(active_gen, _)| active_gen == generation) {
                        slot.take().map(|(_, h)| h)
                    } else {
                        None
                    }
                };
                if let Some(handle) = handle {
                    let _ = handle.update(cx, |_, window, _| {
                        window.remove_window();
                    });
                }
                Ok(())
            }
            WindowAction::KeepWindow => {
                self.model.update(cx, |m, cx| {
                    m.keep_window_notice = true;
                    cx.notify();
                });
                Ok(())
            }
            WindowAction::BeginExit(_reason) => {
                let ctrl = self.clone();
                cx.spawn(async move |cx| {
                    ctrl.run_exit_gate(cx).await;
                })
                .detach();
                Ok(())
            }
        }
    }

    fn open_window(&self, generation: u64, cx: &mut App) -> Result<()> {
        let existing = self.active_window.borrow().map(|(_, h)| h);
        if let Some(handle) = existing {
            if handle
                .update(cx, |_, window, _| {
                    window.activate_window();
                })
                .is_ok()
            {
                return Ok(());
            }
            *self.active_window.borrow_mut() = None;
        }

        let ctrl = self.clone();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                if self.model.read(cx).mode == Some(UiMode::Pro) {
                    size(px(1080.), px(720.))
                } else {
                    size(px(360.), px(620.))
                },
                cx,
            ))),
            titlebar: Some(TitlebarOptions {
                title: Some(t!("shell.title").into()),
                ..Default::default()
            }),
            focus: true,
            show: true,
            app_id: Some("easytier-desktop".into()),
            #[cfg(target_os = "linux")]
            icon: Some(crate::assets::app_icons::window_icon_rgba()),
            window_background: crate::theme::window_background(cx),
            ..Default::default()
        };

        let (handle, _view) = gpui_kit::open_window(options, cx, |window, cx| {
            let close_ctrl = ctrl.clone();
            window.on_window_should_close(cx, move |_window, cx| {
                // Do not call `handle.update(.. window.remove_window())` re-entrantly
                // while inside `on_window_should_close`: returning `true` lets GPUI
                // close the native window cleanly under `QuitMode::Explicit`.
                let action = close_ctrl
                    .window_tray
                    .borrow_mut()
                    .handle(WindowInput::CloseRequested);
                match action {
                    Some(WindowAction::KeepWindow) => {
                        close_ctrl.model.update(cx, |m, cx| {
                            m.keep_window_notice = true;
                            cx.notify();
                        });
                        false
                    }
                    Some(WindowAction::CloseWindow {
                        generation: closed_gen,
                    }) => {
                        let is_this = close_ctrl
                            .active_window
                            .borrow()
                            .is_some_and(|(active_gen, _)| active_gen == closed_gen);
                        if is_this {
                            *close_ctrl.active_window.borrow_mut() = None;
                            close_ctrl.sync_pro_watches(cx);
                            close_ctrl.sync_members(cx);
                        }
                        true
                    }
                    _ => true,
                }
            });

            let gone_ctrl = ctrl.clone();
            cx.on_window_closed(move |cx, closed_id| {
                let matches =
                    gone_ctrl
                        .active_window
                        .borrow()
                        .is_some_and(|(active_gen, handle)| {
                            active_gen == generation && handle.window_id() == closed_id
                        });
                if matches {
                    crate::composition::clear_prompt_owner();
                    *gone_ctrl.active_window.borrow_mut() = None;
                    gone_ctrl.handle_window_input(WindowInput::WindowGone { generation }, cx);
                }
            })
            .detach();

            cx.new(|cx| MainView::new(ctrl.clone(), window, cx))
        })?;

        *self.active_window.borrow_mut() = Some((generation, handle));
        let _ = handle.update(cx, |_, window, cx| {
            crate::theme::bind_window(window, cx);
            crate::composition::set_prompt_owner(window);
            window.activate_window();
        });
        Ok(())
    }

    /// Runs [`ExitGate`] for [`ExitReason::SessionEnd`]: GPUI is already quitting
    /// because the operating system ended the session (logoff or shutdown) or quit
    /// the app (macOS Dock). GPUI waits only briefly for asynchronous quit hooks and
    /// the process ends right after, so the gate runs here, blocking the main thread
    /// under its own step deadlines, and does not ask GPUI to quit again. Does
    /// nothing once an exit has begun (the ordinary exit path ends in this hook too).
    pub fn end_session(&self, cx: &mut App) {
        if self.exit_gate.is_triggered() {
            return;
        }
        self.next_window_action(WindowInput::ExitRequested(ExitReason::SessionEnd), cx);
        let mut steps = OptionalRuntime(self.runtime.borrow_mut().take());
        let tray_driver = self.tray_driver.clone();
        let gate = self.exit_gate.clone();
        let exit = async move {
            gate.run(&mut steps, LeaseRelease::StopInstances, || {
                tray_driver.borrow_mut().remove();
            })
            .await
        };
        if cx
            .foreground_executor()
            .block_with_timeout(SESSION_END_LIMIT, exit)
            .is_err()
        {
            tracing::warn!("exit gate did not finish before the session ended");
        }
    }

    /// Runs [`ExitGate`] before quitting GPUI (`settle_instances` -> `stop_subscriptions`
    /// -> `stop_runtime` -> remove tray -> `cx.quit()`).
    pub async fn run_exit_gate(&self, cx: &mut AsyncApp) {
        // Close any visible window first so native teardown is deterministic.
        cx.update(|cx| {
            let handle = self.active_window.borrow_mut().take().map(|(_, h)| h);
            if let Some(handle) = handle {
                let _ = handle.update(cx, |_, window, _| {
                    window.remove_window();
                });
            }
        });

        let runtime = self.runtime.borrow_mut().take();
        let tray_driver = self.tray_driver.clone();
        let exit_hook = self.exit_hook.clone();

        let mut steps = OptionalRuntime(runtime);
        let _report = self
            .exit_gate
            .run(&mut steps, LeaseRelease::StopInstances, || {
                cx.update(|cx| {
                    tray_driver.borrow_mut().remove();
                    (exit_hook)(cx);
                });
            })
            .await;
    }
}

struct OptionalRuntime(Option<AppRuntime>);

impl ExitSteps for OptionalRuntime {
    async fn settle_instances(&mut self, release: LeaseRelease) -> std::result::Result<(), String> {
        match self.0.as_mut() {
            Some(runtime) => runtime.settle_instances(release).await,
            None => Ok(()),
        }
    }

    async fn stop_subscriptions(&mut self) -> std::result::Result<(), String> {
        match self.0.as_mut() {
            Some(runtime) => runtime.stop_subscriptions().await,
            None => Ok(()),
        }
    }

    async fn stop_runtime(&mut self) -> std::result::Result<(), String> {
        match self.0.as_mut() {
            Some(runtime) => runtime.stop_runtime().await,
            None => Ok(()),
        }
    }
}
