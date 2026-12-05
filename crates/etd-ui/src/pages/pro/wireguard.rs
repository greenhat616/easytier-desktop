//! WireGuard device enrollment. The displayed configuration has one disposable owner.
use crate::{
    i18n::t,
    kit::{
        dialogs::{DialogButtons, DialogResult, content_dialog},
        feedback::{Status, status_badge},
        progress::loading_state,
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::{DetailTab, Section, UiModel},
    shell::MainView,
};
use etd_app::{
    SyncState, UserCommand,
    pro::portal::{
        PortalClaimDelivery, PortalClaimGuard, PortalDeviceConfig, PortalRotationGuard,
        claim_display_retained, page_available, page_retained,
    },
};
use etd_client::CallError;
use etd_contract::{ErrorCode, InstanceId};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Task, TestSupportExt as _, TextAlign, canvas,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div, point, px,
};
use std::{
    cell::RefCell,
    fs::File,
    io::{ErrorKind, Write},
    path::Path,
    rc::Rc,
};

#[derive(Clone, PartialEq, Eq)]
enum Confirmation {
    Claim(PortalClaimGuard),
    Rotate(PortalRotationGuard),
}

#[derive(Clone, PartialEq, Eq)]
struct Scope {
    instance: InstanceId,
    device: String,
    connection: u64,
    stream: String,
    epoch: u64,
    core: String,
    key: u64,
    address: String,
    groups: Vec<String>,
    listener: String,
}
impl Scope {
    fn capture(model: &UiModel, device: &str) -> Option<Self> {
        let store = &model.store;
        let instance = model.selected_instance.as_ref()?;
        PortalClaimGuard::capture(store, instance, device)?;
        Self::metadata(model, device)
    }

    fn metadata(model: &UiModel, device: &str) -> Option<Self> {
        let store = &model.store;
        let instance = model.selected_instance.as_ref()?;
        let entry = store.instance(instance)?;
        let status = entry.status.as_ref()?;
        let portal = entry.desired.as_ref()?.spec.as_ref()?.vpn_portal.as_ref()?;
        let device_spec = portal.devices.iter().find(|d| d.name == device)?;
        Some(Self {
            instance: instance.clone(),
            device: device.into(),
            connection: store.connection_generation?,
            stream: store.negotiated.as_ref()?.stream_id.clone(),
            epoch: status.epoch,
            core: status.core_version.clone(),
            key: portal.key_generation,
            address: device_spec.virtual_ipv4_cidr.clone(),
            groups: device_spec.groups.clone(),
            listener: portal.listen_socket.clone(),
        })
    }
    fn current(&self, model: &UiModel) -> bool {
        if model.store.sync == SyncState::Stale {
            claim_display_retained(&model.store, &self.instance, &self.device)
                && Self::metadata(model, &self.device).as_ref() == Some(self)
        } else {
            Self::capture(model, &self.device).as_ref() == Some(self)
        }
    }
}

#[derive(Default)]
struct DisplaySlot {
    config: Option<PortalDeviceConfig>,
    visible: bool,
}
type Slot = Rc<RefCell<DisplaySlot>>;

#[derive(Default)]
pub(crate) struct WireGuardPageState {
    selected: Option<InstanceId>,
    confirmation: Option<Confirmation>,
    scope: Option<Scope>,
    config: Slot,
    task: Option<Task<()>>,
    export: Option<Task<()>>,
    busy: bool,
    notice: Option<&'static str>,
}

fn active(model: &UiModel, visible: bool) -> bool {
    visible
        && model.detail_tab == DetailTab::WireGuard
        && model
            .selected_instance
            .as_ref()
            .is_some_and(|id| page_available(&model.store, id) || page_retained(&model.store, id))
}

fn pending(model: &UiModel, id: &InstanceId) -> bool {
    model
        .store
        .operations
        .iter()
        .any(|op| op.instance.as_ref() == Some(id) && !op.status.is_finished())
}

impl Confirmation {
    fn current(&self, model: &UiModel) -> bool {
        match self {
            Self::Claim(g) => {
                model.selected_instance.as_ref() == Some(g.instance())
                    && !pending(model, g.instance())
                    && PortalClaimGuard::capture(&model.store, g.instance(), g.device()).as_ref()
                        == Some(g)
            }
            Self::Rotate(g) => {
                model.selected_instance.as_ref() == Some(g.instance())
                    && !pending(model, g.instance())
                    && PortalRotationGuard::capture(&model.store, g.instance()).as_ref() == Some(g)
            }
        }
    }
}

impl WireGuardPageState {
    pub(crate) fn clear(&mut self) {
        {
            let mut slot = self.config.borrow_mut();
            slot.visible = false;
            slot.config.take();
        }
        if Rc::strong_count(&self.config) > 1 {
            self.config = Slot::default();
        }
        self.selected = None;
        self.confirmation = None;
        self.scope = None;
        self.task = None;
        self.export = None;
        self.busy = false;
        self.notice = None;
    }
    pub(crate) fn reconcile(&mut self, model: &UiModel, visible: bool) {
        if !active(model, visible) {
            self.clear();
            return;
        }
        if self.selected != model.selected_instance {
            self.clear();
        } else if self.scope.as_ref().is_some_and(|s| !s.current(model)) {
            self.clear();
            self.notice = Some(t!("CB-wg-ui.authorization_changed"));
        } else if self
            .confirmation
            .as_ref()
            .is_some_and(|c| !c.current(model))
        {
            self.confirmation = None;
            self.notice = Some(t!("UI3-admin.session_changed"));
        }
        self.selected = model.selected_instance.clone();
        self.config.borrow_mut().visible = model.store.sync == SyncState::Synced;
    }
}
impl Drop for WireGuardPageState {
    fn drop(&mut self) {
        self.clear();
    }
}

fn currently_visible(view: &MainView, cx: &App) -> bool {
    active(
        view.controller.model.read(cx),
        view.controller.pro_page_visible(Section::Instances, cx),
    )
}

fn offer(view: &mut MainView, choice: Confirmation, cx: &mut Context<MainView>) {
    if currently_visible(view, cx)
        && !view.wireguard.busy
        && view.wireguard.config.borrow().config.is_none()
        && choice.current(view.controller.model.read(cx))
    {
        view.wireguard.selected = view.controller.model.read(cx).selected_instance.clone();
        view.wireguard.confirmation = Some(choice);
        view.wireguard.notice = None;
        cx.notify();
    }
}

fn confirm(
    view: &mut MainView,
    choice: Confirmation,
    result: DialogResult,
    cx: &mut Context<MainView>,
) {
    if view.wireguard.confirmation.as_ref() != Some(&choice) {
        return;
    }
    view.wireguard.confirmation = None;
    if result != DialogResult::Primary {
        cx.notify();
        return;
    }
    if !currently_visible(view, cx) || !choice.current(view.controller.model.read(cx)) {
        view.wireguard.notice = Some(t!("UI3-admin.session_changed"));
    } else {
        match choice {
            Confirmation::Rotate(guard) => {
                if !view
                    .controller
                    .try_send_command(UserCommand::RegeneratePortalServerKey { guard })
                {
                    view.wireguard.notice = Some(t!("CB-wg-ui.unavailable"));
                }
            }
            Confirmation::Claim(guard) => {
                let Some(scope) = Scope::capture(view.controller.model.read(cx), guard.device())
                else {
                    return;
                };
                let (delivery, receive) = PortalClaimDelivery::channel();
                if view
                    .controller
                    .try_send_command(UserCommand::ClaimPortalClient { guard, delivery })
                {
                    view.wireguard.scope = Some(scope.clone());
                    view.wireguard.busy = true;
                    view.wireguard.task = Some(cx.spawn(async move |this, cx| {
                        let result = receive.await;
                        let _ = this.update(cx, |view, cx| {
                            if view.wireguard.scope.as_ref() != Some(&scope)
                                || !currently_visible(view, cx)
                                || !scope.current(view.controller.model.read(cx))
                            {
                                return;
                            }
                            view.wireguard.busy = false;
                            view.wireguard.notice = match result {
                                Ok(Ok(result)) => {
                                    if let Some(config) = result.configuration {
                                        view.wireguard.config.borrow_mut().config = Some(config);
                                        None
                                    } else {
                                        Some(t!("CB-wg-ui.receipt_only"))
                                    }
                                }
                                Ok(Err(error)) => Some(claim_failure(&error)),
                                Err(_) => Some(t!("CB-wg-ui.unavailable")),
                            };
                            cx.notify();
                        });
                    }));
                } else {
                    view.wireguard.notice = Some(t!("CB-wg-ui.unavailable"));
                }
            }
        }
    }
    cx.notify();
}

pub(crate) fn claim_failure(error: &CallError) -> &'static str {
    match error {
        CallError::PermissionDenied { .. } | CallError::ElevationRequired => {
            t!("CB-wg-ui.authorization_changed")
        }
        CallError::Rejected(d) if etd_client::grpc::is_unknown_portal_device(d) => {
            t!("CB-wg-ui.device_removed")
        }
        CallError::Rejected(d) => match d.code() {
            ErrorCode::PortalConfigConsumed => t!("CB-wg-ui.already_claimed"),
            ErrorCode::InvalidSpec => t!("CB-wg-ui.invalid_configuration"),
            ErrorCode::ManagementUnavailable => t!("CB-wg-ui.kernel_unavailable"),
            other => crate::i18n::host::error_summary(other),
        },
        CallError::SessionChanged | CallError::Conflict { .. } => t!("UI3-admin.session_changed"),
        CallError::Unsupported(_) => t!("CB-wg-ui.unsupported"),
        CallError::VersionMismatch { .. } => t!("error.version_mismatch"),
        CallError::HostNotVerified(_) => t!("CB-wg-ui.unverified"),
        CallError::RequestIdReused => t!("error.request_id_reused"),
        CallError::Cancelled => t!("CB-wg-ui.cancelled"),
        _ => t!("CB-wg-ui.unavailable"),
    }
}

fn export(view: &mut MainView, cx: &mut Context<MainView>) {
    if !currently_visible(view, cx)
        || view.controller.model.read(cx).store.sync != SyncState::Synced
        || view.wireguard.busy
        || view.wireguard.config.borrow().config.is_none()
    {
        return;
    }
    let Some(scope) = view.wireguard.scope.clone() else {
        return;
    };
    let directory = directories::UserDirs::new()
        .map(|dirs| dirs.document_dir().unwrap_or(dirs.home_dir()).to_owned())
        .or_else(|| std::env::current_dir().ok());
    let Some(directory) = directory else {
        view.wireguard.notice = Some(t!("CB-wg-ui.picker_failed"));
        cx.notify();
        return;
    };
    let picker = cx.prompt_for_new_path(&directory, Some("wireguard-device.conf"));
    view.wireguard.busy = true;
    view.wireguard.export = Some(cx.spawn(async move |this, cx| {
        let path = picker.await;
        let _ = this.update(cx, |view, cx| {
            if !currently_visible(view, cx)
                || view.wireguard.scope.as_ref() != Some(&scope)
                || !scope.current(view.controller.model.read(cx))
            {
                // Reconciliation clears the slot and resets busy when the
                // page or captured scope is no longer current.
                return;
            }
            if view.controller.model.read(cx).store.sync != SyncState::Synced {
                view.wireguard.busy = false;
                view.wireguard.notice = Some(t!("CB-wg-ui.export_refreshing"));
                cx.notify();
                return;
            }
            match path {
                Ok(Ok(Some(path))) => {
                    let prepared =
                        take_for_export(&path, &mut view.wireguard.config.borrow_mut().config);
                    let (file, config) = match prepared {
                        Ok(Some(value)) => value,
                        Ok(None) => {
                            view.wireguard.busy = false;
                            cx.notify();
                            return;
                        }
                        Err(error) => {
                            view.wireguard.busy = false;
                            view.wireguard.notice = Some(match error {
                                ErrorKind::AlreadyExists => t!("CB-wg-ui.export_exists"),
                                ErrorKind::Unsupported => t!("CB-wg-ui.export_private_permissions"),
                                ErrorKind::PermissionDenied => t!("CB-wg-ui.export_permission"),
                                ErrorKind::NotFound => t!("CB-wg-ui.export_missing_folder"),
                                _ => t!("CB-wg-ui.export_open_failed"),
                            });
                            cx.notify();
                            return;
                        }
                    };
                    let owner = Rc::clone(&view.wireguard.config);
                    let write = cx.background_executor().spawn(async move {
                        write_config(file, config, PortalDeviceConfig::as_bytes)
                    });
                    // Once the new file has been opened at the user's chosen
                    // destination, complete the approved write even if the page closes.
                    cx.spawn(async move |this, cx| {
                        let result = write.await;
                        let _ = this.update(cx, |view, cx| {
                            if Rc::ptr_eq(&view.wireguard.config, &owner)
                                && view.wireguard.scope.as_ref() == Some(&scope)
                                && currently_visible(view, cx)
                                && scope.current(view.controller.model.read(cx))
                            {
                                view.wireguard.busy = false;
                                view.wireguard.notice = Some(match result {
                                    Ok(()) => t!("CB-wg-ui.exported"),
                                    Err(config) => {
                                        // Restore the same disposable owner, not a copy.
                                        // During a refresh the slot stays hidden until proof returns.
                                        view.wireguard.config.borrow_mut().config = Some(config);
                                        t!("CB-wg-ui.export_failed")
                                    }
                                });
                                cx.notify();
                            }
                            // Otherwise the failed result drops its disposable bytes.
                        });
                    })
                    .detach();
                }
                other => {
                    view.wireguard.busy = false;
                    if !matches!(other, Ok(Ok(None))) {
                        view.wireguard.notice = Some(t!("CB-wg-ui.picker_failed"));
                    }
                }
            }
            cx.notify();
        });
    }));
    cx.notify();
}

/// Create a new file before transferring the one-time owner. A failed open
/// leaves the original slot untouched. Generic over the owner so tests can
/// use nonsecret bytes without exposing a PortalDeviceConfig constructor.
fn take_for_export<T>(path: &Path, slot: &mut Option<T>) -> Result<Option<(File, T)>, ErrorKind> {
    if slot.is_none() {
        return Ok(None);
    }
    #[cfg(windows)]
    let file = etd_sysfx_os::service::create_private_export(path);
    #[cfg(not(windows))]
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options.open(path)
    };
    let file = file.map_err(|error| error.kind())?;
    Ok(slot.take().map(|config| (file, config)))
}

fn write_config<T>(mut file: File, config: T, bytes: impl FnOnce(&T) -> &[u8]) -> Result<(), T> {
    if file
        .write_all(bytes(&config))
        .and_then(|()| file.sync_all())
        .is_err()
    {
        // Only touch the just-created handle; never delete a name that may have changed.
        let _ = file.set_len(0);
        return Err(config);
    }
    Ok(())
}

const COLS: usize = 76;

fn preview_rows(bytes: &[u8]) -> Option<usize> {
    if bytes.len() > 65536
        || bytes
            .iter()
            .any(|b| !matches!(b, b' '..=b'~' | b'\n' | b'\r'))
    {
        return None;
    }
    Some(
        bytes
            .split(|&b| b == b'\n')
            .map(|line| line.len().div_ceil(COLS).max(1))
            .sum(),
    )
}

fn preview(slot: &Slot) -> AnyElement {
    let rows = slot
        .borrow()
        .config
        .as_ref()
        .and_then(|c| preview_rows(c.as_bytes()));
    let Some(rows) = rows else {
        return div()
            .child(t!("CB-wg-ui.export_to_view"))
            .into_any_element();
    };
    let slot = Rc::clone(slot);
    div()
        .id("wireguard-config-preview")
        .test_support()
        .aria_label(t!("CB-wg-ui.config_preview"))
        .overflow_x_scroll()
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, cx| {
                    let data = slot.borrow();
                    if !data.visible {
                        return;
                    }
                    let Some(config) = data.config.as_ref() else {
                        return;
                    };
                    // Shape the public ASCII alphabet, never a line of configuration.
                    // Only the transient painted arrangement reveals the borrowed bytes.
                    let run = window.text_style().to_run(1);
                    let glyphs = (b' '..=b'~')
                        .map(|b| {
                            window.text_system().shape_line(
                                (b as char).to_string().into(),
                                px(13.),
                                std::slice::from_ref(&run),
                                None,
                            )
                        })
                        .collect::<Vec<_>>();
                    let cell = glyphs
                        .iter()
                        .map(|g| g.width())
                        .fold(px(0.), |a, b| a.max(b));
                    let (mut x, mut y) = (0usize, 0usize);
                    for &b in config.as_bytes() {
                        if b == b'\r' {
                            continue;
                        }
                        if b == b'\n' {
                            x = 0;
                            y += 1;
                            continue;
                        }
                        if x == COLS {
                            x = 0;
                            y += 1;
                        }
                        if let Some(glyph) =
                            b.checked_sub(b' ').and_then(|i| glyphs.get(i as usize))
                        {
                            let _ = glyph.paint(
                                point(
                                    bounds.left() + cell * x as f32,
                                    bounds.top() + px(18.) * y as f32,
                                ),
                                px(18.),
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                        }
                        x += 1;
                    }
                },
            )
            .w(px(14. * COLS as f32))
            .h(px(18. * rows as f32)),
        )
        .into_any_element()
}

#[inline(never)]
pub(super) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    if !currently_visible(view, cx) {
        return div().into_any_element();
    }
    let model = view.controller.model.read(cx);
    if model.store.sync != SyncState::Synced {
        return div()
            .id("page-wireguard")
            .test_support()
            .child(t!("CB-wg-ui.refreshing"))
            .into_any_element();
    }
    let Some(id) = &model.selected_instance else {
        return div().into_any_element();
    };
    let Some(portal) = model
        .store
        .instance(id)
        .and_then(|e| e.desired.as_ref()?.spec.as_ref()?.vpn_portal.as_ref())
    else {
        return div().into_any_element();
    };
    let state = &view.wireguard;
    let has_config = state.config.borrow().config.is_some();
    let locked = state.busy || has_config || pending(model, id);
    let mut body = div()
        .id("page-wireguard")
        .test_support()
        .flex()
        .flex_col()
        .gap_3()
        .child(div().text_lg().font_semibold().child(t!("CB-wg-ui.title")))
        .child(div().flex().child(if portal.enabled {
            status_badge(
                "wireguard-portal-state",
                Status::Success,
                t!("CB-wg-ui.enabled"),
                cx,
            )
        } else {
            status_badge(
                "wireguard-portal-state",
                Status::Neutral,
                t!("CB-wg-ui.disabled"),
                cx,
            )
        }))
        .child(div().text_sm().child(format!(
            "{}: {}",
            t!("CB-wg-ui.listen"),
            portal.listen_socket
        )))
        .child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("CB-wg-ui.claim_requirements")),
        );
    for (i, device) in portal.devices.iter().enumerate() {
        let guard = PortalClaimGuard::capture(&model.store, id, &device.name);
        let disabled = locked || guard.is_none();
        body = body.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .p_3()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .min_w_0()
                        .child(div().font_semibold().child(device.name.clone()))
                        .child(div().text_sm().child(device.virtual_ipv4_cidr.clone()))
                        .child(div().text_xs().child(device.groups.join(", "))),
                )
                .child(action_button(
                    format!("wireguard-claim-{i}"),
                    t!("CB-wg-ui.claim"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Small).disabled(disabled),
                    cx.listener(move |view, _, _, cx| {
                        if let Some(guard) = guard.clone() {
                            offer(view, Confirmation::Claim(guard), cx);
                        }
                    }),
                )),
        );
    }
    let rotate = PortalRotationGuard::capture(&model.store, id);
    body = body
        .child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("CB-wg-ui.rotation_requirements")),
        )
        .child(action_button(
            "wireguard-rotate",
            t!("CB-wg-ui.rotate"),
            BtnStyle::new(ButtonVariant::Danger, Size::Small).disabled(locked || rotate.is_none()),
            cx.listener(move |view, _, _, cx| {
                if let Some(guard) = rotate.clone() {
                    offer(view, Confirmation::Rotate(guard), cx);
                }
            }),
        ));
    if state.busy {
        body = body.child(loading_state(
            "wireguard-working",
            t!("CB-wg-ui.working"),
            cx,
        ));
    }
    if let Some(text) = state.notice {
        body = body.child(
            FluentInfoBar::new("wireguard-notice", InfoSeverity::Warning, text)
                .status()
                .render(cx),
        );
    }
    if has_config {
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .child(div().font_semibold().child(t!("CB-wg-ui.config_preview")))
                .child(div().text_sm().child(t!("CB-wg-ui.one_time")))
                .child(preview(&state.config))
                .child(action_button(
                    "wireguard-export",
                    t!("CB-wg-ui.export"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Small).disabled(state.busy),
                    cx.listener(|view, _, _, cx| export(view, cx)),
                ))
                .child(action_button(
                    "wireguard-discard",
                    t!("CB-wg-ui.discard"),
                    BtnStyle::new(ButtonVariant::Secondary, Size::Small),
                    cx.listener(|view, _, _, cx| {
                        let selected = view.wireguard.selected.clone();
                        view.wireguard.clear();
                        view.wireguard.selected = selected;
                        view.wireguard.notice = Some(t!("CB-wg-ui.discarded"));
                        cx.notify();
                    }),
                )),
        );
    }
    if let Some(choice) = &state.confirmation {
        let (title, message, primary) = match choice {
            Confirmation::Claim(_) => (
                t!("CB-wg-ui.claim"),
                t!("CB-wg-ui.claim_confirm"),
                t!("CB-wg-ui.claim"),
            ),
            Confirmation::Rotate(_) => (
                t!("CB-wg-ui.rotate"),
                t!("CB-wg-ui.rotate_confirm"),
                t!("CB-wg-ui.rotate"),
            ),
        };
        let details = match choice {
            Confirmation::Claim(guard) => {
                Some(div().font_semibold().child(guard.device().to_owned()))
            }
            Confirmation::Rotate(_) => None,
        };
        let choice = choice.clone();
        let weak = cx.entity().downgrade();
        body = body.child(content_dialog(
            "wireguard-confirmation",
            true,
            title,
            div()
                .flex()
                .flex_col()
                .gap_2()
                .children(details)
                .child(message)
                .into_any_element(),
            DialogButtons {
                primary: Some(primary),
                secondary: None,
                close: t!("control.close"),
                default: DialogResult::None,
            },
            Rc::new(move |result, _, cx| {
                let _ = weak.update(cx, |view, cx| confirm(view, choice.clone(), result, cx));
            }),
        ));
    }
    body.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claim_message_only_names_removed_device_for_its_exact_rejection() {
        let reason = |code: ErrorCode, features: &[&str]| {
            claim_failure(&CallError::Rejected(etd_contract::ErrorDetail {
                code: code as i32,
                features: features.iter().map(|feature| (*feature).into()).collect(),
                ..Default::default()
            }))
        };
        assert_eq!(
            reason(ErrorCode::FeatureRejected, &["portal_device=unknown"]),
            t!("CB-wg-ui.device_removed")
        );
        assert_eq!(
            reason(
                ErrorCode::FeatureRejected,
                &["portal_device=unknown", "other"]
            ),
            t!("error.feature_rejected")
        );
        assert_eq!(
            reason(ErrorCode::InvalidSpec, &["portal_device=unknown"]),
            t!("CB-wg-ui.invalid_configuration")
        );
    }

    #[test]
    fn failed_open_keeps_the_owner_and_an_explicit_retry_writes_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("existing.conf");
        std::fs::write(&path, b"existing").unwrap();
        let sample = b"public synthetic fixture\r\n";
        let mut slot = Some(sample.to_vec());
        assert!(matches!(
            take_for_export(&path, &mut slot),
            Err(ErrorKind::AlreadyExists)
        ));
        assert_eq!(slot.as_deref(), Some(sample.as_slice()));
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");

        let new = dir.path().join("new.conf");
        let (file, config) = take_for_export(&new, &mut slot).unwrap().unwrap();
        assert!(slot.is_none());
        assert!(write_config(file, config, Vec::as_slice).is_ok());
        assert_eq!(std::fs::read(&new).unwrap(), sample);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&new).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }

    #[test]
    fn failed_write_returns_the_same_owner_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("readonly.conf");
        std::fs::write(&path, b"").unwrap();
        let file = File::open(&path).unwrap(); // deliberately not opened for writing
        let config = b"public synthetic fixture".to_vec();
        let address = config.as_ptr();
        let config = write_config(file, config, Vec::as_slice).unwrap_err();
        assert_eq!(config.as_ptr(), address);
        let mut slot = Some(config);
        let new = dir.path().join("retry.conf");
        let (file, config) = take_for_export(&new, &mut slot).unwrap().unwrap();
        assert!(write_config(file, config, Vec::as_slice).is_ok());
        assert_eq!(std::fs::read(&new).unwrap(), b"public synthetic fixture");
    }

    #[test]
    fn preview_is_bounded_and_uses_only_printable_ascii() {
        assert_eq!(preview_rows(b"synthetic preview\nsecond line"), Some(2));
        assert_eq!(preview_rows(&[b'x'; COLS + 1]), Some(2));
        assert_eq!(preview_rows(b"\x01"), None);
        assert_eq!(preview_rows(&vec![b'x'; 65537]), None);
    }
}
