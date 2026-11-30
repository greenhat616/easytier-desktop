//! Header bar and global status/alert banners:
//! - Host reconnecting banner
//! - "Cut, unconfirmed · retry" banner with per-instance Retry Confirm action
//! - `NotInstalled` → offer service install
//! - Elevated user host refused → offer the service
//! - Elevated session (Windows): first-run choice, the refusals with their
//!   advice, "host exited" with Connect / Clean up (doc#13 #choose #ipc)
//! - Upgrade required, unverified host, tray-unavailable keep-window notice, and operations bar
//!
//! Each banner is rendered in its own `#[inline(never)]` helper returning
//! [`AnyElement`] so debug stack frames remain small on Windows' 1 MiB main stack.

use crate::i18n::t;

use etd_app::{
    HostLink, LaunchFailure, LaunchFailureKind, Operation, OperationStatus, UserCommand,
    window_tray::ExitReason,
};
use etd_contract::{HostMode, HostPhase, InstanceId};
use gpui_kit::{
    AnyElement, App, Context, Hsla, InteractiveElement as _, IntoElement, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, button::ButtonVariant},
    div,
};

use etd_app::launcher_session::HostChoice;

use crate::{
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    model::{CleanupStatus, InstallStatus},
    shell::MainView,
};

#[inline(never)]
pub fn render_header(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let sec_bg = cx.theme().secondary;
    let sec_fg = cx.theme().secondary_foreground;
    let warn = cx.theme().warning;
    let title_bar = crate::theme::chrome_fill(cx, cx.theme().title_bar);

    let (link_label, tray_available, session_available) = {
        let model = view.controller.model.read(cx);
        let mode_label = match model.store.negotiated.as_ref().map(|n| n.host_mode) {
            Some(HostMode::Service) => t!("host.system_service"),
            Some(HostMode::User) => t!("host.user_host"),
            Some(HostMode::ElevatedSession) => t!("host.elevated_session"),
            _ => t!("host.disconnected"),
        };
        let phase_label = match model.store.phase {
            HostPhase::Serving => t!("host.serving"),
            HostPhase::SelfCheck => t!("host.self_check"),
            HostPhase::DiagnosticOnly => t!("host.diagnostic_only"),
            HostPhase::ShuttingDown => t!("host.shutting_down"),
            _ => t!("host.idle"),
        };
        let link_label = match &model.store.link {
            HostLink::Idle => t!("host.idle").to_owned(),
            HostLink::NoHost => t!("host.no_host").to_owned(),
            HostLink::Launching(mode) => t!(
                "host.launching",
                mode = match mode {
                    HostMode::User => t!("host.user_host"),
                    HostMode::Service => t!("host.system_service"),
                    HostMode::ElevatedSession => t!("host.elevated_session"),
                    _ => t!("UI3-detail.network.unspecified"),
                }
            ),
            HostLink::LaunchFailed(_) => t!("host.launch_failed").to_owned(),
            HostLink::Connecting => t!("host.connecting").to_owned(),
            HostLink::Connected => t!(
                "host.connected",
                mode_label = mode_label,
                phase_label = phase_label
            ),
            HostLink::Reconnecting { attempt } => t!("host.reconnecting", attempt = attempt),
            HostLink::UpgradeRequired { .. } => t!("host.upgrade_required").to_owned(),
            HostLink::Closed => t!("host.closed").to_owned(),
        };
        (
            link_label,
            model.tray_available,
            model.session_form_available(),
        )
    };

    let mut left = div().flex().flex_row().items_center().gap_3().child(
        div()
            .id("header-host-status")
            .role(Role::Status)
            .test_support()
            .aria_label(SharedString::from(link_label.clone()))
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(sec_bg)
            .text_xs()
            .text_color(sec_fg)
            .child(link_label),
    );

    if !tray_available {
        let note = t!("host.no_system_tray");
        left = left.child(
            div()
                .id("header-no-tray-badge")
                .test_support()
                .aria_label(SharedString::from(note))
                .px_2()
                .py_1()
                .rounded_sm()
                // Keep the warning pill readable even over native Mica.
                .bg(Hsla::from(
                    cx.theme()
                        .popover
                        .to_rgb()
                        .blend(warn.opacity(0.2).to_rgb()),
                ))
                .text_xs()
                .text_color(warn)
                .child(note),
        );
    }

    let svc_btn = action_button(
        "btn-connect-service",
        t!("host.service"),
        BtnStyle::new(ButtonVariant::Default, Size::XSmall)
            .outline()
            .icon("fluent/server.svg"),
        cx.listener(|this, _, _, _| {
            this.controller
                .send_command(UserCommand::Connect(HostMode::Service));
        }),
    );
    let user_btn = action_button(
        "btn-connect-user",
        t!("host.user_host"),
        BtnStyle::new(ButtonVariant::Default, Size::XSmall)
            .outline()
            .icon("fluent/person.svg"),
        cx.listener(|this, _, _, _| {
            this.controller
                .send_command(UserCommand::Connect(HostMode::User));
        }),
    );
    let session_btn = session_available.then(|| {
        action_button(
            "btn-connect-session",
            t!("host.elevated_session"),
            BtnStyle::new(ButtonVariant::Default, Size::XSmall)
                .outline()
                .icon("fluent/shield.svg"),
            cx.listener(|this, _, _, _| {
                this.controller
                    .send_command(UserCommand::Connect(HostMode::ElevatedSession));
            }),
        )
    });
    let refresh_btn = action_button(
        "btn-refresh",
        t!("host.refresh"),
        BtnStyle::new(ButtonVariant::Ghost, Size::XSmall).icon("fluent/arrow-clockwise.svg"),
        cx.listener(|this, _, _, _| {
            this.controller.send_command(UserCommand::Refresh);
        }),
    );
    let exit_btn = action_button(
        "btn-app-exit",
        t!("host.exit"),
        BtnStyle::new(ButtonVariant::Danger, Size::XSmall).icon("fluent/sign-out.svg"),
        cx.listener(|this, _, _, cx| {
            this.controller.request_exit(ExitReason::AppMenu, cx);
        }),
    );

    let right = div()
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(svc_btn)
        .children(session_btn)
        .child(user_btn)
        .child(refresh_btn)
        .child(exit_btn);

    div()
        .id("app-header")
        .test_support()
        .h(gpui_kit::px(52.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .px_4()
        .py_2()
        .bg(title_bar)
        .child(left)
        .child(right)
        .into_any_element()
}

#[inline(never)]
pub fn render_banners(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let mut items: Vec<AnyElement> = render_preferences_banner(cx).into_iter().collect();

    let (
        reconnecting_attempt,
        cut_instances,
        elevated_refused,
        not_installed,
        launch_failure,
        no_host,
        is_elevated,
        install_status,
        upgrade_required,
        unverified_host,
        keep_window_notice,
        actionable_ops,
    ) = {
        let model = view.controller.model.read(cx);
        let store = &model.store;
        let reconnecting_attempt = match store.link {
            HostLink::Reconnecting { attempt } => Some(attempt),
            _ => None,
        };
        let launch_failure = match &store.link {
            HostLink::LaunchFailed(f) => Some(f.clone()),
            _ => None,
        };
        let upgrade_required = match store.link {
            HostLink::UpgradeRequired {
                host_major,
                host_minor,
            } => Some((host_major, host_minor)),
            _ => None,
        };
        let actionable_ops: Vec<Operation> = store
            .operations
            .iter()
            .filter(|op| {
                matches!(
                    op.status,
                    OperationStatus::Unconfirmed(_) | OperationStatus::Failed(_)
                )
            })
            .cloned()
            .collect();
        (
            reconnecting_attempt,
            model.cut_unconfirmed_instances(),
            model.is_elevated_user_host_refused(),
            model.is_service_not_installed(),
            launch_failure,
            store.link == HostLink::NoHost,
            model.is_elevated,
            model.install_status.clone(),
            upgrade_required,
            store.unverified_host.clone(),
            model.keep_window_notice,
            actionable_ops,
        )
    };

    let model = view.controller.model.read(cx);
    let session_available = model.session_form_available();
    let host_choice = model.host_choice;
    let session_exited = model.store.session_host_exited;
    let cleaning = matches!(model.cleanup_status, Some(CleanupStatus::InProgress));
    let profile_banner = render_profile_error(model.store.profile_error.as_deref(), cx);
    let cleanup_banner = match &model.cleanup_status {
        Some(CleanupStatus::Finished(result)) => Some(render_cleanup_result(result, cx)),
        _ => None,
    };
    if session_exited {
        items.push(render_session_exited_banner(cleaning, cx));
    } else if let Some(attempt) = reconnecting_attempt {
        items.push(render_reconnecting_banner(attempt, cx));
    }
    items.extend(cleanup_banner);
    if !cut_instances.is_empty() {
        items.push(render_cut_unconfirmed_banner(cut_instances, cx));
    }
    if elevated_refused {
        items.push(render_elevated_refused_banner(cx));
    } else if not_installed {
        items.push(render_not_installed_banner(
            matches!(install_status, Some(InstallStatus::InProgress)),
            is_elevated,
            cx,
        ));
    } else if let Some(failure) = launch_failure {
        items.push(render_launch_failed_banner(&failure, cx));
    } else if no_host && session_available {
        items.push(render_host_choice_banner(host_choice, cx));
    } else if no_host {
        items.push(render_no_host_banner(is_elevated, cx));
    }

    if let Some(InstallStatus::Failed(err)) = install_status {
        let retry = action_button(
            "btn-retry-install",
            t!("host.retry"),
            BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
            cx.listener(|this, _, _, cx| this.controller.request_service_install(cx)),
        );
        items.push(
            FluentInfoBar::new("banner-install-failed", InfoSeverity::Error, err.summary)
                .title(t!("host.install_failed"))
                .details(err.details)
                .actions([retry])
                .render(cx),
        );
    }
    if let Some((host_major, host_minor)) = upgrade_required {
        items.push(render_simple_alert(
            "banner-upgrade-required",
            t!(
                "host.contract_incompatible",
                host_major = host_major,
                host_minor = host_minor
            ),
            None,
            InfoSeverity::Error,
            cx,
        ));
    }
    if let Some(reason) = unverified_host {
        items.push(render_simple_alert(
            "banner-unverified-host",
            t!("host.unverified_endpoint").into(),
            Some(reason),
            InfoSeverity::Error,
            cx,
        ));
    }
    if keep_window_notice {
        items.push(render_keep_window_banner(cx));
    }
    items.extend(profile_banner);
    if !actionable_ops.is_empty() {
        items.push(render_operations_bar(&actionable_ops, cx));
    }

    let has_items = !items.is_empty();
    let stack = div()
        .id("banners-stack")
        .test_support()
        .flex()
        .flex_col()
        .gap_2()
        .children(items);
    let stack = if has_items {
        stack.px(gpui_kit::px(24.)).pt_3().pb_2()
    } else {
        stack
    };
    stack.into_any_element()
}

pub(crate) fn render_profile_error(reason: Option<&str>, cx: &App) -> Option<AnyElement> {
    let reason = reason?;
    Some(render_simple_alert(
        "banner-profile-error",
        t!("host.profile_error").into(),
        Some(reason.to_owned()),
        InfoSeverity::Warning,
        cx,
    ))
}

#[inline(never)]
pub(crate) fn render_preferences_banner(cx: &App) -> Option<AnyElement> {
    use crate::preferences::PreferenceNotice;
    use etd_app::ui_prefs::PreferencesError;
    let bar = match crate::theme::preference_notice(cx)? {
        PreferenceNotice::Failed(PreferencesError::Invalid) => {
            let reset = action_button(
                "btn-reset-preferences",
                t!("prefs.reset"),
                BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
                |_, window, cx| crate::theme::reset_corrupt_preferences(window, cx),
            );
            FluentInfoBar::new(
                "banner-preferences",
                InfoSeverity::Warning,
                t!("prefs.corrupt"),
            )
            .actions([reset])
        }
        PreferenceNotice::Failed(PreferencesError::UnsupportedVersion { found }) => {
            FluentInfoBar::new(
                "banner-preferences",
                InfoSeverity::Warning,
                t!("prefs.newer", version = found),
            )
        }
        PreferenceNotice::Failed(PreferencesError::ResetAfterBackup { backup, source }) => {
            FluentInfoBar::new(
                "banner-preferences",
                InfoSeverity::Error,
                t!("prefs.reset_incomplete", path = backup.display()),
            )
            .details(Some(source.to_string()))
        }
        PreferenceNotice::Failed(PreferencesError::Io(error)) => {
            FluentInfoBar::new("banner-preferences", InfoSeverity::Warning, t!("prefs.io"))
                .details(Some(error.to_string()))
        }
        PreferenceNotice::Unavailable => FluentInfoBar::new(
            "banner-preferences",
            InfoSeverity::Warning,
            t!("prefs.unavailable"),
        ),
        PreferenceNotice::Restored(path) => {
            let dismiss = action_button(
                "btn-dismiss-preferences",
                t!("host.dismiss"),
                BtnStyle::new(ButtonVariant::Ghost, Size::XSmall),
                |_, window, cx| crate::theme::dismiss_restored_notice(window, cx),
            );
            FluentInfoBar::new(
                "banner-preferences",
                InfoSeverity::Success,
                t!("prefs.restored", path = path.display()),
            )
            .status()
            .close(dismiss)
        }
    };
    Some(bar.render(cx))
}

#[inline(never)]
fn render_reconnecting_banner(attempt: u32, cx: &mut Context<MainView>) -> AnyElement {
    let msg = t!("host.reconnecting_detail", attempt = attempt);
    let btn = action_button(
        "btn-reconnecting-refresh",
        t!("host.retry_now"),
        BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
        cx.listener(|this, _, _, _| {
            this.controller.send_command(UserCommand::Refresh);
        }),
    );
    FluentInfoBar::new("banner-reconnecting", InfoSeverity::Warning, msg)
        .title(t!("host.connection_interrupted"))
        .actions([btn])
        .render(cx)
}

#[inline(never)]
fn render_cut_unconfirmed_banner(
    cut_instances: Vec<(InstanceId, String)>,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let names = cut_instances
        .iter()
        .map(|(_, name)| name.as_str())
        .collect::<Vec<_>>()
        .join(t!("host.list_separator"));
    let summary = t!("host.cut_unconfirmed_detail", names = names);
    let mut action_btns: Vec<AnyElement> = Vec::with_capacity(cut_instances.len());
    for (id, name) in cut_instances {
        let btn_id = SharedString::from(format!("btn-banner-retry-confirm-{}", id.0));
        let retry_id = id.clone();
        action_btns.push(action_button(
            btn_id,
            SharedString::from(t!("host.retry_named", name = name)),
            BtnStyle::new(ButtonVariant::Warning, Size::XSmall),
            cx.listener(move |this, _, _, _| {
                this.controller
                    .send_command(UserCommand::RetryConfirmStop(retry_id.clone()));
            }),
        ));
    }
    FluentInfoBar::new("banner-cut-unconfirmed", InfoSeverity::Error, summary)
        .title(t!("host.stop_confirmation_required"))
        .actions(action_btns)
        .render(cx)
}

#[inline(never)]
fn render_elevated_refused_banner(cx: &mut Context<MainView>) -> AnyElement {
    let msg = t!("host.elevated_refusal_detail");
    let connect_btn = action_button(
        "btn-offer-service-connect",
        t!("host.use_system_service"),
        BtnStyle::new(ButtonVariant::Primary, Size::XSmall),
        cx.listener(|this, _, _, _| {
            this.controller
                .send_command(UserCommand::Connect(HostMode::Service));
        }),
    );
    let install_btn = action_button(
        "btn-offer-service-install",
        t!("host.install_system_service"),
        BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
        cx.listener(|this, _, _, cx| {
            this.controller.request_service_install(cx);
        }),
    );
    FluentInfoBar::new("banner-elevated-user-refused", InfoSeverity::Warning, msg)
        .title(t!("host.elevated_user_host_refused"))
        .actions([connect_btn, install_btn])
        .render(cx)
}

#[inline(never)]
fn render_not_installed_banner(
    installing: bool,
    is_elevated: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let msg = t!("host.install_offer");
    let mut btns = vec![action_button(
        "btn-install-service",
        if installing {
            t!("host.installing_service")
        } else {
            t!("host.install_system_service")
        },
        BtnStyle::new(ButtonVariant::Primary, Size::XSmall).loading(installing),
        cx.listener(|this, _, _, cx| {
            this.controller.request_service_install(cx);
        }),
    )];
    if !is_elevated {
        btns.push(action_button(
            "btn-fallback-user-host",
            t!("host.use_user_host_no_tun"),
            BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
            cx.listener(|this, _, _, _| {
                this.controller
                    .send_command(UserCommand::Connect(HostMode::User));
            }),
        ));
    }
    FluentInfoBar::new("banner-not-installed", InfoSeverity::Informational, msg)
        .title(t!("host.system_service_not_installed"))
        .actions(btns)
        .render(cx)
}

#[inline(never)]
fn render_launch_failed_banner(failure: &LaunchFailure, cx: &mut Context<MainView>) -> AnyElement {
    let msg = crate::i18n::host::launch_failure(failure);
    let mut btns = Vec::new();
    match failure.kind {
        LaunchFailureKind::ElevationDenied | LaunchFailureKind::Spawn
            if failure.mode == Some(HostMode::ElevatedSession) =>
        {
            btns.push(session_connect_button("btn-failed-session-connect", cx));
        }
        LaunchFailureKind::ServiceInstalled => btns.push(action_button(
            "btn-failed-use-service",
            t!("host.connect_service"),
            BtnStyle::new(ButtonVariant::Primary, Size::XSmall),
            cx.listener(|this, _, _, _| {
                this.controller
                    .send_command(UserCommand::Connect(HostMode::Service));
            }),
        )),
        LaunchFailureKind::OtherUsersLeftovers => btns.push(action_button(
            "btn-failed-cleanup-all",
            t!("session.clean_up"),
            BtnStyle::new(ButtonVariant::Primary, Size::XSmall),
            cx.listener(|this, _, _, cx| {
                this.controller.request_session_cleanup(true, cx);
            }),
        )),
        _ => {}
    }
    btns.push(action_button(
        "btn-retry-autoconnect",
        t!("host.retry_auto_connect"),
        BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
        cx.listener(|this, _, _, _| {
            this.controller.send_command(UserCommand::AutoConnect);
        }),
    ));
    let title = if failure.mode == Some(HostMode::ElevatedSession) {
        t!("session.launch_failed")
    } else {
        t!("host.host_launch_failed")
    };
    FluentInfoBar::new("banner-launch-failed", InfoSeverity::Error, msg)
        .title(title)
        .details(Some(failure.message.clone()))
        .actions(btns)
        .render(cx)
}

fn session_connect_button(id: &'static str, cx: &mut Context<MainView>) -> AnyElement {
    action_button(
        id,
        t!("session.connect"),
        BtnStyle::new(ButtonVariant::Primary, Size::XSmall),
        cx.listener(|this, _, _, _| {
            this.controller
                .send_command(UserCommand::Connect(HostMode::ElevatedSession));
        }),
    )
}

/// doc#13 #sequence outcome 3: never restarted automatically.
#[inline(never)]
fn render_session_exited_banner(cleaning: bool, cx: &mut Context<MainView>) -> AnyElement {
    let msg = t!("session.exited_detail");
    let cleanup = action_button(
        "btn-session-cleanup",
        if cleaning {
            t!("session.cleaning")
        } else {
            t!("session.clean_up")
        },
        BtnStyle::new(ButtonVariant::Default, Size::XSmall)
            .outline()
            .loading(cleaning),
        cx.listener(|this, _, _, cx| {
            this.controller.request_session_cleanup(false, cx);
        }),
    );
    FluentInfoBar::new("banner-session-exited", InfoSeverity::Warning, msg)
        .title(t!("session.exited"))
        .actions([session_connect_button("btn-session-reconnect", cx), cleanup])
        .render(cx)
}

/// First run on an administrator account without the service (doc#13
/// #choose): install the service, or ask for administrator permission each
/// time. Once chosen, the remembered way comes first.
#[inline(never)]
fn render_host_choice_banner(choice: Option<HostChoice>, cx: &mut Context<MainView>) -> AnyElement {
    let session_first = choice == Some(HostChoice::ElevatedSession);
    let variant = |primary: bool| {
        if primary {
            ButtonVariant::Primary
        } else {
            ButtonVariant::Default
        }
    };
    let install = action_button(
        "btn-choice-install-service",
        t!("host.install_system_service"),
        BtnStyle::new(variant(!session_first), Size::XSmall),
        cx.listener(|this, _, _, cx| {
            this.controller.choose_host(HostChoice::Service, cx);
        }),
    );
    let session = action_button(
        "btn-choice-elevated-session",
        t!("session.ask_each_time"),
        BtnStyle::new(variant(session_first), Size::XSmall),
        cx.listener(|this, _, _, cx| {
            this.controller.choose_host(HostChoice::ElevatedSession, cx);
        }),
    );
    let (title, msg) = if session_first {
        (t!("session.not_connected"), t!("session.connect_detail"))
    } else {
        (t!("session.choose"), t!("session.choose_detail"))
    };
    let buttons = if session_first {
        [session, install]
    } else {
        [install, session]
    };
    FluentInfoBar::new("banner-host-choice", InfoSeverity::Informational, msg)
        .title(title)
        .status()
        .actions(buttons)
        .render(cx)
}

#[inline(never)]
fn render_no_host_banner(is_elevated: bool, cx: &mut Context<MainView>) -> AnyElement {
    let msg = if is_elevated {
        t!("host.elevated_no_host")
    } else {
        t!("host.no_host_options")
    };
    let mut btns = vec![
        action_button(
            "btn-nohost-install-service",
            t!("host.install_system_service"),
            BtnStyle::new(ButtonVariant::Primary, Size::XSmall),
            cx.listener(|this, _, _, cx| {
                this.controller.request_service_install(cx);
            }),
        ),
        action_button(
            "btn-nohost-connect-service",
            t!("host.connect_service"),
            BtnStyle::new(ButtonVariant::Default, Size::XSmall).outline(),
            cx.listener(|this, _, _, _| {
                this.controller
                    .send_command(UserCommand::Connect(HostMode::Service));
            }),
        ),
    ];
    if !is_elevated {
        btns.push(action_button(
            "btn-nohost-start-user",
            t!("host.start_user_host"),
            BtnStyle::new(ButtonVariant::Secondary, Size::XSmall),
            cx.listener(|this, _, _, _| {
                this.controller
                    .send_command(UserCommand::Connect(HostMode::User));
            }),
        ));
    }
    FluentInfoBar::new("banner-no-host", InfoSeverity::Informational, msg)
        .title(t!("host.no_host_is_running"))
        .status()
        .actions(btns)
        .render(cx)
}

#[inline(never)]
fn render_keep_window_banner(cx: &mut Context<MainView>) -> AnyElement {
    let msg = t!("host.no_tray_detail");
    let btn = action_button(
        "btn-dismiss-keep-window",
        t!("host.dismiss"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Size(gpui_kit::px(38.)))
            .icon("fluent/dismiss.svg")
            .icon_only(),
        cx.listener(|this, _, _, cx| {
            this.controller.dismiss_keep_window_notice(cx);
        }),
    );
    FluentInfoBar::new("banner-keep-window", InfoSeverity::Informational, msg)
        .title(t!("host.no_system_tray"))
        .status()
        .close(btn)
        .render(cx)
}

#[inline(never)]
fn render_cleanup_result(
    result: &Result<
        etd_app::launcher_session::CleanupDone,
        etd_app::launcher_session::CleanupError,
    >,
    cx: &App,
) -> AnyElement {
    let (id, severity, title, diagnostic) = match result {
        Ok(done) => (
            "banner-cleanup-done",
            InfoSeverity::Success,
            t!("session.cleanup_done"),
            crate::i18n::cleanup::done(done),
        ),
        Err(error) => (
            "banner-cleanup-failed",
            InfoSeverity::Error,
            t!("session.cleanup_failed"),
            crate::i18n::cleanup::failure(error),
        ),
    };
    FluentInfoBar::new(id, severity, diagnostic.summary)
        .title(title)
        .details(diagnostic.details)
        .render(cx)
}

#[inline(never)]
fn render_simple_alert(
    id: &'static str,
    msg: String,
    details: Option<String>,
    severity: InfoSeverity,
    cx: &App,
) -> AnyElement {
    FluentInfoBar::new(id, severity, msg)
        .details(details)
        .title(if severity == InfoSeverity::Error {
            t!("host.problem")
        } else {
            t!("host.warning")
        })
        .render(cx)
}

#[inline(never)]
fn render_operations_bar(ops: &[Operation], cx: &mut Context<MainView>) -> AnyElement {
    let rows: Vec<AnyElement> = ops
        .iter()
        .filter_map(|op| render_operation_row(op, cx))
        .collect();
    div()
        .id("operations-bar")
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .into_any_element()
}

#[inline(never)]
fn render_operation_row(op: &Operation, cx: &mut Context<MainView>) -> Option<AnyElement> {
    let req_id = op.request_id.clone();
    let req_id_dismiss = op.request_id.clone();
    let (failure, can_retry) = match &op.status {
        OperationStatus::Unconfirmed(failure) => (failure, true),
        OperationStatus::Failed(failure) => (failure, false),
        _ => return None,
    };
    let diagnostic = crate::i18n::host::failure(failure);
    let kind = crate::i18n::host::operation(op.kind);
    let label = if can_retry {
        t!(
            "host.operation_unconfirmed",
            kind = kind,
            reason = diagnostic.summary
        )
    } else {
        t!(
            "host.operation_failed",
            kind = kind,
            reason = diagnostic.summary
        )
    };
    let mut btns = Vec::new();
    if can_retry {
        btns.push(action_button(
            SharedString::from(format!("btn-op-retry-{}", req_id.0)),
            t!("host.retry"),
            BtnStyle::new(ButtonVariant::Warning, Size::XSmall),
            cx.listener(move |this, _, _, _| {
                this.controller
                    .send_command(UserCommand::RetryOperation(req_id.clone()));
            }),
        ));
    }
    btns.push(action_button(
        SharedString::from(format!("btn-op-dismiss-{}", req_id_dismiss.0)),
        t!("host.dismiss"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Size(gpui_kit::px(38.)))
            .icon("fluent/dismiss.svg")
            .icon_only(),
        cx.listener(move |this, _, _, _| {
            this.controller
                .send_command(UserCommand::DismissOperation(req_id_dismiss.clone()));
        }),
    ));
    let close = btns.pop().expect("dismiss action is always present");
    Some(
        FluentInfoBar::new(
            SharedString::from(format!("operation-{}", op.request_id.0)),
            if can_retry {
                InfoSeverity::Warning
            } else {
                InfoSeverity::Error
            },
            label,
        )
        .details(diagnostic.details)
        .actions(btns)
        .close(close)
        .render(cx),
    )
}
