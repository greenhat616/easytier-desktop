//! Simple-mode summaries use typed VM states. Technical messages remain in Details.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use etd_app::{HostLink, LaunchFailureKind, StateStore, simple::vm::SimpleBanner};
use etd_contract::{ErrorCode, InstanceId, v1::NoticeLevel};
use gpui_kit::{
    AnyElement, App, Context,
    component::{Size, button::ButtonVariant},
};

use crate::{
    i18n::{Diagnostic, host, t},
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    model::InstallStatus,
    shell::MainView,
};

pub(super) fn retry_seconds(at: i64) -> u64 {
    let timestamp = Duration::from_millis(at.max(0) as u64);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let left = timestamp.saturating_sub(now);
    left.as_secs() + u64::from(left.subsec_nanos() != 0)
}

fn state_detail(store: &StateStore, instance: Option<&InstanceId>) -> String {
    let Some(entry) = instance.and_then(|id| store.instances.get(id)) else {
        return String::new();
    };
    let mut lines = Vec::new();
    if let Some(status) = &entry.status {
        if !status.message.is_empty() {
            lines.push(
                host::start_wait(&status.message, store).unwrap_or_else(|| status.message.clone()),
            );
        }
        if let Some(code) = status.last_exit.as_ref().and_then(|exit| exit.code) {
            lines.push(t!("UI1-ui.exit_code", code = code));
        }
    }
    if let Some(notice) = &entry.notice
        && !notice.message.is_empty()
    {
        let text =
            host::start_wait(&notice.message, store).unwrap_or_else(|| notice.message.clone());
        if !lines.contains(&text) {
            lines.push(text);
        }
    }
    lines.join("\n")
}

/// Shared localized explanation of the captured host/room state; the lobby
/// renders its own actions, while diagnosis only displays this explanation.
pub(in crate::pages::simple) fn diagnostic(
    state: &SimpleBanner,
    store: &StateStore,
    instance: Option<&InstanceId>,
) -> (InfoSeverity, Diagnostic) {
    use InfoSeverity::{Error, Informational, Warning};
    use etd_app::simple::vm::SimpleJoinFailure;
    let plain = |message| Diagnostic::new(message, "");
    match state {
        SimpleBanner::ChooseHost => (Informational, plain(t!("UI1-ui.choose_host"))),
        SimpleBanner::HostPending => (Informational, plain(t!("UI1-ui.host_pending"))),
        SimpleBanner::HostReconnecting => (Warning, plain(t!("UI1-ui.host_reconnecting"))),
        SimpleBanner::HostUnverified => (
            Error,
            Diagnostic::new(
                t!("UI1-ui.host_unverified"),
                store.unverified_host.as_deref().unwrap_or_default(),
            ),
        ),
        SimpleBanner::UpgradeRequired => {
            let detail = match store.link {
                HostLink::UpgradeRequired {
                    host_major,
                    host_minor,
                } => t!(
                    "host.contract_incompatible",
                    host_major = host_major,
                    host_minor = host_minor
                ),
                _ => String::new(),
            };
            (
                Error,
                Diagnostic::new(t!("UI1-ui.upgrade_required"), detail),
            )
        }
        SimpleBanner::SessionExited => (Warning, plain(t!("UI1-ui.session_exited"))),
        SimpleBanner::LaunchFailed(failure) => {
            let summary = if failure.kind == LaunchFailureKind::ElevationDenied {
                t!("UI1-ui.consent_declined")
            } else {
                host::launch_failure(failure)
            };
            (Error, Diagnostic::new(summary, &failure.message))
        }
        SimpleBanner::HostSelfCheck => (Informational, plain(t!("UI1-ui.host_self_check"))),
        SimpleBanner::HostDiagnostic => (Error, plain(t!("UI1-ui.host_diagnostic"))),
        SimpleBanner::HostShuttingDown => (Warning, plain(t!("UI1-ui.host_stopping"))),
        SimpleBanner::HostSwitchBlocked => (Warning, plain(t!("UI1-ui.host_switch_blocked"))),
        SimpleBanner::UnknownHostPhase => (Warning, plain(t!("UI1-ui.unknown_host_state"))),
        SimpleBanner::JoinNotApplied(reason) => (
            Warning,
            plain(match reason {
                SimpleJoinFailure::PrivilegedHostRequired => t!("UI1-ui.join_privileged"),
                SimpleJoinFailure::ActiveSession => t!("UI1-ui.join_active_session"),
                SimpleJoinFailure::HostOrRoleMismatch => t!("UI1-ui.join_host_or_role"),
                SimpleJoinFailure::RoomIdentityChanged => t!("UI2-lobby.join_identity_changed"),
                SimpleJoinFailure::RoomAlreadyActive => t!("UI1-ui.join_room_active"),
            }),
        ),
        SimpleBanner::PermissionDenied => (Error, plain(t!("error.permission_denied"))),
        SimpleBanner::Starting => (Informational, plain(t!("UI1-ui.joining"))),
        SimpleBanner::ManagementUnavailable => (Informational, plain(t!("UI1-ui.members_pending"))),
        SimpleBanner::Stopping | SimpleBanner::Reclaiming => {
            (Informational, plain(t!("UI2-lobby.disconnecting")))
        }
        SimpleBanner::Backoff {
            next_restart_unix_ms,
        } => {
            let seconds = retry_seconds(*next_restart_unix_ms);
            let summary = if seconds == 0 {
                t!("UI1-ui.retry_pending").to_owned()
            } else {
                t!("UI1-ui.retry_in", seconds = seconds)
            };
            (
                Warning,
                Diagnostic::new(summary, state_detail(store, instance)),
            )
        }
        SimpleBanner::GaveUp
        | SimpleBanner::Quarantined
        | SimpleBanner::CutUnconfirmed
        | SimpleBanner::Waiting
        | SimpleBanner::UnknownInstance => {
            let (level, summary) = match state {
                SimpleBanner::GaveUp => (Error, t!("UI1-ui.gave_up")),
                SimpleBanner::Quarantined => (Error, t!("UI1-ui.quarantined")),
                SimpleBanner::CutUnconfirmed => (Warning, t!("UI1-ui.unconfirmed")),
                SimpleBanner::Waiting => (Informational, t!("UI1-ui.waiting")),
                _ => (Warning, t!("UI1-ui.unknown_network_state")),
            };
            (
                level,
                Diagnostic::new(summary, state_detail(store, instance)),
            )
        }
        SimpleBanner::OperationFailed(error) => (Error, host::network_failure(error, store)),
        SimpleBanner::ConfigRejected(reason) => (Error, host::config_rejection(reason)),
        SimpleBanner::OperationUnconfirmed(error) => {
            let diagnostic = host::network_failure(error, store);
            (
                Warning,
                Diagnostic {
                    summary: t!("UI1-ui.operation_unconfirmed", reason = diagnostic.summary),
                    details: diagnostic.details,
                },
            )
        }
    }
}

#[inline(never)]
pub(super) fn status(
    state: &SimpleBanner,
    view: &MainView,
    cx: &mut Context<MainView>,
) -> AnyElement {
    use InfoSeverity::Informational;
    use etd_app::simple::vm::SimpleJoinFailure;
    let model = view.controller.model.read(cx);
    let (severity, diagnostic) = diagnostic(state, &model.store, model.simple_instance.as_ref());
    let installing = matches!(model.install_status, Some(InstallStatus::InProgress));
    let mut banner = FluentInfoBar::new("simple-status-banner", severity, diagnostic.summary)
        .details(diagnostic.details);
    if severity == Informational {
        banner = banner.status();
    }
    let offer_install = matches!(
        state,
        SimpleBanner::HostUnverified
            | SimpleBanner::UpgradeRequired
            | SimpleBanner::JoinNotApplied(SimpleJoinFailure::PrivilegedHostRequired)
    ) || matches!(state, SimpleBanner::LaunchFailed(f) if matches!(f.kind, LaunchFailureKind::ElevationDenied | LaunchFailureKind::Unsupported | LaunchFailureKind::NotInstalled))
        || matches!(state, SimpleBanner::OperationFailed(f) if f.code() == Some(ErrorCode::CoreUnavailable));
    if matches!(state, SimpleBanner::ChooseHost) {
        banner = banner.actions([action_button(
            "simple-choose-host",
            t!("session.choose"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
            cx.listener(|view, _, window, cx| {
                view.controller
                    .select_mode(etd_app::ui_prefs::UiMode::Simple, window, cx)
            }),
        )]);
    } else if offer_install {
        banner = banner.actions([action_button(
            "simple-install-service",
            t!("host.install_system_service"),
            BtnStyle::new(ButtonVariant::Default, Size::Small)
                .outline()
                .loading(installing),
            cx.listener(|v, _, _, cx| v.controller.request_service_install(cx)),
        )]);
    } else if matches!(
        state,
        SimpleBanner::SessionExited | SimpleBanner::LaunchFailed(_)
    ) {
        let all = matches!(state, SimpleBanner::LaunchFailed(f) if f.kind == LaunchFailureKind::OtherUsersLeftovers);
        if all || matches!(state, SimpleBanner::SessionExited) {
            banner = banner.actions([action_button(
                "simple-clean-up",
                t!("session.clean_up"),
                BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
                cx.listener(move |v, _, _, cx| v.controller.request_session_cleanup(all, cx)),
            )]);
        } else if matches!(state, SimpleBanner::LaunchFailed(f) if f.kind == LaunchFailureKind::ServiceInstalled)
        {
            banner = banner.actions([action_button(
                "simple-use-service",
                t!("host.connect_service"),
                BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
                cx.listener(|v, _, _, _| {
                    v.controller.send_command(etd_app::UserCommand::Connect(
                        etd_contract::HostMode::Service,
                    ))
                }),
            )]);
        }
    }
    banner.render(cx)
}

pub(super) fn notice(view: &MainView, cx: &mut Context<MainView>) -> Option<AnyElement> {
    let model = view.controller.model.read(cx);
    let id = model.simple_instance.as_ref().map(InstanceId::as_str);
    let entry = model.store.notices.iter().rev().find(|item| {
        item.notice.instance_id.is_empty() || Some(item.notice.instance_id.as_str()) == id
    })?;
    if view.simple_form.dismissed_notice.as_ref() == Some(entry) {
        return None;
    }
    let diagnostic = host::network_notice(&entry.notice, &model.store);
    let severity = match entry.notice.level() {
        NoticeLevel::Error => InfoSeverity::Error,
        NoticeLevel::Warning => InfoSeverity::Warning,
        _ => InfoSeverity::Informational,
    };
    let entry = entry.clone();
    let close = action_button(
        "simple-dismiss-notice",
        t!("host.dismiss"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Small)
            .icon("fluent/dismiss.svg")
            .icon_only(),
        cx.listener(move |view, _, _, cx| {
            view.simple_form.dismissed_notice = Some(entry.clone());
            cx.notify();
        }),
    );
    Some(
        FluentInfoBar::new("simple-notice", severity, diagnostic.summary)
            .details(diagnostic.details)
            .close(close)
            .render(cx),
    )
}

/// Report failures from the out-of-process service installer and session cleaner.
pub(super) fn maintenance(view: &MainView, cx: &App) -> Vec<AnyElement> {
    use crate::{i18n::cleanup, model::CleanupStatus};
    let model = view.controller.model.read(cx);
    let mut banners = Vec::new();
    if let Some(InstallStatus::Failed(diagnostic)) = &model.install_status {
        banners.push(
            FluentInfoBar::new(
                "simple-install-failed",
                InfoSeverity::Error,
                diagnostic.summary.clone(),
            )
            .title(t!("host.install_failed"))
            .details(diagnostic.details.clone())
            .render(cx),
        );
    }
    if let Some(CleanupStatus::Finished(result)) = &model.cleanup_status {
        let (severity, title, diagnostic) = match result {
            Ok(done) => (
                InfoSeverity::Success,
                t!("session.cleanup_done"),
                cleanup::done(done),
            ),
            Err(error) => (
                InfoSeverity::Error,
                t!("session.cleanup_failed"),
                cleanup::failure(error),
            ),
        };
        banners.push(
            FluentInfoBar::new("simple-cleanup-result", severity, diagnostic.summary)
                .title(title)
                .details(diagnostic.details)
                .render(cx),
        );
    }
    banners
}
