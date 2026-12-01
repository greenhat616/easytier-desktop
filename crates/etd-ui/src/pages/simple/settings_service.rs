//! Service status, confirmed uninstallation and the maintenance links.
use crate::{
    i18n::t,
    kit::{
        controls::settings_card,
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button, progress_ring},
    },
    model::{InstallStatus, SettingsPage, UiModel},
    shell::{MainView, platform::DesktopFeature},
};
use etd_app::{HostLink, ui_prefs::UiMode};
use etd_contract::HostMode;
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _,
    component::{Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::rc::Rc;

fn service_status(m: &UiModel) -> &'static str {
    if matches!(m.uninstall_status, Some(InstallStatus::Succeeded)) {
        t!("UI2-settings.service_absent")
    } else if m.store.link == HostLink::Connected
        && m.store.unverified_host.is_none()
        && m.store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.host_mode == HostMode::Service)
    {
        t!("UI2-settings.service_running")
    } else if m.service_installed {
        t!("UI2-settings.service_installed")
    } else {
        t!("UI2-settings.service_absent")
    }
}

#[inline(never)]
pub(super) fn overview(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let simple = m.mode == Some(UiMode::Simple);
    let service = settings_card(
        "settings-service",
        None,
        t!("host.system_service"),
        Some(service_status(m)),
        None,
        simple.then(|| {
            Rc::new(cx.listener(|this, _, _, cx| {
                this.controller.settings_page(SettingsPage::Service, cx)
            })) as crate::kit::controls::Handler
        }),
        cx,
    );
    let count = etd_app::pro::vm::cleanup_count(&m.store);
    let cleanup = (simple && count > 0).then(|| {
        settings_card(
            "settings-cleanup",
            None,
            t!("UI2-settings.cleanup_count", count = count),
            Some(t!("UI2-settings.cleanup_hint")),
            None,
            Some(Rc::new(cx.listener(|this, _, _, cx| {
                this.controller.settings_page(SettingsPage::Cleanup, cx)
            }))),
            cx,
        )
    });
    let logs = view
        .controller
        .desktop_supports(DesktopFeature::RevealFolder);
    let open = action_button(
        "settings-open-logs",
        t!("UI2-settings.open"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .disabled(!logs || m.settings_platform_busy),
        cx.listener(|this, _, _, cx| this.controller.reveal_logs(cx)),
    );
    let log_card = settings_card(
        "settings-logs-card",
        None,
        t!("UI2-settings.open_logs"),
        (!logs).then(|| {
            view.controller
                .desktop_unavailable_hint(DesktopFeature::RevealFolder)
        }),
        Some(open),
        None,
        cx,
    );
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(service)
        .children(cleanup)
        .children(simple.then_some(log_card))
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let installing = matches!(m.install_status, Some(InstallStatus::InProgress));
    let removing = matches!(m.uninstall_status, Some(InstallStatus::InProgress));
    let disabled = installing || removing || m.settings_read_only();
    let mut body = div()
        .flex()
        .flex_col()
        .gap_3()
        .child(div().font_semibold().child(service_status(m)));
    if installing || removing {
        let label = if removing {
            t!("UI2-settings.uninstalling")
        } else {
            t!("UI2-settings.installing")
        };
        body = body.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(progress_ring(
                    "settings-service-progress",
                    label,
                    Size::Medium,
                ))
                .child(label),
        );
    }
    for (id, status, success) in [
        (
            "settings-install-result",
            &m.install_status,
            t!("UI2-settings.install_success"),
        ),
        (
            "settings-uninstall-result",
            &m.uninstall_status,
            t!("UI2-settings.uninstall_success"),
        ),
    ] {
        match status {
            Some(InstallStatus::Succeeded) => {
                body = body.child(FluentInfoBar::new(id, InfoSeverity::Success, success).render(cx))
            }
            Some(InstallStatus::Failed(error)) => {
                body = body.child(
                    FluentInfoBar::new(id, InfoSeverity::Error, error.summary.clone())
                        .details(error.details.clone())
                        .render(cx),
                )
            }
            _ => {}
        }
    }
    if !m.settings_service_installed() {
        body = body.child(action_button(
            "settings-install-service",
            t!("UI2-settings.install_service"),
            BtnStyle::new(ButtonVariant::Primary, Size::Medium)
                .full_width()
                .disabled(disabled),
            cx.listener(|this, _, _, cx| this.controller.request_service_install(cx)),
        ));
    } else if m.confirm_service_uninstall {
        body = body
            .child(
                FluentInfoBar::new(
                    "settings-uninstall-confirmation",
                    InfoSeverity::Warning,
                    t!("UI2-settings.uninstall_confirm"),
                )
                .render(cx),
            )
            .child(action_button(
                "settings-confirm-uninstall",
                t!("UI2-settings.uninstall_service"),
                BtnStyle::new(ButtonVariant::Danger, Size::Medium)
                    .full_width()
                    .disabled(disabled),
                cx.listener(|this, _, _, cx| this.controller.request_service_uninstall(cx)),
            ))
            .child(action_button(
                "settings-cancel-uninstall",
                t!("UI2-settings.cancel"),
                BtnStyle::new(ButtonVariant::Default, Size::Medium).full_width(),
                cx.listener(|this, _, _, cx| this.controller.confirm_service_removal(false, cx)),
            ));
    } else {
        body = body.child(action_button(
            "settings-uninstall-service",
            t!("UI2-settings.uninstall_service"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium)
                .full_width()
                .disabled(disabled),
            cx.listener(|this, _, _, cx| this.controller.confirm_service_removal(true, cx)),
        ));
    }
    body.into_any_element()
}
