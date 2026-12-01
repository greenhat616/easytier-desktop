//! F6 desktop appearance, host service management and confirmed data removal.
use crate::{
    i18n::{Diagnostic, t},
    kit::{
        controls::settings_card,
        description::description_list,
        dialogs::{DialogButtons, DialogResult, content_dialog},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::{Section, UiModel},
    pages::simple::{settings::group, settings_appearance, settings_connection, settings_service},
    shell::MainView,
};
use etd_app::{
    HostLink, OperationKind, UserCommand,
    pro::{
        telemetry::LoadState,
        vm::{AdminGuard, PurgeConfirmation},
    },
    ui_prefs::UiMode,
};
use etd_contract::HostMode;
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    Styled as _, TestSupportExt as _,
    component::{Size, button::ButtonVariant},
    div,
};
use std::rc::Rc;

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let mut page = div()
        .id("pro-admin-settings")
        .test_support()
        .flex()
        .flex_col()
        .gap_3();
    if let Some(error) = &m.settings_platform_error {
        page = page.child(
            FluentInfoBar::new(
                "settings-platform-error",
                InfoSeverity::Error,
                error.summary.clone(),
            )
            .details(error.details.clone())
            .render(cx),
        );
    }
    let tray_card = settings_card(
        "pro-settings-close-to-tray",
        None,
        t!("UI3-admin.settings.close_window"),
        Some(if m.tray_available {
            t!("UI3-admin.settings.tray_available")
        } else {
            t!("UI3-admin.settings.tray_unavailable")
        }),
        None,
        None,
        cx,
    );
    page.child(group(
        t!("UI2-settings.appearance_group"),
        settings_appearance::render(view, cx),
        cx,
    ))
    .child(group(
        t!("UI2-settings.startup_group"),
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(settings_connection::login_card(view, cx))
            .child(tray_card)
            .into_any_element(),
        cx,
    ))
    .child(group(t!("host.system_service"), service(view, cx), cx))
    .child(purge(view, cx))
    .into_any_element()
}

#[inline(never)]
fn service(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let store = &m.store;
    let mut body = div().flex().flex_col().gap_2();
    if let Some(host) = store.negotiated.as_ref().filter(|_| {
        store.link == HostLink::Connected
            && store.unverified_host.is_none()
            && !store.session_host_exited
    }) {
        let form = match host.host_mode {
            HostMode::Service => t!("host.system_service"),
            HostMode::ElevatedSession => t!("host.elevated_session"),
            HostMode::User => t!("host.user_host"),
            _ => "—",
        };
        let default = &store.default_core_version;
        let support = match &store.cores {
            LoadState::Loaded(list) => list
                .cores
                .iter()
                .find(|core| !default.is_empty() && &core.version == default)
                .map(|core| super::cores::support_label(core.support()))
                .unwrap_or_else(|| "—".into()),
            _ => "—".into(),
        };
        let fields = [
            (t!("UI3-admin.settings.host_form"), form),
            (
                t!("UI3-admin.settings.host_version"),
                host.host_build.as_str(),
            ),
            (t!("UI3-admin.settings.default_core"), default.as_str()),
            (t!("UI3-admin.settings.adapter"), support.as_ref()),
        ];
        body = body.child(description_list(
            "pro-settings-host-details",
            fields.into_iter().map(|(label, value)| {
                (
                    label.into(),
                    if value.is_empty() { "—" } else { value }.to_owned().into(),
                )
            }),
            cx,
        ));
    }
    let logs = Section::HostLogs.available(&m.pro_vm());
    body.child(action_button(
        "pro-settings-host-logs",
        t!("UI3-shell.host_logs"),
        BtnStyle::new(ButtonVariant::Default, Size::Small).disabled(!logs),
        cx.listener(|this, _, _, cx| this.controller.select_section(Section::HostLogs, cx)),
    ))
    .child(settings_service::render(view, cx))
    .into_any_element()
}

fn purge_guard(model: &UiModel) -> Option<AdminGuard> {
    if model.mode != Some(UiMode::Pro)
        || !model.simple_settings
        || model.choosing_privilege
        || model.active_section != Section::Settings
        || model.store.session_host_exited
        || !model.pro_vm().can_purge
        || model
            .store
            .operations
            .iter()
            .any(|op| op.kind == OperationKind::PurgeAllData && !op.status.is_finished())
    {
        return None;
    }
    AdminGuard::capture(&model.store)
}

#[derive(Clone, PartialEq)]
pub(crate) enum PurgeReview {
    Ready(AdminGuard),
    Stale,
}

impl PurgeReview {
    pub(crate) fn observe(&mut self, model: &UiModel) {
        if let Self::Ready(guard) = self
            && purge_guard(model).as_ref() != Some(guard)
        {
            *self = Self::Stale;
        }
    }
}

fn confirm_purge(model: &UiModel, requested: AdminGuard) -> Option<PurgeConfirmation> {
    (purge_guard(model).as_ref() == Some(&requested)).then(|| requested.confirm_purge())
}

#[inline(never)]
fn purge(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let available = super::admin::BOUND_WRITES
        .then(|| purge_guard(model))
        .flatten();
    let enabled = available.is_some();
    let opener = action_button(
        "pro-purge-data",
        t!("UI3-admin.settings.clear"),
        BtnStyle::new(ButtonVariant::Danger, Size::Small).disabled(!enabled),
        cx.listener(move |this, _, _, cx| {
            if !super::admin::BOUND_WRITES
                || !super::admin::page_visible(&this.controller, Section::Settings, cx)
            {
                return;
            }
            if let Some(offered) = available.as_ref()
                && purge_guard(this.controller.model.read(cx)).as_ref() == Some(offered)
            {
                this.purge_review = Some(PurgeReview::Ready(offered.clone()));
                cx.notify();
            }
        }),
    );
    let card = settings_card(
        "pro-purge-card",
        Some("fluent/shield.svg"),
        t!("UI3-admin.settings.clear"),
        Some(if super::admin::BOUND_WRITES {
            t!("UI3-admin.settings.clear_hint")
        } else {
            t!("UI3-admin.safety_update")
        }),
        Some(opener),
        None,
        cx,
    );
    let requested = view.purge_review.clone();
    let valid = enabled
        && matches!(&requested, Some(PurgeReview::Ready(guard)) if purge_guard(model).as_ref() == Some(guard));
    let weak = cx.entity().downgrade();
    let dialog = content_dialog(
        "pro-purge-confirm",
        requested.is_some(),
        t!("UI3-admin.settings.clear"),
        div()
            .child(if valid {
                t!("UI3-admin.settings.confirm")
            } else {
                t!("UI3-admin.session_changed")
            })
            .into_any_element(),
        DialogButtons {
            primary: valid.then(|| t!("UI3-admin.settings.confirm_button")),
            secondary: None,
            close: t!("UI2-settings.cancel"),
            default: DialogResult::None,
        },
        Rc::new(move |result, _, cx| {
            let _ = weak.update(cx, |this, cx| {
                if requested != this.purge_review {
                    return;
                }
                if let Some(PurgeReview::Ready(guard)) = this.purge_review.take()
                    && result == DialogResult::Primary
                    && super::admin::BOUND_WRITES
                    && super::admin::page_visible(&this.controller, Section::Settings, cx)
                    && let Some(confirmation) = confirm_purge(this.controller.model.read(cx), guard)
                    && let Err(error) = this
                        .controller
                        .queue_command(UserCommand::PurgeAllData { confirmation })
                {
                    this.controller.model.update(cx, |m, cx| {
                        m.settings_platform_error =
                            Some(Diagnostic::new(super::admin::queue_error(error), ""));
                        cx.notify();
                    });
                }
                cx.notify();
            });
        }),
    );
    div().child(card).child(dialog).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_app::SyncState;
    use etd_contract::{
        EventCursor, HostPhase, Negotiated, Role, VERSION_MAJOR, VERSION_MINOR, capability,
    };

    #[test]
    fn purge_confirmation_is_bound_to_the_original_session_revision_and_authority() {
        let mut model = UiModel::new(false);
        model.simple_settings = true;
        model.active_section = Section::Settings;
        model.store.link = HostLink::Connected;
        model.store.phase = HostPhase::Serving;
        model.store.sync = SyncState::Synced;
        model.store.connection_generation = Some(1);
        model.store.cursor = Some(EventCursor {
            stream_id: "host-a".into(),
            seq: 2,
        });
        model.store.negotiated = Some(Negotiated {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR,
            role: Role::Admin,
            host_mode: HostMode::Service,
            host_phase: HostPhase::Serving,
            capabilities: vec![capability::ADMIN_PURGE.into(), capability::INSTANCES.into()],
            stream_id: "host-a".into(),
            host_build: String::new(),
        });
        let original = purge_guard(&model).unwrap();
        assert!(confirm_purge(&model, original.clone()).is_some());
        model.store.revision += 1;
        assert!(confirm_purge(&model, original.clone()).is_none());
        let revised = purge_guard(&model).unwrap();
        model.store.connection_generation = Some(2);
        assert!(confirm_purge(&model, revised).is_none());
        let current = purge_guard(&model).unwrap();
        model.store.negotiated.as_mut().unwrap().role = Role::Viewer;
        assert!(confirm_purge(&model, current).is_none());
    }
}
