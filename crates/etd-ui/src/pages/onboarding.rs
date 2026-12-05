//! First-run mode and privilege choices. Session consent is requested by Connect.
use crate::{
    i18n::t,
    kit::{
        progress::{CardChoice, selection_cards},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::InstallStatus,
    shell::MainView,
};
use etd_app::{launcher_session::HostChoice, ui_prefs::UiMode};
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _,
    component::{Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::rc::Rc;

pub(crate) fn mode(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let choice = view.controller.model.read(cx).onboarding_mode;
    let form = div()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_2xl()
                .font_semibold()
                .child(t!("UI1-ui.onboard.welcome")),
        )
        .child(div().text_sm().child(t!("UI1-ui.onboard.mode_hint")));
    const MODES: [UiMode; 2] = [UiMode::Simple, UiMode::Pro];
    let entity = cx.entity().downgrade();
    let form = form.child(selection_cards(
        "onboarding-mode",
        t!("UI1-ui.onboard.mode_hint"),
        &[
            CardChoice {
                icon: "fluent/people-community.svg",
                title: t!("UI2-settings.mode"),
                description: t!("UI1-ui.onboard.simple_detail"),
            },
            CardChoice {
                icon: "fluent/developer-board.svg",
                title: t!("UI1-ui.pro_mode"),
                description: t!("UI1-ui.onboard.pro_detail"),
            },
        ],
        MODES.iter().position(|mode| *mode == choice).unwrap_or(0),
        Rc::new(move |ix, _, cx| {
            let _ = entity.update(cx, |this, cx| {
                this.controller.model.update(cx, |m, cx| {
                    m.onboarding_mode = MODES[ix];
                    cx.notify();
                })
            });
        }),
        cx,
    ));
    form.child(action_button(
        "onboarding-next",
        t!("UI1-ui.onboard.next"),
        BtnStyle::new(ButtonVariant::Primary, Size::Medium).full_width(),
        cx.listener(move |this, _, window, cx| this.controller.select_mode(choice, window, cx)),
    ))
    .into_any_element()
}

pub(crate) fn privilege(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let busy = matches!(m.install_status, Some(InstallStatus::InProgress));
    let session = m.session_form_available();
    let mut form = div()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_2xl()
                .font_semibold()
                .child(t!("UI1-ui.onboard.privilege")),
        )
        .child(div().text_sm().child(t!("UI1-ui.onboard.service_detail")));
    if let Some(InstallStatus::Failed(error)) = &m.install_status {
        form = form.child(
            FluentInfoBar::new(
                "onboarding-install-failed",
                InfoSeverity::Error,
                error.summary.clone(),
            )
            .details(error.details.clone())
            .render(cx),
        );
    }
    form = form.child(action_button(
        "onboarding-service",
        t!("host.install_system_service"),
        BtnStyle::new(ButtonVariant::Primary, Size::Medium)
            .icon("fluent/shield.svg")
            .full_width()
            .loading(busy)
            .disabled(busy),
        cx.listener(|this, _, w, cx| {
            this.controller
                .onboarding_privilege(HostChoice::Service, w, cx)
        }),
    ));
    if session {
        form = form
            .child(div().text_sm().child(t!("session.connect_detail")))
            .child(action_button(
                "onboarding-session",
                t!("session.ask_each_time"),
                BtnStyle::new(ButtonVariant::Default, Size::Small)
                    .full_width()
                    .disabled(busy),
                cx.listener(|this, _, w, cx| {
                    this.controller
                        .onboarding_privilege(HostChoice::ElevatedSession, w, cx)
                }),
            ));
    }
    if !session && m.onboarding_mode == UiMode::Pro {
        form = form.child(action_button(
            "onboarding-pro-without-service",
            t!("UI1-ui.onboard.pro_without_service"),
            BtnStyle::new(ButtonVariant::Default, Size::Small)
                .full_width()
                .disabled(busy),
            cx.listener(|this, _, w, cx| this.controller.continue_without_service(w, cx)),
        ));
    }
    form.child(action_button(
        "onboarding-back",
        t!("UI1-ui.back"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Small).disabled(busy),
        cx.listener(|this, _, w, cx| {
            this.controller.model.update(cx, |m, cx| {
                m.choosing_privilege = false;
                cx.notify();
            });
            this.controller.resize_for_mode(w, cx);
        }),
    ))
    .into_any_element()
}
