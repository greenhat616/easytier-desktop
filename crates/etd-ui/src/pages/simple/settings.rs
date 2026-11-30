//! S4 settings overview; leaf pages own the controls of each group.
use super::{settings_appearance, settings_connection, settings_identity, settings_service};
use crate::{
    i18n::t,
    kit::ui::{FluentInfoBar, InfoSeverity},
    model::SettingsPage,
    shell::MainView,
};
use etd_app::ui_prefs::UiMode;
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _,
    component::{ActiveTheme as _, StyledExt as _},
    div,
};

pub(super) fn title(page: SettingsPage) -> &'static str {
    match page {
        SettingsPage::Root => t!("UI2-settings.settings"),
        SettingsPage::Name => t!("UI2-settings.my_name"),
        SettingsPage::Servers => t!("UI2-settings.servers"),
        SettingsPage::Service => t!("host.system_service"),
        SettingsPage::Cleanup => t!("UI2-settings.cleanup"),
    }
}

pub(super) fn group(title: &'static str, content: AnyElement, cx: &gpui_kit::App) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(cx.theme().muted_foreground)
                .child(title),
        )
        .child(content)
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let simple = view.controller.model.read(cx).mode == Some(UiMode::Simple);
    let error = view
        .controller
        .model
        .read(cx)
        .settings_platform_error
        .clone();
    let mut body = div().flex().flex_col().gap_3();
    if let Some(error) = error {
        body = body.child(
            FluentInfoBar::new(
                "settings-platform-error",
                InfoSeverity::Error,
                error.summary,
            )
            .details(error.details)
            .render(cx),
        );
    }
    if simple {
        body = body.child(group(
            t!("UI2-settings.identity_group"),
            settings_identity::overview(view, cx),
            cx,
        ));
        body = body.child(group(
            t!("UI2-settings.startup_group"),
            settings_connection::render(view, cx),
            cx,
        ));
    }
    body = body.child(group(
        t!("UI2-settings.appearance_group"),
        settings_appearance::render(view, cx),
        cx,
    ));
    body.child(group(
        t!("UI2-settings.maintenance_group"),
        settings_service::overview(view, cx),
        cx,
    ))
    .into_any_element()
}
