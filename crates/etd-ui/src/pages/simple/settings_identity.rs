//! Name and server settings edit the same in-memory room form as the lobby.
use crate::{
    i18n::t,
    kit::{controls::settings_card, ui::text_field},
    model::SettingsPage,
    shell::MainView,
};
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _, component::ActiveTheme as _,
    div,
};
use std::rc::Rc;

#[inline(never)]
pub(super) fn overview(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let name = view.simple_form.hostname.read(cx).value();
    let name = if name.chars().count() > 20 {
        format!("{}…", name.chars().take(20).collect::<String>())
    } else {
        name.to_string()
    };
    let server_count = view
        .simple_form
        .servers
        .read(cx)
        .value()
        .split_whitespace()
        .count();
    let name_card = settings_card(
        "settings-name",
        None,
        t!("UI2-settings.my_name"),
        None,
        Some(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(name)
                .into_any_element(),
        ),
        Some(Rc::new(cx.listener(|this, _, _, cx| {
            this.controller.settings_page(SettingsPage::Name, cx)
        }))),
        cx,
    );
    let server_card = settings_card(
        "settings-servers",
        None,
        t!("UI2-settings.servers"),
        None,
        Some(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-settings.server_count", count = server_count))
                .into_any_element(),
        ),
        Some(Rc::new(cx.listener(|this, _, _, cx| {
            this.controller.settings_page(SettingsPage::Servers, cx)
        }))),
        cx,
    );
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(name_card)
        .child(server_card)
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let page = view.controller.model.read(cx).settings_page;
    render_for(view, page, cx)
}

#[inline(never)]
pub(super) fn render_for(
    view: &MainView,
    page: SettingsPage,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let (label, id, state) = if page == SettingsPage::Servers {
        (
            t!("UI2-settings.servers"),
            "settings-server-input",
            &view.simple_form.servers,
        )
    } else {
        (
            t!("UI2-settings.my_name"),
            "settings-name-input",
            &view.simple_form.hostname,
        )
    };
    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(text_field(label, id, label, state, false, cx))
        .child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-settings.identity_next_join")),
        )
        .children((page == SettingsPage::Servers).then(|| {
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-settings.server_hint"))
        }))
        .children(
            (page == SettingsPage::Servers)
                .then(|| super::servers::open_button(false, cx))
                .flatten(),
        )
        .into_any_element()
}
