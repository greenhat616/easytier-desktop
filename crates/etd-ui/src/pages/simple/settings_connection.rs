//! Startup and connection preferences. The session lease always stops on exit.
use crate::{
    i18n::t,
    kit::{controls::settings_card, ui::settings_card_switch},
    shell::{MainView, platform::DesktopFeature},
};
use gpui_kit::{AnyElement, Context, IntoElement, ParentElement as _, Styled as _, div};

#[inline(never)]
pub(crate) fn login_card(view: &MainView, cx: &Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let mode = m.mode;
    let login = view
        .controller
        .desktop_supports(DesktopFeature::LaunchAtLogin);
    let login_switch = settings_card_switch(
        "settings-launch-at-login",
        t!("UI2-settings.launch_at_login"),
        m.launch_at_login,
        !login || m.settings_platform_busy,
        cx.listener(move |this, enabled, _, cx| {
            if this.controller.settings_root_visible(mode, cx) {
                this.controller.change_login_setting(*enabled, cx);
            }
        }),
    );
    settings_card(
        "settings-login-card",
        None,
        t!("UI2-settings.launch_at_login"),
        if !login {
            Some(
                view.controller
                    .desktop_unavailable_hint(DesktopFeature::LaunchAtLogin),
            )
        } else {
            m.login_disabled_by_windows
                .then(|| t!("UI2-os.startup_disabled"))
        },
        Some(login_switch),
        None,
        cx,
    )
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let login_card = login_card(view, cx);
    let reconnect = settings_card_switch(
        "settings-reconnect-on-start",
        t!("UI2-settings.reconnect_on_start"),
        m.reconnect_on_start,
        false,
        cx.listener(|this, enabled, _, cx| this.controller.change_reconnect_on_start(*enabled, cx)),
    );
    let reconnect_card = settings_card(
        "settings-reconnect-card",
        None,
        t!("UI2-settings.reconnect_on_start"),
        Some(t!("UI2-settings.reconnect_hint")),
        Some(reconnect),
        None,
        cx,
    );
    let required = m.session_disconnect_required();
    let disconnect = settings_card_switch(
        "simple-disconnect-on-exit",
        t!("UI2-settings.disconnect_on_exit"),
        required || m.disconnect_on_exit,
        required,
        cx.listener(|this, checked: &bool, _, cx| {
            if this.controller.model.read(cx).session_disconnect_required() {
                return;
            }
            crate::theme::update_preferences(|p| p.disconnect_on_exit = *checked, cx);
            this.controller.model.update(cx, |m, cx| {
                m.disconnect_on_exit = *checked;
                cx.notify();
            });
        }),
    );
    let disconnect_card = settings_card(
        "settings-disconnect-card",
        None,
        t!("UI2-settings.disconnect_on_exit"),
        required.then(|| t!("UI2-settings.session_disconnect_required")),
        Some(disconnect),
        None,
        cx,
    );
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(login_card)
        .child(reconnect_card)
        .child(disconnect_card)
        .into_any_element()
}
