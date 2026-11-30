use crate::{
    i18n::t,
    kit::{
        controls::fluent_radio_group,
        ui::{BtnStyle, action_button, settings_switch, theme_menu},
    },
    shell::MainView,
};
use etd_app::ui_prefs::{LanguagePreference, UiMode};
use etd_contract::HostMode;
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _,
    component::{Size, StyledExt as _, button::ButtonVariant},
    div,
};

pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let lang = m.language;
    let service = if m
        .store
        .negotiated
        .as_ref()
        .is_some_and(|n| n.host_mode == HostMode::Service)
        && m.store.link == etd_app::HostLink::Connected
    {
        t!("simple.service_running")
    } else if m.service_installed {
        t!("simple.service_installed")
    } else {
        t!("simple.service_absent")
    };
    let langs = [
        LanguagePreference::FollowSystem,
        LanguagePreference::ZhCn,
        LanguagePreference::En,
    ];
    let group = fluent_radio_group(
        "simple-language",
        t!("simple.language"),
        &[
            t!("theme.follow_system"),
            t!("simple.chinese"),
            t!("simple.english"),
        ],
        langs.iter().position(|l| *l == lang).unwrap_or(0),
        false,
        cx.listener(move |this, index, _, cx| this.controller.language(langs[*index], cx)),
        cx,
    );
    let (id, label, target) = if m.mode == Some(UiMode::Pro) {
        (
            "pro-simple-mode",
            t!("simple.switch_simple"),
            UiMode::Simple,
        )
    } else {
        ("simple-switch-pro", t!("simple.switch_pro"), UiMode::Pro)
    };
    let mode = action_button(
        id,
        label,
        BtnStyle::new(ButtonVariant::Default, Size::Medium).full_width(),
        cx.listener(move |this, _, w, cx| {
            this.simple_form.clear_password(w, cx);
            this.editor.clear_secret(w, cx);
            this.controller.select_mode(target, w, cx);
        }),
    );
    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(mode)
        .children((m.mode == Some(UiMode::Simple)).then(|| {
            let required = m.session_disconnect_required();
            settings_switch(
                "simple-disconnect-on-exit",
                t!("simple.disconnect_on_exit"),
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
            )
        }))
        .child(group)
        .child(theme_menu(cx))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().font_semibold().child(t!("host.system_service")))
                .child(service),
        )
        .into_any_element()
}
