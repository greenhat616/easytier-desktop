//! Notification preference, language, theme and interface mode.
use crate::{
    i18n::t,
    kit::{
        controls::{fluent_radio_group, settings_card},
        ui::{BtnStyle, action_button, settings_card_switch, theme_menu_when},
    },
    shell::{MainView, platform::DesktopFeature},
};
use etd_app::ui_prefs::{LanguagePreference, UiMode};
use gpui_kit::{
    AnyElement, Context, IntoElement, ParentElement as _, Styled as _,
    component::{Size, button::ButtonVariant},
    div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let simple = m.mode == Some(UiMode::Simple);
    let lang = m.language;
    let mode = m.mode;
    let controller = view.controller.clone();
    let visible = move |cx: &gpui_kit::App| controller.settings_root_visible(mode, cx);
    let notifications = view
        .controller
        .desktop_supports(DesktopFeature::MemberNotifications);
    let notice_switch = settings_card_switch(
        "settings-member-notifications",
        t!("UI2-settings.member_notifications"),
        m.member_notifications,
        !notifications || !visible(cx),
        cx.listener(move |this, enabled, _, cx| {
            if this.controller.settings_root_visible(mode, cx) {
                this.controller.change_member_notifications(*enabled, cx);
            }
        }),
    );
    let notice_card = settings_card(
        "settings-notification-card",
        None,
        t!("UI2-settings.member_notifications"),
        Some(if notifications && !simple {
            t!("UI3-admin.settings.notifications_hint")
        } else if notifications {
            t!("UI2-settings.notifications_hint")
        } else {
            view.controller
                .desktop_unavailable_hint(DesktopFeature::MemberNotifications)
        }),
        Some(notice_switch),
        None,
        cx,
    );
    let langs = [
        LanguagePreference::FollowSystem,
        LanguagePreference::ZhCn,
        LanguagePreference::En,
    ];
    let language_visible = visible.clone();
    let language = fluent_radio_group(
        "simple-language",
        t!("UI2-settings.language"),
        &[
            t!("theme.follow_system"),
            t!("UI2-settings.chinese"),
            t!("UI2-settings.english"),
        ],
        langs.iter().position(|l| *l == lang).unwrap_or(0),
        !visible(cx),
        cx.listener(move |this, index, _, cx| {
            if language_visible(cx) {
                this.controller.language(langs[*index], cx);
            }
        }),
        cx,
    );
    // Radio labels get the width of the narrow page rather than competing
    // with a separate SettingsCard header.
    let (id, label, target) = if simple {
        (
            "simple-switch-pro",
            t!("UI2-settings.switch_pro"),
            UiMode::Pro,
        )
    } else {
        (
            "pro-simple-mode",
            t!("UI2-settings.switch_simple"),
            UiMode::Simple,
        )
    };
    let mode_button = action_button(
        id,
        label,
        BtnStyle::new(ButtonVariant::Default, Size::Medium)
            .full_width()
            .disabled(!visible(cx)),
        cx.listener(move |this, _, w, cx| {
            if !this.controller.settings_root_visible(mode, cx) {
                return;
            }
            this.simple_form.clear_password(w, cx);
            this.editor.clear_secret(w, cx);
            this.controller.select_mode(target, w, cx);
        }),
    );
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(notice_card)
        .child(language)
        .child(theme_menu_when(visible, cx))
        .child(mode_button)
        .into_any_element()
}
