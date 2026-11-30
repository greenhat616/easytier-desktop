//! Pages hosted by the narrow simple-mode window.
pub(crate) mod lobby;
pub(crate) mod members;
pub(crate) mod settings;

use crate::{
    i18n::t,
    kit::{
        page_transition::{PageTransition, page_frame},
        ui::{BtnStyle, action_button},
    },
    pages::onboarding,
    shell::{MainView, banners},
};
use etd_app::{
    simple::{
        tray_model::SimpleTrayModel,
        vm::{self, SimplePhase, SimplePick},
    },
    window_tray::ExitReason,
};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

const MODE: usize = 0;
const PRIVILEGE: usize = 1;
const PICK: usize = 2;
const LOBBY: usize = 3;
const SETTINGS: usize = 4;

pub(crate) fn frame(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let page = if m.choosing_privilege {
        PRIVILEGE
    } else if m.mode.is_none() {
        MODE
    } else if m.simple_settings {
        SETTINGS
    } else if m.pick_on_entry
        && m.store.sync == etd_app::SyncState::Synced
        && matches!(
            vm::pick_simple_instance(&m.store, m.simple_instance.as_ref()),
            SimplePick::Choose(_)
        )
    {
        PICK
    } else {
        LOBBY
    };
    let entity = cx.entity();
    let transition = if matches!(page, MODE | PRIVILEGE) {
        PageTransition::SlideFromRight
    } else {
        PageTransition::Entrance
    };
    let frame = page_frame(
        "simple-frame",
        page,
        transition,
        matches!(page, MODE | LOBBY),
        move |page, window, cx| entity.update(cx, |view, cx| render_page(page, view, window, cx)),
    );
    crate::i18n::root()
        .id("simple-shell")
        .test_support()
        .size_full()
        .flex()
        .flex_col()
        .bg(cx.theme().background)
        .text_color(cx.theme().foreground)
        .children(banners::render_preferences_banner(cx))
        .children(banners::render_profile_error(
            m.store.profile_error.as_deref(),
            cx,
        ))
        .child(frame)
        .into_any_element()
}

#[inline(never)]
fn render_page(
    page: usize,
    view: &mut MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let content = match page {
        MODE => onboarding::mode(view, cx),
        PRIVILEGE => onboarding::privilege(view, cx),
        SETTINGS => settings::render(view, cx),
        PICK => picker(view, cx),
        _ => lobby::render(view, window, cx),
    };
    let content = div()
        .id("simple-content")
        .test_support()
        .flex()
        .flex_col()
        .p_4()
        .gap_3()
        .child(content);
    let mut outer = div().size_full().flex().flex_col().min_h_0().min_w_0();
    if matches!(page, LOBBY | PICK | SETTINGS) {
        let mut header = div()
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(crate::theme::card_stroke(cx));
        if page == SETTINGS {
            header = header
                .child(action_button(
                    "simple-settings-back",
                    t!("simple.back"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/arrow-left.svg"),
                    cx.listener(|this, _, _, cx| this.controller.simple_settings(false, cx)),
                ))
                .child(div().font_semibold().child(t!("simple.settings")));
        } else {
            header = header
                .child(
                    div()
                        .text_xl()
                        .font_semibold()
                        .child(t!("simple.lobby_title")),
                )
                .child(action_button(
                    "simple-settings",
                    t!("simple.settings"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Medium)
                        .icon("fluent/settings.svg")
                        .icon_only(),
                    cx.listener(|this, _, _, cx| this.controller.simple_settings(true, cx)),
                ));
        }
        outer = outer.child(header);
    }
    if view.controller.model.read(cx).keep_window_notice {
        outer = outer.child(div().p_2().text_sm().child(t!("simple.no_tray")).child(
            action_button(
                "simple-quit",
                t!("host.exit"),
                BtnStyle::new(ButtonVariant::Default, Size::Small),
                cx.listener(|this, _, _, cx| this.controller.request_exit(ExitReason::AppMenu, cx)),
            ),
        ));
    }
    outer
        .child(
            div()
                .flex_1()
                .min_h_0()
                .id(("simple-scroll", page))
                .overflow_y_scroll()
                .child(content),
        )
        .into_any_element()
}

#[inline(never)]
fn picker(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let m = view.controller.model.read(cx);
    let mut list = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(t!("simple.pick")));
    for (id, entry) in &m.store.instances {
        let id = id.clone();
        list = list.child(action_button(
            gpui_kit::SharedString::from(format!("simple-pick-{}", id.0)),
            entry.display_name().to_owned(),
            BtnStyle::new(ButtonVariant::Default, Size::Medium).full_width(),
            cx.listener(move |this, _, _, cx| {
                this.controller.pick_instance(id.clone(), cx);
            }),
        ));
    }
    list.into_any_element()
}

pub(crate) fn tray_status(tray: &SimpleTrayModel) -> String {
    let state = match tray.phase {
        SimplePhase::Lobby => t!("simple.tray_idle"),
        SimplePhase::Connecting => t!("host.connecting"),
        SimplePhase::Connected => t!("simple.connected"),
        SimplePhase::Disconnecting => t!("simple.disconnecting"),
        SimplePhase::Failed => t!("simple.tray_failed"),
        SimplePhase::GaveUp => t!("simple.tray_paused"),
    };
    match &tray.room_name {
        Some(room) => t!("simple.tray_room", status = state, room = room),
        None => state.to_owned(),
    }
}
