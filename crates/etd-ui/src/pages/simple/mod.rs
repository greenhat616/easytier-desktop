//! Pages hosted by the narrow simple-mode window.
pub(crate) mod create;
pub(crate) mod diagnose;
pub(crate) mod invite;
pub(crate) mod lobby;
pub(crate) mod members;
pub(crate) mod recent;
pub(crate) mod server_list;
pub(crate) mod servers;
pub(crate) mod settings;
pub(crate) mod settings_appearance;
pub(crate) mod settings_connection;
pub(crate) mod settings_identity;
pub(crate) mod settings_service;

const _: &[crate::pages::PageRenderer] = &[
    create::render,
    diagnose::render,
    invite::render,
    recent::render,
    servers::render,
    settings_appearance::render,
    settings_connection::render,
    settings_identity::render,
    settings_service::render,
    settings::render,
];

use crate::{
    i18n::t,
    kit::{
        layout::{ScrollSize, scroll_handle, scroll_viewer_area},
        page_transition::{PageTransition, page_frame},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::SettingsPage,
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
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

const MODE: usize = 0;
const PRIVILEGE: usize = 1;
const PICK: usize = 2;
const LOBBY: usize = 3;
const SETTINGS: usize = 4;
const SETTINGS_NAME: usize = 5;
const SETTINGS_SERVERS: usize = 6;
const SETTINGS_SERVICE: usize = 7;
const SETTINGS_CLEANUP: usize = 8;
const DIAGNOSE: usize = 9;
const DIAGNOSE_CLEANUP: usize = 10;
const PUBLIC_NODES: usize = 11;

fn settings_route(page: usize) -> Option<SettingsPage> {
    Some(match page {
        SETTINGS => SettingsPage::Root,
        SETTINGS_NAME => SettingsPage::Name,
        SETTINGS_SERVERS => SettingsPage::Servers,
        SETTINGS_SERVICE => SettingsPage::Service,
        SETTINGS_CLEANUP => SettingsPage::Cleanup,
        _ => return None,
    })
}

fn page_motion(
    previous: Option<usize>,
    page: usize,
    settings_back: bool,
    diagnosis_back: bool,
    servers_back: bool,
) -> (PageTransition, bool) {
    let returning_to_lobby =
        page == LOBBY && (diagnosis_back || previous.and_then(settings_route).is_some());
    let returning_from_picker = servers_back && matches!(page, LOBBY | SETTINGS_SERVERS);
    let back = returning_to_lobby
        || returning_from_picker
        || (page == MODE && previous == Some(PRIVILEGE))
        || (page == SETTINGS && settings_back)
        || (page == DIAGNOSE && diagnosis_back);
    let transition = if matches!(
        page,
        MODE | PRIVILEGE | DIAGNOSE | DIAGNOSE_CLEANUP | PUBLIC_NODES
    ) || settings_route(page).is_some()
        || returning_to_lobby
        || returning_from_picker
    {
        PageTransition::SlideFromRight
    } else {
        PageTransition::Entrance
    };
    (transition, back)
}

pub(crate) fn frame(view: &mut MainView, cx: &mut Context<MainView>) -> AnyElement {
    let returning_from_diagnosis = std::mem::take(&mut view.diagnosis.returning);
    let returning_from_servers = std::mem::take(&mut view.simple_form.public_nodes_returning);
    let m = view.controller.model.read(cx);
    let page = if m.choosing_privilege {
        PRIVILEGE
    } else if m.mode.is_none() {
        MODE
    } else if view.simple_form.public_nodes_open && MainView::public_nodes_available(cx) {
        PUBLIC_NODES
    } else if m.simple_settings {
        match m.settings_page {
            SettingsPage::Root => SETTINGS,
            SettingsPage::Name => SETTINGS_NAME,
            SettingsPage::Servers => SETTINGS_SERVERS,
            SettingsPage::Service => SETTINGS_SERVICE,
            SettingsPage::Cleanup => SETTINGS_CLEANUP,
        }
    } else if view.diagnosis.route == diagnose::Route::Results {
        DIAGNOSE
    } else if view.diagnosis.route == diagnose::Route::Cleanup {
        DIAGNOSE_CLEANUP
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
    let (transition, back) = page_motion(
        view.last_simple_page.replace(page),
        page,
        m.settings_returning,
        returning_from_diagnosis,
        returning_from_servers,
    );
    let entity = cx.entity();
    let frame = page_frame(
        "simple-frame",
        page,
        transition,
        back,
        move |page, window, cx| entity.update(cx, |view, cx| render_page(page, view, window, cx)),
    );
    crate::i18n::root()
        .id("simple-shell")
        .test_support()
        .size_full()
        .flex()
        .flex_col()
        .bg(crate::theme::chrome_fill(cx, cx.theme().background))
        .text_color(cx.theme().foreground)
        .children(banners::render_background_stopped(view, cx))
        .children(banners::render_preferences_banner(cx))
        .children(banners::render_profile_error(
            m.store.profile_error.as_deref(),
            cx,
        ))
        .child(frame)
        .child(server_list::dialog(view, cx))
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
        SETTINGS_NAME => settings_identity::render_for(view, SettingsPage::Name, cx),
        SETTINGS_SERVERS => settings_identity::render_for(view, SettingsPage::Servers, cx),
        SETTINGS_SERVICE => settings_service::render(view, cx),
        SETTINGS_CLEANUP | DIAGNOSE_CLEANUP => crate::pages::reclaim::render_compact(
            view,
            (page == DIAGNOSE_CLEANUP).then(|| cx.weak_entity()),
        ),
        DIAGNOSE => diagnose::render(view, cx),
        PUBLIC_NODES => servers::render(view, cx),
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
    if matches!(
        page,
        LOBBY | PICK | DIAGNOSE | DIAGNOSE_CLEANUP | PUBLIC_NODES
    ) || settings_route(page).is_some()
    {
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
        if page == PUBLIC_NODES {
            header = header
                .child(action_button(
                    "public-nodes-back",
                    t!("UI1-ui.back"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/arrow-left.svg"),
                    cx.listener(|this, _, _, cx| servers::close(this, cx)),
                ))
                .child(div().font_semibold().child(t!("UI2-nodes.title")));
        } else if matches!(page, DIAGNOSE | DIAGNOSE_CLEANUP) {
            header = header
                .child(action_button(
                    "diagnose-back",
                    t!("UI1-ui.back"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/arrow-left.svg"),
                    cx.listener(move |this, _, _, cx| {
                        diagnose::back(this, page == DIAGNOSE_CLEANUP, cx)
                    }),
                ))
                .child(div().font_semibold().child(if page == DIAGNOSE {
                    t!("UI2-diag.title")
                } else {
                    t!("UI2-settings.cleanup")
                }));
        } else if let Some(settings_page) = settings_route(page) {
            header = header
                .child(action_button(
                    "simple-settings-back",
                    t!("UI1-ui.back"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/arrow-left.svg"),
                    cx.listener(move |this, _, _, cx| {
                        if settings_page == SettingsPage::Root {
                            this.controller.simple_settings(false, cx);
                        } else {
                            this.controller.settings_page(SettingsPage::Root, cx);
                        }
                    }),
                ))
                .child(div().font_semibold().child(settings::title(settings_page)));
        } else {
            header = header
                .child(
                    div()
                        .text_xl()
                        .font_semibold()
                        .child(t!("UI1-ui.lobby_title")),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .flex_shrink_0()
                        .children((page == LOBBY).then(|| {
                            action_button(
                                "simple-diagnose",
                                t!("UI2-diag.open"),
                                BtnStyle::new(ButtonVariant::Ghost, Size::Small),
                                cx.listener(|this, _, _, cx| diagnose::run_now(this, cx)),
                            )
                        }))
                        .child(action_button(
                            "simple-settings",
                            t!("UI2-settings.settings"),
                            BtnStyle::new(ButtonVariant::Ghost, Size::Medium)
                                .icon("fluent/settings.svg")
                                .icon_only(),
                            cx.listener(|this, _, _, cx| this.controller.simple_settings(true, cx)),
                        )),
                );
        }
        outer = outer.child(header);
    }
    if view.controller.model.read(cx).keep_window_notice {
        let quit = action_button(
            "simple-quit",
            t!("host.exit"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            cx.listener(|this, _, _, cx| this.controller.request_exit(ExitReason::AppMenu, cx)),
        );
        outer = outer.child(
            div().p_2().child(
                FluentInfoBar::new(
                    "simple-no-tray",
                    InfoSeverity::Informational,
                    t!("UI1-ui.no_tray"),
                )
                .actions(vec![quit])
                .status()
                .render(cx),
            ),
        );
    }
    let id = SharedString::from(format!("simple-scroll-{page}"));
    let handle = scroll_handle(id.clone(), window, cx);
    outer
        .child(
            scroll_viewer_area(id, ScrollSize::Fill, &handle, div().child(content), cx)
                .bg(crate::theme::content_layer_fill(cx)),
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
        .child(div().text_lg().child(t!("UI1-ui.pick")));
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
        SimplePhase::Lobby => t!("UI1-ui.tray_idle"),
        SimplePhase::Connecting => t!("host.connecting"),
        SimplePhase::Connected => t!("UI2-lobby.connected"),
        SimplePhase::Disconnecting => t!("UI2-lobby.disconnecting"),
        SimplePhase::Failed => t!("UI1-ui.tray_failed"),
        SimplePhase::GaveUp => t!("UI1-ui.tray_paused"),
    };
    match &tray.room_name {
        Some(room) => t!("UI1-ui.tray_room", status = state, room = room),
        None => state.to_owned(),
    }
}

#[cfg(test)]
mod navigation_tests {
    use super::*;

    #[test]
    fn public_nodes_slides_in_and_returns_to_each_entry_page() {
        for entry in [LOBBY, SETTINGS_SERVERS] {
            assert_eq!(
                page_motion(Some(entry), PUBLIC_NODES, false, false, false),
                (PageTransition::SlideFromRight, false)
            );
            assert_eq!(
                page_motion(Some(PUBLIC_NODES), entry, false, false, true),
                (PageTransition::SlideFromRight, true)
            );
        }
    }

    #[test]
    fn lobby_returns_from_settings_but_is_forward_from_onboarding() {
        for previous in [SETTINGS, SETTINGS_SERVICE, DIAGNOSE] {
            assert_eq!(
                page_motion(Some(previous), LOBBY, false, previous == DIAGNOSE, false),
                (PageTransition::SlideFromRight, true)
            );
        }
        for previous in [MODE, PRIVILEGE, PICK] {
            assert_eq!(
                page_motion(Some(previous), LOBBY, false, false, false),
                (PageTransition::Entrance, false)
            );
        }
    }
}
