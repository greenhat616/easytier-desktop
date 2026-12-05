//! Room servers as a list with an add and edit dialog. Changes stay in the
//! in-memory room form until the next join, like the other identity fields.
use super::lobby::RoomForm;
use crate::{
    i18n::t,
    kit::{
        dialogs::{DialogButtons, DialogResult, content_dialog},
        menus::{MenuEntry, MenuItem, menu_flyout},
        progress::empty_state,
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
        url_input::{EndpointError, UrlInput, split_endpoint},
    },
    shell::MainView,
};
use gpui_kit::{
    AnyElement, AppContext as _, ClickEvent, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    base::LogicalStyledExt as _,
    component::{ActiveTheme as _, Size, button::ButtonVariant},
    div, px,
};
use std::rc::Rc;

/// The protocols of the professional peer composer.
const PROTOCOLS: [&str; 6] = ["tcp", "udp", "quic", "ws", "wss", "wg"];

/// EasyTier's suggested listener ports (`etd_app::SUGGESTED_LISTENERS`).
fn default_port(protocol: &str) -> Option<u16> {
    match protocol {
        "tcp" | "udp" => Some(11010),
        "wg" | "ws" => Some(11011),
        "quic" | "wss" => Some(11012),
        _ => None,
    }
}

pub(crate) struct ServerDialog {
    /// The row being edited; `None` adds a row.
    target: Option<usize>,
    input: Entity<UrlInput>,
    error: Option<EndpointError>,
}

/// Opens the dialog for row `target`, or for a new row prefilled from
/// `template` when given.
fn open_dialog(
    view: &mut MainView,
    target: Option<usize>,
    template: Option<String>,
    window: &mut Window,
    cx: &mut Context<MainView>,
) {
    let input = cx.new(|cx| {
        UrlInput::new(
            "simple-server-endpoint",
            PROTOCOLS.map(SharedString::from).to_vec(),
            "".into(),
            default_port(PROTOCOLS[0]),
            window,
            cx,
        )
        .with_default_ports(default_port)
    });
    if let Some(uri) = template {
        input.update(cx, |input, cx| input.prefill(&uri, window, cx));
    }
    view.simple_form.server_menu = None;
    view.simple_form.server_dialog = Some(ServerDialog {
        target,
        input,
        error: None,
    });
    cx.notify();
}

/// Applies the dialog's address, or keeps the dialog open with the reason
/// it cannot be used. Editing a row into another row's address merges them.
fn confirm(form: &mut RoomForm, cx: &gpui_kit::App) {
    let Some(dialog) = form.server_dialog.as_mut() else {
        return;
    };
    let uri = match dialog.input.read(cx).endpoint(cx) {
        Ok(uri) => uri,
        Err(error) => {
            dialog.error = Some(error);
            return;
        }
    };
    let target = dialog.target;
    form.server_dialog = None;
    match target {
        Some(index) if index < form.servers.len() => form.servers[index] = uri,
        _ => form.servers.push(uri),
    }
    let mut seen = std::collections::HashSet::new();
    form.servers.retain(|uri| seen.insert(uri.clone()));
}

fn menu_item(
    id: &'static str,
    label: &'static str,
    disabled: bool,
    on_click: impl Fn(&mut MainView, &mut Window, &mut Context<MainView>) + 'static,
    cx: &mut Context<MainView>,
) -> MenuEntry {
    MenuEntry::Item(
        MenuItem::new(id, label)
            .disabled(disabled)
            .on_click(cx.listener(move |view, _: &ClickEvent, window, cx| {
                on_click(view, window, cx);
                cx.notify();
            })),
    )
}

#[inline(never)]
fn row(
    index: usize,
    uri: &str,
    menu_open: bool,
    disabled: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    let (scheme, address) = uri.split_once("://").unwrap_or(("", uri));
    let editable = split_endpoint(uri, &PROTOCOLS).is_some();
    let template = uri.to_owned();
    let entries = vec![
        menu_item(
            "simple-server-edit",
            t!("UI2-lobby.server_edit"),
            !editable,
            {
                let uri = template.clone();
                move |view, window, cx| {
                    open_dialog(view, Some(index), Some(uri.clone()), window, cx)
                }
            },
            cx,
        ),
        menu_item(
            "simple-server-template",
            t!("UI2-lobby.server_template"),
            !editable,
            move |view, window, cx| open_dialog(view, None, Some(template.clone()), window, cx),
            cx,
        ),
        menu_item(
            "simple-server-up",
            t!("UI2-lobby.server_move_up"),
            index == 0,
            move |view, _, _| {
                view.simple_form.server_menu = None;
                if index > 0 && index < view.simple_form.servers.len() {
                    view.simple_form.servers.swap(index - 1, index);
                }
            },
            cx,
        ),
        MenuEntry::Separator,
        menu_item(
            "simple-server-delete",
            t!("UI2-lobby.server_delete"),
            false,
            move |view, _, _| {
                view.simple_form.server_menu = None;
                if index < view.simple_form.servers.len() {
                    view.simple_form.servers.remove(index);
                }
            },
            cx,
        ),
    ];
    let more = action_button(
        ("simple-server-more", index),
        t!("UI2-lobby.server_options"),
        BtnStyle::new(ButtonVariant::Ghost, Size::Small)
            .icon("fluent/more-horizontal.svg")
            .icon_only()
            .disabled(disabled),
        cx.listener(move |view, _, _, cx| {
            let form = &mut view.simple_form;
            form.server_menu = (form.server_menu != Some(index)).then_some(index);
            cx.notify();
        }),
    );
    let card = div()
        .id(("simple-server-row", index))
        .test_support()
        .aria_label(SharedString::from(uri.to_owned()))
        .min_w_0()
        .flex()
        .flex_row()
        .items_center()
        .gap_3()
        .ps(px(12.), cx)
        .pe(px(4.), cx)
        .py_1()
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .child(
            div()
                .flex_shrink_0()
                .min_w(px(44.))
                .px_1()
                .rounded(px(4.))
                .border_1()
                .border_color(crate::theme::card_stroke(cx))
                .text_xs()
                .text_center()
                .text_color(muted)
                .child(scheme.to_uppercase()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(div().text_sm().truncate().child(address.to_owned()))
                .children((uri == etd_app::simple::DEFAULT_SERVER).then(|| {
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child(t!("UI2-lobby.default_server"))
                })),
        )
        .child(more);
    // One row's menu at a time: rendering a closed flyout per row would
    // share the popup's keyed state between rows.
    let menu = (menu_open && !disabled).then(|| {
        menu_flyout(
            "simple-server-menu",
            true,
            entries,
            None,
            {
                let weak = cx.entity().downgrade();
                move |_, cx| {
                    let _ = weak.update(cx, |view, cx| {
                        view.simple_form.server_menu = None;
                        cx.notify();
                    });
                }
            },
            cx,
        )
    });
    div()
        .flex()
        .flex_col()
        .items_end()
        .child(card.w_full())
        .children(menu)
        .into_any_element()
}

/// The server rows, an Add button and, when configured, the public
/// directory. `disabled` follows the room fields (read-only while joined).
#[inline(never)]
pub(crate) fn render(form: &RoomForm, disabled: bool, cx: &mut Context<MainView>) -> AnyElement {
    let rows: Vec<AnyElement> = form
        .servers
        .iter()
        .enumerate()
        .map(|(index, uri)| row(index, uri, form.server_menu == Some(index), disabled, cx))
        .collect();
    let add = action_button(
        "simple-server-add",
        t!("UI2-lobby.add_server"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .icon("fluent/add.svg")
            .disabled(disabled),
        cx.listener(|view, _, window, cx| open_dialog(view, None, None, window, cx)),
    );
    // With no servers the Add button is the empty state's action.
    let (empty, add) = if rows.is_empty() {
        let empty = empty_state(
            "simple-servers-empty",
            "fluent/server.svg",
            t!("UI2-lobby.no_servers"),
            "",
            Some(add),
            cx,
        );
        (Some(empty), None)
    } else {
        (None, Some(add))
    };
    div()
        .id("simple-servers")
        .test_support()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows)
        .children(empty)
        .child(
            div()
                .pt_1()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .children(add)
                .children(super::servers::open_button(disabled, cx)),
        )
        .into_any_element()
}

/// The add and edit dialog, mounted once at the simple shell's root so it
/// covers the window from either the lobby or settings.
#[inline(never)]
pub(crate) fn dialog(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let dialog = view.simple_form.server_dialog.as_ref();
    let editing = dialog.is_some_and(|dialog| dialog.target.is_some());
    let body = match dialog {
        Some(dialog) => div()
            .flex()
            .flex_col()
            .gap_2()
            .child(dialog.input.clone())
            .children(dialog.error.map(|error| {
                let message = match error {
                    EndpointError::Protocol => t!("kit.choose_protocol"),
                    EndpointError::Host => t!("kit.enter_host"),
                    EndpointError::Port => t!("kit.enter_port"),
                };
                FluentInfoBar::new("simple-server-error", InfoSeverity::Error, message).render(cx)
            }))
            .into_any_element(),
        None => div().into_any_element(),
    };
    let weak = cx.entity().downgrade();
    content_dialog(
        "simple-server-dialog",
        dialog.is_some(),
        if editing {
            t!("UI2-lobby.edit_server")
        } else {
            t!("UI2-lobby.add_server")
        },
        body,
        DialogButtons {
            primary: Some(if editing {
                t!("UI2-lobby.server_save")
            } else {
                t!("UI2-lobby.server_add")
            }),
            secondary: None,
            close: t!("UI2-settings.cancel"),
            default: DialogResult::Primary,
        },
        Rc::new(move |result, _, cx| {
            let _ = weak.update(cx, |view, cx| {
                if result == DialogResult::Primary {
                    confirm(&mut view.simple_form, cx);
                } else {
                    view.simple_form.server_dialog = None;
                }
                cx.notify();
            });
        }),
    )
}
