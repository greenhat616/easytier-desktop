//! The simple room form stays in the window. Only the separate one-shot
//! password goes to the command, never into a model, spec or preference.
use std::rc::Rc;

use etd_app::{Secret, simple::SimpleView};
use etd_contract::InstanceId;
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, input::InputState},
    div,
};

use crate::{
    i18n::t,
    kit::{
        controls::settings_expander,
        ui::{password_input, settings_switch, text_field},
    },
    shell::MainView,
};

/// Non-secret fields come from the selected instance or the new-room preset.
/// Keep the last projection so an unrelated snapshot cannot erase active edits.
pub(crate) struct RoomForm {
    pub(crate) room: Entity<InputState>,
    pub(crate) password: Entity<InputState>,
    pub(crate) hostname: Entity<InputState>,
    pub(crate) servers: Entity<InputState>,
    latency_first: bool,
    disable_p2p: bool,
    private_mode: bool,
    expanded: bool,
    editing_identity: bool,
    pub(super) selected: Option<InstanceId>,
    pub(super) stop_plan: Option<etd_app::simple::vm::StopOtherNetworks>,
    baseline: SimpleView,
    pub(super) error: Option<RoomError>,
    pub(super) was_connected: bool,
    pub(super) timer_pending: bool,
    pub(super) dismissed_notice: Option<etd_app::NoticeEntry>,
}

pub(super) enum RoomError {
    EmptyRoom,
    InvalidServer(usize),
}

impl RoomError {
    pub(super) fn message(&self) -> String {
        match self {
            Self::EmptyRoom => t!("UI2-lobby.room_required").to_owned(),
            Self::InvalidServer(position) => t!("UI2-lobby.invalid_server", position = position),
        }
    }
}

impl RoomForm {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<MainView>) -> Self {
        let defaults = fresh_room();
        let field = |value: &str, masked: bool, window: &mut Window, cx: &mut Context<MainView>| {
            cx.new(|cx| {
                let mut input = InputState::new(window, cx).masked(masked);
                input.set_value(value.to_owned(), window, cx);
                input
            })
        };
        Self {
            room: field("", false, window, cx),
            password: field("", true, window, cx),
            hostname: field(&defaults.hostname, false, window, cx),
            servers: field(&defaults.servers.join(" "), false, window, cx),
            latency_first: false,
            disable_p2p: false,
            private_mode: false,
            expanded: false,
            editing_identity: false,
            selected: None,
            stop_plan: None,
            baseline: defaults,
            error: None,
            was_connected: false,
            timer_pending: false,
            dismissed_notice: None,
        }
    }

    pub(crate) fn clear_password(&self, window: &mut Window, cx: &mut App) {
        self.password
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    pub(super) fn sync(
        &mut self,
        id: Option<InstanceId>,
        snapshot: Option<SimpleView>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let switched = self.selected != id;
        let leaving_room = self.selected.is_some() && switched;
        if switched {
            self.clear_password(window, cx);
            self.error = None;
            self.stop_plan = None;
            self.dismissed_notice = None;
            self.expanded = false;
            self.editing_identity = false;
            self.selected = id.clone();
        }
        // A new id is selected as soon as Connect is pressed, before Apply
        // has produced a snapshot. Keep the join fields in the meantime.
        let Some(next) = snapshot.or_else(|| leaving_room.then(fresh_room)) else {
            return;
        };
        if !switched && next == self.baseline {
            return;
        }
        fn sync_field(
            field: &Entity<InputState>,
            previous: &str,
            next: &str,
            switched: bool,
            window: &mut Window,
            cx: &mut App,
        ) {
            if switched || field.read(cx).value().as_ref() == previous {
                field.update(cx, |input, cx| input.set_value(next.to_owned(), window, cx));
            }
        }
        sync_field(
            &self.room,
            &self.baseline.room_name,
            &next.room_name,
            switched,
            window,
            cx,
        );
        sync_field(
            &self.hostname,
            &self.baseline.hostname,
            &next.hostname,
            switched,
            window,
            cx,
        );
        sync_field(
            &self.servers,
            &self.baseline.servers.join(" "),
            &next.servers.join(" "),
            switched,
            window,
            cx,
        );
        if switched || self.latency_first == self.baseline.latency_first {
            self.latency_first = next.latency_first;
        }
        if switched || self.disable_p2p == self.baseline.disable_p2p {
            self.disable_p2p = next.disable_p2p;
        }
        if switched || self.private_mode == self.baseline.private_mode {
            self.private_mode = next.private_mode;
        }
        self.baseline = next;
    }

    pub(super) fn submit(&mut self, cx: &App) -> Option<(SimpleView, Option<Secret>)> {
        let room_name = self.room.read(cx).value();
        if room_name.trim().is_empty() {
            self.error = Some(RoomError::EmptyRoom);
            return None;
        }
        let hostname = self.hostname.read(cx).value();
        let entered = self.servers.read(cx).value();
        let servers = match server_values(&entered, &self.baseline.servers) {
            Ok(servers) => servers,
            Err(error) => {
                self.error = Some(error);
                self.editing_identity = true;
                return None;
            }
        };
        // Keep the exact names from a host snapshot when these fields were
        // untouched; the room name is also its network identity.
        let visible_name = |value: &str, baseline: &str| {
            if value == baseline {
                baseline.to_owned()
            } else {
                value.trim().to_owned()
            }
        };
        let fields = SimpleView {
            room_name: visible_name(&room_name, &self.baseline.room_name),
            hostname: visible_name(&hostname, &self.baseline.hostname),
            servers,
            latency_first: self.latency_first,
            disable_p2p: self.disable_p2p,
            private_mode: self.private_mode,
        };
        let value = self.password.read(cx).value();
        let password = (!value.is_empty()).then(|| Secret::new(value.to_string()));
        self.error = None;
        Some((fields, password))
    }
}

/// Leave untouched values in the host's representation. A comma is legal
/// inside a URL, so separate edited server addresses with whitespace only.
fn server_values(entered: &str, baseline: &[String]) -> Result<Vec<String>, RoomError> {
    if entered == baseline.join(" ") {
        return Ok(baseline.to_vec());
    }
    entered
        .split_whitespace()
        .enumerate()
        .map(|(index, uri)| match uri.split_once("://") {
            Some((scheme, address)) if !scheme.is_empty() && !address.is_empty() => {
                Ok(uri.to_owned())
            }
            _ => Err(RoomError::InvalidServer(index + 1)),
        })
        .collect()
}

fn fresh_room() -> SimpleView {
    // Desktop session environment, never used on the privileged host.
    let hostname = ["COMPUTERNAME", "HOSTNAME"]
        .into_iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|name| !name.trim().is_empty())
        })
        .unwrap_or_default();
    SimpleView::new_room(String::new(), hostname)
}

#[inline(never)]
pub(super) fn fields(
    view: &MainView,
    disabled: bool,
    password_hint: Option<&'static str>,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let form = &view.simple_form;
    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(text_field(
            t!("UI2-lobby.room"),
            "simple-room",
            t!("UI2-lobby.room"),
            &form.room,
            disabled,
            cx,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().child(t!("UI2-lobby.password")))
                .child(password_input(
                    "simple-password",
                    t!("UI2-lobby.password"),
                    &form.password,
                    disabled,
                ))
                .children(password_hint.map(|hint| {
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .id("simple-password-hint")
                        .test_support()
                        .aria_label(hint)
                        .child(hint)
                })),
        )
        .child(options(form, disabled, cx))
        .into_any_element()
}

/// Computer identity and relays stay accessible below Connect without
/// crowding the two fields most players need.
#[inline(never)]
pub(super) fn identity(form: &RoomForm, disabled: bool, cx: &mut Context<MainView>) -> AnyElement {
    let name = form.hostname.read(cx).value();
    let name = if name.is_empty() {
        t!("UI2-lobby.computer_name")
    } else {
        name.as_ref()
    };
    let servers = form.servers.read(cx).value();
    let summary = if servers.trim() == etd_app::simple::DEFAULT_SERVER {
        t!("UI2-lobby.default_identity", name = name)
    } else {
        t!(
            "UI2-lobby.custom_identity",
            name = name,
            count = servers.split_whitespace().count()
        )
    };
    let fields = [
        text_field(
            t!("UI2-lobby.my_name"),
            "simple-hostname",
            t!("UI2-lobby.my_name"),
            &form.hostname,
            disabled,
            cx,
        ),
        text_field(
            t!("UI2-lobby.servers"),
            "simple-servers",
            t!("UI2-lobby.servers"),
            &form.servers,
            disabled,
            cx,
        ),
    ];
    settings_expander(
        "simple-identity",
        None,
        summary,
        None,
        None,
        form.editing_identity,
        Rc::new(cx.listener(|view, _, _, cx| {
            view.simple_form.editing_identity = !view.simple_form.editing_identity;
            cx.notify();
        })),
        vec![
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .children(fields)
                .into_any_element(),
        ],
        cx,
    )
}

#[inline(never)]
fn options(form: &RoomForm, disabled: bool, cx: &mut Context<MainView>) -> AnyElement {
    let options = [
        settings_switch(
            "simple-latency-first",
            t!("UI2-lobby.latency_first"),
            form.latency_first,
            disabled,
            cx.listener(|view, value, _, cx| {
                view.simple_form.latency_first = *value;
                cx.notify();
            }),
        ),
        settings_switch(
            "simple-disable-p2p",
            t!("UI2-lobby.relay_only"),
            form.disable_p2p,
            disabled,
            cx.listener(|view, value, _, cx| {
                view.simple_form.disable_p2p = *value;
                cx.notify();
            }),
        ),
        settings_switch(
            "simple-private-mode",
            t!("UI3-editor.private_mode"),
            form.private_mode,
            disabled,
            cx.listener(|view, value, _, cx| {
                view.simple_form.private_mode = *value;
                cx.notify();
            }),
        ),
    ];
    settings_expander(
        "simple-more",
        None,
        t!("UI2-lobby.more"),
        None,
        None,
        form.expanded,
        Rc::new(cx.listener(|view, _, _, cx| {
            view.simple_form.expanded = !view.simple_form.expanded;
            cx.notify();
        })),
        options.into_iter().collect(),
        cx,
    )
}

#[cfg(test)]
mod tests {
    use super::{RoomError, server_values};

    #[test]
    fn room_server_edits_preserve_uri_punctuation_and_locate_invalid_entries() {
        let saved = vec!["wss://relay.example/room,a".to_owned()];
        assert!(server_values(&saved[0], &saved).is_ok_and(|values| values == saved));
        let edited = "wss://relay.example/room,a udp://relay.example:11010";
        assert!(
            server_values(edited, &saved)
                .is_ok_and(|values| values == [saved[0].as_str(), "udp://relay.example:11010"])
        );
        assert!(matches!(
            server_values("udp://relay.example:11010 tcp://", &saved),
            Err(RoomError::InvalidServer(2))
        ));
    }
}
