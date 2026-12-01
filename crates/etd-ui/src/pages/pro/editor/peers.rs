//! Peers, listeners and STUN servers.
use super::{EndpointRow, can_edit, endpoint_row, field_label, is_local, rows};
use crate::{
    i18n::t,
    kit::{
        row_list::{EditorRow, row_list_inlined},
        theme_transition::{Move, reposition_scrolled},
        ui::{BtnStyle, action_button, fluent_switch},
    },
    shell::MainView,
};
use etd_app::{SUGGESTED_LISTENERS, pro::fields::FieldGroup};
use gpui_kit::{
    AnyElement, Context, ElementId, InteractiveElement as _, IntoElement as _, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{Size, button::ButtonVariant, input::Input},
    div,
};

#[inline(never)]
fn list(view: &MainView, peers: bool, cx: &mut Context<MainView>) -> AnyElement {
    let writable = can_edit(view, cx) && (peers || !view.editor.checked("no_listener"));
    let motion = if peers {
        view.editor.peer_motion
    } else {
        view.editor.listener_motion
    };
    let endpoints = if peers {
        &view.editor.peers
    } else {
        &view.editor.listeners
    };
    let key = |row: &EndpointRow| ElementId::from(("endpoint", row.value.entity_id()));
    let label = if peers {
        t!("UI3-editor.peer_endpoint")
    } else {
        t!("UI3-editor.listener_endpoint")
    };
    let mut items = Vec::new();
    for (index, row) in endpoints.iter().enumerate() {
        let row_key = key(row);
        let id = SharedString::from(format!(
            "editor-{}-{index}",
            if peers { "peer" } else { "listener" }
        ));
        let content = Input::new(&row.value)
            .id(id)
            .aria_label(label)
            .readonly(!writable)
            .into_any_element();
        let host_match = row.original.as_ref().is_some_and(|uri| {
            view.editor
                .editing_instance
                .as_ref()
                .and_then(|id| view.controller.model.read(cx).store.instance(id))
                .and_then(|entry| entry.desired.as_ref())
                .and_then(|desired| desired.spec.as_ref())
                .is_some_and(|spec| spec.peers.iter().filter(|p| *p == uri).count() == 1)
        });
        let content = if peers && !is_local(view, cx) && host_match {
            let key = row_key.clone();
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(content)
                .child(fluent_switch(
                    SharedString::from(format!("editor-peer-clear-{index}")),
                    t!("UI3-editor.clear_peer_credentials"),
                    row.clear,
                    !writable,
                    cx.listener(move |this, value, _, cx| {
                        if can_edit(this, cx)
                            && !is_local(this, cx)
                            && let Some(row) = this.editor.peers.iter_mut().find(|row| {
                                ElementId::from(("endpoint", row.value.entity_id())) == key
                            })
                        {
                            row.clear = *value;
                            cx.notify();
                        }
                    }),
                ))
                .child(
                    div()
                        .text_sm()
                        .text_color(crate::theme::text_secondary(cx))
                        .child(t!("UI3-editor.clear_peer_hint")),
                )
                .into_any_element()
        } else {
            content
        };
        let motion_id = format!("editor-endpoint-{:?}", row.value.entity_id());
        items.push(EditorRow {
            key: row_key,
            label: label.into(),
            editor: reposition_scrolled(
                motion_id,
                motion.movement,
                content,
                &view.editor.scroll,
                motion.generation,
                row.added_at,
            ),
        });
    }
    if !writable {
        return div()
            .flex()
            .flex_col()
            .gap_2()
            .children(items.into_iter().map(|row| row.editor))
            .into_any_element();
    }
    let weak = cx.weak_entity();
    row_list_inlined(
        if peers {
            "editor-add-peer"
        } else {
            "editor-add-listener"
        },
        items,
        if peers {
            t!("UI3-editor.add_peer")
        } else {
            t!("UI3-editor.add_listener")
        },
        cx.listener(move |this, _, window, cx| {
            if can_edit(this, cx) && (peers || !this.editor.checked("no_listener")) {
                let row = endpoint_row("", false, true, window, cx);
                if peers {
                    this.editor.peers.push(row);
                } else {
                    this.editor.listeners.push(row);
                }
                if peers {
                    this.editor.peer_motion.change(Move::make_room());
                } else {
                    this.editor.listener_motion.change(Move::make_room());
                }
                cx.notify();
            }
        }),
        move |key, _, app| {
            let _ = weak.update(app, |this, cx| {
                if can_edit(this, cx) && (peers || !this.editor.checked("no_listener")) {
                    let list = if peers {
                        &mut this.editor.peers
                    } else {
                        &mut this.editor.listeners
                    };
                    let before = list.len();
                    list.retain(|row| ElementId::from(("endpoint", row.value.entity_id())) != *key);
                    if list.len() == before {
                        return;
                    }
                    if peers {
                        this.editor.peer_motion.change(Move::close_gap());
                    } else {
                        this.editor.listener_motion.change(Move::close_gap());
                    }
                    cx.notify();
                }
            });
        },
    )
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Listeners, view, cx, |row, view, cx| {
        let peers = match row.id {
            "peers" => true,
            "listeners" => false,
            _ => return None,
        };
        let mut content = div()
            .id(SharedString::from(format!("editor-row-{}", row.id)))
            .test_support()
            .aria_label(field_label(row))
            .flex()
            .flex_col()
            .gap_2()
            .child(field_label(row))
            .child(list(view, peers, cx));
        if can_edit(view, cx) {
            if peers {
                content = content.child(action_button(
                    "editor-compose-peer",
                    t!("UI3-editor.open_peer_composer"),
                    BtnStyle::new(ButtonVariant::Secondary, Size::Small),
                    cx.listener(|this, _, _, cx| {
                        if can_edit(this, cx) {
                            this.editor.show_peer_composer = true;
                            cx.notify();
                        }
                    }),
                ));
            } else {
                content = content.child(action_button(
                    "btn-suggested-listeners",
                    t!("UI3-editor.use_suggested_11010_set"),
                    BtnStyle::new(ButtonVariant::Secondary, Size::Small),
                    cx.listener(|this, _, window, cx| {
                        if can_edit(this, cx) {
                            this.editor.toggles.insert("no_listener", false);
                            let before = this.editor.listeners.len();
                            for uri in SUGGESTED_LISTENERS {
                                if !this
                                    .editor
                                    .listeners
                                    .iter()
                                    .any(|row| row.value.read(cx).value().as_ref() == uri)
                                {
                                    this.editor
                                        .listeners
                                        .push(endpoint_row(uri, false, true, window, cx));
                                }
                            }
                            if this.editor.listeners.len() != before {
                                this.editor.listener_motion.change(Move::make_room());
                            }
                            cx.notify();
                        }
                    }),
                ));
            }
        }
        Some(content.into_any_element())
    })
}

// Mount the composite control outside the nested row list/expander: a
// GPUI Select plus NumberInput is too deep there on the Windows UI stack.
#[inline(never)]
pub(super) fn composer(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .child(t!("UI3-editor.open_peer_composer"))
        .child(view.editor.peer_composer.clone())
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    "editor-compose-peer-add",
                    t!("UI3-editor.compose_peer"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Small),
                    cx.listener(|this, _, window, cx| {
                        if can_edit(this, cx) && this.editor.show_peer_composer {
                            if let Ok(uri) = this.editor.peer_composer.read(cx).endpoint(cx) {
                                this.editor
                                    .peers
                                    .push(endpoint_row(&uri, false, true, window, cx));
                                this.editor.peer_motion.change(Move::make_room());
                                this.editor.validation_error = None;
                                this.editor.show_peer_composer = false;
                            } else {
                                this.editor.validation_error =
                                    Some(t!("UI3-editor.compose_peer_invalid").into());
                            }
                            cx.notify();
                        }
                    }),
                ))
                .child(action_button(
                    "editor-compose-peer-cancel",
                    t!("UI3-editor.cancel"),
                    BtnStyle::new(ButtonVariant::Ghost, Size::Small),
                    cx.listener(|this, _, _, cx| {
                        this.editor.show_peer_composer = false;
                        cx.notify();
                    }),
                )),
        )
        .into_any_element()
}
