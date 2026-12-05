//! Access policy editing through the selected kernel's verified configuration row.
mod actions;
mod draft;
pub(super) use self::draft::AclEditor;
use self::draft::{Chain, Group, Rule, Text, value};
use super::{SecretMode, can_clear, can_edit, locked_reason, locked_row, rows};
use crate::{
    i18n::t,
    kit::{
        controls::{Segment, segmented_control},
        list::{list_view, list_view_item},
        theme_transition::reposition_scrolled,
        ui::{BtnStyle, action_button, fluent_input, fluent_switch},
    },
    shell::MainView,
};
use actions::Action;
use etd_app::pro::fields::{FieldGroup, field};
use etd_contract::v1::{AclDirection, AclProtocol, AclVerdict};
use gpui_kit::{
    AnyElement, App, Context, ElementId, IntoElement as _, ParentElement as _, SharedString,
    Styled as _, Window,
    component::{Size, button::ButtonVariant},
    div,
};
use std::rc::Rc;

fn direction_label(direction: i32) -> &'static str {
    match AclDirection::try_from(direction) {
        Ok(AclDirection::In) => t!("CB-acl.inbound"),
        Ok(AclDirection::Out) => t!("CB-acl.outbound"),
        Ok(AclDirection::Forward) => t!("CB-acl.forward"),
        _ => t!("UI3-editor.value_unset"),
    }
}
fn enabled(view: &MainView, cx: &App) -> bool {
    can_edit(view, cx) && field("acl").is_some_and(|r| locked_reason(r, view, cx).is_none())
}
fn selected_chain(a: &AclEditor) -> Option<&Chain> {
    a.chains.get(a.selected)
}
fn selected_rule(c: &Chain) -> Option<&Rule> {
    c.rules.get(c.selected?)
}

struct Controls<'a> {
    view: &'a MainView,
    writable: bool,
}
impl Controls<'_> {
    #[inline(never)]
    fn button(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        action: Action,
        selected: bool,
        available: bool,
        cx: &mut Context<MainView>,
    ) -> AnyElement {
        let active = available && authorized(action, self.view, self.writable, cx);
        let variant = if selected {
            ButtonVariant::Primary
        } else {
            ButtonVariant::Default
        };
        let style = BtnStyle::new(variant, Size::Small).disabled(!active);
        let run = self.handler(action, active, cx);
        action_button(id, label, style, move |_, w, cx| run(w, cx))
    }
    /// One pick-one choice; each option runs its own action.
    #[inline(never)]
    fn choice(
        &self,
        id: impl Into<ElementId>,
        label: &'static str,
        options: Vec<(ElementId, SharedString, Action)>,
        selected: Option<usize>,
        cx: &mut Context<MainView>,
    ) -> AnyElement {
        let mut segments = Vec::with_capacity(options.len());
        let mut runs = Vec::with_capacity(options.len());
        for (option, text, action) in options {
            let active = authorized(action, self.view, self.writable, cx);
            segments.push(Segment::new(option, text).disabled(!active));
            runs.push(self.handler(action, active, cx));
        }
        segmented_control(
            id,
            label,
            segments,
            selected,
            Rc::new(move |ix, w, cx| {
                if let Some(run) = runs.get(ix) {
                    run(w, cx);
                }
            }),
            cx,
        )
    }
    fn toggle(
        &self,
        id: &'static str,
        label: &'static str,
        checked: bool,
        action: Action,
        cx: &mut Context<MainView>,
    ) -> AnyElement {
        let run = self.handler(action, self.writable, cx);
        fluent_switch(id, label, checked, !self.writable, move |_, w, cx| {
            run(w, cx)
        })
    }
    fn handler(
        &self,
        action: Action,
        active: bool,
        cx: &mut Context<MainView>,
    ) -> impl Fn(&mut Window, &mut App) + use<> {
        let view = cx.weak_entity();
        let selection = selection_keys(&self.view.editor.acl);
        let draft = self.view.editor.new_draft_id.clone();
        let scope = super::SecretScope::current(&self.view.controller.model.read(cx).store);
        move |w, cx| {
            let _ = view.update(cx, |v, cx| {
                if !active
                    || !v.editor_is_current(w, cx)
                    || v.editor.new_draft_id != draft
                    || super::SecretScope::current(&v.controller.model.read(cx).store) != scope
                    || selection_keys(&v.editor.acl) != selection
                    || !authorized(action, v, enabled(v, cx), cx)
                {
                    return;
                }
                v.editor.validation_error = action.execute(&mut v.editor, w, cx).err();
                cx.notify();
            });
        }
    }
}
fn selection_keys(a: &AclEditor) -> (Option<gpui_kit::EntityId>, Option<gpui_kit::EntityId>) {
    let chain = selected_chain(a);
    (
        chain.map(|c| c.name.entity_id()),
        chain.and_then(selected_rule).map(|r| r.name.entity_id()),
    )
}

fn authorized(action: Action, view: &MainView, writable: bool, cx: &App) -> bool {
    let a = &view.editor.acl;
    match action {
        Action::Clear => a.present && can_clear(view, cx),
        Action::UndoClear => a.cleared && can_edit(view, cx),
        Action::KeepGroup(id) => {
            writable
                && a.groups
                    .iter()
                    .any(|g| g.name.entity_id() == id && can_keep(view, g, cx))
        }
        action => writable || action.inspects(a),
    }
}

fn can_keep(v: &MainView, g: &Group, cx: &App) -> bool {
    let current = v
        .editor
        .editing_instance
        .as_ref()
        .and_then(|id| v.controller.model.read(cx).store.instance(id))
        .and_then(|e| e.desired.as_ref()?.spec.as_ref());
    let name = g.name.read(cx).value().to_string();
    v.editor.host_backed
        && v.editor.secret.mode() == SecretMode::Keep
        && g.original.as_ref() == Some(&name)
        && current.is_some_and(|s| {
            s.network_name == v.editor.value("network_name", cx)
                && s.acl
                    .as_ref()
                    .is_some_and(|a| a.declares.iter().any(|d| d.name == name && d.secret_set))
        })
}
fn line() -> gpui_kit::Div {
    div().flex().flex_row().flex_wrap().items_center().gap_2()
}
fn column() -> gpui_kit::Div {
    div().flex().flex_col().gap_2().min_w_0()
}
fn field_input(
    id: impl Into<ElementId>,
    label: &'static str,
    f: &Text,
    writable: bool,
) -> AnyElement {
    column()
        .min_w(gpui_kit::px(152.))
        .flex_grow(1.)
        .child(label)
        .child(fluent_input(id, label, f, !writable))
        .into_any_element()
}
fn group_tokens(
    label: &'static str,
    state: &gpui_kit::Entity<crate::kit::token_input::TokenInput>,
    edit: bool,
    cx: &App,
) -> AnyElement {
    let body = column()
        .min_w(gpui_kit::px(152.))
        .flex_grow(1.)
        .child(label);
    if edit {
        body.child(state.clone()).into_any_element()
    } else {
        body.child(state.read(cx).values_for_submit(cx).join(", "))
            .into_any_element()
    }
}
fn toggle_label(on: bool) -> &'static str {
    if on {
        t!("UI3-editor.value_on")
    } else {
        t!("UI3-editor.value_off")
    }
}
const VERDICTS: [AclVerdict; 2] = [AclVerdict::Allow, AclVerdict::Drop];
fn verdict_label(v: AclVerdict) -> &'static str {
    if v == AclVerdict::Drop {
        t!("CB-acl.drop")
    } else {
        t!("CB-acl.allow")
    }
}
#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> Vec<AnyElement> {
    rows(FieldGroup::Access, view, cx, |row, view, cx| {
        if row.id != "acl" {
            return None;
        }
        let a = &view.editor.acl;
        let controls = Controls {
            view,
            writable: enabled(view, cx),
        };
        let mut body = column();
        if a.cleared {
            return Some(
                body.child(t!("CB-acl.pending_clear"))
                    .child(controls.button(
                        "acl-undo-clear",
                        t!("CB-acl.undo_clear"),
                        Action::UndoClear,
                        false,
                        true,
                        cx,
                    ))
                    .into_any_element(),
            );
        }
        if let Some(reason) = locked_reason(row, view, cx) {
            let summary = a.present.then(|| {
                t!(
                    "CB-acl.counts",
                    chains = a.chains.len(),
                    rules = a.chains.iter().map(|c| c.rules.len()).sum::<usize>(),
                    groups = a.groups.len()
                )
            });
            body = body.child(locked_row(row, reason, summary, cx));
        } else {
            if !a.present {
                return Some(
                    body.child(t!("CB-acl.empty"))
                        .child(controls.button(
                            "acl-create",
                            t!("CB-acl.create"),
                            Action::Create,
                            false,
                            true,
                            cx,
                        ))
                        .into_any_element(),
                );
            }
            body = body
                .child(chains(&controls, cx))
                .child(groups(&controls, cx));
        }
        if a.present && can_clear(view, cx) {
            body = body.child(controls.button(
                "acl-clear",
                t!("CB-acl.clear"),
                Action::Clear,
                false,
                true,
                cx,
            ));
        }
        Some(body.into_any_element())
    })
}
#[inline(never)]
fn chains(ui: &Controls<'_>, cx: &mut Context<MainView>) -> AnyElement {
    let a = &ui.view.editor.acl;
    let selected = selected_chain(a);
    let options = [
        ("acl-in", AclDirection::In),
        ("acl-out", AclDirection::Out),
        ("acl-forward", AclDirection::Forward),
    ]
    .map(|(id, d)| {
        let exists = a.chains.iter().any(|c| c.direction == d as i32);
        let name = direction_label(d as i32);
        let text: SharedString = if exists {
            name.into()
        } else {
            t!("CB-acl.add_direction", direction = name).into()
        };
        (id.into(), text, Action::Chain(d))
    });
    let current = [AclDirection::In, AclDirection::Out, AclDirection::Forward]
        .iter()
        .position(|d| selected.is_some_and(|c| c.direction == *d as i32));
    let directions = line().child(t!("CB-acl.chains")).child(ui.choice(
        "acl-direction",
        t!("CB-acl.chains"),
        options.into(),
        current,
        cx,
    ));
    let mut body = column().child(directions);
    let Some(c) = selected else {
        return body.into_any_element();
    };
    body = body
        .child(
            line()
                .child(field_input(
                    "acl-chain-name",
                    t!("CB-acl.chain_name"),
                    &c.name,
                    ui.writable,
                ))
                .child(field_input(
                    "acl-chain-description",
                    t!("CB-acl.description"),
                    &c.description,
                    ui.writable,
                )),
        )
        .child(
            line()
                .child(ui.toggle(
                    "acl-chain-enabled",
                    t!("CB-acl.chain_enabled"),
                    c.enabled,
                    Action::ChainEnabled,
                    cx,
                ))
                .child(t!("CB-acl.default_action"))
                .child(
                    ui.choice(
                        "acl-default-action",
                        t!("CB-acl.default_action"),
                        VERDICTS
                            .map(|v| {
                                (
                                    ("acl-default", v as usize).into(),
                                    verdict_label(v).into(),
                                    Action::DefaultVerdict(v),
                                )
                            })
                            .into(),
                        VERDICTS.iter().position(|v| c.default_action == *v as i32),
                        cx,
                    ),
                )
                .child(ui.button(
                    "acl-remove-chain",
                    t!("CB-acl.remove_chain"),
                    Action::RemoveChain,
                    false,
                    true,
                    cx,
                )),
        );
    let order = c.ordered(cx);
    let mut items = Vec::with_capacity(order.len());
    let mut picks = Vec::with_capacity(order.len());
    for &idx in &order {
        let r = &c.rules[idx];
        let id = r.name.entity_id();
        let priority = value(&r.priority, cx);
        let name = value(&r.name, cx);
        let title = t!(
            "CB-acl.rule_summary",
            priority = priority,
            name = if name.is_empty() {
                t!("CB-acl.new_rule")
            } else {
                &name
            },
            enabled = toggle_label(r.enabled)
        );
        let pick = Rc::new(ui.handler(Action::SelectRule(id), true, cx));
        let click = pick.clone();
        let item = list_view_item(
            ("acl-select-rule", id),
            title,
            Vec::new(),
            c.selected == Some(idx),
            Vec::new(),
            move |w, cx| click(w, cx),
            cx,
        );
        picks.push(pick);
        items.push(reposition_scrolled(
            format!("acl-rule-{id:?}"),
            a.motion.movement,
            item,
            &ui.view.editor.scroll,
            a.motion.generation,
            r.added,
        ));
    }
    let current = order.iter().position(|idx| c.selected == Some(*idx));
    let entries = column().child(t!("CB-acl.order_hint")).child(list_view(
        "acl-rules",
        t!("CB-acl.rules"),
        items,
        current,
        Rc::new(move |ix, w, cx| {
            if let Some(pick) = picks.get(ix) {
                pick(w, cx);
            }
        }),
    ));
    body = body.child(entries).child(
        line()
            .child(ui.button(
                "acl-add-rule",
                t!("CB-acl.add_rule"),
                Action::AddRule,
                false,
                true,
                cx,
            ))
            .child(ui.button(
                "acl-up",
                t!("CB-acl.up"),
                Action::Move(true),
                false,
                c.selected.is_some() && c.selected != order.first().copied(),
                cx,
            ))
            .child(ui.button(
                "acl-down",
                t!("CB-acl.down"),
                Action::Move(false),
                false,
                c.selected.is_some() && c.selected != order.last().copied(),
                cx,
            )),
    );
    if let Some(r) = selected_rule(c) {
        body = body.child(rule(ui, r, cx));
    }
    body.into_any_element()
}
#[inline(never)]
fn rule(ui: &Controls<'_>, r: &Rule, cx: &mut Context<MainView>) -> AnyElement {
    let edit = ui.writable;
    let mut body = column()
        .child(
            line()
                .child(field_input(
                    "acl-rule-name",
                    t!("CB-acl.rule_name"),
                    &r.name,
                    edit,
                ))
                .child(field_input(
                    "acl-priority",
                    t!("CC-ui.priority"),
                    &r.priority,
                    edit,
                )),
        )
        .child(field_input(
            "acl-description",
            t!("CB-acl.description"),
            &r.description,
            edit,
        ));
    body = body.child(
        line()
            .child(ui.toggle(
                "acl-rule-enabled",
                t!("CB-acl.rule_enabled"),
                r.enabled,
                Action::RuleEnabled,
                cx,
            ))
            .child(t!("CB-acl.action"))
            .child(
                ui.choice(
                    "acl-rule-action",
                    t!("CB-acl.action"),
                    VERDICTS
                        .map(|v| {
                            (
                                ("acl-verdict", v as usize).into(),
                                verdict_label(v).into(),
                                Action::Verdict(v),
                            )
                        })
                        .into(),
                    VERDICTS.iter().position(|v| r.action == *v as i32),
                    cx,
                ),
            ),
    );
    let protocols = [
        (AclProtocol::Any, t!("CB-acl.any")),
        (AclProtocol::Tcp, "TCP"),
        (AclProtocol::Udp, "UDP"),
        (AclProtocol::Icmp, "ICMP"),
        (AclProtocol::Icmpv6, "ICMPv6"),
    ];
    body = body.child(
        line().child(t!("CC-ui.protocol")).child(
            ui.choice(
                "acl-protocol-choice",
                t!("CC-ui.protocol"),
                protocols
                    .map(|(p, label)| {
                        (
                            ("acl-protocol", p as usize).into(),
                            label.into(),
                            Action::Protocol(p),
                        )
                    })
                    .into(),
                protocols.iter().position(|(p, _)| r.protocol == *p as i32),
                cx,
            ),
        ),
    );
    body = body.child(
        line()
            .child(field_input("acl-src", t!("CB-acl.src"), &r.src, edit))
            .child(field_input("acl-dst", t!("CB-acl.dst"), &r.dst, edit)),
    );
    if r.port_protocol() {
        body = body.child(
            line()
                .child(field_input(
                    "acl-src-ports",
                    t!("CB-acl.src_ports"),
                    &r.src_ports,
                    edit,
                ))
                .child(field_input(
                    "acl-dst-ports",
                    t!("CB-acl.dst_ports"),
                    &r.dst_ports,
                    edit,
                )),
        );
    }
    body = body.child(
        line()
            .child(group_tokens(
                t!("CB-acl.src_groups"),
                &r.src_groups,
                edit,
                cx,
            ))
            .child(group_tokens(
                t!("CB-acl.dst_groups"),
                &r.dst_groups,
                edit,
                cx,
            )),
    );
    if r.action != AclVerdict::Drop as i32 {
        body = body.child(t!("CB-acl.bucket")).child(
            line()
                .child(field_input("acl-rate", t!("CB-acl.rate"), &r.rate, edit))
                .child(field_input("acl-burst", t!("CB-acl.burst"), &r.burst, edit)),
        );
    }
    body.child(
        line()
            .child(ui.toggle(
                "acl-stateful",
                t!("CB-acl.stateful"),
                r.stateful,
                Action::Stateful,
                cx,
            ))
            .child(ui.button(
                "acl-remove-rule",
                t!("CB-acl.remove_rule"),
                Action::RemoveRule,
                false,
                true,
                cx,
            )),
    )
    .into_any_element()
}

#[inline(never)]
fn groups(ui: &Controls<'_>, cx: &mut Context<MainView>) -> AnyElement {
    let a = &ui.view.editor.acl;
    let mut body = column().child(t!("CB-acl.groups")).child(group_tokens(
        t!("CB-acl.members"),
        &a.members,
        ui.writable,
        cx,
    ));
    for g in &a.groups {
        let id = g.name.entity_id();
        let keep = can_keep(ui.view, g, cx);
        let mut row = column().child(field_input(
            ("acl-group-name", id),
            t!("CB-acl.group_name"),
            &g.name,
            ui.writable,
        ));
        if ui.writable {
            let mut options = Vec::with_capacity(2);
            if keep {
                options.push((
                    ("acl-keep", id).into(),
                    t!("kit.keep_existing").into(),
                    Action::KeepGroup(id),
                ));
            }
            options.push((
                ("acl-set", id).into(),
                t!("kit.enter_new_secret").into(),
                Action::SetGroup(id),
            ));
            let current = if keep && !g.replacing {
                Some(0)
            } else {
                g.secret.is_some().then_some(options.len() - 1)
            };
            let choices = line()
                .child(ui.choice(
                    ("acl-group-secret-choice", id),
                    t!("CB-acl.secret_choice"),
                    options,
                    current,
                    cx,
                ))
                .child(ui.button(
                    ("acl-drop-group", id),
                    t!("CB-acl.remove_group"),
                    Action::RemoveGroup(id),
                    false,
                    true,
                    cx,
                ));
            row = row.child(choices);
            if let Some(f) = &g.secret {
                row = row.child(field_input(
                    ("acl-group-secret", id),
                    t!("CB-acl.group_secret"),
                    f,
                    true,
                ));
            } else if !keep || g.replacing {
                row = row.child(t!("CB-acl.group_prompt"));
            }
        }
        body = body.child(row);
    }
    body.child(ui.button(
        "acl-add-group",
        t!("CB-acl.add_group"),
        Action::AddGroup,
        false,
        true,
        cx,
    ))
    .into_any_element()
}
