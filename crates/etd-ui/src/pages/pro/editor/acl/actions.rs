//! Edits to the currently visible policy, chain or rule.
use super::draft::{AclEditor, Group, Rule, value};
use crate::{i18n::t, kit::theme_transition::Move};
use etd_contract::v1::{AclDeclaration, AclDirection, AclProtocol, AclVerdict};
use gpui_kit::{App, EntityId, Window};

#[derive(Clone, Copy)]
pub(super) enum Action {
    Create,
    Clear,
    UndoClear,
    Chain(AclDirection),
    RemoveChain,
    AddRule,
    SelectRule(EntityId),
    RemoveRule,
    Move(bool),
    ChainEnabled,
    RuleEnabled,
    DefaultVerdict(AclVerdict),
    Verdict(AclVerdict),
    Protocol(AclProtocol),
    Stateful,
    AddGroup,
    RemoveGroup(EntityId),
    SetGroup(EntityId),
    KeepGroup(EntityId),
}

impl Action {
    /// Selection is safe in read-only mode when the chain already exists.
    pub(super) fn inspects(self, a: &AclEditor) -> bool {
        matches!(self, Self::SelectRule(_))
            || matches!(self,Self::Chain(d) if a.chains.iter().any(|c|c.direction==d as i32))
    }
    pub(super) fn execute(
        self,
        editor: &mut super::super::NetworkEditorState,
        w: &mut Window,
        cx: &mut App,
    ) -> Result<(), String> {
        let a = &mut editor.acl;
        match self {
            Self::Create => {
                a.present = true;
                a.cleared = false;
            }
            Self::Clear => {
                *a = AclEditor::load(None, false, w, cx);
                a.cleared = true;
            }
            Self::UndoClear => {
                *a = AclEditor::load(editor.original.acl.as_ref(), editor.host_backed, w, cx);
            }
            Self::Chain(dir) => {
                if let Some(i) = a.chains.iter().position(|c| c.direction == dir as i32) {
                    a.selected = i;
                } else {
                    a.add_chain(dir, w, cx);
                }
            }
            Self::RemoveChain => {
                if a.selected < a.chains.len() {
                    a.chains.remove(a.selected);
                    a.selected = a.selected.min(a.chains.len().saturating_sub(1));
                }
            }
            Self::AddGroup => {
                let mut g = Group::load(&AclDeclaration::default(), false, w, cx);
                g.replace(w, cx);
                a.groups.push(g);
            }
            Self::RemoveGroup(id) => a.groups.retain(|g| g.name.entity_id() != id),
            Self::SetGroup(id) | Self::KeepGroup(id) => {
                if let Some(g) = a.groups.iter_mut().find(|g| g.name.entity_id() == id) {
                    if matches!(self, Self::SetGroup(_)) {
                        g.replace(w, cx);
                    } else {
                        g.secret = None;
                        g.replacing = false;
                    }
                }
            }
            _ => return self.update_chain(a, w, cx),
        }
        Ok(())
    }
    fn update_chain(self, a: &mut AclEditor, w: &mut Window, cx: &mut App) -> Result<(), String> {
        let Some(c) = a.chains.get_mut(a.selected) else {
            return Ok(());
        };
        match self {
            Self::ChainEnabled => c.enabled = !c.enabled,
            Self::DefaultVerdict(v) => c.default_action = v as i32,
            Self::AddRule => {
                c.add_rule(w, cx);
                a.motion.change(Move::make_room());
            }
            Self::RemoveRule => {
                if let Some(i) = c.selected {
                    c.rules.remove(i);
                    c.selected = (!c.rules.is_empty()).then(|| i.min(c.rules.len() - 1));
                    a.motion.change(Move::close_gap());
                }
            }
            Self::SelectRule(id) => {
                c.selected = c.rules.iter().position(|r| r.name.entity_id() == id)
            }
            Self::Move(up) => {
                c.move_rule(up, w, cx)?;
                a.motion.change(Move::reposition(0));
            }
            _ => {
                if let Some(r) = c.selected.and_then(|i| c.rules.get_mut(i)) {
                    self.update_rule(r, cx)?;
                }
            }
        }
        Ok(())
    }
    fn update_rule(self, r: &mut Rule, cx: &App) -> Result<(), String> {
        match self {
            Self::RuleEnabled => r.enabled = !r.enabled,
            Self::Stateful => r.stateful = !r.stateful,
            Self::Verdict(v) => {
                if v == AclVerdict::Drop
                    && [&r.rate, &r.burst]
                        .iter()
                        .any(|f| !matches!(value(f, cx).as_str(), "" | "0"))
                {
                    return Err(t!("CB-acl.drop_rate").into());
                }
                r.action = v as i32;
            }
            Self::Protocol(p) => {
                if !matches!(p, AclProtocol::Tcp | AclProtocol::Udp)
                    && [&r.src_ports, &r.dst_ports]
                        .iter()
                        .any(|f| !value(f, cx).is_empty())
                {
                    return Err(t!("CB-acl.ports_protocol").into());
                }
                r.protocol = p as i32;
            }
            _ => {}
        }
        Ok(())
    }
}
