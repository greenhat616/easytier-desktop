//! Window-owned rule inputs and one-shot group credentials.
use super::super::{ListMotion, input};
use crate::i18n::t;
use etd_app::{AclSecretInput, Secret};
use etd_contract::v1::{
    AclChain, AclDeclaration, AclDirection, AclPolicy, AclProtocol, AclRule, AclVerdict, PortRange,
};
use gpui_kit::{App, AppContext as _, Entity, Window, component::input::InputState};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Instant,
};

use super::super::tokens;
use crate::kit::token_input::TokenInput;
pub(super) type Text = Entity<InputState>;
pub(super) fn value(field: &Text, cx: &App) -> String {
    field.read(cx).value().trim().to_owned()
}
fn list(field: &Text, cx: &App) -> Vec<String> {
    field
        .read(cx)
        .value()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
fn number(field: &Text, cx: &App) -> Result<u32, String> {
    match value(field, cx).as_str() {
        "" => Ok(0),
        v => v.parse().map_err(|_| t!("CB-acl.rate_invalid").to_owned()),
    }
}
fn cidrs(field: &Text, cx: &App) -> Result<Vec<String>, String> {
    let items = list(field, cx);
    if items.iter().any(|s| {
        let (ip, prefix) = s
            .split_once('/')
            .map_or((s.as_str(), None), |(ip, p)| (ip, Some(p)));
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return true;
        };
        prefix.is_some_and(|p| {
            p.parse::<u8>()
                .map_or(true, |v| v > if ip.is_ipv4() { 32 } else { 128 })
        })
    }) {
        return Err(t!("CB-acl.cidr_invalid").into());
    }
    Ok(items)
}
fn port_text(ports: &[PortRange]) -> String {
    ports
        .iter()
        .map(|p| {
            if p.first == p.last {
                p.first.to_string()
            } else {
                format!("{}-{}", p.first, p.last)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
fn ports(field: &Text, cx: &App) -> Result<Vec<PortRange>, String> {
    list(field, cx)
        .into_iter()
        .map(|v| {
            let (start, end) = v.split_once('-').unwrap_or((&v, &v));
            let err = || t!("CB-acl.port_invalid").to_owned();
            let first = start
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(err)?;
            let last = end
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|n| *n >= first)
                .ok_or_else(err)?;
            Ok(PortRange {
                first: first.into(),
                last: last.into(),
            })
        })
        .collect()
}

pub(super) struct Rule {
    pub name: Text,
    pub description: Text,
    pub priority: Text,
    pub enabled: bool,
    pub protocol: i32,
    pub action: i32,
    pub src: Text,
    pub dst: Text,
    pub src_ports: Text,
    pub dst_ports: Text,
    pub src_groups: Entity<TokenInput>,
    pub dst_groups: Entity<TokenInput>,
    pub rate: Text,
    pub burst: Text,
    pub stateful: bool,
    pub added: Option<Instant>,
}
impl Rule {
    pub fn load(r: &AclRule, w: &mut Window, cx: &mut App) -> Self {
        let src_groups = tokens("acl-src-groups", &r.source_groups, w, cx);
        let dst_groups = tokens("acl-dst-groups", &r.destination_groups, w, cx);
        let mut text = |s: String| input(s, w, cx);
        Self {
            name: text(r.name.clone()),
            description: text(r.description.clone()),
            priority: text(r.priority.map(|p| p.to_string()).unwrap_or_default()),
            enabled: r.enabled,
            protocol: r.protocol,
            action: r.action,
            src: text(r.source_cidrs.join(", ")),
            dst: text(r.destination_cidrs.join(", ")),
            src_ports: text(port_text(&r.source_ports)),
            dst_ports: text(port_text(&r.destination_ports)),
            src_groups,
            dst_groups,
            rate: text(r.packets_per_second.to_string()),
            burst: text(r.burst.to_string()),
            stateful: r.stateful,
            added: None,
        }
    }
    pub fn port_protocol(&self) -> bool {
        matches!(
            AclProtocol::try_from(self.protocol),
            Ok(AclProtocol::Tcp | AclProtocol::Udp)
        )
    }
    fn collect(&self, cx: &App) -> Result<AclRule, String> {
        let name = self.name.read(cx).value().to_string();
        if name.trim().is_empty() {
            return Err(t!("CB-acl.name_required").into());
        }
        let priority = value(&self.priority, cx)
            .parse::<u16>()
            .map_err(|_| t!("CB-acl.priority_invalid").to_owned())?;
        let rate = number(&self.rate, cx)?;
        let burst = number(&self.burst, cx)?;
        if (rate == 0) != (burst == 0) {
            return Err(t!("CB-acl.rate_invalid").into());
        }
        if self.action == AclVerdict::Drop as i32 && rate != 0 {
            return Err(t!("CB-acl.drop_rate").into());
        }
        let source_ports = ports(&self.src_ports, cx)?;
        let destination_ports = ports(&self.dst_ports, cx)?;
        if !self.port_protocol() && (!source_ports.is_empty() || !destination_ports.is_empty()) {
            return Err(t!("CB-acl.ports_protocol").into());
        }
        Ok(AclRule {
            name,
            description: self.description.read(cx).value().to_string(),
            priority: Some(priority.into()),
            enabled: self.enabled,
            protocol: self.protocol,
            action: self.action,
            source_cidrs: cidrs(&self.src, cx)?,
            destination_cidrs: cidrs(&self.dst, cx)?,
            source_ports,
            destination_ports,
            source_groups: self.src_groups.read(cx).values_for_submit(cx),
            destination_groups: self.dst_groups.read(cx).values_for_submit(cx),
            packets_per_second: rate,
            burst,
            stateful: self.stateful,
        })
    }
}
pub(super) struct Chain {
    pub name: Text,
    pub description: Text,
    pub direction: i32,
    pub enabled: bool,
    pub default_action: i32,
    pub rules: Vec<Rule>,
    pub selected: Option<usize>,
}
impl Chain {
    pub fn load(v: &AclChain, w: &mut Window, cx: &mut App) -> Self {
        Self {
            name: input(v.name.clone(), w, cx),
            description: input(v.description.clone(), w, cx),
            direction: v.direction,
            enabled: v.enabled,
            default_action: v.default_action,
            rules: v.rules.iter().map(|r| Rule::load(r, w, cx)).collect(),
            selected: (!v.rules.is_empty()).then_some(0),
        }
    }
    pub fn ordered(&self, cx: &App) -> Vec<usize> {
        let mut order = (0..self.rules.len()).collect::<Vec<_>>();
        order.sort_by_cached_key(|&ix| {
            std::cmp::Reverse(value(&self.rules[ix].priority, cx).parse::<u16>().ok())
        });
        order
    }
    pub fn add_rule(&mut self, w: &mut Window, cx: &mut App) {
        let used: BTreeSet<_> = self
            .rules
            .iter()
            .filter_map(|r| value(&r.priority, cx).parse::<u16>().ok())
            .collect();
        let priority = used
            .last()
            .and_then(|v| v.checked_add(10))
            .or_else(|| (0..=u16::MAX).find(|v| !used.contains(v)));
        let mut rule = Rule::load(
            &AclRule {
                enabled: false,
                priority: priority.map(u32::from),
                protocol: AclProtocol::Any as i32,
                action: AclVerdict::Allow as i32,
                ..Default::default()
            },
            w,
            cx,
        );
        rule.added = Some(cx.background_executor().now());
        self.selected = Some(self.rules.len());
        self.rules.push(rule);
    }
    pub fn move_rule(&mut self, up: bool, w: &mut Window, cx: &mut App) -> Result<(), String> {
        let Some(current) = self.selected else {
            return Ok(());
        };
        let order = self.ordered(cx);
        let values: Vec<_> = order
            .iter()
            .map(|&i| value(&self.rules[i].priority, cx).parse::<u16>())
            .collect::<Result<_, _>>()
            .map_err(|_| t!("CB-acl.priority_invalid").to_owned())?;
        if values.windows(2).any(|p| p[0] == p[1]) {
            return Err(t!("CB-acl.duplicate_priority").into());
        }
        let Some(pos) = order.iter().position(|&idx| idx == current) else {
            return Ok(());
        };
        let Some(next) = pos
            .checked_add_signed(if up { -1 } else { 1 })
            .filter(|p| *p < order.len())
        else {
            return Ok(());
        };
        self.rules[current]
            .priority
            .update(cx, |i, cx| i.set_value(values[next].to_string(), w, cx));
        self.rules[order[next]]
            .priority
            .update(cx, |i, cx| i.set_value(values[pos].to_string(), w, cx));
        Ok(())
    }
}
pub(super) struct Group {
    pub name: Text,
    pub original: Option<String>,
    pub secret: Option<Text>,
    pub replacing: bool,
}
impl Group {
    pub fn load(g: &AclDeclaration, host: bool, w: &mut Window, cx: &mut App) -> Self {
        Self {
            name: input(g.name.clone(), w, cx),
            original: (host && g.secret_set).then(|| g.name.clone()),
            secret: None,
            replacing: !host || !g.secret_set,
        }
    }
    pub fn replace(&mut self, w: &mut Window, cx: &mut App) {
        self.replacing = true;
        self.secret = Some(cx.new(|cx| InputState::new(w, cx).masked(true)));
    }
}

pub(in super::super) struct AclEditor {
    pub(in super::super) present: bool,
    pub(in super::super) cleared: bool,
    pub(super) chains: Vec<Chain>,
    pub(super) groups: Vec<Group>,
    pub(super) members: Entity<TokenInput>,
    pub(super) selected: usize,
    pub(super) motion: ListMotion,
}
impl AclEditor {
    pub(in super::super) fn scan_draft(&self, scan: &mut super::super::dirty::DraftScan, cx: &App) {
        scan.scalar(self.present);
        scan.scalar(self.cleared);
        scan.tokens(&self.members, cx);
        scan.scalar(self.groups.len());
        for group in &self.groups {
            scan.input(&group.name, cx);
            scan.scalar(&group.original);
            scan.scalar(group.replacing);
            scan.scalar(group.secret.is_some());
        }
        scan.scalar(self.chains.len());
        for chain in &self.chains {
            scan.input(&chain.name, cx);
            scan.input(&chain.description, cx);
            scan.scalar(chain.direction);
            scan.scalar(chain.enabled);
            scan.scalar(chain.default_action);
            scan.scalar(chain.rules.len());
            for rule in &chain.rules {
                for field in [
                    &rule.name,
                    &rule.description,
                    &rule.priority,
                    &rule.src,
                    &rule.dst,
                    &rule.src_ports,
                    &rule.dst_ports,
                    &rule.rate,
                    &rule.burst,
                ] {
                    scan.input(field, cx);
                }
                scan.scalar(rule.enabled);
                scan.scalar(rule.protocol);
                scan.scalar(rule.action);
                scan.scalar(rule.stateful);
                scan.tokens(&rule.src_groups, cx);
                scan.tokens(&rule.dst_groups, cx);
            }
        }
    }

    pub(in super::super) fn load(
        policy: Option<&AclPolicy>,
        host: bool,
        w: &mut Window,
        cx: &mut App,
    ) -> Self {
        let empty = AclPolicy::default();
        let p = policy.unwrap_or(&empty);
        Self {
            present: policy.is_some(),
            cleared: false,
            chains: p.chains.iter().map(|c| Chain::load(c, w, cx)).collect(),
            groups: p
                .declares
                .iter()
                .map(|g| Group::load(g, host, w, cx))
                .collect(),
            members: tokens("acl-members", &p.members, w, cx),
            selected: 0,
            motion: ListMotion::new(),
        }
    }
    pub(in super::super) fn clear_secrets(&mut self) {
        for group in &mut self.groups {
            group.secret = None;
        }
    }
    pub(super) fn add_chain(&mut self, direction: AclDirection, w: &mut Window, cx: &mut App) {
        if self.chains.iter().any(|c| c.direction == direction as i32) {
            return;
        }
        self.selected = self.chains.len();
        self.chains.push(Chain::load(
            &AclChain {
                name: super::direction_label(direction as i32).to_owned(),
                direction: direction as i32,
                enabled: true,
                default_action: AclVerdict::Allow as i32,
                ..Default::default()
            },
            w,
            cx,
        ));
    }
    pub(in super::super) fn declared_names(&self, cx: &App) -> Vec<String> {
        if !self.present || self.cleared {
            return Vec::new();
        }
        self.groups
            .iter()
            .map(|group| group.name.read(cx).value().to_string())
            .filter(|name| !name.is_empty() && name.trim() == name)
            .collect()
    }
    pub(in super::super) fn collect(
        &self,
        same_identity: bool,
        cx: &App,
    ) -> Result<(Option<AclPolicy>, BTreeMap<String, AclSecretInput>), String> {
        let mut choices = BTreeMap::new();
        if !self.present {
            return Ok((None, choices));
        }
        let mut policy = AclPolicy {
            members: self.members.read(cx).values_for_submit(cx),
            ..Default::default()
        };
        for (idx, g) in self.groups.iter().enumerate() {
            let name = g.name.read(cx).value().to_string();
            if name.trim().is_empty() || name.trim() != name || choices.contains_key(&name) {
                return Err(t!("CB-acl.group_invalid").into());
            }
            let choice = match &g.secret {
                Some(s) if !s.read(cx).value().is_empty() => {
                    AclSecretInput::Set(Secret::new(s.read(cx).value().to_string()))
                }
                None if !g.replacing && same_identity && g.original.as_ref() == Some(&name) => {
                    AclSecretInput::Keep
                }
                _ => return Err(t!("CB-app.acl_secret_required", group = idx + 1)),
            };
            choices.insert(name.clone(), choice);
            policy.declares.push(AclDeclaration {
                name,
                ..Default::default()
            });
        }
        if policy
            .members
            .iter()
            .any(|name| !choices.contains_key(name))
        {
            return Err(t!("CB-acl.missing_group").into());
        }
        for (ci, c) in self.chains.iter().enumerate() {
            let mut chain = AclChain {
                name: c.name.read(cx).value().to_string(),
                description: c.description.read(cx).value().to_string(),
                direction: c.direction,
                enabled: c.enabled,
                default_action: c.default_action,
                rules: vec![],
            };
            if chain.name.trim().is_empty() {
                return Err(t!("CB-acl.name_required").into());
            }
            let mut priorities = BTreeSet::new();
            for (pos, ix) in c.ordered(cx).into_iter().enumerate() {
                let r = c.rules[ix].collect(cx).map_err(|why| {
                    t!(
                        "CB-acl.rule_error",
                        chain = ci + 1,
                        rule = pos + 1,
                        reason = why
                    )
                })?;
                if r.source_groups
                    .iter()
                    .chain(&r.destination_groups)
                    .any(|name| !choices.contains_key(name))
                {
                    return Err(t!(
                        "CB-acl.rule_error",
                        chain = ci + 1,
                        rule = pos + 1,
                        reason = t!("CB-acl.missing_group")
                    ));
                }
                if !priorities.insert(r.priority) {
                    return Err(t!(
                        "CB-acl.rule_error",
                        chain = ci + 1,
                        rule = pos + 1,
                        reason = t!("CB-acl.duplicate_priority")
                    ));
                }
                chain.rules.push(r);
            }
            policy.chains.push(chain);
        }
        Ok((Some(policy), choices))
    }
}
