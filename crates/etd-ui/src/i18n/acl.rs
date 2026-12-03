//! Turn the kernel's located access-policy errors into localized, non-secret messages.
use super::t;
use etd_contract::{ErrorCode, v1::ErrorDetail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Issue {
    chain: Option<usize>,
    rule: Option<usize>,
    group: Option<usize>,
    entry: Option<usize>,
    field: &'static str,
    reason: Reason,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    UnsupportedCondition,
    ForwardTcpOnly,
    OutboundTcpOnly,
    DefaultAllowOnly,
    InboundIcmp,
    Priority,
    DuplicatePriority,
    DropRate,
    Rate,
    Port,
    Protocol,
    PortProtocol,
    Address,
    Group,
    Secret,
    MissingGroup,
    Name,
    DuplicateName,
    Description,
    Direction,
    DuplicateDirection,
    Whitelist,
    Verdict,
    Invalid,
}

fn indexed<'a>(s: &'a str, kind: &str) -> Option<(usize, &'a str)> {
    let (num, rest) = s.strip_prefix(kind)?.strip_prefix('[')?.split_once(']')?;
    Some((num.parse::<usize>().ok()?.checked_add(1)?, rest))
}
fn chain_field(path: &str) -> Option<(usize, Option<usize>, &str)> {
    let (chain, tail) = indexed(path, "chains")?;
    Some(match indexed(tail, ".rules") {
        Some((rule, field)) => (chain, Some(rule), field),
        None => (chain, None, tail),
    })
}

impl Issue {
    pub(crate) fn parse(detail: &ErrorDetail) -> Option<Self> {
        let mut issue = Self {
            chain: None,
            rule: None,
            group: None,
            entry: None,
            field: "",
            reason: Reason::Invalid,
        };
        if detail.code() == ErrorCode::FeatureRejected {
            let [feature] = detail.features.as_slice() else {
                return None;
            };
            (issue.field, issue.reason) = match feature.as_str() {
                "config.acl.destination_groups" => {
                    ("destination_groups", Reason::UnsupportedCondition)
                }
                "config.acl.source_ports" => ("source_ports", Reason::UnsupportedCondition),
                "config.acl.chain_default" => ("default_action", Reason::DefaultAllowOnly),
                "config.acl.outbound_protocol" => ("protocol", Reason::OutboundTcpOnly),
                "config.acl.forward_protocol" => ("protocol", Reason::ForwardTcpOnly),
                // Not located: any in chain of the policy can carry it.
                "config.acl.inbound_icmp" => ("", Reason::InboundIcmp),
                _ => return None,
            };
            // A redacted rejection may omit the location. Use only numeric
            // indices when the reported field also matches the typed feature.
            if let Some(start) = detail.message.find("acl.chains[")
                && let Some(path) = detail.message[start + "acl.".len()..]
                    .split_whitespace()
                    .next()
                && let Some((chain, rule, field)) = chain_field(path)
                && field.strip_prefix('.') == Some(issue.field)
                && rule.is_none() == (issue.reason == Reason::DefaultAllowOnly)
            {
                issue.chain = Some(chain);
                issue.rule = rule;
            }
            return Some(issue);
        }
        if detail.code() != ErrorCode::InvalidSpec {
            return None;
        }
        let (_, message) = detail.message.split_once("acl.")?;
        let (path, reason) = message
            .split_once(char::is_whitespace)
            .unwrap_or((message, ""));
        let field = if let Some((chain, rule, field)) = chain_field(path) {
            issue.chain = Some(chain);
            issue.rule = rule;
            field
        } else if let Some((g, tail)) = indexed(path, "declares") {
            issue.group = Some(g);
            tail
        } else if path.starts_with("members[") {
            path
        } else {
            return None;
        };
        let field = field.trim_start_matches('.');
        let name = field.split('[').next()?;
        let known = [
            "name",
            "direction",
            "description",
            "default_action",
            "priority",
            "action",
            "protocol",
            "source_cidrs",
            "destination_cidrs",
            "source_ports",
            "destination_ports",
            "source_groups",
            "destination_groups",
            "packets_per_second",
            "burst",
            "secret",
            "members",
            "",
        ];
        issue.field = known.into_iter().find(|&key| key == name)?;
        if field.contains('[') {
            let (i, rest) = indexed(field, name)?;
            if !rest.is_empty() {
                return None;
            }
            issue.entry = Some(i);
        }
        issue.reason = match (name, reason) {
            ("priority", r) if r.starts_with("duplicates ") => Reason::DuplicatePriority,
            ("priority", _) => Reason::Priority,
            ("packets_per_second", _) => Reason::DropRate,
            ("burst", _) => Reason::Rate,
            ("source_ports" | "destination_ports", _) => Reason::Port,
            ("protocol", r) if r.contains("when matching ports") => Reason::PortProtocol,
            ("protocol", _) => Reason::Protocol,
            ("source_cidrs" | "destination_cidrs", _) => Reason::Address,
            ("members" | "source_groups" | "destination_groups", _) => Reason::MissingGroup,
            ("secret", _) => Reason::Secret,
            ("name", _) if issue.group.is_some() => Reason::Group,
            ("name", r) if r.starts_with("duplicates ") => Reason::DuplicateName,
            ("name", _) => Reason::Name,
            ("description", _) => Reason::Description,
            ("direction", r) if r.starts_with("duplicates ") => Reason::DuplicateDirection,
            ("direction", _) => Reason::Direction,
            ("default_action" | "action", _) => Reason::Verdict,
            ("", r) if r.contains("port whitelist") => Reason::Whitelist,
            _ => Reason::Invalid,
        };
        Some(issue)
    }
    pub(crate) fn message(&self) -> String {
        let field = match self.field {
            "source_cidrs" => t!("CB-acl.src"),
            "destination_cidrs" => t!("CB-acl.dst"),
            "source_ports" => t!("CB-acl.src_ports"),
            "destination_ports" => t!("CB-acl.dst_ports"),
            "source_groups" => t!("CB-acl.src_groups"),
            "destination_groups" => t!("CB-acl.dst_groups"),
            "members" => t!("CB-acl.members"),
            "secret" => t!("CB-acl.group_secret"),
            "priority" => t!("CC-ui.priority"),
            "burst" => t!("CB-acl.burst"),
            "packets_per_second" => t!("CB-acl.rate"),
            "description" => t!("CB-acl.description"),
            "direction" => t!("CB-acl.chains"),
            "protocol" => t!("CC-ui.protocol"),
            "action" => t!("CB-acl.action"),
            "default_action" => t!("CB-acl.default_action"),
            "name" if self.group.is_some() => t!("CB-acl.group_name"),
            "name" if self.rule.is_some() => t!("CB-acl.rule_name"),
            "name" => t!("CB-acl.chain_name"),
            _ => t!("UI3-editor.field.acl"),
        };
        let field = self.entry.map_or_else(
            || field.to_owned(),
            |i| t!("CB-acl.field_entry", field = field, entry = i),
        );
        let reason = match self.reason {
            Reason::UnsupportedCondition => t!("CB-acl.unsupported_condition"),
            Reason::DefaultAllowOnly => t!("CB-acl.default_allow_only"),
            Reason::InboundIcmp => t!("CB-acl.inbound_icmp"),
            Reason::OutboundTcpOnly => t!("CB-acl.outbound_tcp_only"),
            Reason::ForwardTcpOnly => t!("CB-acl.forward_tcp_only"),
            Reason::Priority => t!("CB-acl.priority_invalid"),
            Reason::DuplicatePriority => t!("CB-acl.duplicate_priority"),
            Reason::DropRate => t!("CB-acl.drop_rate"),
            Reason::Rate => t!("CB-acl.rate_invalid"),
            Reason::Port => t!("CB-acl.port_invalid"),
            Reason::PortProtocol => t!("CB-acl.ports_protocol"),
            Reason::Address => t!("CB-acl.cidr_invalid"),
            Reason::Group => t!("CB-acl.group_invalid"),
            Reason::Secret => t!("CB-acl.secret_invalid"),
            Reason::MissingGroup => t!("CB-acl.missing_group"),
            Reason::Name => t!("CB-acl.name_invalid"),
            Reason::DuplicateName => t!("CB-acl.duplicate_name"),
            Reason::Description => t!("CB-acl.description_invalid"),
            Reason::Direction | Reason::DuplicateDirection => t!("CB-acl.direction_invalid"),
            Reason::Whitelist => t!("CB-acl.whitelist"),
            Reason::Verdict => t!("CB-acl.verdict_invalid"),
            Reason::Protocol => t!("CB-acl.protocol_invalid"),
            Reason::Invalid => t!("error.invalid_spec"),
        };
        let why = t!("CB-acl.field_error", field = field, reason = reason);
        match (self.chain, self.rule, self.group) {
            (Some(c), Some(r), _) => t!("CB-acl.rule_error", chain = c, rule = r, reason = why),
            (Some(c), _, _) => t!("CB-acl.chain_error", chain = c, reason = why),
            (_, _, Some(g)) => t!("CB-acl.group_error", group = g, reason = why),
            _ => why,
        }
    }
}
