//! Compile the contract policy to the pinned kernel ACL. The private
//! kernel file contains declaration material. Validation errors identify fields only.
use easytier_proto::acl as kernel;
use etd_contract::{
    NetworkSpec,
    v1::{AclDirection, AclProtocol, AclVerdict, PortRange},
};
use etd_core_api::CoreError;
use serde::Serialize;
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct KernelAcl(kernel::Acl);
// All fields in the pinned Acl are strings, integers, booleans or their containers.
impl Eq for KernelAcl {}

fn invalid(field: &str) -> CoreError {
    CoreError::InvalidSpec(format!("acl.{field} is invalid"))
}

fn verdict(raw: i32) -> Result<i32, CoreError> {
    match AclVerdict::try_from(raw) {
        Ok(AclVerdict::Allow) => Ok(kernel::Action::Allow as i32),
        Ok(AclVerdict::Drop) => Ok(kernel::Action::Drop as i32),
        _ => Err(invalid("action")),
    }
}

fn protocol(raw: i32) -> Result<kernel::Protocol, CoreError> {
    let protocol = match AclProtocol::try_from(raw) {
        Ok(AclProtocol::Any) => kernel::Protocol::Any,
        Ok(AclProtocol::Tcp) => kernel::Protocol::Tcp,
        Ok(AclProtocol::Udp) => kernel::Protocol::Udp,
        Ok(AclProtocol::Icmp) => kernel::Protocol::Icmp,
        Ok(AclProtocol::Icmpv6) => kernel::Protocol::IcmPv6,
        _ => return Err(invalid("protocol")),
    };
    Ok(protocol)
}

fn ports(ranges: &[PortRange]) -> Result<Vec<String>, CoreError> {
    ranges
        .iter()
        .map(|rule| {
            if rule.first == 0 || rule.first > rule.last || rule.last > 65535 {
                return Err(invalid("ports"));
            }
            Ok(if rule.first == rule.last {
                rule.first.to_string()
            } else {
                format!("{}-{}", rule.first, rule.last)
            })
        })
        .collect()
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn groups(refs: &[String], declared: &BTreeSet<&str>) -> Result<(), CoreError> {
    if refs.iter().all(|v| declared.contains(v.as_str())) {
        Ok(())
    } else {
        Err(invalid("group reference"))
    }
}

fn compile_rule(
    rule: &etd_contract::v1::AclRule,
    priority: u32,
    declared: &BTreeSet<&str>,
) -> Result<kernel::Rule, CoreError> {
    if (rule.packets_per_second == 0) != (rule.burst == 0) {
        return Err(invalid("rules.rate_limit"));
    }
    if rule
        .source_cidrs
        .iter()
        .chain(&rule.destination_cidrs)
        .any(|v| v.parse::<IpAddr>().is_err() && !super::extended::valid_net(v))
    {
        return Err(invalid("rules.cidrs"));
    }
    groups(&rule.source_groups, declared)?;
    groups(&rule.destination_groups, declared)?;
    let transport = protocol(rule.protocol)?;
    if (!rule.source_ports.is_empty() || !rule.destination_ports.is_empty())
        && !matches!(transport, kernel::Protocol::Tcp | kernel::Protocol::Udp)
    {
        // The kernel skips the port predicate on packets without ports.
        return Err(invalid("rules.ports require TCP or UDP"));
    }
    Ok(kernel::Rule {
        name: rule.name.clone(),
        description: String::new(),
        priority,
        enabled: rule.enabled,
        protocol: transport as i32,
        action: verdict(rule.action)?,
        ports: ports(&rule.destination_ports)?,
        source_ports: ports(&rule.source_ports)?,
        source_ips: rule.source_cidrs.clone(),
        destination_ips: rule.destination_cidrs.clone(),
        source_groups: rule.source_groups.clone(),
        destination_groups: rule.destination_groups.clone(),
        rate_limit: rule.packets_per_second,
        burst_limit: rule.burst,
        stateful: rule.stateful,
    })
}

pub(super) fn compile(spec: &NetworkSpec) -> Result<Option<KernelAcl>, CoreError> {
    let Some(policy) = &spec.acl else {
        return Ok(None);
    };
    let mut declared_names = BTreeSet::new();
    let mut declares = Vec::new();
    for declaration in &policy.declares {
        if !valid_name(&declaration.name)
            || declaration.name.trim() != declaration.name
            || !declared_names.insert(declaration.name.as_str())
        {
            return Err(invalid("declares.name"));
        }
        let secret = declaration
            .secret
            .as_deref()
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .ok_or_else(|| invalid("declares.secret"))?;
        declares.push(kernel::GroupIdentity {
            group_name: declaration.name.clone(),
            group_secret: secret.to_owned(),
        });
    }
    groups(&policy.members, &declared_names)?;
    let mut directions = BTreeSet::new();
    let mut rule_names = BTreeSet::new();
    let mut chains = Vec::new();
    for chain in &policy.chains {
        let direction = match AclDirection::try_from(chain.direction) {
            Ok(AclDirection::In) => kernel::ChainType::Inbound,
            Ok(AclDirection::Out) => kernel::ChainType::Outbound,
            Ok(AclDirection::Forward) => kernel::ChainType::Forward,
            _ => return Err(invalid("chains.direction")),
        };
        if !directions.insert(chain.direction) {
            return Err(invalid("chains.direction"));
        }
        if chain.description.len() > 1024 {
            return Err(invalid("chains.description"));
        }
        if !valid_name(&chain.name) {
            return Err(invalid("chains.name"));
        }
        if chain.enabled
            && direction == kernel::ChainType::Inbound
            && (!spec.tcp_whitelist.is_empty() || !spec.udp_whitelist.is_empty())
        {
            // The kernel appends another inbound chain for these shortcuts.
            return Err(invalid("chains.direction conflicts with port whitelist"));
        }
        let default_action = verdict(chain.default_action)?;
        let mut seen = BTreeSet::new();
        let mut rules = Vec::new();
        for (i, rule) in chain.rules.iter().enumerate() {
            let index = u16::try_from(i).map_err(|_| invalid("rules.priority"))?;
            let priority = rule.priority.unwrap_or(u32::from(u16::MAX - index));
            if priority > 65535 || !seen.insert(priority) {
                return Err(invalid("rules.priority"));
            }
            if rule.description.len() > 1024 {
                return Err(invalid("rules.description"));
            }
            if !valid_name(&rule.name) || !rule_names.insert(&rule.name) {
                return Err(invalid("rules.name"));
            }
            rules.push(compile_rule(rule, priority, &declared_names)?);
        }
        if chain.enabled {
            rules.sort_unstable_by_key(|rule| std::cmp::Reverse(rule.priority));
            chains.push(kernel::Chain {
                name: chain.name.clone(),
                description: String::new(),
                chain_type: direction as i32,
                enabled: true,
                rules,
                default_action,
            });
        }
    }
    Ok(Some(KernelAcl(kernel::Acl {
        acl_v1: Some(kernel::AclV1 {
            chains,
            group: Some(kernel::GroupInfo {
                declares,
                members: policy.members.clone(),
            }),
        }),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{
        Platform,
        spec::{Settings, render_toml},
    };
    use etd_contract::{
        InstanceId,
        v1::{AclChain, AclDeclaration, AclPolicy, AclRule},
    };

    fn rule(name: &str) -> AclRule {
        AclRule {
            name: name.into(),
            enabled: true,
            protocol: AclProtocol::Tcp as i32,
            action: AclVerdict::Allow as i32,
            ..Default::default()
        }
    }
    fn chain() -> AclChain {
        AclChain {
            name: "chain".into(),
            direction: AclDirection::In as i32,
            default_action: AclVerdict::Drop as i32,
            enabled: true,
            rules: vec![rule("first"), rule("second")],
            ..Default::default()
        }
    }
    fn spec(chains: Vec<AclChain>) -> NetworkSpec {
        NetworkSpec {
            network_name: "test".into(),
            acl: Some(AclPolicy {
                chains,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn kernel_toml_keeps_direction_priority_groups_and_rate_without_editor_notes() {
        #[derive(serde::Deserialize)]
        struct Config {
            acl: kernel::Acl,
        }
        let marker = uuid::Uuid::new_v4().to_string();
        let mut inbound = chain();
        inbound.rules[1].enabled = false;
        let r = &mut inbound.rules[0];
        r.source_cidrs = vec!["192.0.2.1/32".into(), "fd00::/64".into()];
        r.destination_cidrs = vec!["192.0.2.5".into()];
        r.source_ports = vec![PortRange {
            first: 100,
            last: 200,
        }];
        r.destination_ports = vec![PortRange {
            first: 443,
            last: 443,
        }];
        r.source_groups = vec!["g".into()];
        r.destination_groups = vec!["g".into()];
        r.packets_per_second = 3;
        r.burst = 7;
        r.stateful = true;
        r.description = "editor note".into();
        let mut disabled = chain();
        disabled.direction = AclDirection::Out as i32;
        disabled.enabled = false;
        disabled.rules.clear();
        let mut input = spec(vec![inbound, disabled]);
        let policy = input.acl.as_mut().unwrap();
        policy.declares = vec![AclDeclaration {
            name: "g".into(),
            secret: Some(marker.clone()),
            secret_set: false,
        }];
        policy.members = vec!["g".into()];
        let settings = Settings::from_spec(&input).unwrap();
        assert!(!format!("{settings:?}").contains(&marker));
        let text = render_toml(
            &settings,
            &InstanceId("test".into()),
            Platform::Linux,
            "etd-00000000",
        )
        .unwrap();
        assert!(!text.contains("editor note"));
        let acl = toml::from_str::<Config>(&text)
            .ok()
            .unwrap()
            .acl
            .acl_v1
            .unwrap();
        let groups = acl.group.unwrap();
        assert_eq!(groups.members, ["g"]);
        assert!(groups.declares[0].group_secret == marker);
        assert_eq!(acl.chains.len(), 1);
        let chain = &acl.chains[0];
        assert_eq!(chain.chain_type(), kernel::ChainType::Inbound);
        assert_eq!(chain.default_action(), kernel::Action::Drop);
        let first = &chain.rules[0];
        assert_eq!(first.name, "first");
        assert_eq!(first.priority, 65535);
        assert_eq!(chain.rules[1].priority, 65534);
        assert!(!chain.rules[1].enabled);
        assert_eq!(first.protocol(), kernel::Protocol::Tcp);
        assert_eq!(first.action(), kernel::Action::Allow);
        assert_eq!(first.source_ports, ["100-200"]);
        assert_eq!(first.ports, ["443"]);
        assert_eq!(first.source_ips, ["192.0.2.1/32", "fd00::/64"]);
        assert_eq!(first.destination_ips, ["192.0.2.5"]);
        assert_eq!(first.source_groups, ["g"]);
        assert_eq!(first.destination_groups, ["g"]);
        assert_eq!((first.rate_limit, first.burst_limit), (3, 7));
        assert!(first.stateful);
    }

    #[test]
    fn acl_is_unavailable_on_every_production_profile() {
        use crate::plan::classify;
        use etd_core_api::Privilege;
        let input = spec(vec![chain()]);
        for profile in crate::profiles::ALL {
            for privilege in [Privilege::User, Privilege::System] {
                let verdicts =
                    classify::configuration_for_privilege(&input, Some(profile), privilege);
                assert!(classify::enforce(&verdicts).is_err());
            }
        }
    }

    #[test]
    fn explicit_priority_orders_rules_and_invalid_matchers_never_become_wildcards() {
        let mut c = chain();
        c.rules[0].priority = Some(0);
        c.rules[1].priority = Some(1);
        let acl = compile(&spec(vec![c.clone()]))
            .unwrap()
            .unwrap()
            .0
            .acl_v1
            .unwrap();
        assert_eq!(acl.chains[0].rules[0].name, "second");
        assert!(compile(&spec(vec![c.clone(), c.clone()])).is_err());
        let mut implicit = c.clone();
        for r in &mut implicit.rules {
            r.priority = None;
        }
        implicit.rules.reverse();
        let acl = compile(&spec(vec![implicit]))
            .unwrap()
            .unwrap()
            .0
            .acl_v1
            .unwrap();
        assert_eq!(
            (
                acl.chains[0].rules[0].name.as_str(),
                acl.chains[0].rules[0].priority
            ),
            ("second", 65535)
        );
        let mut conflict = spec(vec![c.clone()]);
        conflict.tcp_whitelist.push("443".into());
        assert!(compile(&conflict).is_err());
        c.rules[1].priority = Some(0);
        assert!(compile(&spec(vec![c.clone()])).is_err());
        c.rules[1].priority = Some(1);
        c.rules[1].name = c.rules[0].name.clone();
        assert!(compile(&spec(vec![c])).is_err());
        let mut c = chain();
        for invalid in [
            AclRule {
                protocol: AclProtocol::Any as i32,
                source_ports: vec![PortRange {
                    first: 10,
                    last: 20,
                }],
                ..rule("bad")
            },
            AclRule {
                protocol: 999,
                ..rule("bad")
            },
            AclRule {
                action: 0,
                ..rule("bad")
            },
            AclRule {
                priority: Some(65536),
                ..rule("bad")
            },
            AclRule {
                source_cidrs: vec!["192.0.2.1/24".into()],
                ..rule("bad")
            },
            AclRule {
                destination_cidrs: vec!["fd00::1/129".into()],
                ..rule("bad")
            },
            AclRule {
                source_ports: vec![PortRange { first: 0, last: 80 }],
                ..rule("bad")
            },
            AclRule {
                destination_ports: vec![PortRange {
                    first: 90,
                    last: 80,
                }],
                ..rule("bad")
            },
            AclRule {
                source_groups: vec!["unknown".into()],
                ..rule("bad")
            },
            AclRule {
                packets_per_second: 2,
                burst: 0,
                ..rule("bad")
            },
            AclRule {
                burst: 2,
                ..rule("bad")
            },
        ] {
            c.rules = vec![invalid];
            assert!(compile(&spec(vec![c.clone()])).is_err());
        }
        c.rules.clear();
        c.default_action = 0;
        assert!(compile(&spec(vec![c.clone()])).is_err());
        c.default_action = AclVerdict::Allow as i32;
        c.direction = 0;
        assert!(compile(&spec(vec![c])).is_err());
    }
}
