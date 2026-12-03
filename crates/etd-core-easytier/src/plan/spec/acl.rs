//! Compile the contract policy to the pinned kernel ACL. The private
//! kernel file contains declaration material. Validation errors identify fields only.
//! In the pinned kernel, stateful records connections for inspection. Replies to
//! locally initiated flows pass an inbound Drop independently of this flag.
use easytier_proto::acl as kernel;
use etd_contract::{
    NetworkSpec,
    v1::{AclDirection, AclProtocol, AclVerdict, PortRange},
};
use etd_core_api::CoreError;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct KernelAcl(kernel::Acl);
// All fields in the pinned Acl are strings, integers, booleans or their containers.
impl Eq for KernelAcl {}

fn invalid(location: &str, reason: &str) -> CoreError {
    CoreError::InvalidSpec(format!("{location} {reason}"))
}

fn verdict(raw: i32, location: &str) -> Result<i32, CoreError> {
    match AclVerdict::try_from(raw) {
        Ok(AclVerdict::Allow) => Ok(kernel::Action::Allow as i32),
        Ok(AclVerdict::Drop) => Ok(kernel::Action::Drop as i32),
        _ => Err(invalid(location, "must be Allow or Drop")),
    }
}

fn protocol(raw: i32, location: &str) -> Result<kernel::Protocol, CoreError> {
    let protocol = match AclProtocol::try_from(raw) {
        Ok(AclProtocol::Any) => kernel::Protocol::Any,
        Ok(AclProtocol::Tcp) => kernel::Protocol::Tcp,
        Ok(AclProtocol::Udp) => kernel::Protocol::Udp,
        Ok(AclProtocol::Icmp) => kernel::Protocol::Icmp,
        Ok(AclProtocol::Icmpv6) => kernel::Protocol::IcmPv6,
        _ => return Err(invalid(location, "must be Any, TCP, UDP, ICMP or ICMPv6")),
    };
    Ok(protocol)
}

fn ports(ranges: &[PortRange], location: &str) -> Result<Vec<String>, CoreError> {
    ranges
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            if rule.first == 0 || rule.first > rule.last || rule.last > 65535 {
                return Err(invalid(
                    &format!("{location}[{i}]"),
                    "must be within 1–65535 with first <= last",
                ));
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

/// Rule shapes the Linux native proof did not exercise (topic#118 msg#4013).
/// Each is refused by name until a later proof covers it.
pub const UNPROVEN_DESTINATION_GROUPS: &str = "config.acl.destination_groups";
pub const UNPROVEN_SOURCE_PORTS: &str = "config.acl.source_ports";
pub const UNPROVEN_FORWARD_PROTOCOL: &str = "config.acl.forward_protocol";
pub const UNPROVEN_OUTBOUND_PROTOCOL: &str = "config.acl.outbound_protocol";
pub const UNPROVEN_CHAIN_DEFAULT: &str = "config.acl.chain_default";
/// On macOS and Windows no runner cell can send ICMP into the product over the overlay
/// (topic#120 Q0, run 47066280188), so an in-chain shape that changes ICMP's
/// fate is refused there (msg#4243): a Drop default, or an ICMP, ICMPv6 or
/// Any rule that drops or is rate limited. Disabled chains and rules count:
/// a later edit could enable them.
pub const UNPROVEN_INBOUND_ICMP: &str = "config.acl.inbound_icmp";

/// Whether an in chain can drop ICMP (see [`UNPROVEN_INBOUND_ICMP`]).
pub(crate) fn affects_inbound_icmp(spec: &NetworkSpec) -> bool {
    let Some(policy) = &spec.acl else {
        return false;
    };
    policy
        .chains
        .iter()
        .filter(|chain| AclDirection::try_from(chain.direction) == Ok(AclDirection::In))
        .any(|chain| {
            AclVerdict::try_from(chain.default_action) != Ok(AclVerdict::Allow)
                || chain.rules.iter().any(|rule| {
                    matches!(
                        AclProtocol::try_from(rule.protocol),
                        Ok(AclProtocol::Icmp | AclProtocol::Icmpv6 | AclProtocol::Any)
                    ) && (AclVerdict::try_from(rule.action) != Ok(AclVerdict::Allow)
                        || rule.packets_per_second > 0
                        || rule.burst > 0)
                })
        })
}

fn unproven(feature: &str, location: &str, reason: &str) -> CoreError {
    CoreError::FeatureRejected {
        feature: feature.into(),
        reason: format!("{location} {reason}"),
    }
}

/// Out and forward chains are proven with an Allow default and TCP rules
/// only (forward through a subnet proxy). A Drop default there would also act
/// on UDP and ICMP paths no proof observed (topic#118 msg#4101 M1).
fn require_proven_chain(
    chain: &etd_contract::v1::AclChain,
    direction: kernel::ChainType,
    location: &str,
) -> Result<(), CoreError> {
    if direction != kernel::ChainType::Inbound
        && AclVerdict::try_from(chain.default_action) != Ok(AclVerdict::Allow)
    {
        return Err(unproven(
            UNPROVEN_CHAIN_DEFAULT,
            &format!("{location}.default_action"),
            "must be Allow in an out or forward chain",
        ));
    }
    Ok(())
}

/// Forward and out chains are proven for TCP only (forward through a subnet
/// proxy); group matching for sources only; port matching for destinations
/// only.
fn require_proven_shape(
    rule: &etd_contract::v1::AclRule,
    direction: kernel::ChainType,
    location: &str,
) -> Result<(), CoreError> {
    if !rule.destination_groups.is_empty() {
        return Err(unproven(
            UNPROVEN_DESTINATION_GROUPS,
            &format!("{location}.destination_groups"),
            "is not supported yet",
        ));
    }
    if !rule.source_ports.is_empty() {
        return Err(unproven(
            UNPROVEN_SOURCE_PORTS,
            &format!("{location}.source_ports"),
            "is not supported yet",
        ));
    }
    if direction != kernel::ChainType::Inbound
        && AclProtocol::try_from(rule.protocol) != Ok(AclProtocol::Tcp)
    {
        let (feature, chain) = if direction == kernel::ChainType::Forward {
            (UNPROVEN_FORWARD_PROTOCOL, "forward")
        } else {
            (UNPROVEN_OUTBOUND_PROTOCOL, "out")
        };
        return Err(unproven(
            feature,
            &format!("{location}.protocol"),
            &format!("must be TCP in an {chain} chain"),
        ));
    }
    Ok(())
}

fn groups(refs: &[String], declared: &BTreeSet<&str>, location: &str) -> Result<(), CoreError> {
    if let Some(i) = refs.iter().position(|v| !declared.contains(v.as_str())) {
        return Err(invalid(
            &format!("{location}[{i}]"),
            "references an undeclared group",
        ));
    }
    Ok(())
}

pub(crate) fn runtime_policy(
    policy: &etd_contract::v1::AclPolicy,
) -> Result<kernel::Acl, CoreError> {
    compile(&NetworkSpec {
        acl: Some(policy.clone()),
        ..Default::default()
    })?
    .map(|compiled| compiled.0)
    .ok_or_else(|| invalid("acl", "missing policy"))
}

fn compile_rule(
    rule: &etd_contract::v1::AclRule,
    priority: u32,
    location: &str,
    declared: &BTreeSet<&str>,
) -> Result<kernel::Rule, CoreError> {
    if (rule.packets_per_second == 0) != (rule.burst == 0) {
        return Err(invalid(
            &format!("{location}.burst"),
            "must be positive exactly when packets_per_second is positive",
        ));
    }
    let action = verdict(rule.action, &format!("{location}.action"))?;
    if action == kernel::Action::Drop as i32 && rule.packets_per_second > 0 {
        return Err(invalid(
            &format!("{location}.packets_per_second"),
            "cannot limit a Drop rule",
        ));
    }
    for (field, values) in [
        ("source_cidrs", &rule.source_cidrs),
        ("destination_cidrs", &rule.destination_cidrs),
    ] {
        if let Some(i) = values
            .iter()
            .position(|v| v.parse::<IpAddr>().is_err() && !super::extended::valid_net(v))
        {
            return Err(invalid(
                &format!("{location}.{field}[{i}]"),
                "must be an IP address or network CIDR",
            ));
        }
    }
    groups(
        &rule.source_groups,
        declared,
        &format!("{location}.source_groups"),
    )?;
    groups(
        &rule.destination_groups,
        declared,
        &format!("{location}.destination_groups"),
    )?;
    let transport = protocol(rule.protocol, &format!("{location}.protocol"))?;
    if (!rule.source_ports.is_empty() || !rule.destination_ports.is_empty())
        && !matches!(transport, kernel::Protocol::Tcp | kernel::Protocol::Udp)
    {
        // The kernel skips the port predicate on packets without ports.
        return Err(invalid(
            &format!("{location}.protocol"),
            "must be TCP or UDP when matching ports",
        ));
    }
    Ok(kernel::Rule {
        name: rule.name.clone(),
        description: String::new(),
        priority,
        enabled: rule.enabled,
        protocol: transport as i32,
        action,
        ports: ports(
            &rule.destination_ports,
            &format!("{location}.destination_ports"),
        )?,
        source_ports: ports(&rule.source_ports, &format!("{location}.source_ports"))?,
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
    for (i, declaration) in policy.declares.iter().enumerate() {
        if !valid_name(&declaration.name)
            || declaration.name.trim() != declaration.name
            || !declared_names.insert(declaration.name.as_str())
        {
            return Err(invalid(
                &format!("acl.declares[{i}].name"),
                "must be a nonempty, unique group name without surrounding whitespace",
            ));
        }
        let secret = declaration
            .secret
            .as_deref()
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .ok_or_else(|| {
                invalid(
                    &format!("acl.declares[{i}].secret"),
                    "requires a nonempty value without control characters",
                )
            })?;
        declares.push(kernel::GroupIdentity {
            group_name: declaration.name.clone(),
            group_secret: secret.to_owned(),
        });
    }
    groups(&policy.members, &declared_names, "acl.members")?;
    let mut directions = BTreeMap::new();
    let mut rule_names = BTreeMap::new();
    let mut chains = Vec::new();
    for (i, chain) in policy.chains.iter().enumerate() {
        let location = format!("acl.chains[{i}]");
        let direction = match AclDirection::try_from(chain.direction) {
            Ok(AclDirection::In) => kernel::ChainType::Inbound,
            Ok(AclDirection::Out) => kernel::ChainType::Outbound,
            Ok(AclDirection::Forward) => kernel::ChainType::Forward,
            _ => {
                return Err(invalid(
                    &format!("{location}.direction"),
                    "must be In, Out or Forward",
                ));
            }
        };
        if let Some(prior) = directions.insert(chain.direction, i) {
            return Err(invalid(
                &format!("{location}.direction"),
                &format!("duplicates acl.chains[{prior}].direction"),
            ));
        }
        if chain.description.len() > 1024 {
            return Err(invalid(
                &format!("{location}.description"),
                "exceeds 1024 bytes",
            ));
        }
        if !valid_name(&chain.name) {
            return Err(invalid(
                &format!("{location}.name"),
                "requires a printable name of 1–256 bytes",
            ));
        }
        if chain.enabled
            && direction == kernel::ChainType::Inbound
            && (!spec.tcp_whitelist.is_empty() || !spec.udp_whitelist.is_empty())
        {
            // The kernel appends another inbound chain for these shortcuts.
            return Err(CoreError::InvalidSpec(format!(
                "{location} is an enabled inbound chain. A port whitelist already creates an inbound chain."
            )));
        }
        let default_action = verdict(chain.default_action, &format!("{location}.default_action"))?;
        require_proven_chain(chain, direction, &location)?;
        let mut priorities = BTreeMap::new();
        let mut rules = Vec::new();
        for (j, rule) in chain.rules.iter().enumerate() {
            let location = format!("{location}.rules[{j}]");
            let path = format!("{location}.priority");
            let priority = rule.priority.ok_or_else(|| invalid(&path, "is missing"))?;
            if priority > 65535 {
                return Err(invalid(&path, "exceeds 65535"));
            }
            if let Some(prior) = priorities.insert(priority, j) {
                return Err(invalid(
                    &path,
                    &format!("duplicates rules[{prior}].priority"),
                ));
            }
            if rule.description.len() > 1024 {
                return Err(invalid(
                    &format!("{location}.description"),
                    "exceeds 1024 bytes",
                ));
            }
            if !valid_name(&rule.name) {
                return Err(invalid(
                    &format!("{location}.name"),
                    "requires a printable name of 1–256 bytes",
                ));
            }
            if let Some((ci, ri)) = rule_names.insert(&rule.name, (i, j)) {
                return Err(invalid(
                    &format!("{location}.name"),
                    &format!("duplicates acl.chains[{ci}].rules[{ri}].name"),
                ));
            }
            let compiled = compile_rule(rule, priority, &location, &declared_names)?;
            require_proven_shape(rule, direction, &location)?;
            rules.push(compiled);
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
            priority: Some(65535),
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
            rules: vec![
                rule("first"),
                AclRule {
                    priority: Some(65534),
                    ..rule("second")
                },
            ],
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
        r.destination_ports = vec![PortRange {
            first: 443,
            last: 443,
        }];
        r.source_groups = vec!["g".into()];
        r.packets_per_second = 3;
        r.burst = 7;
        r.stateful = true;
        r.description = "editor note".into();
        let mut disabled = chain();
        disabled.direction = AclDirection::Out as i32;
        disabled.default_action = AclVerdict::Allow as i32;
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
        assert!(first.source_ports.is_empty());
        assert_eq!(first.ports, ["443"]);
        assert_eq!(first.source_ips, ["192.0.2.1/32", "fd00::/64"]);
        assert_eq!(first.destination_ips, ["192.0.2.5"]);
        assert_eq!(first.source_groups, ["g"]);
        assert!(first.destination_groups.is_empty());
        assert_eq!((first.rate_limit, first.burst_limit), (3, 7));
        assert!(first.stateful);
    }

    #[test]
    fn unproven_rule_shapes_are_refused_by_name() {
        let declared = |mut input: NetworkSpec| {
            let policy = input.acl.as_mut().unwrap();
            policy.declares = vec![AclDeclaration {
                name: "g".into(),
                secret: Some("inert".into()),
                secret_set: false,
            }];
            input
        };
        let refused = |input: &NetworkSpec| match Settings::from_spec(input) {
            Err(CoreError::FeatureRejected { feature, reason }) => (feature, reason),
            other => panic!("expected a named refusal, got {:?}", other.err()),
        };
        let mut c = chain();
        c.rules[0].destination_groups = vec!["g".into()];
        let (feature, reason) = refused(&declared(spec(vec![c])));
        assert_eq!(feature, UNPROVEN_DESTINATION_GROUPS);
        assert!(reason.starts_with("acl.chains[0].rules[0].destination_groups"));
        let mut c = chain();
        c.rules[1].source_ports = vec![PortRange {
            first: 100,
            last: 200,
        }];
        assert_eq!(refused(&spec(vec![c])).0, UNPROVEN_SOURCE_PORTS);
        // Disabled rules and chains are refused too: a later runtime edit
        // could enable them without a new launch plan.
        let mut c = chain();
        c.enabled = false;
        c.rules[0].enabled = false;
        c.rules[0].source_ports = vec![PortRange {
            first: 100,
            last: 100,
        }];
        assert_eq!(refused(&spec(vec![c])).0, UNPROVEN_SOURCE_PORTS);
        for protocol in [
            AclProtocol::Any,
            AclProtocol::Udp,
            AclProtocol::Icmp,
            AclProtocol::Icmpv6,
        ] {
            let mut c = chain();
            c.direction = AclDirection::Forward as i32;
            c.default_action = AclVerdict::Allow as i32;
            c.rules[0].protocol = protocol as i32;
            c.rules[0].destination_ports.clear();
            assert_eq!(refused(&spec(vec![c])).0, UNPROVEN_FORWARD_PROTOCOL);
            let mut c = chain();
            c.direction = AclDirection::Out as i32;
            c.default_action = AclVerdict::Allow as i32;
            c.rules[0].protocol = protocol as i32;
            c.rules[0].destination_ports.clear();
            assert_eq!(refused(&spec(vec![c])).0, UNPROVEN_OUTBOUND_PROTOCOL);
        }
        // A Drop default is proven on the in chain only; disabled chains too.
        for direction in [AclDirection::Out, AclDirection::Forward] {
            for enabled in [true, false] {
                let mut c = chain();
                c.direction = direction as i32;
                c.enabled = enabled;
                let (feature, reason) = refused(&spec(vec![c]));
                assert_eq!(feature, UNPROVEN_CHAIN_DEFAULT);
                assert!(reason.starts_with("acl.chains[0].default_action"));
            }
        }
        // The proven shapes: TCP in a forward chain, CIDRs, source groups,
        // destination ports, in, out and forward chains.
        let named = |direction: AclDirection, prefix: &str| {
            let mut c = chain();
            c.direction = direction as i32;
            c.default_action = AclVerdict::Allow as i32;
            c.rules[0].action = AclVerdict::Drop as i32;
            for r in &mut c.rules {
                r.name = format!("{prefix}-{}", r.name);
            }
            c
        };
        let forward = named(AclDirection::Forward, "forward");
        let outbound = named(AclDirection::Out, "out");
        let mut inbound = chain();
        inbound.rules[0].source_cidrs = vec!["192.0.2.42/32".into()];
        inbound.rules[1].source_groups = vec!["g".into()];
        let proven = declared(spec(vec![inbound, outbound, forward]));
        assert!(Settings::from_spec(&proven).is_ok());
        assert!(runtime_policy(proven.acl.as_ref().unwrap()).is_ok());
    }

    #[test]
    fn acl_is_available_only_on_proven_system_releases() {
        use crate::plan::{Platform, classify};
        use etd_core_api::Privilege;
        let mut allowing = chain();
        allowing.default_action = AclVerdict::Allow as i32;
        let input = spec(vec![allowing]);
        for profile in crate::profiles::ALL {
            for privilege in [Privilege::User, Privilege::System] {
                for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
                    let verdicts = classify::configuration_for_privilege(
                        &input,
                        Some(profile),
                        privilege,
                        platform,
                    );
                    let release = *profile == crate::profiles::EASYTIER_2_7_1_0D9C52B
                        && privilege == Privilege::System;
                    let unlocked = release
                        && (platform == Platform::Linux && cfg!(target_arch = "x86_64")
                            || platform == Platform::MacOs && cfg!(target_arch = "aarch64")
                            || platform == Platform::Windows && cfg!(target_arch = "x86_64"));
                    assert_eq!(
                        classify::enforce(&verdicts).is_ok(),
                        unlocked,
                        "{} {privilege:?} {platform:?}",
                        profile.id
                    );
                }
            }
        }
    }

    #[test]
    fn macos_refuses_in_chains_that_can_drop_icmp() {
        use crate::plan::{Platform, classify};
        use etd_core_api::Privilege;
        let allowing = || AclChain {
            default_action: AclVerdict::Allow as i32,
            ..chain()
        };
        let refused = |chain: AclChain| {
            let input = spec(vec![chain]);
            assert!(affects_inbound_icmp(&input));
            let verdicts = classify::configuration_for_privilege(
                &input,
                Some(&crate::profiles::EASYTIER_2_7_1_0D9C52B),
                Privilege::System,
                Platform::MacOs,
            );
            assert!(verdicts.iter().any(|v| v.feature == UNPROVEN_INBOUND_ICMP
                && matches!(v.class, etd_core_api::FeatureClass::Disabled { .. })));
            // The same policy is not refused for that reason on Linux.
            let linux = classify::configuration_for_privilege(
                &input,
                Some(&crate::profiles::EASYTIER_2_7_1_0D9C52B),
                Privilege::System,
                Platform::Linux,
            );
            assert!(linux.iter().all(|v| v.feature != UNPROVEN_INBOUND_ICMP));
        };
        for enabled in [true, false] {
            refused(AclChain { enabled, ..chain() });
        }
        for protocol in [AclProtocol::Icmp, AclProtocol::Icmpv6, AclProtocol::Any] {
            let mut c = allowing();
            c.rules[0].protocol = protocol as i32;
            c.rules[0].destination_ports.clear();
            c.rules[0].action = AclVerdict::Drop as i32;
            refused(c.clone());
            c.rules[0].enabled = false;
            refused(c.clone());
            c.rules[0].enabled = true;
            c.rules[0].action = AclVerdict::Allow as i32;
            c.rules[0].packets_per_second = 2;
            refused(c.clone());
            c.rules[0].packets_per_second = 0;
            c.rules[0].burst = 3;
            refused(c.clone());
            // Unlimited Allow leaves ICMP to the Allow default.
            c.rules[0].burst = 0;
            assert!(!affects_inbound_icmp(&spec(vec![c])));
        }
        // TCP and UDP drops, and out or forward chains, do not touch inbound ICMP.
        let mut c = allowing();
        c.rules[0].action = AclVerdict::Drop as i32;
        c.rules[0].packets_per_second = 2;
        assert!(!affects_inbound_icmp(&spec(vec![c])));
        for direction in [AclDirection::Out, AclDirection::Forward] {
            let c = AclChain {
                direction: direction as i32,
                ..chain()
            };
            assert!(!affects_inbound_icmp(&spec(vec![c])));
        }
    }

    #[test]
    fn port_whitelists_allow_disabled_inbound_and_enabled_outbound_chains() {
        for (direction, enabled) in [(AclDirection::In, false), (AclDirection::Out, true)] {
            let mut chain = chain();
            chain.direction = direction as i32;
            chain.default_action = AclVerdict::Allow as i32;
            chain.enabled = enabled;
            let mut input = spec(vec![chain]);
            input.tcp_whitelist.push("443".to_owned());
            assert!(compile(&input).is_ok());
        }
    }

    #[test]
    fn errors_locate_missing_duplicate_and_invalid_rule_fields() {
        let mut c = chain();
        c.rules[1].priority = None;
        let message = |c: &AclChain| compile(&spec(vec![c.clone()])).err().unwrap().to_string();
        assert!(message(&c).contains("acl.chains[0].rules[1].priority is missing"));
        c.rules[1].priority = c.rules[0].priority;
        assert!(
            message(&c).contains("acl.chains[0].rules[1].priority duplicates rules[0].priority")
        );
        c.rules[1].priority = Some(0);
        c.rules[1].action = AclVerdict::Drop as i32;
        c.rules[1].packets_per_second = 3;
        c.rules[1].burst = 3;
        assert!(
            message(&c)
                .contains("acl.chains[0].rules[1].packets_per_second cannot limit a Drop rule")
        );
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
        assert!(compile(&spec(vec![implicit])).is_err());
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
