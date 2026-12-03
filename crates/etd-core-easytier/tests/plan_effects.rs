//! Predicted side effects per platform, checked against upstream c97f36b:
//! - Windows: `arch/windows.rs` (8 interface rules, 2 program rules),
//!   `common/ifcfg/windows.rs` (Tcpip/Tcpip6/NetBT values),
//!   `dns_server/system_config/windows.rs` (NRPT, recovery key, SearchList);
//! - Linux: TUN, routes, systemd-resolved link;
//! - macOS: utun (name read back), routes.
#[path = "plan_fixtures.rs"]
mod fixtures;

use etd_core_api::LaunchPlan;
use etd_core_easytier::plan::{Platform, effects, plan_for};
use etd_sysfx::{
    EffectIntent, EffectKind, EffectScope, Epoch, ObjectKey, Persistence, SettingValue, Undo,
};
use fixtures::*;
use std::path::PathBuf;

fn of(plan: &LaunchPlan, kind: EffectKind) -> Vec<&EffectIntent> {
    plan.effects.iter().filter(|e| e.kind == kind).collect()
}

fn rule_name(effect: &EffectIntent) -> (&str, Option<&str>) {
    match &effect.key {
        ObjectKey::Rule { name, group } => (name, group.as_deref()),
        other => panic!("not a rule: {other:?}"),
    }
}

fn instance_scope() -> EffectScope {
    EffectScope::Instance {
        instance: instance(),
        epoch: Epoch(EPOCH),
    }
}

fn kinds(plan: &LaunchPlan) -> Vec<EffectKind> {
    let mut kinds: Vec<_> = plan.effects.iter().map(|e| e.kind).collect();
    kinds.sort();
    kinds
}

#[test]
fn windows_interface_rules_verbatim() {
    let name = interface_name();
    let plan = plan_for(&ctx(basic()), Platform::Windows).unwrap();
    let rules = of(&plan, EffectKind::WinFirewallRule);
    let names: Vec<_> = rules.iter().map(|e| rule_name(e)).collect();
    let expected: Vec<String> = [
        "TCP Protocol (Inbound)",
        "TCP Protocol (Outbound)",
        "UDP Protocol (Inbound)",
        "UDP Protocol (Outbound)",
        "ICMP Protocol (Inbound)",
        "ICMP Protocol (Outbound)",
        "ALL Protocol (Inbound)",
        "ALL Protocol (Outbound)",
    ]
    .iter()
    .map(|suffix| format!("EasyTier {name} - {suffix}"))
    .collect();
    assert_eq!(
        names,
        expected
            .iter()
            .map(|n| (n.as_str(), Some("EasyTier")))
            .collect::<Vec<_>>()
    );
    for rule in rules {
        assert_eq!(rule.scope, instance_scope());
        assert_eq!(rule.undo, Undo::EnsureAbsent);
        assert_eq!(rule.persistence, Persistence::Persistent);
    }
}

#[test]
fn windows_program_rules_are_scoped_to_the_kernel_binary() {
    let mut ctx = ctx(basic());
    // Upstream names them after `current_exe()` with `\\?\` removed.
    ctx.inputs.core.binary = PathBuf::from(
        r"\\?\C:\Program Files\EasyTier Desktop\cores\2.7.1-c97f36b\easytier-core.exe",
    );
    let plan = plan_for(&ctx, Platform::Windows).unwrap();
    let rules = of(&plan, EffectKind::WinProgramFirewallRule);
    let names: Vec<_> = rules.iter().map(|e| rule_name(e)).collect();
    assert_eq!(
        names,
        vec![
            (
                r"EasyTier C:\Program Files\EasyTier Desktop\cores\2.7.1-c97f36b\easytier-core.exe (Inbound)",
                Some("EasyTier")
            ),
            (
                r"EasyTier C:\Program Files\EasyTier Desktop\cores\2.7.1-c97f36b\easytier-core.exe (Outbound)",
                Some("EasyTier")
            ),
        ]
    );
    for rule in rules {
        assert_eq!(
            rule.scope,
            EffectScope::CoreBinary {
                sha256: "ab".repeat(32)
            }
        );
        assert_eq!(rule.persistence, Persistence::Persistent);
    }
}

#[test]
fn windows_registry_values() {
    let guid = effects::adapter_guid(&interface_name());
    let plan = plan_for(&ctx(basic()), Platform::Windows).unwrap();
    let values: Vec<_> = of(&plan, EffectKind::WinRegistryValue)
        .into_iter()
        .map(|e| match (&e.key, &e.undo) {
            (ObjectKey::Registry { key, value }, Undo::RestoreIfOurs { ours, original }) => {
                assert_eq!(original, &SettingValue::Absent);
                assert_eq!(e.persistence, Persistence::Persistent);
                assert_eq!(e.scope, instance_scope());
                (key.clone(), value.clone().unwrap(), ours.clone())
            }
            other => panic!("unexpected registry record {other:?}"),
        })
        .collect();
    let tcpip =
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
    let tcpip6 =
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{guid}");
    let netbt =
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{guid}");
    let mut expected = Vec::new();
    for key in [&tcpip, &tcpip6] {
        expected.push((
            key.clone(),
            "RegistrationEnabled".into(),
            SettingValue::U32(0),
        ));
        expected.push((
            key.clone(),
            "DisableDynamicUpdate".into(),
            SettingValue::U32(1),
        ));
        expected.push((
            key.clone(),
            "MaxNumberOfAddressesToRegister".into(),
            SettingValue::U32(0),
        ));
    }
    expected.push((netbt, "NetbiosOptions".into(), SettingValue::U32(2)));
    assert_eq!(values, expected);
}

#[test]
fn windows_manual_routes_keep_same_owned_route_record_through_clear() {
    use etd_contract::v1::StringList;
    let mut launch = ctx(basic());
    launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
    launch.inputs.core.proto_revision = "0d9c52b1".into();
    let baseline = plan_for(&launch, Platform::Windows).unwrap();
    for routes in [
        Some(vec!["203.0.113.0/24".into()]),
        None,
        Some(vec![]),
        None,
    ] {
        launch.inputs.spec.manual_routes = routes.map(|values| StringList { values });
        let plan = plan_for(&launch, Platform::Windows).unwrap();
        assert_eq!(plan.effects, baseline.effects);
        let records = of(&plan, EffectKind::Route);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].scope, instance_scope());
        assert_eq!(
            records[0].key,
            ObjectKey::RoutesVia {
                interface: Some(interface_name())
            }
        );
        assert_eq!(records[0].undo, Undo::EnsureAbsent);
        assert_eq!(records[0].persistence, Persistence::WithProcess);
    }
}

#[test]
fn windows_full_set() {
    let name = interface_name();
    let plan = plan_for(&ctx(basic()), Platform::Windows).unwrap();
    let mut expected = vec![
        EffectKind::Driver,
        EffectKind::Driver,
        EffectKind::WinTunAdapter,
    ];
    expected.push(EffectKind::Route);
    expected.extend([EffectKind::WinProgramFirewallRule; 2]);
    expected.extend([EffectKind::WinFirewallRule; 8]);
    expected.extend([EffectKind::WinRegistryValue; 7]);
    expected.push(EffectKind::WinNetworkProfile);
    expected.push(EffectKind::UpnpMapping);
    expected.sort();
    assert_eq!(kinds(&plan), expected);

    let drivers: Vec<_> = of(&plan, EffectKind::Driver)
        .into_iter()
        .map(|e| {
            assert_eq!(e.scope, EffectScope::Product);
            e.key.clone()
        })
        .collect();
    assert!(drivers.contains(&ObjectKey::Service {
        name: "wintun".into()
    }));
    assert!(drivers.contains(&ObjectKey::Service {
        name: "WinDivert".into()
    }));
    assert_eq!(
        of(&plan, EffectKind::Route)[0].key,
        ObjectKey::RoutesVia {
            interface: Some(name)
        }
    );
    // The adapter is probed like a persistent object until spike S2 says
    // it vanishes with the process.
    assert_eq!(
        of(&plan, EffectKind::WinTunAdapter)[0].persistence,
        Persistence::Persistent
    );
}

#[test]
fn windows_nrpt_predicts_the_primary_and_configured_zone_names() {
    use etd_contract::v1::{DnsSpec, DnsZone};
    use etd_core_easytier::plan::spec::windows_nrpt_names;
    assert_eq!(windows_nrpt_names(None).unwrap(), ["et.net"]);
    let mut spec = DnsSpec {
        domain: Some("Primary.Test.".into()),
        zones: ["Zone.Test.", "primary.test"]
            .map(|origin| DnsZone {
                origin: origin.into(),
                ..Default::default()
            })
            .to_vec(),
    };
    assert_eq!(
        windows_nrpt_names(Some(&spec)).unwrap(),
        ["primary.test", "zone.test"]
    );
    spec.zones[0].origin = ".".into();
    assert!(windows_nrpt_names(Some(&spec)).is_err());
}

#[test]
fn windows_magic_dns_is_one_recovery_record() {
    let plan = plan_for(&ctx(magic_dns()), Platform::Windows).unwrap();
    let recovery = of(&plan, EffectKind::WinMagicDnsRecovery);
    assert_eq!(recovery.len(), 1);
    assert_eq!(
        recovery[0].key,
        ObjectKey::Registry {
            key: r"HKLM\SOFTWARE\EasyTier\MagicDNS".into(),
            value: None,
        }
    );
    assert_eq!(recovery[0].undo, Undo::ReplayUpstreamRecovery);
    assert_eq!(recovery[0].persistence, Persistence::Persistent);
    assert_eq!(recovery[0].scope, instance_scope());
    // No fixed NRPT pair or SearchList guesses: upstream's record lists
    // every rule (run-time zones included) and the saved search lists.
    assert!(of(&plan, EffectKind::WinNrptRule).is_empty());
    assert_eq!(of(&plan, EffectKind::WinRegistryValue).len(), 7);
    assert_eq!(plan.exclusive, vec!["windows.magic_dns".to_owned()]);
    assert_eq!(kinds(&plan).len(), 23 + 1);
}

#[test]
fn windows_network_profile_is_located_by_name() {
    let plan = plan_for(&ctx(basic()), Platform::Windows).unwrap();
    let profile = of(&plan, EffectKind::WinNetworkProfile);
    assert_eq!(profile.len(), 1);
    assert_eq!(
        profile[0].key,
        ObjectKey::NetworkProfile {
            profile_name: interface_name()
        }
    );
    assert_eq!(profile[0].undo, Undo::EnsureAbsent);
    assert_eq!(profile[0].persistence, Persistence::Persistent);
    assert_eq!(profile[0].scope, instance_scope());
}

#[test]
fn windows_without_tun() {
    let plan = plan_for(&ctx(no_tun()), Platform::Windows).unwrap();
    assert_eq!(
        kinds(&plan),
        vec![EffectKind::UpnpMapping, EffectKind::Driver].tap_sort()
    );
}

#[test]
fn linux_set() {
    let name = interface_name();
    let plan = plan_for(&ctx(basic()), Platform::Linux).unwrap();
    assert_eq!(
        kinds(&plan),
        vec![
            EffectKind::LinuxTun,
            EffectKind::Route,
            EffectKind::UpnpMapping
        ]
        .tap_sort()
    );
    for effect in &plan.effects {
        if effect.kind != EffectKind::UpnpMapping {
            assert_eq!(effect.persistence, Persistence::WithProcess);
        }
    }
    let dns = plan_for(&ctx(magic_dns()), Platform::Linux).unwrap();
    let link = of(&dns, EffectKind::LinuxResolvedLink);
    assert_eq!(link.len(), 1);
    assert_eq!(link[0].key, ObjectKey::ResolvedLink { interface: name });
    assert!(dns.exclusive.is_empty());
    let tunless = plan_for(&ctx(no_tun()), Platform::Linux).unwrap();
    assert_eq!(kinds(&tunless), vec![EffectKind::UpnpMapping]);
}

#[test]
fn macos_set() {
    let plan = plan_for(&ctx(basic()), Platform::MacOs).unwrap();
    assert_eq!(
        kinds(&plan),
        vec![
            EffectKind::MacUtun,
            EffectKind::Route,
            EffectKind::UpnpMapping
        ]
        .tap_sort()
    );
    assert_eq!(
        of(&plan, EffectKind::Route)[0].key,
        ObjectKey::RoutesVia { interface: None }
    );
}

#[test]
fn macos_magic_dns_records_each_predicted_resolver_file() {
    use etd_contract::v1::{DnsSpec, DnsZone};
    let files = |spec| -> Vec<(PathBuf, Undo, Persistence)> {
        let plan = plan_for(&ctx(spec), Platform::MacOs).unwrap();
        of(&plan, EffectKind::MacResolverFile)
            .into_iter()
            .map(|e| {
                let ObjectKey::Path { path } = &e.key else {
                    panic!("{:?}", e.key)
                };
                (path.clone(), e.undo.clone(), e.persistence)
            })
            .collect()
    };
    let expect = |names: &[&str]| -> Vec<(PathBuf, Undo, Persistence)> {
        names
            .iter()
            .map(|n| {
                (
                    PathBuf::from(format!("/etc/resolver/{n}")),
                    Undo::ReplayUpstreamRecovery,
                    Persistence::Persistent,
                )
            })
            .collect()
    };
    // The default magic domain and the search file.
    assert_eq!(files(magic_dns()), expect(&["et.net", "search.easytier"]));
    // dns.domain replaces the default; zone origins add theirs, lowercased.
    let mut spec = magic_dns();
    spec.dns = Some(DnsSpec {
        domain: Some("Mesh.Example".into()),
        zones: vec![
            DnsZone {
                origin: "Team.Test.".into(),
                ..Default::default()
            },
            DnsZone {
                origin: "mesh.example".into(),
                ..Default::default()
            },
        ],
    });
    // config.dns needs the release profile on the proven target; the
    // predicted names come from the same settings either way.
    let settings = etd_core_easytier::plan::spec::Settings::from_spec(&spec).unwrap();
    assert_eq!(
        settings.resolver_names().unwrap(),
        ["mesh.example", "search.easytier", "team.test"]
    );
    // Without Magic DNS or without a TUN: none.
    assert!(files(basic()).is_empty());
    let mut tunless = magic_dns();
    tunless.no_tun = true;
    assert!(files(tunless).is_empty());
}

#[test]
fn macos_refuses_names_the_kernel_cannot_write_before_planning() {
    use etd_contract::v1::{DnsSpec, DnsZone};
    use etd_core_api::CoreError;
    // astra msg#4397: a wildcard label or the reserved search.easytier
    // would leave a record the reclaimer can never settle.
    let with = |domain: Option<&str>, origins: &[&str]| {
        let mut spec = magic_dns();
        spec.dns = Some(DnsSpec {
            domain: domain.map(Into::into),
            zones: origins
                .iter()
                .map(|origin| DnsZone {
                    origin: (*origin).into(),
                    ..Default::default()
                })
                .collect(),
        });
        spec
    };
    let release = |spec| {
        let mut launch = ctx(spec);
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        launch
    };
    for (spec, field) in [
        (with(Some("*.mesh.example"), &[]), "dns.domain"),
        (with(Some("search.easytier"), &[]), "dns.domain"),
        (
            with(None, &["ok.test", "*.wild.test"]),
            "dns.zones[1].origin",
        ),
        (with(None, &["Search.Easytier."]), "dns.zones[0].origin"),
    ] {
        let settings = etd_core_easytier::plan::spec::Settings::from_spec(&spec).unwrap();
        let Err(CoreError::InvalidSpec(message)) = settings.resolver_names() else {
            panic!("{field}");
        };
        assert_eq!(
            message,
            format!("{field}: not usable as a macOS resolver file name")
        );
        // Through the planner where the DNS row is proven (macOS arm64).
        if cfg!(target_arch = "aarch64") {
            assert!(matches!(
                plan_for(&release(spec), Platform::MacOs),
                Err(CoreError::InvalidSpec(m)) if m == message
            ));
        }
    }
    // A normal configuration keeps the same paths.
    let settings = etd_core_easytier::plan::spec::Settings::from_spec(&with(
        Some("mesh.example"),
        &["a-b_c.test"],
    ))
    .unwrap();
    assert_eq!(
        settings.resolver_names().unwrap(),
        ["a-b_c.test", "mesh.example", "search.easytier"]
    );
}

#[test]
fn upnp_mapping_is_recorded_everywhere() {
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        for plan in [
            plan_for(&ctx(basic()), platform).unwrap(),
            plan_for(&user_ctx(no_tun()), platform).unwrap(),
        ] {
            let upnp = of(&plan, EffectKind::UpnpMapping);
            assert_eq!(upnp.len(), 1);
            assert_eq!(
                upnp[0].key,
                ObjectKey::PortMapping {
                    protocol: "udp".into(),
                    internal_port: 0,
                    external_port: None,
                    description: "EasyTier udp hole punch".into(),
                }
            );
            assert_eq!(upnp[0].persistence, Persistence::Lease { seconds: 300 });
        }
    }
}

#[test]
fn user_host_records_only_the_router_mapping() {
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        let plan = plan_for(&user_ctx(no_tun()), platform).unwrap();
        assert_eq!(kinds(&plan), vec![EffectKind::UpnpMapping]);
    }
}

#[test]
fn driver_never_plans_host_records_and_scopes_its_own() {
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        for spec in [basic(), dhcp(), full(), magic_dns()] {
            let Ok(plan) = plan_for(&ctx(spec), platform) else {
                continue;
            };
            for effect in &plan.effects {
                assert!(!matches!(
                    effect.kind,
                    EffectKind::Process
                        | EffectKind::RuntimeDir
                        | EffectKind::WinFenceFilter
                        | EffectKind::LinuxFenceRule
                        | EffectKind::MacFenceRule
                        | EffectKind::ServiceRegistration
                ));
                match &effect.scope {
                    EffectScope::Instance { instance: i, epoch } => {
                        assert_eq!(i, &instance());
                        assert_eq!(*epoch, Epoch(EPOCH));
                    }
                    EffectScope::Product => assert_eq!(effect.kind, EffectKind::Driver),
                    EffectScope::CoreBinary { .. } => {
                        assert_eq!(effect.kind, EffectKind::WinProgramFirewallRule)
                    }
                    other => panic!("unexpected scope {other:?}"),
                }
            }
        }
    }
}

trait TapSort {
    fn tap_sort(self) -> Self;
}

impl TapSort for Vec<EffectKind> {
    fn tap_sort(mut self) -> Self {
        self.sort();
        self
    }
}

/// topic#128: with `disable_upnp` the kernel never asks the router, so no
/// mapping is recorded, privileged or not.
#[test]
fn disable_upnp_records_no_router_mapping() {
    use etd_core_easytier::plan::spec::Settings;
    let mut spec = no_tun();
    spec.flags.get_or_insert_default().disable_upnp = true;
    let settings = Settings::from_spec(&spec).unwrap();
    assert!(!settings.requests_router_mapping());
    let ctx = ctx(spec.clone());
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        let plan = effects::predict(&ctx, &settings, platform);
        assert!(
            plan.iter().all(|e| e.kind != EffectKind::UpnpMapping),
            "{platform:?}"
        );
    }
    assert!(effects::predict_unprivileged(&user_ctx(spec.clone()), &settings).is_empty());
    spec.flags.get_or_insert_default().disable_upnp = false;
    let settings = Settings::from_spec(&spec).unwrap();
    let kinds: Vec<_> = effects::predict_unprivileged(&user_ctx(spec), &settings)
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, vec![EffectKind::UpnpMapping]);
}
