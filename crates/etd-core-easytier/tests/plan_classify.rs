//! Feature classification and refusals: macOS Magic DNS refused, Linux
//! public IPv6 provider unmodelled, Windows Magic DNS single writer, a
//! kernel without a profile refused on a privileged host, guards per host.
#[path = "plan_fixtures.rs"]
mod fixtures;

use etd_contract::v1::network_spec::Ipv4;
use etd_core_api::{CoreError, FeatureClass, ManagementGuard, Privilege};
use etd_core_easytier::plan::{Platform, plan_for};
use fixtures::*;

#[test]
fn extended_rows_require_an_exact_verified_profile() {
    use etd_contract::{capability, v1::StringList};
    let mut spec = no_tun();
    spec.stun_servers = Some(StringList::default());
    let mut unknown = user_ctx(spec);
    unknown.inputs.core.profile = None;
    unknown.inputs.guard = ManagementGuard::LifecycleOnly;
    assert!(
        matches!(plan_for(&unknown, Platform::Windows), Err(CoreError::FeatureRejected { feature, .. }) if feature == capability::CONFIG_STUN_SERVERS)
    );

    let mut spec = basic();
    spec.ipv6_cidr = Some("fd00::1/64".into());
    assert!(
        matches!(plan_for(&ctx(spec), Platform::Linux), Err(CoreError::FeatureRejected { feature, .. }) if feature == capability::CONFIG_IPV6_CIDR)
    );
    let mut spec = basic();
    spec.manual_routes = Some(StringList::default());
    assert!(
        matches!(plan_for(&ctx(spec), Platform::Linux), Err(CoreError::FeatureRejected { feature, .. }) if feature == capability::CONFIG_MANUAL_ROUTES)
    );
}

#[test]
fn static_ipv6_plans_only_for_system_release() {
    use etd_contract::capability;
    let mut spec = basic();
    spec.ipv6_cidr = Some("2001:db8:6:f::41/64".into());
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        let mut launch = ctx(spec.clone());
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        let plan = plan_for(&launch, platform).expect("verified System release");
        assert_eq!(
            class_of(&plan, capability::CONFIG_IPV6_CIDR),
            FeatureClass::Supported
        );
        launch.inputs.privilege = Privilege::User;
        launch.inputs.guard = ManagementGuard::Unguarded;
        assert!(
            matches!(plan_for(&launch, platform), Err(CoreError::FeatureRejected { feature, .. }) if feature == capability::CONFIG_IPV6_CIDR)
        );
        assert!(
            matches!(plan_for(&ctx(spec.clone()), platform), Err(CoreError::FeatureRejected { feature, .. }) if feature == capability::CONFIG_IPV6_CIDR)
        );
    }
}

#[test]
fn manual_routes_plan_only_for_exact_system_release() {
    use etd_contract::{capability, v1::StringList};
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        for values in [vec!["203.0.113.0/24".into()], vec![]] {
            let mut spec = basic();
            spec.manual_routes = Some(StringList { values });
            assert!(matches!(
                plan_for(&ctx(spec.clone()), platform),
                Err(CoreError::FeatureRejected { feature, .. })
                    if feature == capability::CONFIG_MANUAL_ROUTES
            ));
            let mut launch = ctx(spec);
            launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
            launch.inputs.core.proto_revision = "0d9c52b1".into();
            let plan = plan_for(&launch, platform).expect("verified System release");
            assert_eq!(
                class_of(&plan, capability::CONFIG_MANUAL_ROUTES),
                FeatureClass::Supported
            );

            launch.inputs.spec.no_tun = true;
            assert!(matches!(
                plan_for(&launch, platform),
                Err(CoreError::InvalidSpec(_))
            ));
            launch.inputs.spec.no_tun = false;

            launch.inputs.privilege = Privilege::User;
            launch.inputs.guard = ManagementGuard::Unguarded;
            assert!(matches!(
                plan_for(&launch, platform),
                Err(CoreError::FeatureRejected { feature, .. })
                    if feature == capability::CONFIG_MANUAL_ROUTES
            ));
            launch.inputs.core.profile = None;
            launch.inputs.core.proto_revision = "0123456".into();
            launch.inputs.guard = ManagementGuard::LifecycleOnly;
            assert!(matches!(
                plan_for(&launch, platform),
                Err(CoreError::FeatureRejected { feature, .. })
                    if feature == capability::CONFIG_MANUAL_ROUTES
            ));
        }
    }
}

/// Only platforms with native evidence can plan key-bearing rows.
#[test]
fn key_rows_plan_only_for_proven_system_releases() {
    use etd_contract::{
        NetworkSpec, capability,
        v1::{
            CredentialJoin, ManagedCredential, ManagedCredentials, OwnKeys, SecureMode,
            secure_mode::KeySource,
        },
    };
    // Inert, well-formed X25519 material (32 bytes, base64); not a secret.
    let key = || "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=".to_owned();
    let mut own = basic();
    own.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::OwnKeys(OwnKeys {
            private_key: Some(key()),
            ..Default::default()
        })),
    });
    let mut credential = basic();
    credential.network_secret = Some(String::new());
    credential.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::Credential(CredentialJoin {
            secret: Some(key()),
            secret_set: false,
        })),
    });
    let mut managed = own.clone();
    managed.managed_credentials = Some(ManagedCredentials {
        values: vec![ManagedCredential {
            credential_id: "classify-test".into(),
            credential_secret: Some(key()),
            expiry_unix: 4_102_444_800,
            ..Default::default()
        }],
    });
    let rows: &[(&NetworkSpec, &[&str])] = &[
        (&own, &[capability::CONFIG_SECURE_MODE]),
        (
            &credential,
            &[
                capability::CONFIG_SECURE_MODE,
                capability::CONFIG_CREDENTIAL,
            ],
        ),
        (
            &managed,
            &[
                capability::CONFIG_SECURE_MODE,
                capability::CONFIG_MANAGED_CREDENTIALS,
            ],
        ),
    ];
    for (spec, features) in rows {
        let rejected = |result: Result<etd_core_api::LaunchPlan, CoreError>| {
            matches!(result, Err(CoreError::FeatureRejected { feature, .. })
                if features.contains(&feature.as_str()))
        };
        for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
            // First profile: never.
            assert!(rejected(plan_for(&ctx((*spec).clone()), platform)));
            let mut launch = ctx((*spec).clone());
            launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
            launch.inputs.core.proto_revision = "0d9c52b1".into();
            if platform == Platform::Linux
                || (platform == Platform::MacOs && cfg!(target_arch = "aarch64"))
                || (platform == Platform::Windows && cfg!(target_arch = "x86_64"))
            {
                let plan = plan_for(&launch, platform).expect("verified System release");
                for feature in *features {
                    assert_eq!(class_of(&plan, feature), FeatureClass::Supported);
                }
            } else {
                assert!(rejected(plan_for(&launch, platform)), "{platform:?}");
            }
            // A user host, or an unknown kernel: never.
            launch.inputs.privilege = Privilege::User;
            launch.inputs.guard = ManagementGuard::Unguarded;
            assert!(rejected(plan_for(&launch, platform)));
            launch.inputs.privilege = Privilege::System;
            launch.inputs.core.profile = None;
            launch.inputs.core.proto_revision = "0123456".into();
            launch.inputs.guard = ManagementGuard::LifecycleOnly;
            assert!(rejected(plan_for(&launch, platform)));
        }
    }
}

fn class_of(plan: &etd_core_api::LaunchPlan, feature: &str) -> FeatureClass {
    plan.features
        .iter()
        .find(|v| v.feature == feature)
        .unwrap_or_else(|| panic!("no verdict for {feature}"))
        .class
        .clone()
}

#[test]
fn macos_magic_dns_is_single_writer() {
    // The host gates the binary and pre-checks the resolver files
    // (topic#120 msg#4346).
    let plan = plan_for(&ctx(magic_dns()), Platform::MacOs).unwrap();
    assert_eq!(
        class_of(&plan, "magic_dns"),
        FeatureClass::SingleWriter {
            resource: "macos.magic_dns".into()
        }
    );
    assert_eq!(plan.exclusive, vec!["macos.magic_dns".to_owned()]);
    // Without a TUN nothing is written.
    let mut tunless = magic_dns();
    tunless.no_tun = true;
    let plan = plan_for(&ctx(tunless), Platform::MacOs).unwrap();
    assert!(plan.exclusive.is_empty());
}

#[test]
fn linux_public_ipv6_is_unmodelled_on_a_privileged_host() {
    match plan_for(&ctx(public_ipv6()), Platform::Linux) {
        Err(CoreError::UnmodelledEffects { features }) => {
            assert_eq!(features, vec!["public_ipv6_provider".to_owned()])
        }
        other => panic!("expected UnmodelledEffects, got {other:?}"),
    }
}

#[test]
fn windows_magic_dns_is_single_writer() {
    let plan = plan_for(&ctx(magic_dns()), Platform::Windows).unwrap();
    assert_eq!(
        class_of(&plan, "magic_dns"),
        FeatureClass::SingleWriter {
            resource: "windows.magic_dns".into()
        }
    );
    assert_eq!(plan.exclusive, vec!["windows.magic_dns".to_owned()]);
    // Without Magic DNS nothing is claimed.
    assert!(
        plan_for(&ctx(basic()), Platform::Windows)
            .unwrap()
            .exclusive
            .is_empty()
    );
}

#[test]
fn linux_magic_dns_is_supported_per_link() {
    let plan = plan_for(&ctx(magic_dns()), Platform::Linux).unwrap();
    assert_eq!(class_of(&plan, "magic_dns"), FeatureClass::Supported);
}

#[test]
fn public_ipv6_elsewhere_changes_nothing() {
    for platform in [Platform::Windows, Platform::MacOs] {
        let plan = plan_for(&ctx(public_ipv6()), platform).unwrap();
        assert_eq!(
            class_of(&plan, "public_ipv6_provider"),
            FeatureClass::Supported
        );
    }
}

#[test]
fn kernel_without_profile_is_refused_on_a_privileged_host() {
    let ctx = ctx_with(basic(), Privilege::System, ManagementGuard::Fence, None);
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        assert!(matches!(
            plan_for(&ctx, platform),
            Err(CoreError::NoProfile { version }) if version == "2.7.1"
        ));
    }
    // A profile id this adapter does not ship, or one paired with another
    // kernel, is no profile either.
    for profile in ["9.9.9-0000000", "2.7.1-c97f36b"] {
        let mut ctx = ctx_with(
            basic(),
            Privilege::System,
            ManagementGuard::Fence,
            Some(profile),
        );
        ctx.inputs.core.proto_revision = "0123456".into();
        assert!(matches!(
            plan_for(&ctx, Platform::Windows),
            Err(CoreError::NoProfile { .. })
        ));
    }
}

#[test]
fn user_host_runs_unknown_kernels_lifecycle_only() {
    let ctx = ctx_with(
        no_tun(),
        Privilege::User,
        ManagementGuard::LifecycleOnly,
        None,
    );
    let plan = plan_for(&ctx, Platform::Linux).unwrap();
    assert_eq!(plan.management, ManagementGuard::LifecycleOnly);
    let ctx = ctx_with(no_tun(), Privilege::User, ManagementGuard::Unguarded, None);
    assert!(matches!(
        plan_for(&ctx, Platform::Linux),
        Err(CoreError::GuardUnavailable(ManagementGuard::Unguarded))
    ));
}

#[test]
fn guards_per_host() {
    let cases = [
        (Privilege::System, ManagementGuard::Fence, true),
        // Deny-all is not verified for 2.7.1 yet.
        (Privilege::System, ManagementGuard::DenyAll, false),
        (Privilege::System, ManagementGuard::Unguarded, false),
        (Privilege::System, ManagementGuard::LifecycleOnly, false),
        (Privilege::User, ManagementGuard::Unguarded, true),
        (Privilege::User, ManagementGuard::LifecycleOnly, true),
        (Privilege::User, ManagementGuard::Fence, false),
        (Privilege::User, ManagementGuard::DenyAll, false),
    ];
    for (privilege, guard, ok) in cases {
        let spec = if privilege == Privilege::System {
            basic()
        } else {
            no_tun()
        };
        let ctx = ctx_with(spec, privilege, guard, Some("2.7.1-c97f36b"));
        let result = plan_for(&ctx, Platform::Windows);
        if ok {
            assert_eq!(result.unwrap().management, guard);
        } else {
            assert_eq!(
                result.unwrap_err(),
                CoreError::GuardUnavailable(guard),
                "{privilege:?} {guard:?}"
            );
        }
    }
}

#[test]
fn deny_all_whitelist_admits_no_client() {
    // Planned through the command builder directly: the profile has not
    // verified deny-all, so plan_for refuses it.
    let cmd = etd_core_easytier::plan::command::command(
        &binary(),
        &runtime_dir(),
        "127.0.0.1:15999".parse().unwrap(),
        ManagementGuard::DenyAll,
        false,
    );
    let args: Vec<_> = cmd.args.iter().map(|a| a.to_string_lossy()).collect();
    let i = args
        .iter()
        .position(|a| a == "--rpc-portal-whitelist")
        .unwrap();
    assert_eq!(args[i + 1], "255.255.255.255/32");
}

#[test]
fn user_host_cannot_run_a_tun() {
    match plan_for(&user_ctx(basic()), Platform::Windows) {
        Err(CoreError::FeatureRejected { feature, .. }) => assert_eq!(feature, "no_tun"),
        other => panic!("expected FeatureRejected, got {other:?}"),
    }
    // Features that need rights are harmless there.
    let mut spec = no_tun();
    spec.magic_dns = true;
    spec.public_ipv6_provider = true;
    let plan = plan_for(&user_ctx(spec), Platform::Linux).unwrap();
    assert_eq!(class_of(&plan, "magic_dns"), FeatureClass::Supported);
    assert_eq!(
        class_of(&plan, "public_ipv6_provider"),
        FeatureClass::Supported
    );
}

#[test]
fn every_configured_feature_has_a_verdict() {
    let plan = plan_for(&ctx(full()), Platform::Linux).unwrap();
    for feature in [
        "no_tun",
        "peers",
        "listeners",
        "proxy_cidrs",
        "exit_nodes",
        "enable_exit_node",
        "socks5_port",
        "port_forwards",
    ] {
        assert_eq!(
            class_of(&plan, feature),
            FeatureClass::Supported,
            "{feature}"
        );
    }
}

#[test]
fn invalid_specs() {
    let mut cases = Vec::new();
    let mut spec = basic();
    spec.ipv4 = None;
    cases.push(("tun without address", spec));
    let mut spec = basic();
    spec.ipv4 = Some(Ipv4::Ipv4Cidr("10.0.0.1".into()));
    cases.push(("address without length", spec));
    let mut spec = basic();
    spec.proxy_cidrs = vec!["192.168.1.1/24".into()];
    cases.push(("proxy cidr with host bits", spec));
    let mut spec = basic();
    spec.peers = vec!["public.example.org:11010".into()];
    cases.push(("peer without scheme", spec));
    let mut spec = basic();
    spec.peers = vec!["ftp://example.org:21".into()];
    cases.push(("peer with unknown scheme", spec));
    let mut spec = basic();
    spec.listeners = vec!["tcp://example.org:11010".into()];
    cases.push(("listener on a name", spec));
    let mut spec = basic();
    spec.listeners = vec!["tcp://0.0.0.0:11010".into()];
    spec.no_listener = true;
    cases.push(("listeners with no_listener", spec));
    let mut spec = basic();
    spec.network_name = " ".into();
    cases.push(("empty network name", spec));
    let mut spec = basic();
    spec.socks5_port = 70000;
    cases.push(("socks5 port", spec));
    let mut spec = basic();
    spec.flags = Some(etd_contract::v1::NetworkFlags {
        compression: "brotli".into(),
        ..Default::default()
    });
    cases.push(("compression", spec));
    let mut spec = basic();
    spec.exit_nodes = vec!["exit".into()];
    cases.push(("exit node", spec));
    for (name, spec) in cases {
        assert!(
            matches!(
                plan_for(&ctx(spec), Platform::Linux),
                Err(CoreError::InvalidSpec(_))
            ),
            "{name}"
        );
    }
    // Host-chosen inputs are checked too.
    let mut bad = ctx(basic());
    bad.inputs.management = "0.0.0.0:15999".parse().unwrap();
    assert!(matches!(
        plan_for(&bad, Platform::Linux),
        Err(CoreError::InvalidSpec(_))
    ));
    let mut bad = ctx(basic());
    bad.inputs.management = "127.0.0.1:0".parse().unwrap();
    assert!(matches!(
        plan_for(&bad, Platform::Linux),
        Err(CoreError::InvalidSpec(_))
    ));
    let mut bad = ctx(basic());
    bad.inputs.runtime_dir = "run/x/7".into();
    assert!(matches!(
        plan_for(&bad, Platform::Linux),
        Err(CoreError::InvalidSpec(_))
    ));
}

#[test]
fn macos_and_windows_name_each_icmp_dropping_in_chain_exactly() {
    use etd_contract::v1::{AclChain, AclDirection, AclPolicy, AclProtocol, AclRule, AclVerdict};
    let release = |spec| {
        let mut launch = ctx(spec);
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        launch
    };
    let rule = |protocol: AclProtocol, action: AclVerdict, pps: u32, burst: u32| AclRule {
        name: "r".into(),
        priority: Some(100),
        enabled: true,
        protocol: protocol as i32,
        action: action as i32,
        packets_per_second: pps,
        burst,
        ..Default::default()
    };
    let chain = |default: AclVerdict, enabled: bool, rules: Vec<AclRule>| AclChain {
        name: "in".into(),
        direction: AclDirection::In as i32,
        default_action: default as i32,
        enabled,
        rules,
        ..Default::default()
    };
    let with = |chain: AclChain| {
        let mut spec = basic();
        spec.acl = Some(AclPolicy {
            chains: vec![chain],
            ..Default::default()
        });
        spec
    };
    let allow = AclVerdict::Allow;
    let drop = AclVerdict::Drop;
    let shapes = [
        (
            "icmp-drop",
            chain(allow, true, vec![rule(AclProtocol::Icmp, drop, 0, 0)]),
        ),
        (
            "any-drop",
            chain(allow, true, vec![rule(AclProtocol::Any, drop, 0, 0)]),
        ),
        (
            "icmp-rate",
            chain(allow, true, vec![rule(AclProtocol::Icmp, allow, 2, 3)]),
        ),
        (
            "any-rate",
            chain(allow, true, vec![rule(AclProtocol::Any, allow, 2, 3)]),
        ),
        ("default-drop", chain(drop, true, vec![])),
        ("disabled-default-drop", chain(drop, false, vec![])),
    ];
    let targets = [
        (Platform::MacOs, cfg!(target_arch = "aarch64")),
        (Platform::Windows, cfg!(target_arch = "x86_64")),
    ];
    for (label, shape) in shapes {
        for (platform, proven) in targets {
            let error = plan_for(&release(with(shape.clone())), platform).unwrap_err();
            let CoreError::FeatureRejected { feature, .. } = error else {
                panic!("{platform:?} {label}: {error:?}");
            };
            let expected = if proven {
                "config.acl.inbound_icmp"
            } else {
                etd_contract::capability::CONFIG_ACL
            };
            assert_eq!(feature, expected, "{platform:?} {label}");
        }
        // Linux plans the same policy.
        if cfg!(target_arch = "x86_64") {
            plan_for(&release(with(shape)), Platform::Linux)
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        }
    }
    for (platform, proven) in targets {
        if proven {
            let open = chain(allow, true, vec![rule(AclProtocol::Any, allow, 0, 0)]);
            plan_for(&release(with(open)), platform).expect("unlimited Any+Allow");
        }
    }
}
