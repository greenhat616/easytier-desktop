//! NetworkSpec fixture matrix → command line and TOML (insta snapshots),
//! plus the invariants: no `rpc_portal` in the TOML, `-c` only into the
//! epoch directory, and upstream's own loader accepts every file.
#[path = "plan_fixtures.rs"]
mod fixtures;

use easytier_core::config::toml::{ConfigLoader, TomlConfigLoader};
use etd_contract::NetworkSpec;
use etd_core_api::{LaunchContext, LaunchPlan};
use etd_core_easytier::plan::{Platform, plan_for};
use fixtures::*;

fn render(plan: &LaunchPlan) -> String {
    let mut out = String::from("command:\n");
    out.push_str(&format!("  exe: {}\n", plan.command.executable.display()));
    for arg in &plan.command.args {
        out.push_str(&format!("  arg: {}\n", arg.to_string_lossy()));
    }
    out.push_str(&format!(
        "  cwd: {}\n  env: {:?}\n",
        plan.command.cwd.as_ref().unwrap().display(),
        plan.command.env
    ));
    for file in &plan.files {
        out.push_str(&format!("file {}:\n", file.path.display()));
        out.push_str(std::str::from_utf8(&file.contents).unwrap());
    }
    scrub(&out)
}

fn plan(ctx: &LaunchContext, platform: Platform) -> LaunchPlan {
    plan_for(ctx, platform).unwrap_or_else(|e| panic!("plan failed: {e}"))
}

fn toml_of(plan: &LaunchPlan) -> String {
    assert_eq!(plan.files.len(), 1);
    String::from_utf8(plan.files[0].contents.clone())
        .unwrap_or_else(|_| panic!("rendered TOML is not UTF-8"))
}

// Key-bearing plans go through these and `check_invariants`: a failure is a
// fixed diagnostic, never rendered or configured text (a parser error can
// quote the source; a failed `assert_eq!` prints both sides).

/// Upstream's loader; a refusal never quotes the source.
fn load_private(text: &str) -> TomlConfigLoader {
    TomlConfigLoader::new_from_str(text)
        .unwrap_or_else(|_| panic!("upstream refused the rendered TOML"))
}

/// The rendered TOML as a table; a parse error never quotes the source.
fn table_private(text: &str) -> toml::Table {
    toml::from_str(text).unwrap_or_else(|_| panic!("the rendered TOML is not a table"))
}

/// A plan that must succeed; a refusal never quotes the spec.
fn plan_private(ctx: &LaunchContext, platform: Platform) -> LaunchPlan {
    plan_for(ctx, platform).unwrap_or_else(|_| panic!("plan refused"))
}

/// The invariants every plan must keep. Every failure is a fixed
/// diagnostic: the plan may carry key material.
fn check_invariants(ctx: &LaunchContext, plan: &LaunchPlan) {
    let toml = toml_of(plan);
    assert!(!toml.contains("rpc_portal"), "TOML must not set rpc_portal");
    let config = ctx.inputs.runtime_dir.join("config.toml");
    assert_eq!(plan.files[0].path, config);
    let args: Vec<_> = plan.command.args.iter().map(|a| a.to_owned()).collect();
    let c = args.iter().position(|a| a == "-c").expect("-c present");
    assert!(
        args.get(c + 1).map(|a| a.as_os_str()) == Some(config.as_os_str()),
        "-c points at the epoch file"
    );
    assert_eq!(
        args.iter()
            .filter(|a| *a == "-c" || *a == "--config-file")
            .count(),
        1
    );
    assert!(std::path::Path::new(&args[c + 1]).starts_with(&ctx.inputs.runtime_dir));
    // No network option on the command line: upstream would merge it.
    for arg in &args {
        let arg = arg.to_string_lossy();
        if arg.starts_with('-') {
            // Never print the option: it may be misplaced key material.
            assert!(
                [
                    "-c",
                    "--rpc-portal",
                    "--rpc-portal-whitelist",
                    "--disable-env-parsing",
                    "--console-log-level",
                    "--file-log-dir",
                    // Key-bearing generations turn the kernel file logger off.
                    "--file-log-level",
                ]
                .contains(&arg.as_ref()),
                "unexpected option on the command line"
            );
        }
    }
    let portal = args.iter().position(|a| a == "--rpc-portal").unwrap();
    assert!(
        args.get(portal + 1).is_some_and(|a| a == "127.0.0.1:15999"),
        "management portal address"
    );
    assert!(plan.command.env.is_empty());
    assert_eq!(
        plan.command.cwd.as_deref(),
        Some(ctx.inputs.runtime_dir.as_path())
    );
    assert_eq!(plan.command.executable, ctx.inputs.core.binary);
    // Upstream's loader reads the file back.
    let loaded = load_private(&toml);
    let spec = &ctx.inputs.spec;
    let identity = loaded.get_network_identity();
    assert!(
        identity.network_name == spec.network_name,
        "network name read back differs"
    );
    // Upstream reads an absent secret as the empty one.
    assert!(
        identity.network_secret.unwrap_or_default()
            == spec.network_secret.clone().unwrap_or_default(),
        "network secret read back differs"
    );
    assert_eq!(loaded.get_flags().no_tun, spec.no_tun);
    assert_eq!(loaded.get_flags().accept_dns, spec.magic_dns);
}

fn snapshot(name: &str, spec: NetworkSpec, platform: Platform) -> LaunchPlan {
    let ctx = ctx(spec);
    let plan = plan(&ctx, platform);
    check_invariants(&ctx, &plan);
    insta::assert_snapshot!(name, render(&plan));
    plan
}

#[test]
fn basic_windows() {
    let plan = snapshot("basic_windows", basic(), Platform::Windows);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan)).unwrap();
    assert_eq!(loaded.get_flags().dev_name, interface_name());
    assert_eq!(
        loaded.get_ipv4().map(|i| i.to_string()),
        Some("10.144.144.2/24".into())
    );
    assert_eq!(loaded.get_hostname(), "laptop");
    assert_eq!(loaded.get_peers().len(), 1);
    // No listeners named: none at all (ruling msg#477), never the
    // colliding 11010 set.
    assert_eq!(loaded.get_listeners(), Some(Vec::new()));
}

#[test]
fn basic_linux() {
    snapshot("basic_linux", basic(), Platform::Linux);
}

#[test]
fn basic_macos_leaves_the_name_to_the_system() {
    let plan = snapshot("basic_macos", basic(), Platform::MacOs);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan)).unwrap();
    assert_eq!(loaded.get_flags().dev_name, "");
}

#[test]
fn dhcp_with_listeners() {
    let plan = snapshot("dhcp_windows", dhcp(), Platform::Windows);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan)).unwrap();
    assert!(loaded.get_dhcp_config().enabled());
    assert_eq!(loaded.get_listeners().unwrap().len(), 2);
}

#[test]
fn file_logging_stays_off_for_ordinary_and_key_bearing_launches() {
    use easytier_core::config::normalize_secure_mode_config;
    use easytier_proto::common::SecureModeConfig;
    use etd_contract::v1::{OwnKeys, SecureMode, secure_mode::KeySource};

    let keys = normalize_secure_mode_config(SecureModeConfig {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    let own = SecureMode {
        key_source: Some(KeySource::OwnKeys(OwnKeys {
            private_key: keys.local_private_key,
            public_key: keys.local_public_key,
            ..Default::default()
        })),
    };
    for secure in [None, Some(own)] {
        let keyed = secure.is_some();
        let mut spec = basic();
        spec.secure_mode = secure;
        if cfg!(target_arch = "x86_64") {
            spec.console_log_level = Some(etd_contract::v1::KernelLogLevel::Trace as i32);
        }
        let mut launch = ctx(spec);
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        let plan = plan_private(&launch, Platform::Linux);
        let args = &plan.command.args;
        let values = |flag: &str| {
            args.windows(2)
                .filter(|pair| pair[0] == flag)
                .map(|pair| pair[1].as_os_str())
                .collect::<Vec<_>>()
        };
        assert!(values("--file-log-dir") == [launch.inputs.runtime_dir.as_os_str()]);
        if cfg!(target_arch = "x86_64") {
            assert!(values("--console-log-level") == [std::ffi::OsStr::new("trace")]);
        }
        let levels = values("--file-log-level");
        if keyed {
            assert!(levels == [std::ffi::OsStr::new("off")]);
        } else {
            assert!(levels.is_empty());
        }
        assert!(!table_private(&toml_of(&plan)).contains_key("file_logger"));
    }
}

/// For proven System releases the three key rows plan and render, and
/// upstream's loader reads them back. Fresh throwaway keys; never printed.
#[test]
fn key_rows_render_and_parse_back_for_system_release() {
    check_key_rendering(Platform::Linux);
    if cfg!(target_arch = "x86_64") {
        check_key_rendering(Platform::Windows);
    }
    if cfg!(target_arch = "aarch64") {
        check_key_rendering(Platform::MacOs);
    }
}

fn check_key_rendering(platform: Platform) {
    use easytier_core::config::normalize_secure_mode_config;
    use easytier_proto::common::SecureModeConfig;
    use etd_contract::v1::{
        CredentialJoin, ManagedCredential, ManagedCredentials, OwnKeys, SecureMode,
        secure_mode::KeySource,
    };
    let keys = || {
        normalize_secure_mode_config(SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
        })
        .unwrap()
    };
    let (node, joined, managed) = (keys(), keys(), keys());
    let file_logger_off = |plan: &LaunchPlan| {
        plan.command
            .args
            .windows(2)
            .any(|pair| pair[0] == "--file-log-level" && pair[1] == "off")
    };
    let release = |spec: NetworkSpec| {
        let mut launch = ctx(spec);
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        launch
    };

    // own_keys, with the network secret kept.
    let mut spec = basic();
    spec.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::OwnKeys(OwnKeys {
            private_key: node.local_private_key.clone(),
            public_key: node.local_public_key.clone(),
            ..Default::default()
        })),
    });
    let launch = release(spec);
    let rendered = plan_private(&launch, platform);
    check_invariants(&launch, &rendered);
    assert!(file_logger_off(&rendered));
    let loaded = load_private(&toml_of(&rendered));
    let secure = loaded.get_secure_mode().expect("secure mode read back");
    // Do not print either side of a failed comparison.
    assert!(secure.local_private_key == node.local_private_key);
    assert!(secure.local_public_key == node.local_public_key);
    assert!(
        loaded
            .get_network_identity()
            .network_secret
            .is_some_and(|s| !s.is_empty())
    );

    // credential: no legacy network secret, the key derives from the secret.
    let mut spec = basic();
    spec.network_secret = Some(String::new());
    spec.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::Credential(CredentialJoin {
            secret: joined.local_private_key.clone(),
            secret_set: false,
        })),
    });
    let launch = release(spec);
    let rendered = plan_private(&launch, platform);
    check_invariants(&launch, &rendered);
    assert!(file_logger_off(&rendered));
    let loaded = load_private(&toml_of(&rendered));
    assert!(
        loaded
            .get_network_identity()
            .network_secret
            .is_none_or(|value| value.is_empty())
    );
    let secure = loaded.get_secure_mode().expect("secure mode read back");
    assert!(secure.local_private_key == joined.local_private_key);
    assert!(secure.local_public_key == joined.local_public_key);

    // managed_credentials beside own keys: one grant, exact fields.
    let mut spec = basic();
    spec.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::OwnKeys(OwnKeys {
            private_key: node.local_private_key.clone(),
            public_key: node.local_public_key.clone(),
            ..Default::default()
        })),
    });
    spec.managed_credentials = Some(ManagedCredentials {
        values: vec![ManagedCredential {
            credential_id: "render-test".into(),
            credential_secret: managed.local_private_key.clone(),
            expiry_unix: 4_102_444_800,
            reusable: Some(true),
            ..Default::default()
        }],
    });
    let launch = release(spec);
    let rendered = plan_private(&launch, platform);
    check_invariants(&launch, &rendered);
    assert!(file_logger_off(&rendered));
    let text = toml_of(&rendered);
    load_private(&text);
    let raw = table_private(&text);
    let grants = raw
        .get("managed_credentials")
        .and_then(toml::Value::as_array)
        .expect("managed credentials read back");
    // Boolean comparisons only: a misplaced key must never be printed.
    let field = |name: &str| grants.first().and_then(|grant| grant.get(name));
    assert!(grants.len() == 1, "one managed credential");
    assert!(
        field("credential_id").and_then(toml::Value::as_str) == Some("render-test"),
        "credential id read back differs"
    );
    assert!(
        field("credential_secret").and_then(toml::Value::as_str)
            == managed.local_private_key.as_deref(),
        "credential secret read back differs"
    );
    assert!(
        field("expiry_unix").and_then(toml::Value::as_integer) == Some(4_102_444_800),
        "expiry read back differs"
    );
    assert!(
        field("reusable").and_then(toml::Value::as_bool) == Some(true),
        "reusable read back differs"
    );

    // Cleared: nothing key-bearing is written.
    let launch = release(basic());
    let rendered = plan_private(&launch, platform);
    assert!(!file_logger_off(&rendered));
    let text = toml_of(&rendered);
    let raw = table_private(&text);
    assert!(!raw.contains_key("secure_mode") && !raw.contains_key("managed_credentials"));
}

/// Inert sentinel: every failure of the checks the key-bearing cases use is a
/// fixed diagnostic. No configured or rendered text reaches the panic
/// message, which is what the test harness prints.
#[test]
fn private_check_failures_never_quote_configured_text() {
    const SENTINEL: &str = "etd-inert-sentinel-7c1d";
    fn message(check: impl FnOnce()) -> String {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(check))
            .expect_err("the check must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .expect("a text panic payload")
    }
    let mut spec = basic();
    spec.network_secret = Some(SENTINEL.into());
    let launch = ctx(spec);
    let good = plan_private(&launch, Platform::Linux);
    check_invariants(&launch, &good);

    // The secret read back differs from the configured one.
    let mut differs = good.clone();
    differs.files[0].contents = toml_of(&good)
        .replace(SENTINEL, &format!("{SENTINEL}-other"))
        .into_bytes();
    // A file upstream cannot parse, quoting the sentinel at the error.
    let mut broken = good.clone();
    broken.files[0].contents = format!("{}\n\"{SENTINEL}\" = = 1\n", toml_of(&good)).into_bytes();
    // A misplaced option carrying the sentinel.
    let mut option = good.clone();
    option.command.args.push(format!("--{SENTINEL}").into());
    // The portal address replaced by the sentinel.
    let mut portal = good.clone();
    let at = portal
        .command
        .args
        .iter()
        .position(|a| a == "--rpc-portal")
        .unwrap();
    portal.command.args[at + 1] = SENTINEL.into();
    for (plan, expected) in [
        (&differs, "network secret read back differs"),
        (&broken, "upstream refused the rendered TOML"),
        (&option, "unexpected option on the command line"),
        (&portal, "management portal address"),
    ] {
        let text = message(|| check_invariants(&launch, plan));
        assert!(
            text.contains(expected),
            "unexpected diagnostic for {expected}"
        );
        assert!(
            !text.contains(SENTINEL),
            "the diagnostic quotes configured text"
        );
    }
    let broken_text = toml_of(&broken);
    for text in [
        message(|| {
            load_private(&broken_text);
        }),
        message(|| {
            table_private(&broken_text);
        }),
        message(|| {
            let mut refused = launch.clone();
            refused.inputs.spec.manual_routes = Some(etd_contract::v1::StringList {
                values: vec![SENTINEL.into()],
            });
            plan_private(&refused, Platform::Linux);
        }),
    ] {
        assert!(
            !text.contains(SENTINEL),
            "the diagnostic quotes configured text"
        );
    }
}

#[test]
fn windows_manual_routes_render_explicit_empty_automatic_and_clear() {
    use etd_contract::v1::StringList;
    let mut launch = ctx(basic());
    launch.inputs.spec.network_secret = None;
    launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
    launch.inputs.core.proto_revision = "0d9c52b1".into();
    // Automatic initially; explicit nonempty; cleared; present empty; cleared.
    for expected in [
        None,
        Some(vec!["203.0.113.0/24".to_owned()]),
        None,
        Some(vec![]),
        None,
    ] {
        launch.inputs.spec.manual_routes = expected.clone().map(|values| StringList { values });
        let rendered = plan(&launch, Platform::Windows);
        check_invariants(&launch, &rendered);
        let text = toml_of(&rendered);
        let raw: toml::Table = toml::from_str(&text).unwrap();
        let expected_toml = expected.as_ref().map(|values| {
            toml::Value::Array(values.iter().cloned().map(toml::Value::String).collect())
        });
        assert_eq!(raw.get("routes"), expected_toml.as_ref());
        let loaded = TomlConfigLoader::new_from_str(&text).unwrap();
        assert_eq!(
            loaded.get_routes().map(|routes| routes
                .into_iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()),
            expected
        );
    }
}

#[test]
fn extended_rows_parse_back_with_exact_presence_and_u64_limits() {
    use etd_contract::v1::StringList;
    let mut spec = dhcp();
    spec.dhcp_ipv4_cidr = Some("10.144.144.0/24".into());
    spec.stun_servers = Some(StringList::default());
    spec.stun_servers_v6 = Some(StringList::default());
    spec.tcp_stun_servers = Some(StringList::default());
    spec.relay_network_whitelist = Some(StringList::default());
    let flags = spec.flags.get_or_insert_with(Default::default);
    flags.foreign_relay_bps_limit = Some(u64::MAX - 1);
    flags.instance_recv_bps_limit = Some(0);
    flags.multi_thread_count = Some(3);
    let mut ctx = ctx(spec);
    let launch = plan(&ctx, Platform::Windows);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&launch)).unwrap();
    assert!(loaded.get_dhcp_config().enabled());
    assert_eq!(loaded.get_stun_servers(), Some(vec![]));
    assert_eq!(loaded.get_stun_servers_v6(), Some(vec![]));
    assert_eq!(loaded.get_tcp_stun_servers(), Some(vec![]));
    let flags = loaded.get_flags();
    assert_eq!(flags.foreign_relay_bps_limit, u64::MAX - 1);
    assert_eq!(flags.instance_recv_bps_limit, 0);
    assert_eq!(flags.multi_thread_count, 3);
    assert_eq!(flags.relay_network_whitelist, "");
    assert_eq!(
        loaded
            .get_dhcp_config()
            .cidr()
            .map(|cidr| cidr.to_string())
            .as_deref(),
        Some("10.144.144.0/24")
    );

    let spec = &mut ctx.inputs.spec;
    spec.stun_servers = Some(StringList {
        values: vec!["stun.example.invalid:3478".into()],
    });
    spec.stun_servers_v6 = Some(StringList {
        values: vec!["[2001:db8::1]:3478".into()],
    });
    spec.tcp_stun_servers = Some(StringList {
        values: vec!["tcp.example.invalid:3478".into()],
    });
    spec.relay_network_whitelist = Some(StringList {
        values: vec!["room*".into(), "work".into()],
    });
    let flags = spec.flags.as_mut().unwrap();
    flags.lazy_p2p = true;
    flags.need_p2p = true;
    flags.prefer_peer_relay = true;
    flags.disable_relay_kcp = true;
    flags.disable_relay_quic = true;
    flags.enable_relay_foreign_network_kcp = true;
    flags.enable_relay_foreign_network_quic = true;
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan(&ctx, Platform::Windows))).unwrap();
    assert_eq!(
        loaded.get_stun_servers(),
        Some(vec!["stun.example.invalid:3478".into()])
    );
    assert_eq!(
        loaded.get_stun_servers_v6(),
        Some(vec!["[2001:db8::1]:3478".into()])
    );
    assert_eq!(
        loaded.get_tcp_stun_servers(),
        Some(vec!["tcp.example.invalid:3478".into()])
    );
    let flags = loaded.get_flags();
    assert_eq!(flags.relay_network_whitelist, "room* work");
    assert!(flags.lazy_p2p && flags.need_p2p && flags.prefer_peer_relay);
    assert!(
        flags.disable_relay_kcp
            && flags.disable_relay_quic
            && flags.enable_relay_foreign_network_kcp
            && flags.enable_relay_foreign_network_quic
    );
}

#[test]
fn proxy_network_mapping_and_extended_flags_round_trip() {
    use etd_contract::v1::{ProxyNetwork, ProxyNetworks};
    let mut spec = basic();
    spec.proxy_networks = Some(ProxyNetworks {
        values: vec![ProxyNetwork {
            cidr: "10.1.0.0/24".into(),
            mapped_cidr: Some("10.2.0.0/24".into()),
        }],
    });
    let flags = spec.flags.get_or_insert_with(Default::default);
    flags.default_protocol = Some("udp".into());
    flags.encryption_algorithm = Some("chacha20-poly1305".into());
    flags.p2p_only = true;
    flags.disable_relay_data = true;
    flags.disable_kcp_input = true;
    flags.disable_quic_input = true;
    flags.enable_udp_fec = true;
    flags.enable_udp_fec_kcp = true;
    flags.enable_udp_fec_quic = true;
    let launch = plan(&ctx(spec), Platform::Linux);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&launch)).unwrap();
    let proxies = loaded.get_proxy_cidrs();
    assert_eq!(proxies.len(), 1);
    assert_eq!(proxies[0].cidr.to_string(), "10.1.0.0/24");
    assert_eq!(
        proxies[0]
            .mapped_cidr
            .map(|cidr| cidr.to_string())
            .as_deref(),
        Some("10.2.0.0/24")
    );
    let flags = loaded.get_flags();
    assert_eq!(flags.default_protocol, "udp");
    assert_eq!(flags.encryption_algorithm, "chacha20");
    assert!(
        flags.p2p_only
            && flags.disable_relay_data
            && flags.disable_kcp_input
            && flags.disable_quic_input
            && flags.enable_udp_fec
            && flags.enable_udp_fec_kcp
            && flags.enable_udp_fec_quic
    );
}

#[test]
fn credential_mode_has_no_legacy_network_secret_and_derives_key() {
    use easytier_core::config::normalize_secure_mode_config;
    use easytier_proto::common::SecureModeConfig;
    use etd_contract::v1::{CredentialJoin, SecureMode, secure_mode::KeySource};
    let keys = normalize_secure_mode_config(SecureModeConfig {
        enabled: true,
        local_private_key: None,
        local_public_key: None,
    })
    .unwrap();
    let mut spec = basic();
    spec.network_secret = Some(String::new());
    spec.secure_mode = Some(SecureMode {
        key_source: Some(KeySource::Credential(CredentialJoin {
            secret: keys.local_private_key.clone(),
            secret_set: false,
        })),
    });
    // This older profile has no credential grant. Exercise the renderer independently.
    let ctx = ctx(spec);
    assert!(matches!(
        plan_for(&ctx, Platform::Windows),
        Err(etd_core_api::CoreError::FeatureRejected { .. })
    ));
    let settings = etd_core_easytier::plan::spec::Settings::from_spec(&ctx.inputs.spec).unwrap();
    let text = etd_core_easytier::plan::spec::render_toml(
        &settings,
        &ctx.instance,
        Platform::Windows,
        &ctx.inputs.interface_name,
    )
    .unwrap();
    let loaded = load_private(&text);
    assert!(
        loaded
            .get_network_identity()
            .network_secret
            .is_none_or(|value| value.is_empty())
    );
    let secure = loaded.get_secure_mode().unwrap();
    // Do not print either side of a failed comparison.
    assert!(secure.local_private_key == keys.local_private_key);
    assert!(secure.local_public_key == keys.local_public_key);
}

#[test]
fn full_spec() {
    let plan = snapshot("full_linux", full(), Platform::Linux);
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan)).unwrap();
    let flags = loaded.get_flags();
    assert_eq!(flags.mtu, 1300);
    assert!(flags.latency_first && flags.enable_kcp_proxy && flags.enable_quic_proxy);
    assert!(flags.disable_udp_hole_punching && flags.relay_all_peer_rpc);
    assert!(flags.private_mode && flags.use_smoltcp && flags.enable_exit_node);
    assert!(!flags.enable_ipv6 && flags.enable_encryption);
    assert_eq!(flags.data_compress_algo, 2, "Zstd");
    assert_eq!(loaded.get_proxy_cidrs().len(), 2);
    assert_eq!(loaded.get_exit_nodes().len(), 1);
    assert_eq!(loaded.get_port_forwards().len(), 2);
    assert_eq!(
        loaded.get_socks5_portal().map(|u| u.to_string()),
        Some("socks5://0.0.0.0:1080".into())
    );
    assert_eq!(loaded.get_peers().len(), 3);
}

#[test]
fn no_tun_user_host() {
    let ctx = user_ctx(no_tun());
    let plan = plan(&ctx, Platform::Windows);
    check_invariants(&ctx, &plan);
    insta::assert_snapshot!("no_tun_user_windows", render(&plan));
    let loaded = TomlConfigLoader::new_from_str(&toml_of(&plan)).unwrap();
    assert!(loaded.get_listeners().unwrap().is_empty());
}

#[test]
fn magic_dns_linux() {
    snapshot("magic_dns_linux", magic_dns(), Platform::Linux);
}

#[test]
fn without_secret() {
    let plan = snapshot("no_secret_linux", no_secret(), Platform::Linux);
    assert!(!toml_of(&plan).contains("network_secret"));
}

#[test]
fn deterministic_for_replay() {
    for spec in [basic(), dhcp(), full(), magic_dns()] {
        let ctx = ctx(spec);
        for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
            // Plans and refusals must be just as repeatable.
            assert_eq!(plan_for(&ctx, platform), plan_for(&ctx, platform));
        }
    }
}

/// Upstream's top-level `Config` has no `deny_unknown_fields`: a misspelt
/// key would be ignored silently, so every key written is read back.
#[test]
fn every_written_key_reads_back() {
    use etd_contract::v1::{TransportProtocol, network_spec::Ipv4};
    const KEYS: &[&str] = &[
        "instance_name",
        "instance_id",
        "hostname",
        "ipv4",
        "dhcp",
        "ipv6_public_addr_provider",
        "listeners",
        "exit_nodes",
        "socks5_proxy",
        "network_identity",
        "peer",
        "proxy_network",
        "port_forward",
        "flags",
    ];
    const FLAG_KEYS: &[&str] = &[
        "dev_name",
        "mtu",
        "no_tun",
        "latency_first",
        "enable_encryption",
        "enable_ipv6",
        "enable_exit_node",
        "use_smoltcp",
        "disable_p2p",
        "relay_all_peer_rpc",
        "disable_udp_hole_punching",
        "multi_thread",
        "bind_device",
        "enable_kcp_proxy",
        "enable_quic_proxy",
        "accept_dns",
        "private_mode",
        "data_compress_algo",
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut seen_flags = std::collections::BTreeSet::new();
    let mut with_provider = dhcp();
    with_provider.public_ipv6_provider = true;
    for (spec, platform) in [
        (full(), Platform::Linux),
        (with_provider, Platform::Windows),
        (no_tun(), Platform::MacOs),
    ] {
        let ctx = ctx(spec.clone());
        let plan = plan(&ctx, platform);
        let text = toml_of(&plan);
        let table: toml::Table = toml::from_str(&text).unwrap();
        let loaded = TomlConfigLoader::new_from_str(&text).unwrap();
        for key in table.keys() {
            assert!(KEYS.contains(&key.as_str()), "unexpected key {key}");
            seen.insert(key.clone());
        }
        for key in table["flags"].as_table().unwrap().keys() {
            assert!(FLAG_KEYS.contains(&key.as_str()), "unexpected flag {key}");
            seen_flags.insert(key.clone());
        }
        assert_eq!(loaded.get_inst_name(), format!("etd-{INSTANCE}"));
        assert_eq!(loaded.get_id().to_string(), INSTANCE);
        assert_eq!(loaded.get_hostname(), spec.hostname);
        match &spec.ipv4 {
            Some(Ipv4::Ipv4Cidr(cidr)) => {
                assert_eq!(loaded.get_ipv4().unwrap().to_string(), *cidr);
                assert!(!loaded.get_dhcp_config().enabled());
            }
            Some(Ipv4::Dhcp(true)) => {
                assert!(loaded.get_ipv4().is_none());
                assert!(loaded.get_dhcp_config().enabled());
            }
            _ => assert!(loaded.get_ipv4().is_none()),
        }
        assert_eq!(
            loaded.get_ipv6_public_addr_provider(),
            spec.public_ipv6_provider
        );
        let listeners: Vec<String> = loaded
            .get_listeners()
            .unwrap()
            .iter()
            .map(|u| u.to_string().trim_end_matches('/').to_owned())
            .collect();
        let expected: Vec<String> = spec
            .listeners
            .iter()
            .map(|l| l.trim_end_matches('/').to_owned())
            .collect();
        assert_eq!(listeners, expected);
        let exits: Vec<String> = loaded
            .get_exit_nodes()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(exits, spec.exit_nodes);
        assert_eq!(
            loaded.get_socks5_portal().and_then(|u| u.port()),
            (spec.socks5_port != 0).then_some(spec.socks5_port as u16)
        );
        let peers: Vec<String> = loaded
            .get_peers()
            .iter()
            .map(|p| p.uri.to_string())
            .collect();
        assert_eq!(peers.len(), spec.peers.len());
        for (got, want) in peers.iter().zip(&spec.peers) {
            // `url` drops a scheme's default port.
            let want = want.replace("wss://relay.example.org:443/", "wss://relay.example.org/");
            assert!(
                got.starts_with(want.as_str().trim_end_matches('/')),
                "{got} vs {want}"
            );
        }
        let proxies: Vec<String> = loaded
            .get_proxy_cidrs()
            .iter()
            .map(|p| p.cidr.to_string())
            .collect();
        assert_eq!(proxies, spec.proxy_cidrs);
        let forwards: Vec<(String, String, String)> = loaded
            .get_port_forwards()
            .iter()
            .map(|f| {
                (
                    f.bind_addr.to_string(),
                    f.dst_addr.to_string(),
                    f.proto.clone(),
                )
            })
            .collect();
        let want: Vec<(String, String, String)> = spec
            .port_forwards
            .iter()
            .map(|f| {
                let proto = if f.protocol == TransportProtocol::Tcp as i32 {
                    "tcp"
                } else {
                    "udp"
                };
                (f.bind.clone(), f.destination.clone(), proto.to_owned())
            })
            .collect();
        assert_eq!(forwards, want);
        let flags = loaded.get_flags();
        let sf = spec.flags.clone().unwrap_or_default();
        assert_eq!(flags.no_tun, spec.no_tun);
        assert_eq!(flags.latency_first, sf.latency_first);
        assert_eq!(flags.enable_encryption, !sf.disable_encryption);
        assert_eq!(flags.enable_ipv6, !sf.disable_ipv6);
        assert_eq!(flags.enable_exit_node, spec.enable_exit_node);
        assert_eq!(flags.use_smoltcp, sf.use_smoltcp);
        assert_eq!(flags.disable_p2p, sf.disable_p2p);
        assert_eq!(flags.relay_all_peer_rpc, sf.relay_all_peer_rpc);
        assert_eq!(
            flags.disable_udp_hole_punching,
            sf.disable_udp_hole_punching
        );
        assert_eq!(flags.multi_thread, sf.multi_thread.unwrap_or(true));
        assert_eq!(flags.bind_device, sf.bind_device.unwrap_or(true));
        assert_eq!(flags.enable_kcp_proxy, sf.enable_kcp_proxy);
        assert_eq!(flags.enable_quic_proxy, sf.enable_quic_proxy);
        assert_eq!(flags.accept_dns, spec.magic_dns);
        assert_eq!(flags.private_mode, sf.private_mode);
        if spec.mtu != 0 {
            assert_eq!(flags.mtu, spec.mtu);
        }
    }
    // The three fixtures together write every key.
    assert_eq!(seen.len(), KEYS.len(), "{seen:?}");
    assert_eq!(seen_flags.len(), FLAG_KEYS.len(), "{seen_flags:?}");
}

#[test]
fn optional_flags_omit_defaults_and_honor_explicit_false() {
    use etd_contract::v1::NetworkFlags;
    let mut spec = basic();
    for value in [None, Some(false), Some(true)] {
        spec.flags = Some(NetworkFlags {
            multi_thread: value,
            bind_device: value,
            ..Default::default()
        });
        let text = toml_of(&plan(&ctx(spec.clone()), Platform::Linux));
        let raw: toml::Table = toml::from_str(&text).unwrap();
        let flags = raw["flags"].as_table().unwrap();
        for key in ["multi_thread", "bind_device"] {
            assert_eq!(flags.get(key).and_then(toml::Value::as_bool), value);
        }
        let loaded = TomlConfigLoader::new_from_str(&text).unwrap().get_flags();
        assert_eq!(loaded.multi_thread, value.unwrap_or(true));
        assert_eq!(loaded.bind_device, value.unwrap_or(true));
    }
}

/// NAT rows on the pinned System release (topic#128): mapped listeners, the
/// hole punching controls, disable_upnp and the port whitelist render to
/// upstream's keys, read back through upstream's loader, predict the router
/// mapping only without disable_upnp, and refuse bad input with fixed texts.
/// macOS arm64 and Windows x64 rest on these render tests and the Linux
/// native proof (human ruling msg#4701); the development profile stays
/// refused everywhere.
#[test]
fn nat_rows_render_parse_back_and_refuse_for_system_release() {
    check_nat_rendering(Platform::Linux);
    if cfg!(target_arch = "x86_64") {
        check_nat_rendering(Platform::Windows);
    }
    if cfg!(target_arch = "aarch64") {
        check_nat_rendering(Platform::MacOs);
    }
}

fn check_nat_rendering(platform: Platform) {
    use etd_contract::{
        capability,
        v1::{AclChain, AclDirection, AclPolicy, AclVerdict},
    };
    use etd_core_api::CoreError;
    use etd_sysfx::EffectKind;
    let release = |spec: NetworkSpec| {
        let mut launch = ctx(spec);
        launch.inputs.core.profile = Some("2.7.1-0d9c52b".into());
        launch.inputs.core.proto_revision = "0d9c52b1".into();
        launch
    };
    let nat = |disable_upnp: bool| {
        let mut spec = basic();
        spec.listeners = vec!["tcp://0.0.0.0:11010".into(), "udp://0.0.0.0:11010".into()];
        spec.mapped_listeners = vec!["tcp://203.0.113.1:5001".into()];
        spec.tcp_whitelist = vec!["11010".into(), "8000-8010".into()];
        spec.udp_whitelist = vec!["11010".into()];
        let flags = spec.flags.get_or_insert_with(Default::default);
        flags.disable_tcp_hole_punching = true;
        flags.disable_sym_hole_punching = true;
        flags.disable_upnp = disable_upnp;
        spec
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let upnp = |plan: &LaunchPlan| {
        plan.effects
            .iter()
            .filter(|e| e.kind == EffectKind::UpnpMapping)
            .count()
    };

    for disable_upnp in [true, false] {
        let launch = release(nat(disable_upnp));
        let rendered = plan_private(&launch, platform);
        check_invariants(&launch, &rendered);
        let text = toml_of(&rendered);
        let raw = table_private(&text);
        let strings = |key: &str| -> Vec<String> {
            raw.get(key)
                .and_then(toml::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            strings("mapped_listeners"),
            ["tcp://203.0.113.1:5001"],
            "{platform:?}"
        );
        // The adapter keeps ranges in its own canonical order.
        assert_eq!(
            sorted(strings("tcp_whitelist")),
            ["11010", "8000-8010"],
            "{platform:?}"
        );
        assert_eq!(strings("udp_whitelist"), ["11010"], "{platform:?}");
        let flags = raw.get("flags").and_then(toml::Value::as_table);
        let flag = |name: &str| {
            flags
                .and_then(|f| f.get(name))
                .and_then(toml::Value::as_bool)
        };
        assert_eq!(
            flag("disable_tcp_hole_punching"),
            Some(true),
            "{platform:?}"
        );
        assert_eq!(
            flag("disable_sym_hole_punching"),
            Some(true),
            "{platform:?}"
        );
        // An off flag is omitted (upstream's default), like the other flags.
        assert_eq!(
            flag("disable_upnp").unwrap_or(false),
            disable_upnp,
            "{platform:?}"
        );
        let loaded = load_private(&text);
        assert_eq!(
            loaded
                .get_mapped_listeners()
                .iter()
                .map(|u| u.to_string())
                .collect::<Vec<_>>(),
            ["tcp://203.0.113.1:5001"],
            "{platform:?}"
        );
        assert_eq!(sorted(loaded.get_tcp_whitelist()), ["11010", "8000-8010"]);
        assert_eq!(loaded.get_udp_whitelist(), ["11010"]);
        let read = loaded.get_flags();
        assert!(read.disable_tcp_hole_punching && read.disable_sym_hole_punching);
        assert_eq!(read.disable_upnp, disable_upnp, "{platform:?}");
        // The router mapping lease record follows the flag only.
        assert_eq!(upnp(&rendered), usize::from(!disable_upnp), "{platform:?}");
    }

    // Typed refusals with their fixed texts (no URL, port or chain name).
    let refused = |edit: &dyn Fn(&mut NetworkSpec), fixed: &str| {
        let mut spec = nat(true);
        spec.mapped_listeners.clear();
        spec.tcp_whitelist.clear();
        spec.udp_whitelist.clear();
        edit(&mut spec);
        match plan_for(&release(spec), platform) {
            Err(CoreError::InvalidSpec(message)) => {
                assert_eq!(message, fixed, "{platform:?}");
            }
            _ => panic!("expected a fixed refusal on {platform:?}: {fixed}"),
        }
    };
    let requires =
        "mapped_listeners: requires a supported listener protocol and an advertised host and port";
    refused(
        &|s| s.mapped_listeners = vec!["::bad".into()],
        "mapped_listeners: invalid URL",
    );
    refused(
        &|s| s.mapped_listeners = vec!["tcp://user@203.0.113.1:5001".into()],
        requires,
    );
    refused(
        &|s| s.mapped_listeners = vec!["wss://203.0.113.1:5001".into()],
        requires,
    );
    refused(
        &|s| s.tcp_whitelist = vec!["9-8".into()],
        "tcp_whitelist: reversed range",
    );
    refused(
        &|s| s.udp_whitelist = vec!["70000".into()],
        "udp_whitelist: invalid port",
    );
    refused(
        &|s| {
            s.tcp_whitelist = vec!["80".into()];
            s.acl = Some(AclPolicy {
                chains: vec![AclChain {
                    name: "inbound".into(),
                    direction: AclDirection::In as i32,
                    enabled: true,
                    default_action: AclVerdict::Allow as i32,
                    ..Default::default()
                }],
                ..Default::default()
            });
        },
        "acl.chains[0] is an enabled inbound chain. A port whitelist already creates an inbound chain.",
    );

    // The development profile never offers them.
    for (row, edit) in [
        (
            capability::CONFIG_MAPPED_LISTENERS,
            (|s: &mut NetworkSpec| s.mapped_listeners = vec!["tcp://203.0.113.1:5001".into()])
                as fn(&mut NetworkSpec),
        ),
        (capability::CONFIG_HOLE_PUNCHING_CONTROLS, |s| {
            s.flags
                .get_or_insert_with(Default::default)
                .disable_sym_hole_punching = true
        }),
        (capability::CONFIG_DISABLE_UPNP, |s| {
            s.flags.get_or_insert_with(Default::default).disable_upnp = true
        }),
        (capability::CONFIG_PORT_WHITELIST, |s| {
            s.tcp_whitelist = vec!["80".into()]
        }),
    ] {
        let mut spec = basic();
        spec.listeners = vec!["tcp://0.0.0.0:11010".into()];
        edit(&mut spec);
        assert!(
            matches!(plan_for(&ctx(spec), platform),
                Err(CoreError::FeatureRejected { ref feature, .. }) if feature == row),
            "{row} {platform:?}"
        );
    }
}
