//! The TOML profile library: atomic replace, migration, and never losing
//! the original.
use etd_app::profiles_toml::{PROFILE_SCHEMA_VERSION, TomlProfileStore};
use etd_app::{Profile, ProfileError, ProfileStore};
use etd_contract::v1::{self, NetworkFlags, PortForward, TransportProtocol, network_spec::Ipv4};
use etd_contract::{InstanceId, NetworkSpec};
use proptest::prelude::*;
use std::{fs, path::Path};

fn full_spec() -> NetworkSpec {
    NetworkSpec {
        display_name: "办公室 \"main\"".into(),
        network_name: "office".into(),
        network_secret: None,
        network_secret_set: false,
        hostname: "laptop".into(),
        ipv4: Some(Ipv4::Ipv4Cidr("10.1.2.3/24".into())),
        peers: vec!["tcp://peer.example:11010".into()],
        listeners: vec!["udp://0.0.0.0:11010".into()],
        no_listener: false,
        proxy_cidrs: vec!["192.168.1.0/24".into()],
        exit_nodes: vec!["10.1.2.1".into()],
        enable_exit_node: true,
        mtu: 1380,
        no_tun: true,
        socks5_port: 1080,
        port_forwards: vec![PortForward {
            protocol: TransportProtocol::Udp as i32,
            bind: "127.0.0.1:5353".into(),
            destination: "10.1.2.1:53".into(),
        }],
        magic_dns: true,
        public_ipv6_provider: true,
        flags: Some(NetworkFlags {
            latency_first: true,
            disable_encryption: true,
            enable_kcp_proxy: true,
            enable_quic_proxy: true,
            disable_p2p: true,
            disable_udp_hole_punching: true,
            relay_all_peer_rpc: true,
            multi_thread: Some(false),
            private_mode: true,
            disable_ipv6: true,
            use_smoltcp: true,
            bind_device: None,
            compression: "zstd".into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn profile(id: &str, spec: NetworkSpec) -> Profile {
    Profile {
        instance_id: InstanceId(id.into()),
        spec,
        updated_at: "2026-11-26T01:02:03.5Z".parse().unwrap(),
    }
}

fn store_in(dir: &Path) -> TomlProfileStore {
    TomlProfileStore::new(dir.join("profiles.toml"))
}

fn entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn a_missing_file_is_an_empty_library() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(store_in(dir.path()).load().unwrap(), []);
}

#[test]
fn reserved_rows_cannot_replace_the_profile_library() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    store.save(&[profile("existing", full_spec())]).unwrap();
    let original = fs::read(store.path()).unwrap();
    let spec = NetworkSpec {
        console_log_level: Some(0),
        ..Default::default()
    };
    assert!(matches!(
        store.save(&[profile("new", spec)]),
        Err(ProfileError::Corrupt(_))
    ));
    assert_eq!(fs::read(store.path()).unwrap(), original);
}

#[test]
fn every_field_round_trips_and_no_temporary_file_stays() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("not/yet/there");
    let store = store_in(&nested);
    let mut dhcp = NetworkSpec {
        network_name: "home".into(),
        ipv4: Some(Ipv4::Dhcp(true)),
        ..NetworkSpec::default()
    };
    let saved = vec![profile("a", full_spec()), profile("b", dhcp.clone())];
    store.save(&saved).unwrap();
    assert_eq!(store.load().unwrap(), saved);
    // Replacing keeps exactly the new content.
    dhcp.network_name = "cabin".into();
    let replaced = vec![profile("b", dhcp)];
    store.save(&replaced).unwrap();
    assert_eq!(store.load().unwrap(), replaced);
    assert_eq!(entries(&nested), ["profiles.toml"]);
}

#[test]
fn a_new_configuration_starts_with_no_listener() {
    assert!(NetworkSpec::default().listeners.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    store.save(&[profile("a", NetworkSpec::default())]).unwrap();
    assert!(store.load().unwrap()[0].spec.listeners.is_empty());
}

#[test]
fn the_secret_is_never_written_or_read() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let mut spec = full_spec();
    spec.network_secret = Some("do-not-store".into());
    spec.network_secret_set = true;
    store.save(&[profile("a", spec)]).unwrap();
    let text = fs::read_to_string(store.path()).unwrap();
    assert!(!text.contains("do-not-store"), "{text}");
    assert!(!text.contains("secret"), "{text}");

    // Typed in by hand: ignored, and gone at the next save.
    let edited = text.replace(
        "network_name = \"office\"",
        "network_name = \"office\"\nnetwork_secret = \"typed-by-hand\"",
    );
    assert_ne!(edited, text);
    fs::write(store.path(), edited).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded[0].spec.network_secret, None);
    store.save(&loaded).unwrap();
    assert!(
        !fs::read_to_string(store.path())
            .unwrap()
            .contains("typed-by-hand")
    );
}

#[test]
fn version_two_preserves_extended_rows_but_never_key_material() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let mut spec = full_spec();
    let marker = "synthetic-profile-value".to_owned();
    let public_marker = format!("{marker}-public");
    let managed_marker = format!("{marker}-managed");
    spec.secure_mode = Some(v1::SecureMode {
        key_source: Some(v1::secure_mode::KeySource::OwnKeys(v1::OwnKeys {
            private_key: Some(marker.clone()),
            public_key: Some(public_marker.clone()),
            private_key_set: true,
            public_key_set: true,
        })),
    });
    spec.managed_credentials = Some(v1::ManagedCredentials {
        values: vec![v1::ManagedCredential {
            credential_id: "credential-id".into(),
            credential_secret: Some(managed_marker.clone()),
            secret_set: true,
            expiry_unix: 123456,
            reusable: Some(true),
            ..Default::default()
        }],
    });
    spec.dhcp_ipv4_cidr = Some("10.0.0.0/24".into());
    spec.ipv6_cidr = Some("fd00::2/64".into());
    spec.stun_servers = Some(v1::StringList::default());
    spec.relay_network_whitelist = Some(v1::StringList::default());
    spec.proxy_networks = Some(v1::ProxyNetworks {
        values: vec![v1::ProxyNetwork {
            cidr: "10.0.0.0/24".into(),
            mapped_cidr: Some("10.1.0.0/24".into()),
        }],
    });
    spec.manual_routes = Some(v1::StringList::default());
    spec.tcp_whitelist = vec!["8080".into()];
    spec.flags.as_mut().unwrap().foreign_relay_bps_limit = Some(0);
    spec.flags.as_mut().unwrap().instance_recv_bps_limit = Some(u64::MAX - 1);
    store.save(&[profile("a", spec.clone())]).unwrap();
    let text = fs::read_to_string(store.path()).unwrap();
    assert!(text.starts_with("version = 2\n"));
    assert!(!text.contains(&marker));
    assert!(!text.contains(&public_marker) && !text.contains(&managed_marker));
    assert!(!text.contains("private_key"));
    assert!(!text.contains("credential_secret"));
    let expected = spec.secure_mode.as_mut().unwrap();
    expected.key_source = Some(v1::secure_mode::KeySource::OwnKeys(v1::OwnKeys::default()));
    for entry in &mut spec.managed_credentials.as_mut().unwrap().values {
        entry.credential_secret = None;
        entry.secret_set = false;
    }
    assert_eq!(store.load().unwrap()[0].spec, spec);
    // A version-1 reader rejects this at the version gate, before decoding
    // or replacing the file. A legacy-only save returns to version 1.
    store.save(&[profile("a", full_spec())]).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 1\n")
    );
}

#[test]
fn batch_b_profiles_roundtrip_v3_without_secrets_or_output_only_generation() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let synthetic = uuid::Uuid::new_v4().to_string();
    let mut spec = full_spec();
    spec.stun_servers = Some(v1::StringList::default());
    spec.acl = Some(v1::AclPolicy {
        members: vec!["staff".into()],
        declares: vec![v1::AclDeclaration {
            name: "staff".into(),
            secret: Some(synthetic.clone()),
            secret_set: true,
        }],
        chains: vec![v1::AclChain {
            name: "inbound".into(),
            direction: v1::AclDirection::In as i32,
            enabled: true,
            default_action: v1::AclVerdict::Drop as i32,
            description: "local policy".into(),
            rules: vec![v1::AclRule {
                name: "example".into(),
                description: "metadata".into(),
                priority: Some(0),
                enabled: true,
                protocol: v1::AclProtocol::Tcp as i32,
                action: v1::AclVerdict::Allow as i32,
                source_cidrs: vec!["192.0.2.0/24".into()],
                destination_cidrs: vec!["198.51.100.0/24".into()],
                source_ports: vec![v1::PortRange {
                    first: 1000,
                    last: 2000,
                }],
                destination_ports: vec![v1::PortRange {
                    first: 443,
                    last: 443,
                }],
                source_groups: vec!["staff".into()],
                destination_groups: vec![],
                packets_per_second: 4,
                burst: 8,
                stateful: true,
            }],
        }],
    });
    spec.vpn_portal = Some(v1::PortalSpec {
        enabled: false,
        listen_socket: "192.0.2.1:10000".into(),
        devices: vec![v1::PortalDevice {
            name: "device".into(),
            virtual_ipv4_cidr: "192.0.2.2/32".into(),
            groups: vec!["staff".into()],
        }],
        key_generation: 42,
    });
    spec.dns = Some(v1::DnsSpec {
        domain: Some("example.invalid".into()),
        zones: vec![v1::DnsZone {
            origin: "example.invalid".into(),
            ttl_seconds: Some(0),
            records: vec![v1::ZoneRecord {
                owner: "server".into(),
                r#type: v1::ZoneRecordType::A as i32,
                ttl_seconds: None,
                value: "192.0.2.1".into(),
            }],
        }],
    });
    store.save(&[profile("a", spec.clone())]).unwrap();
    let text = fs::read_to_string(store.path()).unwrap();
    assert!(text.starts_with("version = 3\n"));
    assert!(
        !text.contains(&synthetic)
            && !text.contains("secret_set")
            && !text.contains("key_generation")
    );
    etd_app::scrub_secret(&mut spec);
    etd_contract::clear_secret_hints(&mut spec);
    spec.vpn_portal.as_mut().unwrap().key_generation = 0;
    let loaded = store.load().unwrap();
    assert_eq!(loaded[0].spec, spec);
    store.save(&loaded).unwrap();
    assert_eq!(store.load().unwrap(), loaded);

    // A v2 header must not silently admit v3 fields, nor overwrite the file.
    let mislabeled = text.replacen("version = 3", "version = 2", 1);
    fs::write(store.path(), &mislabeled).unwrap();
    assert!(matches!(store.load(), Err(ProfileError::Corrupt(_))));
    assert!(store.save(&loaded).is_err());
    assert_eq!(fs::read_to_string(store.path()).unwrap(), mislabeled);
}

#[test]
fn batch_b_presence_and_legacy_versions_are_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let old = profile("v1", full_spec());
    store.save(std::slice::from_ref(&old)).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 1\n")
    );
    assert_eq!(store.load().unwrap(), std::slice::from_ref(&old));
    let mut v2 = old.clone();
    v2.spec.manual_routes = Some(v1::StringList::default());
    store.save(std::slice::from_ref(&v2)).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 2\n")
    );
    assert_eq!(store.load().unwrap(), std::slice::from_ref(&v2));
    let mut v3 = v2.clone();
    v3.spec.acl = Some(v1::AclPolicy::default());
    v3.spec.vpn_portal = Some(v1::PortalSpec::default());
    v3.spec.dns = Some(v1::DnsSpec::default());
    store.save(std::slice::from_ref(&v3)).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 3\n")
    );
    assert_eq!(store.load().unwrap(), [v3]);
    store.save(std::slice::from_ref(&v2)).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 2\n")
    );
    assert_eq!(store.load().unwrap(), [v2]);
    store.save(std::slice::from_ref(&old)).unwrap();
    assert!(
        fs::read_to_string(store.path())
            .unwrap()
            .starts_with("version = 1\n")
    );
}

#[test]
fn credential_join_and_uri_userinfo_never_enter_profile_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let synthetic = uuid::Uuid::new_v4().to_string();
    let spec = NetworkSpec {
        peers: vec![format!("https://{synthetic}@example.invalid/path")],
        secure_mode: Some(v1::SecureMode {
            key_source: Some(v1::secure_mode::KeySource::Credential(v1::CredentialJoin {
                secret: Some(synthetic.clone()),
                secret_set: true,
            })),
        }),
        ..Default::default()
    };
    let report = store.export(&[profile("a", spec)]).unwrap();
    assert!(report.uri_userinfo_removed);
    assert!(report.notice.contains("not included"));
    let text = fs::read_to_string(store.path()).unwrap();
    assert!(!text.contains(&synthetic));
    let loaded = store.load().unwrap();
    assert_eq!(loaded[0].spec.peers, ["https://example.invalid/path"]);
    assert!(etd_contract::configuration_secrets(&loaded[0].spec).is_empty());
    let report = store.export(&loaded).unwrap();
    assert!(!report.uri_userinfo_removed);
    assert!(report.notice.contains("cannot recreate"));
}

#[test]
fn errors_do_not_quote_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    fs::write(
        store.path(),
        "version = 1\nnetwork_secret = \"quoted-secret\" oops\n",
    )
    .unwrap();
    let error = store.load().unwrap_err().to_string();
    assert!(error.contains("line 2"), "{error}");
    assert!(!error.contains("quoted-secret"), "{error}");
}

const OLD_LAYOUT: &str = r#"
[[network]]
id = "one"
name = "Office"
network_name = "office"
ipv4 = "dhcp"
peers = ["tcp://peer.example:11010"]
network_secret = "legacy-secret"

[[network]]
id = "two"
network_name = "home"
ipv4 = "10.0.0.2/24"
listeners = ["tcp://0.0.0.0:11010"]
"#;

#[test]
fn the_old_layout_migrates() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    fs::write(store.path(), OLD_LAYOUT).unwrap();
    let migrated = store.load().unwrap();
    assert_eq!(migrated.len(), 2);
    assert_eq!(migrated[0].instance_id, InstanceId("one".into()));
    assert_eq!(migrated[0].spec.display_name, "Office");
    assert_eq!(migrated[0].spec.ipv4, Some(Ipv4::Dhcp(true)));
    assert_eq!(migrated[0].spec.network_secret, None);
    assert_eq!(
        migrated[1].spec.ipv4,
        Some(Ipv4::Ipv4Cidr("10.0.0.2/24".into()))
    );
    assert_eq!(migrated[1].spec.listeners, ["tcp://0.0.0.0:11010"]);
    // Loading alone does not touch the file.
    assert_eq!(fs::read_to_string(store.path()).unwrap(), OLD_LAYOUT);

    store.save(&migrated).unwrap();
    let rewritten = fs::read_to_string(store.path()).unwrap();
    assert!(rewritten.starts_with("version = 1\n"));
    assert!(!rewritten.contains("legacy-secret"));
    assert_eq!(store.load().unwrap(), migrated);
}

#[test]
fn an_empty_file_is_an_empty_library() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    fs::write(store.path(), "").unwrap();
    assert_eq!(store.load().unwrap(), []);
}

/// What this build cannot read completely, it does not overwrite.
#[test]
fn unreadable_files_are_kept_as_they_are() {
    let newer = "version = 4\n[[profile]]\nfuture = true\n";
    let broken = "version = 1\n[[profile\n";
    let unrelated = "[settings]\ntheme = \"dark\"\n";
    let twice = "version = 1\n\
        [[profile]]\ninstance_id = \"a\"\nupdated_at = \"2026-11-26T00:00:00Z\"\n[profile.network]\n\
        [[profile]]\ninstance_id = \"a\"\nupdated_at = \"2026-11-26T00:00:00Z\"\n[profile.network]\n";
    let both = "version = 1\n\
        [[profile]]\ninstance_id = \"a\"\nupdated_at = \"2026-11-26T00:00:00Z\"\n\
        [profile.network]\ndhcp = true\nipv4_cidr = \"10.0.0.1/24\"\n";
    let not_utf8: &[u8] = &[0xff, 0xfe, 0x00];
    for content in [
        newer.as_bytes(),
        broken.as_bytes(),
        unrelated.as_bytes(),
        twice.as_bytes(),
        both.as_bytes(),
        b"version = \"one\"\n",
        not_utf8,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        fs::write(store.path(), content).unwrap();
        let load = store.load().unwrap_err();
        let save = store
            .save(&[profile("new", NetworkSpec::default())])
            .unwrap_err();
        for error in [load, save] {
            if content == newer.as_bytes() {
                assert!(
                    matches!(
                        error,
                        ProfileError::UnsupportedVersion {
                            found: 4,
                            supported: PROFILE_SCHEMA_VERSION
                        }
                    ),
                    "{error}"
                );
            } else {
                assert!(matches!(error, ProfileError::Corrupt(_)), "{error}");
            }
        }
        assert_eq!(fs::read(store.path()).unwrap(), content);
    }
}

#[test]
fn duplicate_ids_are_refused_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let kept = vec![profile("a", NetworkSpec::default())];
    store.save(&kept).unwrap();
    let twice = [kept[0].clone(), kept[0].clone()];
    assert!(matches!(store.save(&twice), Err(ProfileError::Corrupt(_))));
    assert_eq!(store.load().unwrap(), kept);
}

/// Makes the replacement fail the way the platform can: Windows refuses to
/// rename over a read-only file, Unix refuses to create a file in a
/// read-only directory.
#[test]
fn a_failed_write_keeps_the_original() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let original = vec![profile("a", full_spec())];
    store.save(&original).unwrap();
    let bytes = fs::read(store.path()).unwrap();

    let locked: &Path = if cfg!(windows) {
        store.path()
    } else {
        dir.path()
    };
    let writable = fs::metadata(locked).unwrap().permissions();
    let mut read_only = writable.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        read_only.set_mode(0o500);
    }
    #[cfg(windows)]
    read_only.set_readonly(true);
    fs::set_permissions(locked, read_only).unwrap();
    // Root ignores directory permissions; there is nothing to test then.
    let ignored = cfg!(unix) && fs::write(dir.path().join("probe"), b"x").is_ok();

    let result = store.save(&[profile("b", NetworkSpec::default())]);
    fs::set_permissions(locked, writable).unwrap();
    if ignored {
        return;
    }
    assert!(matches!(result, Err(ProfileError::Io(_))), "{result:?}");
    assert_eq!(fs::read(store.path()).unwrap(), bytes);
    assert_eq!(store.load().unwrap(), original);
    assert_eq!(
        entries(dir.path()),
        ["profiles.toml"],
        "temporary file left"
    );
}

proptest! {
    #[test]
    fn any_text_round_trips(
        name in ".*",
        peers in prop::collection::vec(".*", 0..4),
        mtu in any::<u32>(),
        port in any::<u32>(),
        protocol in any::<i32>(),
        multi_thread in any::<Option<bool>>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let spec = NetworkSpec {
            network_name: name.clone(),
            display_name: name,
            peers,
            mtu,
            socks5_port: port,
            port_forwards: vec![PortForward { protocol, ..PortForward::default() }],
            flags: Some(NetworkFlags { multi_thread, ..NetworkFlags::default() }),
            ..NetworkSpec::default()
        };
        let saved = vec![profile("a", spec)];
        store.save(&saved).unwrap();
        let mut expected = saved;
        etd_contract::redact_config_secrets(&mut expected[0].spec);
        prop_assert_eq!(store.load().unwrap(), expected);
    }
}
