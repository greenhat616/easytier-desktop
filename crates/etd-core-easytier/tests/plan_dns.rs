//! Exercise the desktop schema through the same TOML reader as the pinned kernel.
#[path = "plan_fixtures.rs"]
mod fixtures;

use easytier_core::config::toml::{ConfigLoader, TomlConfig};
use easytier_proto::core_config::DnsRecordType;
use etd_contract::{
    capability,
    v1::{DnsSpec, DnsZone, ZoneRecord, ZoneRecordType},
};
use etd_core_api::CoreError;
use etd_core_easytier::plan::{
    Platform, plan_for,
    spec::{Settings, render_toml},
};

fn record(owner: &str, kind: ZoneRecordType, value: &str) -> ZoneRecord {
    ZoneRecord {
        owner: owner.into(),
        r#type: kind as i32,
        value: value.into(),
        ttl_seconds: None,
    }
}

fn zone(records: Vec<ZoneRecord>) -> DnsSpec {
    DnsSpec {
        domain: Some("team.test".into()),
        zones: vec![DnsZone {
            origin: "team.test.".into(),
            ttl_seconds: Some(300),
            records,
        }],
    }
}

fn spec(dns: Option<DnsSpec>) -> etd_contract::NetworkSpec {
    etd_contract::NetworkSpec {
        magic_dns: dns.is_some(),
        dns,
        ..fixtures::no_secret()
    }
}

#[test]
fn kernel_reads_all_record_types_and_ttl_presence_from_launch_file() {
    let a = record("@", ZoneRecordType::A, "192.0.2.1");
    let mut aaaa = record("@", ZoneRecordType::Aaaa, "2001:db8::1");
    aaaa.ttl_seconds = Some(0);
    let mut cname = record("alias", ZoneRecordType::Cname, "@");
    cname.ttl_seconds = Some(i32::MAX as u32);
    for dns in [
        None,
        Some(DnsSpec::default()),
        Some(zone(vec![a, aaaa, cname])),
    ] {
        let settings = Settings::from_spec(&spec(dns.clone())).unwrap();
        let file = render_toml(
            &settings,
            &fixtures::instance(),
            Platform::Linux,
            &fixtures::interface_name(),
        )
        .unwrap();
        let actual = TomlConfig::new_from_str(&file).unwrap().get_dns();
        assert_eq!(actual.is_some(), dns.is_some());
        if let Some(actual) = actual {
            let expected = dns.unwrap();
            assert_eq!(actual.domain, expected.domain);
            let zones = actual.zone.unwrap().items;
            assert_eq!(zones.len(), expected.zones.len());
            if let Some(zone) = zones.first() {
                assert_eq!(zone.ttl, Some(300));
                let rr = &zone.records.as_ref().unwrap().items;
                assert_eq!(
                    rr.iter().map(|r| r.r#type()).collect::<Vec<_>>(),
                    [DnsRecordType::A, DnsRecordType::Aaaa, DnsRecordType::Cname]
                );
                assert_eq!(
                    rr.iter().map(|r| r.ttl).collect::<Vec<_>>(),
                    [None, Some(0), Some(i32::MAX as u32)]
                );
                assert_eq!(rr[2].name, "alias");
                assert_eq!(rr[2].value.as_deref(), Some("@"));
            }
        }
    }
}

fn invalid(dns: DnsSpec, field: &str) {
    assert!(
        matches!(Settings::from_spec(&spec(Some(dns))), Err(CoreError::InvalidSpec(msg)) if msg.starts_with(field))
    );
}

#[test]
fn invalid_records_report_the_field_without_echoing_rdata() {
    use ZoneRecordType::*;
    for (kind, value) in [
        (A, "2001:db8::1"),
        (Aaaa, "192.0.2.1"),
        (Cname, "target extra"),
    ] {
        let dns = zone(vec![record("host", kind, value)]);
        assert!(
            matches!(Settings::from_spec(&spec(Some(dns))), Err(CoreError::InvalidSpec(msg))
            if msg.starts_with("dns.zones[0].records[0].value") && !msg.contains(value))
        );
    }
    let a = record("host", A, "192.0.2.1");
    let mut duplicate = a.clone();
    duplicate.owner = "HOST.TEAM.TEST.".into();
    invalid(
        zone(vec![a.clone(), duplicate]),
        "dns.zones[0].records[1].value",
    );
    let mut mismatch = record("HOST", A, "192.0.2.2");
    mismatch.ttl_seconds = Some(0);
    invalid(
        zone(vec![a.clone(), mismatch]),
        "dns.zones[0].records[1].ttl_seconds",
    );
    invalid(
        zone(vec![a.clone(), record("host", Cname, "@")]),
        "dns.zones[0].records[1].type",
    );
    invalid(
        zone(vec![record("outside.test.", A, "192.0.2.1")]),
        "dns.zones[0].records[0].owner",
    );
    let mut input = zone(vec![a]);
    input.zones.push(DnsZone {
        origin: "TEAM.TEST".into(),
        ..Default::default()
    });
    invalid(input, "dns.zones[1].origin");
    invalid(
        DnsSpec {
            domain: Some(".".into()),
            ..Default::default()
        },
        "dns.domain",
    );
}

#[test]
fn rejects_unknown_types_and_ttls_above_the_wire_maximum() {
    let mut dns = zone(vec![record("@", ZoneRecordType::A, "192.0.2.1")]);
    dns.zones[0].ttl_seconds = Some(1 << 31);
    invalid(dns.clone(), "dns.zones[0].ttl_seconds");
    dns.zones[0].ttl_seconds = None;
    dns.zones[0].records[0].ttl_seconds = Some(u32::MAX);
    invalid(dns.clone(), "dns.zones[0].records[0].ttl_seconds");
    dns.zones[0].records[0].ttl_seconds = None;
    for unknown in [0, 16, -1] {
        dns.zones[0].records[0].r#type = unknown;
        invalid(dns.clone(), "dns.zones[0].records[0].type");
    }
}

#[test]
fn production_plans_accept_dns_only_on_proven_system_releases() {
    for profile in etd_core_easytier::profiles::ALL {
        for (system, mut ctx) in [
            (true, fixtures::ctx(spec(Some(DnsSpec::default())))),
            (false, fixtures::user_ctx(spec(Some(DnsSpec::default())))),
        ] {
            ctx.inputs.core.profile = Some(profile.id.into());
            ctx.inputs.core.proto_revision = profile.revision.into();
            for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
                let result = plan_for(&ctx, platform);
                // Native proofs: Linux x86_64 (topic#118; the host adds the
                // service form and the systemd-resolved prerequisite) and
                // macOS arm64 (topic#120; the host gates the binary and
                // pre-checks /etc/resolver).
                let proven = platform == Platform::Linux && cfg!(target_arch = "x86_64")
                    || platform == Platform::MacOs && cfg!(target_arch = "aarch64");
                if system
                    && proven
                    && *profile == etd_core_easytier::profiles::EASYTIER_2_7_1_0D9C52B
                {
                    assert!(result.is_ok(), "{}", profile.id);
                } else {
                    assert!(
                        matches!(result, Err(CoreError::FeatureRejected {feature, ..}) if feature == capability::CONFIG_DNS),
                        "{} {platform:?}",
                        profile.id
                    );
                }
            }
        }
    }
}

#[test]
fn dns_requires_magic_dns_and_multilabel_suffixes() {
    let mut input = spec(Some(DnsSpec::default()));
    input.magic_dns = false;
    assert!(
        matches!(Settings::from_spec(&input), Err(CoreError::InvalidSpec(msg)) if msg == "dns: Magic DNS must be on")
    );
    for suffix in ["com", "com.", r"one\.label."] {
        let mut dns = zone(vec![]);
        dns.zones[0].origin = suffix.into();
        invalid(
            dns,
            "dns.zones[0].origin: DNS suffix must have at least two labels",
        );
        invalid(
            DnsSpec {
                domain: Some(suffix.into()),
                zones: vec![],
            },
            "dns.domain: DNS suffix must have at least two labels",
        );
    }
}

#[test]
fn publishing_zone_records_preserves_system_dns_intents_and_single_writer_claims() {
    use etd_core_easytier::plan::{classify, effects};

    // Exercise the production predictor under the closed profile gate.
    // The existing platform-specific effects/undo tests cover the legacy flag.
    let mut base = fixtures::ctx(fixtures::no_secret());
    base.inputs.spec.magic_dns = true;
    let settings = Settings::from_spec(&base.inputs.spec).unwrap();
    let mut with_zone = base.clone();
    with_zone.inputs.spec.dns = Some(zone(vec![record("host", ZoneRecordType::A, "192.0.2.1")]));
    let zone_settings = Settings::from_spec(&with_zone.inputs.spec).unwrap();
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
        let classify = |s: &Settings| classify::classify(s, platform, base.inputs.privilege);
        assert_eq!(classify(&settings), classify(&zone_settings));
        // macOS records one resolver file per domain (topic#120); every
        // other intent is unchanged by publishing zone records.
        let split = |effects: Vec<etd_sysfx::EffectIntent>| {
            effects
                .into_iter()
                .partition::<Vec<_>, _>(|e| e.kind != etd_sysfx::EffectKind::MacResolverFile)
        };
        let (plain, files) = split(effects::predict(&base, &settings, platform));
        let (zone_plain, zone_files) =
            split(effects::predict(&with_zone, &zone_settings, platform));
        assert_eq!(plain, zone_plain);
        let paths = |files: Vec<etd_sysfx::EffectIntent>| -> Vec<_> {
            files.into_iter().map(|e| e.key).collect()
        };
        let path = |name: &str| etd_sysfx::ObjectKey::Path {
            path: format!("/etc/resolver/{name}").into(),
        };
        if platform == Platform::MacOs {
            assert_eq!(paths(files), [path("et.net"), path("search.easytier")]);
            assert_eq!(
                paths(zone_files),
                [path("search.easytier"), path("team.test")]
            );
        } else {
            assert!(files.is_empty() && zone_files.is_empty());
        }
    }
}
