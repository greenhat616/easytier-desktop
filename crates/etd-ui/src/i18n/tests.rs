use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[test]
fn system_language_selects_simplified_chinese_by_script_or_region() {
    for tag in [
        "zh-Hans",
        "zh-Hans-CN",
        "zh_CN",
        "ZH-sg",
        "zh",
        "zh_CN.UTF-8",
        "zh_SG@calendar",
        "zh-Hans.UTF-8@variant",
    ] {
        assert_eq!(language(Some(tag)), ZH_CN);
    }
    for tag in [
        None,
        Some(""),
        Some("zh-Hant-CN"),
        Some("zh-TW"),
        Some("zh_TW.UTF-8"),
        Some("de-DE"),
    ] {
        assert_eq!(language(tag), EN);
    }
}

fn placeholders(message: &str) -> BTreeSet<&str> {
    message
        .split("%{")
        .skip(1)
        .map(|s| s.split_once('}').unwrap().0)
        .collect()
}

/// Product terminology in both catalogs. Keys and interpolation names are internal.
#[test]
fn visible_copy_uses_product_terms() {
    let terminology = [
        (
            EN,
            "background service",
            &["host", "hosts", "system service"][..],
        ),
        (EN, "kernel", &["core", "cores", "adapter"][..]),
        (EN, "run", &["epoch", "generation"][..]),
        (
            EN,
            "plain-language status",
            &[
                "rpc",
                "ledger",
                "contract version",
                "backoff",
                "fence",
                "instance",
                "instances",
                "request identifier",
            ][..],
        ),
        (ZH_CN, "后台服务", &["宿主", "系统服务"][..]),
        (ZH_CN, "内核", &["适配器"][..]),
        (
            ZH_CN,
            "用户可见的说明",
            &[
                "epoch",
                "generation",
                "ledger",
                "rpc",
                "adapter",
                "contract version",
                "backoff",
            ][..],
        ),
        (ZH_CN, "运行", &["代次", "台账", "契约版本", "退避"][..]),
    ];
    // A literal executable name may identify a log source. Only that exact name
    // on those keys is exempt; surrounding prose still uses “kernel”.
    let literal_names = [
        ("UI3-logs.stdout", "easytier-core"),
        ("UI3-logs.stderr", "easytier-core"),
    ];
    for (locale, preferred, forbidden) in terminology {
        for (key, value) in messages(locale) {
            let mut visible = value.to_string();
            for parameter in placeholders(&value) {
                visible = visible.replace(&format!("%{{{parameter}}}"), "");
            }
            for (allowed_key, literal) in literal_names {
                if key == allowed_key {
                    visible = visible.replace(literal, "");
                }
            }
            let normalized = visible.to_lowercase();
            let words = normalized
                .split(|ch: char| !ch.is_alphanumeric())
                .collect::<Vec<_>>()
                .join(" ");
            for term in forbidden {
                let found = if locale == EN {
                    format!(" {words} ").contains(&format!(" {term} "))
                } else {
                    normalized.contains(&term.to_lowercase())
                };
                assert!(
                    !found,
                    "{locale} {key}: replace {term:?} with {preferred:?}"
                );
            }
        }
    }
}

fn collect_calls(dir: &Path, used: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_calls(&path, used);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && path.file_name().unwrap() != "tests.rs"
        {
            let source = fs::read_to_string(path).unwrap().replace("\r\n", "\n");
            let source = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            let source = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            // Literal first arguments are required by the translation macro.
            for (index, _) in source.match_indices("t!(") {
                if source[..index].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                let tail = source[index + 3..].trim_start();
                if let Some(literal) = tail.strip_prefix('"') {
                    used.insert(literal.split_once('"').unwrap().0.to_owned());
                }
            }
        }
    }
}

/// Read the flat YAML catalogs independently of rust-i18n's merged fallback.
fn catalog_files(dir: &Path, catalogs: &mut BTreeMap<String, BTreeSet<String>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            catalog_files(&path, catalogs);
            continue;
        }
        if path.extension().is_none_or(|ext| ext != "yml") {
            continue;
        }
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let (package, locale) = stem.rsplit_once('.').unwrap_or(("", stem));
        for required in [EN, ZH_CN] {
            let sibling = path.with_file_name(if package.is_empty() {
                format!("{required}.yml")
            } else {
                format!("{package}.{required}.yml")
            });
            assert!(sibling.is_file(), "missing {}", sibling.display());
        }
        let keys = catalogs.entry(locale.to_owned()).or_default();
        for line in fs::read_to_string(&path).unwrap().lines() {
            if line.is_empty() || line.starts_with(['#', ' ', '\t']) || line == "{}" {
                continue;
            }
            let (key, _) = line.split_once(':').expect("flat YAML translation key");
            assert!(
                package.is_empty()
                    || key.split_once('.').map(|(prefix, _)| prefix) == Some(package),
                "{key} has the wrong prefix in {}",
                path.display()
            );
            assert!(keys.insert(key.to_owned()), "duplicate {key} for {locale}");
        }
    }
}

#[test]
fn catalogs_cover_exactly_the_keys_used_and_preserve_parameters() {
    let mut used = BTreeSet::new();
    collect_calls(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut used,
    );
    let mut files = BTreeMap::new();
    catalog_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("locales"),
        &mut files,
    );
    let locales = rust_i18n::available_locales!();
    for required in [EN, ZH_CN] {
        assert!(
            locales.iter().any(|locale| locale == required),
            "missing locale: {required}"
        );
    }
    for locale in locales {
        let catalog = messages(&locale);
        let keys: BTreeSet<_> = catalog.keys().map(ToString::to_string).collect();
        assert_eq!(
            files.remove::<str>(locale.as_ref()).unwrap(),
            keys,
            "embedded keys for {locale}"
        );
        let missing: Vec<_> = used.difference(&keys).collect();
        let unused: Vec<_> = keys.difference(&used).collect();
        assert!(missing.is_empty(), "missing translations: {missing:?}");
        assert!(unused.is_empty(), "unused translations: {unused:?}");
        for (key, text) in &catalog {
            assert!(!text.trim().is_empty(), "{key}");
            assert_eq!(placeholders(text), placeholders(&ENGLISH[key]), "{key}");
        }
    }
    assert!(
        files.is_empty(),
        "catalogs missing from the embedded locales"
    );
}

#[test]
fn local_config_refusals_have_distinct_actionable_copy() {
    use etd_app::ConfigRejection;
    let reasons = [
        ConfigRejection::UnsupportedRow(etd_contract::capability::CONFIG_ACL.into()),
        ConfigRejection::AclSecretRequired { group: 2 },
        ConfigRejection::AclDeclarationsInvalid,
        ConfigRejection::CatalogUnavailable,
    ];
    let diagnostics = reasons.map(|reason| host::config_rejection(&reason));
    let summaries: BTreeSet<_> = diagnostics
        .iter()
        .map(|diag| diag.summary.as_str())
        .collect();
    assert_eq!(summaries.len(), 4);
    assert!(!summaries.contains(label("error.revision_conflict")));
    assert!(diagnostics[1].summary.contains('2'));
    assert!(diagnostics.iter().all(|diag| diag.details.is_none()));
}

#[test]
fn portal_refusals_identify_the_action_and_device_on_apply_and_start() {
    use etd_app::Failure;
    use etd_client::CallError;
    use etd_contract::{ErrorCode, ErrorDetail, v1::Notice};

    for (message, expected) in [
        (
            "vpn_portal requires a nonempty network secret",
            t!("CB-wg-ui.secret_required").to_owned(),
        ),
        (
            "vpn_portal.devices supports at most 64 devices",
            t!("CB-wg-ui.device_limit").to_owned(),
        ),
        (
            "vpn_portal.devices[1].name must be 1–63 ASCII letters, digits or hyphens, starting and ending with a letter or digit",
            t!(
                "CB-wg-ui.device_error",
                device = 2,
                reason = t!("CB-wg-ui.name_invalid")
            ),
        ),
        (
            "vpn_portal.devices[2].virtual_ipv4_cidr must be a free host address inside the network's IPv4 range",
            t!(
                "CB-wg-ui.device_error",
                device = 3,
                reason = t!("CB-wg-ui.free_address")
            ),
        ),
        (
            "vpn_portal.devices[0].groups[1] must name a group declared in acl.declares",
            t!(
                "CB-wg-ui.device_error",
                device = 1,
                reason = t!("CB-wg-ui.undeclared_group")
            ),
        ),
    ] {
        let message = format!("invalid network spec: {message}");
        let rejected = Failure::Call(CallError::Rejected(ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: message.clone(),
            ..Default::default()
        }));
        let notice = Notice {
            code: "start.refused".into(),
            message,
            ..Default::default()
        };
        for result in [host::failure(&rejected), host::notice(&notice)] {
            assert_eq!(result.summary, expected);
            assert!(result.details.is_none());
        }
    }
}

#[test]
fn admin_refusals_distinguish_list_policy_from_changed_session() {
    use etd_app::{Failure, OperationKind};
    use etd_client::CallError;
    let detail = etd_contract::ErrorDetail {
        code: etd_contract::ErrorCode::InvalidSpec as i32,
        message: "service policy rejected the proposed roles".into(),
        ..Default::default()
    };
    let cause = Failure::Call(CallError::Rejected(detail.clone()));
    let list = host::operation_failure(OperationKind::SetAllowList, &cause, &Default::default());
    assert_eq!(list.summary, label("UI3-admin.access.invalid_list"));
    assert_eq!(list.details, Some(detail.message));
    assert_eq!(
        host::operation_failure(OperationKind::Apply, &cause, &Default::default()),
        host::failure(&cause)
    );
    for kind in [OperationKind::SetAllowList, OperationKind::PurgeAllData] {
        assert_eq!(
            host::operation_failure(
                kind,
                &Failure::Call(CallError::SessionChanged),
                &Default::default()
            )
            .summary,
            label("error.session_changed")
        );
    }
}

#[test]
fn port_forward_conflicts_use_the_holding_network_name() {
    let resource = "tcp-forward/127.0.0.1:80";
    let holder = etd_contract::InstanceId("holding-id".into());
    let mut entry = etd_app::InstanceEntry::new(holder.clone());
    entry.desired = Some(etd_contract::v1::DesiredInstance {
        spec: Some(etd_contract::NetworkSpec {
            display_name: "Workshop".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut store = etd_app::StateStore::default();
    store.instances.insert(holder.clone(), entry);
    let expected = t!(
        "POLISH.held",
        feature = t!("POLISH.forward", endpoint = "127.0.0.1:80"),
        network = "Workshop"
    );
    let wait = format!("waiting for {resource}, held by instance {holder}");
    assert_eq!(
        host::start_wait(&wait, &store).as_deref(),
        Some(expected.as_str())
    );
    for (message, instance_id) in [
        (
            format!("{resource} is already used by instance {holder}"),
            "requester".into(),
        ),
        ("Single-writer feature already in use".into(), holder.0),
    ] {
        let failure =
            etd_app::Failure::Call(etd_client::CallError::Rejected(etd_contract::ErrorDetail {
                code: etd_contract::ErrorCode::SingleWriterTaken as i32,
                features: vec![resource.into()],
                message,
                instance_id,
                ..Default::default()
            }));
        assert_eq!(
            host::operation_failure(etd_app::OperationKind::Apply, &failure, &store).summary,
            expected
        );
    }
}

#[test]
fn exclusive_feature_and_unknown_code_are_visible_in_the_summary() {
    let rejected = |code, features| {
        host::failure(&etd_app::Failure::Call(etd_client::CallError::Rejected(
            etd_contract::ErrorDetail {
                code,
                features,
                message: "original diagnostic".into(),
                ..Default::default()
            },
        )))
    };
    let conflict = rejected(
        etd_contract::ErrorCode::SingleWriterTaken as i32,
        vec!["magic_dns".into()],
    );
    assert!(
        conflict
            .summary
            .contains(label("UI3-editor.enable_magic_dns"))
    );
    assert_eq!(conflict.details.as_deref(), Some("original diagnostic"));
    let unknown = rejected(8765, vec![]);
    assert!(unknown.summary.contains("8765"));
    assert_eq!(unknown.details, conflict.details);
}

#[test]
fn console_level_prerequisite_explains_how_to_recover_on_both_start_paths() {
    use etd_contract::{ErrorCode, ErrorDetail, capability::CONFIG_CONSOLE_LOG_LEVEL, v1::Notice};
    let reason =
        format!("{CONFIG_CONSOLE_LOG_LEVEL}: requires the verified system service release");
    let failure = etd_app::Failure::Call(etd_client::CallError::Rejected(ErrorDetail {
        code: ErrorCode::FeatureRejected as i32,
        features: vec![CONFIG_CONSOLE_LOG_LEVEL.into()],
        message: reason.clone(),
        ..Default::default()
    }));
    // A manual Start can reject the saved row during its capability check,
    // before the planner attaches a feature-prefixed message.
    let preflight = etd_app::Failure::Call(etd_client::CallError::Rejected(ErrorDetail {
        code: ErrorCode::FeatureRejected as i32,
        features: vec![CONFIG_CONSOLE_LOG_LEVEL.into()],
        ..Default::default()
    }));
    for kind in [
        etd_app::OperationKind::Start,
        etd_app::OperationKind::RetryStart,
    ] {
        assert_eq!(
            host::operation_failure(kind, &preflight, &Default::default()).summary,
            label("error.console_log_level")
        );
    }
    assert_eq!(
        host::failure(&preflight).summary,
        label("error.feature_rejected")
    );
    let notice = Notice {
        code: "start.refused".into(),
        message: reason,
        ..Default::default()
    };
    assert_eq!(
        host::failure(&failure).summary,
        label("error.console_log_level")
    );
    assert_eq!(host::notice(&notice), host::failure(&failure));
    assert_eq!(
        host::notice(&Notice {
            message: "config.console_log_level_other: unsupported".into(),
            ..notice
        })
        .summary,
        label("notice.start_refused")
    );
}

#[test]
fn dns_resolver_prerequisite_is_identified_in_calls_and_start_notices() {
    use etd_contract::{ErrorCode, ErrorDetail, capability::CONFIG_DNS, v1::Notice};
    let message = "config.dns: requires systemd-resolved in the system DNS query path";
    let rejected = |reason: &str| {
        host::failure(&etd_app::Failure::Call(etd_client::CallError::Rejected(
            ErrorDetail {
                code: ErrorCode::FeatureRejected as i32,
                features: vec![CONFIG_DNS.into()],
                message: reason.into(),
                ..Default::default()
            },
        )))
    };
    let refusal = rejected(message);
    assert_eq!(refusal.summary, t!("CB-dns-ui.system_resolver"));
    assert_eq!(
        host::notice(&Notice {
            code: "start.refused".into(),
            message: message.into(),
            ..Default::default()
        }),
        refusal
    );
    assert_eq!(
        rejected("config.dns: requires the system service host").summary,
        t!("error.feature_rejected")
    );
}

#[test]
fn named_acl_rule_refusals_identify_the_condition_even_without_a_location() {
    use etd_contract::{ErrorCode, ErrorDetail};
    for (feature, field, label, reason) in [
        (
            "config.acl.destination_groups",
            "destination_groups",
            t!("CB-acl.dst_groups"),
            t!("CB-acl.unsupported_condition"),
        ),
        (
            "config.acl.source_ports",
            "source_ports",
            t!("CB-acl.src_ports"),
            t!("CB-acl.unsupported_condition"),
        ),
        (
            "config.acl.outbound_protocol",
            "protocol",
            t!("CC-ui.protocol"),
            t!("CB-acl.outbound_tcp_only"),
        ),
        (
            "config.acl.forward_protocol",
            "protocol",
            t!("CC-ui.protocol"),
            t!("CB-acl.forward_tcp_only"),
        ),
    ] {
        let detail = ErrorDetail {
            code: ErrorCode::FeatureRejected as i32,
            features: vec![feature.into()],
            ..Default::default()
        };
        let expected = t!("CB-acl.field_error", field = label, reason = reason);
        assert_eq!(acl::Issue::parse(&detail).unwrap().message(), expected);
        let located = ErrorDetail {
            message: format!("{feature}: acl.chains[1].rules[2].{field} opaque reason"),
            ..detail
        };
        let cause = etd_app::Failure::Call(etd_client::CallError::Rejected(located));
        assert_eq!(
            host::failure(&cause).summary,
            t!("CB-acl.rule_error", chain = 2, rule = 3, reason = expected)
        );
    }
}

#[test]
fn macos_inbound_icmp_refusal_is_named_without_a_location() {
    let detail = etd_contract::ErrorDetail {
        code: etd_contract::ErrorCode::FeatureRejected as i32,
        features: vec!["config.acl.inbound_icmp".into()],
        message: "config.acl.inbound_icmp: an in chain that can drop ICMP is not verified on macOS"
            .into(),
        ..Default::default()
    };
    assert_eq!(
        acl::Issue::parse(&detail).unwrap().message(),
        t!(
            "CB-acl.field_error",
            field = t!("UI3-editor.field.acl"),
            reason = t!("CB-acl.inbound_icmp")
        )
    );
}

#[test]
fn default_action_refusal_locates_the_chain_without_inventing_a_rule() {
    let detail = etd_contract::ErrorDetail {
        code: etd_contract::ErrorCode::FeatureRejected as i32,
        features: vec!["config.acl.chain_default".into()],
        message: "config.acl.chain_default: acl.chains[0].default_action must be Allow in an out or forward chain".into(),
        ..Default::default()
    };
    let field = t!(
        "CB-acl.field_error",
        field = t!("CB-acl.default_action"),
        reason = t!("CB-acl.default_allow_only")
    );
    assert_eq!(
        acl::Issue::parse(&detail).unwrap().message(),
        t!("CB-acl.chain_error", chain = 1, reason = field)
    );
}

#[test]
fn host_rejections_keep_the_originating_reason_and_feature_labels() {
    let failure =
        etd_app::Failure::Call(etd_client::CallError::Rejected(etd_contract::ErrorDetail {
            code: etd_contract::ErrorCode::FeatureRejected as i32,
            message: "driver unavailable".into(),
            features: vec!["magic_dns".into(), "future_feature".into()],
            ..Default::default()
        }));
    let text = host::failure(&failure);
    assert_eq!(text.summary, label("error.feature_rejected"));
    let text = text.details.unwrap();
    assert!(text.contains("driver unavailable"));
    assert!(text.contains(label("UI3-editor.enable_magic_dns")));
    assert!(text.contains("future_feature"));
    let notice = etd_contract::v1::Notice {
        code: "future.notice".into(),
        message: "original detail".into(),
        ..Default::default()
    };
    let text = host::notice(&notice);
    assert_eq!(text.summary, label("notice.unknown"));
    let text = text.details.unwrap();
    assert!(text.contains("[future.notice] original detail"));
}

#[test]
fn reclaim_notes_translate_the_failure_and_keep_the_original_in_details() {
    assert!(
        include_str!("../../../etd-sysfx/src/engine/mod.rs")
            .contains(r#"format!("sweep failed: {e}")"#),
        "sweep note producer changed"
    );
    for (reason, key) in [
        ("fw_timeout:", "UI3-reclaim.sweep.timeout"),
        ("fw_list_incomplete:", "UI3-reclaim.sweep.incomplete"),
        ("future_reason", "UI3-reclaim.sweep.firewall"),
    ] {
        let message = format!(
            "sweep failed: indeterminate: Windows sweep class firewall failed: {reason} build=26300: rule=\"fw_service_stopped build=7\""
        );
        let notice = etd_contract::v1::Notice {
            code: "reclaim.note".into(),
            message: message.clone(),
            ..Default::default()
        };
        let diagnostic = host::notice(&notice);
        assert_eq!(
            diagnostic.summary,
            t!(
                "UI3-reclaim.sweep.on_build",
                summary = label(key),
                build = "26300"
            )
        );
        assert_eq!(diagnostic.details.as_deref(), Some(message.as_str()));
    }
}

#[test]
fn cleanup_summary_limits_its_claim_to_the_ledger_that_was_checked() {
    use etd_app::{
        cleanup_report::{Cause, CauseClass, CleanupReport},
        launcher_session::CleanupError,
    };
    for (own_ledger_only, omitted, class, closed) in [
        (true, 0, CauseClass::SweepUnverified, true),
        (false, 0, CauseClass::SweepUnverified, false),
        (true, 1, CauseClass::SweepUnverified, false),
        (true, 0, CauseClass::Refused, false),
        (true, 0, CauseClass::OpenRecord, false),
    ] {
        let cause = Cause {
            class,
            text: "original host report".into(),
            component: Some("firewall".into()),
            reason: Some("fw_timeout".into()),
            windows_build: None,
            subject: None,
        };
        let error = CleanupError::Failed {
            code: 1,
            report: Some(CleanupReport {
                causes: vec![cause],
                omitted,
                own_ledger_only,
                left_in_place: Default::default(),
                firewall_fallback: None,
            }),
        };
        let diagnostic = cleanup::failure(&error);
        assert_eq!(
            diagnostic.summary.contains(label("session.records_closed")),
            closed
        );
        assert_eq!(
            diagnostic
                .summary
                .contains(label("UI3-reclaim.sweep.timeout")),
            class == CauseClass::SweepUnverified
        );
        assert!(!diagnostic.summary.contains("original host report"));
        assert!(diagnostic.details.unwrap().contains("original host report"));
    }
}

#[test]
fn completed_cleanup_distinguishes_shared_drivers_from_unproven_items() {
    use etd_app::{
        cleanup_report::{LeftInPlace, LeftItem, LeftStanding, MAX_DETAILS},
        launcher_session::CleanupDone,
    };
    let mut items = vec![
        LeftItem {
            standing: LeftStanding::PreexistingDriver,
            text: "driver".into(),
        };
        MAX_DETAILS
    ];
    items.push(LeftItem {
        standing: LeftStanding::NotProvenOurs,
        text: "extra item".into(),
    });
    let diagnostic = cleanup::done(&CleanupDone {
        left_in_place: LeftInPlace { items, omitted: 2 },
        firewall_fallback: None,
    });
    assert!(
        diagnostic
            .summary
            .contains(&t!("session.shared", count = MAX_DETAILS))
    );
    assert!(
        diagnostic
            .summary
            .contains(&t!("session.unproven", count = 1))
    );
    assert!(
        diagnostic
            .summary
            .contains(&t!("session.more_items", count = 2))
    );
    let details = diagnostic.details.unwrap();
    assert_eq!(details.lines().count(), MAX_DETAILS + 1);
    assert!(details.ends_with(&t!("session.more_items", count = 3)));
}

#[test]
fn powershell_cleanup_distinguishes_failure_modes_and_retains_report_details() {
    use etd_app::{
        cleanup_report::{Cause, CauseClass, CleanupReport},
        launcher_session::{CleanupDone, CleanupError},
    };
    let fallback =
        "Firewall rules were handled through PowerShell on this Windows version: worker details";
    let fallback_detail = t!(
        "UI3-reclaim.sweep.powershell_used",
        description = "worker details"
    );
    let done = cleanup::done(&CleanupDone {
        firewall_fallback: Some(fallback.into()),
        ..Default::default()
    });
    assert_eq!(done.details.as_deref(), Some(fallback_detail.as_str()));
    assert!(!done.summary.contains(fallback));
    assert!(cleanup::done(&CleanupDone::default()).details.is_none());

    for (reason, detail, key) in [
        (
            "fw_powershell_failed",
            "the host ended PowerShell while this firewall operation ran",
            "UI3-reclaim.sweep.powershell_stopped",
        ),
        (
            "fw_powershell_failed",
            "pwsh.exe is not started: directory verification failed",
            "UI3-reclaim.sweep.powershell_verification",
        ),
        (
            "fw_powershell_failed",
            "access denied",
            "UI3-reclaim.sweep.powershell_failed",
        ),
        (
            "fw_timeout",
            "PowerShell did not answer in time",
            "UI3-reclaim.sweep.powershell_timeout",
        ),
        ("fw_timeout", "no answer", "UI3-reclaim.sweep.timeout"),
    ] {
        // Text in the rule name cannot turn an ordinary failure into a
        // verification failure, or a native timeout into a PowerShell timeout.
        let raw = format!(
            r#"sweep failed: Windows sweep class firewall failed: {reason} rule="PowerShell: X is not started: Y": {detail}"#
        );
        let notice = host::notice(&etd_contract::v1::Notice {
            code: "reclaim.note".into(),
            message: raw.clone(),
            ..Default::default()
        });
        assert_eq!(notice.summary, label(key));
        assert_eq!(notice.details.as_deref(), Some(raw.as_str()));

        let error = CleanupError::Failed {
            code: 1,
            report: Some(CleanupReport {
                causes: vec![Cause {
                    class: CauseClass::SweepUnverified,
                    text: raw.clone(),
                    component: Some("firewall".into()),
                    reason: Some(reason.into()),
                    windows_build: None,
                    subject: None,
                }],
                omitted: 0,
                own_ledger_only: false,
                left_in_place: Default::default(),
                firewall_fallback: Some(fallback.into()),
            }),
        };
        let diagnostic = cleanup::failure(&error);
        assert_eq!(diagnostic.summary, label(key));
        let details = diagnostic.details.unwrap();
        assert!(details.contains(&raw));
        assert_eq!(details.lines().last(), Some(fallback_detail.as_str()));
    }
}

#[test]
fn local_failures_have_specific_localized_reasons_and_client_prose_is_not_matched() {
    use etd_app::{Failure, LocalFailure};
    use etd_client::CallError;

    for (reason, key) in [
        (LocalFailure::HostNotReady, "error.host_not_ready"),
        (LocalFailure::AllowListChanged, "error.allow_list_changed"),
        (
            LocalFailure::OtherNetworkChanged,
            "error.other_network_changed",
        ),
        (
            LocalFailure::PreviousRoomChanged,
            "error.previous_room_changed",
        ),
        (LocalFailure::NotConnected, "error.not_connected"),
        (LocalFailure::LogsEnded, "error.logs_ended"),
        (
            LocalFailure::ReceiptHostChanged,
            "error.receipt_host_changed",
        ),
        (LocalFailure::Timeout, "error.timeout"),
    ] {
        let diagnostic = host::failure(&Failure::Local(reason));
        assert_eq!(diagnostic.summary, label(key));
        assert_ne!(diagnostic.summary, label("error.unreachable"));
        assert_eq!(diagnostic.details, None);
    }

    for (error, key) in [
        (
            CallError::Unavailable("socket closed".into()),
            "error.unreachable",
        ),
        // The client owns its deadline encoding and classifier; the UI
        // retains the distinction from genuine loss of connection.
        (
            CallError::Unavailable("connecting timed out".into()),
            "error.timeout",
        ),
        (
            CallError::Unavailable("Apply timed out".into()),
            "error.timeout",
        ),
        (
            CallError::Unavailable("another operation timed out".into()),
            "error.unreachable",
        ),
        (
            CallError::Unavailable("the host did not answer in time".into()),
            "error.unreachable",
        ),
        (
            CallError::Transport("DeadlineExceeded: expired".into()),
            "error.timeout",
        ),
        (
            CallError::Transport("Internal: framing".into()),
            "error.transport",
        ),
    ] {
        let diagnostic = host::failure(&Failure::Call(error.clone()));
        assert_eq!(diagnostic.summary, label(key));
        assert_eq!(diagnostic.details, Some(error.to_string()));
    }
}
