//! Field-proven operation rows shared by catalog, selected and running profiles.
use etd_contract::{
    HostMode, capability,
    v1::{CoreEntry, CoreSupport},
};

pub(crate) const ROWS: &[&str] = &[
    capability::QUERY_NODES,
    capability::QUERY_ROUTES,
    capability::QUERY_TRAFFIC,
    capability::QUERY_LOCAL_NODE,
    capability::QUERY_CONNECTIONS,
    capability::QUERY_PROXY_SESSIONS,
    capability::TOML_IMPORT,
    capability::TOML_COMMIT,
    capability::TOML_EXPORT,
    capability::EVENTS_KERNEL,
];
/// Configuration rows proven only for an exact release binary on the service
/// host. The catalog and the running profile use the same per-target grant.
pub(crate) const RELEASE_ONLY_ROWS: &[&str] = &[
    capability::CONFIG_CONSOLE_LOG_LEVEL,
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
    // NAT rows, Linux x86_64 (topic#128).
    capability::CONFIG_MAPPED_LISTENERS,
    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
    capability::CONFIG_DISABLE_UPNP,
    capability::CONFIG_PORT_WHITELIST,
];
/// WireGuard portal operations, offered on the service host with an entry
/// that keeps the proven portal row (topic#118 msg#4100).
pub(crate) const PORTAL_ROWS: &[&str] = &[
    capability::PORTAL_CLAIM_CLIENT,
    capability::PORTAL_REGENERATE_KEY,
];
const RELEASE_SHA256: &str = "442d846bae32b644b42e69edbc15080c31ca0c5ae078e8e593d61b5ecf38114f";

const WINDOWS_X64_KEY_SHA256: &str =
    "f0ebba93149fad5f520b9f35486f97459e5cbc949a70b9617b051e7e5260daa9";
const WINDOWS_X64_BATCH_B_ROWS: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
    // NAT rows (topic#128): the whitelist native, the rest on the Linux
    // native proof plus render tests (human ruling msg#4701).
    capability::CONFIG_MAPPED_LISTENERS,
    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
    capability::CONFIG_DISABLE_UPNP,
    capability::CONFIG_PORT_WHITELIST,
];
const MACOS_ARM64_KEY_SHA256: &str =
    "08824503bdea341015ce9dbfed3153c953ee933a595f217063fb7010f205cb77";
/// Release-only rows proven on macOS arm64 (topic#120).
const MACOS_ARM64_RELEASE_ROWS: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
    // NAT rows (topic#128), as on Windows.
    capability::CONFIG_MAPPED_LISTENERS,
    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
    capability::CONFIG_DISABLE_UPNP,
    capability::CONFIG_PORT_WHITELIST,
];

/// Whether `sha256` is the exact macOS arm64 release binary (Magic DNS,
/// topic#120).
pub(crate) fn macos_arm64_release(sha256: &[u8; 32]) -> bool {
    let digest: String = sha256.iter().map(|b| format!("{b:02x}")).collect();
    digest == MACOS_ARM64_KEY_SHA256
}
pub(crate) const KEY_ROWS: &[&str] = &[
    capability::CONFIG_SECURE_MODE,
    capability::CONFIG_CREDENTIAL,
    capability::CONFIG_MANAGED_CREDENTIALS,
];

pub(crate) fn supported_host(mode: HostMode) -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64")) && mode == HostMode::Service
}

pub(crate) fn eligible(mode: HostMode, entry: &CoreEntry) -> bool {
    supported_host(mode) && profiled_release(entry, RELEASE_SHA256)
}

fn profiled_release(entry: &CoreEntry, sha256: &str) -> bool {
    entry.support() == CoreSupport::Profiled
        && entry.version == "2.7.1"
        && entry.proto_revision == "0d9c52b1"
        && entry.sha256 == sha256
}

/// The release-only rows this entry's exact binary proves on this build
/// target, on the service host.
fn proven_release_rows(mode: HostMode, entry: &CoreEntry) -> &'static [&'static str] {
    if mode != HostMode::Service {
        &[]
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && profiled_release(entry, RELEASE_SHA256)
    {
        RELEASE_ONLY_ROWS
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64"))
        && profiled_release(entry, MACOS_ARM64_KEY_SHA256)
    {
        MACOS_ARM64_RELEASE_ROWS
    } else if cfg!(all(windows, target_arch = "x86_64"))
        && profiled_release(entry, WINDOWS_X64_KEY_SHA256)
    {
        WINDOWS_X64_BATCH_B_ROWS
    } else {
        &[]
    }
}

pub(crate) fn restrict_release_rows(mode: HostMode, entry: &mut CoreEntry) {
    let proven = proven_release_rows(mode, entry);
    entry
        .config_capabilities
        .retain(|row| !RELEASE_ONLY_ROWS.contains(&row.as_str()) || proven.contains(&row.as_str()));
}

pub(crate) fn for_entry(mode: HostMode, mut entry: CoreEntry) -> CoreEntry {
    restrict_release_rows(mode, &mut entry);
    let key_digest = if cfg!(all(windows, target_arch = "x86_64")) {
        Some(WINDOWS_X64_KEY_SHA256)
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(MACOS_ARM64_KEY_SHA256)
    } else {
        None
    };
    if cfg!(any(windows, target_os = "macos"))
        && !(mode == HostMode::Service
            && key_digest.is_some_and(|sha| profiled_release(&entry, sha)))
    {
        entry
            .config_capabilities
            .retain(|row| !KEY_ROWS.contains(&row.as_str()));
    }
    if eligible(mode, &entry) {
        entry
            .operation_capabilities
            .extend(ROWS.iter().map(|s| (*s).to_owned()));
    }
    // The portal row survives restrict_release_rows only where it is proven.
    if mode == HostMode::Service
        && entry
            .config_capabilities
            .iter()
            .any(|row| row == capability::CONFIG_VPN_PORTAL)
    {
        entry
            .operation_capabilities
            .extend(PORTAL_ROWS.iter().map(|s| (*s).to_owned()));
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proven_windows_key_digest_matches_the_bundled_executable() {
        let expected = format!("x86_64-pc-windows-msvc 2.7.1 {WINDOWS_X64_KEY_SHA256}");
        let lock = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../etd-host/cores.lock"
        ));
        assert!(lock.lines().any(|line| line == expected));
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn keys_require_the_proven_service_bundle() {
        let release = CoreEntry {
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: if cfg!(windows) {
                WINDOWS_X64_KEY_SHA256
            } else {
                MACOS_ARM64_KEY_SHA256
            }
            .into(),
            support: CoreSupport::Profiled as i32,
            config_capabilities: KEY_ROWS.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let rows = |mode, entry| for_entry(mode, entry).config_capabilities;
        if cfg!(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )) {
            assert_eq!(rows(HostMode::Service, release.clone()), KEY_ROWS);
        } else {
            assert!(rows(HostMode::Service, release.clone()).is_empty());
        }
        for mode in [
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            assert!(rows(mode, release.clone()).is_empty());
        }
        for other in [
            CoreEntry {
                sha256: RELEASE_SHA256.into(),
                ..release.clone()
            },
            CoreEntry {
                version: "2.7.2".into(),
                ..release.clone()
            },
            CoreEntry {
                proto_revision: "c97f36b".into(),
                ..release.clone()
            },
            CoreEntry {
                support: CoreSupport::Rejected as i32,
                ..release
            },
        ] {
            assert!(rows(HostMode::Service, other).is_empty());
        }
    }

    #[test]
    fn operations_require_the_exact_service_release() {
        let release = CoreEntry {
            support: CoreSupport::Profiled as i32,
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: RELEASE_SHA256.into(),
            config_capabilities: vec![capability::CONFIG_CONSOLE_LOG_LEVEL.into()],
            ..Default::default()
        };
        let service = for_entry(HostMode::Service, release.clone());
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(
                service.config_capabilities,
                [capability::CONFIG_CONSOLE_LOG_LEVEL]
            );
            let expected = [
                capability::TOML_IMPORT,
                capability::TOML_COMMIT,
                capability::TOML_EXPORT,
                capability::EVENTS_KERNEL,
                capability::QUERY_NODES,
                capability::QUERY_ROUTES,
                capability::QUERY_TRAFFIC,
                capability::QUERY_LOCAL_NODE,
                capability::QUERY_CONNECTIONS,
                capability::QUERY_PROXY_SESSIONS,
            ];
            assert_eq!(service.operation_capabilities.len(), expected.len());
            assert!(expected.iter().all(|row| {
                service
                    .operation_capabilities
                    .iter()
                    .any(|actual| actual == *row)
            }));
        } else {
            assert!(service.config_capabilities.is_empty());
            assert!(service.operation_capabilities.is_empty());
        }
        for mode in [
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            let entry = for_entry(mode, release.clone());
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
        for entry in [
            CoreEntry {
                sha256: "different".into(),
                ..release.clone()
            },
            CoreEntry {
                proto_revision: "c97f36b".into(),
                ..release.clone()
            },
            CoreEntry {
                version: "2.7.2".into(),
                ..release.clone()
            },
            CoreEntry {
                support: CoreSupport::LifecycleOnly as i32,
                ..release
            },
        ] {
            let entry = for_entry(HostMode::Service, entry);
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
    }

    #[test]
    fn batch_b_rows_and_portal_operations_need_the_release_on_the_service_host() {
        let batch_b = [
            capability::CONFIG_ACL,
            capability::CONFIG_DNS,
            capability::CONFIG_VPN_PORTAL,
        ];
        let release = CoreEntry {
            support: CoreSupport::Profiled as i32,
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: RELEASE_SHA256.into(),
            config_capabilities: batch_b.iter().map(|r| (*r).to_owned()).collect(),
            ..Default::default()
        };
        let service = for_entry(HostMode::Service, release.clone());
        let supported = cfg!(all(target_os = "linux", target_arch = "x86_64"));
        assert_eq!(
            service.config_capabilities.len(),
            if supported { 3 } else { 0 }
        );
        for row in PORTAL_ROWS {
            assert_eq!(
                service.operation_capabilities.iter().any(|r| r == row),
                supported
            );
        }
        // Without the portal row: no portal operations.
        let no_portal = for_entry(
            HostMode::Service,
            CoreEntry {
                config_capabilities: vec![capability::CONFIG_ACL.into()],
                ..release.clone()
            },
        );
        assert!(
            no_portal
                .operation_capabilities
                .iter()
                .all(|r| !PORTAL_ROWS.contains(&r.as_str()))
        );
        for (mode, entry) in [
            (HostMode::ElevatedSession, release.clone()),
            (HostMode::User, release.clone()),
            (
                HostMode::Service,
                CoreEntry {
                    sha256: "different".into(),
                    ..release
                },
            ),
        ] {
            let entry = for_entry(mode, entry);
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
    }
    #[test]
    fn windows_batch_b_rows_require_the_pinned_service_release() {
        let core = CoreEntry {
            support: CoreSupport::Profiled as i32,
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: WINDOWS_X64_KEY_SHA256.into(),
            config_capabilities: RELEASE_ONLY_ROWS.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let service = for_entry(HostMode::Service, core.clone());
        if cfg!(all(windows, target_arch = "x86_64")) {
            assert_eq!(
                service.config_capabilities,
                [
                    capability::CONFIG_ACL,
                    capability::CONFIG_DNS,
                    capability::CONFIG_VPN_PORTAL,
                    capability::CONFIG_MAPPED_LISTENERS,
                    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
                    capability::CONFIG_DISABLE_UPNP,
                    capability::CONFIG_PORT_WHITELIST
                ]
            );
            assert_eq!(service.operation_capabilities, PORTAL_ROWS);
        } else {
            assert!(
                service.config_capabilities.is_empty() && service.operation_capabilities.is_empty()
            );
        }
        for (mode, entry) in [
            (HostMode::User, core.clone()),
            (HostMode::ElevatedSession, core.clone()),
            (
                HostMode::Service,
                CoreEntry {
                    sha256: "different".into(),
                    ..core.clone()
                },
            ),
            (
                HostMode::Service,
                CoreEntry {
                    proto_revision: "different".into(),
                    ..core.clone()
                },
            ),
            (
                HostMode::Service,
                CoreEntry {
                    support: CoreSupport::LifecycleOnly as i32,
                    ..core
                },
            ),
        ] {
            let gated = for_entry(mode, entry);
            assert!(
                gated.config_capabilities.is_empty() && gated.operation_capabilities.is_empty()
            );
        }
    }

    #[test]
    fn macos_arm64_release_keeps_batch_b_but_not_the_log_level() {
        let rows = RELEASE_ONLY_ROWS;
        let release = CoreEntry {
            support: CoreSupport::Profiled as i32,
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: MACOS_ARM64_KEY_SHA256.into(),
            config_capabilities: rows.iter().map(|r| (*r).to_owned()).collect(),
            ..Default::default()
        };
        let service = for_entry(HostMode::Service, release.clone());
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(
                service.config_capabilities,
                [
                    capability::CONFIG_ACL,
                    capability::CONFIG_DNS,
                    capability::CONFIG_VPN_PORTAL,
                    capability::CONFIG_MAPPED_LISTENERS,
                    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
                    capability::CONFIG_DISABLE_UPNP,
                    capability::CONFIG_PORT_WHITELIST
                ]
            );
            // Portal operations only: no diagnostics, TOML or kernel events.
            assert_eq!(service.operation_capabilities, PORTAL_ROWS);
        } else {
            assert!(service.config_capabilities.is_empty());
            assert!(service.operation_capabilities.is_empty());
        }
        for mode in [HostMode::ElevatedSession, HostMode::User] {
            let entry = for_entry(mode, release.clone());
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
    }
}
