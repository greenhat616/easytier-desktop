//! Adapter profiles (2.7.1-c97f36b, 2.7.1-0d9c52b). Owned by E1.
//!
//! A profile pairs one exact kernel build with what the adapter knows about
//! it: how its configuration is written, which side effects it causes and
//! whether its deny-all management configuration has been verified. A kernel
//! that matches no profile runs lifecycle-only on a user host and is refused
//! on a privileged one.
use crate::plan::Platform;
use etd_contract::capability;
use etd_core_api::{AdapterProfile, CoreDescriptor, Privilege};

/// What this crate knows about one kernel build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Stable id, `<version>-<short revision>`; persisted in `CoreRef`.
    pub id: &'static str,
    /// Kernel version as `--version` prints it (`CARGO_PKG_VERSION`).
    pub version: &'static str,
    /// Upstream commit the build comes from (full hash).
    pub revision: &'static str,
    /// Deny-all management whitelist verified by privileged tests. Until
    /// then a `DenyAll` guard cannot be planned (v7 fence step 4).
    pub deny_all_verified: bool,
}

/// Upstream `c97f36b` (2026-11-24, workspace version 2.7.1).
pub const EASYTIER_2_7_1_C97F36B: Profile = Profile {
    id: "2.7.1-c97f36b",
    version: "2.7.1",
    revision: crate::PROTOTYPE_REVISION,
    deny_all_verified: false,
};

/// Upstream release `v2.7.1` (`0d9c52b`, 2026-11-15), the bundled kernel
/// (`packaging/cores.toml`). Its management proto, CLI and TOML schema are
/// byte-identical to `c97f36b`, so it shares that profile's planning.
pub const EASYTIER_2_7_1_0D9C52B: Profile = Profile {
    id: "2.7.1-0d9c52b",
    version: "2.7.1",
    revision: "0d9c52b169dc2112687ddefcf571cd01d383193c",
    deny_all_verified: false,
};

/// Exact profiles with a non-persisting runtime patch transport. Both 2.7.1
/// profiles persist the complete TOML before applying a PatchConfig change.
pub const MEMORY_ONLY_PATCH_PROFILES: &[&str] = &[];

/// Every profile this adapter ships, newest last. `c97f36b` stays for the
/// source-built development kernels the existing fixtures and privileged
/// suites pin; release packaging trusts only `cores.lock` digests.
pub const ALL: &[Profile] = &[EASYTIER_2_7_1_C97F36B, EASYTIER_2_7_1_0D9C52B];

/// Shortest revision prefix accepted as a match (git's default abbreviation).
const MIN_REVISION_PREFIX: usize = 7;

impl Profile {
    /// Exact pairing: same version, and the descriptor's revision is a
    /// prefix (at least seven hex digits) of the profile's full revision.
    pub fn matches(&self, core: &CoreDescriptor) -> bool {
        let revision = core.proto_revision.to_ascii_lowercase();
        core.version == self.version
            && revision.len() >= MIN_REVISION_PREFIX
            && revision.bytes().all(|b| b.is_ascii_hexdigit())
            && self.revision.starts_with(&revision)
    }

    pub fn adapter_profile(&self) -> AdapterProfile {
        AdapterProfile {
            id: self.id.to_owned(),
            deny_all_verified: self.deny_all_verified,
        }
    }
}

/// The profile paired with exactly this kernel, if any.
pub fn profile_for(core: &CoreDescriptor) -> Option<AdapterProfile> {
    find(core).map(|profile| profile.adapter_profile())
}

/// Profile matching a descriptor.
pub fn find(core: &CoreDescriptor) -> Option<&'static Profile> {
    ALL.iter().find(|profile| profile.matches(core))
}

/// Profile by its persisted id.
pub fn by_id(id: &str) -> Option<&'static Profile> {
    ALL.iter().find(|profile| profile.id == id)
}

// Rows verified independently of host privilege for both exact profiles.
const VERIFIED_ROWS: &[&str] = &[
    capability::CONFIG_DHCP_IPV4_CIDR,
    capability::CONFIG_DEFAULT_PROTOCOL,
    capability::CONFIG_STUN_SERVERS,
    capability::CONFIG_P2P_POLICY,
    capability::CONFIG_DISABLE_RELAY_DATA,
    capability::CONFIG_PREFER_PEER_RELAY,
    capability::CONFIG_RELAY_NETWORK_WHITELIST,
    capability::CONFIG_FOREIGN_RELAY_CONTROLS,
    capability::CONFIG_INSTANCE_RECV_BPS_LIMIT,
    capability::CONFIG_MULTI_THREAD_COUNT,
    capability::CONFIG_ENCRYPTION_ALGORITHM,
    capability::CONFIG_DISABLE_KCP_INPUT,
    capability::CONFIG_DISABLE_QUIC_INPUT,
    capability::CONFIG_UDP_FEC,
    capability::CONFIG_PROXY_NETWORK_MAPPING,
];

// Native runner proof covers IPv6 and manual routes for the exact bundled
// System release. Manual routes additionally require a Service host (the host
// layer knows its form); Windows render evidence is accepted in place of a
// native peer proof. Other effect-sensitive or secret-bearing rows stay locked.
const RELEASE_SYSTEM_EXTRA: &[&str] = &[
    capability::CONFIG_IPV6_CIDR,
    capability::CONFIG_MANUAL_ROUTES,
];
static RELEASE_SYSTEM_ROWS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| {
        VERIFIED_ROWS
            .iter()
            .chain(RELEASE_SYSTEM_EXTRA)
            .copied()
            .collect()
    });

// The host enforces Service form and pins the macOS arm64 and Windows x86_64 bundles.
const KEY_ROWS: &[&str] = &[
    capability::CONFIG_SECURE_MODE,
    capability::CONFIG_CREDENTIAL,
    capability::CONFIG_MANAGED_CREDENTIALS,
];
// Batch B: Linux x86_64 native proof only (topic#118, runs 46967952722,
// 46967961058, 46967971487 and 46987578148, reviewed by opus and astra). The
// adapter refuses the ACL shapes no proof covers; the host requires the exact
// release binary, a Service host and, for DNS, systemd-resolved.
const LINUX_X86_64_BATCH_B_ROWS: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
];
// NAT rows: Linux x86_64 native proof only (topic#128 doc#49). The kernel's
// router mapping, hole punching methods, advertised listeners and inbound
// port whitelist, observed from test-owned NAT gateways and peers.
const LINUX_X86_64_NAT_ROWS: &[&str] = &[
    capability::CONFIG_MAPPED_LISTENERS,
    capability::CONFIG_HOLE_PUNCHING_CONTROLS,
    capability::CONFIG_DISABLE_UPNP,
    capability::CONFIG_PORT_WHITELIST,
];
// The port whitelist on the macOS arm64 and Windows x64 service hosts
// (topic#128 lead msg#4671): native cells on the batch B harness.
const MACOS_WINDOWS_WHITELIST_ROWS: &[&str] = &[capability::CONFIG_PORT_WHITELIST];
// Batch B on macOS arm64 (topic#120, reviewed by opus and astra): ACL and
// the WireGuard portal (runs 47072395361, 47077766378), and DNS zones with
// Magic DNS (runs 47094024613, 47094045850). The adapter also refuses in
// chains that can drop ICMP there; the host gates Magic DNS on the exact
// release and checks the predicted /etc/resolver files.
const MACOS_ARM64_BATCH_B_ROWS: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
];
// Installed Windows x64 service, runs 47158412275 (ACL) and 47162645147
// (portal), and 47206807354 (DNS). The host verifies the release digest at plan and replay.
const WINDOWS_X64_BATCH_B_ROWS: &[&str] = &[
    capability::CONFIG_ACL,
    capability::CONFIG_DNS,
    capability::CONFIG_VPN_PORTAL,
];
static RELEASE_SYSTEM_WINDOWS_X64_ROWS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| {
        RELEASE_SYSTEM_ROWS
            .iter()
            .chain(KEY_ROWS)
            .chain(WINDOWS_X64_BATCH_B_ROWS)
            .chain(MACOS_WINDOWS_WHITELIST_ROWS)
            .copied()
            .collect()
    });
static RELEASE_SYSTEM_MACOS_ARM64_ROWS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| {
        RELEASE_SYSTEM_ROWS
            .iter()
            .chain(KEY_ROWS)
            .chain(MACOS_ARM64_BATCH_B_ROWS)
            .chain(MACOS_WINDOWS_WHITELIST_ROWS)
            .copied()
            .collect()
    });
static RELEASE_SYSTEM_LINUX_ROWS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| {
        let mut rows = RELEASE_SYSTEM_ROWS.clone();
        if cfg!(target_arch = "x86_64") {
            rows.push(capability::CONFIG_CONSOLE_LOG_LEVEL);
        }
        rows.extend_from_slice(KEY_ROWS);
        if cfg!(target_arch = "x86_64") {
            rows.extend_from_slice(LINUX_X86_64_BATCH_B_ROWS);
            rows.extend_from_slice(LINUX_X86_64_NAT_ROWS);
        }
        rows
    });

/// Known profile capabilities independent of privilege.
pub fn config_capabilities(profile: Option<&Profile>) -> &'static [&'static str] {
    if profile.is_some_and(|profile| {
        *profile == EASYTIER_2_7_1_C97F36B || *profile == EASYTIER_2_7_1_0D9C52B
    }) {
        VERIFIED_ROWS
    } else {
        &[]
    }
}

/// The trusted System release has additional native runner evidence, some
/// of it per platform: what the driver advertises on this platform.
pub(crate) fn config_capabilities_for_privilege(
    profile: Option<&Profile>,
    privilege: Privilege,
) -> &'static [&'static str] {
    config_capabilities_for_platform(profile, privilege, Platform::current())
}

/// [`config_capabilities_for_privilege`] for an explicit platform. Launch
/// classification uses this same table for the planned platform.
pub(crate) fn config_capabilities_for_platform(
    profile: Option<&Profile>,
    privilege: Privilege,
    platform: Platform,
) -> &'static [&'static str] {
    if profile != Some(&EASYTIER_2_7_1_0D9C52B) || privilege != Privilege::System {
        config_capabilities(profile)
    } else if platform == Platform::Linux {
        RELEASE_SYSTEM_LINUX_ROWS.as_slice()
    } else if platform == Platform::MacOs && cfg!(target_arch = "aarch64") {
        RELEASE_SYSTEM_MACOS_ARM64_ROWS.as_slice()
    } else if platform == Platform::Windows && cfg!(target_arch = "x86_64") {
        RELEASE_SYSTEM_WINDOWS_X64_ROWS.as_slice()
    } else {
        RELEASE_SYSTEM_ROWS.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core(version: &str, revision: &str) -> CoreDescriptor {
        CoreDescriptor {
            version: version.into(),
            proto_revision: revision.into(),
        }
    }

    #[test]
    fn pairs_exact_build_only() {
        assert_eq!(
            profile_for(&core("2.7.1", "c97f36b")).map(|p| p.id),
            Some("2.7.1-c97f36b".to_owned())
        );
        assert!(profile_for(&core("2.7.1", "C97F36B8")).is_some());
        assert!(profile_for(&core("2.7.1", "c97f36")).is_none());
        assert!(profile_for(&core("2.7.2", "c97f36b")).is_none());
        assert!(profile_for(&core("2.7.1", "0123456")).is_none());
        assert!(profile_for(&core("2.7.1", "")).is_none());
        assert_eq!(
            profile_for(&core("2.7.1", "0d9c52b1")).map(|p| p.id),
            Some("2.7.1-0d9c52b".to_owned())
        );
        assert!(profile_for(&core("2.7.0", "0d9c52b1")).is_none());
        assert!(profile_for(&core("2.7.1", "0d9c52b1~")).is_none());
    }

    #[test]
    fn bundled_release_cannot_patch_the_readonly_epoch_config() {
        let release = find(&core("2.7.1", "0d9c52b1")).unwrap();
        assert!(!MEMORY_ONLY_PATCH_PROFILES.contains(&release.id));
    }

    #[test]
    fn deny_all_is_unverified_until_privileged_tests_pass() {
        for revision in ["c97f36b", "0d9c52b"] {
            assert!(
                !profile_for(&core("2.7.1", revision))
                    .unwrap()
                    .deny_all_verified
            );
        }
    }

    #[test]
    fn ids_resolve() {
        for profile in ALL {
            assert_eq!(by_id(profile.id), Some(profile));
        }
        assert!(by_id("9.9.9-0000000").is_none());
    }

    const KEY_ROWS: [&str; 3] = [
        capability::CONFIG_SECURE_MODE,
        capability::CONFIG_CREDENTIAL,
        capability::CONFIG_MANAGED_CREDENTIALS,
    ];
    /// Rows covered by the Linux x86_64 NAT proof (topic#128); the last,
    /// the port whitelist, also on macOS arm64 and Windows x64.
    const NAT_ROWS: [&str; 4] = [
        capability::CONFIG_MAPPED_LISTENERS,
        capability::CONFIG_HOLE_PUNCHING_CONTROLS,
        capability::CONFIG_DISABLE_UPNP,
        capability::CONFIG_PORT_WHITELIST,
    ];
    /// Rows covered by the per-target batch B service proofs.
    const BATCH_B_ROWS: [&str; 3] = [
        capability::CONFIG_ACL,
        capability::CONFIG_DNS,
        capability::CONFIG_VPN_PORTAL,
    ];

    #[test]
    fn driver_advertises_extra_rows_only_for_system_release() {
        use etd_core_api::CoreDriver;
        for descriptor in [
            core("2.7.1", "c97f36b"),
            core("2.7.1", "0d9c52b1"),
            core("2.7.1", "0123456"),
        ] {
            for privilege in [Privilege::System, Privilege::User] {
                let profile = find(&descriptor);
                let rows = crate::EasyTierDriver.config_capabilities(&descriptor, privilege);
                let mut expected = config_capabilities(profile).to_vec();
                if profile == Some(&EASYTIER_2_7_1_0D9C52B) && privilege == Privilege::System {
                    expected.extend([
                        capability::CONFIG_IPV6_CIDR,
                        capability::CONFIG_MANUAL_ROUTES,
                    ]);
                    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                        expected.push(capability::CONFIG_CONSOLE_LOG_LEVEL);
                    }
                    if cfg!(any(
                        target_os = "linux",
                        all(target_os = "macos", target_arch = "aarch64"),
                        all(windows, target_arch = "x86_64")
                    )) {
                        expected.extend(KEY_ROWS);
                    }
                    if cfg!(any(
                        all(target_os = "linux", target_arch = "x86_64"),
                        all(target_os = "macos", target_arch = "aarch64"),
                        all(windows, target_arch = "x86_64")
                    )) {
                        expected.extend(BATCH_B_ROWS);
                    }
                    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                        expected.extend(NAT_ROWS);
                    } else if cfg!(any(
                        all(target_os = "macos", target_arch = "aarch64"),
                        all(windows, target_arch = "x86_64")
                    )) {
                        expected.push(capability::CONFIG_PORT_WHITELIST);
                    }
                }
                assert_eq!(rows, expected);
                if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                    for locked in &NAT_ROWS[..3] {
                        assert!(!rows.contains(locked));
                    }
                }
            }
        }
    }

    #[test]
    fn key_rows_require_a_proven_target_and_system_release() {
        for platform in [Platform::Windows, Platform::Linux, Platform::MacOs] {
            for profile in ALL.iter().map(Some).chain([None]) {
                for privilege in [Privilege::System, Privilege::User] {
                    let rows = config_capabilities_for_platform(profile, privilege, platform);
                    let release =
                        profile == Some(&EASYTIER_2_7_1_0D9C52B) && privilege == Privilege::System;
                    assert_eq!(
                        rows.contains(&capability::CONFIG_CONSOLE_LOG_LEVEL),
                        release && platform == Platform::Linux && cfg!(target_arch = "x86_64")
                    );
                    let unlocked = release
                        && (platform == Platform::Linux
                            || platform == Platform::MacOs && cfg!(target_arch = "aarch64")
                            || platform == Platform::Windows && cfg!(target_arch = "x86_64"));
                    for row in KEY_ROWS {
                        assert_eq!(rows.contains(&row), unlocked, "{row} {platform:?}");
                    }
                    let linux = platform == Platform::Linux && cfg!(target_arch = "x86_64");
                    for row in &NAT_ROWS[..3] {
                        assert_eq!(rows.contains(row), release && linux, "{row} {platform:?}");
                    }
                    let whitelist = linux
                        || platform == Platform::MacOs && cfg!(target_arch = "aarch64")
                        || platform == Platform::Windows && cfg!(target_arch = "x86_64");
                    assert_eq!(
                        rows.contains(&capability::CONFIG_PORT_WHITELIST),
                        release && whitelist,
                        "{platform:?}"
                    );
                    for row in BATCH_B_ROWS {
                        let macos = platform == Platform::MacOs && cfg!(target_arch = "aarch64");
                        let windows = platform == Platform::Windows && cfg!(target_arch = "x86_64");
                        assert_eq!(
                            rows.contains(&row),
                            release
                                && (platform == Platform::Linux && cfg!(target_arch = "x86_64")
                                    || macos
                                    || windows),
                            "{row} {platform:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn batch_b_rows_are_granted_from_target_specific_lists() {
        // Structural, whatever the build target (topic#118 msg#4128): the
        // shared key and release lists never carry batch B.
        for row in BATCH_B_ROWS {
            assert!(!super::KEY_ROWS.contains(&row), "{row}");
            assert!(!RELEASE_SYSTEM_ROWS.contains(&row), "{row}");
        }
        assert_eq!(MACOS_ARM64_BATCH_B_ROWS, BATCH_B_ROWS);
        assert_eq!(super::LINUX_X86_64_NAT_ROWS, NAT_ROWS);
        assert_eq!(
            MACOS_WINDOWS_WHITELIST_ROWS,
            [capability::CONFIG_PORT_WHITELIST]
        );
        for row in NAT_ROWS {
            assert!(!super::KEY_ROWS.contains(&row), "{row}");
            assert!(!RELEASE_SYSTEM_ROWS.contains(&row), "{row}");
        }
        assert_eq!(super::WINDOWS_X64_BATCH_B_ROWS, BATCH_B_ROWS);
    }

    #[test]
    fn rows_without_runner_proof_are_never_advertised() {
        for profile in ALL {
            let rows = config_capabilities(Some(profile));
            for locked in [
                capability::CONFIG_SECURE_MODE,
                capability::CONFIG_CREDENTIAL,
                capability::CONFIG_MANAGED_CREDENTIALS,
                capability::CONFIG_ACL,
                capability::CONFIG_DNS,
                capability::CONFIG_VPN_PORTAL,
                capability::CONFIG_IPV6_CIDR,
                capability::CONFIG_MANUAL_ROUTES,
                capability::CONFIG_MAPPED_LISTENERS,
                capability::CONFIG_DISABLE_UPNP,
                capability::CONFIG_HOLE_PUNCHING_CONTROLS,
                capability::CONFIG_PORT_WHITELIST,
            ] {
                assert!(!rows.contains(&locked));
            }
        }
        assert!(config_capabilities(None).is_empty());
    }
}
