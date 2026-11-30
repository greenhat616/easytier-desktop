//! OS side-effect adapters: the only crate that changes system networking,
//! firewall, registry or DNS on the host's behalf.
//!
//! This file (F0) only dispatches to the platform directory: `windows/`
//! (O1), `linux/` (O2), `macos/` (O3); `service/` belongs to HR.
use etd_sysfx::{BootIdSource, PortFence, Reclaimer, Sweeper, SystemObserver};
use std::{path::PathBuf, sync::Arc};

pub mod appearance;
pub mod desktop;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod service;
#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
use self::windows as platform;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    pub(crate) fn adapters(_: &crate::OsConfig) -> Result<crate::OsAdapters, crate::OsError> {
        Err(crate::OsError::Unsupported("unsupported platform".into()))
    }
}

/// Host directories the adapters need to know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsConfig {
    /// Ledger and repair index (`%ProgramData%\EasyTierDesk`,
    /// `/var/lib/easytier-desk`).
    pub state_dir: PathBuf,
    /// Root of `run/<instance>/<epoch>/`.
    pub run_dir: PathBuf,
    /// Protected kernel store (program firewall rules name these paths).
    pub core_store_dir: PathBuf,
}

/// The platform's implementations of every etd-sysfx interface.
pub struct OsAdapters {
    /// One per effect kind this platform produces.
    pub reclaimers: Vec<Arc<dyn Reclaimer>>,
    pub sweeper: Arc<dyn Sweeper>,
    pub boot_id: Arc<dyn BootIdSource>,
    pub observer: Arc<dyn SystemObserver>,
    /// `None`: this platform cannot fence (privileged instances only with a
    /// verified deny-all profile, otherwise none).
    pub fence: Option<Arc<dyn PortFence>>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OsError {
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("access denied: {0}")]
    PermissionDenied(String),
    #[error("operating system error {code}: {message}")]
    Os { code: i64, message: String },
}

/// Build the adapters for the running platform.
pub fn adapters(config: &OsConfig) -> Result<OsAdapters, OsError> {
    platform::adapters(config)
}

/// Uninstall of the service form: remove the volatile boot marker the
/// service host keeps (Windows `HKLM\SOFTWARE\EasyTierDesk\Volatile`;
/// elsewhere nothing to remove). Missing is fine; idempotent.
#[cfg(windows)]
pub use windows::remove_service_boot_marker;
#[cfg(not(windows))]
pub fn remove_service_boot_marker() -> Result<(), OsError> {
    Ok(())
}

/// Check whether a system driver references a protected kernel bundle.
#[cfg(windows)]
pub use windows::driver_refs::{driver_bundle_reference, driver_bundle_referenced};
#[cfg(not(windows))]
pub fn driver_bundle_referenced(_: &std::path::Path) -> Result<bool, OsError> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn driver_bundle_reference(_: &std::path::Path) -> Result<Option<String>, OsError> {
    Ok(None)
}

/// The longest [`shutdown_helpers`] can take.
#[cfg(windows)]
pub const HELPERS_SHUTDOWN_WORST: std::time::Duration = windows::HELPERS_SHUTDOWN_WORST;
/// The longest [`shutdown_helpers`] can take.
#[cfg(not(windows))]
pub const HELPERS_SHUTDOWN_WORST: std::time::Duration = std::time::Duration::ZERO;

/// Host shutdown: settle every system-management helper (Windows: the
/// firewall thread's call in flight) so none outlives the host's singleton
/// lock. Admission closes first: no helper call starts in this process
/// afterwards. Takes at most [`HELPERS_SHUTDOWN_WORST`]. `Err`: one could not
/// be confirmed finished; whatever it was reclaiming stays open in the
/// ledger. Elsewhere there is nothing to end. Every other host-lock release
/// settles the same way ([`service::HostLock`]'s drop).
pub fn shutdown_helpers() -> Result<(), OsError> {
    #[cfg(windows)]
    {
        windows::shutdown_helpers()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Kept in every binary built with the `ci-test-fixtures` feature and in no
/// other: `cargo xtask dist` refuses to package an etd-host image holding it.
#[cfg(feature = "ci-test-fixtures")]
#[used]
static CI_TEST_FIXTURES_MARKER: [u8; 26] = *b"ETD-CI-TEST-FIXTURES-BUILD";

/// Whether this build carries the CI test fixtures. Every fixture entry
/// point calls this, which keeps the marker in any binary that links one.
pub fn ci_test_fixtures_build() -> bool {
    #[cfg(feature = "ci-test-fixtures")]
    {
        std::hint::black_box(&CI_TEST_FIXTURES_MARKER);
        true
    }
    #[cfg(not(feature = "ci-test-fixtures"))]
    false
}

#[cfg(test)]
mod fixture_marker_tests {
    #[test]
    fn this_binary_holds_the_fixture_marker_exactly_when_built_with_fixtures() {
        // Spelled backwards, so the needle itself never appears in the image.
        let needle: Vec<u8> = std::hint::black_box("DLIUB-SERUTXIF-TSET-IC-DTE")
            .bytes()
            .rev()
            .collect();
        assert!(needle.starts_with(b"ETD-CI-") && needle.len() == 26);
        let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let found = image
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == needle[0])
            .any(|(at, _)| image[at..].starts_with(&needle));
        assert_eq!(
            super::ci_test_fixtures_build(),
            cfg!(feature = "ci-test-fixtures")
        );
        assert_eq!(found, super::ci_test_fixtures_build());
    }
}
