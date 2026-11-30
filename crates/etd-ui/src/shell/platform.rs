//! Desktop settings port. UI2-os supplies the real adapter after the OS
//! interface is approved; until then controls are explicitly unavailable.
use crate::i18n::{Diagnostic, t};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopFeature {
    LaunchAtLogin,
    MemberNotifications,
    RevealFolder,
}

/// Blocking operations are called off the UI thread. The support query is
/// cheap and reports whether controls can be used on this desktop.
pub trait DesktopPlatform: Send + Sync {
    fn supports(&self, feature: DesktopFeature) -> bool;
    fn launch_at_login(&self) -> Result<bool, Diagnostic>;
    fn set_launch_at_login(&self, enabled: bool) -> Result<(), Diagnostic>;
    fn reveal_folder(&self, path: &Path) -> Result<(), Diagnostic>;
}

/// No native implementation is enabled until UI2-os lands.
pub(crate) struct UnavailableDesktop;

impl DesktopPlatform for UnavailableDesktop {
    fn supports(&self, _: DesktopFeature) -> bool {
        false
    }
    fn launch_at_login(&self) -> Result<bool, Diagnostic> {
        Err(unavailable())
    }
    fn set_launch_at_login(&self, _: bool) -> Result<(), Diagnostic> {
        Err(unavailable())
    }
    fn reveal_folder(&self, _: &Path) -> Result<(), Diagnostic> {
        Err(unavailable())
    }
}

fn unavailable() -> Diagnostic {
    Diagnostic::new(t!("UI2-settings.platform_unavailable"), "")
}

/// Same non-roaming per-user directory the UI logger uses.
pub(crate) fn log_folder() -> Option<std::path::PathBuf> {
    directories::ProjectDirs::from("", "", "EasyTierDesk")
        .map(|dirs| dirs.data_local_dir().join("logs"))
}
