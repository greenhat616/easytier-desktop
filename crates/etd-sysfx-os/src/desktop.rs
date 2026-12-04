//! Current-user desktop integration for the UI.
//! Run these blocking operations on a desktop worker outside the Tokio runtime.
use std::{io, path::Path};

#[cfg(windows)]
use crate::windows::desktop as native;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod login_file;
#[cfg(target_os = "linux")]
#[path = "linux/desktop.rs"]
mod native;
#[cfg(target_os = "macos")]
#[path = "macos/desktop.rs"]
mod native;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopFeature {
    MemberNotifications,
    LaunchAtLogin,
    RevealFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginState {
    Off,
    On,
    DisabledByWindows,
}

impl From<bool> for LoginState {
    fn from(enabled: bool) -> Self {
        if enabled { Self::On } else { Self::Off }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DesktopError {
    #[error("{0}")]
    Unavailable(UnavailableReason),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Stable causes for localized disabled controls and operation errors.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum UnavailableReason {
    #[error("This platform has no desktop adapter")]
    UnsupportedPlatform,
    #[error("The requested directory must exist and have an absolute path")]
    InvalidFolder,
    #[error("The executable path cannot be represented in a login item")]
    InvalidLoginPath,
    #[error("Another login item already occupies the EasyTier Desktop entry")]
    LoginConflict,
    #[error("The current user's home directory is unavailable")]
    MissingHome,
    #[error("Install the EasyTier Desktop Start Menu shortcut to enable notifications")]
    MissingShortcut,
    #[error("Windows notifications are disabled for EasyTier Desktop")]
    NotificationsDisabled,
    #[error("Windows notifications are turned off for this user")]
    NotificationsDisabledForUser,
    #[error("Windows group policy disables notifications")]
    NotificationsDisabledByPolicy,
    #[error("Windows startup settings contain an unrecognized approval record")]
    UnknownStartupApproval,
    #[error("A disabled Windows startup entry has no matching EasyTier Desktop command")]
    UnownedStartupApproval,
    #[error("The macOS desktop helper is unavailable")]
    MissingHelper,
    #[error("The desktop service did not respond")]
    DesktopTimeout,
    #[error("The desktop notification service is unavailable")]
    NoNotificationService,
    #[error("The desktop file manager is unavailable")]
    NoFolderOpener,
}

/// Read-only capability probe. Call on a worker before rendering the controls.
pub fn availability(feature: DesktopFeature) -> Result<(), DesktopError> {
    native::availability(feature)
}

pub fn show_toast(title: &str, body: &str) -> Result<(), DesktopError> {
    native::show_toast(title, body)
}

pub fn launch_at_login() -> Result<bool, DesktopError> {
    Ok(login_state()? == LoginState::On)
}

pub fn login_state() -> Result<LoginState, DesktopError> {
    #[cfg(windows)]
    {
        native::login_state()
    }
    #[cfg(not(windows))]
    native::launch_at_login().map(Into::into)
}

pub fn set_launch_at_login(enabled: bool) -> Result<(), DesktopError> {
    native::set_launch_at_login(enabled)
}

/// Lets process `pid` bring its window to the front: Windows
/// `AllowSetForegroundWindow`, called by a second launch before it hands
/// over to the running instance. Nothing elsewhere.
pub fn allow_foreground(pid: u32) {
    #[cfg(windows)]
    native::allow_foreground(pid);
    #[cfg(not(windows))]
    let _ = pid;
}

pub fn reveal_folder(path: &Path) -> Result<(), DesktopError> {
    let invalid = DesktopError::Unavailable(UnavailableReason::InvalidFolder);
    if !path.is_absolute() {
        return Err(invalid);
    }
    match path.metadata() {
        Ok(metadata) if metadata.is_dir() => native::reveal_folder(path),
        Ok(_) => Err(invalid),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(invalid),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod native {
    use super::{DesktopError, DesktopFeature, Path, UnavailableReason};

    const UNSUPPORTED: DesktopError =
        DesktopError::Unavailable(UnavailableReason::UnsupportedPlatform);

    pub(super) fn availability(_: DesktopFeature) -> Result<(), DesktopError> {
        Err(UNSUPPORTED)
    }
    pub(super) fn show_toast(_: &str, _: &str) -> Result<(), DesktopError> {
        Err(UNSUPPORTED)
    }
    pub(super) fn launch_at_login() -> Result<bool, DesktopError> {
        Err(UNSUPPORTED)
    }
    pub(super) fn set_launch_at_login(_: bool) -> Result<(), DesktopError> {
        Err(UNSUPPORTED)
    }
    pub(super) fn reveal_folder(_: &Path) -> Result<(), DesktopError> {
        Err(UNSUPPORTED)
    }
}
