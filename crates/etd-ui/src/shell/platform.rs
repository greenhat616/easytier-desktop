//! Desktop settings and notification port. Capability probes and OS calls
//! run on a worker, leaving only cached availability queries on the UI thread.
use crate::i18n::{Diagnostic, t};
use etd_sysfx_os::desktop::{self, DesktopError, UnavailableReason};
use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

pub use desktop::{DesktopFeature, LoginState};

/// Blocking operations are called off the UI thread. The support query is
/// cheap and reports whether controls can be used on this desktop.
pub trait DesktopPlatform: Send + Sync {
    /// Return a newly probed adapter on a worker. Test and preview ports keep their injection.
    fn refreshed(&self) -> Option<Arc<dyn DesktopPlatform>> {
        None
    }
    fn supports(&self, feature: DesktopFeature) -> bool;
    fn unavailable_hint(&self, _: DesktopFeature) -> &'static str {
        t!("UI2-settings.platform_unavailable")
    }
    fn show_toast(&self, _: &str, _: &str) -> Result<(), Diagnostic> {
        Err(unavailable())
    }
    fn launch_at_login(&self) -> Result<bool, Diagnostic>;
    fn login_state(&self) -> Result<LoginState, Diagnostic> {
        self.launch_at_login().map(Into::into)
    }
    fn set_launch_at_login(&self, enabled: bool) -> Result<(), Diagnostic>;
    fn reveal_folder(&self, path: &Path) -> Result<(), Diagnostic>;
}

/// Initial adapter for preview, tests and pending desktop detection.
pub(crate) enum UnavailableDesktop {
    Pending,
    Elevated,
}

impl DesktopPlatform for UnavailableDesktop {
    fn supports(&self, _: DesktopFeature) -> bool {
        false
    }
    fn unavailable_hint(&self, _: DesktopFeature) -> &'static str {
        match self {
            Self::Pending => t!("UI2-settings.platform_unavailable"),
            Self::Elevated => t!("UI2-os.elevated"),
        }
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

pub(crate) struct NativeDesktop {
    unavailable: Vec<(DesktopFeature, DesktopError)>,
    toast_failure: OnceLock<DesktopError>,
}

impl NativeDesktop {
    pub(super) fn detect() -> Self {
        use DesktopFeature::{LaunchAtLogin, MemberNotifications, RevealFolder};
        let unavailable = [LaunchAtLogin, MemberNotifications, RevealFolder]
            .into_iter()
            .filter_map(|feature| desktop::availability(feature).err().map(|e| (feature, e)))
            .collect();
        Self {
            unavailable,
            toast_failure: OnceLock::new(),
        }
    }

    fn unavailable(&self, feature: DesktopFeature) -> Option<&DesktopError> {
        if feature == DesktopFeature::MemberNotifications
            && let Some(error) = self.toast_failure.get()
        {
            return Some(error);
        }
        self.unavailable
            .iter()
            .find(|(f, _)| *f == feature)
            .map(|(_, error)| error)
    }

    fn toast_result(&self, result: Result<(), DesktopError>) -> Result<(), Diagnostic> {
        result.map_err(|error| {
            use UnavailableReason::{
                MissingShortcut, NoNotificationService, NotificationsDisabled,
                NotificationsDisabledByPolicy, NotificationsDisabledForUser,
            };
            if let DesktopError::Unavailable(
                cause @ (NotificationsDisabled
                | NotificationsDisabledForUser
                | NotificationsDisabledByPolicy
                | MissingShortcut
                | NoNotificationService),
            ) = error
            {
                let _ = self.toast_failure.set(DesktopError::Unavailable(cause));
            }
            diagnostic(error)
        })
    }
}

fn unavailable_reason(reason: &UnavailableReason) -> &'static str {
    match reason {
        UnavailableReason::UnsupportedPlatform => t!("UI2-settings.platform_unavailable"),
        UnavailableReason::InvalidFolder => t!("UI2-os.invalid_folder"),
        UnavailableReason::InvalidLoginPath => t!("UI2-os.invalid_login_path"),
        UnavailableReason::LoginConflict => t!("UI2-os.login_conflict"),
        UnavailableReason::MissingHome => t!("UI2-os.missing_home"),
        UnavailableReason::MissingShortcut => t!("UI2-os.missing_shortcut"),
        UnavailableReason::NotificationsDisabled => t!("UI2-os.notifications_disabled"),
        UnavailableReason::NotificationsDisabledForUser => t!("UI2-os.notifications_user"),
        UnavailableReason::NotificationsDisabledByPolicy => t!("UI2-os.notifications_policy"),
        UnavailableReason::UnknownStartupApproval => t!("UI2-os.unknown_approval"),
        UnavailableReason::UnownedStartupApproval => t!("UI2-os.unowned_approval"),
        UnavailableReason::MissingHelper => t!("UI2-os.missing_helper"),
        UnavailableReason::DesktopTimeout => t!("UI2-os.desktop_timeout"),
        UnavailableReason::NoNotificationService => t!("UI2-os.no_notification_service"),
        UnavailableReason::NoFolderOpener => t!("UI2-os.no_folder_opener"),
    }
}

fn diagnostic(error: DesktopError) -> Diagnostic {
    match error {
        DesktopError::Io(e) => Diagnostic::new(t!("UI2-os.os_error", reason = e), ""),
        DesktopError::Unavailable(reason) => Diagnostic::new(unavailable_reason(&reason), ""),
    }
}

impl DesktopPlatform for NativeDesktop {
    fn refreshed(&self) -> Option<Arc<dyn DesktopPlatform>> {
        Some(Arc::new(Self::detect()))
    }
    fn supports(&self, feature: DesktopFeature) -> bool {
        self.unavailable(feature).is_none()
    }
    fn unavailable_hint(&self, feature: DesktopFeature) -> &'static str {
        self.unavailable(feature).map_or_else(
            || t!("UI2-settings.platform_unavailable"),
            |error| match error {
                DesktopError::Unavailable(reason) => unavailable_reason(reason),
                DesktopError::Io(_) => t!("UI2-os.probe_failed"),
            },
        )
    }
    fn show_toast(&self, title: &str, body: &str) -> Result<(), Diagnostic> {
        self.toast_result(desktop::show_toast(title, body))
    }
    fn launch_at_login(&self) -> Result<bool, Diagnostic> {
        desktop::launch_at_login().map_err(diagnostic)
    }
    fn login_state(&self) -> Result<LoginState, Diagnostic> {
        desktop::login_state().map_err(diagnostic)
    }
    fn set_launch_at_login(&self, enabled: bool) -> Result<(), Diagnostic> {
        desktop::set_launch_at_login(enabled).map_err(diagnostic)
    }
    fn reveal_folder(&self, path: &Path) -> Result<(), Diagnostic> {
        desktop::reveal_folder(path).map_err(diagnostic)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_timeout_keeps_notifications_available_for_the_next_delivery() {
        let desktop = NativeDesktop {
            unavailable: Vec::new(),
            toast_failure: OnceLock::new(),
        };
        let feature = DesktopFeature::MemberNotifications;
        let timeout = DesktopError::Unavailable(UnavailableReason::DesktopTimeout);
        assert!(desktop.toast_result(Err(timeout)).is_err());
        assert!(desktop.supports(feature));
        assert!(desktop.toast_result(Ok(())).is_ok());
        let disabled = DesktopError::Unavailable(UnavailableReason::NotificationsDisabled);
        assert!(desktop.toast_result(Err(disabled)).is_err());
        assert!(!desktop.supports(feature));
    }
}
