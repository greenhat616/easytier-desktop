//! User-session UI only. The Run value is bound to the quoted image path.
use super::registry::{Key, RawValue};
use crate::desktop::{DesktopError, DesktopFeature, LoginState, UnavailableReason};
use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows::{
    UI::Notifications::{
        NotificationSetting, ToastNotification, ToastNotificationManager, ToastTemplateType,
    },
    Win32::{
        Foundation::{ERROR_NOT_FOUND, RPC_E_CHANGED_MODE},
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
            Registry::{
                HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
                REG_OPTION_NON_VOLATILE, REG_SZ,
            },
        },
        UI::{
            Shell::{IShellItem, SHCreateItemFromParsingName, ShellExecuteW},
            WindowsAndMessaging::{AllowSetForegroundWindow, SW_SHOWNORMAL},
        },
    },
    core::{HSTRING, PCWSTR, w},
};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const ID: &str = "EasyTier.Desktop";
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

impl From<super::WinError> for DesktopError {
    fn from(error: super::WinError) -> Self {
        io::Error::other(error).into()
    }
}

impl From<windows::core::Error> for DesktopError {
    fn from(error: windows::core::Error) -> Self {
        io::Error::other(error).into()
    }
}

fn run_value(exe: &Path) -> Result<RawValue, DesktopError> {
    let quote = u16::from(b'"');
    let command: Vec<_> = std::iter::once(quote)
        .chain(exe.as_os_str().encode_wide())
        .chain([quote, 0])
        .collect();
    if command.len() > 260 {
        return Err(DesktopError::Unavailable(
            UnavailableReason::InvalidLoginPath,
        ));
    }
    Ok(RawValue {
        ty: REG_SZ,
        bytes: command.into_iter().flat_map(u16::to_le_bytes).collect(),
    })
}

fn owned(existing: Option<RawValue>, expected: &RawValue) -> Result<bool, DesktopError> {
    match existing {
        None => Ok(false),
        Some(value) if &value == expected => Ok(true),
        Some(_) => Err(DesktopError::Unavailable(UnavailableReason::LoginConflict)),
    }
}

// Explorer's 12-byte REG_BINARY contains a little-endian state and FILETIME.
// Preserve unknown formats and states for Windows to interpret.
fn approval_enabled(record: &RawValue) -> Result<bool, DesktopError> {
    if record.ty == REG_BINARY && record.bytes.len() == 12 {
        match &record.bytes[..4] {
            [2 | 6, 0, 0, 0] => return Ok(true),
            [3 | 7, 0, 0, 0] => return Ok(false),
            _ => {}
        }
    }
    Err(DesktopError::Unavailable(
        UnavailableReason::UnknownStartupApproval,
    ))
}

fn read_entry(key: Option<&Key>) -> Result<Option<RawValue>, DesktopError> {
    Ok(key.map(|k| k.read(ID)).transpose()?.flatten())
}

fn effective_login(
    registered: bool,
    record: Option<&RawValue>,
) -> Result<LoginState, DesktopError> {
    let enabled = record.map(approval_enabled).transpose()?.unwrap_or(true);
    match (registered, enabled) {
        (false, false) => Err(DesktopError::Unavailable(
            UnavailableReason::UnownedStartupApproval,
        )),
        (true, false) => Ok(LoginState::DisabledByWindows),
        _ => Ok(registered.into()),
    }
}

pub(crate) fn login_state() -> Result<LoginState, DesktopError> {
    let expected = run_value(&std::env::current_exe()?)?;
    let run = Key::open(HKEY_CURRENT_USER, RUN, KEY_QUERY_VALUE)?;
    let registered = owned(read_entry(run.as_ref())?, &expected)?;
    let approved = Key::open(HKEY_CURRENT_USER, APPROVED, KEY_QUERY_VALUE)?;
    effective_login(registered, read_entry(approved.as_ref())?.as_ref())
}

pub(crate) fn set_launch_at_login(enabled: bool) -> Result<(), DesktopError> {
    let expected = run_value(&std::env::current_exe()?)?;
    let access = KEY_QUERY_VALUE | KEY_SET_VALUE;
    let key = if enabled {
        Key::create(
            HKEY_CURRENT_USER,
            RUN,
            REG_OPTION_NON_VOLATILE,
            access,
            None,
        )?
    } else if let Some(key) = Key::open(HKEY_CURRENT_USER, RUN, access)? {
        key
    } else {
        return Ok(());
    };
    let registered = owned(key.read(ID)?, &expected)?;
    let approved = Key::open(HKEY_CURRENT_USER, APPROVED, KEY_QUERY_VALUE)?;
    let state = effective_login(registered, read_entry(approved.as_ref())?.as_ref())?;
    match (enabled, state) {
        (true, LoginState::Off) => key.set(ID, &expected)?,
        (false, LoginState::On) => key.delete_value(ID)?,
        (true, LoginState::DisabledByWindows) => {
            // Recheck both records with writable access. Only an explicitly
            // enabled, still-owned Run command can change its approval.
            if let Some(approved) = Key::open(HKEY_CURRENT_USER, APPROVED, access)?
                && let Some(mut record) = approved.read(ID)?
                && !approval_enabled(&record)?
            {
                if !owned(key.read(ID)?, &expected)? {
                    return Err(DesktopError::Unavailable(UnavailableReason::LoginConflict));
                }
                record.bytes[0] &= !1;
                approved.set(ID, &record)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Balance even S_FALSE on this worker. A GPUI worker that already uses the
/// other apartment model keeps its caller-owned initialization.
fn in_apartment<T>(operation: impl FnOnce() -> Result<T, DesktopError>) -> Result<T, DesktopError> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: the guard stays on the thread with a successful CoInitializeEx.
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: no reserved argument. Every success is balanced by the guard.
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let _apartment = if hr == RPC_E_CHANGED_MODE {
        None
    } else {
        hr.ok()?;
        Some(Apartment)
    };
    operation()
}

fn notifier() -> Result<windows::UI::Notifications::ToastNotifier, DesktopError> {
    // SAFETY: fixed NUL-terminated AppsFolder parsing name, initialized COM
    // apartment and typed output interface. No user-supplied shell input.
    let _: IShellItem =
        unsafe { SHCreateItemFromParsingName(w!(r"shell:AppsFolder\EasyTier.Desktop"), None) }
            .map_err(|_| DesktopError::Unavailable(UnavailableReason::MissingShortcut))?;
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(ID))
        .map_err(|error| io::Error::other(format!("CreateToastNotifierWithId: {error}")))?;
    check_notification_setting(notifier.Setting())?;
    Ok(notifier)
}

fn check_notification_setting(
    setting: windows::core::Result<NotificationSetting>,
) -> Result<(), DesktopError> {
    let reason = match setting {
        Ok(NotificationSetting::Enabled) => return Ok(()),
        // A newly installed desktop sender can have a registered AUMID before
        // Windows has a per-user notification setting. Show still enforces policy.
        Err(error) if error.code() == ERROR_NOT_FOUND.to_hresult() => return Ok(()),
        Err(error) => {
            return Err(io::Error::other(format!("ToastNotifier.Setting: {error}")).into());
        }
        Ok(NotificationSetting::DisabledByGroupPolicy) => {
            UnavailableReason::NotificationsDisabledByPolicy
        }
        Ok(NotificationSetting::DisabledForUser) => UnavailableReason::NotificationsDisabledForUser,
        Ok(_) => UnavailableReason::NotificationsDisabled,
    };
    Err(DesktopError::Unavailable(reason))
}

pub(crate) fn availability(feature: DesktopFeature) -> Result<(), DesktopError> {
    match feature {
        DesktopFeature::MemberNotifications => in_apartment(|| notifier().map(drop)),
        DesktopFeature::LaunchAtLogin => login_state().map(drop),
        DesktopFeature::RevealFolder => Ok(()),
    }
}

pub(crate) fn show_toast(title: &str, body: &str) -> Result<(), DesktopError> {
    in_apartment(|| Ok(notifier()?.Show(&toast(title, body)?)?))
}

fn toast(title: &str, body: &str) -> windows::core::Result<ToastNotification> {
    let doc = ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
    let fields = doc.GetElementsByTagName(&HSTRING::from("text"))?;
    for (i, text) in [title, body].into_iter().enumerate() {
        fields
            .Item(i as u32)?
            .AppendChild(&doc.CreateTextNode(&HSTRING::from(text))?)?;
    }
    ToastNotification::CreateToastNotification(&doc)
}

pub(crate) fn allow_foreground(pid: u32) {
    // SAFETY: takes a process id only. A refusal (this process may not set
    // the foreground itself) leaves the window where it is.
    if let Err(error) = unsafe { AllowSetForegroundWindow(pid) } {
        tracing::debug!(%error, "AllowSetForegroundWindow failed");
    }
}

pub(crate) fn reveal_folder(path: &Path) -> Result<(), DesktopError> {
    in_apartment(|| {
        // SAFETY: path is an existing absolute directory. The verb is fixed,
        // no parameters are passed, and the path buffer lives through the call.
        let result = unsafe {
            ShellExecuteW(
                None,
                w!("explore"),
                &HSTRING::from(path.as_os_str()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if result.0 as isize <= 32 {
            return Err(io::Error::from_raw_os_error(result.0 as i32).into());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_notification_setting_allows_submission_but_denials_still_propagate() {
        use windows::Win32::Foundation::E_ACCESSDENIED;
        use windows::core::Error;
        assert!(
            check_notification_setting(Err(Error::from_hresult(ERROR_NOT_FOUND.to_hresult())))
                .is_ok()
        );
        assert!(matches!(
            check_notification_setting(Err(Error::from_hresult(E_ACCESSDENIED))),
            Err(DesktopError::Io(_))
        ));
        assert!(matches!(
            check_notification_setting(Ok(NotificationSetting::DisabledByGroupPolicy)),
            Err(DesktopError::Unavailable(
                UnavailableReason::NotificationsDisabledByPolicy
            ))
        ));
    }

    #[test]
    fn fake_registry_startup_approval_checks_shape_ownership_and_flag() {
        use std::collections::BTreeMap;
        let mut values = BTreeMap::new();
        assert_eq!(
            effective_login(true, values.get(ID)).unwrap(),
            LoginState::On
        );
        for (flag, expected) in [
            (2, LoginState::On),
            (3, LoginState::DisabledByWindows),
            (6, LoginState::On),
            (7, LoginState::DisabledByWindows),
        ] {
            let mut bytes = vec![0; 12];
            bytes[0] = flag;
            values.insert(
                ID,
                RawValue {
                    ty: REG_BINARY,
                    bytes,
                },
            );
            assert_eq!(effective_login(true, values.get(ID)).unwrap(), expected);
        }
        assert!(matches!(
            effective_login(false, values.get(ID)),
            Err(DesktopError::Unavailable(
                UnavailableReason::UnownedStartupApproval
            ))
        ));
        for (ty, bytes) in [
            (REG_BINARY, vec![3]),
            (REG_SZ, vec![0; 12]),
            (REG_BINARY, vec![8; 12]),
        ] {
            values.insert(ID, RawValue { ty, bytes });
            assert!(matches!(
                effective_login(true, values.get(ID)),
                Err(DesktopError::Unavailable(
                    UnavailableReason::UnknownStartupApproval
                ))
            ));
        }
    }

    #[test]
    #[ignore = "requires the installed MSI and a disposable Windows desktop runner"]
    fn installed_shortcut_toast() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(std::env::var("ETD_G2_CI").as_deref(), Ok("1"));
        in_apartment(|| {
            let sender = notifier().expect("open the MSI-registered notifier and read its setting");
            let toast = toast("EasyTier Desktop CI", "Member <A> joined & left")
                .expect("create toast XML and notification");
            let tag = HSTRING::from(format!("{:016x}", uuid::Uuid::new_v4().as_u64_pair().1));
            let group = HSTRING::from("desktop-ci");
            toast.SetTag(&tag).expect("set toast tag");
            toast.SetGroup(&group).expect("set toast group");
            let history = ToastNotificationManager::History().expect("open toast history");
            let submitted = sender.Show(&toast);
            let removed = history.RemoveGroupedTagWithId(&tag, &group, &HSTRING::from(ID));
            assert!(
                submitted.is_ok() && removed.is_ok(),
                "submit MSI toast: {submitted:?}; remove its tagged notification: {removed:?}"
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn login_readback_requires_the_same_quoted_image() {
        let exe = run_value(Path::new(r"C:\EasyTier Desktop\etd-ui.exe")).unwrap();
        let text: Vec<_> = "\"C:\\EasyTier Desktop\\etd-ui.exe\"\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(exe.bytes, text);
        assert!(owned(Some(exe.clone()), &exe).unwrap());
        assert!(!owned(None, &exe).unwrap());
        assert!(matches!(
            owned(Some(run_value(Path::new(r"D:\other.exe")).unwrap()), &exe),
            Err(DesktopError::Unavailable(_))
        ));
    }
}
