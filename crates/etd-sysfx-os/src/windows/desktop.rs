//! User-session UI only. The Run value is bound to the quoted image path.
use super::registry::{Key, RawValue};
use crate::desktop::{DesktopError, DesktopFeature, UnavailableReason};
use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows::{
    UI::Notifications::{
        NotificationSetting, ToastNotification, ToastNotificationManager, ToastTemplateType,
    },
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
            Registry::{
                HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
            },
        },
        UI::{
            Shell::{IShellItem, SHCreateItemFromParsingName, ShellExecuteW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    core::{HSTRING, PCWSTR, w},
};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const ID: &str = "EasyTier.Desktop";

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

pub(crate) fn launch_at_login() -> Result<bool, DesktopError> {
    let expected = run_value(&std::env::current_exe()?)?;
    let Some(key) = Key::open(HKEY_CURRENT_USER, RUN, KEY_QUERY_VALUE)? else {
        return Ok(false);
    };
    owned(key.read(ID)?, &expected)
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
    if owned(key.read(ID)?, &expected)? != enabled {
        if enabled {
            key.set(ID, &expected)?;
        } else {
            key.delete_value(ID)?;
        }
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
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(ID))?;
    if notifier.Setting()? != NotificationSetting::Enabled {
        return Err(DesktopError::Unavailable(
            UnavailableReason::NotificationsDisabled,
        ));
    }
    Ok(notifier)
}

pub(crate) fn availability(feature: DesktopFeature) -> Result<(), DesktopError> {
    match feature {
        DesktopFeature::MemberNotifications => in_apartment(|| notifier().map(drop)),
        DesktopFeature::LaunchAtLogin => launch_at_login().map(drop),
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
    #[ignore = "requires the installed MSI and a disposable Windows desktop runner"]
    fn installed_shortcut_toast() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(std::env::var("ETD_G2_CI").as_deref(), Ok("1"));
        in_apartment(|| {
            let sender = notifier()?;
            let toast = toast("EasyTier Desktop CI", "Member <A> joined & left")?;
            let tag = HSTRING::from(format!("{:016x}", uuid::Uuid::new_v4().as_u64_pair().1));
            let group = HSTRING::from("desktop-ci");
            toast.SetTag(&tag)?;
            toast.SetGroup(&group)?;
            let history = ToastNotificationManager::History()?;
            let submitted = sender.Show(&toast);
            history.RemoveGroupedTagWithId(&tag, &group, &HSTRING::from(ID))?;
            submitted?;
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
