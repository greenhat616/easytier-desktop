//! Real per-user registrations on disposable GitHub runners only.
#![cfg(any(windows, target_os = "linux", target_os = "macos"))]
use etd_sysfx_os::desktop::{launch_at_login, set_launch_at_login};

fn hosted_runner() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    assert_eq!(std::env::var("ETD_DESKTOP_CI").as_deref(), Ok("1"));
}

#[test]
#[ignore = "writes a current-user login entry on a disposable hosted runner"]
fn login_roundtrip() {
    hosted_runner();
    assert!(!launch_at_login().unwrap(), "expected a fresh runner");
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = set_launch_at_login(false);
        }
    }
    let _cleanup = Cleanup;
    for enabled in [true, true, false, false] {
        set_launch_at_login(enabled).unwrap();
        assert_eq!(launch_at_login().unwrap(), enabled);
        verify_login_registration(enabled);
    }
    #[cfg(windows)]
    verify_windows_startup_approval();
}

#[cfg(windows)]
fn reg(args: &[&str]) -> std::process::Output {
    use etd_testkit::no_window::NoWindow as _;
    std::process::Command::new("reg.exe")
        .no_window()
        .args(args)
        .arg("/reg:64")
        .output()
        .unwrap()
}

#[cfg(windows)]
fn verify_login_registration(enabled: bool) {
    let result = reg(&[
        "query",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "/v",
        "EasyTier.Desktop",
    ]);
    assert_eq!(result.status.success(), enabled);
}

#[cfg(windows)]
fn verify_windows_startup_approval() {
    use etd_sysfx_os::desktop::{LoginState, login_state};
    const KEY: &str =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const ID: &str = "EasyTier.Desktop";
    const DISABLED: &str = "030000000102030405060708";
    const ENABLED: &str = "020000000102030405060708";
    let query = || reg(&["query", KEY, "/v", ID]);
    assert!(!query().status.success(), "expected a fresh approval slot");
    set_launch_at_login(true).unwrap();
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let output = reg(&["query", KEY, "/v", ID]);
            let data = String::from_utf8_lossy(&output.stdout);
            if data
                .split_whitespace()
                .any(|s| s == DISABLED || s == ENABLED)
            {
                let _ = reg(&["delete", KEY, "/v", ID, "/f"]);
            }
        }
    }
    let _cleanup = Cleanup;
    assert!(
        reg(&[
            "add",
            KEY,
            "/v",
            ID,
            "/t",
            "REG_BINARY",
            "/d",
            DISABLED,
            "/f"
        ])
        .status
        .success()
    );
    assert_eq!(login_state().unwrap(), LoginState::DisabledByWindows);
    assert!(!launch_at_login().unwrap());
    set_launch_at_login(true).unwrap();
    assert_eq!(login_state().unwrap(), LoginState::On);
    assert!(
        String::from_utf8_lossy(&query().stdout)
            .split_whitespace()
            .any(|s| s == ENABLED)
    );
}

#[cfg(target_os = "linux")]
fn verify_login_registration(enabled: bool) {
    use std::path::PathBuf;
    let entry = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap()).join(".config"))
        .join("autostart/easytier-desktop.desktop");
    assert_eq!(entry.try_exists().unwrap(), enabled);
    if enabled {
        // no-window: compiled only on Linux.
        let status = std::process::Command::new("desktop-file-validate")
            .arg(entry)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[cfg(target_os = "macos")]
fn verify_login_registration(enabled: bool) {
    use std::path::PathBuf;
    let entry = PathBuf::from(std::env::var_os("HOME").unwrap())
        .join("Library/LaunchAgents/org.easytier.desktop.plist");
    assert_eq!(entry.try_exists().unwrap(), enabled);
    if enabled {
        // no-window: compiled only on macOS.
        let value = std::process::Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments.0", "raw", "-o", "-"])
            .arg(entry)
            .output()
            .unwrap();
        assert!(value.status.success());
        assert_eq!(
            PathBuf::from(std::str::from_utf8(&value.stdout).unwrap().trim_end()),
            std::env::current_exe().unwrap()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a disposable D-Bus session and desktop notification daemon"]
fn notification_submission() {
    hosted_runner();
    use etd_sysfx_os::desktop::{DesktopFeature, availability, show_toast};
    availability(DesktopFeature::MemberNotifications).unwrap();
    show_toast("EasyTier Desktop CI", "Member <A> joined & left").unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "queries the real Windows shell catalog on a clean hosted runner"]
fn portable_notification_requires_registration() {
    hosted_runner();
    use etd_sysfx_os::desktop::{DesktopError, UnavailableReason, show_toast};
    assert!(matches!(
        show_toast("EasyTier Desktop CI", "Portable copy"),
        Err(DesktopError::Unavailable(
            UnavailableReason::MissingShortcut
        ))
    ));
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "submits a real notification on a disposable macOS desktop runner"]
fn macos_toast() {
    hosted_runner();
    let title = format!("EasyTier Desktop CI {}", uuid::Uuid::new_v4());
    let result = etd_sysfx_os::desktop::show_toast(&title, "Member <A> joined & left");
    // Ask the same osascript sender to remove just this run's delivered item.
    const REMOVE: &str = r#"ObjC.import("AppKit");
function run(argv) {
    const center = $.NSUserNotificationCenter.defaultUserNotificationCenter;
    const items = center.deliveredNotifications;
    for (let i = 0; i < items.count; i++) {
        const item = items.objectAtIndex(i);
        if (ObjC.unwrap(item.title) === argv[0]) center.removeDeliveredNotification(item);
    }
}"#;
    // no-window: this test is compiled only on macOS.
    let removed = std::process::Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", REMOVE, "--", &title])
        .status()
        .unwrap();
    assert!(removed.success());
    result.unwrap();
}
