use super::{
    DesktopError, DesktopFeature, UnavailableReason,
    login_file::{self, LoginFile},
};
use std::{env, io, path::Path, process::Command, time::Duration};

fn entry() -> Result<LoginFile, DesktopError> {
    let exe = env::current_exe()?;
    let exe = login_file::executable(&exe)?
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(LoginFile {
        path: login_file::home()?.join("Library/LaunchAgents/org.easytier.desktop.plist"),
        contents: format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>org.easytier.desktop</string>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProgramArguments</key><array><string>{exe}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
        ),
    })
}

pub(super) fn launch_at_login() -> Result<bool, DesktopError> {
    entry()?.enabled()
}
pub(super) fn set_launch_at_login(enabled: bool) -> Result<(), DesktopError> {
    entry()?.set(enabled)
}

pub(super) fn availability(feature: DesktopFeature) -> Result<(), DesktopError> {
    match feature {
        DesktopFeature::LaunchAtLogin => launch_at_login().map(drop),
        DesktopFeature::RevealFolder if Path::new("/usr/bin/open").is_file() => Ok(()),
        DesktopFeature::MemberNotifications if Path::new("/usr/bin/osascript").is_file() => Ok(()),
        _ => Err(DesktopError::Unavailable(UnavailableReason::MissingHelper)),
    }
}

fn run(cmd: &mut Command) -> Result<(), DesktopError> {
    let status = crate::macos::status(cmd, Duration::from_secs(8)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => DesktopError::Unavailable(UnavailableReason::MissingHelper),
        io::ErrorKind::TimedOut => DesktopError::Unavailable(UnavailableReason::DesktopTimeout),
        _ => e.into(),
    })?;
    if !status.success() {
        return Err(io::Error::other(format!("Desktop helper exited with {status}")).into());
    }
    Ok(())
}

pub(super) fn reveal_folder(path: &Path) -> Result<(), DesktopError> {
    run(Command::new("/usr/bin/open").arg(path))
}

pub(super) fn show_toast(title: &str, body: &str) -> Result<(), DesktopError> {
    // Fixed AppleScript source. Both displayed strings are positional data.
    const SCRIPT: &str =
        "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
    run(Command::new("/usr/bin/osascript").args(["-e", SCRIPT, "--", title, body]))
}
