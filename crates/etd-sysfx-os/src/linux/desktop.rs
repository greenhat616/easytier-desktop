use super::{
    DesktopError, DesktopFeature, UnavailableReason,
    login_file::{self, LoginFile},
};
use std::{
    collections::HashMap,
    env,
    fmt::Write as _,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    time::Duration,
};
use zbus::{Connection, Proxy, Variant};

fn entry() -> Result<LoginFile, DesktopError> {
    let config = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let directory = match config {
        Some(config) => config,
        None => login_file::home()?.join(".config"),
    };
    let exe = env::current_exe()?;
    let path = login_file::executable(&exe)?;
    if path.contains('=') {
        return Err(DesktopError::Unavailable(
            UnavailableReason::InvalidLoginPath,
        ));
    }
    // Desktop Entry has two escaping passes: first the string value, then the
    // quoted Exec argument. Literal percent signs survive field expansion.
    let mut arg = String::new();
    for c in path.chars() {
        if matches!(c, '"' | '$' | '\u{60}' | '\\') {
            arg.push('\\');
        }
        if c == '%' {
            arg.push('%');
        }
        arg.push(c);
    }
    let arg = arg.replace('\\', "\\\\");
    Ok(LoginFile {
        path: directory.join("autostart/easytier-desktop.desktop"),
        contents: format!(
            "[Desktop Entry]\nType=Application\nName=EasyTier Desktop\nExec=\"{arg}\"\nTerminal=false\n"
        ),
    })
}

pub(super) fn launch_at_login() -> Result<bool, DesktopError> {
    entry()?.enabled()
}
pub(super) fn set_launch_at_login(enabled: bool) -> Result<(), DesktopError> {
    entry()?.set(enabled)
}

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
const FILE_MANAGER: &str = "org.freedesktop.FileManager1";

/// GPUI calls the synchronous desktop port from a worker outside Tokio.
fn session_call<T>(
    missing: UnavailableReason,
    operation: impl Future<Output = zbus::Result<T>>,
) -> Result<T, DesktopError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(4), operation)
            .await
            .map_err(|_| DesktopError::Unavailable(UnavailableReason::DesktopTimeout))?
            .map_err(|_| DesktopError::Unavailable(missing))
    })
}

pub(super) fn availability(feature: DesktopFeature) -> Result<(), DesktopError> {
    let (service, missing) = match feature {
        DesktopFeature::LaunchAtLogin => return launch_at_login().map(drop),
        DesktopFeature::MemberNotifications => {
            (NOTIFICATIONS, UnavailableReason::NoNotificationService)
        }
        DesktopFeature::RevealFolder => (FILE_MANAGER, UnavailableReason::NoFolderOpener),
    };
    let available = session_call(missing, async {
        let connection = Connection::session().await?;
        let bus = zbus::fdo::DBusProxy::new(&connection).await?;
        if bus.name_has_owner(service.try_into()?).await? {
            return Ok(true);
        }
        Ok(bus
            .list_activatable_names()
            .await?
            .iter()
            .any(|name| name.as_str() == service))
    })?;
    if available {
        Ok(())
    } else {
        Err(DesktopError::Unavailable(missing))
    }
}

pub(super) fn show_toast(title: &str, body: &str) -> Result<(), DesktopError> {
    session_call(UnavailableReason::NoNotificationService, async {
        let connection = Connection::session().await?;
        let proxy = Proxy::new(
            &connection,
            NOTIFICATIONS,
            "/org/freedesktop/Notifications",
            NOTIFICATIONS,
        )
        .await?;
        let caps: Vec<String> = proxy.call("GetCapabilities", &()).await?;
        let body = if caps.iter().any(|s| s == "body-markup") {
            body.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        } else {
            body.to_owned()
        };
        let hints: HashMap<&str, Variant<'_>> = [("transient", Variant::from(true))].into();
        let _: u32 = proxy
            .call(
                "Notify",
                &(
                    "EasyTier Desktop",
                    0u32,
                    "easytier-desktop",
                    title,
                    body,
                    Vec::<String>::new(),
                    hints,
                    5000i32,
                ),
            )
            .await?;
        Ok(())
    })
}

/// FileManager1 takes file URIs, including for paths that are not UTF-8.
fn file_uri(path: &Path) -> String {
    let mut uri = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            uri.push(char::from(b));
        } else {
            write!(uri, "%{b:02X}").expect("writing to a String cannot fail");
        }
    }
    uri
}

pub(super) fn reveal_folder(path: &Path) -> Result<(), DesktopError> {
    session_call(UnavailableReason::NoFolderOpener, async {
        let connection = Connection::session().await?;
        let proxy = Proxy::new(
            &connection,
            FILE_MANAGER,
            "/org/freedesktop/FileManager1",
            FILE_MANAGER,
        )
        .await?;
        proxy.call("ShowFolders", &(vec![file_uri(path)], "")).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_uri_keeps_separators_and_escapes_reserved_bytes() {
        assert_eq!(
            file_uri(Path::new("/tmp/a #%?")),
            "file:///tmp/a%20%23%25%3F"
        );
    }
}
