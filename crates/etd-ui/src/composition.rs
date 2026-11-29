//! Composition root helpers: real gRPC client factory (`GrpcHostClient` + `LocalConnector`),
//! elevation-aware `LocalHostLauncher`, `TomlProfileStore`, and service installation command.

use crate::i18n::{Diagnostic, t};

use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use async_trait::async_trait;
use etd_app::{
    AppServices, HostClientFactory, HostLauncher, HostTarget, LaunchError, ProfileStore,
    launcher_user::{LocalHostLauncher, ServiceHostConfig, UserHostConfig},
    profiles_toml::TomlProfileStore,
};
use etd_client::{
    HostClient,
    grpc::{ClientOptions, GrpcHostClient},
};
use etd_contract::HostMode;
use etd_ipc::{OsUserId, platform::LocalConnector};
use etd_sysfx_os::service::{NativeServiceManager, ServiceManager};

/// Marker phrase used when an elevated process refuses to start a user-mode host.
pub const ELEVATED_USER_HOST_MESSAGE: &str =
    "an elevated process cannot start a user host; use the installed system service instead";

/// Real [`HostClientFactory`] wired to [`GrpcHostClient`] + [`LocalConnector`].
#[derive(Debug, Clone, Default)]
pub struct LocalGrpcClientFactory {
    options: ClientOptions,
}

impl LocalGrpcClientFactory {
    pub fn new(options: ClientOptions) -> Self {
        Self { options }
    }
}

impl HostClientFactory for LocalGrpcClientFactory {
    fn connect(&self, target: &HostTarget) -> Arc<dyn HostClient> {
        let connector = Arc::new(LocalConnector {
            expectation: target.expectation.clone(),
        });
        Arc::new(GrpcHostClient::new(
            connector,
            target.endpoint.clone(),
            self.options.clone(),
        ))
    }
}

/// Wraps a [`HostLauncher`] and refuses [`HostMode::User`] when the UI runs with
/// elevated privileges, matching `etd-host`'s security boundary so the UI can
/// immediately offer the system service instead.
pub struct ElevatedAwareLauncher {
    inner: Arc<dyn HostLauncher>,
    elevated: bool,
}

impl ElevatedAwareLauncher {
    pub fn new(inner: Arc<dyn HostLauncher>, elevated: bool) -> Self {
        Self { inner, elevated }
    }

    pub fn is_elevated(&self) -> bool {
        self.elevated
    }
}

#[async_trait]
impl HostLauncher for ElevatedAwareLauncher {
    async fn probe(&self) -> Result<Option<HostTarget>, LaunchError> {
        self.inner.probe().await
    }

    async fn ensure(&self, want: HostMode) -> Result<HostTarget, LaunchError> {
        if self.elevated && want == HostMode::User {
            return Err(LaunchError::Spawn(ELEVATED_USER_HOST_MESSAGE.to_owned()));
        }
        self.inner.ensure(want).await
    }
}

/// Returns whether the current desktop UI process is running with elevated privileges.
pub fn is_process_elevated() -> bool {
    NativeServiceManager.entry_is_elevated().unwrap_or(false)
}

/// Platform filename of the bundled host executable.
pub fn host_binary_name() -> &'static str {
    if cfg!(windows) {
        "etd-host.exe"
    } else {
        "etd-host"
    }
}

/// Sibling `etd-host` binary located alongside the current `etd-ui` executable.
pub fn sibling_host_binary() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(host_binary_name())))
}

/// Expected protected path of an installed service `etd-host` executable.
pub fn installed_service_binary() -> Option<PathBuf> {
    etd_sysfx_os::service::installed_host_dir()
        .ok()
        .map(|dir| dir.join(host_binary_name()))
}

/// Constructs the real [`TomlProfileStore`] at the user's configuration directory.
pub fn default_profile_store() -> io::Result<Arc<dyn ProfileStore>> {
    let path = TomlProfileStore::default_path().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            t!("install.profile_directory_missing"),
        )
    })?;
    Ok(Arc::new(TomlProfileStore::new(path)))
}

/// Builds the production [`AppServices`] (`GrpcHostClient + LocalConnector`,
/// elevation-aware `LocalHostLauncher`, `TomlProfileStore`).
pub fn build_local_services() -> io::Result<(AppServices, bool)> {
    let elevated = is_process_elevated();
    let service = installed_service_binary().map(ServiceHostConfig::standard);
    let user = if elevated {
        None
    } else {
        sibling_host_binary().and_then(|program| UserHostConfig::standard(program).ok())
    };
    let local_launcher = Arc::new(LocalHostLauncher::new(service, user));
    let launcher: Arc<dyn HostLauncher> =
        Arc::new(ElevatedAwareLauncher::new(local_launcher, elevated));
    let profiles = default_profile_store()?;
    let clients: Arc<dyn HostClientFactory> = Arc::new(LocalGrpcClientFactory::default());
    Ok((
        AppServices {
            clients,
            launcher,
            profiles,
        },
        elevated,
    ))
}

/// Injectable service installer invoked when the user accepts the UI's offer to
/// install the system service (`NotInstalled` or elevated user-host refusal).
pub trait ServiceInstaller: Send + Sync {
    /// Runs `etd-host install --allow-user <current-user>` (blocking; called on a
    /// background executor off the GPUI UI thread).
    fn install(&self) -> Result<(), Diagnostic>;
}

/// Real platform service installer that runs the sibling `etd-host install`.
#[derive(Debug, Clone)]
pub struct PlatformServiceInstaller {
    host_binary: Option<PathBuf>,
    allow_user: Option<String>,
    elevated: bool,
}

impl PlatformServiceInstaller {
    pub fn detect() -> Self {
        let host_binary = sibling_host_binary();
        let allow_user = current_user_allow_arg().ok();
        let elevated = is_process_elevated();
        Self {
            host_binary,
            allow_user,
            elevated,
        }
    }

    pub fn with_parts(
        host_binary: Option<PathBuf>,
        allow_user: Option<String>,
        elevated: bool,
    ) -> Self {
        Self {
            host_binary,
            allow_user,
            elevated,
        }
    }

    fn resolved_args(&self) -> Result<(PathBuf, Vec<String>), Diagnostic> {
        let binary = self
            .host_binary
            .clone()
            .filter(|path| path.exists())
            .ok_or_else(|| {
                Diagnostic::new(
                    t!("install.binary_missing", binary = host_binary_name()),
                    "",
                )
            })?;
        let mut args = vec!["install".to_owned()];
        if let Some(user) = &self.allow_user {
            args.push("--allow-user".to_owned());
            args.push(user.clone());
        }
        Ok((binary, args))
    }
}

impl ServiceInstaller for PlatformServiceInstaller {
    fn install(&self) -> Result<(), Diagnostic> {
        let (binary, args) = self.resolved_args()?;
        if self.elevated {
            return run_direct(&binary, &args);
        }
        run_elevated(&binary, &args)
    }
}

fn current_user_allow_arg() -> io::Result<String> {
    match etd_ipc::platform::current_user()? {
        OsUserId::WindowsSid(sid) => Ok(sid),
        OsUserId::UnixUid(uid) => Ok(uid.to_string()),
        _ => Err(io::Error::other(t!(
            "install.unsupported_os_user_identifier"
        ))),
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn run_direct(binary: &Path, args: &[String]) -> Result<(), Diagnostic> {
    let mut command = Command::new(binary);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
    let output = command.args(args).output().map_err(|error| {
        Diagnostic::new(
            t!("install.failed_to_launch_error", binary = binary.display()),
            error.to_string(),
        )
    })?;
    install_result(output)
}

fn install_result(output: std::process::Output) -> Result<(), Diagnostic> {
    if output.status.success() {
        return Ok(());
    }
    Err(Diagnostic::new(
        t!(
            "install.service_install_exited_with",
            status = output.status
        ),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

#[cfg(windows)]
fn run_elevated(binary: &Path, args: &[String]) -> Result<(), Diagnostic> {
    fn ps_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "''"))
    }
    let file_path = ps_quote(&binary.to_string_lossy());
    let arg_list = args
        .iter()
        .map(|arg| ps_quote(arg))
        .collect::<Vec<_>>()
        .join(", ");
    let script = format!(
        "$p = Start-Process -FilePath {file_path} -ArgumentList @({arg_list}) -Verb RunAs -WindowStyle Hidden -PassThru -Wait; exit $p.ExitCode"
    );
    let mut command = Command::new("powershell.exe");
    std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
    let output = command
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|error| Diagnostic::new(t!("install.uac_failed"), error.to_string()))?;
    install_result(output)
}

#[cfg(target_os = "linux")]
fn run_elevated(binary: &Path, args: &[String]) -> Result<(), Diagnostic> {
    // no-window: Linux only
    let mut cmd = Command::new("pkexec");
    cmd.arg(binary).args(args);
    let output = cmd
        .output()
        .map_err(|error| Diagnostic::new(t!("install.pkexec_failed"), error.to_string()))?;
    install_result(output)
}

#[cfg(target_os = "macos")]
fn run_elevated(binary: &Path, args: &[String]) -> Result<(), Diagnostic> {
    fn sh_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
    let mut parts = vec![sh_quote(&binary.to_string_lossy())];
    parts.extend(args.iter().map(|arg| sh_quote(arg)));
    let shell_cmd = parts.join(" ");
    let escaped_for_as = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped_for_as}\" with administrator privileges");
    // no-window: macOS only
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|error| Diagnostic::new(t!("install.authorization_failed"), error.to_string()))?;
    install_result(output)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn run_elevated(_binary: &Path, _args: &[String]) -> Result<(), Diagnostic> {
    Err(Diagnostic::new(t!("install.manual_install"), ""))
}
