//! The elevated session host (doc#13 #choose #sequence #lifetime), Windows
//! only: `etd-host run --mode elevated-session`, started through one UAC
//! prompt when the UI runs unelevated, or directly when the UI is already
//! elevated, and reached on `\\.\pipe\easytier-desk-session-<SID>` with the
//! current-user-elevated identity check.
//!
//! The OS side (token elevation, `ShellExecuteEx runas`, the inheritance-free
//! direct start; see `etd_sysfx_os::windows::elevation` for what each one
//! controls) is behind [`ElevationStarter`], implemented by the UI with
//! `etd-sysfx-os`; this module holds the decisions. Nothing here prompts on
//! its own: only [`crate::HostLauncher::ensure`] for the session form, which
//! the user's Connect triggers, starts a host.
use crate::{
    HostTarget, LaunchError, SessionRefusal,
    cleanup_report::{self, CleanupReport},
};
use etd_contract::HostMode;
use etd_ipc::{Endpoint, ServerExpectation, ServerRequirement};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// Command line of the elevated session host.
pub const SESSION_HOST_ARGS: [&str; 3] = ["run", "--mode", "elevated-session"];
/// Command line that reclaims the current user's session leftovers.
pub const RECLAIM_ARGS: [&str; 3] = ["reclaim", "--mode", "elevated-session"];
/// Command line that reclaims every user's session leftovers.
pub const RECLAIM_ALL_USERS_ARGS: [&str; 4] =
    ["reclaim", "--mode", "elevated-session", "--all-users"];

/// The refusal behind the session host's exit code
/// ([`etd_ipc::session_exit`], shared with etd-host).
pub fn refusal_of(exit_code: u32) -> Option<SessionRefusal> {
    use etd_ipc::session_exit as exit;
    let code = u8::try_from(exit_code).ok()?;
    [
        (exit::SERVICE_INSTALLED, SessionRefusal::ServiceInstalled),
        (exit::NOT_CONFORMING, SessionRefusal::NotConforming),
        (
            exit::OTHER_USERS_LEFTOVERS,
            SessionRefusal::OtherUsersLeftovers,
        ),
        (exit::ENDPOINT_UNAVAILABLE, SessionRefusal::EndpointOccupied),
    ]
    .into_iter()
    .find_map(|(known, refusal)| (known == code).then_some(refusal))
}

/// The elevated session host started by the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevatedSessionConfig {
    /// Absolute path of the sibling `etd-host` executable.
    pub program: PathBuf,
    pub endpoint: Endpoint,
    pub expectation: ServerExpectation,
}

impl ElevatedSessionConfig {
    /// The current user's session endpoint. Windows only.
    pub fn standard(program: PathBuf) -> io::Result<Self> {
        let user = etd_ipc::platform::current_user()?;
        let endpoint = session_endpoint(&user)?;
        let expectation = ServerExpectation {
            exe_dir: program.parent().map(Path::to_path_buf).unwrap_or_default(),
            requirement: ServerRequirement::CurrentUserElevated,
        };
        Ok(Self {
            program,
            endpoint,
            expectation,
        })
    }

    pub fn target(&self) -> HostTarget {
        HostTarget {
            mode: HostMode::ElevatedSession,
            endpoint: self.endpoint.clone(),
            expectation: self.expectation.clone(),
        }
    }
}

fn session_endpoint(user: &etd_ipc::OsUserId) -> io::Result<Endpoint> {
    match user {
        etd_ipc::OsUserId::WindowsSid(sid) if cfg!(windows) => {
            Ok(Endpoint::NamedPipe(etd_ipc::session_pipe_name(sid)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the elevated session host exists on Windows only",
        )),
    }
}

/// The elevation of the UI's own token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiElevation {
    /// A split-token administrator running unelevated: one UAC prompt.
    Limited,
    /// Already elevated ("Run as administrator", or UAC off).
    Elevated,
    /// A standard account: the session form is not offered (msg#1408).
    Standard,
}

/// A process started through an [`ElevationStarter`].
pub trait StartedProcess: Send {
    /// The exit code once it has ended, `None` while it runs.
    fn exit_code(&mut self) -> io::Result<Option<u32>>;
}

#[derive(Debug)]
pub enum StartError {
    /// The user declined the UAC prompt.
    Cancelled,
    Failed(io::Error),
}

/// Starts programs elevated. Both starts take an absolute program and fixed
/// arguments and ask for no window; only [`ElevationStarter::start_direct`]
/// controls the environment and handle inheritance.
pub trait ElevationStarter: Send + Sync {
    fn elevation(&self) -> io::Result<UiElevation>;
    /// `runas` through the UAC consent prompt, with no window requested.
    /// Blocks until it was answered and cannot be cancelled. The OS creates
    /// the process: the caller cannot set its environment or handles.
    fn start_with_consent(
        &self,
        program: &Path,
        args: &[&str],
    ) -> Result<Box<dyn StartedProcess>, StartError>;
    /// From an elevated UI: no inherited handles, a minimal environment, no
    /// window.
    fn start_direct(
        &self,
        program: &Path,
        args: &[&str],
    ) -> Result<Box<dyn StartedProcess>, StartError>;
}

/// Start `program` elevated the way the session host is started (doc#13
/// #choose): one UAC prompt from an unelevated administrator, a direct start
/// from an elevated UI, nothing for a standard account. Blocks while the
/// prompt is shown; call it on a blocking worker.
pub fn start_elevated(
    starter: &dyn ElevationStarter,
    program: &Path,
    args: &[&str],
) -> Result<Box<dyn StartedProcess>, LaunchError> {
    let elevation = starter
        .elevation()
        .map_err(|error| LaunchError::Io(format!("cannot read this process's token: {error}")))?;
    let started = match elevation {
        UiElevation::Limited => starter.start_with_consent(program, args),
        UiElevation::Elevated => starter.start_direct(program, args),
        UiElevation::Standard => return Err(LaunchError::Unsupported(HostMode::ElevatedSession)),
    };
    started.map_err(|error| match error {
        StartError::Cancelled => LaunchError::ElevationDenied,
        StartError::Failed(error) => LaunchError::Spawn(error.to_string()),
    })
}

/// The session form of [`crate::launcher_user::LocalHostLauncher`].
#[derive(Clone)]
pub struct SessionParts {
    pub config: ElevatedSessionConfig,
    pub starter: Arc<dyn ElevationStarter>,
    /// The saved first-run choice. Unless it is the session form, a probe
    /// that cannot verify the session pipe logs it and looks further.
    pub choice: Option<HostChoiceFile>,
}

/// Runs `work` on a thread of its own and hands its result back.
///
/// For the UAC consent call and the clean-up, which block until the user
/// answers: a new thread can become the COM single-threaded apartment
/// `ShellExecuteEx` needs, no pool thread is held, and the thread is not
/// joined, so the UI exits without waiting for an open prompt.
pub fn on_own_thread<T: Send + 'static>(
    name: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = Result<T, LaunchError>> + Send + 'static {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .map(drop)
        .map_err(|error| LaunchError::Spawn(format!("cannot start a thread: {error}")));
    async move {
        spawned?;
        rx.await
            .map_err(|_| LaunchError::Io("the thread ended without a result".into()))
    }
}

/// Why the session clean-up failed. Not a [`LaunchError`]: no host is
/// started, so the host-start wording and guidance do not apply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CleanupError {
    /// The user declined the UAC prompt.
    #[error("administrator permission was not given")]
    Declined,
    /// This account cannot elevate (a standard user), or there is no
    /// session form on this platform.
    #[error("the clean-up needs an administrator account")]
    Unsupported,
    /// `etd-host reclaim` could not be started.
    #[error("cannot start the clean-up: {0}")]
    Start(String),
    /// It refused with one of the session host's refusal exit codes.
    #[error("{0}")]
    Refused(SessionRefusal),
    /// It ended with another non-zero exit code. `report` is what it wrote
    /// for this run with that same exit code, if anything could be read
    /// (a UAC start cannot carry its output back).
    #[error("the clean-up stopped with exit code {code}")]
    Failed {
        code: u32,
        report: Option<CleanupReport>,
    },
    #[error("the clean-up did not finish within {} seconds", .0.as_secs())]
    Timeout(Duration),
    /// Waiting on the process, or the thread it ran on, failed.
    #[error("cannot follow the clean-up: {0}")]
    Io(String),
}

impl CleanupError {
    /// The text after "Clean-up failed: ": what happened and what the user
    /// can do, in words they know (channel memory `ui-errors`: never "run a
    /// command to find out").
    pub fn user_text(&self) -> String {
        const RETRY: &str = "Press Clean Up to try again.";
        match self {
            Self::Declined => {
                "Administrator permission was not given. Press Clean Up to be asked again.".into()
            }
            Self::Unsupported => {
                "This account is not an administrator, so it cannot clean up the elevated session."
                    .into()
            }
            Self::Start(detail) => format!("The clean-up could not start ({detail}). {RETRY}"),
            Self::Refused(SessionRefusal::ServiceInstalled) => {
                "The EasyTier system service is installed on this computer; it cleans up on its own."
                    .into()
            }
            Self::Refused(SessionRefusal::NotConforming) => {
                "Your EasyTier session folder under %ProgramData%\\EasyTierDesk.session has the wrong owner or permissions. Ask an administrator to delete your folder there.".into()
            }
            Self::Refused(refusal) => format!("{refusal}. {RETRY}"),
            Self::Failed {
                report: Some(report),
                ..
            } if report.headline().is_some() => {
                report.headline().unwrap_or_default()
            }
            Self::Failed {
                code,
                report: Some(_),
            } => format!(
                "The clean-up stopped with an error (exit code {code}). See Details for what it reported. {RETRY}"
            ),
            Self::Failed { code, report: None } => format!(
                "The clean-up stopped with an error (exit code {code}) and left no details. Some network changes may remain. {RETRY}"
            ),
            Self::Timeout(limit) => format!(
                "The clean-up did not finish within {} seconds. Some network changes may remain. {RETRY}",
                limit.as_secs()
            ),
            Self::Io(detail) => format!("Lost track of the clean-up ({detail}). {RETRY}"),
        }
    }

    /// Lines for the Details expander: every cause and every object left in
    /// place the clean-up reported, if it reported any.
    pub fn details(&self) -> Vec<String> {
        match self {
            Self::Failed {
                report: Some(report),
                ..
            } => report.details(),
            _ => Vec::new(),
        }
    }
}

impl From<LaunchError> for CleanupError {
    fn from(error: LaunchError) -> Self {
        match error {
            LaunchError::ElevationDenied => Self::Declined,
            LaunchError::Unsupported(_) => Self::Unsupported,
            LaunchError::SessionRefused(refusal) => Self::Refused(refusal),
            LaunchError::Spawn(detail) => Self::Start(detail),
            other => Self::Io(other.to_string()),
        }
    }
}

/// A clean-up that finished: what it left in place (empty if nothing, or
/// if nothing was readable).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupDone {
    pub left_in_place: cleanup_report::LeftInPlace,
    /// The Details line saying firewall rules went through PowerShell.
    pub firewall_fallback: Option<String>,
}

impl CleanupDone {
    /// The success banner's text.
    pub fn user_text(&self) -> String {
        const DONE: &str = "Leftovers cleaned up. Press Connect to start again.";
        match self.left_in_place.summary() {
            Some(summary) => format!("{DONE} {summary}"),
            None => DONE.into(),
        }
    }

    /// Lines for the Details expander.
    pub fn details(&self) -> Vec<String> {
        let mut lines = self.left_in_place.details();
        lines.extend(self.firewall_fallback.clone());
        lines
    }
}

/// Where the clean-up's own result is read from (the UI: the protected
/// results file, `etd_sysfx_os::service::read_cleanup_result`).
pub trait CleanupResults: Send + Sync {
    fn read(&self) -> io::Result<Vec<u8>>;
}

/// No result source: every outcome falls back to the exit code.
pub struct NoCleanupResults;

impl CleanupResults for NoCleanupResults {
    fn read(&self) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// `etd-host reclaim --mode elevated-session [--all-users] --result-nonce
/// <hex>` started the same way as the host (one UAC prompt when
/// unelevated) and waited for up to `limit`. Runs no instance (doc#13
/// #lifetime "clean up leftovers"). The outcome comes from the exit code;
/// the reasons, from `results` when they are this run's (see
/// [`cleanup_report`]). Blocking until the user answered any prompt: run it
/// with [`on_own_thread`].
pub fn reclaim_session_leftovers(
    starter: &dyn ElevationStarter,
    program: &Path,
    all_users: bool,
    limit: Duration,
    results: &dyn CleanupResults,
) -> Result<CleanupDone, CleanupError> {
    let nonce = cleanup_report::new_nonce();
    let base: &[&str] = if all_users {
        &RECLAIM_ALL_USERS_ARGS
    } else {
        &RECLAIM_ARGS
    };
    let mut args = base.to_vec();
    args.extend(["--result-nonce", nonce.as_str()]);
    let mut process = start_elevated(starter, program, &args)?;
    let deadline = std::time::Instant::now() + limit;
    let code = loop {
        match process
            .exit_code()
            .map_err(|error| CleanupError::Io(error.to_string()))?
        {
            Some(code) => break code,
            None if std::time::Instant::now() >= deadline => {
                return Err(CleanupError::Timeout(limit));
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    let report = results
        .read()
        .ok()
        .and_then(|content| cleanup_report::parse(&content, &nonce, code, !all_users));
    match code {
        0 => Ok(report.map_or_else(CleanupDone::default, |r| CleanupDone {
            left_in_place: r.left_in_place,
            firewall_fallback: r.firewall_fallback,
        })),
        code => {
            Err(refusal_of(code)
                .map_or(CleanupError::Failed { code, report }, CleanupError::Refused))
        }
    }
}

/// The first-run choice in simple mode (doc#13 #choose): install the system
/// service, or ask for administrator permission each time the user connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostChoice {
    Service,
    ElevatedSession,
}

impl HostChoice {
    fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::ElevatedSession => "elevated-session",
        }
    }
}

/// Where the [`HostChoice`] is kept: one word in a file beside the profile
/// library. A missing or unreadable file means "not chosen yet".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostChoiceFile {
    path: PathBuf,
}

impl HostChoiceFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `host-choice` beside the default `profiles.toml`.
    pub fn default_path() -> Option<PathBuf> {
        crate::profiles_toml::TomlProfileStore::default_path()
            .and_then(|profiles| profiles.parent().map(|dir| dir.join("host-choice")))
    }

    pub fn load(&self) -> Option<HostChoice> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        [HostChoice::Service, HostChoice::ElevatedSession]
            .into_iter()
            .find(|choice| text.trim() == choice.as_str())
    }

    pub fn save(&self, choice: HostChoice) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.path, choice.as_str())
    }

    /// Forget only this UI's saved host form, e.g. following service removal.
    pub fn clear(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}
