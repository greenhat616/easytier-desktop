//! Composition root: all OS work is performed by the adapters it assembles.
use crate::storage::{self, FileIndex};
use crate::unavailable::{BlockedDriver, FirewallGated, MissingNative, NoNewEffects};
use anyhow::{Context, Result, bail, ensure};
use etd_contract::{
    AllowEntry, HostMode, Role,
    v1::{self, OsPrincipal, os_principal::Id},
};
use etd_core_api::CoreDriver;
use etd_core_easytier::EasyTierDriver;
use etd_host_core::{
    api::{HostDeps, HostDirs},
    auth::allow_list::AllowListAuthorizer,
    core_store::manifest::ManifestCoreStore,
    reclaimers::host_reclaimers_with_identity,
};
use etd_ipc::{
    Endpoint, HostForm, ListenerPolicy, OsUserId,
    platform::{self, HeldHostLock, LocalListener},
};
use etd_proc::{
    Clock, ProcessEngine,
    backoff::{BackoffPolicy, SystemClock},
    processkit_engine::ProcessKitEngine,
};
use etd_sysfx::{
    BootId, Candidate, CandidateSource, Change, ChangeSet, Effect, EffectId, EffectKind,
    EffectScope, EffectState, GenerationOutcome, Ledger, ObjectKey, Observation, ReclaimDeps,
    ReclaimEngine, ReclaimReport, ReclaimScope, RepairIndexStore, RequestDigest, RequestRecord,
    ScopeFilter, SystemObserver, engine::ReclaimEngineImpl, sqlite::SqliteLedger,
};
use etd_sysfx_os::{
    OsConfig, OsError,
    service::{
        DeferredOutcome, HostFilesystem, HostLayout, LifecycleJournal, MaintenanceLock,
        NativeHostFilesystem, NativeServiceManager, Phase, Resource, ServiceManager, UpgradeStage,
    },
};
#[cfg(windows)]
use std::io;
use std::sync::Arc;
use tokio::sync::watch;

#[path = "serving.rs"]
mod serving;
pub(crate) use serving::LayoutLock;
use serving::policy;
#[cfg(test)]
#[allow(unused_imports)] // imported by the native composition fixture
pub(crate) use serving::serve_with_deps_and;
#[cfg(windows)]
use serving::valid_sid;
#[path = "cleanup_result.rs"]
pub(crate) mod cleanup_result;
#[path = "session.rs"]
mod session;
#[path = "upgrade.rs"]
pub(crate) mod upgrade;
// Used by main.rs; tests that include this file do not.
#[cfg_attr(test, allow(unused_imports))]
pub(crate) use session::SessionRefusal;
/// The process exit code of a failed command: a session refusal's own code
/// (3 to 6), otherwise 1.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn exit_status(error: &anyhow::Error) -> u8 {
    SessionRefusal::find(error).map_or(1, |refusal| refusal.exit_code())
}
/// See [`serving::RUNTIME_SHUTDOWN`].
pub(crate) const RUNTIME_SHUTDOWN: std::time::Duration = serving::RUNTIME_SHUTDOWN;
/// See [`serving::stop_worst_case`].
#[cfg(windows)]
pub(crate) fn stop_worst_case() -> std::time::Duration {
    serving::stop_worst_case()
}
const LEDGER: &str = "ledger.sqlite3";

fn layout(mode: HostMode) -> Result<HostLayout> {
    match mode {
        HostMode::Service => Ok(NativeHostFilesystem.service_layout()?),
        HostMode::User => {
            #[cfg(target_os = "linux")]
            let runtime = Some(platform::user_runtime_dir());
            #[cfg(target_os = "macos")]
            let runtime = Some(platform::user_runtime_dir()?);
            #[cfg(windows)]
            let runtime: Option<std::path::PathBuf> = None;
            Ok(NativeHostFilesystem.user_layout(None, runtime.as_deref())?)
        }
        // Only an elevated administrator's token gets a layout: the
        // directories come from ProgramData and the token's own SID.
        HostMode::ElevatedSession => {
            #[cfg(windows)]
            {
                let token = etd_sysfx_os::service::elevated_session_token()?;
                Ok(NativeHostFilesystem.session_layout(&token.sid)?)
            }
            #[cfg(unix)]
            bail!("the elevated session host is Windows-only")
        }
        HostMode::Unspecified => bail!("unsupported host mode"),
    }
}

/// How a host form owns its listener.
fn host_form(mode: HostMode) -> Result<HostForm> {
    Ok(match mode {
        HostMode::Service => HostForm::Service,
        HostMode::User => HostForm::User,
        HostMode::ElevatedSession => HostForm::ElevatedSession,
        HostMode::Unspecified => bail!("unsupported host mode"),
    })
}

fn endpoint(mode: HostMode, layout: &HostLayout) -> Result<Endpoint> {
    #[cfg(windows)]
    {
        let _ = layout;
        let user_sid = || match platform::current_user()? {
            OsUserId::WindowsSid(sid) => Ok(sid),
            _ => bail!("Windows user SID unavailable"),
        };
        match mode {
            HostMode::Service => Ok(Endpoint::NamedPipe(etd_ipc::SERVICE_PIPE_NAME.into())),
            HostMode::User => Ok(Endpoint::NamedPipe(format!(
                r"\\.\pipe\easytier-desk-user-{}",
                user_sid()?
            ))),
            HostMode::ElevatedSession => {
                Ok(Endpoint::NamedPipe(session::endpoint_name(&user_sid()?)))
            }
            HostMode::Unspecified => bail!("unsupported host mode"),
        }
    }
    #[cfg(unix)]
    {
        ensure!(
            matches!(mode, HostMode::Service | HostMode::User),
            "unsupported host mode on this platform"
        );
        Ok(Endpoint::UnixSocket(
            layout
                .socket_dir
                .as_ref()
                .context("missing socket directory")?
                .join("host.sock"),
        ))
    }
}

fn os_config(layout: &HostLayout) -> OsConfig {
    OsConfig {
        state_dir: layout.state.clone(),
        run_dir: layout.run.clone(),
        core_store_dir: layout.cores.clone(),
    }
}

fn prepare(mode: HostMode, layout: &HostLayout) -> Result<()> {
    match mode {
        HostMode::User => {
            ensure!(
                !NativeServiceManager.entry_is_elevated()?,
                "an elevated token cannot operate a user host; use the installed system service instead"
            );
            NativeHostFilesystem.prepare_user(layout)?;
        }
        HostMode::Service => NativeHostFilesystem.validate_service(layout)?,
        // Prepared under its locks by `session::acquire` / `reclaim_own`.
        HostMode::ElevatedSession => {
            bail!("the elevated session host is prepared under its locks")
        }
        HostMode::Unspecified => bail!("unsupported host mode"),
    }
    Ok(())
}

/// The kernel's profile variables under the elevated session host: the
/// protected, empty `<SID>\profile`, never the user's own profile.
fn profile_env(profile: &std::path::Path) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> =
        ["USERPROFILE", "APPDATA", "LOCALAPPDATA"]
            .into_iter()
            .map(|name| (name.into(), profile.as_os_str().to_owned()))
            .collect();
    let mut components = profile.components();
    if let Some(std::path::Component::Prefix(drive)) = components.next() {
        env.push(("HOMEDRIVE".into(), drive.as_os_str().to_owned()));
        env.push((
            "HOMEPATH".into(),
            components.as_path().as_os_str().to_owned(),
        ));
    }
    env
}

/// The account a host form serves and, for the elevated session, its
/// Windows session (peers must share it).
fn host_owner(mode: HostMode) -> Result<(Option<OsUserId>, Option<u32>)> {
    serving::host_owner(mode).map_err(Into::into)
}

struct Dependencies {
    portable_profiles: Arc<ManifestCoreStore>,
    host: Arc<HostDeps>,
    missing: Option<String>,
    sqlite: Arc<SqliteLedger>,
}
impl Dependencies {
    async fn close(self) -> Result<()> {
        drop(self.host);
        Arc::try_unwrap(self.sqlite)
            .map_err(|_| anyhow::anyhow!("ledger still has active owners"))?
            .close()
            .await?;
        Ok(())
    }
}

/// The service installation's files are gone while its journal remains: a
/// third-party uninstall tool deleted the protected install directory and
/// the service (topic#131). Only a missing directory counts; any other
/// error, a reparse point included, fails as before.
fn install_files_gone(layout: &HostLayout) -> Result<bool> {
    if !cfg!(windows) || NativeServiceManager.is_registered()? {
        return Ok(false);
    }
    let install = layout
        .executable
        .parent()
        .context("service image has no directory")?;
    match std::fs::symlink_metadata(install) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
        Ok(_) => Ok(false),
    }
}

/// Purge-reclaim the service ledger of an installation whose image is gone
/// ([`install_files_gone`]): only the state directory is verified, and the
/// process engine's helper is this maintenance command's own image (the
/// MSI payload, which only an administrator can write), never anything
/// the service runs.
async fn reclaim_without_image(layout: &HostLayout) -> Result<()> {
    NativeHostFilesystem.validate_state(layout)?;
    ensure!(
        storage::ledger_exists(&layout.state)?,
        "ownership ledger missing; refusing unverified purge"
    );
    let parts = ledger_parts(layout, etd_sysfx_os::service::current_exe()?).await?;
    reclaim_with(
        parts.ledger.as_ref(),
        parts.reclaim.as_ref(),
        parts.observer.as_ref(),
        true,
    )
    .await?;
    let LedgerParts {
        sqlite,
        ledger,
        reclaim,
        process,
        ..
    } = parts;
    drop((ledger, reclaim, process));
    Arc::try_unwrap(sqlite)
        .map_err(|_| anyhow::anyhow!("ledger still has active owners"))?
        .close()
        .await?;
    Ok(())
}

/// A layout's ledger and reclaim engine: what [`dependencies`] builds
/// before the kernel store, and all an uninstall of an installation whose
/// image is gone can build.
struct LedgerParts {
    clock: Arc<dyn Clock>,
    process: Arc<dyn ProcessEngine>,
    index: Arc<FileIndex>,
    missing: Option<String>,
    install_key: etd_sysfx::InstallKey,
    sqlite: Arc<SqliteLedger>,
    ledger: Arc<dyn Ledger>,
    reclaim: Arc<ReclaimEngineImpl>,
    boot_id: Arc<dyn etd_sysfx::BootIdSource>,
    observer: Arc<dyn SystemObserver>,
    fence: Option<Arc<dyn etd_sysfx::PortFence>>,
}

/// `helper`: the image the process engine starts as its console-control
/// helper; the installed host image everywhere but [`reclaim_without_image`].
async fn ledger_parts(layout: &HostLayout, helper: std::path::PathBuf) -> Result<LedgerParts> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut engine = ProcessKitEngine::with_console_helper(helper);
    if let Some(profile) = &layout.profile {
        engine = engine.with_env(profile_env(profile));
    }
    let process: Arc<dyn ProcessEngine> = Arc::new(engine);
    let index = Arc::new(FileIndex::new(&layout.state));
    let ledger_exists = storage::ledger_exists(&layout.state)?;
    let fresh = !ledger_exists && index.load()?.is_none();
    let (os, missing) = match etd_sysfx_os::adapters(&os_config(layout)) {
        Ok(os) => {
            storage::native_history(&layout.state, true, fresh)?;
            (os, None)
        }
        Err(OsError::Unsupported(reason)) => {
            let never_enabled = storage::native_history(&layout.state, false, fresh)?;
            let reason = format!("native system adapters unavailable: {reason}");
            (
                MissingNative {
                    reason: reason.clone(),
                    never_enabled,
                }
                .adapters(),
                Some(reason),
            )
        }
        Err(error) => return Err(error.into()),
    };
    let boot = if missing.is_some() {
        BootId("native-adapter-unavailable".into())
    } else {
        os.boot_id.current()?
    };
    let install_key = index.initialize(ledger_exists)?;
    let sqlite = Arc::new(SqliteLedger::open(layout.state.join(LEDGER), boot).await?);
    let ledger: Arc<dyn Ledger> = if missing.is_some() {
        Arc::new(NoNewEffects(sqlite.clone()))
    } else {
        sqlite.clone()
    };
    let mut reclaimers = os.reclaimers;
    reclaimers.extend(host_reclaimers_with_identity(
        process.clone(),
        clock.clone(),
        layout.run.clone(),
        Some(etd_sysfx_os::service::epoch_directory_identity),
    ));
    let run_dir = layout.run.clone();
    let reclaim = Arc::new(
        ReclaimEngineImpl::new(ReclaimDeps {
            ledger: ledger.clone(),
            reclaimers,
            sweeper: os.sweeper,
            boot_id: os.boot_id.clone(),
            repair_index: index.clone(),
        })
        .with_epoch_config_cleanup(move |dir, mode| {
            etd_sysfx_os::service::clean_epoch_config(&run_dir, dir, mode)
        }),
    );
    Ok(LedgerParts {
        clock,
        process,
        index,
        missing,
        install_key,
        sqlite,
        ledger,
        reclaim,
        boot_id: os.boot_id,
        observer: os.observer,
        fence: os.fence,
    })
}

async fn dependencies(mode: HostMode, layout: &HostLayout) -> Result<Dependencies> {
    let LedgerParts {
        clock,
        process,
        index,
        missing,
        install_key,
        sqlite,
        ledger,
        reclaim,
        boot_id,
        observer,
        fence,
    } = ledger_parts(layout, layout.executable.clone()).await?;
    if mode == HostMode::User {
        storage::cleanup_user_core_orphans(&layout.cores)?;
    }
    if mode == HostMode::User && !storage::manifest_exists(&layout.cores)? {
        storage::install_bundled_cores(
            layout
                .executable
                .parent()
                .context("missing user host image directory")?,
            &layout.cores,
            mode,
        )
        .await?;
    } else {
        storage::initialize_manifest(&layout.cores)?;
    }
    let driver: Arc<dyn CoreDriver> = match &missing {
        Some(reason) => Arc::new(BlockedDriver(reason.clone())),
        // Only privileged hosts own firewall rule records.
        None if matches!(mode, HostMode::Service | HostMode::ElevatedSession) => {
            Arc::new(FirewallGated {
                inner: EasyTierDriver,
                supported: firewall_cleanup_supported,
            })
        }
        None => Arc::new(EasyTierDriver),
    };
    let store = ManifestCoreStore::new(
        layout.cores.clone(),
        mode,
        driver.clone(),
        storage::trusted_cores(),
    )?;
    // Privileged hosts may load drivers from a kernel directory.
    let privileged = match mode {
        HostMode::Service | HostMode::ElevatedSession => true,
        HostMode::User | HostMode::Unspecified => false,
    };
    let store = Arc::new(if privileged {
        store.with_removal_guard(|dir| {
            etd_sysfx_os::driver_bundle_referenced(dir)
                .map_err(|error| etd_host_core::core_store::StoreError::Io(error.to_string()))
        })
    } else {
        store
    });
    let (owner, session) = host_owner(mode)?;
    let authorizer = Arc::new(AllowListAuthorizer::new(mode, owner).with_session(session));
    authorizer.load(ledger.as_ref()).await?;
    let host = Arc::new(HostDeps {
        mode,
        dirs: HostDirs {
            state_dir: layout.state.clone(),
            run_dir: layout.run.clone(),
            core_store_dir: layout.cores.clone(),
        },
        process,
        restart_policy: Arc::new(|| Box::new(BackoffPolicy::new())),
        clock,
        ledger,
        repair_index: index,
        reclaim,
        boot_id,
        install_key,
        observer,
        fence: if privileged { fence } else { None },
        core: driver,
        core_store: store.clone(),
        authorizer,
    });
    Ok(Dependencies {
        portable_profiles: store,
        host,
        missing,
        sqlite,
    })
}

pub async fn run(mode: HostMode) -> HostExit {
    run_until(mode, None).await
}

/// How a host run ended. The singleton lock stays held until [`HostExit::finish`],
/// which the caller runs only after shutting the runtime down, so no task or
/// blocking call of this host can still act once another process takes it.
pub struct HostExit {
    lock: Option<LayoutLock>,
    result: Result<()>,
    /// Every task, helper process and the ledger's writer confirmed ended.
    quiescent: bool,
    _logging: Option<tracing_appender::non_blocking::WorkerGuard>,
}

impl HostExit {
    /// `runtime_settled`: the runtime shut down before its timeout, so no
    /// blocking task of this host still runs. Unless both that and the
    /// host's own wind-down are confirmed, the lock is not released here:
    /// only the process's exit releases it, so nothing of this host can
    /// act once another process owns the ledger.
    pub fn finish(self, runtime_settled: bool) -> Result<()> {
        let quiescent = self.quiescent && runtime_settled;
        if let Some(lock) = self.lock {
            if !quiescent {
                tracing::error!(
                    stage = "shutdown.lock_kept",
                    host_quiescent = self.quiescent,
                    runtime_settled,
                    "host shutdown: not confirmed quiescent; the singleton lock is released only when the process exits"
                );
            }
            release(lock, quiescent);
        }
        self.result
    }
}

/// Whether this host can clean up firewall rules (Windows: a listed build
/// or a passed self-check; elsewhere there are none to clean up). `Err`:
/// what the user is told when a network with firewall rules is not started;
/// the technical reason goes to the log.
fn firewall_cleanup_supported() -> Result<(), String> {
    #[cfg(windows)]
    {
        etd_sysfx_os::windows::firewall_cleanup_supported()
            .map(|_| ())
            .map_err(|error| {
                tracing::warn!(stage = "firewall.launch_refused", %error, "a launch with firewall rules is refused");
                match error {
                    etd_sysfx_os::OsError::Os { message, .. } => firewall_refusal(&message),
                    other => other.to_string(),
                }
            })
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// The cause a firewall error's message starts with and the Windows build
/// it names: `fw_<reason> build=<digits> ...: <details>` (etd-sysfx-os,
/// `windows::firewall_cleanup_supported`).
#[cfg_attr(not(windows), allow(dead_code))]
fn firewall_cause(message: &str) -> Option<(&str, Option<&str>)> {
    fn word(w: &str) -> &str {
        w.trim_end_matches(':')
    }
    let reason = message
        .split_whitespace()
        .map(word)
        .find(|w| w.starts_with("fw_"))
        .filter(|w| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))?;
    let build = message
        .split_whitespace()
        .find_map(|w| word(w).strip_prefix("build="))
        .filter(|b| !b.is_empty() && b.bytes().all(|b| b.is_ascii_digit()));
    Some((reason, build))
}

/// What a firewall error says after its reason code, `build=` and
/// `rule="…"`: the first line of `<details>` in
/// `fw_<reason> build=<n> rule="<name>": <details>`. The same matching as
/// etd-app `cleanup_report::firewall_details` (no crate both may share; each
/// side has its test).
#[cfg_attr(not(windows), allow(dead_code))]
fn firewall_details<'a>(message: &'a str, reason: &str) -> Option<&'a str> {
    let rest = &message[message.find(reason)? + reason.len()..];
    // A rule name is quoted and may hold ": ".
    let rest = match rest.find("rule=\"") {
        Some(at) => {
            let name = &rest[at + "rule=\"".len()..];
            &name[name.find('"')? + 1..]
        }
        None => rest,
    };
    let details = rest.split_once(": ")?.1.lines().next()?.trim();
    (!details.is_empty()).then_some(details)
}

/// Why a network that needs firewall rules was not started, for the user
/// (doc#27 section 8). An error without a known cause is shown as it is.
#[cfg_attr(not(windows), allow(dead_code))]
fn firewall_refusal(message: &str) -> String {
    match firewall_cause(message) {
        Some(("fw_unavailable", build)) => format!(
            "This network needs Windows Firewall rules, and Easytier++ can't remove them again on \
             this Windows version{}, so it wasn't started.",
            build.map(|b| format!(" (build {b})")).unwrap_or_default()
        ),
        Some(("fw_service_stopped", _)) => "The Windows Defender Firewall service isn't running, \
             so this network's firewall rules can't be managed. Start that service and try again."
            .into(),
        Some(("fw_check_interrupted", _)) => {
            "The check of Windows Firewall was interrupted. Try again.".into()
        }
        // In the PowerShell fallback a request may have been carried out
        // before the time ran out: say what is not known.
        Some(("fw_timeout", _))
            if firewall_details(message, "fw_timeout")
                .is_some_and(|d| d.contains("PowerShell")) =>
        {
            "PowerShell didn't finish managing firewall rules in time, so it isn't known whether \
             they were changed. Try again; the next attempt checks again."
                .into()
        }
        Some(("fw_timeout", _)) => "Windows Firewall didn't answer in time. Try again.".into(),
        Some(("fw_powershell_failed", _)) => {
            let details = firewall_details(message, "fw_powershell_failed").unwrap_or_default();
            if details.contains("the host ended PowerShell") {
                "PowerShell was stopped while it was managing firewall rules, so it isn't known \
                 whether they were changed. Try again."
                    .into()
            } else if let Some((_, why)) = details.split_once(" is not started: ") {
                format!(
                    "PowerShell wasn't used to manage firewall rules because it failed \
                     Easytier++'s safety check of its files: {why}."
                )
            } else {
                format!("Firewall rules couldn't be managed through PowerShell: {details}")
            }
        }
        _ => message.to_owned(),
    }
}

/// Release `lock` now if `quiescent`; otherwise keep it until the process
/// exits (the OS releases it then).
fn release<L>(lock: L, quiescent: bool) {
    if quiescent {
        drop(lock);
    } else {
        std::mem::forget(lock);
    }
}

pub async fn run_until(mode: HostMode, managed_stop: Option<watch::Receiver<bool>>) -> HostExit {
    match serve_until(mode, managed_stop).await {
        Ok(exit) => exit,
        Err(error) => HostExit {
            lock: None,
            result: Err(error),
            quiescent: true,
            _logging: None,
        },
    }
}

async fn serve_until(
    mode: HostMode,
    managed_stop: Option<watch::Receiver<bool>>,
) -> Result<HostExit> {
    let layout = layout(mode)?;
    let guard = if mode == HostMode::ElevatedSession {
        session::acquire(&layout).await?
    } else {
        lock_service_or_user(mode, &layout)?
    };
    let mut on_serving: Option<Box<dyn FnOnce() + Send>> = None;
    if mode == HostMode::Service {
        let journal = LifecycleJournal::open(&layout)?
            .filter(|journal| journal.phase() == Phase::Installed)
            .context(
                "service installation is incomplete or disabled for uninstall; retry maintenance",
            )?;
        match journal.upgrade_stage() {
            // `Disabling` changed nothing yet: this is still the old host.
            None | Some(UpgradeStage::Disabling) => {}
            Some(UpgradeStage::Replacing | UpgradeStage::RollingBack) => bail!(
                "an upgrade of this service is incomplete; run etd-host upgrade from the new payload again, or etd-host uninstall"
            ),
            Some(UpgradeStage::Starting) => {
                ensure!(
                    !etd_sysfx_os::service::ci_upgrade_fault(&layout, "new-host-unready"),
                    "CI fault: the new host does not become ready"
                );
                // This is the new host: serving commits the upgrade.
                let layout = layout.clone();
                let install_id = journal.install_id().to_owned();
                on_serving = Some(Box::new(move || {
                    upgrade::commit_by_new_host(&layout, &install_id)
                }));
            }
        }
    }
    serve_locked(mode, layout, guard, managed_stop, on_serving).await
}

/// The service and user forms: prepare, then the host lock.
fn lock_service_or_user(mode: HostMode, layout: &HostLayout) -> Result<LayoutLock> {
    prepare(mode, layout)?;
    if mode == HostMode::Service {
        ensure!(
            NativeHostFilesystem.is_installed_image(layout)?,
            "service must run from the protected installed executable"
        );
        #[cfg(windows)]
        ensure!(
            matches!(platform::current_user()?, OsUserId::WindowsSid(ref sid) if sid == "S-1-5-18"),
            "service requires LocalSystem"
        );
        #[cfg(unix)]
        ensure!(
            matches!(platform::current_user()?, OsUserId::UnixUid(0)),
            "service requires root"
        );
    }
    Ok(LayoutLock::new(
        NativeHostFilesystem.lock(layout)?,
        endpoint(mode, layout)?,
        host_form(mode)?,
    ))
}

#[cfg(windows)]
struct NativeDnsPolicy;

#[cfg(windows)]
#[async_trait::async_trait]
impl etd_host_core::lifecycle::prereq::DnsPolicyProbe for NativeDnsPolicy {
    async fn effective_nrpt(
        &self,
        dns: Option<&etd_contract::v1::DnsSpec>,
    ) -> io::Result<etd_host_core::lifecycle::prereq::DnsPolicy> {
        use etd_host_core::lifecycle::prereq::DnsPolicy;
        let names = etd_core_easytier::plan::spec::windows_nrpt_names(dns)
            .map_err(|_| io::Error::other("invalid DNS policy domain"))?;
        use etd_sysfx_os::windows::nrpt::{self, DnsPreflight};
        Ok(match nrpt::preflight(&names).await? {
            DnsPreflight::Clear => DnsPolicy::Clear,
            DnsPreflight::NrptConflict => DnsPolicy::Conflict,
            DnsPreflight::PortReserved => DnsPolicy::PortReserved,
        })
    }
}

/// Serve holding `guard` until stopped, then close the ledger.
async fn serve_locked(
    mode: HostMode,
    layout: HostLayout,
    guard: LayoutLock,
    managed_stop: Option<watch::Receiver<bool>>,
    on_serving: Option<Box<dyn FnOnce() + Send>>,
) -> Result<HostExit> {
    let logging = logging(&layout)?;
    let Dependencies {
        portable_profiles,
        host,
        missing,
        sqlite,
    } = dependencies(mode, &layout).await?;
    #[cfg(windows)]
    let dns_policy = (mode == HostMode::Service).then(|| {
        Arc::new(NativeDnsPolicy) as Arc<dyn etd_host_core::lifecycle::prereq::DnsPolicyProbe>
    });
    #[cfg(not(windows))]
    let dns_policy = None;
    let stopped = serving::serve_configured(
        mode,
        guard,
        host,
        managed_stop,
        serving::LaunchPrerequisites {
            start_blocker: missing,
            dns_policy,
        },
        on_serving,
        move |s| {
            s.with_portable_codec(
                Arc::new(etd_core_easytier::plan::portable::PortableCodec),
                portable_profiles,
            )
            .with_memory_only_patch_profiles(
                etd_core_easytier::profiles::MEMORY_ONLY_PATCH_PROFILES,
            )
        },
    )
    .await?;
    // The ledger's writer thread is joined before the lock can go: no
    // queued transition lands after another process owns the ledger.
    let closed = tokio::time::timeout(serving::LEDGER_CLOSE, async {
        sole_owner(sqlite)
            .await
            .close()
            .await
            .map_err(anyhow::Error::from)
    })
    .await;
    let ledger_closed = match closed {
        Ok(Ok(())) => {
            tracing::info!(
                stage = "shutdown.ledger_closed",
                "host shutdown: ledger closed"
            );
            true
        }
        Ok(Err(error)) => {
            tracing::error!(
                stage = "shutdown.ledger_closed",
                error = %error,
                "host shutdown: ledger not closed; open records stay as they are"
            );
            false
        }
        Err(_) => {
            tracing::error!(
                stage = "shutdown.ledger_closed",
                "host shutdown: ledger still shared or its close timed out; open records stay as they are"
            );
            false
        }
    };
    Ok(HostExit {
        lock: Some(stopped.lock),
        result: stopped.result,
        quiescent: stopped.quiescent && ledger_closed,
        _logging: Some(logging),
    })
}

/// Wait until `shared` has no other owner. A mutation that was committing
/// when its client went away runs on in a detached task holding the
/// service, so the ledger; it ends once the orchestrator is gone. The
/// caller bounds the wait.
async fn sole_owner<T>(mut shared: Arc<T>) -> T {
    loop {
        match Arc::try_unwrap(shared) {
            Ok(owned) => return owned,
            Err(still) => shared = still,
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

// EasyTier traces complete RPC frames before the adapter can select a device.
// Upstream also owns temporary in-process packet copies which it does not wipe.
fn host_log_targets(
    requested: tracing::level_filters::LevelFilter,
) -> tracing_subscriber::filter::Targets {
    use tracing::level_filters::LevelFilter;
    let rpc_level = requested.min(LevelFilter::INFO);
    tracing_subscriber::filter::Targets::new()
        .with_default(requested)
        .with_target("easytier_core::rpc", rpc_level)
        .with_target("easytier_proto::rpc_types", rpc_level)
}

#[cfg(test)]
#[test]
fn verbose_host_logs_cannot_enable_kernel_rpc_packet_tracing() {
    use tracing_subscriber::prelude::*;
    let subscriber = tracing_subscriber::registry()
        .with(host_log_targets(tracing::level_filters::LevelFilter::TRACE));
    tracing::subscriber::with_default(subscriber, || {
        assert!(tracing::enabled!(target: "etd_host", tracing::Level::TRACE));
        assert!(!tracing::enabled!(target: "easytier_core::rpc::client", tracing::Level::TRACE));
        assert!(!tracing::enabled!(target: "easytier_core::rpc::packet", tracing::Level::TRACE));
        assert!(!tracing::enabled!(target: "easytier_core::rpc::bidirect", tracing::Level::TRACE));
    });
}

fn logging(layout: &HostLayout) -> Result<tracing_appender::non_blocking::WorkerGuard> {
    use tracing_subscriber::prelude::*;
    let appender = tracing_appender::rolling::daily(&layout.state, "host.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .with_max_level(tracing::Level::TRACE)
        .finish()
        .with(host_log_targets(tracing::level_filters::LevelFilter::INFO))
        .try_init()
        .context("host logging initialization")?;
    Ok(guard)
}

pub fn doctor() -> Result<()> {
    println!("Easytier++ host {}", env!("CARGO_PKG_VERSION"));
    for mode in [HostMode::User, HostMode::Service] {
        // An elevated doctor gets no user layout: the user folder is never
        // resolved for an elevated token.
        let layout = match layout(mode) {
            Ok(layout) => layout,
            Err(error) => {
                println!("{mode:?}: unavailable: {error:#}");
                continue;
            }
        };
        println!(
            "{mode:?}: state={}, core store={}",
            layout.state.display(),
            layout.cores.display()
        );
        match etd_sysfx_os::adapters(&os_config(&layout)) {
            Ok(_) => println!("  platform adapters available"),
            Err(error) => println!("  platform adapters unavailable: {error}"),
        }
    }
    // The first call may take a few seconds: an unlisted build is
    // self-checked (read-only) in a child process.
    #[cfg(windows)]
    println!(
        "{}",
        firewall_cleanup_line(etd_sysfx_os::windows::firewall_cleanup_supported())
    );
    Ok(())
}

/// Doctor's firewall cleanup line (doc#27 section 8): supported, as a listed
/// build or by the self-check with its counts; the PowerShell fallback,
/// with the shell and the reason the native path is not used, and its risk
/// on a second line; not available, when the rule layout does not read
/// this build and there is no fallback; or undetermined, when the question
/// could not be answered this time (a stopped service, an interrupted
/// check). The self-check is read-only and needs no administrator rights.
#[cfg(windows)]
fn firewall_cleanup_line(support: Result<String, etd_sysfx_os::OsError>) -> String {
    use etd_sysfx_os::OsError;
    match support {
        Ok(accepted_by)
            if accepted_by.starts_with(etd_sysfx_os::windows::FIREWALL_FALLBACK_PREFIX) =>
        {
            format!(
                "Firewall cleanup: {accepted_by}
{FIREWALL_FALLBACK_RISK}"
            )
        }
        Ok(accepted_by) => format!("Firewall cleanup: supported ({accepted_by})"),
        Err(OsError::Os { message, .. })
            if matches!(firewall_cause(&message), Some(("fw_unavailable", _))) =>
        {
            format!("Firewall cleanup: not available: {message}")
        }
        Err(OsError::Os { message, .. }) => format!("Firewall cleanup: undetermined: {message}"),
        Err(error) => format!("Firewall cleanup: undetermined: {error}"),
    }
}

fn entry(id: Id, role: Role) -> AllowEntry {
    AllowEntry {
        principal: Some(OsPrincipal { id: Some(id) }),
        role: role as i32,
        display_name: String::new(),
    }
}

/// A local or domain account SID: `S-1-5-21-<three domain parts>-<RID>`
/// with RID 1000 or above. Well-known accounts, built-in groups, Everyone
/// and other authorities are not accounts that can be enrolled here.
#[cfg(windows)]
fn account_sid(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    valid_sid(sid)
        && parts.len() == 8
        && parts[..4] == ["S", "1", "5", "21"]
        && parts[7].parse::<u32>().is_ok_and(|rid| rid >= 1000)
}

fn enrolled_users(users: &[String]) -> Result<Vec<AllowEntry>> {
    let mut entries = Vec::new();
    for user in users {
        #[cfg(windows)]
        let id = {
            ensure!(
                account_sid(user),
                "expected an account SID (S-1-5-21-..., RID 1000 or above), not a group or well-known SID"
            );
            Id::WindowsUserSid(user.clone())
        };
        #[cfg(unix)]
        let id = {
            let uid = user.parse::<u32>().context("expected a numeric UID")?;
            ensure!(uid != u32::MAX, "invalid UID");
            Id::UnixUid(uid)
        };
        let item = entry(id, Role::Admin);
        if !entries.contains(&item) {
            entries.push(item);
        }
    }
    Ok(entries)
}

fn seed_entries(users: Vec<AllowEntry>) -> Result<Vec<AllowEntry>> {
    #[cfg(windows)]
    let mut entries = vec![
        entry(Id::WindowsUserSid("S-1-5-18".into()), Role::Admin),
        entry(Id::WindowsGroupSid("S-1-5-32-544".into()), Role::Admin),
    ];
    #[cfg(unix)]
    let mut entries = vec![
        entry(Id::UnixUid(0), Role::Admin),
        entry(
            Id::UnixGid(etd_sysfx_os::service::service_group_id()?),
            Role::Control,
        ),
    ];
    for item in users {
        if !entries.contains(&item) {
            entries.push(item);
        }
    }
    Ok(entries)
}

async fn maintenance_change(ledger: &dyn Ledger, change: Change) -> Result<v1::Receipt> {
    let revision = ledger.desired().await?.0;
    Ok(ledger
        .commit(
            revision,
            ChangeSet {
                request: RequestRecord {
                    request_id: uuid::Uuid::new_v4().to_string().into(),
                    caller: "local maintenance".into(),
                    digest: RequestDigest(rand::random()),
                },
                changes: vec![change],
                generations: vec![],
            },
        )
        .await?)
}

pub async fn install(users: &[String], owner: Option<String>) -> Result<()> {
    let users = enrolled_users(users)?;
    let mode = HostMode::Service;
    let layout = layout(mode)?;
    ensure!(
        NativeServiceManager.entry_is_elevated()?,
        "administrator privileges required"
    );
    let command = lock_install_command(&layout).await?;
    if let Some(journal) = LifecycleJournal::open(&layout)? {
        // An installation whose service registration is gone (deleted by
        // hand, or by an uninstall that failed later and was rolled back by
        // its installer, topic#131). The MSI installing over it runs
        // install, as for a machine without the service.
        if cfg!(windows)
            && journal.phase() != Phase::Installing
            && !NativeServiceManager.is_registered()?
        {
            if journal.phase() == Phase::Installed && !install_files_gone(&layout)? {
                // Keep its networks and records: upgrade from this payload
                // registers the service again and starts it.
                println!("the installed service is not registered; repairing it");
                drop(journal);
                drop(command);
                return upgrade::upgrade(None).await;
            }
            // Removal had begun (the records are already reclaimed), or the
            // installed files are gone too: finish removing it, reclaiming
            // from the ledger, then install afresh below.
            println!("finishing an incomplete uninstall first");
            drop(journal);
            uninstall_locked(&layout, None).await?;
        }
    }
    // After the above: a journal it removed is not resumed.
    if let Some(journal) = LifecycleJournal::open(&layout)?
        && let Some(owner) = resumes_owned(journal.phase(), journal.owner(), owner.as_deref())
    {
        // A package hook retried after its install registered the
        // service (dpkg --configure after an interrupted configure):
        // converge by starting it; the allow list stays as recorded.
        let install_id = journal.install_id().to_owned();
        drop(journal);
        start_and_verify(&layout, &install_id)
            .await
            .with_context(|| format!("already installed for {owner}; the service did not start"))?;
        drop(command);
        println!("already installed for {owner}; the service is running");
        return Ok(());
    }
    if let Some(journal) = LifecycleJournal::open(&layout)? {
        ensure!(
            journal.phase() == Phase::Installing,
            "service already installed or uninstall incomplete; run uninstall --status or retry uninstall first"
        );
    }
    let guard = LayoutLock::new(
        NativeHostFilesystem.lock(&layout)?,
        endpoint(mode, &layout)?,
        HostForm::Service,
    );
    if let Some(journal) = LifecycleJournal::open(&layout)? {
        ensure!(
            journal.phase() == Phase::Installing,
            "service already installed or uninstall incomplete; run uninstall first"
        );
        rollback_install(&layout, &guard, journal)?;
    }
    // Under the maintenance and host locks no elevated session runs:
    // reclaim and purge every session root first (doc#13), refusing with
    // the report if anything is left.
    session::drain(true)
        .await
        .context("leftover elevated sessions could not be reclaimed; install refused")?;
    NativeServiceManager.preflight_install(&layout)?;
    let mut journal = LifecycleJournal::begin_owned(&layout, owner)?;
    let mut enrolled = Vec::new();
    let result: Result<()> = async {
        NativeServiceManager.prepare_install(&layout, &mut journal)?;
        journal.plan(Resource::Data)?;
        let source = etd_sysfx_os::service::current_exe()?;
        storage::install_bundled_cores(
            source.parent().context("missing installer directory")?,
            &layout.cores,
            mode,
        )
        .await?;
        let deps = dependencies(mode, &layout).await?;
        let seed: Result<()> = async {
            let entries = seed_entries(users)?;
            policy(mode, &entries)?;
            enrolled = entries.iter().map(describe_entry).collect();
            maintenance_change(deps.host.ledger.as_ref(), Change::SetAllowList(entries)).await?;
            Ok(())
        }
        .await;
        let closed = deps.close().await;
        seed?;
        closed?;
        journal.complete(Resource::Data)?;
        NativeServiceManager.register(&layout, &mut journal)?;
        journal.advance(Phase::Installed)?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        if let Err(rollback) = rollback_install(&layout, &guard, journal) {
            bail!(
                "install failed: {error:#}; rollback incomplete: {rollback:#}; retry uninstall to resume cleanup"
            );
        }
        return Err(error.context("install rolled back"));
    }
    // Register under the stable lock; the newly launched service must acquire
    // it itself, so release only after the journal records Installed.
    drop(guard);
    let install_id = journal.install_id().to_owned();
    finish_install_handoff(command, start_and_verify(&layout, &install_id), || {
        uninstall_locked(&layout, Some(&install_id))
    })
    .await?;
    println!("installed; allow list: {}", enrolled.join(", "));
    Ok(())
}

/// The owner when `install --owner <owner>` meets a completed installation
/// recorded with that same owner: the retry resumes it instead of failing.
/// Without an owner, or with another one, an existing installation is
/// never taken over.
fn resumes_owned<'a>(
    phase: Phase,
    recorded: Option<&str>,
    owner: Option<&'a str>,
) -> Option<&'a str> {
    owner.filter(|owner| phase == Phase::Installed && recorded == Some(*owner))
}

/// One allow-list entry for the installer's report, e.g. `admin user S-1-5-18`.
fn describe_entry(entry: &AllowEntry) -> String {
    let role = match Role::try_from(entry.role) {
        Ok(Role::Admin) => "admin",
        Ok(Role::Control) => "control",
        _ => "other",
    };
    let who = match entry.principal.as_ref().and_then(|p| p.id.as_ref()) {
        Some(Id::WindowsUserSid(sid)) => format!("user {sid}"),
        Some(Id::WindowsGroupSid(sid)) => format!("group {sid}"),
        Some(Id::UnixUid(uid)) => format!("uid {uid}"),
        Some(Id::UnixGid(gid)) => format!("gid {gid}"),
        None => "nobody".to_owned(),
    };
    format!("{role} {who}")
}

async fn finish_install_handoff<F, Fut>(
    _command: MaintenanceLock,
    verify: impl std::future::Future<Output = Result<()>>,
    rollback: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    if let Err(error) = verify.await {
        if let Err(rollback) = rollback().await {
            bail!(
                "service start failed: {error:#}; rollback incomplete: {rollback:#}; retry uninstall"
            );
        }
        return Err(error.context("install rolled back after start failure"));
    }
    Ok(())
}

async fn lock_install_command(layout: &HostLayout) -> Result<MaintenanceLock> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let guard = NativeHostFilesystem.lock_maintenance(layout)?;
        let pending = LifecycleJournal::open(layout)?.is_some_and(|journal| {
            journal.phase() == Phase::StateRemoved && matches!(journal.deferred(), Some(DeferredOutcome::Pending { pid }) if NativeServiceManager.deferred_worker_alive(*pid).unwrap_or(false))
        });
        if !pending || std::time::Instant::now() >= deadline {
            return Ok(guard);
        }
        // The worker requires this mutex to finish; do not wait while holding it.
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn require_journal(layout: &HostLayout, install_id: &str) -> Result<LifecycleJournal> {
    let journal = LifecycleJournal::open(layout)?.context("maintenance journal disappeared")?;
    ensure!(
        journal.install_id() == install_id,
        "maintenance transaction changed"
    );
    Ok(journal)
}

async fn start_and_verify(layout: &HostLayout, install_id: &str) -> Result<()> {
    use etd_ipc::{Connector, ServerExpectation, ServerRequirement, platform::LocalConnector};
    ensure!(
        require_journal(layout, install_id)?.phase() == Phase::Installed,
        "service is not in the installed phase"
    );
    NativeServiceManager.start(layout)?;
    let connector = LocalConnector {
        expectation: ServerExpectation {
            exe_dir: layout
                .executable
                .parent()
                .context("missing installed image directory")?
                .to_owned(),
            requirement: ServerRequirement::Service,
        },
    };
    let endpoint = endpoint(HostMode::Service, layout)?;
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if connector.connect(&endpoint).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .context("registered service never published a verified endpoint")?;
    require_journal(layout, install_id)?;
    Ok(())
}

fn clean_ipc(layout: &HostLayout, guard: &LayoutLock) -> Result<()> {
    if NativeServiceManager.ipc_dir_exists(layout)? {
        // Reuse I1's stale-endpoint and staging-directory ownership/liveness
        // checks while holding the very same exclusive listener claim.
        drop(LocalListener::bind_replacing_stale(
            guard.listener_claim(),
            &ListenerPolicy::default(),
        )?);
        NativeServiceManager.remove_ipc_dir(layout)?;
    }
    Ok(())
}

fn rollback_install(
    layout: &HostLayout,
    guard: &LayoutLock,
    journal: LifecycleJournal,
) -> Result<()> {
    ensure!(
        require_journal(layout, journal.install_id())?.phase() == Phase::Installing,
        "cannot roll back a different or committed installation"
    );
    for resource in journal.rollback_resources() {
        match resource {
            Resource::Registration => NativeServiceManager.unregister(layout, true)?,
            Resource::SocketDir => clean_ipc(layout, guard)?,
            Resource::Group => NativeServiceManager.remove_group(layout, journal.group_gid())?,
            Resource::StateDir => NativeServiceManager.remove_state(layout)?,
            Resource::InstallDir => NativeServiceManager.remove_install(layout)?,
            _ => unreachable!("only top-level rollback resources"),
        }
    }
    journal.clear()?;
    Ok(())
}

async fn reclaim_locked(deps: &HostDeps, purge: bool) -> Result<()> {
    reclaim_with(
        deps.ledger.as_ref(),
        deps.reclaim.as_ref(),
        deps.observer.as_ref(),
        purge,
    )
    .await
}

/// [`reclaim_locked`] over its three dependencies (testable with fakes).
async fn reclaim_with(
    ledger: &dyn Ledger,
    reclaim: &dyn ReclaimEngine,
    observer: &dyn SystemObserver,
    purge: bool,
) -> Result<()> {
    let scope = if purge {
        ReclaimScope::Everything
    } else {
        ReclaimScope::Instances
    };
    let receipt = if purge {
        Some(maintenance_change(ledger, Change::PurgeAll).await?)
    } else {
        None
    };
    let report = reclaim.reclaim_all(scope).await?;
    print_report(&report);
    let filter = if purge {
        ScopeFilter::all()
    } else {
        ScopeFilter::default()
    };
    let open = ledger.open_effects(&filter).await?;
    let left = reclaim_outcome(&report, &open, purge)?;
    for item in &left {
        let line = left_in_place(item, observer).await;
        println!("  {line}");
        cleanup_result::record_left_in_place(
            match item.standing {
                Standing::NotProvenOurs => cleanup_result::LeftStanding::NotProvenOurs,
                Standing::SharedDriver => cleanup_result::LeftStanding::SharedDriver,
                Standing::PreexistingDriver => cleanup_result::LeftStanding::PreexistingDriver,
            },
            &line,
        );
    }
    // Their records close: the drivers stay, never ours to delete. A
    // swept driver has no record (nothing to close; found again next time
    // and again left in place).
    let decisions: Vec<_> = left
        .iter()
        .filter_map(|item| item.record.clone())
        .map(|id| etd_contract::CandidateDecision {
            candidate_id: id,
            action: etd_contract::v1::CandidateAction::Keep as i32,
        })
        .collect();
    if !decisions.is_empty() {
        reclaim.resolve(&decisions).await?;
    }
    ensure!(
        ledger.open_effects(&filter).await?.is_empty(),
        "reclaim incomplete; keeping ownership data for retry"
    );
    if let Some(receipt) = receipt {
        ledger.complete_ticket(&receipt.ticket).await?;
    }
    ledger.compact().await?;
    Ok(())
}

/// A driver service every kernel shares (wintun, WinDivert; product scope).
/// The host never deletes one; a purge can only list it.
fn shared_driver(kind: EffectKind, scope: Option<&EffectScope>) -> bool {
    kind == EffectKind::Driver && scope == Some(&EffectScope::Product)
}

/// The image path in a driver observation (the Windows observer's detail,
/// read from SCM).
fn image_path(observation: Option<&Observation>) -> Option<String> {
    observation
        .and_then(|o| o.detail.as_deref())
        .and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok())
        .and_then(|v| v["image_path"].as_str().map(str::to_owned))
}

/// What a reclaim leaves in place and lists: in a purge, a shared driver
/// service, as a candidate (ours to list, never to delete) or a conflict (it
/// already existed or belongs to other software); outside a purge, an object
/// the sweep found that this ledger cannot prove its own.
#[derive(Debug, Clone, PartialEq)]
struct LeftInPlace {
    /// Candidate or conflict id of its record, for closing it (KEEP);
    /// `None` for an object the sweep found without a record.
    record: Option<String>,
    kind: EffectKind,
    key: ObjectKey,
    observation: Option<Observation>,
    standing: Standing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// A shared driver service of ours (a purge).
    SharedDriver,
    /// A shared driver service that already existed or belongs to other
    /// software (a purge).
    PreexistingDriver,
    /// Swept outside a purge by our product prefix or a shared name only:
    /// possibly another installation's or other software's.
    NotProvenOurs,
}

/// A swept object only our product prefix, or a name other software shares
/// (`wintun`, `WinDivert`, upstream EasyTier's MagicDNS key), points at: no
/// record of this ledger names it and no name was derived from this
/// installation, so it may be another installation's or other software's.
/// Program firewall rules are excluded: the sweep finds them only under this
/// root's own kernel store, which proves them ours.
fn not_proven_ours(candidate: &Candidate) -> bool {
    candidate.source == CandidateSource::Swept(etd_sysfx::FoundBy::PrefixOnly)
        && candidate.kind != EffectKind::WinProgramFirewallRule
}

/// Upstream EasyTier's MagicDNS recovery key, found by the sweep with no
/// record of ours naming it (an open record would have located it). Like a
/// swept shared driver, a purge lists it and leaves it in place: we never
/// delete it, so waiting on it could never end (topic#51 msg#2306). Our own
/// MagicDNS record (a planned record) is handled as before.
fn swept_magic_dns(candidate: &Candidate) -> bool {
    candidate.kind == EffectKind::WinMagicDnsRecovery
        && candidate.scope.is_none()
        && matches!(candidate.source, CandidateSource::Swept(_))
}

/// How a candidate was found, as a person reads it.
fn source_text(source: &CandidateSource) -> String {
    match source {
        CandidateSource::PlannedRecord { effect } => {
            format!(
                "recorded as {}, present without a matching identity",
                effect.0
            )
        }
        CandidateSource::Swept(etd_sysfx::FoundBy::ExclusiveContainer) => {
            "in this product's own container, not removed".into()
        }
        CandidateSource::Swept(etd_sysfx::FoundBy::DerivedName { instance }) => {
            format!("named for this installation's instance {}", instance.0)
        }
        CandidateSource::Swept(etd_sysfx::FoundBy::PrefixOnly) => {
            "found by the product prefix".into()
        }
        other => format!("{other:?}"),
    }
}

/// An object as a person reads it in the CLI output.
fn object_text(key: &ObjectKey) -> String {
    match key {
        ObjectKey::Service { name } => format!("service {name}"),
        ObjectKey::Registry { key, value: None } => format!("registry key {key}"),
        ObjectKey::Registry {
            key,
            value: Some(value),
        } => format!("registry value {key}\\{value}"),
        ObjectKey::Rule { name, .. } => format!("firewall rule {name}"),
        ObjectKey::NetworkProfile { profile_name } => format!("network profile {profile_name}"),
        ObjectKey::Interface {
            name: Some(name), ..
        } => format!("interface {name}"),
        other => format!("{other:?}"),
    }
}

/// What to tell about a shared driver left in place. The image path comes
/// from what was recorded, else from asking the observer now (SCM
/// `QueryServiceConfig`), so a record read back without one still names
/// its file (topic#40 msg#1390).
async fn left_in_place(item: &LeftInPlace, observer: &dyn SystemObserver) -> String {
    let (key, observation) = (&item.key, item.observation.as_ref());
    if item.standing == Standing::NotProvenOurs {
        return format!(
            "left in place: {} {}; found, not proven ours (another installation or other software)",
            item.kind,
            object_text(key)
        );
    }
    let name = match key {
        ObjectKey::Service { name } => name.clone(),
        other => format!("{other:?}"),
    };
    // Informational only, a point-in-time observation: never authority
    // to delete anything (topic#40 msg#1450). The notice waits at most
    // IMAGE_LOOKUP_DEADLINE; an SCM read stuck in spawn_blocking keeps
    // running after that, and main's run_bounded shuts the runtime down
    // within RUNTIME_SHUTDOWN regardless, so it cannot hold process exit.
    let image = match image_path(observation) {
        Some(image) => format!("{image} (as recorded)"),
        None => match tokio::time::timeout(
            IMAGE_LOOKUP_DEADLINE,
            observer.observe(EffectKind::Driver, key),
        )
        .await
        {
            Ok(Ok(Some(now))) => image_path(Some(&now)).map_or_else(
                || "unknown (not reported by the system)".into(),
                |image| format!("{image} (from SCM, now)"),
            ),
            Ok(Ok(None)) => "unknown (the service is no longer registered)".into(),
            Ok(Err(e)) => format!("unknown (query failed: {e})"),
            Err(_) => "unknown (query timed out)".into(),
        },
    };
    if item.standing == Standing::PreexistingDriver {
        format!(
            "left in place: pre-existing shared driver service {name} image {image}; it belongs to other software"
        )
    } else {
        format!(
            "left in place: shared driver service {name} image {image}; remove it yourself if no other software uses it"
        )
    }
}

/// How long the uninstall notice waits for a driver's image path (the
/// notice only: see the TODO in `left_in_place`).
const IMAGE_LOOKUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a reclaim is complete, and which shared driver services it
/// leaves in place. A purge (uninstall) does not wait on shared driver
/// services (Product scope): we never delete one, so a candidate (ruling
/// topic#40 msg#1279) and a conflict, a driver that already existed or
/// belongs to other software (msg#1453), are listed and their records
/// closed. Outside a purge only what this ledger owns or can prove is judged
/// (the ES ownership rule, topic#51 msg#2302): a swept object
/// [`not_proven_ours`] is listed and left in place, and stays in the Reclaim
/// Report for an administrator. Any other candidate, any other conflict, any
/// other open record, an unclosed generation or a failed sweep still blocks,
/// so ownership data stays for a retry.
fn reclaim_outcome(
    report: &ReclaimReport,
    open: &[Effect],
    purge: bool,
) -> Result<Vec<LeftInPlace>> {
    let record = |id: &EffectId| open.iter().find(|e| &e.id == id);
    let (shared, candidates): (Vec<_>, Vec<_>) = report.candidates.iter().partition(|c| {
        purge && (shared_driver(c.kind, c.scope.as_ref()) || swept_shared_driver(c))
    });
    let (unproven, candidates): (Vec<_>, Vec<_>) = candidates.into_iter().partition(|c| {
        if purge {
            swept_magic_dns(c)
        } else {
            not_proven_ours(c)
        }
    });
    let (preexisting, conflicts): (Vec<_>, Vec<_>) = report.conflicts.iter().partition(|c| {
        purge
            && record(&c.effect).is_some_and(|e| {
                e.state == EffectState::Conflict && shared_driver(e.kind, Some(&e.scope))
            })
    });
    let open_blocking = open.iter().filter(|e| {
        !(purge
            && matches!(e.state, EffectState::Candidate | EffectState::Conflict)
            && shared_driver(e.kind, Some(&e.scope)))
    });
    // Each blocker, one line each, in the style of "left in place" (an
    // administrator running the CLI sees why, msg#2306).
    use cleanup_result::{Cause, CauseClass, ReclaimIncomplete};
    let blocking: Vec<Cause> = open_blocking
        .map(|e| {
            Cause::new(
                CauseClass::OpenRecord,
                format!(
                    "open record {} {} {} ({:?})",
                    e.id.0,
                    e.kind,
                    object_text(&e.key),
                    e.state
                ),
            )
        })
        .chain(candidates.iter().map(|c| {
            Cause::new(
                CauseClass::Candidate,
                format!(
                    "candidate {} {}; {}",
                    c.kind,
                    object_text(&c.key),
                    source_text(&c.source)
                ),
            )
        }))
        .chain(conflicts.iter().map(|c| {
            Cause::new(
                CauseClass::Conflict,
                format!(
                    "conflict {} {}; the name now belongs to another object (record {})",
                    c.kind,
                    object_text(&c.key),
                    c.effect.0
                ),
            )
        }))
        .chain(
            report
                .generations
                .iter()
                .filter(|g| g.outcome != GenerationOutcome::Closed)
                .map(|g| {
                    Cause::new(
                        CauseClass::Generation,
                        format!(
                            "generation {} epoch {} not closed ({:?})",
                            g.instance.0, g.epoch.0, g.outcome
                        ),
                    )
                }),
        )
        .chain(
            report
                .notes
                .iter()
                .filter(|note| note.starts_with("sweep failed:"))
                .map(|note| Cause::sweep(note)),
        )
        .collect();
    if !blocking.is_empty() {
        return Err(ReclaimIncomplete { blockers: blocking }.into());
    }
    let mut left: Vec<LeftInPlace> = preexisting
        .iter()
        .map(|c| LeftInPlace {
            record: Some(c.id.clone()),
            kind: c.kind,
            key: c.key.clone(),
            observation: record(&c.effect).and_then(|e| e.observation.clone()),
            standing: Standing::PreexistingDriver,
        })
        .collect();
    for c in shared {
        let item = LeftInPlace {
            record: matches!(c.source, CandidateSource::PlannedRecord { .. }).then(|| c.id.clone()),
            kind: c.kind,
            key: c.key.clone(),
            observation: c.observation.clone(),
            standing: Standing::SharedDriver,
        };
        // A swept driver that a record already names is told once (service
        // names are case-insensitive).
        let named = |k: &ObjectKey| service_name(k).map(str::to_ascii_lowercase);
        if item.record.is_none() && left.iter().any(|l| named(&l.key) == named(&item.key)) {
            continue;
        }
        left.push(item);
    }
    // No record: nothing is closed; the next sweep finds them again.
    left.extend(unproven.into_iter().map(|c| LeftInPlace {
        record: None,
        kind: c.kind,
        key: c.key.clone(),
        observation: c.observation.clone(),
        standing: Standing::NotProvenOurs,
    }));
    Ok(left)
}

fn service_name(key: &ObjectKey) -> Option<&str> {
    match key {
        ObjectKey::Service { name } => Some(name),
        _ => None,
    }
}

/// A shared driver service (wintun, WinDivert) the sweep found without an
/// open record: after its record was closed (KEEP), or under a name whose
/// case differs from the record's. The sweep reports them for exactly this
/// list of names (`etd-sysfx-os` Windows sweeper) and never deletes them.
fn swept_shared_driver(c: &Candidate) -> bool {
    c.kind == EffectKind::Driver
        && c.scope.is_none()
        && matches!(c.source, CandidateSource::Swept(_))
        && service_name(&c.key).is_some_and(|name| {
            ["wintun", "WinDivert"]
                .iter()
                .any(|shared| shared.eq_ignore_ascii_case(name))
        })
}

fn print_report(report: &ReclaimReport) {
    println!(
        "Reclaim: {} generations, {} candidates, {} conflicts",
        report.generations.len(),
        report.candidates.len(),
        report.conflicts.len()
    );
    for note in &report.notes {
        println!("  {note}");
    }
    #[cfg(windows)]
    if let Some(fallback) = etd_sysfx_os::windows::firewall_fallback_active() {
        println!("  {}", firewall_fallback_note(&fallback));
    }
}

/// What a reclaim says when firewall rules went through the PowerShell
/// fallback (doc#27 section 8): which shell, and why not the native path.
#[cfg_attr(not(windows), allow(dead_code))]
fn firewall_fallback_note(fallback: &str) -> String {
    format!("Firewall rules were handled through PowerShell on this Windows version: {fallback}")
}

/// What the PowerShell fallback means, for whoever reads doctor (doc#27
/// section 5.3, human ruling msg#2390; the full text, and why the elevated
/// session host does not use it, is in etd-sysfx-os/docs/platforms.md).
#[cfg_attr(not(windows), allow(dead_code))]
const FIREWALL_FALLBACK_RISK: &str = "  Windows Firewall rules are listed and removed through PowerShell on this Windows \
     version, in the system service only. PowerShell then runs as SYSTEM: whoever can change \
     PowerShell's own files or the machine-wide settings it reads, which takes an \
     administrator, decides what it does.";

pub async fn reclaim(mode: HostMode, _all: bool, purge: bool, all_users: bool) -> Result<()> {
    ensure!(
        !all_users || mode == HostMode::ElevatedSession,
        "--all-users applies only to --mode elevated-session"
    );
    #[cfg(unix)]
    ensure!(
        mode != HostMode::ElevatedSession,
        "the elevated session host is Windows-only"
    );
    if all_users {
        // Every user's sessions, independent of the caller's token: the
        // app uninstaller runs this as LocalSystem. Only the shared
        // maintenance and host locks are taken from a layout, and the
        // service's has the same ones.
        ensure!(
            NativeServiceManager.entry_is_elevated()?,
            "administrator privileges required"
        );
        let locks = NativeHostFilesystem.service_layout()?;
        return session::reclaim_all_users(&locks, purge).await;
    }
    let layout = layout(mode)?;
    match mode {
        HostMode::ElevatedSession => return session::reclaim_own(&layout, purge).await,
        HostMode::Service | HostMode::User | HostMode::Unspecified => (),
    }
    let _command = service_maintenance(mode, &layout)?;
    prepare(mode, &layout)?;
    let _guard = NativeHostFilesystem.lock(&layout)?;
    let deps = dependencies(mode, &layout).await?;
    reclaim_locked(&deps.host, purge).await?;
    deps.close().await
}

/// `only_owner`: remove only an installation recorded with that owner and
/// otherwise succeed without touching anything, so an installer's rollback
/// never removes an installation it did not make.
pub async fn uninstall(only_owner: Option<&str>) -> Result<()> {
    let mode = HostMode::Service;
    let layout = layout(mode)?;
    ensure!(
        NativeServiceManager.entry_is_elevated()?,
        "administrator privileges required"
    );
    let _command = NativeHostFilesystem.lock_maintenance(&layout)?;
    let Some(owner) = only_owner else {
        return uninstall_locked(&layout, None).await;
    };
    // The maintenance-command lock keeps the journal from changing until
    // uninstall_locked checks the same transaction again.
    match LifecycleJournal::open(&layout)? {
        Some(journal) if journal.owner() == Some(owner) => {
            let id = journal.install_id().to_owned();
            uninstall_locked(&layout, Some(&id)).await
        }
        _ => {
            println!("no installation owned by {owner}; nothing removed");
            Ok(())
        }
    }
}

/// Caller holds the maintenance-command mutex until this returns, including
/// if this is the rollback of install's start/verification handoff.
/// How long the uninstaller waits for the host lock after the service
/// reported STOPPED.
const STOPPED_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Take the host lock right after the service reported STOPPED. A host that
/// could not confirm its wind-down keeps the lock until its process exits,
/// which comes just after STOPPED: a held lock then means the service is
/// still exiting. Wait up to `wait` for it, then fail with a retryable
/// message.
async fn lock_after_stop<T>(
    wait: std::time::Duration,
    mut lock: impl FnMut() -> std::io::Result<T>,
) -> Result<T> {
    let until = tokio::time::Instant::now() + wait;
    loop {
        match lock() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if tokio::time::Instant::now() >= until {
                    bail!(
                        "the service reported STOPPED but its process is still exiting and holds the host lock; retry in a moment"
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            other => return Ok(other?),
        }
    }
}

async fn uninstall_locked(layout: &HostLayout, expected_id: Option<&str>) -> Result<()> {
    let mode = HostMode::Service;
    let first = LifecycleJournal::open(layout)?;
    if let Some(id) = expected_id {
        ensure!(
            first
                .as_ref()
                .is_some_and(|journal| journal.install_id() == id),
            "rollback transaction changed"
        );
    }
    // The running service itself holds the machine lock. Stopping and
    // disabling it is the only step that must precede acquiring that lock.
    let lock = if let Some(journal) = &first
        && journal.phase() == Phase::Installed
    {
        require_journal(layout, journal.install_id())?;
        NativeServiceManager.stop_and_disable(layout)?;
        lock_after_stop(STOPPED_LOCK_WAIT, || NativeHostFilesystem.lock(layout)).await?
    } else {
        NativeHostFilesystem.lock(layout)?
    };
    let guard = LayoutLock::new(lock, endpoint(mode, layout)?, HostForm::Service);
    let Some(mut journal) = LifecycleJournal::open(layout)? else {
        ensure!(first.is_none(), "maintenance journal disappeared");
        // A second uninstall is success only if there are no foreign or
        // unjournaled resources; never adopt a name merely because it exists.
        NativeServiceManager.preflight_install(layout)?;
        return Ok(());
    };
    ensure!(
        first
            .as_ref()
            .is_some_and(|first| first.install_id() == journal.install_id()),
        "maintenance transaction changed during stop"
    );
    if journal.phase() == Phase::Installing {
        return rollback_install(layout, &guard, journal);
    }
    if journal.upgrade_stage().is_some() {
        upgrade::roll_back_for_uninstall(layout, &mut journal)
            .context("cannot restore an interrupted upgrade before uninstall")?;
    }
    journal.step(Phase::Disabled, || {
        NativeServiceManager.stop_and_disable(layout)
    })?;
    if journal.phase() < Phase::Reclaimed {
        let result: Result<()> = async {
            if install_files_gone(layout)? {
                println!("the installed files are gone; reclaiming from the ownership ledger");
                return reclaim_without_image(layout).await;
            }
            NativeHostFilesystem.validate_service(layout)?;
            ensure!(
                storage::ledger_exists(&layout.state)?,
                "ownership ledger missing; refusing unverified purge"
            );
            let deps = dependencies(mode, layout).await?;
            reclaim_locked(&deps.host, true).await?;
            deps.close().await?;
            Ok(())
        }
        .await;
        result.context("service is disabled and ownership data retained; retry etd-host uninstall, or etd-host resume-service to re-enable before completed reclaim")?;
        journal.advance(Phase::Reclaimed)?;
    }
    journal.step(Phase::Unregistered, || {
        NativeServiceManager.unregister(layout, false)
    })?;
    if journal.phase() < Phase::IpcRemoved {
        clean_ipc(layout, &guard)?;
        journal.advance(Phase::IpcRemoved)?;
    }
    let gid = journal.group_gid();
    journal.step(Phase::GroupRemoved, || {
        NativeServiceManager.remove_group(layout, gid)
    })?;
    journal.step(Phase::StateRemoved, || {
        NativeServiceManager.remove_state(layout)
    })?;
    if journal.phase() < Phase::InstallRemoved {
        // The service host's volatile boot marker (Windows HKLM; gone at
        // the next boot anyway). Idempotent: a retry repeats it.
        etd_sysfx_os::remove_service_boot_marker()
            .map_err(anyhow::Error::from)
            .context(
                "uninstall incomplete: cannot remove the service boot marker \
                 HKLM\\SOFTWARE\\EasyTierDesk\\Volatile; retry etd-host uninstall",
            )?;
        let deferred = NativeServiceManager.defer_install_removal(layout, journal.install_id());
        let deferred = match deferred {
            Ok(value) => value,
            Err(error) => {
                journal.set_deferred(DeferredOutcome::Failed {
                    error: error.to_string(),
                })?;
                return Err(error.into());
            }
        };
        if let Some(pid) = deferred {
            journal.set_deferred(DeferredOutcome::Pending { pid })?;
            println!(
                "service and data removed; protected helper will finish after this process exits; check etd-host uninstall --status (uninstall is complete when the journal is gone)"
            );
            return Ok(());
        }
        if let Err(error) = NativeServiceManager.remove_install(layout) {
            journal.set_deferred(DeferredOutcome::Failed {
                error: error.to_string(),
            })?;
            return Err(anyhow::Error::from(error).context("uninstall incomplete"));
        }
        journal.advance(Phase::InstallRemoved)?;
    }
    journal.clear()?;
    Ok(())
}

#[cfg(windows)]
pub fn finish_deferred_uninstall(parent: u32, install_id: &str) -> Result<()> {
    ensure!(
        NativeServiceManager.entry_is_elevated()?,
        "administrator privileges required"
    );
    let waited = etd_sysfx_os::service::wait_uninstall_parent(parent);
    let layout = layout(HostMode::Service)?;
    let _command = NativeHostFilesystem.lock_maintenance(&layout)?;
    let Some(mut journal) = LifecycleJournal::open(&layout)? else {
        return Ok(()); // another maintenance process already completed it
    };
    ensure!(
        journal.can_finish_deferred(install_id),
        "deferred uninstall no longer matches its transaction and final phase"
    );
    let guard = waited.and_then(|_| NativeHostFilesystem.lock(&layout));
    let result = match &guard {
        Ok(_) => journal.step(Phase::InstallRemoved, || {
            NativeServiceManager.remove_install(&layout)
        }),
        Err(error) => Err(io::Error::other(error.to_string())),
    };
    if let Err(error) = result {
        journal.set_deferred(DeferredOutcome::Failed {
            error: error.to_string(),
        })?;
        return Err(error.into());
    }
    if let Err(error) = journal.clear() {
        // If the marker remains, keep the failure observable; if deletion
        // succeeded and only its directory sync failed, report that error.
        if LifecycleJournal::open(&layout)?.is_some() {
            journal.set_deferred(DeferredOutcome::Failed {
                error: error.to_string(),
            })?;
        }
        return Err(error.into());
    }
    Ok(())
}

pub async fn resume_service() -> Result<()> {
    ensure!(
        NativeServiceManager.entry_is_elevated()?,
        "administrator privileges required"
    );
    let layout = layout(HostMode::Service)?;
    let _command = NativeHostFilesystem.lock_maintenance(&layout)?;
    let guard = NativeHostFilesystem.lock(&layout)?;
    NativeHostFilesystem.validate_service(&layout)?;
    let mut journal = LifecycleJournal::open(&layout)?.context("no service installation")?;
    upgrade::ensure_no_upgrade(&journal)?;
    let install_id = journal.install_id().to_owned();
    journal.resume_service()?;
    drop(guard);
    start_and_verify(&layout, &install_id).await
}

pub fn uninstall_status() -> Result<()> {
    ensure!(
        NativeServiceManager.entry_is_elevated()?,
        "administrator privileges required"
    );
    let layout = layout(HostMode::Service)?;
    NativeHostFilesystem.prepare_maintenance(&layout)?;
    match LifecycleJournal::open(&layout)? {
        None => println!("No maintenance journal: uninstall complete (or never installed)"),
        Some(journal) => {
            println!("Uninstall not complete: phase {:?}", journal.phase());
            match journal.deferred() {
                Some(DeferredOutcome::Pending { pid }) => println!(
                    "Deferred helper {pid}: {}",
                    if NativeServiceManager.deferred_worker_alive(*pid)? {
                        "running"
                    } else {
                        "exited without completing; retry uninstall"
                    }
                ),
                Some(DeferredOutcome::Failed { error }) => {
                    println!("Deferred helper failed: {error}; retry uninstall")
                }
                None => (),
            }
        }
    }
    Ok(())
}

/// The maintenance lock for a service-mode `reclaim` / `remove-core`,
/// refused while an upgrade is uncommitted.
fn service_maintenance(mode: HostMode, layout: &HostLayout) -> Result<Option<MaintenanceLock>> {
    if mode != HostMode::Service {
        return Ok(None);
    }
    let command = NativeHostFilesystem.lock_maintenance(layout)?;
    if let Some(journal) = LifecycleJournal::open(layout)? {
        upgrade::ensure_no_upgrade(&journal)?;
    }
    Ok(Some(command))
}

pub async fn remove_core(mode: HostMode, version: &str) -> Result<()> {
    ensure!(
        mode != HostMode::ElevatedSession,
        "remove-core is not available for the elevated session host"
    );
    let layout = layout(mode)?;
    let _command = service_maintenance(mode, &layout)?;
    prepare(mode, &layout)?;
    let _guard = NativeHostFilesystem.lock(&layout)?;
    let resources = dependencies(mode, &layout).await?;
    let deps = &resources.host;
    let core = deps
        .core_store
        .list()
        .await?
        .into_iter()
        .find(|core| core.version == version)
        .context("unknown kernel version")?;
    let report = deps.reclaim.reclaim_core(&core.sha256).await?;
    print_report(&report);
    ensure!(
        report.candidates.is_empty() && report.conflicts.is_empty(),
        "kernel has unresolved reclaim candidates or conflicts"
    );
    ensure!(!deps.ledger.open_effects(&ScopeFilter { core_binary: true, ..Default::default() }).await?.iter().any(|effect| matches!(&effect.scope, EffectScope::CoreBinary { sha256 } if sha256 == &core.sha256)), "kernel still has open core-binary records");
    if deps.ledger.settings().await?.selected_core.as_deref() == Some(version) {
        let receipt = maintenance_change(deps.ledger.as_ref(), Change::SelectCore(None)).await?;
        deps.ledger.complete_ticket(&receipt.ticket).await?;
    }
    deps.core_store.remove(version).await?;
    resources.close().await
}

#[cfg(test)]
mod firewall_text_tests {
    use super::*;

    #[test]
    fn a_firewall_error_names_its_cause_and_build() {
        assert_eq!(
            firewall_cause("fw_unavailable build=26300: the rules cannot be read"),
            Some(("fw_unavailable", Some("26300")))
        );
        // As a sweep reports it, behind other words.
        assert_eq!(
            firewall_cause(
                "Windows sweep class firewall failed: Windows error -1: fw_rule_damaged \
                 rule=\"EasyTier build=7\": status"
            ),
            Some(("fw_rule_damaged", None))
        );
        assert_eq!(
            firewall_cause("fw_timeout: a firewall call exceeded 10s"),
            Some(("fw_timeout", None))
        );
        for none in ["", "FWOpenPolicyStore failed", "fw_Bad: x", "fw_1: x"] {
            assert_eq!(firewall_cause(none), None, "{none}");
        }
    }

    /// doc#27 section 8: what a refused launch says.
    #[test]
    fn a_refused_launch_says_what_the_user_can_do() {
        assert_eq!(
            firewall_refusal("fw_unavailable build=26300: T=400 X=90"),
            "This network needs Windows Firewall rules, and Easytier++ can't remove them again on \
             this Windows version (build 26300), so it wasn't started."
        );
        assert_eq!(
            firewall_refusal("fw_unavailable: FirewallAPI.dll lacks FWEnumFirewallRules"),
            "This network needs Windows Firewall rules, and Easytier++ can't remove them again on \
             this Windows version, so it wasn't started."
        );
        assert_eq!(
            firewall_refusal("fw_powershell_failed build=26300: the shell ended (exit 1)"),
            "Firewall rules couldn't be managed through PowerShell: the shell ended (exit 1)"
        );
        assert_eq!(
            firewall_refusal("fw_service_stopped: FWOpenPolicyStore failed (status 1722)"),
            "The Windows Defender Firewall service isn't running, so this network's firewall \
             rules can't be managed. Start that service and try again."
        );
        assert_eq!(
            firewall_refusal("fw_check_interrupted build=26300: the check did not finish"),
            "The check of Windows Firewall was interrupted. Try again."
        );
        assert_eq!(
            firewall_refusal("fw_timeout: a firewall call exceeded 20s"),
            "Windows Firewall didn't answer in time. Try again."
        );
        // The PowerShell fallback: what happened, in plain words.
        assert_eq!(
            firewall_refusal(
                "fw_timeout: the time for this firewall operation was used up; nothing more was asked of PowerShell"
            ),
            "PowerShell didn't finish managing firewall rules in time, so it isn't known whether \
             they were changed. Try again; the next attempt checks again."
        );
        assert_eq!(
            firewall_refusal(
                "fw_powershell_failed rule=\"EasyTier a: b\": the host ended PowerShell while this firewall operation ran; nothing more was asked of it"
            ),
            "PowerShell was stopped while it was managing firewall rules, so it isn't known \
             whether they were changed. Try again."
        );
        assert_eq!(
            firewall_refusal(
                r"fw_powershell_failed: C:\Program Files\PowerShell\7\pwsh.exe is not started: C:\Program Files\PowerShell\7 is not protected from non-administrators: Users may write"
            ),
            "PowerShell wasn't used to manage firewall rules because it failed Easytier++'s safety \
             check of its files: C:\\Program Files\\PowerShell\\7 is not protected from \
             non-administrators: Users may write."
        );
        assert_eq!(
            firewall_details(
                "fw_rule_changed rule=\"x: y\": name differs\nmore",
                "fw_rule_changed"
            ),
            Some("name differs")
        );
        // No technical detail in any of them.
        for message in [
            "fw_unavailable build=26300: status 0xc0000005",
            "fw_service_stopped: status 1722",
            "fw_check_interrupted build=1: status 0x1",
            "fw_timeout: 10s",
        ] {
            let text = firewall_refusal(message);
            assert!(!text.contains("status") && !text.contains("fw_"), "{text}");
        }
        // An unknown cause is shown as it is.
        assert_eq!(
            firewall_refusal("the firewall thread is shut down"),
            "the firewall thread is shut down"
        );
    }
}

#[cfg(all(test, windows))]
mod doctor_tests {
    use super::*;
    use etd_sysfx_os::OsError;

    #[test]
    fn the_firewall_cleanup_line_says_how_the_build_was_accepted_or_why_not() {
        let failed = |message: &str| {
            Err(OsError::Os {
                code: -1,
                message: message.into(),
            })
        };
        assert_eq!(
            firewall_cleanup_line(Ok("listed".into())),
            "Firewall cleanup: supported (listed)"
        );
        assert_eq!(
            firewall_cleanup_line(Ok("self-checked: T=412 X=0 U=410 R=410 C=398 A=398".into())),
            "Firewall cleanup: supported (self-checked: T=412 X=0 U=410 R=410 C=398 A=398)"
        );
        // The fallback is named with its shell and its reason, and the risk
        // follows on a line of its own.
        let fallback = r"PowerShell fallback (pwsh 7.5.2, C:\Program Files\PowerShell\pwsh.exe): the firewall rules of this Windows build cannot be read reliably: too few";
        let line = firewall_cleanup_line(Ok(fallback.into()));
        let mut lines = line.lines();
        assert_eq!(
            lines.next(),
            Some(format!("Firewall cleanup: {fallback}").as_str())
        );
        let risk = lines.next().unwrap();
        assert!(
            risk.starts_with("  ") && risk.contains("runs as SYSTEM"),
            "{risk}"
        );
        assert_eq!(lines.next(), None);
        assert_eq!(
            firewall_fallback_note(fallback),
            format!(
                "Firewall rules were handled through PowerShell on this Windows version: {fallback}"
            )
        );
        let unreadable = "fw_unavailable build=26300: the rules read disagree with the registry";
        assert_eq!(
            firewall_cleanup_line(failed(unreadable)),
            format!("Firewall cleanup: not available: {unreadable}")
        );
        // What may pass is undetermined, never "not available".
        for passing in [
            "fw_service_stopped: FWOpenPolicyStore failed (status 1722)",
            "fw_check_interrupted build=26300: the check did not finish within 10 s",
            "fw_timeout: a firewall call exceeded 20s; its outcome is indeterminate",
            "the firewall thread is shut down",
        ] {
            assert_eq!(
                firewall_cleanup_line(failed(passing)),
                format!("Firewall cleanup: undetermined: {passing}")
            );
        }
    }
}

#[cfg(test)]
mod resume_owned_tests {
    use super::*;

    #[test]
    fn only_the_same_owner_resumes_a_completed_installation() {
        let pkg = "easytier-desktop-package";
        assert_eq!(
            resumes_owned(Phase::Installed, Some(pkg), Some(pkg)),
            Some(pkg)
        );
        // Another owner, an ownerless (CLI) installation, or no owner asked.
        assert_eq!(
            resumes_owned(Phase::Installed, Some("other"), Some(pkg)),
            None
        );
        assert_eq!(resumes_owned(Phase::Installed, None, Some(pkg)), None);
        assert_eq!(resumes_owned(Phase::Installed, Some(pkg), None), None);
        assert_eq!(resumes_owned(Phase::Installed, None, None), None);
        // An install or uninstall still in progress is not complete.
        for phase in [Phase::Installing, Phase::Disabled, Phase::Unregistered] {
            assert_eq!(
                resumes_owned(phase, Some(pkg), Some(pkg)),
                None,
                "{phase:?}"
            );
        }
    }
}

#[cfg(test)]
mod maintenance_handoff_tests {
    use super::*;
    #[tokio::test]
    async fn failed_verification_rolls_back_before_waiting_maintenance_can_enter() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let guard = MaintenanceLock::acquire(dir.path()).unwrap();
        let lifetime = etd_sysfx_os::service::HostLock::acquire(dir.path()).unwrap();
        // The host can take its own lock independently during the handoff.
        drop(lifetime);
        let cleaned = Arc::new(AtomicBool::new(false));
        let witness = cleaned.clone();
        let path = dir.path().to_owned();
        let (started_tx, started_rx) = mpsc::channel();
        let (entered_tx, entered_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let _command = MaintenanceLock::acquire(&path).unwrap();
            entered_tx.send(witness.load(Ordering::SeqCst)).unwrap();
        });
        started_rx.recv().unwrap();
        let result = finish_install_handoff(
            guard,
            async {
                assert!(entered_rx.recv_timeout(Duration::from_millis(50)).is_err());
                bail!("injected verification failure")
            },
            || async {
                assert!(entered_rx.recv_timeout(Duration::from_millis(50)).is_err());
                cleaned.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert!(entered_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        waiter.join().unwrap();
    }
}

#[cfg(test)]
mod reclaim_outcome_tests {
    use super::*;
    use etd_sysfx::{
        Candidate, CandidateSource, Conflict, EffectId, InterfaceInfo, ListenerInfo, ObserveError,
        Persistence, SystemClass, SystemEntry, Undo,
    };

    fn driver(name: &str) -> ObjectKey {
        ObjectKey::Service { name: name.into() }
    }

    fn found(image: &str) -> Observation {
        Observation {
            credential: None,
            key: None,
            observed_at: "1970-01-01T00:00:00Z".parse().unwrap(),
            detail: Some(serde_json::json!({ "image_path": image }).to_string()),
        }
    }

    fn candidate(id: &str, kind: EffectKind, key: ObjectKey, scope: EffectScope) -> Candidate {
        Candidate {
            id: id.into(),
            kind,
            key,
            scope: Some(scope),
            observation: Some(found(r"\SystemRoot\System32\drivers\wintun.sys")),
            source: CandidateSource::PlannedRecord {
                effect: EffectId(id.into()),
            },
        }
    }

    fn record(id: &str, kind: EffectKind, key: ObjectKey, scope: EffectScope) -> Effect {
        Effect {
            id: EffectId(id.into()),
            scope,
            kind,
            key,
            undo: Undo::EnsureAbsent,
            persistence: Persistence::Persistent,
            state: EffectState::Candidate,
            boot: BootId("boot".into()),
            observation: Some(found(r"\SystemRoot\System32\drivers\wintun.sys")),
            failures: 0,
            last_error: None,
            recorded_at: "1970-01-01T00:00:00Z".parse().unwrap(),
        }
    }

    fn report(candidates: Vec<Candidate>) -> ReclaimReport {
        ReclaimReport {
            generated_at: "1970-01-01T00:00:00Z".parse().unwrap(),
            generations: Vec::new(),
            candidates,
            conflicts: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn an_uninstall_with_only_a_shared_driver_candidate_completes() {
        let wintun = driver("wintun");
        let report = report(vec![candidate(
            "1",
            EffectKind::Driver,
            wintun.clone(),
            EffectScope::Product,
        )]);
        let open = [record(
            "1",
            EffectKind::Driver,
            wintun,
            EffectScope::Product,
        )];
        let left = reclaim_outcome(&report, &open, true).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].key, driver("wintun"));
        assert_eq!(left[0].record.as_deref(), Some("1"));
        assert_eq!(left[0].standing, Standing::SharedDriver);
    }

    /// An observer that only answers driver lookups, as told (`None`:
    /// never answers).
    struct Drivers(Option<Result<Option<Observation>, ObserveError>>);

    #[async_trait::async_trait]
    impl SystemObserver for Drivers {
        async fn observe(
            &self,
            kind: EffectKind,
            _key: &ObjectKey,
        ) -> Result<Option<Observation>, ObserveError> {
            assert_eq!(kind, EffectKind::Driver);
            match &self.0 {
                Some(answer) => answer.clone(),
                None => std::future::pending().await,
            }
        }
        async fn interface(&self, _: &ObjectKey) -> Result<Option<InterfaceInfo>, ObserveError> {
            unreachable!()
        }
        async fn listener(
            &self,
            _: std::net::SocketAddr,
        ) -> Result<Option<ListenerInfo>, ObserveError> {
            unreachable!()
        }
        async fn interfaces_owned_by(&self, _: u32) -> Result<Vec<InterfaceInfo>, ObserveError> {
            unreachable!()
        }
        async fn enumerate(&self, _: SystemClass) -> Result<Vec<SystemEntry>, ObserveError> {
            unreachable!()
        }
    }

    fn item(observation: Option<Observation>, preexisting: bool) -> LeftInPlace {
        LeftInPlace {
            record: Some("1".into()),
            kind: EffectKind::Driver,
            key: driver("wintun"),
            observation,
            standing: if preexisting {
                Standing::PreexistingDriver
            } else {
                Standing::SharedDriver
            },
        }
    }

    const IMAGE: &str = r"\SystemRoot\System32\drivers\wintun.sys";

    #[tokio::test]
    async fn the_image_comes_from_the_record_or_else_from_the_system_now() {
        let line = |image: &str| {
            format!(
                "left in place: shared driver service wintun image {image}; remove it yourself if no other software uses it"
            )
        };
        // Recorded.
        let unused = Drivers(Some(Err(ObserveError::Os {
            code: 1,
            message: "not asked".into(),
        })));
        assert_eq!(
            left_in_place(&item(Some(found(IMAGE)), false), &unused).await,
            line(&format!("{IMAGE} (as recorded)"))
        );
        // Read back without one: asked now.
        let bare = Observation {
            detail: None,
            ..found(IMAGE)
        };
        let now = line(&format!("{IMAGE} (from SCM, now)"));
        assert_eq!(
            left_in_place(
                &item(Some(bare.clone()), false),
                &Drivers(Some(Ok(Some(found(IMAGE)))))
            )
            .await,
            now
        );
        assert_eq!(
            left_in_place(&item(None, false), &Drivers(Some(Ok(Some(found(IMAGE)))))).await,
            now
        );
        // The query fails: said so, with the reason.
        let failed = Drivers(Some(Err(ObserveError::Os {
            code: 5,
            message: "access denied".into(),
        })));
        let text = left_in_place(&item(Some(bare.clone()), false), &failed).await;
        assert!(text.contains("image unknown (query failed: "), "{text}");
        assert!(text.contains("access denied"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_never_answers_times_out() {
        let bare = Observation {
            detail: None,
            ..found(IMAGE)
        };
        let text = left_in_place(&item(Some(bare), false), &Drivers(None)).await;
        assert!(text.contains("image unknown (query timed out)"), "{text}");
    }

    #[tokio::test]
    async fn a_pre_existing_shared_driver_conflict_does_not_block_and_is_named_as_foreign() {
        let wintun = driver("wintun");
        let mut held = record(
            "7",
            EffectKind::Driver,
            wintun.clone(),
            EffectScope::Product,
        );
        held.state = EffectState::Conflict;
        let mut report = report(Vec::new());
        report.conflicts.push(Conflict {
            id: "c7".into(),
            effect: EffectId("7".into()),
            kind: EffectKind::Driver,
            key: wintun.clone(),
            expected: None,
            found: None,
        });
        let left = reclaim_outcome(&report, std::slice::from_ref(&held), true).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(
            left[0].record.as_deref(),
            Some("c7"),
            "closed through its conflict id"
        );
        assert_eq!(left[0].standing, Standing::PreexistingDriver);
        let unused = Drivers(Some(Err(ObserveError::Os {
            code: 1,
            message: "not asked".into(),
        })));
        assert_eq!(
            left_in_place(&left[0], &unused).await,
            format!(
                "left in place: pre-existing shared driver service wintun image {IMAGE} (as recorded); it belongs to other software"
            )
        );
        // Outside a purge it still blocks.
        assert!(reclaim_outcome(&report, &[held], false).is_err());
    }

    #[test]
    fn any_other_candidate_conflict_or_open_record_still_blocks() {
        let wintun = driver("wintun");
        let shared = candidate(
            "1",
            EffectKind::Driver,
            wintun.clone(),
            EffectScope::Product,
        );
        let shared_open = record(
            "1",
            EffectKind::Driver,
            wintun.clone(),
            EffectScope::Product,
        );

        // Another kind of candidate.
        let rule = ObjectKey::Rule {
            name: "EasyTier x (Inbound)".into(),
            group: Some("EasyTier".into()),
        };
        let core = EffectScope::CoreBinary {
            sha256: "00".into(),
        };
        let other = candidate(
            "2",
            EffectKind::WinProgramFirewallRule,
            rule.clone(),
            core.clone(),
        );
        let other_open = record("2", EffectKind::WinProgramFirewallRule, rule, core);
        assert!(
            reclaim_outcome(
                &report(vec![shared.clone(), other]),
                &[shared_open.clone(), other_open.clone()],
                true
            )
            .is_err()
        );

        // A driver record in an instance's scope is not a shared driver.
        let instance = EffectScope::Instance {
            instance: etd_contract::InstanceId::from("a"),
            epoch: etd_sysfx::Epoch(1),
        };
        let scoped = candidate("3", EffectKind::Driver, wintun.clone(), instance.clone());
        assert!(
            reclaim_outcome(
                &report(vec![scoped]),
                &[record("3", EffectKind::Driver, wintun.clone(), instance)],
                true
            )
            .is_err()
        );

        // A conflict (e.g. a driver registered before we started).
        let mut with_conflict = report(vec![shared.clone()]);
        with_conflict.conflicts.push(Conflict {
            id: "c".into(),
            effect: EffectId("4".into()),
            kind: EffectKind::Driver,
            key: wintun.clone(),
            expected: None,
            found: None,
        });
        assert!(reclaim_outcome(&with_conflict, std::slice::from_ref(&shared_open), true).is_err());

        // An open record that is not a shared-driver candidate.
        let mut applied = shared_open.clone();
        applied.state = EffectState::Applied;
        assert!(reclaim_outcome(&report(vec![shared.clone()]), &[applied], true).is_err());

        // Outside a purge, even a shared driver candidate blocks.
        assert!(reclaim_outcome(&report(vec![shared]), &[shared_open], false).is_err());
    }

    #[test]
    fn a_swept_shared_driver_is_left_in_place_once_and_never_kept() {
        let swept = |name: &str| Candidate {
            id: format!("swept-{name}"),
            kind: EffectKind::Driver,
            key: driver(name),
            scope: None,
            observation: None,
            source: CandidateSource::Swept(etd_sysfx::FoundBy::PrefixOnly),
        };
        // Its record was closed earlier (KEEP): nothing to close now.
        let left = reclaim_outcome(&report(vec![swept("wintun")]), &[], true).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].record, None);
        // A record names it already (another case): told once.
        let mut held = record(
            "7",
            EffectKind::Driver,
            driver("WinDivert"),
            EffectScope::Product,
        );
        held.state = EffectState::Conflict;
        let mut both = report(vec![swept("windivert")]);
        both.conflicts.push(Conflict {
            id: "c7".into(),
            effect: EffectId("7".into()),
            kind: EffectKind::Driver,
            key: driver("WinDivert"),
            expected: None,
            found: None,
        });
        let left = reclaim_outcome(&both, std::slice::from_ref(&held), true).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].record.as_deref(), Some("c7"));
        // Only the shared names, in a purge.
        assert!(reclaim_outcome(&report(vec![swept("tap0901")]), &[], true).is_err());
    }

    fn swept_by(origin: etd_sysfx::FoundBy, kind: EffectKind, key: ObjectKey) -> Candidate {
        Candidate {
            id: format!("swept-{key:?}"),
            kind,
            key,
            scope: None,
            observation: None,
            source: CandidateSource::Swept(origin),
        }
    }

    fn magic_dns() -> ObjectKey {
        ObjectKey::Registry {
            key: r"HKLM\SOFTWARE\EasyTier\MagicDNS".into(),
            value: None,
        }
    }

    /// The smoke test's step 4 (topic#51 msg#2290): a session clean-up on a
    /// machine with other software's wintun service and upstream EasyTier's
    /// MagicDNS key. Outside a purge, what only our prefix or a shared name
    /// points at is listed, left in place and does not block (msg#2302).
    #[tokio::test]
    async fn outside_a_purge_objects_not_proven_ours_are_listed_and_do_not_block() {
        use etd_sysfx::FoundBy;
        let prefixed_rule = ObjectKey::Rule {
            name: "EasyTier etd0a1b2c3d - Inbound".into(),
            group: Some("EasyTier".into()),
        };
        let found = report(vec![
            swept_by(FoundBy::PrefixOnly, EffectKind::Driver, driver("wintun")),
            swept_by(
                FoundBy::PrefixOnly,
                EffectKind::WinMagicDnsRecovery,
                magic_dns(),
            ),
            swept_by(
                FoundBy::PrefixOnly,
                EffectKind::WinFirewallRule,
                prefixed_rule,
            ),
        ]);
        let left = reclaim_outcome(&found, &[], false).unwrap();
        assert_eq!(left.len(), 3);
        assert!(
            left.iter()
                .all(|item| item.standing == Standing::NotProvenOurs && item.record.is_none())
        );
        let unused = Drivers(Some(Err(ObserveError::Os {
            code: 1,
            message: "not asked".into(),
        })));
        assert_eq!(
            left_in_place(&left[0], &unused).await,
            format!(
                "left in place: {} service wintun; found, not proven ours (another installation or other software)",
                EffectKind::Driver
            )
        );
        let magic = left_in_place(&left[1], &unused).await;
        assert!(
            magic.contains(r"registry key HKLM\SOFTWARE\EasyTier\MagicDNS")
                && magic.contains("not proven ours"),
            "{magic}"
        );

        // A purge stays strict: a non-driver object found by prefix blocks.
        assert!(reclaim_outcome(&found, &[], true).is_err());
    }

    #[test]
    fn outside_a_purge_what_this_ledger_owns_or_can_prove_still_blocks() {
        use etd_sysfx::FoundBy;
        let instance = etd_contract::InstanceId::from("a");
        let registry = ObjectKey::Registry {
            key: r"HKLM\SYSTEM\x\{guid}".into(),
            value: Some("v".into()),
        };
        // A name derived from this installation's key and repair index.
        let derived = swept_by(
            FoundBy::DerivedName { instance },
            EffectKind::WinRegistryValue,
            registry,
        );
        assert!(reclaim_outcome(&report(vec![derived]), &[], false).is_err());
        // An exclusive-container object that could not be removed.
        let fence = swept_by(
            FoundBy::ExclusiveContainer,
            EffectKind::WinFenceFilter,
            ObjectKey::Service {
                name: "filter".into(),
            },
        );
        assert!(reclaim_outcome(&report(vec![fence]), &[], false).is_err());
        // A program rule under this root's own kernel store.
        let program_rule = swept_by(
            FoundBy::PrefixOnly,
            EffectKind::WinProgramFirewallRule,
            ObjectKey::Rule {
                name: r"EasyTier C:\cores\x\easytier-core.exe (Inbound)".into(),
                group: Some("EasyTier".into()),
            },
        );
        assert!(reclaim_outcome(&report(vec![program_rule]), &[], false).is_err());
        // A failed sweep.
        let mut failed = report(Vec::new());
        failed.notes.push("sweep failed: indeterminate".into());
        assert!(reclaim_outcome(&failed, &[], false).is_err());
    }

    /// A purge (the MSI uninstall, a service install draining session
    /// roots) on the smoke machine: upstream EasyTier's MagicDNS key, with no
    /// record of ours, is listed and left in place like a swept shared
    /// driver; a same-prefix interface (tier3's fixture tunnel) and our own
    /// recorded MagicDNS key still block (topic#51 msg#2306).
    #[test]
    fn a_purge_leaves_an_unrecorded_magic_dns_key_but_not_a_prefixed_interface() {
        use etd_sysfx::FoundBy;
        let magic = swept_by(
            FoundBy::PrefixOnly,
            EffectKind::WinMagicDnsRecovery,
            magic_dns(),
        );
        let wintun = swept_by(FoundBy::PrefixOnly, EffectKind::Driver, driver("wintun"));
        let left = reclaim_outcome(&report(vec![magic.clone(), wintun]), &[], true).unwrap();
        assert_eq!(left.len(), 2);
        let magic_left = left.iter().find(|item| item.key == magic_dns()).unwrap();
        assert_eq!(magic_left.standing, Standing::NotProvenOurs);
        assert_eq!(magic_left.record, None);

        let tunnel = swept_by(
            FoundBy::PrefixOnly,
            EffectKind::WinTunAdapter,
            ObjectKey::Interface {
                name: Some("etd-fixture".into()),
                guid: None,
            },
        );
        let error = reclaim_outcome(&report(vec![magic, tunnel]), &[], true)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("reclaim incomplete"), "{error}");
        assert!(
            error.contains(&format!(
                "blocking: candidate {} interface etd-fixture; found by the product prefix",
                EffectKind::WinTunAdapter
            )),
            "{error}"
        );
        assert!(!error.contains("MagicDNS"), "{error}");

        // Our own MagicDNS record, present without its identity.
        let scope = EffectScope::Instance {
            instance: etd_contract::InstanceId::from("a"),
            epoch: etd_sysfx::Epoch(1),
        };
        let ours = candidate(
            "9",
            EffectKind::WinMagicDnsRecovery,
            magic_dns(),
            scope.clone(),
        );
        let held = record("9", EffectKind::WinMagicDnsRecovery, magic_dns(), scope);
        let error = reclaim_outcome(&report(vec![ours]), &[held], true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!(
                r"blocking: open record 9 {} registry key HKLM\SOFTWARE\EasyTier\MagicDNS (Candidate)",
                EffectKind::WinMagicDnsRecovery
            )) && error.contains(&format!(
                r"blocking: candidate {} registry key HKLM\SOFTWARE\EasyTier\MagicDNS; recorded as 9",
                EffectKind::WinMagicDnsRecovery
            )),
            "{error}"
        );
    }

    /// A failed reclaim names every blocker, one line each.
    #[test]
    fn a_failed_reclaim_names_each_blocker() {
        let mut blocked = report(vec![swept_by(
            etd_sysfx::FoundBy::ExclusiveContainer,
            EffectKind::WinFenceFilter,
            ObjectKey::Service {
                name: "filter".into(),
            },
        )]);
        blocked.conflicts.push(Conflict {
            id: "c3".into(),
            effect: EffectId("3".into()),
            kind: EffectKind::WinFirewallRule,
            key: ObjectKey::Rule {
                name: "EasyTier etd0a1b2c3d - Inbound".into(),
                group: None,
            },
            expected: None,
            found: None,
        });
        blocked.generations.push(etd_sysfx::GenerationReport {
            instance: etd_contract::InstanceId::from("a"),
            epoch: etd_sysfx::Epoch(4),
            outcome: GenerationOutcome::Pending,
            residues: Vec::new(),
        });
        blocked.notes.push("sweep failed: indeterminate".into());
        let error = reclaim_outcome(&blocked, &[], false)
            .unwrap_err()
            .to_string();
        let lines: Vec<&str> = error.lines().collect();
        assert_eq!(
            lines,
            [
                "reclaim incomplete; keeping ownership data for retry",
                &format!(
                    "  blocking: candidate {} service filter; in this product's own container, not removed",
                    EffectKind::WinFenceFilter
                ),
                &format!(
                    "  blocking: conflict {} firewall rule EasyTier etd0a1b2c3d - Inbound; the name now belongs to another object (record 3)",
                    EffectKind::WinFirewallRule
                ),
                "  blocking: generation a epoch 4 not closed (Pending)",
                "  blocking: sweep failed: indeterminate",
            ],
            "{error}"
        );
    }
}

#[cfg(test)]
mod epoch_config_tests {
    use super::*;
    use etd_contract::Desired;
    use etd_host_core::reclaimers::RuntimeDirReclaimer;
    use etd_sysfx::{EffectIntent, Epoch, Persistence, Undo};
    use etd_testkit::{
        conformance::ledger::{changes, plan, put},
        fakes::{clock::FakeClock, ledger::MemoryLedger, system::FakeSystem},
    };

    #[tokio::test]
    async fn legacy_nonempty_directory_closes_after_standalone_removal_is_refused() {
        check_directory(false).await;
    }

    #[tokio::test]
    async fn recorded_directory_replacement_is_kept_by_normal_reclaim() {
        check_directory(true).await;
    }

    async fn check_directory(replaced: bool) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("run");
        let dir = root.join("a").join("1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), b"fixture").unwrap();
        let sys = FakeSystem::new();
        let ledger = Arc::new(MemoryLedger::new(sys.boot()));
        let mut generation = plan("a", 1, &[]);
        generation.inputs.runtime_dir = dir.clone();
        let process = &mut generation.effects[0];
        process.key = ObjectKey::Process {
            exe: generation.inputs.core.binary.clone(),
            cmdline_marker: dir.clone(),
        };
        let scope = process.scope.clone();
        generation.effects.push(EffectIntent {
            scope,
            kind: EffectKind::RuntimeDir,
            key: ObjectKey::Path { path: dir.clone() },
            persistence: Persistence::Persistent,
            undo: Undo::EnsureAbsent,
        });
        let change = changes(
            "create",
            1,
            vec![put("a", Desired::Running, &[])],
            vec![generation],
        );
        ledger.commit(0, change).await.unwrap();
        if replaced {
            let rows = ledger.open_effects(&ScopeFilter::all()).await.unwrap();
            let row = rows
                .iter()
                .find(|r| r.kind == EffectKind::RuntimeDir)
                .unwrap();
            let observation = Observation {
                key: Some(row.key.clone()),
                observed_at: sys.now(),
                detail: None,
                credential: Some(etd_sysfx_os::service::epoch_directory_identity(&dir).unwrap()),
            };
            ledger
                .transition(&row.id, EffectState::Applied, Some(observation))
                .await
                .unwrap();
            std::fs::rename(&dir, temp.path().join("original")).unwrap();
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("config.toml"), b"another epoch").unwrap();
        }
        let engine = ReclaimEngineImpl::new(ReclaimDeps {
            ledger,
            reclaimers: vec![
                sys.reclaimer(EffectKind::Process),
                Arc::new(
                    RuntimeDirReclaimer::new(root.clone(), Arc::new(FakeClock::default()))
                        .with_identity_reader(etd_sysfx_os::service::epoch_directory_identity),
                ),
            ],
            sweeper: sys.sweeper(),
            boot_id: sys.boot_id_source(),
            repair_index: Arc::new(FileIndex::new(temp.path())),
        })
        .with_epoch_config_cleanup(move |record, mode| {
            etd_sysfx_os::service::clean_epoch_config(&root, record, mode)
        });
        let report = engine
            .reclaim_generation(&"a".into(), Epoch(1))
            .await
            .unwrap();
        if replaced {
            assert!(matches!(report.outcome, GenerationOutcome::Quarantined(_)));
            assert_eq!(engine.report().await.unwrap().conflicts.len(), 1);
            assert_eq!(
                std::fs::read(dir.join("config.toml")).unwrap(),
                b"another epoch"
            );
            return;
        }
        assert_eq!(report.outcome, GenerationOutcome::Closed);
        assert!(
            engine
                .report()
                .await
                .unwrap()
                .notes
                .iter()
                .any(|note| note.contains("no recorded epoch directory identity"))
        );
        assert!(!dir.exists());
    }
}

/// The purge/uninstall path end to end over the real engine and a fake
/// machine (topic#40 msg#1503, msg#1506, msg#1507): shared driver services
/// are left in place, their records closed, and a repeated purge or an
/// uninstall after a purge succeeds too.
#[cfg(test)]
mod purge_flow_tests {
    use super::*;
    use etd_contract::InstanceId;
    use etd_sysfx::{
        EffectIntent, FoundBy, FoundObject, InstallKey, LedgerError, Persistence, Probe,
        ReclaimError, Reclaimed, Reclaimer, RepairIndex, Sweeper, Undo,
    };
    use etd_testkit::fakes::{ledger::MemoryLedger, system::FakeSystem};
    use futures_util::future::BoxFuture;
    use std::sync::Mutex;

    /// The Windows sweeper's view of shared drivers: every wintun/WinDivert
    /// service, without a credential, besides what the fake marks.
    struct Sweep(FakeSystem);
    impl Sweeper for Sweep {
        fn find_marked<'a>(
            &'a self,
            key: Option<&'a InstallKey>,
            known: &'a [InstanceId],
        ) -> BoxFuture<'a, Result<Vec<FoundObject>, ReclaimError>> {
            Box::pin(async move {
                let mut found = self.0.find_marked(key, known).await?;
                for o in self.0.objects() {
                    if o.kind == EffectKind::Driver
                        && service_name(&o.key).is_some_and(|n| {
                            ["wintun", "WinDivert"]
                                .iter()
                                .any(|s| s.eq_ignore_ascii_case(n))
                        })
                    {
                        found.push(FoundObject {
                            kind: o.kind,
                            key: o.key.clone(),
                            observation: Observation {
                                credential: None,
                                key: Some(o.key.clone()),
                                observed_at: self.0.now(),
                                detail: None,
                            },
                            origin: FoundBy::PrefixOnly,
                        });
                    }
                }
                Ok(found)
            })
        }
    }

    /// Like the Windows driver reclaimer: probes, never deletes.
    struct NoDelete(Arc<dyn Reclaimer>);
    #[async_trait::async_trait]
    impl Reclaimer for NoDelete {
        fn kind(&self) -> EffectKind {
            self.0.kind()
        }
        fn rank(&self) -> u8 {
            self.0.rank()
        }
        async fn probe(&self, e: &Effect) -> Probe {
            self.0.probe(e).await
        }
        async fn reclaim(&self, _: &Effect) -> Result<Reclaimed, ReclaimError> {
            Err(ReclaimError::Unsupported(EffectKind::Driver))
        }
    }

    #[derive(Default)]
    struct Index(Mutex<Option<RepairIndex>>);
    impl RepairIndexStore for Index {
        fn load(&self) -> Result<Option<RepairIndex>, LedgerError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn store(&self, index: &RepairIndex) -> Result<(), LedgerError> {
            *self.0.lock().unwrap() = Some(index.clone());
            Ok(())
        }
    }

    struct Machine {
        sys: FakeSystem,
        ledger: Arc<MemoryLedger>,
        engine: ReclaimEngineImpl,
    }

    impl Machine {
        fn new() -> Self {
            let sys = FakeSystem::new();
            let ledger = Arc::new(MemoryLedger::new(sys.boot()));
            let reclaimers = EffectKind::ALL
                .iter()
                .map(|k| match k {
                    EffectKind::Driver => {
                        Arc::new(NoDelete(sys.reclaimer(*k))) as Arc<dyn Reclaimer>
                    }
                    k => sys.reclaimer(*k),
                })
                .collect();
            let engine = ReclaimEngineImpl::new(ReclaimDeps {
                ledger: ledger.clone(),
                reclaimers,
                sweeper: Arc::new(Sweep(sys.clone())),
                boot_id: sys.boot_id_source(),
                repair_index: Arc::new(Index::default()),
            });
            Self {
                sys,
                ledger,
                engine,
            }
        }

        fn intent(name: &str) -> EffectIntent {
            EffectIntent {
                scope: EffectScope::Product,
                kind: EffectKind::Driver,
                key: driver(name),
                undo: Undo::EnsureAbsent,
                persistence: Persistence::Persistent,
            }
        }

        /// A kernel created the driver; read back without a credential.
        async fn created(&self, name: &str) {
            self.sys.create_ours(EffectKind::Driver, driver(name));
            let e = self.ledger.record(Self::intent(name)).await.unwrap();
            let read_back = Observation {
                credential: None,
                key: Some(driver(name)),
                observed_at: self.sys.now(),
                detail: None,
            };
            self.ledger
                .transition(&e.id, EffectState::Applied, Some(read_back))
                .await
                .unwrap();
        }

        /// Other software registered it first (`system_name`, which may
        /// differ in case); the start flagged our planned record.
        async fn preexisting(&self, name: &str, system_name: &str) {
            self.sys
                .create_foreign(EffectKind::Driver, driver(system_name));
            let e = self.ledger.record(Self::intent(name)).await.unwrap();
            let found = Observation {
                credential: None,
                key: Some(driver(system_name)),
                observed_at: self.sys.now(),
                detail: None,
            };
            self.ledger
                .transition(&e.id, EffectState::Reclaiming, None)
                .await
                .unwrap();
            self.ledger
                .transition(&e.id, EffectState::Conflict, Some(found))
                .await
                .unwrap();
        }

        /// Recorded before the spawn and never read back (the kernel died
        /// first or never loaded it), like the planned WinDivert record in
        /// the takeover ledger dumps. `registered`: the service exists.
        async fn planned(&self, name: &str, registered: bool) {
            if registered {
                self.sys.create_ours(EffectKind::Driver, driver(name));
            }
            self.ledger.record(Self::intent(name)).await.unwrap();
        }

        async fn purge(&self) -> Result<()> {
            let observer = self.sys.observer();
            reclaim_with(self.ledger.as_ref(), &self.engine, observer.as_ref(), true).await
        }

        /// The reclaim a host start runs (instances only).
        async fn startup(&self) -> Result<()> {
            let observer = self.sys.observer();
            reclaim_with(self.ledger.as_ref(), &self.engine, observer.as_ref(), false).await
        }

        async fn open(&self) -> Vec<Effect> {
            self.ledger.open_effects(&ScopeFilter::all()).await.unwrap()
        }

        fn untouched(&self, names: &[&str]) {
            assert!(self.sys.deleted().is_empty(), "{:?}", self.sys.deleted());
            for name in names {
                assert!(
                    self.sys.find(EffectKind::Driver, &driver(name)).is_some(),
                    "{name} still registered"
                );
            }
        }
    }

    fn driver(name: &str) -> ObjectKey {
        ObjectKey::Service { name: name.into() }
    }

    #[tokio::test]
    async fn purge_then_uninstall_both_succeed_and_leave_the_driver() {
        let m = Machine::new();
        m.created("wintun").await;
        m.purge().await.unwrap();
        assert!(m.open().await.is_empty());
        // The uninstall's purge finds it again by the sweep only.
        m.purge().await.unwrap();
        m.purge().await.unwrap();
        assert!(m.open().await.is_empty());
        m.untouched(&["wintun"]);
    }

    #[tokio::test]
    async fn preexisting_drivers_do_not_block_an_uninstall_without_a_prior_purge() {
        let m = Machine::new();
        m.preexisting("wintun", "wintun").await;
        // Same service, another case than our planned key.
        m.preexisting("WinDivert", "windivert").await;
        m.purge().await.unwrap();
        assert!(m.open().await.is_empty());
        m.purge().await.unwrap();
        m.untouched(&["wintun", "windivert"]);
    }

    #[tokio::test]
    async fn planned_shared_driver_records_are_kept_or_closed_by_a_purge() {
        let m = Machine::new();
        m.planned("WinDivert", true).await;
        m.planned("wintun", false).await;
        m.purge().await.unwrap();
        assert!(m.open().await.is_empty());
        m.purge().await.unwrap();
        m.untouched(&["WinDivert"]);
    }

    #[tokio::test]
    async fn startup_reclaims_never_quarantine_shared_driver_records() {
        let m = Machine::new();
        m.created("wintun").await;
        m.planned("WinDivert", true).await;
        for _ in 0..=etd_sysfx::QUARANTINE_AFTER {
            m.startup().await.unwrap();
        }
        let open = m.open().await;
        assert_eq!(open.len(), 2, "{open:?}");
        assert!(
            open.iter()
                .all(|e| e.state != EffectState::Quarantined && e.failures == 0),
            "{open:?}"
        );
        // The uninstall's purge still completes and leaves both in place.
        m.purge().await.unwrap();
        assert!(m.open().await.is_empty());
        m.untouched(&["wintun", "WinDivert"]);
    }

    #[tokio::test]
    async fn any_other_leftover_still_blocks_the_purge() {
        let m = Machine::new();
        m.created("wintun").await;
        // A non-shared object the sweep reports, with no record.
        m.sys.create_foreign(
            EffectKind::WinTunAdapter,
            ObjectKey::Interface {
                name: Some(format!("{}stray", etd_sysfx::naming::INTERFACE_PREFIX)),
                guid: None,
            },
        );
        assert!(m.purge().await.is_err());
        m.untouched(&["wintun"]);
    }
}

#[cfg(test)]
mod release_tests {
    use super::{release, sole_owner};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Lock<'a>(&'a AtomicBool);
    impl Drop for Lock<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn the_lock_is_released_only_when_quiescent() {
        let released = AtomicBool::new(false);
        release(Lock(&released), true);
        assert!(released.load(Ordering::SeqCst));
        let released = AtomicBool::new(false);
        release(Lock(&released), false);
        assert!(
            !released.load(Ordering::SeqCst),
            "kept until the process exits"
        );
    }

    #[tokio::test]
    async fn the_ledger_closes_once_a_detached_owner_ends() {
        let shared = std::sync::Arc::new(5);
        let detached = shared.clone();
        let (owned, ()) = tokio::join!(sole_owner(shared), async move {
            tokio::task::yield_now().await;
            drop(detached);
        });
        assert_eq!(owned, 5);
    }
}

#[cfg(test)]
mod lock_after_stop_tests {
    use super::lock_after_stop;
    use std::{io, time::Duration};

    fn held() -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::WouldBlock, "held"))
    }

    #[tokio::test(start_paused = true)]
    async fn a_lock_freed_by_the_exiting_service_is_taken() {
        let mut tries = 0;
        lock_after_stop(Duration::from_secs(10), || {
            tries += 1;
            if tries < 5 { held() } else { Ok(()) }
        })
        .await
        .unwrap();
        assert_eq!(tries, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lock_still_held_after_the_wait_is_a_retryable_error() {
        let started = tokio::time::Instant::now();
        let error = lock_after_stop(Duration::from_secs(10), held)
            .await
            .unwrap_err();
        assert!(started.elapsed() >= Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(11));
        assert!(error.to_string().contains("retry in a moment"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn other_lock_errors_are_not_retried() {
        let mut tries = 0;
        let error = lock_after_stop(Duration::from_secs(10), || -> io::Result<()> {
            tries += 1;
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        })
        .await
        .unwrap_err();
        assert_eq!(tries, 1);
        assert!(error.to_string().contains("denied"));
    }
}

#[cfg(all(test, windows))]
mod account_sid_tests {
    use super::account_sid;

    #[test]
    fn only_local_or_domain_account_sids_are_enrolled() {
        for sid in [
            "S-1-5-21-1111111111-2222222222-3333333333-1001",
            "S-1-5-21-1-2-3-1000",
        ] {
            assert!(account_sid(sid), "{sid}");
        }
        for sid in [
            "S-1-1-0",                                       // Everyone
            "S-1-5-11",                                      // Authenticated Users
            "S-1-5-18",                                      // LocalSystem
            "S-1-5-32-544",                                  // Administrators
            "S-1-5-32-545",                                  // Users
            "S-1-5-21-1111111111-2222222222-3333333333-500", // built-in Administrator
            "S-1-5-21-1111111111-2222222222-3333333333-513", // Domain Users
            "S-1-5-21-1111111111-2222222222-3333333333-999",
            "S-1-5-21-1-2-1000",
            "S-1-5-21-1-2-3-4-1000",
            "S-1-12-1-1-2-3-4",
            "S-1-5-21-1-2-3-01000",
            "S-1-5-21-1-2-3-1000\" --allow-user \"S-1-1-0",
            "",
        ] {
            assert!(!account_sid(sid), "{sid}");
        }
    }
}
