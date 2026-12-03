//! Planning a generation (for H2's `Command::Plan` and for the supervisor's
//! own `begin_epoch`), and replaying a committed one from its persisted
//! inputs. H1 is the only planner.
use super::Ctx;
use crate::core_store::{CoreSelector, CoreUsage, StoreError, VerifiedCore};
use etd_contract::{ErrorCode, ErrorDetail, HostMode, InstanceId, NetworkSpec, Revision};
use etd_core_api::{CoreError, LaunchContext, LaunchPlan};
use etd_sysfx::{
    CoreRef, EffectIntent, EffectKind, EffectScope, Epoch, FenceSpec, GenerationPlan, LaunchInputs,
    LedgerError, ManagementGuard, ObjectKey, Persistence, Privilege, StoredGeneration, Undo,
    naming,
};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;

/// Why a generation could not be planned or replayed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PlanFailure {
    Store(StoreError),
    Core(CoreError),
    Ledger(LedgerError),
    /// The committed generation no longer matches what replay produces
    /// (kernel binary, effects, fence availability).
    Replay(String),
    /// No loopback port could be reserved.
    Port(String),
    /// A launch prerequisite of this host is missing (e.g. `/dev/net/tun`).
    Prerequisite {
        feature: String,
        reason: String,
    },
}

impl PlanFailure {
    pub(crate) fn message(&self) -> String {
        match self {
            // The host's kernel selection names a version this store no
            // longer has (removed, or no longer trusted after an upgrade).
            PlanFailure::Store(StoreError::NotFound(CoreSelector {
                version: Some(version),
            })) => format!(
                "selected kernel {version} is not in this host's trusted kernel store; select another kernel"
            ),
            PlanFailure::Store(e) => e.to_string(),
            PlanFailure::Core(e) => e.to_string(),
            PlanFailure::Ledger(e) => e.to_string(),
            PlanFailure::Replay(m) => format!("replay refused: {m}"),
            PlanFailure::Port(m) => format!("no management port: {m}"),
            PlanFailure::Prerequisite { feature, reason } => format!("{feature}: {reason}"),
        }
    }

    /// The contract rejection for a client request.
    pub(crate) fn detail(&self, instance: &InstanceId) -> ErrorDetail {
        let mut d = ErrorDetail {
            message: self.message(),
            instance_id: instance.to_string(),
            ..Default::default()
        };
        let code = match self {
            PlanFailure::Store(_) | PlanFailure::Replay(_) => ErrorCode::CoreUnavailable,
            PlanFailure::Core(CoreError::UnmodelledEffects { features }) => {
                d.features = features.clone();
                ErrorCode::UnmodelledEffects
            }
            PlanFailure::Core(CoreError::FeatureRejected { feature, .. }) => {
                d.features = vec![feature.clone()];
                ErrorCode::FeatureRejected
            }
            PlanFailure::Core(CoreError::InvalidSpec(_)) => ErrorCode::InvalidSpec,
            PlanFailure::Core(_) => ErrorCode::CoreUnavailable,
            PlanFailure::Ledger(e) => return ledger_detail(e, instance),
            PlanFailure::Port(_) => ErrorCode::HostNotServing,
            PlanFailure::Prerequisite { feature, .. } => {
                d.features = vec![feature.clone()];
                ErrorCode::FeatureRejected
            }
        };
        d.set_code(code);
        d
    }
}

pub(crate) fn ledger_detail(e: &LedgerError, instance: &InstanceId) -> ErrorDetail {
    let mut d = ErrorDetail {
        message: e.to_string(),
        instance_id: instance.to_string(),
        ..Default::default()
    };
    match e {
        LedgerError::UnknownInstance(_) => d.set_code(ErrorCode::UnknownInstance),
        LedgerError::Conflict { current } => {
            d.current_revision = *current;
            d.set_code(ErrorCode::RevisionConflict)
        }
        LedgerError::ExclusiveTaken { resource, .. } => {
            d.features = vec![resource.clone()];
            d.set_code(ErrorCode::SingleWriterTaken)
        }
        LedgerError::EpochOpen { .. } => d.set_code(ErrorCode::InstanceBusy),
        _ => d.set_code(ErrorCode::LedgerUnavailable),
    }
    d
}

pub(crate) fn error(code: ErrorCode, message: impl Into<String>, instance: &str) -> ErrorDetail {
    let mut d = ErrorDetail {
        message: message.into(),
        instance_id: instance.into(),
        ..Default::default()
    };
    d.set_code(code);
    d
}

/// A planned (not yet committed) generation.
#[derive(Debug, Clone)]
pub(crate) struct PlannedGeneration {
    pub generation: GenerationPlan,
}

pub(crate) fn privilege(mode: HostMode) -> Privilege {
    match mode {
        HostMode::User => Privilege::User,
        _ => Privilege::System,
    }
}

/// The guard to ask for. `fence_failed`: the previous generation's fence
/// could not be installed or verified (v7 fence step 4).
pub(crate) fn choose_guard(
    mode: HostMode,
    usage: &CoreUsage,
    fence_available: bool,
    fence_failed: bool,
) -> Result<ManagementGuard, PlanFailure> {
    match (privilege(mode), usage) {
        (Privilege::User, CoreUsage::Profiled(_)) => Ok(ManagementGuard::Unguarded),
        (Privilege::User, _) => Ok(ManagementGuard::LifecycleOnly),
        (_, CoreUsage::Profiled(_)) if fence_available && !fence_failed => {
            Ok(ManagementGuard::Fence)
        }
        // The driver refuses DenyAll unless the profile marks it verified.
        (_, CoreUsage::Profiled(_)) => Ok(ManagementGuard::DenyAll),
        (_, _) => Err(PlanFailure::Store(StoreError::NoProfile {
            version: String::new(),
        })),
    }
}

/// `run/<instance>/<epoch>/`.
pub(crate) fn runtime_dir(ctx: &Ctx, instance: &InstanceId, epoch: Epoch) -> PathBuf {
    ctx.deps
        .dirs
        .run_dir
        .join(instance.as_str())
        .join(epoch.0.to_string())
}

/// A free loopback port for the kernel's management RPC. The fence check
/// (listener must be the spawned process) catches a port taken meanwhile.
fn management_address() -> Result<SocketAddr, PlanFailure> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| PlanFailure::Port(e.to_string()))?;
    listener
        .local_addr()
        .map_err(|e| PlanFailure::Port(e.to_string()))
}

pub(crate) fn fence_spec(instance: &InstanceId, epoch: Epoch, inputs: &LaunchInputs) -> FenceSpec {
    FenceSpec {
        instance: instance.clone(),
        epoch,
        address: inputs.management,
    }
}

/// Every effect of a generation: the kernel's predicted effects plus the
/// host's own (runtime directory, process record, fence). Deterministic in
/// its inputs, so replay can rebuild and compare it.
pub(crate) fn generation_effects(
    ctx: &Ctx,
    lctx: &LaunchContext,
    plan: &LaunchPlan,
) -> Result<Vec<EffectIntent>, PlanFailure> {
    let scope = EffectScope::Instance {
        instance: lctx.instance.clone(),
        epoch: lctx.epoch,
    };
    let mut effects = plan.effects.clone();
    effects.push(EffectIntent {
        scope: scope.clone(),
        kind: EffectKind::RuntimeDir,
        key: ObjectKey::Path {
            path: lctx.inputs.runtime_dir.clone(),
        },
        undo: Undo::EnsureAbsent,
        persistence: Persistence::Persistent,
    });
    effects.push(EffectIntent {
        scope,
        kind: EffectKind::Process,
        key: ObjectKey::Process {
            exe: plan.command.executable.clone(),
            cmdline_marker: lctx.inputs.runtime_dir.clone(),
        },
        undo: Undo::EnsureAbsent,
        persistence: Persistence::WithProcess,
    });
    if lctx.inputs.guard == ManagementGuard::Fence {
        let fence = ctx.deps.fence.as_ref().ok_or_else(|| {
            PlanFailure::Replay("generation needs a fence but this host has none".into())
        })?;
        effects.push(fence.plan(&fence_spec(&lctx.instance, lctx.epoch, &lctx.inputs)));
    }
    Ok(effects)
}

/// Resolve and verify the kernel; its path is canonicalized so the process
/// record, the marker sweep and replay all name the same file.
async fn resolve_core(ctx: &Ctx, version: Option<String>) -> Result<VerifiedCore, PlanFailure> {
    let mut core = ctx
        .deps
        .core_store
        .resolve(&CoreSelector { version })
        .await
        .map_err(PlanFailure::Store)?;
    let binary = core.binary.clone();
    core.binary = tokio::task::spawn_blocking(move || std::fs::canonicalize(&binary))
        .await
        .map_err(|e| PlanFailure::Store(StoreError::Io(e.to_string())))?
        .map_err(|e| {
            PlanFailure::Store(StoreError::Io(format!(
                "kernel {}: {e}",
                core.binary.display()
            )))
        })?;
    Ok(core)
}

/// Configuration rows whose acceptance evidence covers only the system
/// service host. The adapter and the verified catalog narrow these by target.
pub(crate) const SERVICE_ONLY_ROWS: &[&str] = &[
    etd_contract::capability::CONFIG_CONSOLE_LOG_LEVEL,
    etd_contract::capability::CONFIG_MANUAL_ROUTES,
    etd_contract::capability::CONFIG_SECURE_MODE,
    etd_contract::capability::CONFIG_CREDENTIAL,
    etd_contract::capability::CONFIG_MANAGED_CREDENTIALS,
    // Batch B service proofs are target-specific (topics #118 and #120).
    etd_contract::capability::CONFIG_ACL,
    etd_contract::capability::CONFIG_DNS,
    etd_contract::capability::CONFIG_VPN_PORTAL,
];

/// The driver's rows this host form may advertise: [`SERVICE_ONLY_ROWS`]
/// only on the system service host, and DNS zones only where the system
/// resolver can apply them. The core store and the running profile both use
/// this, so the two lists agree.
pub(crate) fn host_form_rows(mode: HostMode, rows: Vec<&'static str>) -> Vec<String> {
    let dns = rows.contains(&etd_contract::capability::CONFIG_DNS)
        && mode == HostMode::Service
        && system_resolver_supports_dns();
    rows.into_iter()
        .filter(|row| !SERVICE_ONLY_ROWS.contains(row) || mode == HostMode::Service)
        .filter(|row| *row != etd_contract::capability::CONFIG_DNS || dns)
        .map(str::to_owned)
        .collect()
}

/// Upstream 2.7.1 configures Magic DNS zones on Linux only through
/// systemd-resolved, and only when it is in the system query path: the
/// resolved stub in resolv.conf, or `resolve` on the nsswitch hosts line
/// (`dns_server/system_config/linux.rs`, `uses_resolved`). The Linux native
/// proof ran with systemd-resolved (topic#118 msg#3986); other resolvers stay
/// refused.
pub(crate) fn resolved_in_query_path(resolv_conf: &str, nsswitch: &str) -> bool {
    fn words(line: &str) -> std::str::SplitWhitespace<'_> {
        line.split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
    }
    resolv_conf.lines().any(|line| {
        let mut w = words(line);
        w.next() == Some("nameserver") && matches!(w.next(), Some("127.0.0.53" | "127.0.0.54"))
    }) || nsswitch.lines().any(|line| {
        let mut w = words(line);
        w.next() == Some("hosts:") && w.any(|word| word == "resolve")
    })
}

fn system_resolver_supports_dns() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    // Like upstream's new_configurator: an unreadable resolv.conf closes DNS;
    // nsswitch.conf is optional.
    let Ok(resolv_conf) = std::fs::read_to_string("/etc/resolv.conf") else {
        return false;
    };
    let nsswitch = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    resolved_in_query_path(&resolv_conf, &nsswitch)
}

/// Check host-form capabilities and the privileged Linux TUN prerequisite.
pub(crate) fn check_prerequisites(mode: HostMode, spec: &NetworkSpec) -> Result<(), PlanFailure> {
    // The adapter sees System privilege on both Service and ElevatedSession.
    // Manual-route and key-row evidence applies only to Service. Enforce this
    // for both fresh planning and replay, including a present-empty list.
    if mode != HostMode::Service
        && let Some(feature) = etd_contract::configured_capabilities(spec)
            .into_iter()
            .find(|row| SERVICE_ONLY_ROWS.contains(row))
    {
        return Err(PlanFailure::Prerequisite {
            feature: feature.into(),
            reason: "requires the system service host".into(),
        });
    }
    if cfg!(target_os = "linux")
        && privilege(mode) == Privilege::System
        && !spec.no_tun
        && !std::path::Path::new("/dev/net/tun").exists()
    {
        return Err(PlanFailure::Prerequisite {
            feature: "tun".into(),
            reason: "/dev/net/tun does not exist on this host".into(),
        });
    }
    if spec.dns.is_some() && !system_resolver_supports_dns() {
        return Err(PlanFailure::Prerequisite {
            feature: etd_contract::capability::CONFIG_DNS.into(),
            reason: "requires systemd-resolved in the system DNS query path".into(),
        });
    }
    Ok(())
}

/// Plan generation `epoch` of `instance` with `spec` under the current
/// settings and kernel selection.
pub(crate) async fn plan_generation(
    ctx: &Ctx,
    instance: &InstanceId,
    spec: &NetworkSpec,
    spec_revision: Revision,
    epoch: Epoch,
    fence_failed: bool,
) -> Result<PlannedGeneration, PlanFailure> {
    check_prerequisites(ctx.deps.mode, spec)?;
    let settings = ctx
        .deps
        .ledger
        .settings()
        .await
        .map_err(PlanFailure::Ledger)?;
    let core = resolve_core(ctx, settings.selected_core).await?;
    generation_with_core(
        ctx,
        instance,
        spec,
        spec_revision,
        epoch,
        fence_failed,
        &core,
        management_address()?,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn generation_with_core(
    ctx: &Ctx,
    instance: &InstanceId,
    spec: &NetworkSpec,
    spec_revision: Revision,
    epoch: Epoch,
    fence_failed: bool,
    core: &VerifiedCore,
    management: SocketAddr,
) -> Result<PlannedGeneration, PlanFailure> {
    let guard = choose_guard(
        ctx.deps.mode,
        &core.usage,
        ctx.deps.fence.is_some(),
        fence_failed,
    )
    .map_err(|e| match e {
        PlanFailure::Store(StoreError::NoProfile { .. }) => {
            PlanFailure::Store(StoreError::NoProfile {
                version: core.descriptor.version.clone(),
            })
        }
        e => e,
    })?;
    let profile = match &core.usage {
        CoreUsage::Profiled(p) => Some(p.id.clone()),
        _ => None,
    };
    let inputs = LaunchInputs {
        spec: spec.clone(),
        spec_revision,
        runtime_dir: runtime_dir(ctx, instance, epoch),
        interface_name: naming::interface_name(&ctx.deps.install_key, instance),
        management,
        privilege: privilege(ctx.deps.mode),
        guard,
        core: CoreRef {
            version: core.descriptor.version.clone(),
            proto_revision: core.descriptor.proto_revision.clone(),
            sha256: core.sha256,
            binary: core.binary.clone(),
            profile,
        },
    };
    let lctx = LaunchContext {
        instance: instance.clone(),
        epoch,
        inputs,
    };
    let launch = launch_for(ctx, &lctx, core, false).await?;
    let effects = generation_effects(ctx, &lctx, &launch)?;
    Ok(PlannedGeneration {
        generation: GenerationPlan {
            instance: instance.clone(),
            epoch,
            claims: launch.exclusive.clone(),
            inputs: lctx.inputs,
            effects,
        },
    })
}

/// Derive the profile from the original launch, without consulting or executing
/// a binary in the current store. A profile registered under a different id
/// cannot stand in for the one authenticated at launch.
pub(crate) async fn running_runtime_profile(
    ctx: &Ctx,
    id: &InstanceId,
    epoch: Epoch,
) -> Result<(VerifiedCore, etd_contract::v1::CoreEntry), ErrorDetail> {
    use etd_contract::v1::{CoreEntry, CoreSupport};
    let unavailable = || {
        error(
            ErrorCode::CoreUnavailable,
            "Running profile unavailable",
            id.as_str(),
        )
    };
    let generation = ctx
        .deps
        .ledger
        .generation(id, epoch)
        .await
        .map_err(|_| unavailable())?
        .filter(|g| {
            !g.closed
                && g.effects.iter().any(|e| {
                    e.kind == EffectKind::Process
                        && e.state == etd_sysfx::EffectState::Applied
                        && matches!(
                            e.observation.as_ref().and_then(|o| o.credential.as_ref()),
                            Some(etd_sysfx::Credential::Process { .. })
                        )
                })
        })
        .ok_or_else(unavailable)?;
    let core = generation.inputs.core;
    let descriptor = etd_core_api::CoreDescriptor {
        version: core.version,
        proto_revision: core.proto_revision,
    };
    let profile = ctx
        .deps
        .core
        .profile(&descriptor)
        .filter(|p| Some(&p.id) == core.profile.as_ref())
        .ok_or_else(unavailable)?;
    let config_capabilities = host_form_rows(
        ctx.deps.mode,
        ctx.deps
            .core
            .config_capabilities(&descriptor, generation.inputs.privilege),
    );
    let entry = CoreEntry {
        version: descriptor.version.clone(),
        proto_revision: descriptor.proto_revision.clone(),
        sha256: core.sha256.iter().map(|b| format!("{b:02x}")).collect(),
        support: CoreSupport::Profiled as i32,
        config_capabilities,
        operation_capabilities: Vec::new(),
    };
    Ok((
        VerifiedCore {
            descriptor,
            binary: core.binary,
            sha256: core.sha256,
            usage: CoreUsage::Profiled(profile),
        },
        crate::core_store::manifest::operations::for_entry(ctx.deps.mode, entry),
    ))
}

/// Run the launch parser and claim checks without opening a socket or resolving
/// a kernel. The address in the stopped plan is an inert parser input.
pub(super) async fn preview_runtime(
    ctx: &Ctx,
    instance: &InstanceId,
    epoch: Option<Epoch>,
    spec: &NetworkSpec,
    core: &VerifiedCore,
) -> Result<(), ErrorDetail> {
    let failed = || {
        super::error(
            ErrorCode::InvalidSpec,
            "Invalid runtime configuration",
            instance.as_str(),
        )
    };
    check_prerequisites(ctx.deps.mode, spec).map_err(|_| failed())?;
    let ledger = &ctx.deps.ledger;
    let (planning_epoch, management) = if let Some(epoch) = epoch {
        let generation = ledger
            .generation(instance, epoch)
            .await
            .map_err(|_| failed())?
            .filter(|g| {
                !g.closed
                    && g.inputs.core.version == core.descriptor.version
                    && g.inputs.core.sha256 == core.sha256
                    && g.inputs.core.proto_revision == core.descriptor.proto_revision
            })
            .ok_or_else(|| {
                super::error(
                    ErrorCode::InstanceBusy,
                    "Runtime generation changed",
                    instance.as_str(),
                )
            })?;
        (epoch, generation.inputs.management)
    } else {
        (
            ledger.next_epoch(instance).await.map_err(|_| failed())?,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        )
    };
    let planned = generation_with_core(
        ctx,
        instance,
        spec,
        0,
        planning_epoch,
        false,
        core,
        management,
    )
    .await
    .map_err(|_| failed())?;
    let claims = ledger.claims().await.map_err(|_| failed())?;
    if etd_sysfx::sqlite::forward_claims::conflict(instance, spec, &claims).is_some()
        || claims.iter().any(|hold| {
            hold.instance != *instance && planned.generation.claims.contains(&hold.resource)
        })
    {
        return Err(super::error(
            ErrorCode::SingleWriterTaken,
            "Resource already claimed",
            instance.as_str(),
        ));
    }
    Ok(())
}

/// Replay a committed generation: re-verify the kernel hash, re-run the
/// pure plan on the stored inputs and require the stored effects.
pub(crate) async fn replay(
    ctx: &Ctx,
    instance: &InstanceId,
    epoch: Epoch,
    stored: &StoredGeneration,
) -> Result<LaunchPlan, PlanFailure> {
    check_prerequisites(ctx.deps.mode, &stored.inputs.spec)?;
    let want = &stored.inputs.core;
    let core = resolve_core(ctx, Some(want.version.clone())).await?;
    if core.sha256 != want.sha256 || core.binary != want.binary {
        return Err(PlanFailure::Replay(format!(
            "kernel {} no longer matches the committed hash",
            want.version
        )));
    }
    let lctx = LaunchContext {
        instance: instance.clone(),
        epoch,
        inputs: stored.inputs.clone(),
    };
    let launch = launch_for(ctx, &lctx, &core, true).await?;
    let expected = generation_effects(ctx, &lctx, &launch)?;
    if !same_effects(&expected, stored) {
        return Err(PlanFailure::Replay(
            "planned effects differ from the committed generation".into(),
        ));
    }
    if launch.command.executable != want.binary {
        return Err(PlanFailure::Replay(
            "plan launches a binary outside the kernel store".into(),
        ));
    }
    Ok(launch)
}

async fn launch_for(
    ctx: &Ctx,
    lctx: &LaunchContext,
    core: &VerifiedCore,
    replay: bool,
) -> Result<LaunchPlan, PlanFailure> {
    let driver = &ctx.deps.core;
    // The driver classifies by profile and privilege. Rows whose proof pins a
    // binary must also match the verified catalog, including on boot and replay:
    // the release-only rows and the digest-pinned macOS and Windows key rows.
    let required: Vec<_> = etd_contract::configured_capabilities(&lctx.inputs.spec)
        .into_iter()
        .filter(|row| {
            crate::core_store::manifest::operations::RELEASE_ONLY_ROWS.contains(row)
                || cfg!(any(windows, target_os = "macos"))
                    && crate::core_store::manifest::operations::KEY_ROWS.contains(row)
        })
        .collect();
    if !required.is_empty() {
        let digest: String = core.sha256.iter().map(|b| format!("{b:02x}")).collect();
        let entries = ctx
            .deps
            .core_store
            .list()
            .await
            .map_err(PlanFailure::Store)?;
        let entry = entries.iter().find(|entry| {
            entry.support() == etd_contract::v1::CoreSupport::Profiled
                && entry.version == core.descriptor.version
                && entry.proto_revision == core.descriptor.proto_revision
                && entry.sha256 == digest
        });
        for row in required {
            if !matches!(core.usage, CoreUsage::Profiled(_))
                || !entry.is_some_and(|e| e.config_capabilities.iter().any(|cap| cap == row))
            {
                return Err(PlanFailure::Prerequisite {
                    feature: row.into(),
                    reason: "requires the verified system service release".into(),
                });
            }
        }
    }
    let result = if let Some(portal) = &lctx.inputs.spec.vpn_portal {
        if !matches!(ctx.deps.mode, HostMode::Service | HostMode::ElevatedSession)
            || lctx.inputs.privilege != Privilege::System
            || lctx.inputs.guard != ManagementGuard::Fence
            || ctx.deps.fence.is_none()
            || !driver
                .config_capabilities(&core.descriptor, Privilege::System)
                .contains(&etd_contract::capability::CONFIG_VPN_PORTAL)
        {
            return Err(PlanFailure::Prerequisite {
                feature: etd_contract::capability::CONFIG_VPN_PORTAL.into(),
                reason: "verified fenced portal profile required".into(),
            });
        }
        let key = if replay {
            ctx.deps
                .ledger
                .portal_key(&lctx.instance)
                .await
                .map_err(|_| PlanFailure::Replay("private portal generation unavailable".into()))?
                .filter(|k| k.generation != 0 && k.generation == portal.key_generation)
                .ok_or_else(|| PlanFailure::Replay("private portal generation changed".into()))?
        } else {
            // Generation zero cannot be persisted. The private adapter validates
            // the shape and predicts effects without rendering any launch file.
            etd_sysfx::PortalServerKey::from_bytes(0, [0; 32])
        };
        driver.plan_launch_with_portal(lctx, &key)
    } else {
        driver.plan_launch(lctx)
    };
    let plan = result.map_err(|error| core_plan_error(error, &lctx.inputs.spec))?;
    if ctx.deps.mode == HostMode::Service && plan.exclusive.iter().any(|r| r == "windows.magic_dns")
    {
        super::prereq::check_nrpt(ctx.dns_policy.as_deref(), lctx.inputs.spec.dns.as_ref()).await?;
    }
    if plan.exclusive.iter().any(|r| r == MACOS_MAGIC_DNS) {
        // The adapter admits macOS Magic DNS as a single writer; only the
        // exact arm64 release on the system service has its proof
        // (topic#120), checked at every plan and replay.
        if !cfg!(all(target_os = "macos", target_arch = "aarch64"))
            || ctx.deps.mode != HostMode::Service
            || !matches!(core.usage, CoreUsage::Profiled(_))
            || !crate::core_store::manifest::operations::macos_arm64_release(&core.sha256)
        {
            return Err(PlanFailure::Prerequisite {
                feature: "magic_dns".into(),
                reason: "requires the verified system service release".into(),
            });
        }
        check_resolver_files(&plan.effects)?;
    }
    Ok(plan)
}

/// The adapter's macOS Magic DNS resource name (`plan::classify`).
const MACOS_MAGIC_DNS: &str = "macos.magic_dns";

/// Upstream's resolver file marker (`system_config/darwin.rs`).
const RESOLVER_MARKER: &[u8] = b"# Added by easytier\n";

/// Each predicted `/etc/resolver` file must be absent or an EasyTier file
/// (a regular file starting with the marker): upstream would otherwise take
/// over a symlink target, a directory entry or someone else's file of the
/// same name. `lstat` on the path lets the case-insensitive filesystem match
/// names itself. The reason is fixed: it never names a domain.
fn check_resolver_files(effects: &[EffectIntent]) -> Result<(), PlanFailure> {
    let refused = || PlanFailure::Prerequisite {
        feature: "magic_dns".into(),
        reason: "an existing /etc/resolver file for this network's domains is not an \
                 EasyTier file"
            .into(),
    };
    for effect in effects {
        if effect.kind != EffectKind::MacResolverFile {
            continue;
        }
        let ObjectKey::Path { path } = &effect.key else {
            return Err(refused());
        };
        if !resolver_file_admissible(path).map_err(|_| refused())? {
            return Err(refused());
        }
    }
    Ok(())
}

fn resolver_file_admissible(path: &std::path::Path) -> std::io::Result<bool> {
    use std::io::Read;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let mut head = Vec::with_capacity(RESOLVER_MARKER.len());
    std::fs::File::open(path)?
        .take(RESOLVER_MARKER.len() as u64)
        .read_to_end(&mut head)?;
    Ok(head == RESOLVER_MARKER)
}

/// The adapter's fixed ACL shape refusals (`etd-core-easytier`
/// `plan::spec::acl`), the only feature names besides contract rows that a
/// key-bearing plan error may carry.
const ACL_SHAPES: &[&str] = &[
    "config.acl.destination_groups",
    "config.acl.source_ports",
    "config.acl.forward_protocol",
    "config.acl.outbound_protocol",
    "config.acl.chain_default",
    "config.acl.inbound_icmp",
];

/// The adapter's portal errors (`etd-core-easytier` `plan::spec::portal`),
/// fixed text only. A portal makes every spec key-bearing, so anything else
/// is withheld; these carry no user data and survive (msg#4106, msg#4482).
const PORTAL_NETWORK_MISSING: &str =
    "vpn_portal.devices requires the network's ipv4_cidr, or dhcp_ipv4_cidr with DHCP";
const PORTAL_DEVICE_OUTSIDE: &str =
    "virtual_ipv4_cidr must be a free host address inside the network's IPv4 range";
/// Whole-portal errors.
const PORTAL_FIXED: &[&str] = &[
    PORTAL_NETWORK_MISSING,
    "vpn_portal requires a nonempty network secret",
    "vpn_portal.devices supports at most 64 devices",
    "vpn_portal.listen_socket requires a UDP socket address with a nonzero port",
];
/// Per-device errors, after `vpn_portal.devices[i].`.
const PORTAL_DEVICE_FIXED: &[&str] = &[
    PORTAL_DEVICE_OUTSIDE,
    "name must be 1–63 ASCII letters, digits or hyphens, starting and ending with a letter or digit",
    "name must contain 1–64 ASCII letters, digits, dots, underscores or hyphens",
    "name duplicates another device",
    "virtual_ipv4_cidr requires IPv4 address/prefix",
    "virtual_ipv4_cidr requires a unique unicast device address",
];
/// Per-group errors, after `vpn_portal.devices[i].groups[j] `.
const PORTAL_GROUP_FIXED: &[&str] = &[
    "requires a distinct nonempty group name",
    "must name a group declared in acl.declares",
];

fn decimal_index(text: &str) -> Option<usize> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())?
}

/// Rebuild a portal error from fixed text and indices checked against the
/// spec, so it survives a key-bearing spec without echoing user data.
fn portal_device_error(message: &str, portal: &etd_contract::v1::PortalSpec) -> Option<String> {
    if let Some(fixed) = PORTAL_FIXED.iter().find(|fixed| **fixed == message) {
        return Some((*fixed).into());
    }
    let (index, rest) = message
        .strip_prefix("vpn_portal.devices[")?
        .split_once(']')?;
    let i = decimal_index(index)?;
    let device = portal.devices.get(i)?;
    if let Some(rest) = rest.strip_prefix('.')
        && let Some(fixed) = PORTAL_DEVICE_FIXED.iter().find(|fixed| **fixed == rest)
    {
        return Some(format!("vpn_portal.devices[{i}].{fixed}"));
    }
    let (group, reason) = rest.strip_prefix(".groups[")?.split_once("] ")?;
    let j = decimal_index(group)?;
    let reason = PORTAL_GROUP_FIXED.iter().find(|fixed| **fixed == reason)?;
    (j < device.groups.len()).then(|| format!("vpn_portal.devices[{i}].groups[{j}] {reason}"))
}

/// The adapter's fixed texts for mapped listeners and port whitelists
/// (`etd-core-easytier` `plan::spec::extended`, `plan::spec::acl`), kept for
/// key-bearing specs when the spec uses the field (topic#128). Field names
/// and reasons only: never a URL, port or chain name.
fn public_nat_error(message: &str, spec: &NetworkSpec) -> Option<String> {
    const MAPPED: &[&str] = &[
        "mapped_listeners: invalid URL",
        "mapped_listeners: requires a supported listener protocol and an advertised host and port",
    ];
    const WHITELIST: &[&str] = &["invalid port", "reversed range"];
    const CONFLICT: &str =
        " is an enabled inbound chain. A port whitelist already creates an inbound chain.";
    if !spec.mapped_listeners.is_empty()
        && let Some(fixed) = MAPPED.iter().find(|fixed| **fixed == message)
    {
        return Some((*fixed).into());
    }
    for (field, ports) in [
        ("tcp_whitelist", &spec.tcp_whitelist),
        ("udp_whitelist", &spec.udp_whitelist),
    ] {
        if let Some(reason) = message
            .strip_prefix(field)
            .and_then(|rest| rest.strip_prefix(": "))
            && !ports.is_empty()
            && let Some(fixed) = WHITELIST.iter().find(|fixed| **fixed == reason)
        {
            return Some(format!("{field}: {fixed}"));
        }
    }
    let (index, rest) = message.strip_prefix("acl.chains[")?.split_once(']')?;
    let i = decimal_index(index)?;
    (rest == CONFLICT
        && i.to_string() == index
        && (!spec.tcp_whitelist.is_empty() || !spec.udp_whitelist.is_empty())
        && spec.acl.as_ref().is_some_and(|acl| i < acl.chains.len()))
    .then(|| format!("acl.chains[{i}]{CONFLICT}"))
}

/// Only adapter-defined paths and reasons may bypass key-material redaction.
fn public_dns_error(message: &str, dns: &etd_contract::v1::DnsSpec) -> Option<String> {
    fn indexed(path: &str) -> Option<(usize, &str)> {
        let (digits, tail) = path.split_once("].")?;
        let index = decimal_index(digits)?;
        (index.to_string() == digits).then_some((index, tail))
    }
    fn suffix(reason: &str) -> Option<&'static str> {
        [
            "invalid DNS suffix",
            "DNS suffix must have at least two labels",
            "not usable as a macOS resolver file name",
        ]
        .into_iter()
        .find(|fixed| *fixed == reason)
    }

    match message {
        "dns: Magic DNS must be on" => return Some("dns: Magic DNS must be on".into()),
        "dns: invalid DNS configuration" => return Some("dns: invalid DNS configuration".into()),
        "dns: invalid NRPT domain" => return Some("dns: invalid NRPT domain".into()),
        _ => {}
    }
    if let Some(reason) = message.strip_prefix("dns.domain: ") {
        dns.domain.as_ref()?;
        return Some(format!("dns.domain: {}", suffix(reason)?));
    }
    let (i, field) = indexed(message.strip_prefix("dns.zones[")?)?;
    let zone = dns.zones.get(i)?;
    if let Some(reason) = field.strip_prefix("origin: ") {
        let fixed = match reason {
            "invalid zone origin" => "invalid zone origin",
            "duplicate zone origin" => "duplicate zone origin",
            _ => suffix(reason)?,
        };
        return Some(format!("dns.zones[{i}].origin: {fixed}"));
    }
    if field == "ttl_seconds exceeds 2147483647" {
        return Some(format!("dns.zones[{i}].ttl_seconds exceeds 2147483647"));
    }
    let (j, field) = indexed(field.strip_prefix("records[")?)?;
    zone.records.get(j)?;
    let fixed = [
        "owner: invalid DNS record owner",
        "owner: record owner is required",
        "owner: record owner is outside the zone",
        "type must be A, AAAA or CNAME",
        "type: invalid DNS record type",
        "type: a CNAME must be the only record at its owner",
        "value: expected one IPv4 address",
        "value: expected one IPv6 address",
        "value: expected one CNAME target name",
        "value: invalid DNS record value",
        "value: duplicate record",
        "ttl_seconds exceeds 2147483647",
        "ttl_seconds: invalid DNS TTL",
        "ttl_seconds: records with the same owner and type must have the same TTL",
    ]
    .into_iter()
    .find(|fixed| *fixed == field)?;
    Some(format!("dns.zones[{i}].records[{j}].{fixed}"))
}

fn core_plan_error(error: CoreError, spec: &NetworkSpec) -> PlanFailure {
    let mut secrets = super::logs::Secrets::default();
    secrets.remember(spec);
    let configured = etd_contract::configured_capabilities(spec);
    // A configured contract row, or one of the adapter's fixed ACL shape names
    // when the ACL row is configured. Nothing else names a feature.
    let named = |value: &str| {
        configured.contains(&value)
            || (configured.contains(&etd_contract::capability::CONFIG_ACL)
                && ACL_SHAPES.contains(&value))
    };
    let stable_feature = |value: String| {
        if !secrets.key_material || named(&value) {
            value
        } else {
            "kernel.configuration".into()
        }
    };
    PlanFailure::Core(match error {
        CoreError::InvalidSpec(message)
            if spec.vpn_portal.is_some()
                && message
                    == "vpn_portal.listen_socket requires a concrete local address reachable by devices and a nonzero UDP port" =>
        {
            CoreError::InvalidSpec(message)
        }
        CoreError::InvalidSpec(message)
            if let Some(public) = spec
                .vpn_portal
                .as_ref()
                .and_then(|portal| portal_device_error(&message, portal)) =>
        {
            CoreError::InvalidSpec(public)
        }
        CoreError::InvalidSpec(message)
            if let Some(public) = spec
                .dns
                .as_ref()
                .and_then(|dns| public_dns_error(&message, dns)) =>
        {
            CoreError::InvalidSpec(public)
        }
        CoreError::InvalidSpec(message) if let Some(public) = public_nat_error(&message, spec) => {
            CoreError::InvalidSpec(public)
        }
        CoreError::InvalidSpec(message) => CoreError::InvalidSpec(secrets.redact(&message)),
        CoreError::FeatureRejected { feature, reason } => CoreError::FeatureRejected {
            feature: stable_feature(feature),
            reason: secrets.redact(&reason),
        },
        CoreError::UnmodelledEffects { features } => CoreError::UnmodelledEffects {
            features: features.into_iter().map(stable_feature).collect(),
        },
        CoreError::GuardUnavailable(guard) => CoreError::GuardUnavailable(guard),
        CoreError::NoProfile { version } => CoreError::NoProfile {
            version: if secrets.key_material {
                "unavailable".into()
            } else {
                version
            },
        },
        _ if secrets.key_material => CoreError::Unsupported("kernel planning failed".into()),
        other => other,
    })
}

fn same_effects(expected: &[EffectIntent], stored: &StoredGeneration) -> bool {
    let mut left: Vec<&etd_sysfx::Effect> = stored.effects.iter().collect();
    for intent in expected {
        let Some(at) = left.iter().position(|e| {
            e.scope == intent.scope
                && e.kind == intent.kind
                && e.key == intent.key
                && e.undo == intent.undo
                && e.persistence == intent.persistence
        }) else {
            return false;
        };
        left.swap_remove(at);
    }
    left.is_empty()
}

/// Spec equality as the kernel sees it: the UI label never reaches it.
pub(crate) fn same_kernel_spec(a: &NetworkSpec, b: &NetworkSpec) -> bool {
    let strip = |s: &NetworkSpec| {
        let mut spec = s.clone();
        spec.display_name.clear();
        etd_contract::clear_secret_hints(&mut spec);
        spec
    };
    strip(a) == strip(b)
}

/// Apply semantics: absent secrets retain only the same source and identity;
/// an explicitly empty secret clears it. This is idempotent for H1 planning.
pub(crate) fn merge_secret(
    mut new: NetworkSpec,
    stored: Option<&NetworkSpec>,
) -> Result<NetworkSpec, CoreError> {
    use etd_contract::v1::secure_mode::KeySource;
    let new_mode = new
        .secure_mode
        .as_ref()
        .and_then(|mode| mode.key_source.as_ref());
    let old_mode = stored
        .and_then(|spec| spec.secure_mode.as_ref())
        .and_then(|mode| mode.key_source.as_ref());
    let same_identity = stored.is_some_and(|spec| {
        let old_secret = spec
            .network_secret
            .as_deref()
            .filter(|value| !value.is_empty());
        let effective_secret = new
            .network_secret
            .as_deref()
            .or(spec.network_secret.as_deref())
            .filter(|value| !value.is_empty());
        spec.network_name == new.network_name && old_secret == effective_secret
    });
    let same_source = matches!(
        (new_mode, old_mode),
        (Some(KeySource::OwnKeys(_)), Some(KeySource::OwnKeys(_)))
            | (
                Some(KeySource::Credential(_)),
                Some(KeySource::Credential(_))
            )
            | (None, None)
    );
    let same = same_identity && same_source;
    let extended = !etd_contract::configured_capabilities(&new).is_empty()
        || stored.is_some_and(|spec| !etd_contract::configured_capabilities(spec).is_empty());
    let invalid = |field: &str| {
        CoreError::InvalidSpec(format!("{field}: explicitly replace or clear the secret"))
    };
    if new.network_secret.is_none() {
        if extended
            && !same_identity
            && stored
                .is_some_and(|spec| spec.network_secret.as_ref().is_some_and(|s| !s.is_empty()))
        {
            return Err(invalid("network_secret"));
        }
        new.network_secret = stored.and_then(|s| s.network_secret.clone());
    }
    if let Some(mode) = new.secure_mode.as_mut() {
        match (mode.key_source.as_mut(), old_mode.filter(|_| same)) {
            (Some(KeySource::OwnKeys(keys)), Some(KeySource::OwnKeys(old))) => {
                let retain_private = keys.private_key.is_none();
                if retain_private {
                    keys.private_key = old.private_key.clone();
                    if keys.public_key.is_none() {
                        keys.public_key = old.public_key.clone();
                    }
                }
            }
            (Some(KeySource::Credential(join)), Some(KeySource::Credential(old)))
                if join.secret.is_none() =>
            {
                join.secret = old.secret.clone();
            }
            _ => {}
        }
    }
    if let Some(policy) = &mut new.acl {
        let old_policy = stored.filter(|_| same).and_then(|spec| spec.acl.as_ref());
        let mut old_secrets = std::collections::BTreeMap::new();
        if let Some(old) = old_policy {
            for entry in &old.declares {
                if old_secrets
                    .insert(entry.name.as_str(), entry.secret.as_ref())
                    .is_some()
                {
                    return Err(invalid("acl.declares.name"));
                }
            }
        }
        let mut names = std::collections::BTreeSet::new();
        for declaration in &mut policy.declares {
            if !names.insert(&declaration.name) {
                return Err(invalid("acl.declares.name"));
            }
            if declaration.secret.is_none() {
                declaration.secret = old_secrets
                    .get(declaration.name.as_str())
                    .copied()
                    .flatten()
                    .cloned();
            }
            if declaration.secret.as_deref().is_none_or(str::is_empty) {
                return Err(invalid("acl.declares.secret"));
            }
        }
    }
    let old_list = stored.and_then(|spec| spec.managed_credentials.as_ref());
    if let Some(list) = new.managed_credentials.as_mut() {
        if same {
            for entry in &mut list.values {
                if entry.credential_secret.is_none() {
                    entry.credential_secret = old_list
                        .and_then(|list| {
                            list.values
                                .iter()
                                .find(|old| old.credential_id == entry.credential_id)
                        })
                        .and_then(|old| old.credential_secret.clone());
                }
            }
        }
    } else if same {
        new.managed_credentials = old_list.cloned();
    } else if old_list.is_some_and(|list| !list.values.is_empty()) {
        return Err(invalid("managed_credentials"));
    }
    if extended && new.network_secret.as_deref().is_some_and(is_placeholder) {
        return Err(invalid("network_secret"));
    }
    if etd_contract::configuration_secrets(&new)
        .into_iter()
        .any(is_placeholder)
    {
        return Err(invalid("configuration key"));
    }
    if let Some(stored) = stored {
        merge_uri_userinfo(&mut new.peers, &stored.peers, "peers")?;
        merge_uri_userinfo(&mut new.listeners, &stored.listeners, "listeners")?;
        merge_uri_userinfo(
            &mut new.mapped_listeners,
            &stored.mapped_listeners,
            "mapped_listeners",
        )?;
    }
    etd_contract::clear_secret_hints(&mut new);
    Ok(new)
}

/// An unchanged redacted endpoint is a keep operation. Explicit userinfo or
/// any other URI change is a replacement; credentials never follow a changed
/// endpoint or move between lists. Ambiguous stored identities fail closed.
fn merge_uri_userinfo(
    incoming: &mut [String],
    stored: &[String],
    field: &str,
) -> Result<(), CoreError> {
    let mut by_redacted = std::collections::BTreeMap::<String, Option<&String>>::new();
    for old in stored {
        by_redacted
            .entry(etd_contract::without_uri_userinfo(old))
            .and_modify(|match_| {
                if match_.is_some_and(|first| first != old) {
                    *match_ = None;
                }
            })
            .or_insert(Some(old));
    }
    for uri in incoming {
        if uri.is_empty() || etd_contract::without_uri_userinfo(uri) != *uri {
            continue;
        }
        match by_redacted.get(uri.as_str()) {
            Some(Some(old)) => uri.clone_from(old),
            Some(None) => {
                return Err(CoreError::InvalidSpec(format!(
                    "{field}: multiple stored URIs match the redacted endpoint; explicitly replace the URI"
                )));
            }
            None => {}
        }
    }
    Ok(())
}

fn is_placeholder(value: &str) -> bool {
    matches!(value, "***" | "<redacted>" | "[redacted]")
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolver_files_must_be_absent_or_marked() {
        use etd_sysfx::{EffectIntent, EffectKind, EffectScope, ObjectKey, Persistence, Undo};
        // No tempfile dev-dependency here (frozen Cargo.toml): a unique
        // directory under the system temp dir, removed at the end.
        let root = std::env::temp_dir().join(format!(
            "etd-resolver-check-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        struct Dir(std::path::PathBuf);
        impl Dir {
            fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Dir(root);
        let intent = |name: &str| EffectIntent {
            scope: EffectScope::Product,
            kind: EffectKind::MacResolverFile,
            key: ObjectKey::Path {
                path: dir.path().join(name),
            },
            undo: Undo::ReplayUpstreamRecovery,
            persistence: Persistence::Persistent,
        };
        std::fs::write(
            dir.path().join("marked"),
            b"# Added by easytier
nameserver 100.100.100.101
",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("plain"),
            b"nameserver 192.0.2.53
",
        )
        .unwrap();
        std::fs::write(dir.path().join("empty"), b"").unwrap();
        std::fs::write(dir.path().join("partial"), b"# Added by").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        assert!(super::check_resolver_files(&[intent("missing"), intent("marked")]).is_ok());
        for refused in ["plain", "empty", "partial", "dir"] {
            let Err(super::PlanFailure::Prerequisite { feature, reason }) =
                super::check_resolver_files(&[intent("marked"), intent(refused)])
            else {
                panic!("{refused}");
            };
            assert_eq!(feature, "magic_dns");
            assert!(!reason.contains(refused));
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("marked"), dir.path().join("link")).unwrap();
            assert!(super::check_resolver_files(&[intent("link")]).is_err());
        }
        // Other records are not inspected.
        let other = EffectIntent {
            kind: EffectKind::MacUtun,
            ..intent("plain")
        };
        assert!(super::check_resolver_files(&[other]).is_ok());
    }

    #[test]
    fn dns_zones_need_systemd_resolved_in_the_query_path() {
        use super::resolved_in_query_path as resolved;
        assert!(resolved(
            "nameserver 127.0.0.53
options edns0
",
            ""
        ));
        assert!(resolved(
            "nameserver 127.0.0.54 # stub
",
            ""
        ));
        assert!(resolved(
            "nameserver 192.0.2.1
",
            "passwd: files
hosts: files resolve [!UNAVAIL=return] dns
"
        ));
        for (conf, nss) in [
            (
                "nameserver 192.0.2.1
",
                "hosts: files dns
",
            ),
            (
                "# nameserver 127.0.0.53
nameserver 192.0.2.1
",
                "",
            ),
            (
                "nameserver 127.0.0.530
",
                "hosts: files # resolve
",
            ),
            (
                "search 127.0.0.53
",
                "networks: resolve
",
            ),
            ("", ""),
        ] {
            assert!(!resolved(conf, nss), "{conf:?} {nss:?}");
        }
    }

    use super::*;

    #[test]
    fn only_the_service_host_keeps_service_only_rows() {
        use etd_contract::capability;
        let rows = vec![
            capability::CONFIG_IPV6_CIDR,
            capability::CONFIG_MANUAL_ROUTES,
            capability::CONFIG_SECURE_MODE,
            capability::CONFIG_CREDENTIAL,
            capability::CONFIG_MANAGED_CREDENTIALS,
        ];
        for mode in [
            HostMode::Service,
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            let kept = host_form_rows(mode, rows.clone());
            if mode == HostMode::Service {
                assert_eq!(kept, rows);
            } else {
                assert_eq!(kept, [capability::CONFIG_IPV6_CIDR]);
            }
        }
    }

    #[test]
    fn batch_b_rows_require_the_service_host_and_dns_a_resolver() {
        use etd_contract::{
            capability,
            v1::{AclPolicy, DnsSpec, PortalSpec},
        };
        let rows = vec![
            capability::CONFIG_ACL,
            capability::CONFIG_DNS,
            capability::CONFIG_VPN_PORTAL,
        ];
        let resolver = super::system_resolver_supports_dns();
        let specs = [
            (
                NetworkSpec {
                    no_tun: true,
                    acl: Some(AclPolicy::default()),
                    ..Default::default()
                },
                capability::CONFIG_ACL,
            ),
            (
                NetworkSpec {
                    no_tun: true,
                    dns: Some(DnsSpec::default()),
                    ..Default::default()
                },
                capability::CONFIG_DNS,
            ),
            (
                NetworkSpec {
                    no_tun: true,
                    vpn_portal: Some(PortalSpec::default()),
                    ..Default::default()
                },
                capability::CONFIG_VPN_PORTAL,
            ),
        ];
        for mode in [
            HostMode::Service,
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            let kept = host_form_rows(mode, rows.clone());
            let expected: Vec<&str> = if mode == HostMode::Service {
                rows.iter()
                    .copied()
                    .filter(|row| *row != capability::CONFIG_DNS || resolver)
                    .collect()
            } else {
                Vec::new()
            };
            assert_eq!(kept, expected, "{mode:?}");
            for (spec, row) in &specs {
                let result = check_prerequisites(mode, spec);
                let allowed =
                    mode == HostMode::Service && (*row != capability::CONFIG_DNS || resolver);
                match result {
                    Ok(()) => assert!(allowed, "{row} {mode:?}"),
                    Err(PlanFailure::Prerequisite { feature, .. }) => {
                        assert!(!allowed, "{row} {mode:?}");
                        assert_eq!(feature, *row);
                    }
                    Err(_) => panic!("unexpected failure for {row}"),
                }
            }
        }
    }

    #[test]
    fn key_rows_require_service_host_on_plan_and_replay() {
        use etd_contract::{
            capability,
            v1::{
                CredentialJoin, ManagedCredential, ManagedCredentials, OwnKeys, SecureMode,
                secure_mode::KeySource,
            },
        };
        // Inert placeholders: the prerequisite looks at presence only.
        let own = SecureMode {
            key_source: Some(KeySource::OwnKeys(OwnKeys::default())),
        };
        let credential = SecureMode {
            key_source: Some(KeySource::Credential(CredentialJoin::default())),
        };
        let managed = ManagedCredentials {
            values: vec![ManagedCredential::default()],
        };
        let cases = [
            (Some(own), None, capability::CONFIG_SECURE_MODE),
            (Some(credential), None, capability::CONFIG_SECURE_MODE),
            (None, Some(managed), capability::CONFIG_MANAGED_CREDENTIALS),
            (
                None,
                Some(ManagedCredentials::default()),
                capability::CONFIG_MANAGED_CREDENTIALS,
            ),
        ];
        for mode in [
            HostMode::Service,
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            for (secure_mode, managed_credentials, row) in cases.clone() {
                let spec = NetworkSpec {
                    no_tun: true,
                    secure_mode,
                    managed_credentials,
                    ..Default::default()
                };
                let result = check_prerequisites(mode, &spec);
                if mode == HostMode::Service {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(PlanFailure::Prerequisite { feature, .. }) if feature == row
                    ));
                }
            }
        }
    }

    #[test]
    fn manual_routes_require_service_host_on_plan_and_replay() {
        use etd_contract::{capability, v1::StringList};
        let mut spec = NetworkSpec {
            // Exercise the host-form prerequisite independently of the
            // machine's TUN device; the adapter separately requires a TUN.
            no_tun: true,
            ..Default::default()
        };
        for mode in [
            HostMode::Service,
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            for routes in [vec!["203.0.113.0/24".into()], vec![]] {
                spec.manual_routes = Some(StringList { values: routes });
                let result = check_prerequisites(mode, &spec);
                if mode == HostMode::Service {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(PlanFailure::Prerequisite { feature, .. })
                            if feature == capability::CONFIG_MANUAL_ROUTES
                    ));
                }
            }
            spec.manual_routes = None;
            assert!(check_prerequisites(mode, &spec).is_ok());
        }
    }

    #[test]
    fn acl_declarations_keep_by_identity_and_name_only() {
        use etd_contract::v1::{AclDeclaration, AclPolicy};
        let marker = uuid::Uuid::new_v4().to_string();
        let mut original = NetworkSpec {
            network_name: "room".into(),
            acl: Some(AclPolicy {
                declares: vec![AclDeclaration {
                    name: "group".into(),
                    secret: Some(marker.clone()),
                    secret_set: false,
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut edit = original.clone();
        etd_contract::redact_config_secrets(&mut edit);
        assert!(edit.acl.as_ref().unwrap().declares[0].secret.is_none());
        assert!(merge_secret(edit.clone(), Some(&original)).unwrap() == original);
        let mut renamed = edit.clone();
        renamed.acl.as_mut().unwrap().declares[0].name = "other".into();
        assert!(merge_secret(renamed, Some(&original)).is_err());
        let mut changed_source = edit.clone();
        changed_source.secure_mode = Some(etd_contract::v1::SecureMode {
            key_source: Some(etd_contract::v1::secure_mode::KeySource::Credential(
                Default::default(),
            )),
        });
        assert!(merge_secret(changed_source, Some(&original)).is_err());
        let mut cleared = edit.clone();
        cleared.acl.as_mut().unwrap().declares[0].secret = Some(String::new());
        assert!(merge_secret(cleared, Some(&original)).is_err());
        original.network_name = "other network".into();
        assert!(merge_secret(edit.clone(), Some(&original)).is_err());
        edit.acl.as_mut().unwrap().declares.clear();
        assert!(
            merge_secret(edit, Some(&original))
                .unwrap()
                .acl
                .unwrap()
                .declares
                .is_empty()
        );
    }

    #[test]
    fn uri_userinfo_keeps_only_an_unambiguous_unchanged_endpoint() {
        let a = format!("https://{}@example.invalid/path", uuid::Uuid::new_v4());
        let b = format!("https://{}@example.invalid/path", uuid::Uuid::new_v4());
        let clean = "https://example.invalid/path".to_owned();
        let mut incoming = vec![clean.clone()];
        assert!(merge_uri_userinfo(&mut incoming, &[a.clone(), b.clone()], "peers").is_err());
        assert_eq!(incoming, [clean]);
        let mut explicit = vec![b.clone()];
        merge_uri_userinfo(&mut explicit, &[a], "peers").unwrap();
        assert!(explicit == [b]);
    }

    #[test]
    fn key_bearing_plan_errors_never_keep_opaque_diagnostics() {
        use base64::{
            Engine as _,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        use etd_contract::v1::{
            CredentialJoin, ManagedCredential, ManagedCredentials, OwnKeys, SecureMode,
            secure_mode::KeySource,
        };
        let raw = std::array::from_fn(|i| (i + 19) as u8);
        let key = STANDARD.encode(raw);
        let public = URL_SAFE_NO_PAD.encode(
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(raw)).to_bytes(),
        );
        let inputs = [
            NetworkSpec {
                secure_mode: Some(SecureMode {
                    key_source: Some(KeySource::OwnKeys(OwnKeys {
                        private_key: Some(key.clone()),
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            },
            NetworkSpec {
                secure_mode: Some(SecureMode {
                    key_source: Some(KeySource::Credential(CredentialJoin {
                        secret: Some(key.clone()),
                        secret_set: false,
                    })),
                }),
                ..Default::default()
            },
            NetworkSpec {
                managed_credentials: Some(ManagedCredentials {
                    values: vec![ManagedCredential {
                        credential_secret: Some(key.clone()),
                        ..Default::default()
                    }],
                }),
                ..Default::default()
            },
        ];
        // An opaque representation intentionally unlike the remembered key.
        let opaque = format!(
            "{public}\n{}",
            key.chars()
                .map(|c| format!("\\u{:04x}", u32::from(c)))
                .collect::<String>()
        );
        for spec in inputs {
            let failure = core_plan_error(CoreError::InvalidSpec(opaque.clone()), &spec);
            let detail = failure.detail(&InstanceId("instance".into()));
            assert_eq!(detail.code(), ErrorCode::InvalidSpec);
            assert!(!detail.message.contains(&opaque));
            let failure = core_plan_error(
                CoreError::FeatureRejected {
                    feature: opaque.clone(),
                    reason: opaque.clone(),
                },
                &spec,
            );
            let detail = failure.detail(&InstanceId("instance".into()));
            assert_eq!(detail.features, ["kernel.configuration"]);
            assert!(!detail.message.contains(&opaque));
        }
        // A key-bearing ACL keeps the named shape refusal of its own row, and
        // nothing that merely looks like one.
        let acl = NetworkSpec {
            acl: Some(etd_contract::v1::AclPolicy {
                declares: vec![etd_contract::v1::AclDeclaration {
                    name: "g".into(),
                    secret: Some(key.clone()),
                    secret_set: false,
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        for (feature, kept) in [
            ("config.acl.source_ports", true),
            ("config.acl.chain_default", true),
            ("config.acl.inbound_icmp", true),
            ("config.acl", true),
            ("config.acl.source_portz", false),
            ("config.acl.Source", false),
            ("config.acl.", false),
            ("config.dns.zones", false),
            ("config.aclx.source_ports", false),
        ] {
            let failure = core_plan_error(
                CoreError::FeatureRejected {
                    feature: feature.into(),
                    reason: "inert".into(),
                },
                &acl,
            );
            let detail = failure.detail(&InstanceId("instance".into()));
            let expected = if kept {
                feature
            } else {
                "kernel.configuration"
            };
            assert_eq!(detail.features, [expected], "{feature}");
            let failure = core_plan_error(
                CoreError::UnmodelledEffects {
                    features: vec![feature.into()],
                },
                &acl,
            );
            let detail = failure.detail(&InstanceId("instance".into()));
            assert_eq!(detail.features, [expected], "{feature}");
        }
    }

    #[test]
    fn key_bearing_dns_refusals_preserve_only_fixed_reasons_and_existing_positions() {
        use etd_contract::v1::{DnsSpec, DnsZone};
        let mut spec = NetworkSpec {
            vpn_portal: Some(Default::default()),
            dns: Some(DnsSpec {
                domain: Some("example.test".into()),
                zones: vec![DnsZone {
                    records: vec![Default::default()],
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        let detail = |spec: &NetworkSpec, message: &str| {
            core_plan_error(CoreError::InvalidSpec(message.into()), spec)
                .detail(&InstanceId("test".into()))
        };
        for message in [
            "dns.domain: not usable as a macOS resolver file name",
            "dns.zones[0].origin: not usable as a macOS resolver file name",
            "dns: Magic DNS must be on",
            "dns: invalid NRPT domain",
            "dns.zones[0].origin: duplicate zone origin",
            "dns.zones[0].ttl_seconds exceeds 2147483647",
            "dns.zones[0].records[0].value: expected one IPv6 address",
            "dns.zones[0].records[0].type must be A, AAAA or CNAME",
            "dns.zones[0].records[0].ttl_seconds: records with the same owner and type must have the same TTL",
        ] {
            let kept = detail(&spec, message);
            assert_eq!(kept.code(), ErrorCode::InvalidSpec);
            assert_eq!(kept.message, format!("invalid network spec: {message}"));
        }
        let withheld = detail(&spec, "unrecognized diagnostic").message;
        for message in [
            "dns.domain: not usable as a macOS resolver file name: example.test",
            "dns: invalid NRPT domain: example.test",
            "dns.zones[1].origin: not usable as a macOS resolver file name",
            "dns.zones[0].records[1].value: duplicate record",
            "dns.zones[+0].origin: invalid zone origin",
            "dns.zones[00].origin: invalid zone origin",
            "dns.zones[0].records[0].owner: duplicate record",
            "dns.zones[0].records[0].value: example.test",
        ] {
            assert_eq!(detail(&spec, message).message, withheld);
        }
        spec.dns = None;
        assert_eq!(detail(&spec, "dns: Magic DNS must be on").message, withheld);
    }

    #[test]
    fn nat_row_errors_survive_a_key_bearing_spec_without_values() {
        use etd_contract::v1::{AclChain, AclPolicy, PortalSpec};
        let spec = NetworkSpec {
            network_secret: Some("network-secret".into()),
            // A portal makes the spec key-bearing.
            vpn_portal: Some(PortalSpec::default()),
            mapped_listeners: vec!["tcp://secret-host.example:5001".into()],
            tcp_whitelist: vec!["70000".into()],
            udp_whitelist: vec!["9-8".into()],
            acl: Some(AclPolicy {
                chains: vec![AclChain::default(), AclChain::default()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let detail = |spec: &NetworkSpec, message: &str| {
            core_plan_error(CoreError::InvalidSpec(message.into()), spec)
                .detail(&InstanceId("instance".into()))
                .message
        };
        for kept in [
            "mapped_listeners: invalid URL",
            "mapped_listeners: requires a supported listener protocol and an advertised host and port",
            "tcp_whitelist: invalid port",
            "tcp_whitelist: reversed range",
            "udp_whitelist: invalid port",
            "udp_whitelist: reversed range",
            "acl.chains[1] is an enabled inbound chain. A port whitelist already creates an inbound chain.",
        ] {
            let message = detail(&spec, kept);
            assert_eq!(message.matches(kept).count(), 1, "{kept}");
            assert!(!message.contains("network-secret") && !message.contains("secret-host"));
        }
        for withheld in [
            "mapped_listeners: invalid URL tcp://secret-host.example:5001",
            "tcp_whitelist: invalid port 70000",
            "acl.chains[2] is an enabled inbound chain. A port whitelist already creates an inbound chain.",
            "acl.chains[01] is an enabled inbound chain. A port whitelist already creates an inbound chain.",
        ] {
            let message = detail(&spec, withheld);
            assert!(!message.contains("mapped_listeners") && !message.contains("whitelist"));
            assert!(!message.contains("secret-host") && !message.contains("70000"));
        }
        // A text is kept only when the spec uses that field.
        let unused = NetworkSpec {
            mapped_listeners: vec![],
            tcp_whitelist: vec![],
            udp_whitelist: vec![],
            ..spec
        };
        for text in [
            "mapped_listeners: invalid URL",
            "tcp_whitelist: invalid port",
            "acl.chains[1] is an enabled inbound chain. A port whitelist already creates an inbound chain.",
        ] {
            assert!(!detail(&unused, text).contains(text), "{text}");
        }
    }

    #[test]
    fn portal_device_errors_survive_a_key_bearing_spec_without_the_address() {
        use etd_contract::v1::{PortalDevice, PortalSpec};
        let address = "203.0.113.77/24";
        let spec = NetworkSpec {
            vpn_portal: Some(PortalSpec {
                devices: vec![
                    PortalDevice {
                        name: "a".into(),
                        virtual_ipv4_cidr: "192.0.2.45/28".into(),
                        groups: vec![],
                    },
                    PortalDevice {
                        name: "b".into(),
                        virtual_ipv4_cidr: address.into(),
                        groups: vec![],
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        let detail = |message: String| {
            core_plan_error(CoreError::InvalidSpec(message), &spec)
                .detail(&InstanceId("instance".into()))
        };
        let kept = detail(format!("vpn_portal.devices[1].{PORTAL_DEVICE_OUTSIDE}"));
        assert_eq!(kept.code(), ErrorCode::InvalidSpec);
        assert!(
            kept.message
                .contains("vpn_portal.devices[1].virtual_ipv4_cidr")
        );
        assert!(!kept.message.contains("203.0.113.77"));
        assert!(
            detail(PORTAL_NETWORK_MISSING.into())
                .message
                .contains(PORTAL_NETWORK_MISSING)
        );
        // Every fixed portal text reaches the client, with checked indices.
        let mut spec = spec;
        spec.vpn_portal.as_mut().unwrap().devices[1].groups = vec!["secret-group".into()];
        spec.network_secret = Some("network-secret".into());
        let detail = |message: String| {
            core_plan_error(CoreError::InvalidSpec(message), &spec)
                .detail(&InstanceId("instance".into()))
        };
        let kept = [
            "vpn_portal requires a nonempty network secret".to_owned(),
            "vpn_portal.devices supports at most 64 devices".to_owned(),
            "vpn_portal.listen_socket requires a UDP socket address with a nonzero port".to_owned(),
            "vpn_portal.devices[1].name must be 1–63 ASCII letters, digits or hyphens, starting and ending with a letter or digit".to_owned(),
            "vpn_portal.devices[0].name duplicates another device".to_owned(),
            "vpn_portal.devices[0].name must contain 1–64 ASCII letters, digits, dots, underscores or hyphens".to_owned(),
            "vpn_portal.devices[1].virtual_ipv4_cidr requires IPv4 address/prefix".to_owned(),
            "vpn_portal.devices[1].virtual_ipv4_cidr requires a unique unicast device address".to_owned(),
            "vpn_portal.devices[1].groups[0] must name a group declared in acl.declares".to_owned(),
            "vpn_portal.devices[1].groups[0] requires a distinct nonempty group name".to_owned(),
        ];
        for message in kept {
            let detail = detail(message.clone());
            assert_eq!(detail.code(), ErrorCode::InvalidSpec);
            assert_eq!(detail.message.matches(&message).count(), 1, "{message}");
            assert!(!detail.message.contains("secret-group"));
            assert!(!detail.message.contains("network-secret"));
        }
        for other in [
            "vpn_portal.devices[0].groups[0] must name a group declared in acl.declares".to_owned(),
            "vpn_portal.devices[1].groups[1] must name a group declared in acl.declares".to_owned(),
            "vpn_portal.devices[1].groups[0] must name a group declared in acl.declares: secret-group".to_owned(),
            "vpn_portal requires a nonempty network secret network-secret".to_owned(),
            format!("vpn_portal.devices[2].{PORTAL_DEVICE_OUTSIDE}"),
            format!("vpn_portal.devices[+1].{PORTAL_DEVICE_OUTSIDE}"),
            format!("vpn_portal.devices[1].{PORTAL_DEVICE_OUTSIDE} {address}"),
            format!("vpn_portal.devices[1].virtual_ipv4_cidr {address} is outside"),
        ] {
            let withheld = detail(other);
            assert!(!withheld.message.contains("vpn_portal"));
            assert!(!withheld.message.contains("203.0.113.77"));
            assert!(!withheld.message.contains("secret-group"));
        }
    }

    #[test]
    fn retaining_keys_requires_the_same_identity_and_source() {
        use etd_contract::v1::{OwnKeys, SecureMode, secure_mode::KeySource};
        let make = |private_key, public_key| {
            Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys {
                    private_key,
                    public_key,
                    ..Default::default()
                })),
            })
        };
        let old = NetworkSpec {
            network_name: "example".into(),
            secure_mode: make(
                Some(uuid::Uuid::new_v4().to_string()),
                Some(uuid::Uuid::new_v4().to_string()),
            ),
            ..Default::default()
        };
        let incoming = NetworkSpec {
            secure_mode: make(None, None),
            ..old.clone()
        };
        assert_eq!(
            merge_secret(incoming.clone(), Some(&old))
                .unwrap()
                .secure_mode,
            old.secure_mode
        );
        let changed = NetworkSpec {
            network_name: "other".into(),
            ..incoming.clone()
        };
        assert_eq!(
            merge_secret(changed, Some(&old)).unwrap().secure_mode,
            make(None, None)
        );
        let replaced = NetworkSpec {
            secure_mode: make(Some(uuid::Uuid::new_v4().to_string()), None),
            ..incoming
        };
        let merged = merge_secret(replaced, Some(&old)).unwrap();
        let Some(KeySource::OwnKeys(keys)) = merged.secure_mode.unwrap().key_source else {
            panic!("wrong source")
        };
        assert!(keys.public_key.is_none());
    }

    #[test]
    fn a_selected_kernel_missing_from_the_store_asks_for_another() {
        let failure = PlanFailure::Store(StoreError::NotFound(CoreSelector {
            version: Some("2.6.0".into()),
        }));
        assert_eq!(
            failure.message(),
            "selected kernel 2.6.0 is not in this host's trusted kernel store; select another kernel"
        );
        let detail = failure.detail(&InstanceId("instance".into()));
        assert_eq!(detail.code(), ErrorCode::CoreUnavailable);
        // Without a selection the store's own error stays.
        let failure = PlanFailure::Store(StoreError::NotFound(CoreSelector { version: None }));
        assert!(failure.message().starts_with("no kernel matching"));
    }
}
