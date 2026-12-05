//! Channel bridge between the gpui main thread and the background tokio
//! runtime; no task is shared between executors. Owned by A1.
//!
//! [`AppRuntime::start`] runs a tokio runtime on its own threads. The UI
//! sends [`UserCommand`]s and receives the latest [`StateStore`]; both ends
//! are `async-channel`s, so they work on any executor. Exit goes through the
//! [`crate::ExitGate`], which drives the runtime's [`ExitSteps`].
//!
//! All state lives in one actor that never waits on the host: every host
//! call runs in its own task and reports back as a message.
//!
//! Mutations are sent one at a time, each expecting the revision the store
//! shows when it is sent. A revision conflict is reported, never resolved by
//! resending with a newer revision. A request whose reply is lost is looked
//! up by its id and only ever resent unchanged, so it takes effect at most
//! once.
use crate::simple::public_nodes::{
    PublicNode, PublicNodesError, fetch_public_nodes, public_nodes_available,
};
use crate::{
    AppServices, ConfigRejection, ExitSteps, Failure, HostLink, HostTarget, LaunchError,
    LaunchFailure, LocalFailure, Operation, OperationKind, OperationStatus, Profile, Secret,
    SecretInput, StateStore, SyncState, WatchedInstance, new_instance_id,
    pro::{
        diagnostics::{DiagnosticGuard, DiagnosticKind, DiagnosticWatch},
        portal::{
            PortalClaimDelivery, PortalClaimGuard, PortalClaimResult, PortalRotationGuard,
            delivery_error,
        },
        reclaim::ReclaimGuard,
        telemetry::{LoadState, LogTarget},
        vm::{AdminGuard, PurgeConfirmation},
    },
    reducer::{self, Reduced},
    scrub_secret,
    simple::{
        SimpleView,
        room::{RetireSimpleRoom, can_reuse_room},
        vm::{
            SimpleJoinFailure, StopOtherNetworks, can_control, host_switch_blocked, is_ready,
            privileged_host,
        },
    },
};
use etd_client::{CallError, ConnectionState, HostClient, new_request_id};
use etd_contract::v1::{
    AllowEntry, GetAllowListResponse, LeaseRelease, ListCoresResponse, query_response,
};
use etd_contract::{
    CandidateDecision, Desired, ErrorCode, Event, HostMode, HostPhase, HostSnapshot, InstanceId,
    LogLine, NetworkSpec, QueryKind, QueryResponse, Receipt, RequestId,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, watch},
    task::{AbortHandle, JoinHandle as TaskHandle},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

mod diagnostics;
mod extended_secrets;
mod professional;
mod public_nodes;
mod request;
mod runtime;
mod tasks;
mod timeline;
mod toml_transfer;

pub use extended_secrets::{AclSecretInput, ExtendedSecretInputs};
use request::{Body, Intent, Job, Outcome, Request, Submission, execute, limited, lookup_receipt};
use tasks::{QueryScope, follow_connection, follow_events, poll_queries, spawn_cancellable};

/// A spec that cannot carry a secret: construction removes it. A secret
/// only travels as [`SecretInput`].
#[derive(Debug, Clone, PartialEq)]
pub struct SecretFreeSpec(Box<NetworkSpec>, Vec<String>, Vec<String>);

impl SecretFreeSpec {
    pub fn new(mut spec: NetworkSpec) -> Self {
        scrub_secret(&mut spec);
        spec.network_secret_set = false;
        etd_contract::clear_secret_hints(&mut spec);
        if let Some(portal) = &mut spec.vpn_portal {
            portal.key_generation = 0;
        }
        Self(Box::new(spec), Vec::new(), Vec::new())
    }

    pub fn get(&self) -> &NetworkSpec {
        &self.0
    }

    /// Request explicit removal of stored userinfo for one unchanged peer.
    /// The clean spec and local profile never contain the wire marker.
    /// False means the endpoint is invalid, absent or ambiguous.
    pub fn request_peer_credential_clear(&mut self, peer: &str) -> bool {
        if self
            .0
            .peers
            .iter()
            .filter(|uri| uri.as_str() == peer)
            .count()
            != 1
            || clearable_peer(peer).is_none()
        {
            return false;
        }
        if !self.2.iter().any(|uri| uri == peer) {
            self.2.push(peer.to_owned());
        }
        true
    }

    pub(crate) fn understands_config_rows(&self, current: &NetworkSpec) -> bool {
        etd_contract::configured_capabilities(current)
            .into_iter()
            .chain(etd_contract::configured_capabilities(self.get()))
            .all(|cap| self.1.iter().any(|understood| understood == cap))
    }

    pub(crate) fn has_peer_credential_clears(&self) -> bool {
        !self.2.is_empty()
    }

    fn clears_match_host(&self, host: Option<&NetworkSpec>) -> bool {
        self.2.iter().all(|peer| {
            host.is_some_and(|spec| spec.peers.iter().filter(|uri| *uri == peer).count() == 1)
        })
    }

    /// Record only contract capabilities represented by the editor. The actor
    /// rechecks the actual selected core and host before dispatch.
    pub fn declare_understood_capabilities(&mut self, caps: &[&str]) -> bool {
        if !caps
            .iter()
            .all(|cap| crate::pro::fields::understands_config_capability(cap))
        {
            return false;
        }
        self.1 = caps.iter().map(|cap| (*cap).to_owned()).collect();
        self.1.sort_unstable();
        self.1.dedup();
        true
    }

    /// Used by simple-mode construction after preserving the full
    /// configuration from the snapshot. The professional editor declares
    /// the capabilities it actually understands explicitly.
    pub(crate) fn from_preserved_spec(spec: NetworkSpec) -> Self {
        let understood = etd_contract::configured_capabilities(&spec)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut result = Self::new(spec);
        result.1 = understood;
        result
    }
}

// The host's exact-redacted-match rule distinguishes a normal clean URI
// (Keep) from explicit empty userinfo (Clear). Never add a marker to an
// ambiguous or already credential-bearing URI.
fn clearable_peer(peer: &str) -> Option<(&str, &str)> {
    if etd_contract::without_uri_userinfo(peer) != peer
        || peer
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        || url::Url::parse(peer).ok()?.host_str().is_none()
    {
        return None;
    }
    let (scheme, rest) = peer.split_once("://")?;
    if rest.starts_with(['/', '\\']) {
        return None;
    }
    Some((scheme, rest))
}

/// Create or replace an instance configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplyDraft {
    /// [`new_instance_id`] for a new configuration.
    pub instance_id: InstanceId,
    pub spec: SecretFreeSpec,
    /// The user's choice; asked on every create and edit.
    pub secret: SecretInput,
    /// Separate write-only configuration inputs. Never persisted.
    pub extended_secrets: ExtendedSecretInputs,
    /// `Unspecified` keeps the current desired state.
    pub desired: Desired,
}

impl ApplyDraft {
    /// A new, stopped instance.
    pub fn create(spec: NetworkSpec, secret: SecretInput) -> Self {
        Self {
            instance_id: new_instance_id(),
            spec: SecretFreeSpec::new(spec),
            secret,
            extended_secrets: ExtendedSecretInputs::default(),
            desired: Desired::Unspecified,
        }
    }
}

// A clear marker describes a row the editor understands, not a claim that
// the current kernel still implements it. Only rows retained in the new spec
// require the current Welcome and exact selected-core proof.
fn config_rejection(
    store: &StateStore,
    draft: &ApplyDraft,
    current: Option<&NetworkSpec>,
    only_batch_b: bool,
) -> Option<ConfigRejection> {
    use crate::pro::fields::{
        BATCH_B_CONFIG_CAPABILITIES, available_config_capabilities, supports_config_version,
        understands_config_capability,
    };
    let applies = |cap: &str| !only_batch_b || BATCH_B_CONFIG_CAPABILITIES.contains(&cap);
    let understood = |cap: &str| {
        understands_config_capability(cap)
            && draft.spec.1.iter().any(|name| name == cap)
            && supports_config_version(store, cap)
    };
    let active = etd_contract::configured_capabilities(draft.spec.get());
    for cap in current
        .map(etd_contract::configured_capabilities)
        .unwrap_or_default()
        .into_iter()
        .chain(active.iter().copied())
        .chain(draft.spec.1.iter().map(String::as_str))
        .filter(|cap| applies(cap))
    {
        if !understood(cap) {
            return Some(ConfigRejection::UnsupportedRow(cap.into()));
        }
    }
    let available = available_config_capabilities(store);
    for cap in active.into_iter().filter(|cap| applies(cap)) {
        if !store.has_capability(cap)
            || (cap == etd_contract::capability::CONFIG_VPN_PORTAL
                && !store
                    .negotiated
                    .as_ref()
                    .is_some_and(|welcome| privileged_host(welcome.host_mode)))
        {
            return Some(ConfigRejection::UnsupportedRow(cap.into()));
        }
        if !matches!(store.cores, LoadState::Loaded(_)) {
            return Some(ConfigRejection::CatalogUnavailable);
        }
        if !available.contains(&cap) {
            return Some(ConfigRejection::UnsupportedRow(cap.into()));
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq)]
pub enum UserCommand {
    /// Connect to whatever host is installed or running; starts nothing.
    AutoConnect,
    /// Find or start a host of this form and connect to it.
    Connect(HostMode),
    /// Join a simple room on an explicitly selected privileged host. The
    /// actor waits for that host's current snapshot before constructing Apply.
    ConnectSimple {
        host: HostMode,
        instance: InstanceId,
        view: SimpleView,
        password: Option<Secret>,
    },
    /// App-start reconnect of a verified, existing stopped room. Unlike
    /// ConnectSimple, this never builds an Apply or creates a room.
    StartRememberedRoom {
        host: HostMode,
        instance: InstanceId,
    },
    /// Take a new snapshot.
    Refresh,
    /// Also saves the configuration, without its secret, to the profiles.
    Apply(Box<ApplyDraft>),
    SetDesired {
        instance: InstanceId,
        desired: Desired,
    },
    /// Stop only the other rooms explicitly named on the same host connection.
    StopOtherNetworks(StopOtherNetworks),
    /// Retire a previously selected, simple-created stopped room only after
    /// the replacement room's Apply was accepted on this host connection.
    RetireSimpleRoom(RetireSimpleRoom),
    /// "Retry confirm" of an instance shown as cut, unconfirmed.
    RetryConfirmStop(InstanceId),
    Remove {
        instance: InstanceId,
        /// Delete the saved profile once the host accepted the removal.
        forget_profile: bool,
    },
    RetryStart(InstanceId),
    RetryReclaim(InstanceId),
    ResolveCandidates {
        guard: ReclaimGuard,
        decisions: Vec<CandidateDecision>,
    },
    /// Resend an unconfirmed operation unchanged.
    RetryOperation(RequestId),
    /// Drop an operation that is not in progress from the list.
    DismissOperation(RequestId),
    /// Poll the management pages of one instance (`None`: stop).
    Watch(Option<InstanceId>),
    /// Watch only the selected Batch C diagnostic kinds on one instance.
    WatchDiagnostics(Option<DiagnosticWatch>),
    RetryDiagnostics(Box<DiagnosticGuard>, DiagnosticKind),
    /// Read-only classification of this exact draft.
    PreviewRuntime(Box<ApplyDraft>),
    /// Confirm the most recent live preview once; never falls back to Apply.
    ConfirmRuntime {
        preview: u64,
        draft: Box<ApplyDraft>,
    },
    /// Raw input is write-only; the buffer clears its own bytes on drop.
    PreviewTomlImport {
        instance: InstanceId,
        text: crate::pro::toml_transfer::TomlInput,
    },
    /// Correlate a UI read with its own dialog even if the latest-state
    /// channel coalesces intermediate Loading publications. The tag is local
    /// metadata, not a mutation request id and never travels to the host.
    PreviewTomlImportTagged {
        instance: InstanceId,
        text: crate::pro::toml_transfer::TomlInput,
        tag: RequestId,
    },
    ConfirmTomlImport(u64),
    CancelTomlImport,
    ExportToml(InstanceId),
    /// The export equivalent of a local, dialog-tagged import read.
    ExportTomlTagged {
        instance: InstanceId,
        tag: RequestId,
    },
    CancelTomlExport,
    WatchKernelTimeline(Option<InstanceId>),
    RetryKernelTimeline,
    CancelRuntimePreview,
    /// Poll nodes only at three-second intervals while either simple window
    /// is visible. None cancels the poll immediately.
    WatchMembers(Option<InstanceId>),
    /// Follow one redacted log stream. None immediately cancels it.
    WatchLogs(Option<LogTarget>),
    /// Read available bundled cores; permitted for viewers.
    LoadCores,
    /// Read the system service's current allow list and revision.
    LoadAllowList,
    /// Open or explicitly refresh the public server picker.
    LoadPublicNodes,
    /// Close the picker and cancel any in-progress directory request.
    ClosePublicNodes,
    /// Select a version from the trusted host store for future generations.
    SelectCore {
        version: String,
        guard: AdminGuard,
    },
    /// Replace the loaded allow list at its confirmed revision.
    SetAllowList {
        entries: Vec<AllowEntry>,
        guard: AdminGuard,
    },
    /// Requires the UI's explicit second confirmation.
    PurgeAllData {
        confirmation: PurgeConfirmation,
    },
    ClaimPortalClient {
        guard: PortalClaimGuard,
        delivery: PortalClaimDelivery,
    },
    RegeneratePortalServerKey {
        guard: PortalRotationGuard,
    },
    /// Exit intent: stop this simple instance on the service host only,
    /// after any already-queued Apply. Session lease release is separate.
    DisconnectSimpleOnExit(InstanceId),
    SaveProfile {
        instance_id: InstanceId,
        spec: SecretFreeSpec,
    },
    DeleteProfile(InstanceId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeConfig {
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// Safety limit for one host call, above the client's own limits.
    pub call_timeout: Duration,
    /// Receipt lookups before a lost reply is reported as unconfirmed.
    pub recovery_attempts: u32,
    pub query_interval: Duration,
    /// Reconnect attempt from which a vanished user host is started again.
    pub relaunch_after: u32,
    /// At exit: wait for pending requests and profile writes.
    pub drain_timeout: Duration,
    /// At exit: wait for the lease to be handed back.
    pub release_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            retry_min: Duration::from_millis(200),
            retry_max: Duration::from_secs(5),
            call_timeout: Duration::from_secs(60),
            recovery_attempts: 5,
            query_interval: Duration::from_secs(1),
            relaunch_after: 2,
            drain_timeout: Duration::from_secs(1),
            release_timeout: Duration::from_millis(1200),
            shutdown_timeout: Duration::from_secs(1),
        }
    }
}

/// The UI's ends of the bridge.
#[derive(Debug, Clone)]
pub struct AppBridge {
    pub commands: async_channel::Sender<UserCommand>,
    /// Holds at most one value: the latest state. A slow reader skips
    /// intermediate ones.
    pub states: async_channel::Receiver<StateStore>,
}

enum Control {
    Settle {
        release: LeaseRelease,
        reply: async_channel::Sender<Result<(), String>>,
    },
    StopSubscriptions {
        reply: async_channel::Sender<Result<(), String>>,
    },
}

/// Owns the background runtime. Dropping it stops the runtime without
/// waiting; a clean exit goes through the [`crate::ExitGate`].
pub struct AppRuntime {
    control: mpsc::UnboundedSender<Control>,
    stop: CancellationToken,
    /// Closes when the runtime thread has finished.
    done: async_channel::Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl AppRuntime {
    pub fn start(services: AppServices, config: BridgeConfig) -> io::Result<(AppBridge, Self)> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("etd-tokio-worker")
            .enable_all()
            .build()?;
        let (command_tx, command_rx) = async_channel::unbounded();
        let (state_tx, state_rx) = async_channel::bounded(1);
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = async_channel::bounded::<()>(1);
        let stop = CancellationToken::new();
        let root = stop.clone();
        let thread = thread::Builder::new()
            .name("etd-tokio".into())
            .spawn(move || {
                runtime.block_on(async {
                    let (actor, inbox) = Actor::new(services, config, state_tx, root);
                    actor.run(inbox, command_rx, control_rx).await;
                });
                // Bounded, so that a stuck connection cannot hang the exit.
                runtime.shutdown_timeout(config.shutdown_timeout);
                drop(done_tx);
            })?;
        Ok((
            AppBridge {
                commands: command_tx,
                states: state_rx,
            },
            Self {
                control: control_tx,
                stop,
                done: done_rx,
                thread: Some(thread),
            },
        ))
    }

    async fn ask(
        &self,
        control: impl FnOnce(async_channel::Sender<Result<(), String>>) -> Control,
    ) -> Result<(), String> {
        let gone = || "the background runtime is gone".to_owned();
        let (reply, answer) = async_channel::bounded(1);
        self.control.send(control(reply)).map_err(|_| gone())?;
        answer.recv().await.map_err(|_| gone())?
    }
}

impl ExitSteps for AppRuntime {
    async fn settle_instances(&mut self, release: LeaseRelease) -> Result<(), String> {
        self.ask(|reply| Control::Settle { release, reply }).await
    }

    async fn stop_subscriptions(&mut self) -> Result<(), String> {
        self.ask(|reply| Control::StopSubscriptions { reply }).await
    }

    async fn stop_runtime(&mut self) -> Result<(), String> {
        self.stop.cancel();
        // Never carries a value: it closes as the thread's last act, so the
        // join below does not block the caller.
        let _ = self.done.recv().await;
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| "the background runtime panicked".to_owned()),
            None => Ok(()),
        }
    }
}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

// ---------------------------------------------------------------- actor

enum Msg {
    Probed {
        launch: u64,
        result: Result<Option<HostTarget>, LaunchError>,
    },
    Launched {
        launch: u64,
        mode: HostMode,
        result: Result<HostTarget, LaunchError>,
    },
    Relaunched {
        session: u64,
        result: Result<HostTarget, LaunchError>,
    },
    Connection {
        session: u64,
        state: ConnectionState,
        observed: watch::Receiver<ConnectionState>,
    },
    Unverified {
        session: u64,
        reason: String,
    },
    /// The host refused this account at the handshake.
    NotAuthorized {
        session: u64,
    },
    Snapshot {
        session: u64,
        snapshot: Box<HostSnapshot>,
    },
    Event {
        session: u64,
        event: Box<Event>,
    },
    /// The event stream ended without asking for a new snapshot.
    StreamEnded {
        session: u64,
    },
    Finished {
        session: u64,
        id: RequestId,
        submission: Box<Submission>,
        outcome: Outcome,
    },
    LookedUp {
        session: u64,
        id: RequestId,
        receipt: Receipt,
    },
    Queried {
        watch: u64,
        kind: QueryKind,
        result: Result<QueryResponse, Failure>,
    },
    TomlImported {
        id: u64,
        result: Result<etd_contract::v1::ImportTomlResponse, Failure>,
    },
    TomlExported {
        id: u64,
        result: Result<etd_contract::v1::ExportTomlResponse, Failure>,
    },
    TimelineItem {
        watch: u64,
        item: etd_contract::v1::KernelTimelineItem,
    },
    TimelineEnded {
        watch: u64,
        result: Option<Failure>,
    },
    RuntimeValidated {
        preview: u64,
        result: Result<etd_contract::v1::ValidateApplyResponse, Failure>,
    },
    RuntimeStatus {
        watch: u64,
        id: RequestId,
        result: Result<etd_contract::v1::ChangeStatusResponse, Failure>,
    },
    DiagnosticEnded {
        watch: u64,
    },
    DiagnosticQueried {
        watch: u64,
        kind: DiagnosticKind,
        result: Result<QueryResponse, Failure>,
    },
    Log {
        watch: u64,
        result: Result<LogLine, Failure>,
    },
    Cores {
        load: u64,
        result: Result<ListCoresResponse, Failure>,
    },
    AllowList {
        load: u64,
        result: Result<GetAllowListResponse, Failure>,
    },
    PublicNodes {
        load: u64,
        result: Result<Vec<PublicNode>, PublicNodesError>,
    },
    Saved {
        error: Option<String>,
    },
}

struct Session {
    id: u64,
    target: HostTarget,
    client: Arc<dyn HostClient>,
    cancel: CancellationToken,
    resync: watch::Sender<u64>,
    /// Receiver at the exact handshake version already applied by the actor.
    observed_connection: Option<watch::Receiver<ConnectionState>>,
}

// A join is never persisted or published. Secret's Debug is redacted; this
// internal value has no Debug at all and is dropped on failure/cancellation.
struct SimpleJoin {
    host: HostMode,
    instance: InstanceId,
    view: SimpleView,
    password: Option<Secret>,
}

/// Saves profiles one at a time, always the newest list.
struct ProfileWriter {
    queue: watch::Sender<(u64, Arc<Vec<Profile>>)>,
    saved: watch::Receiver<u64>,
    version: u64,
}

struct Actor {
    services: AppServices,
    config: BridgeConfig,
    store: StateStore,
    dirty: bool,
    states: async_channel::Sender<StateStore>,
    inbox: mpsc::Sender<Msg>,
    root: CancellationToken,
    /// Parent of everything that reads from the host continuously.
    subscriptions: CancellationToken,
    subscription_tasks: Vec<TaskHandle<()>>,
    next_id: u64,
    session: Option<Session>,
    /// The launch or probe in progress.
    launch: Option<(u64, AbortHandle)>,
    relaunching: bool,
    queue: VecDeque<Job>,
    in_flight: Option<(RequestId, AbortHandle)>,
    busy: watch::Sender<bool>,
    /// Requests that may still be resent unchanged.
    retained: BTreeMap<RequestId, Submission>,
    /// The stop to resend for "retry confirm".
    stop_retry: BTreeMap<InstanceId, RequestId>,
    forget_on_accept: BTreeMap<RequestId, InstanceId>,
    watch: Option<(u64, InstanceId, QueryScope, CancellationToken)>,
    watch_epoch: Option<u64>,
    toml_import_task: Option<toml_transfer::TransferTask>,
    toml_export_task: Option<toml_transfer::TransferTask>,
    timeline_intent: Option<InstanceId>,
    timeline_task: Option<timeline::TimelineTask>,
    timeline_blocked: Option<crate::pro::timeline::TimelineGuard>,
    timeline_reset: Option<crate::pro::timeline::TimelineGuard>,
    runtime_preview: Option<runtime::PreviewTask>,
    runtime_status_tasks: BTreeMap<RequestId, (u64, CancellationToken)>,
    diagnostic_intent: Option<DiagnosticWatch>,
    resynced_diagnostic_guard: Option<DiagnosticGuard>,
    diagnostic_task: Option<(u64, DiagnosticGuard, CancellationToken, AbortHandle)>,
    pro_watch: Option<InstanceId>,
    member_watch: Option<InstanceId>,
    log_intent: Option<LogTarget>,
    log_watch: Option<(u64, CancellationToken)>,
    cores_load: Option<(u64, CancellationToken)>,
    allow_list_load: Option<(u64, CancellationToken)>,
    public_nodes_load: Option<(u64, CancellationToken)>,
    simple_join: Option<SimpleJoin>,
    profiles: ProfileWriter,
    profiles_writable: bool,
    exiting: bool,
}

impl Actor {
    fn new(
        services: AppServices,
        config: BridgeConfig,
        states: async_channel::Sender<StateStore>,
        root: CancellationToken,
    ) -> (Self, mpsc::Receiver<Msg>) {
        let (inbox, receiver) = mpsc::channel(256);
        let mut store = StateStore::default();
        let profiles_writable = match services.profiles.load() {
            Ok(mut profiles) => {
                for profile in &mut profiles {
                    scrub_secret(&mut profile.spec);
                    etd_contract::clear_secret_hints(&mut profile.spec);
                }
                store.profiles = profiles;
                true
            }
            Err(error) => {
                store.profile_error = Some(error.to_string());
                false
            }
        };
        let (queue, mut queued) = watch::channel((0u64, Arc::new(Vec::new())));
        let (saved_tx, saved) = watch::channel(0u64);
        let (store_handle, reports) = (services.profiles.clone(), inbox.clone());
        tokio::spawn(async move {
            while queued.changed().await.is_ok() {
                let (version, list) = queued.borrow_and_update().clone();
                let target = store_handle.clone();
                let result = tokio::task::spawn_blocking(move || target.save(&list)).await;
                let error = match result {
                    Ok(result) => result.err().map(|error| error.to_string()),
                    Err(error) => Some(format!("saving profiles failed: {error}")),
                };
                // Report first: whoever waits for the version then finds the
                // result already queued.
                let _ = reports.send(Msg::Saved { error }).await;
                saved_tx.send_replace(version);
            }
        });
        let subscriptions = root.child_token();
        let actor = Self {
            services,
            config,
            store,
            dirty: true,
            states,
            inbox,
            root,
            subscriptions,
            subscription_tasks: Vec::new(),
            next_id: 0,
            session: None,
            launch: None,
            relaunching: false,
            queue: VecDeque::new(),
            in_flight: None,
            busy: watch::Sender::new(false),
            retained: BTreeMap::new(),
            stop_retry: BTreeMap::new(),
            forget_on_accept: BTreeMap::new(),
            watch: None,
            watch_epoch: None,
            toml_import_task: None,
            toml_export_task: None,
            timeline_intent: None,
            timeline_task: None,
            timeline_blocked: None,
            timeline_reset: None,
            runtime_preview: None,
            runtime_status_tasks: BTreeMap::new(),
            diagnostic_intent: None,
            resynced_diagnostic_guard: None,
            diagnostic_task: None,
            pro_watch: None,
            member_watch: None,
            log_intent: None,
            log_watch: None,
            cores_load: None,
            allow_list_load: None,
            public_nodes_load: None,
            simple_join: None,
            profiles: ProfileWriter {
                queue,
                saved,
                version: 0,
            },
            profiles_writable,
            exiting: false,
        };
        (actor, receiver)
    }

    async fn run(
        mut self,
        mut inbox: mpsc::Receiver<Msg>,
        commands: async_channel::Receiver<UserCommand>,
        mut control: mpsc::UnboundedReceiver<Control>,
    ) {
        let root = self.root.clone();
        let (mut commands_open, mut control_open) = (true, true);
        self.publish();
        loop {
            tokio::select! {
                biased;
                _ = root.cancelled() => break,
                next = control.recv(), if control_open => match next {
                    Some(next) => self.on_control(next, &commands),
                    None => control_open = false,
                },
                next = commands.recv(), if commands_open => match next {
                    Ok(command) => self.on_command(command),
                    Err(_) => commands_open = false,
                },
                Some(message) = inbox.recv() => {
                    self.on_message(message);
                    // Coalesce a burst into one published state.
                    for _ in 0..255 {
                        let Ok(message) = inbox.try_recv() else { break };
                        self.on_message(message);
                    }
                }
            }
            self.advance_simple_join();
            self.refresh_members_watch();
            self.refresh_pro_watch();
            self.refresh_diagnostics();
            self.refresh_logs();
            self.dispatch();
            self.refresh_runtime();
            self.refresh_toml();
            self.refresh_timeline();
            self.publish();
        }
    }

    fn publish(&mut self) {
        if std::mem::take(&mut self.dirty) {
            // Replaces an unread state; fails only when the UI is gone.
            let _ = self.states.force_send(self.store.clone());
        }
    }

    fn fresh_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn session_is(&self, id: u64) -> bool {
        self.session.as_ref().is_some_and(|s| s.id == id)
    }

    // ------------------------------------------------------ control/exit

    fn on_control(&mut self, control: Control, commands: &async_channel::Receiver<UserCommand>) {
        match control {
            Control::Settle { release, reply } => {
                // What the user did before choosing to exit still counts.
                while let Ok(command) = commands.try_recv() {
                    self.on_command(command);
                }
                // A join still waiting for a usable host must not run later
                // simply because this application is quitting.
                self.cancel_simple_join();
                self.dispatch();
                self.settle(release, reply);
            }
            Control::StopSubscriptions { reply } => {
                self.exiting = true;
                self.cancel_public_nodes();
                self.subscriptions.cancel();
                self.watch = None;
                let tasks = std::mem::take(&mut self.subscription_tasks);
                tokio::spawn(async move {
                    let mut result = Ok(());
                    for task in tasks {
                        if let Err(error) = task.await
                            && error.is_panic()
                        {
                            result = Err("a subscription task panicked".to_owned());
                        }
                    }
                    let _ = reply.send(result).await;
                });
            }
        }
    }

    /// Lets pending requests and profile writes finish, then hands the lease
    /// back to a session-form host.
    fn settle(&mut self, release: LeaseRelease, reply: async_channel::Sender<Result<(), String>>) {
        self.exiting = true;
        if let Some((_, launch)) = self.launch.take() {
            launch.abort();
        }
        self.member_watch = None;
        self.pro_watch = None;
        self.diagnostic_intent = None;
        self.stop_watch();
        self.log_intent = None;
        self.clear_professional_reads();
        let lease = self.session.as_ref().and_then(|session| {
            let mode = session
                .client
                .negotiated()
                .map_or(session.target.mode, |n| n.host_mode);
            matches!(mode, HostMode::User | HostMode::ElevatedSession)
                .then(|| session.client.clone())
        });
        let mut busy = self.busy.subscribe();
        let mut saved = self.profiles.saved.clone();
        let queued = self.profiles.queue.subscribe();
        let config = self.config;
        tokio::spawn(async move {
            let drained = timeout(config.drain_timeout, async {
                let _ = busy.wait_for(|busy| !*busy).await;
                // Read afterwards: an accepted removal queues a write too.
                let version = queued.borrow().0;
                let _ = saved.wait_for(|saved| *saved >= version).await;
            })
            .await
            .map_err(|_| "pending requests or profile writes did not finish".to_owned());
            let released = match lease {
                None => Ok(()),
                Some(client) => {
                    match limited(config.release_timeout, client.release_lease(release)).await {
                        // A service host holds no lease to give back.
                        Ok(_) | Err(Failure::Call(CallError::Unsupported(_))) => Ok(()),
                        Err(error) => Err(format!("the lease was not released: {error}")),
                    }
                }
            };
            let _ = reply.send(released.and(drained)).await;
        });
    }

    // ---------------------------------------------------------- commands

    fn on_command(&mut self, command: UserCommand) {
        if self.exiting {
            return;
        }
        self.dirty = true;
        match command {
            UserCommand::AutoConnect => {
                if self.simple_join.is_none() {
                    self.probe();
                }
            }
            UserCommand::Connect(mode) => {
                self.cancel_simple_join();
                self.connect(mode);
            }
            UserCommand::ConnectSimple {
                host,
                instance,
                view,
                password,
            } => {
                self.connect_simple(SimpleJoin {
                    host,
                    instance,
                    view,
                    password,
                });
            }
            UserCommand::StartRememberedRoom { host, instance } => {
                if crate::ui_prefs::check_startup_room(&self.store, &instance, host).is_ok() {
                    self.enqueue(Intent::StartRememberedRoom(instance, host));
                }
            }
            UserCommand::Refresh => self.request_resync(),
            UserCommand::Apply(draft) => {
                self.save_profile(draft.instance_id.clone(), draft.spec.clone());
                self.enqueue(Intent::Apply(draft));
            }
            UserCommand::SetDesired { instance, desired } => {
                if desired != Desired::Unspecified {
                    self.enqueue(Intent::SetDesired(instance, desired));
                }
            }
            UserCommand::RetryConfirmStop(instance) => self.retry_confirm_stop(instance),
            UserCommand::Remove {
                instance,
                forget_profile,
            } => {
                let id = self.enqueue(Intent::Remove(instance.clone()));
                if forget_profile {
                    self.forget_on_accept.insert(id, instance);
                }
            }
            UserCommand::RetryStart(instance) => {
                self.enqueue(Intent::RetryStart(instance));
            }
            UserCommand::RetryReclaim(instance) => {
                self.enqueue(Intent::RetryReclaim(instance));
            }
            UserCommand::ResolveCandidates { guard, decisions } => {
                if guard.permits(&self.store, &decisions) && self.current_connection().is_some() {
                    self.enqueue(Intent::Resolve(decisions, guard));
                } else {
                    self.report_changed(new_request_id());
                }
            }
            UserCommand::RetryOperation(id) => self.retry_operation(id),
            UserCommand::DismissOperation(id) => self.dismiss(&id),
            UserCommand::PreviewTomlImport { instance, text } => {
                self.preview_toml_import(instance, text, None)
            }
            UserCommand::PreviewTomlImportTagged {
                instance,
                text,
                tag,
            } => self.preview_toml_import(instance, text, Some(tag)),
            UserCommand::ConfirmTomlImport(id) => self.confirm_toml_import(id),
            UserCommand::CancelTomlImport => self.cancel_toml_import(),
            UserCommand::ExportToml(instance) => self.export_toml(instance, None),
            UserCommand::ExportTomlTagged { instance, tag } => {
                self.export_toml(instance, Some(tag))
            }
            UserCommand::CancelTomlExport => self.cancel_toml_export(),
            UserCommand::WatchKernelTimeline(instance) => self.watch_kernel_timeline(instance),
            UserCommand::RetryKernelTimeline => self.retry_kernel_timeline(),
            UserCommand::PreviewRuntime(draft) => self.preview_runtime(draft),
            UserCommand::ConfirmRuntime { preview, draft } => self.confirm_runtime(preview, &draft),
            UserCommand::CancelRuntimePreview => self.stop_runtime_preview(),
            UserCommand::RetryDiagnostics(expected, kind) => {
                self.retry_diagnostic(&expected, kind);
            }
            UserCommand::WatchDiagnostics(watch) => {
                if self.diagnostic_intent != watch {
                    self.stop_diagnostics();
                    self.diagnostic_intent = watch;
                }
            }
            UserCommand::Watch(instance) => {
                self.member_watch = None;
                self.pro_watch = instance;
                if self.watch.as_ref().is_some_and(|(_, id, scope, _)| {
                    *scope != QueryScope::All || self.pro_watch.as_ref() != Some(id)
                }) {
                    self.stop_watch();
                }
            }
            UserCommand::WatchMembers(instance) => {
                self.pro_watch = None;
                self.member_watch = instance;
                self.stop_watch_if_not_members_target();
            }
            UserCommand::WatchLogs(target) => {
                let changed = self.log_intent != target;
                self.log_intent = target;
                if changed
                    || self.log_intent.is_none()
                    || self
                        .store
                        .logs
                        .as_ref()
                        .is_some_and(|buffer| buffer.error.is_some())
                {
                    self.stop_logs();
                }
            }
            UserCommand::LoadCores => self.load_cores(),
            UserCommand::LoadAllowList => self.load_allow_list(),
            UserCommand::LoadPublicNodes => {
                if public_nodes_available() {
                    self.load_public_nodes(fetch_public_nodes());
                }
            }
            UserCommand::ClosePublicNodes => self.cancel_public_nodes(),
            UserCommand::SelectCore { version, guard } => {
                self.enqueue_admin(Intent::SelectCore(version, guard))
            }
            UserCommand::SetAllowList { entries, guard } => {
                self.enqueue_admin(Intent::SetAllowList(entries, guard))
            }
            UserCommand::PurgeAllData { confirmation } => {
                self.enqueue_admin(Intent::PurgeAllData(confirmation))
            }
            UserCommand::ClaimPortalClient { guard, delivery } => {
                self.enqueue_admin(Intent::ClaimPortalClient(guard, delivery))
            }
            UserCommand::RegeneratePortalServerKey { guard } => {
                self.enqueue_admin(Intent::RegeneratePortalServerKey(guard))
            }
            UserCommand::StopOtherNetworks(plan) => {
                for id in plan.ids() {
                    if plan.guard.permits(&self.store, id) {
                        self.enqueue(Intent::StopOther(id.clone(), plan.guard.clone()));
                    } else {
                        self.store.put_operation(Operation {
                            request_id: new_request_id(),
                            kind: OperationKind::Stop,
                            instance: Some(id.clone()),
                            status: OperationStatus::Failed(Failure::Local(
                                LocalFailure::OtherNetworkChanged,
                            )),
                        });
                    }
                }
            }
            UserCommand::RetireSimpleRoom(plan) => {
                let previous = plan.previous().clone();
                let already_removing = self.store.operations.iter().any(|op| {
                    op.instance.as_ref() == Some(&previous)
                        && op.kind == OperationKind::Remove
                        && !op.status.is_failed()
                });
                if !already_removing {
                    if plan.permits(&self.store) {
                        let id = self.enqueue(Intent::RetireSimpleRoom(plan));
                        self.forget_on_accept.insert(id, previous);
                    } else {
                        self.store.put_operation(Operation {
                            request_id: new_request_id(),
                            kind: OperationKind::Remove,
                            instance: Some(previous),
                            status: OperationStatus::Failed(Failure::Local(
                                LocalFailure::PreviousRoomChanged,
                            )),
                        });
                    }
                }
            }
            UserCommand::DisconnectSimpleOnExit(instance) => {
                self.disconnect_simple_on_exit(instance)
            }
            UserCommand::SaveProfile { instance_id, spec } => self.save_profile(instance_id, spec),
            UserCommand::DeleteProfile(instance) => self.delete_profile(&instance),
        }
    }

    fn cancel_simple_join(&mut self) {
        if self.simple_join.take().is_some() {
            self.store.simple_connecting = None;
            self.dirty = true;
        }
    }

    fn connect_simple(&mut self, join: SimpleJoin) {
        // A second click while in flight must not replace the first password
        // or cause a second launch. The UI also disables the primary button.
        if self.simple_join.is_some()
            || self.store.operations.iter().any(|op| {
                op.instance.as_ref() == Some(&join.instance)
                    && matches!(
                        op.status,
                        OperationStatus::Queued | OperationStatus::Sending
                    )
            })
            || self.store.operations.iter().rev().find(|op| op.instance.as_ref() == Some(&join.instance))
                .is_some_and(|op| matches!(op.status, OperationStatus::Unconfirmed(_))
                    || (op.kind == OperationKind::Apply
                        && matches!(&op.status, OperationStatus::Accepted(receipt) if receipt.revision == self.store.revision)))
        {
            return;
        }
        self.store.simple_join_failure = None;
        if !privileged_host(join.host) {
            self.record_simple_failure(join.instance, SimpleJoinFailure::PrivilegedHostRequired);
            return;
        }
        if host_switch_blocked(
            &self.store,
            self.session.as_ref().map(|s| s.target.mode),
            join.host,
        ) {
            self.record_simple_failure(join.instance, SimpleJoinFailure::ActiveSession);
            return;
        }
        let already_connecting = self
            .session
            .as_ref()
            .is_some_and(|s| s.target.mode == join.host)
            && matches!(self.store.link, HostLink::Connecting | HostLink::Connected);
        self.simple_join = Some(join);
        if !already_connecting {
            let mode = self.simple_join.as_ref().expect("join just stored").host;
            self.connect(mode);
        }
        self.store.simple_connecting = self.simple_join.as_ref().map(|j| j.instance.clone());
    }

    fn record_simple_failure(&mut self, instance: InstanceId, reason: SimpleJoinFailure) {
        self.store.simple_join_failure = Some((instance, reason));
        self.dirty = true;
    }

    fn advance_simple_join(&mut self) {
        let Some(join) = self.simple_join.as_ref() else {
            return;
        };
        // Never keep a user's password through a failed host handshake, an
        // impersonator, a disconnected session or an explicit exit.
        if self.exiting
            || self.store.unverified_host.is_some()
            || matches!(
                self.store.link,
                HostLink::NoHost
                    | HostLink::LaunchFailed(_)
                    | HostLink::Reconnecting { .. }
                    | HostLink::UpgradeRequired { .. }
                    | HostLink::Closed
            )
        {
            self.cancel_simple_join();
            return;
        }
        if self.store.link != HostLink::Connected || self.store.sync != SyncState::Synced {
            return;
        }
        if self.store.negotiated.as_ref().map(|n| n.host_mode) != Some(join.host)
            || !can_control(&self.store)
        {
            let instance = join.instance.clone();
            self.cancel_simple_join();
            self.record_simple_failure(instance, SimpleJoinFailure::HostOrRoleMismatch);
            return;
        }
        if self.store.phase == HostPhase::SelfCheck {
            return;
        }
        if self.store.phase != HostPhase::Serving {
            self.cancel_simple_join();
            return;
        }
        let Some(join) = self.simple_join.take() else {
            return;
        };
        self.store.simple_connecting = None;
        self.dirty = true;
        // Connecting to a host may discover that the saved room is already
        // active or needs cleanup/retry. Do not restart or overwrite it.
        if self.store.instance(&join.instance).is_some_and(|e| {
            e.condition() != crate::InstanceCondition::Stopped
                || e.desired_state() == Desired::Running
        }) {
            self.record_simple_failure(join.instance, SimpleJoinFailure::RoomAlreadyActive);
            return;
        }
        // Compare against the latest host snapshot, not the saved profile or
        // a stale UI copy. Hidden professional fields survive untouched.
        let existing = self
            .store
            .instance(&join.instance)
            .and_then(|e| e.desired.as_ref()?.spec.as_ref());
        let creating = self.store.instance(&join.instance).is_none();
        let explicitly_passwordless = join
            .password
            .as_ref()
            .is_some_and(|secret| secret.expose().is_empty());
        if !creating
            && existing
                .is_none_or(|spec| !can_reuse_room(spec, &join.view, explicitly_passwordless))
        {
            self.record_simple_failure(join.instance, SimpleJoinFailure::RoomIdentityChanged);
            return;
        }
        let draft = Box::new(match existing {
            Some(spec) => {
                join.view
                    .apply_draft(join.instance, spec, join.password, Desired::Running)
            }
            None => {
                let (spec, secret) = join.view.create_spec(join.password);
                ApplyDraft {
                    instance_id: join.instance,
                    spec: SecretFreeSpec::new(spec),
                    secret,
                    extended_secrets: ExtendedSecretInputs::default(),
                    desired: Desired::Running,
                }
            }
        });
        let instance = draft.instance_id.clone();
        let request = self.enqueue(Intent::SimpleApply {
            draft,
            creating,
            explicitly_passwordless,
        });
        self.store.simple_create = creating.then_some((instance, request));
        self.dirty = true;
    }

    /// The queue may have waited behind another mutation. Confirm that the
    /// room is still the same one and rebuild any edit from the latest full
    /// spec, never writing an outdated hidden field with a newer revision.
    fn revalidate_simple_apply(
        &self,
        draft: &mut ApplyDraft,
        creating: bool,
        explicitly_passwordless: bool,
    ) -> Result<(), SimpleJoinFailure> {
        use SimpleJoinFailure::{HostOrRoleMismatch, RoomAlreadyActive, RoomIdentityChanged};
        if !can_control(&self.store)
            || self.store.phase != HostPhase::Serving
            || self.store.unverified_host.is_some()
            || !self
                .store
                .negotiated
                .as_ref()
                .is_some_and(|n| privileged_host(n.host_mode))
        {
            return Err(HostOrRoleMismatch);
        }
        let entry = self.store.instance(&draft.instance_id);
        if creating {
            return if entry.is_none() {
                Ok(())
            } else {
                Err(RoomIdentityChanged)
            };
        }
        let entry = entry.ok_or(RoomIdentityChanged)?;
        if entry.condition() != crate::InstanceCondition::Stopped
            || entry.desired_state() == Desired::Running
        {
            return Err(RoomAlreadyActive);
        }
        let existing = entry
            .desired
            .as_ref()
            .and_then(|d| d.spec.as_ref())
            .ok_or(RoomIdentityChanged)?;
        let view = SimpleView::from_spec(draft.spec.get());
        if !can_reuse_room(existing, &view, explicitly_passwordless) {
            return Err(RoomIdentityChanged);
        }
        let password = match &draft.secret {
            SecretInput::Set(secret) => Some(secret.clone()),
            _ => None,
        };
        *draft = view.apply_draft(
            draft.instance_id.clone(),
            existing,
            password,
            Desired::Running,
        );
        Ok(())
    }

    fn disconnect_simple_on_exit(&mut self, instance: InstanceId) {
        // This actor-side check, rather than a possibly stale window model,
        // orders the stop after any already-sent Apply and never stops a
        // different service instance or a session-form host.
        if self
            .simple_join
            .as_ref()
            .is_some_and(|join| join.instance == instance)
        {
            self.cancel_simple_join();
        }
        if self
            .session
            .as_ref()
            .is_none_or(|s| s.target.mode != HostMode::Service)
            || self.store.negotiated.as_ref().map(|n| n.host_mode) != Some(HostMode::Service)
        {
            return;
        }
        if self.store.operations.iter().any(|op| {
            op.instance.as_ref() == Some(&instance)
                && op.kind == OperationKind::Stop
                && matches!(
                    op.status,
                    OperationStatus::Queued | OperationStatus::Sending
                )
        }) {
            return;
        }
        if self.stop_retry.contains_key(&instance) {
            self.retry_confirm_stop(instance);
            return;
        }
        let active = self.store.instance(&instance).is_some_and(|e| {
            e.desired_state() == Desired::Running
                || e.condition() != crate::InstanceCondition::Stopped
        });
        let joining = self
            .store
            .operations
            .iter()
            .rev()
            .find(|op| op.instance.as_ref() == Some(&instance))
            .is_some_and(|op| {
                matches!(
                    op.kind,
                    OperationKind::Apply | OperationKind::Start | OperationKind::RetryStart
                ) && !op.status.is_failed()
            });
        if active || joining {
            self.enqueue(Intent::SetDesired(instance, Desired::Stopped));
        }
    }

    fn enqueue(&mut self, intent: Intent) -> RequestId {
        let id = new_request_id();
        let (kind, instance) = intent.describe();
        if self
            .store
            .simple_join_failure
            .as_ref()
            .is_some_and(|(id, _)| Some(id) == instance.as_ref())
        {
            self.store.simple_join_failure = None;
        }
        self.store.put_operation(Operation {
            request_id: id.clone(),
            kind,
            instance,
            status: OperationStatus::Queued,
        });
        self.queue.push_back(Job {
            id: id.clone(),
            body: Body::New(intent),
        });
        id
    }

    fn pending(&self, id: &RequestId) -> bool {
        self.queue.iter().any(|job| &job.id == id)
            || self
                .in_flight
                .as_ref()
                .is_some_and(|(current, _)| current == id)
    }

    fn resend(&mut self, id: RequestId, kind: OperationKind, instance: Option<InstanceId>) {
        let Some(request) = self.retained.get(&id).cloned() else {
            return;
        };
        if request.request.receipt_only() {
            self.look_up_unconfirmed();
            return;
        }
        self.store.put_operation(Operation {
            request_id: id.clone(),
            kind,
            instance,
            status: OperationStatus::Queued,
        });
        self.queue.push_back(Job {
            id,
            body: Body::Resend(request),
        });
    }

    fn retry_confirm_stop(&mut self, instance: InstanceId) {
        if let Some(id) = self.stop_retry.get(&instance).cloned()
            && self.retained.contains_key(&id)
        {
            if !self.pending(&id) {
                self.resend(id, OperationKind::Stop, Some(instance));
            }
            return;
        }
        // Nothing to resend (e.g. the UI restarted): a new stop request.
        let waiting = self.store.operations.iter().any(|op| {
            op.kind == OperationKind::Stop
                && op.instance.as_ref() == Some(&instance)
                && self.pending(&op.request_id)
        });
        if !waiting {
            self.enqueue(Intent::SetDesired(instance, Desired::Stopped));
        }
    }

    fn retry_operation(&mut self, id: RequestId) {
        let Some(op) = self.store.operation(&id) else {
            return;
        };
        if matches!(op.status, OperationStatus::Unconfirmed(_)) && !self.pending(&id) {
            if matches!(
                op.kind,
                OperationKind::ResolveCandidates
                    | OperationKind::ClaimPortalClient
                    | OperationKind::RegeneratePortalServerKey
            ) || self
                .retained
                .get(&id)
                .is_some_and(|submission| submission.request.receipt_only())
            {
                self.look_up_unconfirmed();
                return;
            }
            if let Some(error) = self
                .retained
                .get(&id)
                .and_then(|submission| submission.request.admin_guard())
                .and_then(|(guard, cap)| guard.failure(&self.store, cap))
            {
                self.store
                    .set_operation_status(&id, OperationStatus::Unconfirmed(error));
                self.look_up_unconfirmed();
                return;
            }
            let (kind, instance) = (op.kind, op.instance.clone());
            self.resend(id, kind, instance);
        }
    }

    fn dismiss(&mut self, id: &RequestId) {
        if self.pending(id) {
            return;
        }
        self.store.operations.retain(|op| &op.request_id != id);
        self.retained.remove(id);
        self.stop_retry.retain(|_, stop| stop != id);
        self.forget_on_accept.remove(id);
    }

    // --------------------------------------------------------- mutations

    fn fail_job(&mut self, job: Job, reason: LocalFailure) {
        self.fail_job_with(job, Failure::Local(reason));
    }

    fn fail_job_with(&mut self, job: Job, failure: Failure) {
        if matches!(job.body, Body::New(Intent::StartRememberedRoom(..))) {
            self.store.operations.retain(|op| op.request_id != job.id);
            self.dirty = true;
            return;
        }
        if let Body::New(intent) = &job.body
            && let Some(delivery) = intent.claim_delivery()
        {
            delivery.complete(Err(delivery_error(failure.clone())));
        }
        let status = match job.body {
            // Never sent, so the outcome is known.
            Body::New(_) => {
                self.forget_on_accept.remove(&job.id);
                OperationStatus::Failed(failure)
            }
            // Sent before; still unknown.
            Body::Resend(_) => OperationStatus::Unconfirmed(failure),
        };
        self.store.set_operation_status(&job.id, status);
        self.dirty = true;
    }

    fn report_changed(&mut self, id: RequestId) {
        self.store.put_operation(Operation {
            request_id: id,
            kind: OperationKind::ResolveCandidates,
            instance: None,
            status: OperationStatus::ReportChanged,
        });
        self.request_resync();
        self.dirty = true;
    }

    fn simple_job_needs_catalog(&self, job: &Job) -> bool {
        let Body::New(Intent::SimpleApply { draft, .. }) = &job.body else {
            return false;
        };
        let has_batch_b = |spec: &NetworkSpec| {
            etd_contract::configured_capabilities(spec)
                .iter()
                .any(|cap| crate::pro::fields::BATCH_B_CONFIG_CAPABILITIES.contains(cap))
        };
        has_batch_b(draft.spec.get())
            || self
                .store
                .instance(&draft.instance_id)
                .and_then(|entry| entry.desired.as_ref())
                .and_then(|desired| desired.spec.as_ref())
                .is_some_and(has_batch_b)
    }

    // Keep same-instance ordering: a queued Stop must not jump ahead of
    // the waiting Apply. Independent operations can use the dispatch slot.
    fn catalog_independent_job(&self) -> Option<usize> {
        let mut waiting = BTreeSet::new();
        self.queue.iter().position(|job| {
            let instance = self
                .store
                .operation(&job.id)
                .and_then(|op| op.instance.as_ref());
            if self.simple_job_needs_catalog(job) {
                if let Some(id) = instance {
                    waiting.insert(id);
                }
                false
            } else {
                instance.is_none_or(|id| !waiting.contains(id))
            }
        })
    }

    fn config_rejected(&mut self, id: &RequestId, reason: ConfigRejection) {
        self.store
            .set_operation_status(id, OperationStatus::ConfigRejected(reason));
        self.dirty = true;
    }

    fn dispatch(&mut self) {
        while self.in_flight.is_none() && !self.queue.is_empty() {
            if let Some(job) = self.queue.pop_front_if(|job| {
                matches!(&job.body, Body::New(Intent::Resolve(decisions, guard))
                    if !guard.permits(&self.store, decisions))
            }) {
                self.report_changed(job.id);
                continue;
            }
            // Recheck the actor's current room and host before dispatch;
            // unlike a manual start, a stale startup attempt is quiet.
            if let Some(job) = self.queue.pop_front_if(|job| {
                matches!(&job.body, Body::New(Intent::StartRememberedRoom(id, host))
                    if crate::ui_prefs::check_startup_room(&self.store, id, *host).is_err())
            }) {
                self.store.operations.retain(|op| op.request_id != job.id);
                self.dirty = true;
                continue;
            }
            // Unlike an ordinary queued mutation, a stop confirmation must
            // never wait for a stale/different host to become usable again.
            if let Some(job) = self.queue.pop_front_if(|job| {
                matches!(&job.body, Body::New(Intent::StopOther(id, guard)) if !guard.permits(&self.store, id))
                    || matches!(&job.body, Body::New(intent) if !intent.admin_permitted(&self.store))
                    || matches!(&job.body, Body::Resend(submission) if submission.request.admin_guard().is_some_and(|(guard, cap)| !guard.permits(&self.store, cap)))
            }) {
                let error = match &job.body {
                    Body::New(intent) => intent.admin_failure(&self.store),
                    Body::Resend(submission) => submission.request.admin_guard().and_then(|(guard, cap)| guard.failure(&self.store, cap)),
                }.unwrap_or(Failure::Local(LocalFailure::OtherNetworkChanged));
                self.fail_job_with(job, error);
                continue;
            }
            if let Some(job) = self.queue.pop_front_if(|job| {
                matches!(&job.body, Body::New(Intent::RetireSimpleRoom(plan)) if !plan.permits(&self.store))
            }) {
                self.fail_job(job, LocalFailure::PreviousRoomChanged);
                continue;
            }
            let usable = !matches!(
                self.store.link,
                HostLink::Reconnecting { .. } | HostLink::UpgradeRequired { .. } | HostLink::Closed
            );
            let Some((session, client)) = self
                .session
                .as_ref()
                .filter(|_| usable)
                .map(|s| (s.id, s.client.clone()))
            else {
                // Failing now beats running a click much later by surprise.
                while let Some(job) = self.queue.pop_front() {
                    if matches!(job.body, Body::New(Intent::Resolve(..))) {
                        self.report_changed(job.id);
                    } else {
                        self.fail_job(job, LocalFailure::NotConnected);
                    }
                }
                break;
            };
            let ready = match self.queue.front().map(|job| &job.body) {
                // A new request needs a revision the user can see.
                Some(Body::New(_)) => {
                    self.store.link == HostLink::Connected && self.store.sync == SyncState::Synced
                }
                _ => self.store.link == HostLink::Connected,
            };
            if !ready {
                break;
            }
            if self
                .queue
                .front()
                .is_some_and(|job| self.simple_job_needs_catalog(job))
            {
                if matches!(self.store.cores, LoadState::Idle) {
                    self.load_cores();
                    self.dirty = true;
                }
                if matches!(self.store.cores, LoadState::Loading) {
                    if let Some(index) = self.catalog_independent_job()
                        && let Some(job) = self.queue.remove(index)
                    {
                        self.queue.push_front(job);
                        continue; // Recheck the newly selected job's guards.
                    }
                    break;
                }
            }
            let Some(job) = self.queue.pop_front() else {
                break;
            };
            if let Body::New(Intent::Apply(draft)) = &job.body {
                let current = self
                    .store
                    .instance(&draft.instance_id)
                    .and_then(|entry| entry.desired.as_ref())
                    .and_then(|desired| desired.spec.as_ref());
                if let Some(reason) =
                    config_rejection(&self.store, draft, current, false).or_else(|| {
                        draft.extended_secrets.acl_rejection(
                            draft.spec.get(),
                            &draft.spec.1,
                            current,
                            &draft.secret,
                        )
                    })
                {
                    self.config_rejected(&job.id, reason);
                    continue;
                }
                if !draft.spec.clears_match_host(current)
                    || !draft.extended_secrets.valid_for(
                        draft.spec.get(),
                        &draft.spec.1,
                        current,
                        &draft.secret,
                    )
                {
                    self.fail_job_with(
                        job,
                        Failure::Call(CallError::Conflict {
                            current: self.store.revision,
                        }),
                    );
                    continue;
                }
            }
            let Some(negotiated) = self.store.negotiated.clone() else {
                self.fail_job(job, LocalFailure::NotConnected);
                continue;
            };
            let resending = matches!(&job.body, Body::Resend(_));
            let submission = match job.body {
                Body::New(Intent::SimpleApply {
                    mut draft,
                    creating,
                    explicitly_passwordless,
                }) => {
                    if let Err(reason) =
                        self.revalidate_simple_apply(&mut draft, creating, explicitly_passwordless)
                    {
                        self.store.operations.retain(|op| op.request_id != job.id);
                        if self
                            .store
                            .simple_create
                            .as_ref()
                            .is_some_and(|(_, id)| id == &job.id)
                        {
                            self.store.simple_create = None;
                        }
                        self.record_simple_failure(draft.instance_id, reason);
                        continue;
                    }
                    let current = self
                        .store
                        .instance(&draft.instance_id)
                        .and_then(|entry| entry.desired.as_ref())
                        .and_then(|desired| desired.spec.as_ref());
                    if let Some(reason) = config_rejection(&self.store, &draft, current, true)
                        .or_else(|| {
                            draft.extended_secrets.acl_rejection(
                                draft.spec.get(),
                                &draft.spec.1,
                                current,
                                &draft.secret,
                            )
                        })
                    {
                        self.config_rejected(&job.id, reason);
                        continue;
                    }
                    self.save_profile(draft.instance_id.clone(), draft.spec.clone());
                    if creating {
                        self.store.simple_create =
                            Some((draft.instance_id.clone(), job.id.clone()));
                    }
                    Submission::new(
                        Intent::Apply(draft).into_request(&job.id, self.store.revision),
                        &negotiated,
                    )
                }
                Body::New(intent) => Submission::new(
                    intent.into_request(&job.id, self.store.revision),
                    &negotiated,
                ),
                Body::Resend(submission) => submission,
            };
            let request = &submission.request;
            let connection = if request.pinned() {
                let Some(connection) = self.current_connection() else {
                    if matches!(request, Request::Resolve(..)) {
                        self.report_changed(job.id);
                        continue;
                    }
                    if let Some(delivery) = request.claim_delivery() {
                        delivery.complete(Err(CallError::SessionChanged));
                    }
                    let failure = Failure::Call(CallError::SessionChanged);
                    let status = if resending {
                        OperationStatus::Unconfirmed(failure)
                    } else {
                        OperationStatus::Failed(failure)
                    };
                    self.store.set_operation_status(&job.id, status);
                    self.dirty = true;
                    continue;
                };
                connection
            } else {
                client.connection()
            };
            self.store
                .set_operation_status(&job.id, OperationStatus::Sending);
            self.dirty = true;
            let (id, inbox, config) = (job.id.clone(), self.inbox.clone(), self.config);
            let task = tokio::spawn(async move {
                let outcome = execute(
                    client.as_ref(),
                    &submission,
                    &id,
                    config,
                    connection,
                    resending,
                )
                .await;
                let _ = inbox
                    .send(Msg::Finished {
                        session,
                        id,
                        submission: Box::new(submission),
                        outcome,
                    })
                    .await;
            });
            self.in_flight = Some((job.id, task.abort_handle()));
        }
        let busy = self.in_flight.is_some() || !self.queue.is_empty();
        self.busy.send_if_modified(|current| {
            let changed = *current != busy;
            *current = busy;
            changed
        });
    }

    fn accept(&mut self, id: &RequestId, receipt: Receipt) {
        self.store.revision = self.store.revision.max(receipt.revision);
        let finished = self
            .store
            .operation(id)
            .map(|op| (op.kind, op.instance.clone()));
        self.store
            .set_operation_status(id, OperationStatus::Accepted(receipt));
        self.retained.remove(id);
        self.stop_retry.retain(|_, stop| stop != id);
        // A later start supersedes a stop still waiting to be confirmed.
        if let Some((OperationKind::Start | OperationKind::RetryStart, Some(instance))) = &finished
        {
            self.stop_retry.remove(instance);
        }
        if let Some(instance) = self.forget_on_accept.remove(id) {
            self.delete_profile(&instance);
        }
        match finished {
            Some((OperationKind::SelectCore, _)) => {
                self.load_cores();
                self.request_resync();
            }
            Some((OperationKind::SetAllowList, _)) => self.load_allow_list(),
            Some((
                OperationKind::ClaimPortalClient | OperationKind::RegeneratePortalServerKey,
                _,
            )) => self.request_resync(),
            Some((OperationKind::PurgeAllData, _)) => {
                self.clear_professional_reads();
                self.request_resync();
            }
            _ => {}
        }
    }

    fn finish(&mut self, id: RequestId, submission: Submission, outcome: Outcome) {
        let request = &submission.request;
        let stop_of = match request {
            Request::SetDesired(r) if r.desired() == Desired::Stopped => {
                Some(InstanceId(r.instance_id.clone()))
            }
            _ => None,
        };
        match outcome {
            Outcome::Claimed(mut result) => {
                // The RPC task may have returned before a reconnect publication
                // reached the actor. Never expose bytes through stale authority.
                let expose = self.current_connection().is_some()
                    && request.claim_exposure_permitted(&self.store);
                if !expose {
                    result.configuration = None;
                }
                let receipt = result.receipt.clone();
                if let Some(delivery) = request.claim_delivery() {
                    delivery.complete(Ok(result));
                }
                self.accept(&id, receipt);
            }
            Outcome::ReportChanged => self.report_changed(id),
            Outcome::Rejected(Failure::Call(CallError::Conflict { .. }))
                if matches!(request, Request::Resolve(..)) =>
            {
                self.report_changed(id)
            }
            Outcome::Accepted(receipt) => {
                if let Some(delivery) = request.claim_delivery() {
                    delivery.complete(Ok(PortalClaimResult {
                        receipt: receipt.clone(),
                        configuration: None,
                    }));
                }
                self.accept(&id, receipt);
            }
            Outcome::Rejected(error) => {
                if let Some(delivery) = request.claim_delivery() {
                    delivery.complete(Err(delivery_error(error.clone())));
                }
                // These say the store is behind the host.
                let outdated = matches!(error, Failure::Call(CallError::Conflict { .. }));
                let failure = error;
                // SetDesired cannot create. If the room vanished after
                // dispatch (or the revision changed), discard only this
                // optional startup attempt, without a manual-join warning.
                if matches!(&request, Request::StartRememberedRoom(_))
                    && (outdated || failure.code() == Some(ErrorCode::UnknownInstance))
                {
                    self.store.operations.retain(|op| op.request_id != id);
                    self.retained.remove(&id);
                    self.request_resync();
                    return;
                }
                // The kernel is down but the stop is not durable: keep the
                // request for "retry confirm".
                let keep = failure.code() == Some(ErrorCode::LedgerUnavailable);
                self.store
                    .set_operation_status(&id, OperationStatus::Failed(failure));
                match stop_of.filter(|_| keep) {
                    Some(instance) => self.retain_stop(instance, id, submission),
                    None => {
                        self.retained.remove(&id);
                        self.stop_retry.retain(|_, stop| stop != &id);
                        self.forget_on_accept.remove(&id);
                    }
                }
                if outdated {
                    self.request_resync();
                }
            }
            Outcome::Unconfirmed(error) => {
                if let Some(delivery) = request.claim_delivery() {
                    delivery.complete(Err(delivery_error(error.clone())));
                }
                let admin = request.pinned();
                self.store
                    .set_operation_status(&id, OperationStatus::Unconfirmed(error));
                match stop_of {
                    Some(instance) => self.retain_stop(instance, id, submission),
                    None => {
                        self.retained.insert(id, submission);
                    }
                }
                if admin && self.current_connection().is_some() {
                    self.look_up_unconfirmed();
                }
            }
        }
    }

    fn retain_stop(&mut self, instance: InstanceId, id: RequestId, submission: Submission) {
        if let Some(older) = self.stop_retry.insert(instance, id.clone())
            && older != id
        {
            self.retained.remove(&older);
        }
        self.retained.insert(id, submission);
    }

    /// A confirmed stop needs no retry any more.
    fn drop_settled_stops(&mut self) {
        let store = &self.store;
        self.stop_retry.retain(|instance, _| {
            store
                .instance(instance)
                .is_some_and(|entry| entry.condition() != crate::InstanceCondition::Stopped)
        });
    }

    /// After a reconnect: ask (read only) what became of unconfirmed
    /// requests.
    fn look_up_unconfirmed(&mut self) {
        let Some(session) = &self.session else {
            return;
        };
        if self.current_connection().is_none() {
            return;
        }
        let ids: Vec<_> = self
            .store
            .operations
            .iter()
            .filter(|op| matches!(op.status, OperationStatus::Unconfirmed(_)))
            .filter_map(|op| {
                let authority = &self.retained.get(&op.request_id)?.authority;
                authority
                    .permits_store(&self.store)
                    .then(|| (op.request_id.clone(), authority.clone()))
            })
            .collect();
        if ids.is_empty() {
            return;
        }
        let cancel = session.cancel.clone();
        let (client, session, inbox, limit) = (
            session.client.clone(),
            session.id,
            self.inbox.clone(),
            self.config.call_timeout,
        );
        tokio::spawn(cancel.run_until_cancelled_owned(async move {
            for (id, authority) in ids {
                if let Ok(Some(receipt)) =
                    lookup_receipt(client.as_ref(), &authority, &id, limit).await
                {
                    let _ = inbox
                        .send(Msg::LookedUp {
                            session,
                            id,
                            receipt,
                        })
                        .await;
                }
            }
        }));
    }

    // ---------------------------------------------------------- sessions

    fn close_session(&mut self) {
        self.stop_watch();
        self.clear_professional_reads();
        self.relaunching = false;
        if let Some(session) = self.session.take() {
            session.cancel.cancel();
        }
        if let Some((_, task)) = self.in_flight.take() {
            task.abort();
        }
        // Request ids, revisions and retries belong to that host's ledger.
        self.queue.clear();
        self.retained.clear();
        self.stop_retry.clear();
        self.forget_on_accept.clear();
    }

    fn open_session(&mut self, target: HostTarget) {
        self.close_session();
        self.store.reset_host_data();
        self.store.link = HostLink::Connecting;
        self.store.simple_connecting = self.simple_join.as_ref().map(|j| j.instance.clone());
        let client = self.services.clients.connect(&target);
        let id = self.fresh_id();
        let cancel = self.subscriptions.child_token();
        let (resync, resync_rx) = watch::channel(0u64);
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks.push(spawn_cancellable(
            cancel.clone(),
            follow_connection(id, client.clone(), self.inbox.clone()),
        ));
        self.subscription_tasks.push(spawn_cancellable(
            cancel.clone(),
            follow_events(
                id,
                client.clone(),
                resync_rx,
                self.inbox.clone(),
                self.config,
            ),
        ));
        self.session = Some(Session {
            id,
            target,
            client,
            cancel,
            resync,
            observed_connection: None,
        });
    }

    fn request_resync(&mut self) {
        if let Some(session) = &self.session {
            if self.store.sync == SyncState::Synced {
                self.store.sync = SyncState::Stale;
            }
            session.resync.send_modify(|n| *n += 1);
        }
    }

    fn start_launch(&mut self, launch: u64, task: impl Future<Output = Msg> + Send + 'static) {
        if let Some((_, previous)) = self.launch.take() {
            previous.abort();
        }
        let inbox = self.inbox.clone();
        let handle = tokio::spawn(async move {
            let message = task.await;
            let _ = inbox.send(message).await;
        });
        self.launch = Some((launch, handle.abort_handle()));
    }

    fn probe(&mut self) {
        if self.session.is_some() {
            return;
        }
        let launch = self.fresh_id();
        let launcher = self.services.launcher.clone();
        self.start_launch(launch, async move {
            Msg::Probed {
                launch,
                result: launcher.probe().await,
            }
        });
    }

    fn connect(&mut self, mode: HostMode) {
        if self.session.as_ref().is_some_and(|s| s.target.mode == mode)
            && self.store.link == HostLink::Connected
        {
            return;
        }
        self.close_session();
        self.store.reset_host_data();
        self.store.link = HostLink::Launching(mode);
        let launch = self.fresh_id();
        let launcher = self.services.launcher.clone();
        self.start_launch(launch, async move {
            Msg::Launched {
                launch,
                mode,
                result: launcher.ensure(mode).await,
            }
        });
    }

    /// A user host has no service manager: the UI starts it again. An
    /// elevated session host is never restarted on its own (that would be an
    /// unrequested UAC prompt, doc#13 #sequence outcome 3): the UI says it
    /// exited and lets the user connect again or clean up.
    fn relaunch_if_needed(&mut self) {
        let HostLink::Reconnecting { attempt } = self.store.link else {
            return;
        };
        let Some(session) = &self.session else { return };
        if session.target.mode == HostMode::ElevatedSession {
            if !self.exiting
                && attempt >= self.config.relaunch_after
                && !self.store.session_host_exited
            {
                self.store.session_host_exited = true;
                self.dirty = true;
            }
            return;
        }
        if self.exiting
            || self.relaunching
            || session.target.mode != HostMode::User
            || attempt < self.config.relaunch_after
        {
            return;
        }
        self.relaunching = true;
        let (id, inbox) = (session.id, self.inbox.clone());
        let launcher = self.services.launcher.clone();
        let cancel = session.cancel.clone();
        tokio::spawn(cancel.run_until_cancelled_owned(async move {
            let result = launcher.ensure(HostMode::User).await;
            let _ = inbox
                .send(Msg::Relaunched {
                    session: id,
                    result,
                })
                .await;
        }));
    }

    // ------------------------------------------------------------- watch

    fn stop_watch(&mut self) {
        if let Some((_, _, _, cancel)) = self.watch.take() {
            cancel.cancel();
        }
        self.store.watched = None;
        self.watch_epoch = None;
    }

    fn stop_watch_if_not_members_target(&mut self) {
        if self.watch.as_ref().is_some_and(|(_, id, scope, _)| {
            *scope != QueryScope::Members || self.member_watch.as_ref() != Some(id)
        }) {
            self.stop_watch();
        }
    }

    // Visibility intent survives a missing or replaced host session. Query
    // only ready instances, clearing old samples when they stop or reconnect.
    fn refresh_members_watch(&mut self) {
        let target = self
            .member_watch
            .as_ref()
            .filter(|id| {
                self.store.link == HostLink::Connected
                    && self.store.sync == SyncState::Synced
                    && self
                        .store
                        .instance(id)
                        .is_some_and(|e| is_ready(e.condition()))
            })
            .cloned();
        if let Some(id) = target {
            self.start_watch(Some(id), QueryScope::Members);
        } else if self
            .watch
            .as_ref()
            .is_some_and(|(_, _, scope, _)| *scope == QueryScope::Members)
        {
            self.stop_watch();
        }
    }

    /// The watched instance is gone: the reducer dropped its data.
    fn stop_orphaned_watch(&mut self) {
        if self.store.watched.is_none() {
            self.stop_watch();
        }
    }

    fn start_watch(&mut self, instance: Option<InstanceId>, scope: QueryScope) {
        let epoch = instance
            .as_ref()
            .and_then(|id| self.store.instance(id))
            .and_then(|entry| entry.status.as_ref())
            .map(|status| status.epoch);
        if let Some(id) = &instance
            && self.watch_epoch == epoch
            && self
                .watch
                .as_ref()
                .is_some_and(|(_, current, current_scope, _)| {
                    current == id && *current_scope == scope
                })
        {
            return;
        }
        self.stop_watch();
        let (Some(instance), Some(session)) = (instance, &self.session) else {
            return;
        };
        let (client, cancel) = (session.client.clone(), session.cancel.child_token());
        let watch = self.fresh_id();
        self.store.watched = Some(WatchedInstance::new(instance.clone()));
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks.push(spawn_cancellable(
            cancel.clone(),
            poll_queries(
                watch,
                instance.clone(),
                client,
                self.inbox.clone(),
                self.config,
                scope,
            ),
        ));
        self.watch = Some((watch, instance, scope, cancel));
        self.watch_epoch = epoch;
        self.dirty = true;
    }

    fn refresh_pro_watch(&mut self) {
        let target = self
            .pro_watch
            .as_ref()
            .filter(|id| {
                !self.exiting
                    && self.store.link == HostLink::Connected
                    && self.store.sync == SyncState::Synced
                    && self.store.unverified_host.is_none()
                    && self.store.instances.contains_key(*id)
            })
            .cloned();
        if let Some(id) = target {
            self.start_watch(Some(id), QueryScope::All);
        } else if self
            .watch
            .as_ref()
            .is_some_and(|(_, _, scope, _)| *scope == QueryScope::All)
        {
            self.stop_watch();
            self.dirty = true;
        }
    }

    fn on_query(&mut self, kind: QueryKind, result: Result<QueryResponse, Failure>) {
        let epoch = self
            .store
            .watched
            .as_ref()
            .and_then(|w| self.store.instance(&w.id))
            .and_then(|e| e.status.as_ref())
            .map(|s| s.epoch);
        let Some(watched) = self.store.watched.as_mut() else {
            return;
        };
        watched.errors.retain(|(failed, _)| *failed != kind);
        match result {
            Ok(response) => match response.result {
                Some(query_response::Result::Nodes(list)) => watched.nodes = Some(list.nodes),
                Some(query_response::Result::Routes(list)) => watched.routes = Some(list.routes),
                Some(query_response::Result::Traffic(stats)) => {
                    if let Some(epoch) = epoch {
                        watched.throughput.observe(
                            epoch,
                            response.at_unix_ms,
                            Instant::now(),
                            &stats,
                        );
                    } else {
                        watched.throughput.reset();
                    }
                    watched.traffic = Some(stats);
                }
                Some(
                    query_response::Result::LocalNode(_)
                    | query_response::Result::Connections(_)
                    | query_response::Result::ProxySessions(_)
                    | query_response::Result::AclHits(_)
                    | query_response::Result::PortalDevices(_),
                ) => {}
                None if kind == QueryKind::Traffic => watched.throughput.gap(Instant::now()),
                None => {}
            },
            Err(error) => {
                if kind == QueryKind::Traffic {
                    watched.throughput.gap(Instant::now());
                }
                let failure = error;
                if failure.code() == Some(ErrorCode::ManagementUnavailable) {
                    match kind {
                        QueryKind::Nodes => watched.nodes = None,
                        QueryKind::Routes => watched.routes = None,
                        QueryKind::Traffic => watched.traffic = None,
                        QueryKind::Unspecified | QueryKind::AclHits | QueryKind::PortalDevices => {}
                    }
                }
                watched.errors.push((kind, failure));
            }
        }
    }

    // ---------------------------------------------------------- profiles

    fn schedule_save(&mut self) {
        self.profiles.version += 1;
        self.profiles
            .queue
            .send_replace((self.profiles.version, Arc::new(self.store.profiles.clone())));
    }

    fn save_profile(&mut self, instance_id: InstanceId, spec: SecretFreeSpec) {
        if !self.profiles_writable {
            // The load error stays visible; saving now would drop what the
            // unreadable library holds.
            return;
        }
        let profile = Profile {
            instance_id,
            spec: spec.get().clone(),
            updated_at: jiff::Timestamp::now(),
        };
        match self
            .store
            .profiles
            .iter_mut()
            .find(|p| p.instance_id == profile.instance_id)
        {
            Some(existing) => *existing = profile,
            None => self.store.profiles.push(profile),
        }
        self.schedule_save();
    }

    fn delete_profile(&mut self, instance: &InstanceId) {
        if !self.profiles_writable {
            return;
        }
        let before = self.store.profiles.len();
        self.store.profiles.retain(|p| &p.instance_id != instance);
        if self.store.profiles.len() != before {
            self.schedule_save();
        }
    }

    // ---------------------------------------------------------- messages

    fn on_reduced(&mut self, reduced: Reduced) {
        match reduced {
            Reduced::Changed => self.dirty = true,
            Reduced::Ignored => {}
            Reduced::Resync(cause) => {
                tracing::debug!(?cause, "taking a new snapshot");
                self.dirty = true;
                self.request_resync();
            }
        }
    }

    fn on_message(&mut self, message: Msg) {
        match message {
            Msg::Probed { launch, result } => {
                if self.launch.as_ref().is_none_or(|(id, _)| *id != launch) {
                    return;
                }
                self.launch = None;
                self.dirty = true;
                match result {
                    Ok(Some(target)) => self.open_session(target),
                    Ok(None) => self.store.link = HostLink::NoHost,
                    Err(error) => {
                        self.store.link = HostLink::LaunchFailed(LaunchFailure::new(None, &error));
                    }
                }
            }
            Msg::Launched {
                launch,
                mode,
                result,
            } => {
                if self.launch.as_ref().is_none_or(|(id, _)| *id != launch) {
                    return;
                }
                self.launch = None;
                self.dirty = true;
                match result {
                    Ok(target) => self.open_session(target),
                    Err(error) => {
                        self.store.link =
                            HostLink::LaunchFailed(LaunchFailure::new(Some(mode), &error));
                    }
                }
            }
            Msg::Relaunched { session, result } => {
                if !self.session_is(session) {
                    return;
                }
                self.relaunching = false;
                match result {
                    Ok(target) => {
                        if self.session.as_ref().is_some_and(|s| s.target != target) {
                            self.open_session(target);
                            self.dirty = true;
                        }
                    }
                    Err(error) => {
                        let failure = LaunchFailure::new(Some(HostMode::User), &error);
                        self.store.relaunch_failure = Some(failure);
                        self.dirty = true;
                    }
                }
            }
            Msg::Connection {
                session,
                state,
                observed,
            } => {
                if !self.session_is(session) {
                    return;
                }
                if let Some(current) = self.session.as_mut() {
                    current.observed_connection = Some(observed);
                }
                let connected = matches!(&state, ConnectionState::Connected(_));
                // Every new handshake observation advances our connection
                // generation, even for the same run. Do not transfer room
                // creation provenance across that boundary.
                if self.store.link == HostLink::Connected {
                    self.store.simple_create = None;
                    self.dirty = true;
                }
                let reduced = reducer::apply_connection(&mut self.store, state);
                self.clear_professional_reads();
                self.stop_watch();
                if self.store.link == HostLink::Connected {
                    self.store.session_host_exited = false;
                }
                self.on_reduced(reduced);
                if connected {
                    self.store.connection_generation = Some(self.fresh_id());
                    self.look_up_unconfirmed();
                }
                self.relaunch_if_needed();
            }
            Msg::Unverified { session, reason } => {
                if self.session_is(session) && self.store.link != HostLink::Connected {
                    self.store.unverified_host = Some(reason);
                    self.dirty = true;
                }
            }
            // The service answers, but has no role for this account (not an
            // administrator and not on its allow list): retrying cannot help
            // until an administrator adds it, so stop and say what to do.
            Msg::NotAuthorized { session } => {
                let service = self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.target.mode == HostMode::Service);
                if self.session_is(session) && self.store.link != HostLink::Connected && service {
                    self.close_session();
                    self.store.link = HostLink::LaunchFailed(LaunchFailure::new(
                        Some(HostMode::Service),
                        &LaunchError::NotAuthorized,
                    ));
                    self.dirty = true;
                }
            }
            Msg::Snapshot { session, snapshot } => {
                if self.session_is(session) {
                    reducer::apply_snapshot(&mut self.store, *snapshot);
                    self.drop_settled_stops();
                    self.stop_orphaned_watch();
                    self.dirty = true;
                }
            }
            Msg::Event { session, event } => {
                if self.session_is(session) {
                    let reduced = reducer::apply_event(&mut self.store, *event);
                    self.drop_settled_stops();
                    self.stop_orphaned_watch();
                    self.on_reduced(reduced);
                }
            }
            Msg::StreamEnded { session } => {
                if self.session_is(session) && self.store.sync == SyncState::Synced {
                    self.store.sync = SyncState::Stale;
                    self.dirty = true;
                }
            }
            Msg::Finished {
                session,
                id,
                submission,
                outcome,
            } => {
                if !self.session_is(session) {
                    return;
                }
                if self
                    .in_flight
                    .as_ref()
                    .is_some_and(|(current, _)| current == &id)
                {
                    self.in_flight = None;
                }
                let outcome = if matches!(&outcome, Outcome::Accepted(_) | Outcome::Claimed(_))
                    && (self.current_connection().is_none()
                        || !submission.authority.permits_store(&self.store))
                {
                    Outcome::Unconfirmed(Failure::Local(LocalFailure::ReceiptHostChanged))
                } else {
                    outcome
                };
                self.finish(id, *submission, outcome);
                self.dirty = true;
            }
            Msg::LookedUp {
                session,
                id,
                receipt,
            } => {
                let unconfirmed = self
                    .store
                    .operation(&id)
                    .is_some_and(|op| matches!(op.status, OperationStatus::Unconfirmed(_)));
                if self.session_is(session)
                    && unconfirmed
                    && self.current_connection().is_some()
                    && self.retained.get(&id).is_some_and(|submission| {
                        submission.request.receipt_matches(&id, &receipt)
                            && submission.authority.permits_store(&self.store)
                    })
                {
                    self.accept(&id, receipt);
                    self.dirty = true;
                }
            }
            Msg::Queried {
                watch,
                kind,
                result,
            } => {
                if self.current_connection().is_some()
                    && self.watch.as_ref().is_some_and(|(id, instance, _, _)| {
                        *id == watch
                            && self.store.link == HostLink::Connected
                            && self.store.sync == SyncState::Synced
                            && self
                                .store
                                .instance(instance)
                                .and_then(|e| e.status.as_ref())
                                .map(|s| s.epoch)
                                == self.watch_epoch
                    })
                {
                    self.on_query(kind, result);
                    self.dirty = true;
                }
            }
            Msg::TomlImported { id, result } => self.on_toml_imported(id, result),
            Msg::TomlExported { id, result } => self.on_toml_exported(id, result),
            Msg::TimelineItem { watch, item } => self.on_timeline_item(watch, item),
            Msg::TimelineEnded { watch, result } => self.on_timeline_ended(watch, result),
            Msg::RuntimeValidated { preview, result } => self.on_runtime_validated(preview, result),
            Msg::RuntimeStatus { watch, id, result } => self.on_runtime_status(watch, id, result),
            Msg::DiagnosticEnded { watch } => {
                if let Some((id, _, cancel, _)) = &self.diagnostic_task
                    && *id == watch
                {
                    cancel.cancel();
                }
            }
            Msg::DiagnosticQueried {
                watch,
                kind,
                result,
            } => self.on_diagnostic_query(watch, kind, result),
            Msg::Log { watch, result } => {
                if self.current_connection().is_some()
                    && self.log_watch.as_ref().is_some_and(|(id, _)| *id == watch)
                    && let Some(buffer) = self.store.logs.as_mut()
                {
                    match result {
                        Ok(line) => buffer.push(line),
                        Err(error) => buffer.error = Some(error),
                    }
                    self.dirty = true;
                }
            }
            Msg::Cores { load, result } => {
                if self.current_connection().is_some()
                    && self.cores_load.as_ref().is_some_and(|(id, _)| *id == load)
                {
                    self.cores_load = None;
                    self.store.cores = match result {
                        Ok(value) => LoadState::Loaded(value),
                        Err(error) => LoadState::Failed(error),
                    };
                    self.dirty = true;
                }
            }
            Msg::AllowList { load, result } => {
                if self.current_connection().is_some()
                    && self
                        .allow_list_load
                        .as_ref()
                        .is_some_and(|(id, _)| *id == load)
                {
                    self.allow_list_load = None;
                    self.store.allow_list = match result {
                        Ok(value) => LoadState::Loaded(value),
                        Err(error) => LoadState::Failed(error),
                    };
                    self.dirty = true;
                }
            }
            Msg::PublicNodes { load, result } => self.public_nodes_loaded(load, result),
            Msg::Saved { error } => {
                if self.profiles_writable && self.store.profile_error != error {
                    self.store.profile_error = error;
                    self.dirty = true;
                }
            }
        }
    }
}
