//! Frozen client interface (F0): everything the UI and the CLI see of a host.
//! The gRPC implementation lives in `grpc.rs`, `reconnect.rs` and
//! `negotiate.rs` (C1).
use async_trait::async_trait;
use etd_contract::v1::{
    ApplyRequest, ClaimPortalClientRequest, ClaimPortalClientResponse, EndpointQueryRequest,
    GetAllowListResponse, LeaseRelease, ListCoresResponse, PurgeAllDataRequest,
    RegeneratePortalServerKeyRequest, ReleaseLeaseResponse, RemoveInstanceRequest,
    ResolveCandidatesRequest, RetryReclaimRequest, RetryStartRequest, SelectCoreRequest,
    SetAllowListRequest, SetDesiredRequest, StreamLogsRequest,
};
use etd_contract::{
    ErrorDetail, Event, EventCursor, HostSnapshot, InstanceId, LogLine, Negotiated, QueryKind,
    QueryResponse, Receipt, ReclaimReport, RequestId, Revision, Role, capability,
};
use futures_util::stream::BoxStream;
use tokio::sync::watch;

/// Typed failure of a host call.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum CallError {
    /// Major versions differ: the UI enters its "upgrade the service" flow.
    #[error("host speaks contract {host_major}.{host_minor}; the service must be upgraded")]
    VersionMismatch { host_major: u32, host_minor: u32 },
    /// The host's Welcome did not list the capability this call needs.
    #[error("host does not offer capability {0}")]
    Unsupported(String),
    /// The confirmed connection has changed; the guarded mutation was not sent.
    #[error("the connection changed; review the current state and confirm again")]
    SessionChanged,
    /// No connection (yet); the client keeps reconnecting in the background.
    #[error("host unavailable: {0}")]
    Unavailable(String),
    /// The endpoint is served by a process that failed server verification.
    #[error("host process failed verification: {0}")]
    HostNotVerified(String),
    #[error("caller lacks role {required:?}")]
    PermissionDenied { required: Role },
    #[error("administration requires an elevated token")]
    ElevationRequired,
    #[error("revision conflict; current revision is {current}")]
    Conflict { current: Revision },
    #[error("request id reused with different content")]
    RequestIdReused,
    /// Any other rejection, with the host's structured detail.
    #[error("rejected by host: {}", .0.message)]
    Rejected(ErrorDetail),
    /// The call or stream was cancelled locally (shutdown).
    #[error("cancelled")]
    Cancelled,
    /// gRPC or framing failure not covered above.
    #[error("transport error: {0}")]
    Transport(String),
}

/// Connection state, for "host reconnecting" and "upgrade required" hints.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionState {
    Connecting,
    Connected(Box<Negotiated>),
    Reconnecting { attempt: u32 },
    UpgradeRequired { host_major: u32, host_minor: u32 },
    Closed,
}

/// Administrative mutations that require a fresh user confirmation on one
/// observed connection. This is a client-side envelope, not a wire message.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ConfirmedMutation {
    PurgeAllData(PurgeAllDataRequest),
    SetAllowList(SetAllowListRequest),
    SelectCore(SelectCoreRequest),
    ResolveCandidates(ResolveCandidatesRequest),
    RegeneratePortalServerKey(RegeneratePortalServerKeyRequest),
}
/// The UI's whole world. Mutations take the contract request messages; the
/// caller fills `MutationHeader` (a fresh [`new_request_id`] per logical
/// request, reused verbatim on retry).
#[async_trait]
pub trait HostClient: Send + Sync {
    /// Result of the most recent handshake.
    fn negotiated(&self) -> Option<Negotiated>;
    fn connection(&self) -> watch::Receiver<ConnectionState>;
    async fn snapshot(&self) -> Result<HostSnapshot, CallError>;
    /// Events after `after` (or from now). Implementations reconnect and
    /// resume from the last delivered cursor without gaps or duplicates.
    fn subscribe(&self, after: Option<EventCursor>)
    -> BoxStream<'static, Result<Event, CallError>>;
    async fn apply(&self, req: ApplyRequest) -> Result<Receipt, CallError>;
    async fn set_desired(&self, req: SetDesiredRequest) -> Result<Receipt, CallError>;
    async fn remove_instance(&self, req: RemoveInstanceRequest) -> Result<Receipt, CallError>;
    /// Recovers the receipt of a mutation whose reply was lost.
    async fn receipt(&self, request_id: RequestId) -> Result<Option<Receipt>, CallError>;
    async fn query(&self, id: InstanceId, kind: QueryKind) -> Result<QueryResponse, CallError>;
    /// Query on the exact observed connection and a nonzero instance epoch.
    /// The default refuses; it must not fall back to an unguarded legacy query.
    async fn query_at_epoch(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _id: InstanceId,
        _kind: QueryKind,
        _expected_epoch: u64,
    ) -> Result<QueryResponse, CallError> {
        Err(CallError::Unsupported("query.epoch".into()))
    }

    /// CONTROL/ADMIN endpoint diagnostics on the exact observed connection.
    /// A default implementation never sends the Viewer-level Query instead.
    async fn query_endpoints(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: EndpointQueryRequest,
    ) -> Result<QueryResponse, CallError> {
        Err(CallError::Unsupported("query.endpoints".into()))
    }

    /// Read-only configuration classification on the observed connection.
    async fn validate_apply(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::ValidateApplyRequest,
    ) -> Result<etd_contract::v1::ValidateApplyResponse, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::RUNTIME_VALIDATE.into(),
        ))
    }

    /// Submit the confirmed runtime change only on the observed connection.
    /// The default never falls back to Apply or retries against another host.
    async fn apply_runtime(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::ApplyRuntimeRequest,
    ) -> Result<Receipt, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::RUNTIME_APPLY.into(),
        ))
    }

    /// Inspect the realization ticket on the observed connection.
    async fn change_status(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::ChangeStatusRequest,
    ) -> Result<etd_contract::v1::ChangeStatusResponse, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::RUNTIME_STATUS.into(),
        ))
    }

    /// Preview a bounded TOML import on the observed connection; no mutation.
    async fn import_toml(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::ImportTomlRequest,
    ) -> Result<etd_contract::v1::ImportTomlResponse, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::TOML_IMPORT.into(),
        ))
    }

    /// Commit only the typed preview on its observed connection.
    async fn commit_toml_import(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::CommitTomlImportRequest,
    ) -> Result<Receipt, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::TOML_COMMIT.into(),
        ))
    }

    /// Export the host-built portable allowlist at the observed revision.
    async fn export_toml(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::ExportTomlRequest,
    ) -> Result<etd_contract::v1::ExportTomlResponse, CallError> {
        Err(CallError::Unsupported(
            etd_contract::capability::TOML_EXPORT.into(),
        ))
    }

    /// One epoch-bound, observed-session kernel timeline subscription.
    fn stream_kernel_events(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _request: etd_contract::v1::StreamKernelEventsRequest,
    ) -> BoxStream<'static, Result<etd_contract::v1::KernelTimelineItem, CallError>> {
        Box::pin(futures_util::stream::once(async {
            Err(CallError::Unsupported(
                etd_contract::capability::EVENTS_KERNEL.into(),
            ))
        }))
    }

    fn logs(&self, req: StreamLogsRequest) -> BoxStream<'static, Result<LogLine, CallError>>;
    async fn reclaim_report(&self) -> Result<ReclaimReport, CallError>;
    async fn retry_reclaim(&self, req: RetryReclaimRequest) -> Result<Receipt, CallError>;
    /// Manual restart of a GAVE_UP instance (resets the circuit breaker).
    async fn retry_start(&self, req: RetryStartRequest) -> Result<Receipt, CallError>;
    async fn resolve_candidates(&self, req: ResolveCandidatesRequest)
    -> Result<Receipt, CallError>;
    async fn release_lease(
        &self,
        instances: LeaseRelease,
    ) -> Result<ReleaseLeaseResponse, CallError>;
    async fn allow_list(&self) -> Result<GetAllowListResponse, CallError>;
    async fn set_allow_list(&self, req: SetAllowListRequest) -> Result<Receipt, CallError>;
    async fn cores(&self) -> Result<ListCoresResponse, CallError>;
    async fn select_core(&self, req: SelectCoreRequest) -> Result<Receipt, CallError>;
    async fn purge_all_data(&self, req: PurgeAllDataRequest) -> Result<Receipt, CallError>;
    /// Send a confirmed mutation on the connection publication the caller
    /// observed. The caller must pass the receiver captured with its state,
    /// without advancing its seen version after a reconnect.
    ///
    /// The compatibility default rejects a mismatched or changed watch and
    /// delegates to the legacy RPC. It cannot pin a transport: an implementation
    /// that chooses a session inside its legacy RPC may still race reconnect.
    /// Implementations that own a transport must override this method and pin
    /// that exact session before sending. A definite mismatch is SessionChanged,
    /// not an ambiguous transport failure and not permission to retry.
    async fn confirmed_mutation(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ConfirmedMutation,
    ) -> Result<Receipt, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        match request {
            ConfirmedMutation::PurgeAllData(req) => self.purge_all_data(req).await,
            ConfirmedMutation::SetAllowList(req) => self.set_allow_list(req).await,
            ConfirmedMutation::SelectCore(req) => self.select_core(req).await,
            ConfirmedMutation::ResolveCandidates(req) => self.resolve_candidates(req).await,
            ConfirmedMutation::RegeneratePortalServerKey(_) => Err(CallError::Unsupported(
                capability::PORTAL_REGENERATE_KEY.into(),
            )),
        }
    }

    /// Deliver a device configuration only on the confirmed connection. On a lost
    /// reply, recover only the receipt; never replay the claim. Implementations
    /// must pin the observed session before sending. The compatibility default
    /// refuses instead of risking an unpinned request.
    async fn confirmed_claim_portal_client(
        &self,
        _expected: watch::Receiver<ConnectionState>,
        _req: ClaimPortalClientRequest,
    ) -> Result<ClaimPortalClientResponse, CallError> {
        Err(CallError::Unsupported(
            capability::PORTAL_CLAIM_CLIENT.into(),
        ))
    }
}

/// A fresh client-side request id (UUID v4).
pub fn new_request_id() -> RequestId {
    RequestId(uuid::Uuid::new_v4().to_string())
}
