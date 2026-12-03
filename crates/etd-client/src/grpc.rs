//! `GrpcHostClient`: the [`crate::HostClient`] implementation over tonic and
//! an [`etd_ipc::Connector`]; per-call version metadata. Owned by C1.
use crate::{
    CallError, ConfirmedMutation, ConnectionState, HostClient, negotiate,
    reconnect::{self, Session, Shared},
    stub::host_service_client::HostServiceClient,
};
use async_trait::async_trait;
use etd_contract::{
    ErrorCode, ErrorDetail, Event, EventCursor, HostSnapshot, InstanceId, LogLine, Negotiated,
    QueryKind, QueryResponse, Receipt, ReclaimReport, RequestId, Role, SERVICE_NAME,
    VERSION_METADATA_KEY, capability, required_role, v1::*, version_metadata_value,
};
use etd_ipc::{Connector, Endpoint};
use futures_util::{
    future::{Either, select},
    stream::{self, BoxStream},
};
use std::{error::Error as _, future::Future, pin::pin, sync::Arc, time::Duration};
use tokio::{sync::watch, time::timeout};
use tonic::{
    Code, Request, Response, Status, Streaming, metadata::MetadataValue,
    service::interceptor::InterceptedService, transport::Channel,
};
use tonic_prost::prost::Message;

/// Tuning of a [`GrpcHostClient`].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub client_kind: ClientKind,
    /// Client build string, informational only.
    pub build: String,
    /// First reconnect delay; later ones double (plus jitter).
    pub backoff_min: Duration,
    /// Delay ceiling before jitter, which can at most double a delay.
    pub backoff_max: Duration,
    /// A connection that lasted this long resets the backoff.
    pub stable_after: Duration,
    /// Limit for connecting, verifying the host and the handshake together.
    pub connect_timeout: Duration,
    /// Limit for one unary call, and for opening a stream.
    pub request_timeout: Duration,
    /// How long a mutation with a lost reply waits to fetch its receipt.
    pub recovery_timeout: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            client_kind: ClientKind::Desktop,
            build: env!("CARGO_PKG_VERSION").into(),
            backoff_min: Duration::from_millis(200),
            backoff_max: Duration::from_secs(5),
            stable_after: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            recovery_timeout: Duration::from_secs(15),
        }
    }
}

/// Adds the contract version metadata to every call.
#[derive(Clone, Copy)]
pub(crate) struct VersionMetadata;

impl tonic::service::Interceptor for VersionMetadata {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let value = MetadataValue::try_from(version_metadata_value())
            .map_err(|_| Status::internal("invalid contract version metadata"))?;
        request.metadata_mut().insert(VERSION_METADATA_KEY, value);
        Ok(request)
    }
}

pub(crate) type Stub = HostServiceClient<InterceptedService<Channel, VersionMetadata>>;

/// How a call failed, as far as its effect on the host is concerned.
pub(crate) enum Failure {
    /// Never sent, or answered by the host: the outcome is known.
    Definite(CallError),
    /// The reply is missing: the host may or may not have acted.
    Ambiguous(CallError),
}

impl From<Failure> for CallError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Definite(error) | Failure::Ambiguous(error) => error,
        }
    }
}

fn error_detail(status: &Status) -> Option<ErrorDetail> {
    ErrorDetail::decode(status.details())
        .ok()
        .filter(|detail| detail.code() != ErrorCode::Unspecified)
}

/// True for a status which tells of a broken connection or a missing reply
/// rather than of a decision: it carries no [`ErrorDetail`].
pub(crate) fn is_transport(status: &Status) -> bool {
    error_detail(status).is_none()
        && matches!(
            status.code(),
            Code::Unavailable
                | Code::Unknown
                | Code::Internal
                | Code::Cancelled
                | Code::Aborted
                | Code::DeadlineExceeded
        )
}

pub(crate) fn call_error(method: &str, status: &Status) -> CallError {
    let Some(detail) = error_detail(status) else {
        if status.code() == Code::ResourceExhausted && matches!(method, "Query" | "QueryEndpoints")
        {
            return CallError::Rejected(ErrorDetail {
                code: ErrorCode::InstanceBusy as i32,
                message: status.message().to_owned(),
                ..Default::default()
            });
        }
        // A connection that breaks under a call surfaces as `Unknown` with
        // the I/O error as its source.
        let broken = status.code() == Code::Unavailable
            || (status.code() == Code::Unknown && status.source().is_some());
        return if broken {
            CallError::Unavailable(status.message().to_owned())
        } else {
            CallError::Transport(format!("{:?}: {}", status.code(), status.message()))
        };
    };
    match detail.code() {
        // An epoch-pinned diagnostic read is refused if the network changed runs.
        // The same detail on ResourceExhausted is a temporary query-capacity refusal.
        ErrorCode::InstanceBusy
            if status.code() == Code::FailedPrecondition
                && matches!(method, "Query" | "QueryEndpoints") =>
        {
            CallError::SessionChanged
        }
        ErrorCode::VersionMismatch => CallError::VersionMismatch {
            host_major: detail.host_major,
            host_minor: detail.host_minor,
        },
        ErrorCode::PermissionDenied => CallError::PermissionDenied {
            required: required_role(&format!("/{SERVICE_NAME}/{method}"))
                .unwrap_or(Role::Unspecified),
        },
        ErrorCode::ElevationRequired => CallError::ElevationRequired,
        ErrorCode::RevisionConflict => CallError::Conflict {
            current: detail.current_revision,
        },
        ErrorCode::RequestIdReused => CallError::RequestIdReused,
        _ => CallError::Rejected(detail),
    }
}

// CallError is frozen and carries local client deadlines as Unavailable.
// Keep their construction and classification beside the producer, not in UI
// prose matching. The scope is a contract RPC name or the connection attempt.
const DEADLINE_SUFFIX: &str = " timed out";
pub(crate) fn deadline_error(scope: &str) -> CallError {
    CallError::Unavailable(format!("{scope}{DEADLINE_SUFFIX}"))
}

/// True when the client or an unstructured gRPC status reported a deadline.
/// Opaque connection diagnostics are not assumed to be local deadlines.
pub fn is_deadline(error: &CallError) -> bool {
    match error {
        CallError::Unavailable(message) => {
            message.strip_suffix(DEADLINE_SUFFIX).is_some_and(|scope| {
                scope == "connecting"
                    || required_role(&format!("/{SERVICE_NAME}/{scope}")).is_some()
            })
        }
        CallError::Transport(message) => message.starts_with("DeadlineExceeded:"),
        _ => false,
    }
}

fn invalid_diagnostic_request() -> CallError {
    CallError::Rejected(ErrorDetail {
        code: ErrorCode::InvalidSpec as i32,
        message: "invalid diagnostic query".into(),
        ..Default::default()
    })
}

fn invalid_runtime_request() -> CallError {
    CallError::Rejected(ErrorDetail {
        code: ErrorCode::InvalidSpec as i32,
        message: "invalid runtime change request".into(),
        ..Default::default()
    })
}

// The source request buffer remains ours until the RPC ends/cancels.
// Tonic owns the encoded request copy; its buffers cannot be guaranteed
// overwritten. Clear only our own initialized bytes, best effort.
struct PendingToml(String);
impl Drop for PendingToml {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

const TOML_LIMIT: usize = 1024 * 1024;

fn invalid_transfer_request() -> CallError {
    CallError::Rejected(ErrorDetail {
        code: ErrorCode::InvalidSpec as i32,
        message: "invalid portable configuration or timeline request".into(),
        ..Default::default()
    })
}

// Frozen ErrorDetail has no coordinate fields. The approved convention
// carries only fixed field paths and a bounded canonical decimal row.
fn toml_error_features(features: &[String]) -> Vec<String> {
    let mut fields = features.iter().filter_map(|feature| {
        let path = feature.strip_prefix("toml_field=")?;
        matches!(
            path,
            "hostname"
                | "ipv4"
                | "ipv4_cidr"
                | "dhcp"
                | "ipv6"
                | "ipv6_cidr"
                | "peer"
                | "peers"
                | "listeners"
                | "no_listener"
                | "proxy_network"
                | "proxy_cidrs"
                | "port_forward"
                | "port_forwards"
                | "mtu"
                | "flags.mtu"
                | "disable_relay_data"
                | "flags.disable_relay_data"
                | "prefer_peer_relay"
                | "flags.prefer_peer_relay"
        )
        .then_some(feature)
    });
    let mut rows = features.iter().filter_map(|feature| {
        let row = feature.strip_prefix("toml_row=")?;
        let number: usize = row.parse().ok()?;
        ((1..=4096).contains(&number) && number.to_string() == row).then_some(feature)
    });
    let mut result = Vec::new();
    if let Some(field) = fields.next()
        && fields.next().is_none()
    {
        result.push(field.clone());
    }
    if let Some(row) = rows.next()
        && rows.next().is_none()
    {
        result.push(row.clone());
    }
    result
}

// Parser/transport prose can contain the input or an unknown field name.
// Keep the structured code and revision but never expose opaque details.
fn transfer_error(error: CallError, operation: &'static str) -> CallError {
    match error {
        CallError::Rejected(detail) => CallError::Rejected(ErrorDetail {
            code: detail.code,
            current_revision: detail.current_revision,
            host_major: detail.host_major,
            host_minor: detail.host_minor,
            message: "portable configuration or timeline operation rejected".into(),
            features: if matches!(operation, capability::TOML_IMPORT | capability::TOML_EXPORT)
                && detail.code() == ErrorCode::InvalidSpec
            {
                toml_error_features(&detail.features)
            } else {
                Vec::new()
            },
            ..Default::default()
        }),
        CallError::Transport(_) => {
            CallError::Transport("portable configuration or timeline result unavailable".into())
        }
        CallError::Unavailable(_) => {
            CallError::Unavailable("portable configuration or timeline result unavailable".into())
        }
        CallError::HostNotVerified(_) => {
            CallError::HostNotVerified("background service verification failed".into())
        }
        CallError::Unsupported(_) => CallError::Unsupported(operation.into()),
        other => other,
    }
}

fn check_v12_capability(
    negotiated: &Negotiated,
    capability: &str,
    control_only: bool,
) -> Result<(), CallError> {
    if !(matches!(negotiated.role, Role::Control | Role::Admin)
        || (!control_only && negotiated.role == Role::Viewer))
    {
        return Err(CallError::PermissionDenied {
            required: if control_only {
                Role::Control
            } else {
                Role::Viewer
            },
        });
    }
    if negotiated.minor < 2 {
        return Err(CallError::Unsupported(capability.to_owned()));
    }
    negotiate::require(negotiated, capability)
}

fn validate_epoch_query(
    kind: QueryKind,
    epoch: u64,
    response: QueryResponse,
) -> Result<QueryResponse, CallError> {
    use query_response::Result as Wire;
    let matches_kind = matches!(
        (kind, &response.result),
        (QueryKind::Nodes, Some(Wire::Nodes(_)))
            | (QueryKind::Routes, Some(Wire::Routes(_)))
            | (QueryKind::Traffic, Some(Wire::Traffic(_)))
            | (QueryKind::AclHits, Some(Wire::AclHits(_)))
            | (QueryKind::PortalDevices, Some(Wire::PortalDevices(_)))
    );
    if response.epoch != epoch || !matches_kind {
        return Err(CallError::Transport(
            "invalid diagnostic query response".into(),
        ));
    }
    Ok(response)
}

fn validate_endpoint_query(
    kind: EndpointQueryKind,
    peer_id: Option<u32>,
    epoch: u64,
    response: QueryResponse,
) -> Result<QueryResponse, CallError> {
    use query_response::Result as Wire;
    let matches_kind = match (kind, &response.result) {
        (EndpointQueryKind::LocalNode, Some(Wire::LocalNode(_)))
        | (EndpointQueryKind::ProxySessions, Some(Wire::ProxySessions(_))) => true,
        (EndpointQueryKind::Connections, Some(Wire::Connections(list))) => {
            list.items.iter().all(|item| Some(item.peer_id) == peer_id)
        }
        _ => false,
    };
    if response.epoch != epoch || !matches_kind {
        return Err(CallError::Transport(
            "invalid diagnostic query response".into(),
        ));
    }
    Ok(response)
}

/// Runs one call on `session` under the request timeout and the client's
/// lifetime. A transport failure retires the session.
pub(crate) async fn bounded<T>(
    shared: &Shared,
    session: &Session,
    method: &str,
    call: impl Future<Output = Result<Response<T>, Status>>,
) -> Result<T, Failure> {
    let limited = timeout(shared.options.request_timeout, call);
    match shared.closed.run_until_cancelled(limited).await {
        None => Err(Failure::Definite(CallError::Cancelled)),
        Some(Err(_)) => Err(Failure::Ambiguous(deadline_error(method))),
        Some(Ok(Ok(response))) => Ok(response.into_inner()),
        Some(Ok(Err(status))) => {
            let error = call_error(method, &status);
            if error_detail(&status).is_some() {
                return Err(Failure::Definite(error));
            }
            if matches!(status.code(), Code::Unavailable | Code::Unknown) {
                session.lost.cancel();
            }
            Err(if is_transport(&status) {
                Failure::Ambiguous(error)
            } else {
                Failure::Definite(error)
            })
        }
    }
}

// Guard the decoded response until its receipt and confirmed session have
// been checked. This clears our initialized bytes on rejection; transport
// buffers and allocator copies are outside this guard's ownership.
struct PendingDeviceConfig<'a>(&'a mut Vec<u8>);

impl PendingDeviceConfig<'_> {
    fn release(self) -> Vec<u8> {
        std::mem::take(self.0)
    }
}

impl Drop for PendingDeviceConfig<'_> {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&*self.0);
    }
}

fn require_portal(negotiated: &Negotiated, operation: &'static str) -> Result<(), CallError> {
    if negotiated.role != Role::Admin {
        return Err(CallError::PermissionDenied {
            required: Role::Admin,
        });
    }
    if negotiated.minor < 2
        || !matches!(
            negotiated.host_mode,
            etd_contract::HostMode::Service | etd_contract::HostMode::ElevatedSession
        )
    {
        return Err(CallError::Unsupported(operation.into()));
    }
    negotiate::require(negotiated, capability::CONFIG_VPN_PORTAL)?;
    negotiate::require(negotiated, operation)
}

const UNKNOWN_PORTAL_DEVICE: &str = "portal_device=unknown";

/// Whether the host specifically rejected a claim for a device it no longer lists.
pub fn is_unknown_portal_device(detail: &ErrorDetail) -> bool {
    detail.code() == etd_contract::ErrorCode::FeatureRejected
        && matches!(detail.features.as_slice(), [feature] if feature == UNKNOWN_PORTAL_DEVICE)
}

/// Discard free-form device diagnostics before they reach either the caller or operation history.
pub fn redact_portal_error(error: CallError, operation: &'static str) -> CallError {
    match error {
        CallError::Rejected(detail) => CallError::Rejected(ErrorDetail {
            code: detail.code,
            current_revision: detail.current_revision,
            host_major: detail.host_major,
            host_minor: detail.host_minor,
            features: if operation == capability::PORTAL_CLAIM_CLIENT
                && is_unknown_portal_device(&detail)
            {
                vec![UNKNOWN_PORTAL_DEVICE.into()]
            } else {
                Vec::new()
            },
            message: "device operation rejected".into(),
            ..Default::default()
        }),
        CallError::Unavailable(_) => {
            CallError::Unavailable("device operation result unavailable".into())
        }
        CallError::Transport(_) => {
            CallError::Transport("device operation result unavailable".into())
        }
        CallError::HostNotVerified(_) => {
            CallError::HostNotVerified("background service verification failed".into())
        }
        CallError::Unsupported(_) => CallError::Unsupported(operation.into()),
        other @ (CallError::VersionMismatch { .. }
        | CallError::PermissionDenied { .. }
        | CallError::ElevationRequired
        | CallError::Conflict { .. }
        | CallError::RequestIdReused
        | CallError::SessionChanged
        | CallError::Cancelled) => other,
    }
}

/// The [`HostClient`] talking to a real host. It connects in the background
/// and keeps reconnecting until [`close`](Self::close) or drop.
///
/// While there is no connection, calls fail at once; watch
/// [`HostClient::connection`] to wait for one. The event stream instead rides
/// over reconnects. A mutation whose reply is lost fetches its receipt by
/// request id before giving up; it is never re-sent. After an error that
/// leaves the outcome unknown (`Unavailable`, `Transport`), retry with the
/// same request.
pub struct GrpcHostClient {
    shared: Arc<Shared>,
}

macro_rules! unary {
    ($self:ident, $method:literal, $capability:expr, $rpc:ident, $request:expr) => {{
        let session = $self.session($capability)?;
        let mut client = session.client.clone();
        bounded(&$self.shared, &session, $method, client.$rpc($request)).await
    }};
}

macro_rules! pinned_mutation {
    ($self:ident, $session:ident, $method:literal, $rpc:ident, $request:ident) => {{
        let request_id = $request
            .header
            .as_ref()
            .map(|header| RequestId(header.request_id.clone()))
            .unwrap_or_else(|| RequestId(String::new()));
        let mut client = $session.client.clone();
        let reply = bounded(&$self.shared, &$session, $method, client.$rpc($request)).await;
        $self
            .settle(request_id, reply.map(|reply| reply.receipt))
            .await
    }};
}

macro_rules! mutation {
    ($self:ident, $method:literal, $capability:expr, $rpc:ident, $request:ident) => {{
        let session = $self.session(Some($capability))?;
        pinned_mutation!($self, session, $method, $rpc, $request)
    }};
}

impl GrpcHostClient {
    /// Starts connecting to `endpoint`. `connector` verifies the host's
    /// identity on every connection it opens.
    ///
    /// # Panics
    /// Outside a Tokio runtime.
    pub fn new(connector: Arc<dyn Connector>, endpoint: Endpoint, options: ClientOptions) -> Self {
        let shared = Arc::new(Shared::new(options));
        let task = shared.clone();
        tokio::spawn(async move {
            let closed = task.closed.clone();
            closed
                .run_until_cancelled(reconnect::supervise(task, connector, endpoint))
                .await;
        });
        Self { shared }
    }

    /// Ends every stream and pending call with [`CallError::Cancelled`] and
    /// drops the connection.
    pub fn close(&self) {
        self.shared.close();
    }

    fn session(&self, capability: Option<&str>) -> Result<Arc<Session>, CallError> {
        let session = self.shared.current()?;
        if let Some(name) = capability {
            negotiate::require(&session.negotiated, name)?;
        }
        Ok(session)
    }

    /// Pin the transport before checking the caller's observed publication.
    /// A session never dials twice; a later reconnect cannot redirect its RPC.
    fn confirmed_session(
        &self,
        expected: &watch::Receiver<ConnectionState>,
    ) -> Result<Arc<Session>, CallError> {
        let session = self
            .shared
            .current()
            .map_err(|_| CallError::SessionChanged)?;
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(n) if **n == session.negotiated)
            || session.lost.is_cancelled()
        {
            return Err(CallError::SessionChanged);
        }
        Ok(session)
    }

    async fn recover_toml_receipt(&self, id: &RequestId, original: &Negotiated) -> Option<Receipt> {
        reconnect::recover_receipt_if(&self.shared, id, |session| {
            let negotiated = &session.negotiated;
            negotiated.host_mode == original.host_mode
                && negotiated.major == original.major
                && check_v12_capability(negotiated, capability::INSTANCES, false).is_ok()
                && self
                    .shared
                    .current()
                    .is_ok_and(|current| Arc::ptr_eq(&current, session))
        })
        .await
    }

    async fn settle(
        &self,
        request_id: RequestId,
        reply: Result<Option<Receipt>, Failure>,
    ) -> Result<Receipt, CallError> {
        match reply {
            Ok(receipt) => {
                receipt.ok_or_else(|| CallError::Transport("reply carried no receipt".to_owned()))
            }
            Err(Failure::Definite(error)) => Err(error),
            Err(Failure::Ambiguous(error)) => reconnect::recover_receipt(&self.shared, &request_id)
                .await
                .ok_or(error),
        }
    }
}

impl Drop for GrpcHostClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[async_trait]
impl HostClient for GrpcHostClient {
    fn negotiated(&self) -> Option<Negotiated> {
        self.shared.negotiated.lock().unwrap().clone()
    }

    fn connection(&self) -> watch::Receiver<ConnectionState> {
        self.shared.state.subscribe()
    }

    async fn snapshot(&self) -> Result<HostSnapshot, CallError> {
        let reply = unary!(
            self,
            "Snapshot",
            Some(capability::INSTANCES),
            snapshot,
            SnapshotRequest {}
        );
        Ok(reply?)
    }

    fn subscribe(
        &self,
        after: Option<EventCursor>,
    ) -> BoxStream<'static, Result<Event, CallError>> {
        reconnect::subscribe(self.shared.clone(), after)
    }

    async fn apply(&self, req: ApplyRequest) -> Result<Receipt, CallError> {
        let session = self.session(Some(capability::INSTANCES))?;
        // A host must understand every active row, including an explicit
        // understood marker for clearing a previously active 1.2 row.
        let active = req
            .spec
            .as_ref()
            .map(etd_contract::configured_capabilities)
            .unwrap_or_default();
        let batch_b = [
            capability::CONFIG_ACL,
            capability::CONFIG_VPN_PORTAL,
            capability::CONFIG_DNS,
        ];
        for name in active.iter().copied().chain(
            req.understood_config_capabilities
                .iter()
                .map(String::as_str),
        ) {
            if session.negotiated.minor < 2
                && (batch_b.contains(&name) || name == capability::CONFIG_CONSOLE_LOG_LEVEL)
            {
                return Err(CallError::Unsupported(name.to_owned()));
            }
            if batch_b.contains(&name) && active.contains(&name) {
                // Retaining or writing a row needs proof; a marker used only
                // to clear it requires 1.2 but no advertised capability.
                negotiate::require(&session.negotiated, name)?;
                if !req
                    .understood_config_capabilities
                    .iter()
                    .any(|cap| cap == name)
                    || (name == capability::CONFIG_VPN_PORTAL
                        && !matches!(
                            session.negotiated.host_mode,
                            etd_contract::HostMode::Service
                                | etd_contract::HostMode::ElevatedSession
                        ))
                {
                    return Err(CallError::Unsupported(name.to_owned()));
                }
            } else if session.negotiated.minor < 1 {
                negotiate::require(&session.negotiated, name)?;
            }
        }
        let request_id = req
            .header
            .as_ref()
            .map(|header| RequestId(header.request_id.clone()))
            .unwrap_or_else(|| RequestId(String::new()));
        let mut client = session.client.clone();
        let reply = bounded(&self.shared, &session, "Apply", client.apply(req)).await;
        self.settle(request_id, reply.map(|reply| reply.receipt))
            .await
    }

    async fn set_desired(&self, req: SetDesiredRequest) -> Result<Receipt, CallError> {
        mutation!(self, "SetDesired", capability::INSTANCES, set_desired, req)
    }

    async fn remove_instance(&self, req: RemoveInstanceRequest) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "RemoveInstance",
            capability::INSTANCES,
            remove_instance,
            req
        )
    }

    async fn receipt(&self, request_id: RequestId) -> Result<Option<Receipt>, CallError> {
        let request = GetReceiptRequest {
            request_id: request_id.0,
        };
        let reply = unary!(
            self,
            "GetReceipt",
            Some(capability::INSTANCES),
            get_receipt,
            request
        );
        Ok(reply?.receipt)
    }

    async fn query(&self, id: InstanceId, kind: QueryKind) -> Result<QueryResponse, CallError> {
        match kind {
            QueryKind::AclHits => {
                return Err(CallError::Unsupported(capability::QUERY_ACL_HITS.into()));
            }
            QueryKind::PortalDevices => {
                return Err(CallError::Unsupported(
                    capability::QUERY_PORTAL_DEVICES.into(),
                ));
            }
            _ => {}
        }
        let request = QueryRequest {
            expected_epoch: None,
            instance_id: id.0,
            kind: kind as i32,
        };
        let reply = unary!(
            self,
            "Query",
            negotiate::query_capability(kind),
            query,
            request
        );
        Ok(reply?)
    }

    async fn query_at_epoch(
        &self,
        expected: watch::Receiver<ConnectionState>,
        id: InstanceId,
        kind: QueryKind,
        expected_epoch: u64,
    ) -> Result<QueryResponse, CallError> {
        let capability =
            negotiate::query_capability(kind).ok_or_else(invalid_diagnostic_request)?;
        if id.0.is_empty() || expected_epoch == 0 {
            return Err(invalid_diagnostic_request());
        }
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability, false)?;
        let mut client = session.client.clone();
        let result = bounded(
            &self.shared,
            &session,
            "Query",
            client.query(QueryRequest {
                instance_id: id.0,
                kind: kind as i32,
                expected_epoch: Some(expected_epoch),
            }),
        )
        .await;
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        validate_epoch_query(kind, expected_epoch, result?)
    }

    async fn query_endpoints(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: EndpointQueryRequest,
    ) -> Result<QueryResponse, CallError> {
        let kind = request.kind();
        let capability = match kind {
            EndpointQueryKind::LocalNode => capability::QUERY_LOCAL_NODE,
            EndpointQueryKind::Connections => capability::QUERY_CONNECTIONS,
            EndpointQueryKind::ProxySessions => capability::QUERY_PROXY_SESSIONS,
            EndpointQueryKind::Unspecified => return Err(invalid_diagnostic_request()),
        };
        let peer_id = request.peer_id;
        let epoch = request.expected_epoch;
        if request.instance_id.is_empty()
            || epoch == 0
            || peer_id.is_some() != (kind == EndpointQueryKind::Connections)
        {
            return Err(invalid_diagnostic_request());
        }
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability, true)?;
        let mut client = session.client.clone();
        let result = bounded(
            &self.shared,
            &session,
            "QueryEndpoints",
            client.query_endpoints(request),
        )
        .await;
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        validate_endpoint_query(kind, peer_id, epoch, result?)
    }

    async fn validate_apply(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ValidateApplyRequest,
    ) -> Result<ValidateApplyResponse, CallError> {
        if request.instance_id.is_empty() || request.spec.is_none() {
            return Err(invalid_runtime_request());
        }
        let revision = request.expected_revision;
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::RUNTIME_VALIDATE, true)?;
        let mut client = session.client.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "ValidateApply",
            client.validate_apply(request),
        )
        .await;
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        let reply = reply?;
        if reply.revision != revision || reply.mode() == ChangeMode::Unspecified {
            return Err(CallError::Transport("invalid validation response".into()));
        }
        Ok(reply)
    }

    async fn apply_runtime(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ApplyRuntimeRequest,
    ) -> Result<Receipt, CallError> {
        // The app's live_field gate checks the full draft, unchanged config
        // markers and exact running-core proof. The host reclassifies the
        // proposed configuration at commit; this transport cannot infer its
        // effective diff and never falls back to ordinary Apply.
        let proposed = request
            .proposed
            .as_ref()
            .ok_or_else(invalid_runtime_request)?;
        let header = proposed
            .header
            .as_ref()
            .ok_or_else(invalid_runtime_request)?;
        if request.expected_epoch == 0
            || proposed.instance_id.is_empty()
            || proposed.spec.is_none()
            || proposed.desired != Desired::Unspecified as i32
            || header.request_id.is_empty()
        {
            return Err(invalid_runtime_request());
        }
        let id = RequestId(header.request_id.clone());
        let revision = header.expected_revision;
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::RUNTIME_APPLY, true)?;
        let mut client = session.client.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "ApplyRuntime",
            client.apply_runtime(request),
        )
        .await;
        // Reuse the receipt recovery path, never resend a live patch.
        let receipt = self
            .settle(id.clone(), reply.map(|reply| reply.receipt))
            .await?;
        if receipt.request_id != id.0
            || receipt.ticket.is_empty()
            || revision.checked_add(1) != Some(receipt.revision)
        {
            return Err(CallError::Transport("invalid runtime receipt".into()));
        }
        Ok(receipt)
    }

    async fn change_status(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ChangeStatusRequest,
    ) -> Result<ChangeStatusResponse, CallError> {
        if request.ticket.is_empty() {
            return Err(invalid_runtime_request());
        }
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::RUNTIME_STATUS, false)?;
        let mut client = session.client.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "ChangeStatus",
            client.change_status(request),
        )
        .await;
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        let reply = reply?;
        if reply.state() == Realization::Unspecified
            || reply.instance_id.is_empty()
            || reply.epoch == 0
            || reply.revision == 0
        {
            return Err(CallError::Transport(
                "invalid change status response".into(),
            ));
        }
        Ok(reply)
    }

    async fn import_toml(
        &self,
        expected: watch::Receiver<ConnectionState>,
        mut request: ImportTomlRequest,
    ) -> Result<ImportTomlResponse, CallError> {
        let source = PendingToml(std::mem::take(&mut request.toml));
        if request.instance_id.is_empty() || source.0.len() > TOML_LIMIT {
            return Err(invalid_transfer_request());
        }
        let revision = request.expected_revision;
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::TOML_IMPORT, true)?;
        let mut client = session.client.clone();
        request.toml = source.0.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "ImportToml",
            client.import_toml(request),
        )
        .await;
        drop(source);
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        let response = reply.map_err(|err| transfer_error(err.into(), capability::TOML_IMPORT))?;
        if response.revision != revision || response.patch.is_none() {
            return Err(CallError::Transport(
                "invalid import preview response".into(),
            ));
        }
        Ok(response)
    }

    async fn commit_toml_import(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: CommitTomlImportRequest,
    ) -> Result<Receipt, CallError> {
        let header = request
            .header
            .as_ref()
            .ok_or_else(invalid_transfer_request)?;
        if request.instance_id.is_empty() || request.patch.is_none() || header.request_id.is_empty()
        {
            return Err(invalid_transfer_request());
        }
        let id = RequestId(header.request_id.clone());
        let revision = header.expected_revision;
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::TOML_COMMIT, true)?;
        let mut client = session.client.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "CommitTomlImport",
            client.commit_toml_import(request),
        )
        .await;
        let receipt = match reply {
            Ok(reply) => reply
                .receipt
                .ok_or_else(|| CallError::Transport("reply carried no receipt".into())),
            Err(Failure::Definite(error)) => Err(error),
            Err(Failure::Ambiguous(error)) => {
                // Shared reconnects only on this client's verified target.
                // Permit metadata recovery across a host restart, not a
                // different host mode, obsolete minor or unauthorized role.
                self.recover_toml_receipt(&id, &session.negotiated)
                    .await
                    .ok_or(error)
            }
        }
        .map_err(|err| transfer_error(err, capability::TOML_COMMIT))?;
        if receipt.request_id != id.0
            || receipt.ticket.is_empty()
            || revision.checked_add(1) != Some(receipt.revision)
        {
            return Err(CallError::Transport("invalid TOML commit receipt".into()));
        }
        Ok(receipt)
    }

    async fn export_toml(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ExportTomlRequest,
    ) -> Result<ExportTomlResponse, CallError> {
        if request.instance_id.is_empty() {
            return Err(invalid_transfer_request());
        }
        let revision = request.expected_revision;
        let session = self.confirmed_session(&expected)?;
        check_v12_capability(&session.negotiated, capability::TOML_EXPORT, true)?;
        let mut client = session.client.clone();
        let reply = bounded(
            &self.shared,
            &session,
            "ExportToml",
            client.export_toml(request),
        )
        .await;
        if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
            return Err(CallError::SessionChanged);
        }
        let response = reply.map_err(|err| transfer_error(err.into(), capability::TOML_EXPORT))?;
        if response.revision != revision || response.toml.len() > TOML_LIMIT {
            return Err(CallError::Transport("invalid export response".into()));
        }
        Ok(response)
    }

    fn stream_kernel_events(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: StreamKernelEventsRequest,
    ) -> BoxStream<'static, Result<KernelTimelineItem, CallError>> {
        let session = (|| {
            if request.instance_id.is_empty()
                || request.expected_epoch == 0
                || request.after.as_ref().is_some_and(|cursor| {
                    cursor.instance_id != request.instance_id
                        || cursor.stream_id.is_empty()
                        || cursor.epoch == 0
                })
            {
                return Err(invalid_transfer_request());
            }
            let session = self.confirmed_session(&expected)?;
            check_v12_capability(&session.negotiated, capability::EVENTS_KERNEL, false)?;
            Ok(session)
        })();
        let shared = self.shared.clone();
        Box::pin(stream::unfold(
            Some(TimelineStream::Opening(
                session,
                Box::new(request),
                expected,
            )),
            move |state| {
                let shared = shared.clone();
                async move { next_timeline(shared, state?).await }
            },
        ))
    }

    // Log lines have no cursor, so a broken stream is reported instead of
    // being resumed: resuming would repeat or drop lines.
    fn logs(&self, req: StreamLogsRequest) -> BoxStream<'static, Result<LogLine, CallError>> {
        let start = self.session(Some(capability::LOGS));
        let logs = Logs::Opening(start, Box::new(req));
        let shared = self.shared.clone();
        Box::pin(stream::unfold(Some(logs), move |state| {
            let shared = shared.clone();
            async move { next_log(shared, state?).await }
        }))
    }

    async fn reclaim_report(&self) -> Result<ReclaimReport, CallError> {
        let reply = unary!(
            self,
            "GetReclaimReport",
            Some(capability::RECLAIM),
            get_reclaim_report,
            GetReclaimReportRequest {}
        );
        Ok(reply?)
    }

    async fn retry_reclaim(&self, req: RetryReclaimRequest) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "RetryReclaim",
            capability::RECLAIM,
            retry_reclaim,
            req
        )
    }

    async fn retry_start(&self, req: RetryStartRequest) -> Result<Receipt, CallError> {
        mutation!(self, "RetryStart", capability::INSTANCES, retry_start, req)
    }

    async fn resolve_candidates(
        &self,
        req: ResolveCandidatesRequest,
    ) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "ResolveCandidates",
            capability::RECLAIM_CANDIDATES,
            resolve_candidates,
            req
        )
    }

    async fn release_lease(
        &self,
        instances: LeaseRelease,
    ) -> Result<ReleaseLeaseResponse, CallError> {
        let request = ReleaseLeaseRequest {
            instances: instances as i32,
        };
        let reply = unary!(
            self,
            "ReleaseLease",
            Some(capability::LEASE),
            release_lease,
            request
        );
        Ok(reply?)
    }

    async fn allow_list(&self) -> Result<GetAllowListResponse, CallError> {
        let reply = unary!(
            self,
            "GetAllowList",
            Some(capability::ADMIN_ALLOW_LIST),
            get_allow_list,
            GetAllowListRequest {}
        );
        Ok(reply?)
    }

    async fn set_allow_list(&self, req: SetAllowListRequest) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "SetAllowList",
            capability::ADMIN_ALLOW_LIST,
            set_allow_list,
            req
        )
    }

    async fn cores(&self) -> Result<ListCoresResponse, CallError> {
        let reply = unary!(
            self,
            "ListCores",
            Some(capability::ADMIN_CORES),
            list_cores,
            ListCoresRequest {}
        );
        Ok(reply?)
    }

    async fn select_core(&self, req: SelectCoreRequest) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "SelectCore",
            capability::ADMIN_CORES,
            select_core,
            req
        )
    }

    async fn purge_all_data(&self, req: PurgeAllDataRequest) -> Result<Receipt, CallError> {
        mutation!(
            self,
            "PurgeAllData",
            capability::ADMIN_PURGE,
            purge_all_data,
            req
        )
    }

    async fn confirmed_mutation(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ConfirmedMutation,
    ) -> Result<Receipt, CallError> {
        let session = self.confirmed_session(&expected)?;
        match request {
            ConfirmedMutation::PurgeAllData(req) => {
                negotiate::require(&session.negotiated, capability::ADMIN_PURGE)?;
                pinned_mutation!(self, session, "PurgeAllData", purge_all_data, req)
            }
            ConfirmedMutation::SetAllowList(req) => {
                negotiate::require(&session.negotiated, capability::ADMIN_ALLOW_LIST)?;
                pinned_mutation!(self, session, "SetAllowList", set_allow_list, req)
            }
            ConfirmedMutation::SelectCore(req) => {
                negotiate::require(&session.negotiated, capability::ADMIN_CORES)?;
                pinned_mutation!(self, session, "SelectCore", select_core, req)
            }
            ConfirmedMutation::ResolveCandidates(req) => {
                negotiate::require(&session.negotiated, capability::RECLAIM_CANDIDATES)?;
                pinned_mutation!(self, session, "ResolveCandidates", resolve_candidates, req)
            }
            ConfirmedMutation::RegeneratePortalServerKey(req) => {
                require_portal(&session.negotiated, capability::PORTAL_REGENERATE_KEY)?;
                let id = req
                    .header
                    .as_ref()
                    .map(|header| header.request_id.clone())
                    .unwrap_or_default();
                if id.is_empty() {
                    return Err(CallError::Transport(
                        "device operation requires a request id".into(),
                    ));
                }
                let receipt = pinned_mutation!(
                    self,
                    session,
                    "RegeneratePortalServerKey",
                    regenerate_portal_server_key,
                    req
                )
                .map_err(|err| redact_portal_error(err, capability::PORTAL_REGENERATE_KEY))?;
                if receipt.request_id != id {
                    return Err(CallError::Transport(
                        "device operation returned no matching receipt".into(),
                    ));
                }
                Ok(receipt)
            }
        }
    }

    async fn confirmed_claim_portal_client(
        &self,
        expected: watch::Receiver<ConnectionState>,
        req: ClaimPortalClientRequest,
    ) -> Result<ClaimPortalClientResponse, CallError> {
        let session = self.confirmed_session(&expected)?;
        require_portal(&session.negotiated, capability::PORTAL_CLAIM_CLIENT)?;
        let id = RequestId(
            req.header
                .as_ref()
                .map(|header| header.request_id.clone())
                .unwrap_or_default(),
        );
        if id.0.is_empty() {
            return Err(CallError::Transport(
                "device operation requires a request id".into(),
            ));
        }
        let mut client = session.client.clone();
        match bounded(
            &self.shared,
            &session,
            "ClaimPortalClient",
            client.claim_portal_client(req),
        )
        .await
        {
            Ok(mut response) => {
                let configuration = PendingDeviceConfig(&mut response.client_config_utf8);
                if !response
                    .receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.request_id == id.0)
                {
                    return Err(CallError::Transport(
                        "device operation returned no matching receipt".into(),
                    ));
                }
                if session.lost.is_cancelled() || expected.has_changed().unwrap_or(true) {
                    drop(configuration);
                    response.client_config_utf8.clear();
                } else {
                    // Only a valid response transfers ownership to the caller.
                    response.client_config_utf8 = configuration.release();
                }
                Ok(response)
            }
            Err(Failure::Definite(error)) => {
                Err(redact_portal_error(error, capability::PORTAL_CLAIM_CLIENT))
            }
            Err(Failure::Ambiguous(error)) => {
                // A receipt is metadata only. Never reissue the claim, even
                // when the background service reports no receipt.
                reconnect::recover_receipt(&self.shared, &id)
                    .await
                    .map(|receipt| ClaimPortalClientResponse {
                        receipt: Some(receipt),
                        client_config_utf8: Vec::new(),
                    })
                    .ok_or_else(|| redact_portal_error(error, capability::PORTAL_CLAIM_CLIENT))
            }
        }
    }
}

enum TimelineStream {
    Opening(
        Result<Arc<Session>, CallError>,
        Box<StreamKernelEventsRequest>,
        watch::Receiver<ConnectionState>,
    ),
    Open {
        session: Arc<Session>,
        items: Box<Streaming<KernelTimelineItem>>,
        expected: watch::Receiver<ConnectionState>,
        instance: String,
        epoch: u64,
    },
}

fn valid_timeline_item(
    item: &KernelTimelineItem,
    stream: &str,
    instance: &str,
    epoch: u64,
) -> bool {
    use kernel_timeline_item::Payload;
    let Some(cursor) = &item.cursor else {
        return false;
    };
    if item.encoded_len() > 256
        || cursor.stream_id != stream
        || cursor.instance_id != instance
        || cursor.epoch != epoch
    {
        return false;
    }
    match &item.payload {
        Some(Payload::Event(event)) => {
            let peer = matches!(
                event.kind(),
                TimelineKind::PeerUp
                    | TimelineKind::PeerDown
                    | TimelineKind::ConnectionUp
                    | TimelineKind::ConnectionDown
            );
            event.kind() != TimelineKind::Unspecified
                && peer == event.peer_id.is_some()
                && cursor.seq != 0
        }
        Some(Payload::Gap(gap)) => {
            gap.reason() != GapReason::Unspecified
                && (gap.reason() != GapReason::UpstreamRollover || cursor.seq != 0)
        }
        None => false,
    }
}

async fn next_timeline(
    shared: Arc<Shared>,
    mut state: TimelineStream,
) -> Option<(
    Result<KernelTimelineItem, CallError>,
    Option<TimelineStream>,
)> {
    loop {
        state = match state {
            TimelineStream::Opening(Err(error), _, _) => return Some((Err(error), None)),
            TimelineStream::Opening(Ok(session), request, mut expected) => {
                if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
                    return Some((Err(CallError::SessionChanged), None));
                }
                let instance = request.instance_id.clone();
                let epoch = request.expected_epoch;
                let mut client = session.client.clone();
                let reply = tokio::select! {
                    biased;
                    _ = expected.changed() => return Some((Err(CallError::SessionChanged), None)),
                    _ = session.lost.cancelled() => return Some((Err(CallError::SessionChanged), None)),
                    reply = bounded(&shared, &session, "StreamKernelEvents", client.stream_kernel_events(*request)) => reply,
                };
                match reply {
                    Ok(items) => TimelineStream::Open {
                        session,
                        items: Box::new(items),
                        expected,
                        instance,
                        epoch,
                    },
                    Err(error) => {
                        return Some((
                            Err(transfer_error(error.into(), capability::EVENTS_KERNEL)),
                            None,
                        ));
                    }
                }
            }
            TimelineStream::Open {
                session,
                mut items,
                mut expected,
                instance,
                epoch,
            } => {
                if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
                    return Some((Err(CallError::SessionChanged), None));
                }
                let received = tokio::select! {
                    biased;
                    _ = shared.closed.cancelled() => return Some((Err(CallError::Cancelled), None)),
                    _ = session.lost.cancelled() => return Some((Err(CallError::SessionChanged), None)),
                    _ = expected.changed() => return Some((Err(CallError::SessionChanged), None)),
                    received = items.message() => received,
                };
                if expected.has_changed().unwrap_or(true) || session.lost.is_cancelled() {
                    return Some((Err(CallError::SessionChanged), None));
                }
                return match received {
                    Ok(Some(item))
                        if valid_timeline_item(
                            &item,
                            &session.negotiated.stream_id,
                            &instance,
                            epoch,
                        ) =>
                    {
                        Some((
                            Ok(item),
                            Some(TimelineStream::Open {
                                session,
                                items,
                                expected,
                                instance,
                                epoch,
                            }),
                        ))
                    }
                    Ok(Some(_)) => Some((
                        Err(CallError::Rejected(ErrorDetail {
                            code: ErrorCode::InvalidSpec as i32,
                            message: "invalid kernel timeline item".into(),
                            ..Default::default()
                        })),
                        None,
                    )),
                    Ok(None) => None,
                    Err(status) => Some((
                        Err(transfer_error(
                            call_error("StreamKernelEvents", &status),
                            capability::EVENTS_KERNEL,
                        )),
                        None,
                    )),
                };
            }
        };
    }
}

enum Logs {
    Opening(Result<Arc<Session>, CallError>, Box<StreamLogsRequest>),
    Open(Arc<Session>, Box<Streaming<LogLine>>),
}

async fn next_log(
    shared: Arc<Shared>,
    mut logs: Logs,
) -> Option<(Result<LogLine, CallError>, Option<Logs>)> {
    loop {
        logs = match logs {
            Logs::Opening(Err(error), _) => return Some((Err(error), None)),
            Logs::Opening(Ok(session), request) => {
                let mut client = session.client.clone();
                let call = client.stream_logs(*request);
                match bounded(&shared, &session, "StreamLogs", call).await {
                    Ok(lines) => Logs::Open(session, Box::new(lines)),
                    Err(failure) => return Some((Err(failure.into()), None)),
                }
            }
            Logs::Open(session, mut lines) => {
                let received = {
                    let message = pin!(lines.message());
                    let closed = pin!(shared.closed.cancelled());
                    match select(closed, message).await {
                        Either::Left(_) => return Some((Err(CallError::Cancelled), None)),
                        Either::Right((received, _)) => received,
                    }
                };
                return match received {
                    Ok(Some(line)) => Some((Ok(line), Some(Logs::Open(session, lines)))),
                    Ok(None) => None,
                    Err(status) => {
                        let error = if is_transport(&status) {
                            CallError::Unavailable(status.message().to_owned())
                        } else {
                            call_error("StreamLogs", &status)
                        };
                        Some((Err(error), None))
                    }
                };
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_testkit::scripted_server::ScriptedHost;

    #[tokio::test]
    async fn toml_receipt_rechecks_authority_on_delivery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let host = ScriptedHost::start();
        host.edit_welcome(|welcome| {
            welcome.minor = 2;
            welcome.capabilities.push(capability::TOML_COMMIT.into());
        });
        let client = GrpcHostClient::new(
            host.connector(),
            ScriptedHost::endpoint(),
            ClientOptions::default(),
        );
        let mut observed = client.connection();
        tokio::time::timeout(
            Duration::from_secs(20),
            observed.wait_for(|state| matches!(state, ConnectionState::Connected(_))),
        )
        .await
        .unwrap()
        .unwrap();
        let id = RequestId("fixture".into());
        let accepted = client
            .commit_toml_import(
                observed,
                CommitTomlImportRequest {
                    instance_id: "fixture".into(),
                    header: Some(MutationHeader {
                        request_id: id.0.clone(),
                        expected_revision: 0,
                    }),
                    patch: Some(TomlPatch {
                        mtu: Some(1400),
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(accepted.request_id, id.0);
        let checks = AtomicUsize::new(0);
        // Model authority being lost between the metadata request and its
        // delivery; a matching durable receipt must no longer be returned.
        let recovered = reconnect::recover_receipt_if(&client.shared, &id, |_| {
            checks.fetch_add(1, Ordering::SeqCst) == 0
        })
        .await;
        assert!(recovered.is_none());
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert_eq!(host.count("GetReceipt"), 1);
        assert_eq!(host.count("CommitTomlImport"), 1);
    }

    #[test]
    fn toml_error_coordinates_only_preserve_fixed_fields_and_canonical_rows() {
        let details = ErrorDetail {
            code: ErrorCode::InvalidSpec as i32,
            message: "fixture-context".into(),
            features: vec![
                "toml_field=peers".into(),
                "toml_row=4096".into(),
                "fixture-context".into(),
            ],
            ..Default::default()
        };
        let CallError::Rejected(safe) =
            transfer_error(CallError::Rejected(details), capability::TOML_IMPORT)
        else {
            unreachable!()
        };
        assert_eq!(safe.features, ["toml_field=peers", "toml_row=4096"]);
        assert!(!format!("{safe:?}").contains("fixture-context"));
        assert!(
            toml_error_features(&[
                "toml_field=unknown".into(),
                "toml_row=4097".into(),
                "toml_row=01".into()
            ])
            .is_empty()
        );
    }

    #[test]
    fn timeline_wire_shape_checks_namespace_kind_and_bound() {
        let mut item = KernelTimelineItem {
            cursor: Some(KernelCursor {
                stream_id: "fixture".into(),
                instance_id: "room".into(),
                epoch: 8,
                seq: 1,
            }),
            payload: Some(kernel_timeline_item::Payload::Event(KernelTimelineEvent {
                kind: TimelineKind::PeerUp as i32,
                peer_id: Some(7),
                at_unix_ms: 0,
            })),
        };
        assert!(valid_timeline_item(&item, "fixture", "room", 8));
        assert!(!valid_timeline_item(&item, "fixture", "room", 9));
        assert!(!valid_timeline_item(&item, "fixture", "other", 8));
        let Some(kernel_timeline_item::Payload::Event(event)) = &mut item.payload else {
            unreachable!()
        };
        event.peer_id = None;
        assert!(!valid_timeline_item(&item, "fixture", "room", 8));
        item.payload = Some(kernel_timeline_item::Payload::Gap(TimelineGap {
            reason: GapReason::Retention as i32,
        }));
        item.cursor.as_mut().unwrap().stream_id = "x".repeat(300);
        assert!(!valid_timeline_item(&item, &"x".repeat(300), "room", 8));
    }

    #[test]
    fn undispatched_device_configuration_is_cleared_on_guard_drop() {
        let mut bytes = vec![1, 2, 3, 4];
        drop(PendingDeviceConfig(&mut bytes));
        assert_eq!(bytes, [0; 4]);

        let mut bytes = vec![1, 2, 3, 4];
        let exported = PendingDeviceConfig(&mut bytes).release();
        assert!(bytes.is_empty());
        assert_eq!(exported, [1, 2, 3, 4]);
    }

    #[test]
    fn diagnostic_query_role_minor_capability_and_response_shape_fail_closed() {
        use query_response::Result as Wire;
        let mut negotiated = Negotiated {
            major: etd_contract::VERSION_MAJOR,
            minor: 2,
            capabilities: vec![
                capability::QUERY_ACL_HITS.into(),
                capability::QUERY_LOCAL_NODE.into(),
            ],
            role: Role::Viewer,
            host_mode: etd_contract::HostMode::Service,
            host_phase: etd_contract::HostPhase::Serving,
            host_build: String::new(),
            stream_id: "fixture".into(),
        };
        assert!(check_v12_capability(&negotiated, capability::QUERY_ACL_HITS, false).is_ok());
        assert!(matches!(
            check_v12_capability(&negotiated, capability::QUERY_LOCAL_NODE, true),
            Err(CallError::PermissionDenied {
                required: Role::Control
            })
        ));
        negotiated.role = Role::Control;
        assert!(check_v12_capability(&negotiated, capability::QUERY_LOCAL_NODE, true).is_ok());
        assert!(matches!(
            check_v12_capability(&negotiated, capability::QUERY_CONNECTIONS, true),
            Err(CallError::Unsupported(_))
        ));
        negotiated.minor = 1;
        assert!(matches!(
            check_v12_capability(&negotiated, capability::QUERY_LOCAL_NODE, true),
            Err(CallError::Unsupported(_))
        ));

        let payload = |epoch, result| QueryResponse {
            epoch,
            result: Some(result),
            ..Default::default()
        };
        assert!(
            validate_epoch_query(
                QueryKind::AclHits,
                4,
                payload(4, Wire::AclHits(AclHitList::default()))
            )
            .is_ok()
        );
        assert!(
            validate_epoch_query(
                QueryKind::AclHits,
                4,
                payload(4, Wire::LocalNode(LocalNode::default()))
            )
            .is_err()
        );
        assert!(
            validate_epoch_query(
                QueryKind::AclHits,
                4,
                payload(3, Wire::AclHits(AclHitList::default()))
            )
            .is_err()
        );
        assert!(
            validate_endpoint_query(
                EndpointQueryKind::Connections,
                Some(7),
                4,
                payload(
                    4,
                    Wire::Connections(ConnectionList {
                        items: vec![ConnectionDetail {
                            peer_id: 8,
                            ..Default::default()
                        }],
                    })
                )
            )
            .is_err()
        );
    }

    #[test]
    fn only_query_capacity_errors_are_classified_as_busy() {
        let status = Status::resource_exhausted("capacity");
        for method in ["Query", "QueryEndpoints"] {
            assert!(
                matches!(call_error(method, &status), CallError::Rejected(d) if d.code() == ErrorCode::InstanceBusy)
            );
        }
        let detail = ErrorDetail {
            code: ErrorCode::InstanceBusy as i32,
            ..Default::default()
        };
        for method in ["Query", "QueryEndpoints"] {
            let busy =
                etd_testkit::scripted_server::rejection(Code::ResourceExhausted, detail.clone());
            let switched =
                etd_testkit::scripted_server::rejection(Code::FailedPrecondition, detail.clone());
            assert!(matches!(call_error(method, &busy), CallError::Rejected(d) if d == detail));
            assert!(matches!(
                call_error(method, &switched),
                CallError::SessionChanged
            ));
            assert!(
                matches!(call_error("Apply", &switched), CallError::Rejected(d) if d == detail)
            );
        }
        assert!(matches!(
            call_error("Apply", &status),
            CallError::Transport(_)
        ));
    }

    #[test]
    fn deadline_classifier_recognizes_the_client_producers_and_not_opaque_disconnects() {
        for scope in [
            "connecting",
            "Apply",
            "Snapshot",
            "SelectCore",
            "GetReceipt",
        ] {
            assert!(is_deadline(&deadline_error(scope)), "{scope}");
        }
        assert!(is_deadline(&call_error(
            "Apply",
            &Status::deadline_exceeded("expired")
        )));
        assert!(!is_deadline(&CallError::Unavailable(
            "connection lost".into()
        )));
        assert!(!is_deadline(&CallError::Unavailable(
            "another operation timed out".into()
        )));
        assert!(!is_deadline(&CallError::Transport(
            "Internal: framing".into()
        )));
    }

    #[tokio::test]
    async fn confirmed_mutation_checks_the_pinned_session_not_only_the_watch() {
        let host = ScriptedHost::start();
        let live = GrpcHostClient::new(
            host.connector(),
            ScriptedHost::endpoint(),
            ClientOptions::default(),
        );
        let mut connection = live.connection();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            connection.wait_for(|state| matches!(state, ConnectionState::Connected(_))),
        )
        .await
        .unwrap()
        .unwrap();
        let session = live.shared.current().unwrap();

        // Model a link/state publication mismatch. The default trait body
        // would pass the unchanged connected watch and call the legacy RPC.
        // The real override must also inspect the pinned transport.
        let shared = Arc::new(Shared::new(ClientOptions::default()));
        let mut old = session.negotiated.clone();
        old.stream_id = "previous-run".into();
        shared
            .state
            .send_replace(ConnectionState::Connected(Box::new(old)));
        shared.link.send_replace(reconnect::Link::Up(session));
        let client = GrpcHostClient { shared };
        let observed = client.connection();
        assert!(matches!(
            client
                .confirmed_mutation(
                    observed,
                    ConfirmedMutation::PurgeAllData(PurgeAllDataRequest {
                        header: Some(MutationHeader {
                            request_id: "guarded".into(),
                            expected_revision: 0
                        }),
                        confirm: true,
                    })
                )
                .await,
            Err(CallError::SessionChanged)
        ));
        assert_eq!(host.count("PurgeAllData"), 0);
        assert!(host.executed().is_empty());
    }
}
