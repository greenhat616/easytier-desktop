//! Fake `etd_client::HostClient`. Owned by A1.
//!
//! Behaves like the real client where application logic depends on it:
//! calls fail at once without a connection, mutations are idempotent by
//! request id and check the expected revision, and the event stream resumes
//! from a cursor. Tests script lost replies and rejections, and may inject
//! events the real host would never send (duplicates, gaps).
use async_trait::async_trait;
use etd_client::{CallError, ConfirmedMutation, ConnectionState, HostClient};
use etd_contract::v1::{event, *};
use etd_contract::{
    Event, EventCursor, HostMode, HostPhase, HostSnapshot, InstanceId, LogLine, Negotiated,
    QueryKind, QueryResponse, Receipt, ReclaimReport, RequestId, Role, VERSION_MAJOR,
    VERSION_MINOR, capability,
};
use futures_util::stream::{self, BoxStream, StreamExt};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, MutexGuard},
};
use tokio::sync::{mpsc, oneshot, watch};

/// A call the fake received. Contains whatever the caller sent, secrets
/// included, so that tests can assert on them.
#[derive(Debug, Clone, PartialEq)]
pub enum HostCall {
    Snapshot,
    Subscribe(Option<EventCursor>),
    Apply(Box<ApplyRequest>),
    ValidateApply(Box<ValidateApplyRequest>),
    ApplyRuntime(Box<ApplyRuntimeRequest>),
    ImportToml {
        instance_id: String,
        expected_revision: u64,
        bytes: usize,
    },
    CommitTomlImport(Box<CommitTomlImportRequest>),
    ExportToml(ExportTomlRequest),
    KernelTimeline(StreamKernelEventsRequest),
    ChangeStatus(ChangeStatusRequest),
    SetDesired(SetDesiredRequest),
    RemoveInstance(RemoveInstanceRequest),
    RetryReclaim(RetryReclaimRequest),
    RetryStart(RetryStartRequest),
    ResolveCandidates(ResolveCandidatesRequest),
    Receipt(RequestId),
    Query(InstanceId, QueryKind),
    QueryAtEpoch(QueryRequest),
    QueryEndpoints(EndpointQueryRequest),
    ReleaseLease(LeaseRelease),
    Logs(StreamLogsRequest),
    Cores,
    AllowList,
    SelectCore(SelectCoreRequest),
    SetAllowList(SetAllowListRequest),
    PurgeAllData(PurgeAllDataRequest),
    ClaimPortalClient(ClaimPortalClientRequest),
    RegeneratePortalServerKey(RegeneratePortalServerKeyRequest),
}

impl HostCall {
    pub fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::Apply(_)
                | Self::ApplyRuntime(_)
                | Self::CommitTomlImport(_)
                | Self::SetDesired(_)
                | Self::RemoveInstance(_)
                | Self::RetryReclaim(_)
                | Self::RetryStart(_)
                | Self::ResolveCandidates(_)
                | Self::SelectCore(_)
                | Self::SetAllowList(_)
                | Self::PurgeAllData(_)
                | Self::ClaimPortalClient(_)
                | Self::RegeneratePortalServerKey(_)
        )
    }
}

/// What happens to the next new mutation.
#[derive(Debug, Clone)]
pub enum MutationReply {
    Accept,
    /// Nothing commits; the caller gets the error.
    Reject(CallError),
    /// The change commits but the caller only gets the error.
    LoseReply(CallError),
    /// Commit, lose the reply, and publish a different handshake before
    /// allowing the caller to attempt receipt recovery.
    LoseReplyAfterHandshake(CallError, Box<Negotiated>),
    /// No answer at all.
    Hang,
}

struct LogSubscriber {
    target: String,
    tx: mpsc::UnboundedSender<Result<LogLine, CallError>>,
}

struct Inner {
    negotiated: Negotiated,
    /// Why calls fail while not connected.
    down_reason: CallError,
    snapshot: HostSnapshot,
    seq: u64,
    journal: Vec<Event>,
    subscribers: Vec<mpsc::UnboundedSender<Result<Event, CallError>>>,
    replies: VecDeque<MutationReply>,
    receipt_errors: VecDeque<CallError>,
    receipt_handshake: Option<Negotiated>,
    /// Request id to the encoded request and its receipt.
    committed: BTreeMap<String, (String, Receipt)>,
    validation: Result<ValidateApplyResponse, CallError>,
    import_toml: Result<ImportTomlResponse, CallError>,
    export_toml: Result<ExportTomlResponse, CallError>,
    timeline: VecDeque<Vec<Result<KernelTimelineItem, CallError>>>,
    changes: BTreeMap<String, Result<ChangeStatusResponse, CallError>>,
    queries: BTreeMap<i32, Result<QueryResponse, CallError>>,
    endpoint_queries: BTreeMap<(i32, Option<u32>), Result<QueryResponse, CallError>>,
    next_endpoint_errors: BTreeMap<(i32, Option<u32>), CallError>,
    release: Result<bool, CallError>,
    release_hangs: bool,
    calls: Vec<HostCall>,
    log_subscribers: Vec<LogSubscriber>,
    cores: ListCoresResponse,
    cores_pause: Option<oneshot::Receiver<()>>,
    cores_error: Option<CallError>,
    allow_list: Vec<AllowEntry>,
    // Explicitly scripted synthetic bytes, removed at the first committed claim.
    portal_configs: BTreeMap<(String, String), Vec<u8>>,
}

pub struct FakeHostClient {
    inner: Mutex<Inner>,
    connection: watch::Sender<ConnectionState>,
}

fn negotiated(mode: HostMode, stream_id: &str) -> Negotiated {
    let mut capabilities = vec![
        capability::INSTANCES,
        capability::QUERY_NODES,
        capability::QUERY_ROUTES,
        capability::QUERY_TRAFFIC,
        capability::LOGS,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ];
    if mode == HostMode::Service {
        capabilities.push(capability::TUN);
    } else {
        capabilities.push(capability::LEASE);
    }
    Negotiated {
        major: VERSION_MAJOR,
        minor: VERSION_MINOR,
        capabilities: capabilities.into_iter().map(str::to_owned).collect(),
        role: Role::Control,
        host_mode: mode,
        host_phase: HostPhase::Serving,
        host_build: "fake".into(),
        stream_id: stream_id.into(),
    }
}

impl FakeHostClient {
    /// A connected host of this form with an empty snapshot at revision 1.
    pub fn new(mode: HostMode) -> Self {
        let negotiated = negotiated(mode, "fake-stream-1");
        let connection =
            watch::Sender::new(ConnectionState::Connected(Box::new(negotiated.clone())));
        Self {
            inner: Mutex::new(Inner {
                negotiated,
                down_reason: CallError::Unavailable("fake host is not connected".into()),
                snapshot: HostSnapshot {
                    revision: 1,
                    phase: HostPhase::Serving as i32,
                    ..HostSnapshot::default()
                },
                seq: 0,
                journal: Vec::new(),
                subscribers: Vec::new(),
                replies: VecDeque::new(),
                receipt_errors: VecDeque::new(),
                receipt_handshake: None,
                committed: BTreeMap::new(),
                validation: Ok(ValidateApplyResponse::default()),
                import_toml: Ok(ImportTomlResponse::default()),
                export_toml: Ok(ExportTomlResponse::default()),
                timeline: VecDeque::new(),
                changes: BTreeMap::new(),
                queries: BTreeMap::new(),
                endpoint_queries: BTreeMap::new(),
                next_endpoint_errors: BTreeMap::new(),
                release: Ok(true),
                release_hangs: false,
                calls: Vec::new(),
                log_subscribers: Vec::new(),
                cores: ListCoresResponse::default(),
                cores_pause: None,
                cores_error: None,
                allow_list: Vec::new(),
                portal_configs: BTreeMap::new(),
            }),
            connection,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("fake host lock")
    }

    // ------------------------------------------------------------ script

    /// The state `snapshot` reports; its cursor is filled in by the fake.
    pub fn set_snapshot(&self, snapshot: HostSnapshot) {
        self.lock().snapshot = snapshot;
    }

    pub fn update_snapshot(&self, update: impl FnOnce(&mut HostSnapshot)) {
        update(&mut self.lock().snapshot);
    }

    pub fn revision(&self) -> u64 {
        self.lock().snapshot.revision
    }

    pub fn cursor(&self) -> EventCursor {
        let inner = self.lock();
        EventCursor {
            stream_id: inner.negotiated.stream_id.clone(),
            seq: inner.seq,
        }
    }

    /// Publishes the next event. The snapshot is not changed.
    pub fn emit(&self, payload: event::Payload) -> Event {
        let mut inner = self.lock();
        inner.seq += 1;
        let event = Event {
            cursor: Some(EventCursor {
                stream_id: inner.negotiated.stream_id.clone(),
                seq: inner.seq,
            }),
            at_unix_ms: inner.seq as i64,
            payload: Some(payload),
        };
        inner.journal.push(event.clone());
        inner
            .subscribers
            .retain(|tx| tx.send(Ok(event.clone())).is_ok());
        event
    }

    /// Consumes a sequence number without delivering the event, so that
    /// subscribers see a gap.
    pub fn skip_event(&self) {
        self.lock().seq += 1;
    }

    /// Hands subscribers an arbitrary event.
    pub fn deliver_raw(&self, event: Event) {
        self.lock()
            .subscribers
            .retain(|tx| tx.send(Ok(event.clone())).is_ok());
    }

    /// Ends every event stream with an error.
    pub fn fail_streams(&self, error: CallError) {
        for tx in self.lock().subscribers.drain(..) {
            let _ = tx.send(Err(error.clone()));
        }
    }

    /// Streams the consumer has not dropped.
    pub fn subscriber_count(&self) -> usize {
        let mut inner = self.lock();
        inner.subscribers.retain(|tx| !tx.is_closed());
        inner.subscribers.len()
    }

    pub fn set_connection(&self, state: ConnectionState) {
        if let ConnectionState::Connected(negotiated) = &state {
            self.lock().negotiated = (**negotiated).clone();
        }
        self.connection.send_replace(state);
    }

    pub fn reconnecting(&self, attempt: u32) {
        self.set_connection(ConnectionState::Reconnecting { attempt });
    }

    pub fn reconnected(&self) {
        let negotiated = self.lock().negotiated.clone();
        self.set_connection(ConnectionState::Connected(Box::new(negotiated)));
    }

    /// A new host run: new stream id, empty journal; connects again.
    pub fn restart_host(&self, stream_id: &str) {
        let negotiated = {
            let mut inner = self.lock();
            inner.negotiated.stream_id = stream_id.into();
            inner.seq = 0;
            inner.journal.clear();
            inner.negotiated.clone()
        };
        self.set_connection(ConnectionState::Connected(Box::new(negotiated)));
    }

    /// The error calls return while not connected.
    pub fn set_down_reason(&self, reason: CallError) {
        self.lock().down_reason = reason;
    }

    /// Queued replies are used once each, in order; then mutations succeed.
    pub fn script(&self, reply: MutationReply) {
        self.lock().replies.push_back(reply);
    }

    /// Change the live handshake immediately before returning the next receipt.
    pub fn change_handshake_after_next_receipt(&self, negotiated: Negotiated) {
        self.lock().receipt_handshake = Some(negotiated);
    }

    /// The next receipt lookups fail with these errors.
    pub fn fail_receipt_lookup(&self, error: CallError) {
        self.lock().receipt_errors.push_back(error);
    }

    pub fn set_import_toml(&self, result: Result<ImportTomlResponse, CallError>) {
        self.lock().import_toml = result;
    }

    pub fn set_export_toml(&self, result: Result<ExportTomlResponse, CallError>) {
        self.lock().export_toml = result;
    }

    /// Each subscription consumes one finite script and then waits. A scripted
    /// error closes the stream at the consumer, allowing a resume/reset test.
    pub fn script_timeline(&self, items: Vec<Result<KernelTimelineItem, CallError>>) {
        self.lock().timeline.push_back(items);
    }

    pub fn set_validation(&self, result: Result<ValidateApplyResponse, CallError>) {
        self.lock().validation = result;
    }

    pub fn set_change_status(&self, ticket: &str, result: Result<ChangeStatusResponse, CallError>) {
        self.lock().changes.insert(ticket.into(), result);
    }

    pub fn set_query(&self, kind: QueryKind, reply: Result<QueryResponse, CallError>) {
        self.lock().queries.insert(kind as i32, reply);
    }

    pub fn set_endpoint_query(
        &self,
        kind: EndpointQueryKind,
        peer: Option<u32>,
        reply: Result<QueryResponse, CallError>,
    ) {
        self.lock()
            .endpoint_queries
            .insert((kind as i32, peer), reply);
    }

    /// Fail one read, then return the configured response on the next subscription.
    pub fn fail_next_endpoint_query(
        &self,
        kind: EndpointQueryKind,
        peer: Option<u32>,
        cause: CallError,
    ) {
        self.lock()
            .next_endpoint_errors
            .insert((kind as i32, peer), cause);
    }

    /// Sets the core inventory returned by the next read.
    /// Hold the next inventory reply until the returned sender is signalled.
    pub fn pause_cores(&self) -> oneshot::Sender<()> {
        let (send, receive) = oneshot::channel();
        self.lock().cores_pause = Some(receive);
        send
    }

    pub fn set_cores(&self, cores: ListCoresResponse) {
        let mut inner = self.lock();
        inner.cores = cores;
        inner.cores_error = None;
    }

    /// Scripts a failed core inventory read until the next set_cores.
    pub fn fail_cores(&self, error: CallError) {
        self.lock().cores_error = Some(error);
    }

    /// Script one consumable, synthetic device result for fake-only tests.
    pub fn set_portal_config(&self, instance: &str, device: &str, bytes: Vec<u8>) {
        self.lock()
            .portal_configs
            .insert((instance.into(), device.into()), bytes);
    }

    /// Sets the allow list returned by the next read.
    pub fn set_allow_entries(&self, entries: Vec<AllowEntry>) {
        self.lock().allow_list = entries;
    }

    /// Delivers a single scripted redacted line to every active fake stream.
    pub fn emit_log(&self, line: LogLine) {
        self.lock().log_subscribers.retain(|subscriber| {
            !subscriber.tx.is_closed()
                && (subscriber.target != line.instance_id
                    || subscriber.tx.send(Ok(line.clone())).is_ok())
        });
    }

    /// Counts active log streams; drops abandoned senders.
    pub fn log_subscriber_count(&self) -> usize {
        let mut inner = self.lock();
        inner
            .log_subscribers
            .retain(|subscriber| !subscriber.tx.is_closed());
        inner.log_subscribers.len()
    }

    /// The reply to `release_lease`: whether the host exits, or an error.
    pub fn set_release(&self, reply: Result<bool, CallError>) {
        self.lock().release = reply;
    }

    pub fn hang_release(&self) {
        self.lock().release_hangs = true;
    }

    pub fn calls(&self) -> Vec<HostCall> {
        self.lock().calls.clone()
    }

    pub fn mutations(&self) -> Vec<HostCall> {
        self.calls()
            .into_iter()
            .filter(HostCall::is_mutation)
            .collect()
    }

    /// Number of changes that took effect.
    pub fn committed_count(&self) -> usize {
        self.lock().committed.len()
    }

    // ----------------------------------------------------------- helpers

    fn connected(&self, call: HostCall) -> Result<(), CallError> {
        let up = matches!(*self.connection.borrow(), ConnectionState::Connected(_));
        let mut inner = self.lock();
        inner.calls.push(call);
        if up {
            Ok(())
        } else {
            Err(inner.down_reason.clone())
        }
    }

    async fn mutate(
        &self,
        call: HostCall,
        header: Option<MutationHeader>,
    ) -> Result<Receipt, CallError> {
        self.mutate_with_output(call, header)
            .await
            .map(|(receipt, _)| receipt)
    }

    async fn mutate_with_output(
        &self,
        call: HostCall,
        header: Option<MutationHeader>,
    ) -> Result<(Receipt, Option<Vec<u8>>), CallError> {
        let content = format!("{call:?}");
        self.connected(call.clone())?;
        let header = header.ok_or_else(|| CallError::Transport("missing header".into()))?;
        let reply = {
            let mut inner = self.lock();
            if let Some((known, receipt)) = inner.committed.get(&header.request_id) {
                return if *known == content {
                    Ok((receipt.clone(), None))
                } else {
                    Err(CallError::RequestIdReused)
                };
            }
            inner.replies.pop_front().unwrap_or(MutationReply::Accept)
        };
        let (lost, handshake) = match reply {
            MutationReply::Accept => (None, None),
            MutationReply::LoseReply(error) => (Some(error), None),
            MutationReply::LoseReplyAfterHandshake(error, negotiated) => {
                (Some(error), Some(negotiated))
            }
            MutationReply::Reject(error) => return Err(error),
            MutationReply::Hang => return std::future::pending().await,
        };
        let (receipt, output) = {
            let mut inner = self.lock();
            // Same-ID concurrent requests may only obtain the first receipt.
            if let Some((known, receipt)) = inner.committed.get(&header.request_id) {
                return if *known == content {
                    Ok((receipt.clone(), None))
                } else {
                    Err(CallError::RequestIdReused)
                };
            }
            let current = inner.snapshot.revision;
            if header.expected_revision != current {
                return Err(CallError::Conflict { current });
            }
            let output = if let HostCall::ClaimPortalClient(request) = &call {
                Some(
                    inner
                        .portal_configs
                        .remove(&(request.instance_id.clone(), request.device_name.clone()))
                        .ok_or_else(|| {
                            CallError::Rejected(ErrorDetail {
                                code: ErrorCode::PortalConfigConsumed as i32,
                                message: "device configuration already consumed or unavailable"
                                    .into(),
                                ..Default::default()
                            })
                        })?,
                )
            } else {
                None
            };
            inner.snapshot.revision += 1;
            match call {
                HostCall::SelectCore(request) => {
                    inner.cores.default_version = request.version.clone();
                    inner.snapshot.default_core_version = request.version;
                }
                HostCall::SetAllowList(request) => inner.allow_list = request.entries,
                HostCall::PurgeAllData(_) => inner.snapshot.instances.clear(),
                HostCall::RegeneratePortalServerKey(request) => {
                    inner
                        .portal_configs
                        .retain(|(instance, _), _| instance != &request.instance_id);
                }
                _ => {}
            }
            let receipt = Receipt {
                request_id: header.request_id.clone(),
                revision: inner.snapshot.revision,
                ticket: format!("ticket-{}", inner.committed.len() + 1),
                accepted_unix_ms: 0,
            };
            inner
                .committed
                .insert(header.request_id, (content, receipt.clone()));
            (receipt, output)
        };
        if let Some(negotiated) = handshake {
            self.set_connection(ConnectionState::Connected(negotiated));
        }
        match lost {
            Some(error) => Err(error),
            None => Ok((receipt, output)),
        }
    }

    fn confirm_session(
        &self,
        expected: &watch::Receiver<ConnectionState>,
    ) -> Result<Negotiated, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        self.negotiated().ok_or(CallError::SessionChanged)
    }

    fn portal_session(
        &self,
        expected: &watch::Receiver<ConnectionState>,
        capability_name: &str,
    ) -> Result<(), CallError> {
        let negotiated = self.confirm_session(expected)?;
        if negotiated.role != Role::Admin {
            return Err(CallError::PermissionDenied {
                required: Role::Admin,
            });
        }
        if negotiated.minor < 2
            || !matches!(
                negotiated.host_mode,
                HostMode::Service | HostMode::ElevatedSession
            )
            || !negotiated.has_capability(capability_name)
            || !negotiated.has_capability(capability::CONFIG_VPN_PORTAL)
        {
            return Err(CallError::Unsupported(capability_name.into()));
        }
        Ok(())
    }
}

#[async_trait]
impl HostClient for FakeHostClient {
    fn negotiated(&self) -> Option<Negotiated> {
        Some(self.lock().negotiated.clone())
    }

    fn connection(&self) -> watch::Receiver<ConnectionState> {
        self.connection.subscribe()
    }

    async fn snapshot(&self) -> Result<HostSnapshot, CallError> {
        self.connected(HostCall::Snapshot)?;
        let inner = self.lock();
        let mut snapshot = inner.snapshot.clone();
        snapshot.cursor = Some(EventCursor {
            stream_id: inner.negotiated.stream_id.clone(),
            seq: inner.seq,
        });
        Ok(snapshot)
    }

    fn subscribe(
        &self,
        after: Option<EventCursor>,
    ) -> BoxStream<'static, Result<Event, CallError>> {
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut inner = self.lock();
            inner.calls.push(HostCall::Subscribe(after.clone()));
            if let Some(after) = after {
                if after.stream_id != inner.negotiated.stream_id {
                    let resync = Event {
                        payload: Some(event::Payload::ResyncRequired(ResyncRequired {
                            reason: "another host run".into(),
                        })),
                        ..Event::default()
                    };
                    return stream::iter([Ok(resync)]).boxed();
                }
                for event in &inner.journal {
                    if event.cursor.as_ref().is_some_and(|c| c.seq > after.seq) {
                        let _ = tx.send(Ok(event.clone()));
                    }
                }
            }
            inner.subscribers.push(tx);
        }
        stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        })
        .boxed()
    }

    async fn apply(&self, req: ApplyRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::Apply(Box::new(req)), header).await
    }

    async fn set_desired(&self, req: SetDesiredRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::SetDesired(req), header).await
    }

    async fn remove_instance(&self, req: RemoveInstanceRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::RemoveInstance(req), header).await
    }

    async fn receipt(&self, request_id: RequestId) -> Result<Option<Receipt>, CallError> {
        self.connected(HostCall::Receipt(request_id.clone()))?;
        let (receipt, handshake) = {
            let mut inner = self.lock();
            if let Some(error) = inner.receipt_errors.pop_front() {
                return Err(error);
            }
            let receipt = inner
                .committed
                .get(&request_id.0)
                .map(|(_, receipt)| receipt.clone());
            (receipt, inner.receipt_handshake.take())
        };
        if let Some(negotiated) = handshake {
            self.set_connection(ConnectionState::Connected(Box::new(negotiated)));
        }
        Ok(receipt)
    }

    async fn query(&self, id: InstanceId, kind: QueryKind) -> Result<QueryResponse, CallError> {
        self.connected(HostCall::Query(id, kind))?;
        self.lock()
            .queries
            .get(&(kind as i32))
            .cloned()
            .unwrap_or_else(|| Ok(QueryResponse::default()))
    }

    async fn query_at_epoch(
        &self,
        expected: watch::Receiver<ConnectionState>,
        id: InstanceId,
        kind: QueryKind,
        expected_epoch: u64,
    ) -> Result<QueryResponse, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        self.connected(HostCall::QueryAtEpoch(QueryRequest {
            instance_id: id.0,
            kind: kind as i32,
            expected_epoch: Some(expected_epoch),
        }))?;
        self.lock()
            .queries
            .get(&(kind as i32))
            .cloned()
            .unwrap_or_else(|| Ok(QueryResponse::default()))
    }

    async fn query_endpoints(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: EndpointQueryRequest,
    ) -> Result<QueryResponse, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        let key = (request.kind, request.peer_id);
        // Record actual requested kinds even if the fixture would not grant the
        // capability: app tests must establish admission independently of it.
        self.connected(HostCall::QueryEndpoints(request))?;
        let mut inner = self.lock();
        if let Some(cause) = inner.next_endpoint_errors.remove(&key) {
            return Err(cause);
        }
        inner
            .endpoint_queries
            .get(&key)
            .cloned()
            .unwrap_or_else(|| Ok(QueryResponse::default()))
    }

    async fn validate_apply(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ValidateApplyRequest,
    ) -> Result<ValidateApplyResponse, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        self.connected(HostCall::ValidateApply(Box::new(request)))?;
        self.lock().validation.clone()
    }

    async fn apply_runtime(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ApplyRuntimeRequest,
    ) -> Result<Receipt, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        let header = request
            .proposed
            .as_ref()
            .and_then(|proposed| proposed.header.clone());
        self.mutate(HostCall::ApplyRuntime(Box::new(request)), header)
            .await
    }

    async fn change_status(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ChangeStatusRequest,
    ) -> Result<ChangeStatusResponse, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        let ticket = request.ticket.clone();
        self.connected(HostCall::ChangeStatus(request))?;
        self.lock()
            .changes
            .get(&ticket)
            .cloned()
            .unwrap_or_else(|| {
                Err(CallError::Rejected(ErrorDetail {
                    code: ErrorCode::UnknownChangeTicket as i32,
                    ..Default::default()
                }))
            })
    }

    async fn import_toml(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ImportTomlRequest,
    ) -> Result<ImportTomlResponse, CallError> {
        let mut raw = request.toml.into_bytes();
        let bytes = raw.len();
        raw.fill(0);
        std::hint::black_box(&raw);
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        // Never retain the raw file body in call history or Debug.
        self.connected(HostCall::ImportToml {
            instance_id: request.instance_id,
            expected_revision: request.expected_revision,
            bytes,
        })?;
        self.lock().import_toml.clone()
    }

    async fn commit_toml_import(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: CommitTomlImportRequest,
    ) -> Result<Receipt, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        let header = request.header.clone();
        self.mutate(HostCall::CommitTomlImport(Box::new(request)), header)
            .await
    }

    async fn export_toml(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ExportTomlRequest,
    ) -> Result<ExportTomlResponse, CallError> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return Err(CallError::SessionChanged);
        }
        self.connected(HostCall::ExportToml(request))?;
        self.lock().export_toml.clone()
    }

    fn stream_kernel_events(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: StreamKernelEventsRequest,
    ) -> BoxStream<'static, Result<KernelTimelineItem, CallError>> {
        if !expected.same_channel(&self.connection())
            || expected.has_changed().unwrap_or(true)
            || !matches!(&*expected.borrow(), ConnectionState::Connected(_))
        {
            return stream::iter([Err(CallError::SessionChanged)]).boxed();
        }
        if let Err(error) = self.connected(HostCall::KernelTimeline(request)) {
            return stream::iter([Err(error)]).boxed();
        }
        let items = self.lock().timeline.pop_front().unwrap_or_default();
        stream::iter(items).chain(stream::pending()).boxed()
    }

    fn logs(&self, req: StreamLogsRequest) -> BoxStream<'static, Result<LogLine, CallError>> {
        let target = req.instance_id.clone();
        if let Err(error) = self.connected(HostCall::Logs(req)) {
            return stream::iter([Err(error)]).boxed();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        self.lock()
            .log_subscribers
            .push(LogSubscriber { target, tx });
        stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        })
        .boxed()
    }

    async fn reclaim_report(&self) -> Result<ReclaimReport, CallError> {
        Ok(self.lock().snapshot.reclaim.clone().unwrap_or_default())
    }

    async fn retry_reclaim(&self, req: RetryReclaimRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::RetryReclaim(req), header).await
    }

    async fn retry_start(&self, req: RetryStartRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::RetryStart(req), header).await
    }

    async fn resolve_candidates(
        &self,
        req: ResolveCandidatesRequest,
    ) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::ResolveCandidates(req), header).await
    }

    async fn release_lease(
        &self,
        instances: LeaseRelease,
    ) -> Result<ReleaseLeaseResponse, CallError> {
        self.connected(HostCall::ReleaseLease(instances))?;
        let (reply, hangs) = {
            let inner = self.lock();
            (inner.release.clone(), inner.release_hangs)
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        reply.map(|host_exiting| ReleaseLeaseResponse { host_exiting })
    }

    async fn allow_list(&self) -> Result<GetAllowListResponse, CallError> {
        self.connected(HostCall::AllowList)?;
        let inner = self.lock();
        Ok(GetAllowListResponse {
            entries: inner.allow_list.clone(),
            revision: inner.snapshot.revision,
        })
    }

    async fn set_allow_list(&self, req: SetAllowListRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::SetAllowList(req), header).await
    }

    async fn cores(&self) -> Result<ListCoresResponse, CallError> {
        self.connected(HostCall::Cores)?;
        let pause = self.lock().cores_pause.take();
        if let Some(pause) = pause {
            pause.await.map_err(|_| CallError::Cancelled)?;
        }
        let inner = self.lock();
        match &inner.cores_error {
            Some(error) => Err(error.clone()),
            None => Ok(inner.cores.clone()),
        }
    }

    async fn select_core(&self, req: SelectCoreRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::SelectCore(req), header).await
    }

    async fn purge_all_data(&self, req: PurgeAllDataRequest) -> Result<Receipt, CallError> {
        let header = req.header.clone();
        self.mutate(HostCall::PurgeAllData(req), header).await
    }
    async fn confirmed_mutation(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ConfirmedMutation,
    ) -> Result<Receipt, CallError> {
        self.confirm_session(&expected)?;
        match request {
            ConfirmedMutation::PurgeAllData(request) => self.purge_all_data(request).await,
            ConfirmedMutation::SetAllowList(request) => self.set_allow_list(request).await,
            ConfirmedMutation::SelectCore(request) => self.select_core(request).await,
            ConfirmedMutation::ResolveCandidates(request) => self.resolve_candidates(request).await,
            ConfirmedMutation::RegeneratePortalServerKey(request) => {
                self.portal_session(&expected, capability::PORTAL_REGENERATE_KEY)?;
                let header = request.header.clone();
                self.mutate(HostCall::RegeneratePortalServerKey(request), header)
                    .await
            }
            _ => Err(CallError::Unsupported("confirmed mutation".into())),
        }
    }

    async fn confirmed_claim_portal_client(
        &self,
        expected: watch::Receiver<ConnectionState>,
        request: ClaimPortalClientRequest,
    ) -> Result<ClaimPortalClientResponse, CallError> {
        self.portal_session(&expected, capability::PORTAL_CLAIM_CLIENT)?;
        let header = request.header.clone();
        let (receipt, output) = self
            .mutate_with_output(HostCall::ClaimPortalClient(request), header)
            .await?;
        Ok(ClaimPortalClientResponse {
            receipt: Some(receipt),
            client_config_utf8: output.unwrap_or_default(),
        })
    }
}
