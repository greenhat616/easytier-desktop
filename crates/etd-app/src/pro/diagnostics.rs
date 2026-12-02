//! Batch C diagnostic reads. Availability is the verified Welcome intersected
//! with the exact running core, not the configured default core.
use crate::{Failure, HostLink, StateStore, SyncState, pro::telemetry::LoadState};
use etd_contract::{
    HostPhase, InstanceId, InstanceState, Negotiated, QueryResponse, Role, VERSION_MAJOR,
    capability,
    v1::{
        AclHitList, ConnectionList, CoreEntry, CoreSupport, InstanceStatus, LocalNode,
        PortalStatusList, ProxySessionList, query_response,
    },
};
use std::{collections::BTreeMap, fmt};

/// The five Batch C result kinds; connections are scoped to one selected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticKind {
    LocalNode,
    Connections(u32),
    ProxySessions,
    AclHits,
    PortalDevices,
}

impl DiagnosticKind {
    pub const fn capability(self) -> &'static str {
        match self {
            Self::LocalNode => capability::QUERY_LOCAL_NODE,
            Self::Connections(_) => capability::QUERY_CONNECTIONS,
            Self::ProxySessions => capability::QUERY_PROXY_SESSIONS,
            Self::AclHits => capability::QUERY_ACL_HITS,
            Self::PortalDevices => capability::QUERY_PORTAL_DEVICES,
        }
    }

    pub const fn exposes_endpoints(self) -> bool {
        matches!(
            self,
            Self::LocalNode | Self::Connections(_) | Self::ProxySessions
        )
    }

    fn allows_role(self, role: Role) -> bool {
        matches!(role, Role::Admin | Role::Control)
            || (role == Role::Viewer && !self.exposes_endpoints())
    }
}

/// A bounded, explicit view subscription. At most one of each query runs,
/// including only the peer whose connection details the user selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticWatch {
    pub instance: InstanceId,
    pub local_node: bool,
    pub connections: Option<u32>,
    pub proxy_sessions: bool,
    pub acl_hits: bool,
    pub portal_devices: bool,
}

impl DiagnosticWatch {
    pub fn new(instance: InstanceId) -> Self {
        Self {
            instance,
            local_node: false,
            connections: None,
            proxy_sessions: false,
            acl_hits: false,
            portal_devices: false,
        }
    }

    pub fn kinds(&self) -> impl Iterator<Item = DiagnosticKind> {
        [
            self.local_node.then_some(DiagnosticKind::LocalNode),
            self.connections.map(DiagnosticKind::Connections),
            self.proxy_sessions.then_some(DiagnosticKind::ProxySessions),
            self.acl_hits.then_some(DiagnosticKind::AclHits),
            self.portal_devices.then_some(DiagnosticKind::PortalDevices),
        ]
        .into_iter()
        .flatten()
    }
}

/// A view may expose a kind only when the current verified running kernel
/// actually supports it. Missing/ambiguous catalog data is not permission.
pub fn diagnostic_available(
    store: &StateStore,
    instance: &InstanceId,
    kind: DiagnosticKind,
) -> bool {
    running_core(store, instance).is_some_and(|(core, _, role)| supported(store, core, role, kind))
}

fn supported(store: &StateStore, core: &CoreEntry, role: Role, kind: DiagnosticKind) -> bool {
    kind.allows_role(role)
        && store.has_capability(kind.capability())
        && core
            .operation_capabilities
            .iter()
            .any(|cap| cap == kind.capability())
}

fn running_instance<'a>(
    store: &'a StateStore,
    instance: &InstanceId,
) -> Option<(&'a InstanceStatus, &'a Negotiated)> {
    if store.link != HostLink::Connected
        || store.sync != SyncState::Synced
        || store.unverified_host.is_some()
        || store.session_host_exited
        || store.phase != HostPhase::Serving
        || store.connection_generation.is_none()
    {
        return None;
    }
    let negotiated = store.negotiated.as_ref()?;
    let cursor = store.cursor.as_ref()?;
    if negotiated.major != VERSION_MAJOR
        || negotiated.minor < 2
        || negotiated.stream_id.is_empty()
        || cursor.stream_id != negotiated.stream_id
    {
        return None;
    }
    let entry = store.instance(instance)?;
    let status = entry.status.as_ref()?;
    if status.epoch == 0
        || status.core_version.is_empty()
        || !matches!(
            status.state(),
            InstanceState::ReadyBasic | InstanceState::ReadyFull
        )
        || !entry.management_available()
    {
        return None;
    }
    Some((status, negotiated))
}

fn running_core<'a>(
    store: &'a StateStore,
    instance: &InstanceId,
) -> Option<(&'a CoreEntry, u64, Role)> {
    let (status, negotiated) = running_instance(store, instance)?;
    let LoadState::Loaded(catalog) = &store.cores else {
        return None;
    };
    let mut candidates = catalog
        .cores
        .iter()
        .filter(|core| core.version == status.core_version);
    let core = candidates.next()?;
    if candidates.next().is_some() || core.support() != CoreSupport::Profiled {
        return None;
    }
    Some((core, status.epoch, negotiated.role))
}

/// The actor may obtain a catalog only for a potentially supported,
/// currently authorized view. It never polls diagnostic RPCs on speculation.
pub(crate) fn catalog_needed(store: &StateStore, watch: &DiagnosticWatch) -> bool {
    matches!(store.cores, LoadState::Idle)
        && store.has_capability(capability::ADMIN_CORES)
        && running_instance(store, &watch.instance).is_some_and(|(_, negotiated)| {
            watch.kinds().any(|kind| {
                kind.allows_role(negotiated.role) && negotiated.has_capability(kind.capability())
            })
        })
}

/// A task is tied to this exact authorization, connection, kernel and epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiagnosticGuard {
    pub instance: InstanceId,
    pub epoch: u64,
    pub generation: u64,
    pub stream_id: String,
    pub role: Role,
    pub core_version: String,
    pub kinds: Vec<DiagnosticKind>,
}

impl DiagnosticGuard {
    pub(crate) fn capture(store: &StateStore, watch: &DiagnosticWatch) -> Option<Self> {
        let (core, epoch, role) = running_core(store, &watch.instance)?;
        let kinds: Vec<_> = watch
            .kinds()
            .filter(|kind| supported(store, core, role, *kind))
            .collect();
        if kinds.is_empty() {
            return None;
        }
        Some(Self {
            instance: watch.instance.clone(),
            epoch,
            generation: store.connection_generation?,
            stream_id: store.negotiated.as_ref()?.stream_id.clone(),
            role,
            core_version: core.version.clone(),
            kinds,
        })
    }
}

/// Only the corresponding contract payload is retained. No view snapshot can
/// misrepresent an endpoint result as a Viewer-safe result.
#[derive(Clone, PartialEq)]
pub enum DiagnosticPayload {
    LocalNode(LocalNode),
    Connections(ConnectionList),
    ProxySessions(ProxySessionList),
    AclHits(AclHitList),
    PortalDevices(PortalStatusList),
}

#[derive(Clone, PartialEq)]
pub struct DiagnosticSample {
    pub epoch: u64,
    pub at_unix_ms: i64,
    pub truncated: bool,
    pub payload: DiagnosticPayload,
}

// Endpoint details are visible only in the authorized view, not in generic
// StateStore diagnostics or tracing.
impl fmt::Debug for DiagnosticSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticSample")
            .field("epoch", &self.epoch)
            .field("at_unix_ms", &self.at_unix_ms)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub enum DiagnosticError {
    Request(Failure),
    InvalidResponse,
}

impl fmt::Debug for DiagnosticError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(_) => f.write_str("Request(..)"),
            Self::InvalidResponse => f.write_str("InvalidResponse"),
        }
    }
}

impl DiagnosticSample {
    pub(crate) fn from_response(
        kind: DiagnosticKind,
        epoch: u64,
        response: QueryResponse,
    ) -> Result<Self, DiagnosticError> {
        if response.epoch != epoch || epoch == 0 {
            return Err(DiagnosticError::InvalidResponse);
        }
        use query_response::Result as Wire;
        let payload = match (kind, response.result) {
            (DiagnosticKind::LocalNode, Some(Wire::LocalNode(value))) => {
                DiagnosticPayload::LocalNode(value)
            }
            (DiagnosticKind::Connections(peer), Some(Wire::Connections(value)))
                if value.items.iter().all(|item| item.peer_id == peer) =>
            {
                DiagnosticPayload::Connections(value)
            }
            // The list retains unavailable (transport, side) sources, even
            // when some of the other sources have zero sessions.
            (DiagnosticKind::ProxySessions, Some(Wire::ProxySessions(value))) => {
                DiagnosticPayload::ProxySessions(value)
            }
            (DiagnosticKind::AclHits, Some(Wire::AclHits(value))) => {
                DiagnosticPayload::AclHits(value)
            }
            (DiagnosticKind::PortalDevices, Some(Wire::PortalDevices(value))) => {
                DiagnosticPayload::PortalDevices(value)
            }
            _ => return Err(DiagnosticError::InvalidResponse),
        };
        Ok(Self {
            epoch,
            at_unix_ms: response.at_unix_ms,
            truncated: response.truncated,
            payload,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DiagnosticState {
    Loading,
    Ready(DiagnosticSample),
    Failed(DiagnosticError),
}

/// Results for the current authorized subscription only. Missing kinds are
/// unavailable, not empty observations. A failed kind does not hide others.
#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosticSnapshot {
    pub instance: InstanceId,
    pub epoch: u64,
    pub states: BTreeMap<DiagnosticKind, DiagnosticState>,
}

impl DiagnosticSnapshot {
    pub(crate) fn new(guard: &DiagnosticGuard) -> Self {
        Self {
            instance: guard.instance.clone(),
            epoch: guard.epoch,
            states: guard
                .kinds
                .iter()
                .copied()
                .map(|kind| (kind, DiagnosticState::Loading))
                .collect(),
        }
    }

    pub(crate) fn publish(&mut self, kind: DiagnosticKind, result: Result<QueryResponse, Failure>) {
        let Some(state) = self.states.get_mut(&kind) else {
            return;
        };
        *state = match result {
            Ok(response) => match DiagnosticSample::from_response(kind, self.epoch, response) {
                Ok(sample) => DiagnosticState::Ready(sample),
                Err(error) => DiagnosticState::Failed(error),
            },
            Err(error) => DiagnosticState::Failed(DiagnosticError::Request(error)),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstanceEntry;
    use etd_contract::{
        EventCursor, HostMode, VERSION_MINOR,
        v1::{
            AclHit, ConnectionDetail, ListCoresResponse, ManagementAccess, ProxySide, ProxySource,
            ProxyTransport,
        },
    };

    fn fixture(role: Role) -> (StateStore, DiagnosticWatch) {
        let id = InstanceId("fixture-room".into());
        let mut watch = DiagnosticWatch::new(id.clone());
        watch.local_node = true;
        watch.connections = Some(7);
        watch.proxy_sessions = true;
        watch.acl_hits = true;
        watch.portal_devices = true;
        let caps: Vec<String> = watch
            .kinds()
            .map(|kind| kind.capability().to_owned())
            .collect();
        let mut store = StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            phase: HostPhase::Serving,
            connection_generation: Some(4),
            negotiated: Some(Negotiated {
                major: VERSION_MAJOR,
                minor: VERSION_MINOR,
                role,
                host_mode: HostMode::Service,
                host_phase: HostPhase::Serving,
                capabilities: caps
                    .iter()
                    .cloned()
                    .chain([capability::ADMIN_CORES.into()])
                    .collect(),
                stream_id: "fake-run".into(),
                host_build: "fake".into(),
            }),
            cursor: Some(EventCursor {
                stream_id: "fake-run".into(),
                seq: 1,
            }),
            cores: LoadState::Loaded(ListCoresResponse {
                default_version: "not-running".into(),
                cores: vec![
                    CoreEntry {
                        version: "not-running".into(),
                        support: CoreSupport::Profiled as i32,
                        ..Default::default()
                    },
                    CoreEntry {
                        version: "running".into(),
                        support: CoreSupport::Profiled as i32,
                        operation_capabilities: caps,
                        ..Default::default()
                    },
                ],
            }),
            ..Default::default()
        };
        let mut entry = InstanceEntry::new(id.clone());
        entry.status = Some(InstanceStatus {
            instance_id: id.0.clone(),
            state: InstanceState::ReadyFull as i32,
            management: ManagementAccess::Available as i32,
            epoch: 9,
            core_version: "running".into(),
            ..Default::default()
        });
        store.instances.insert(id, entry);
        (store, watch)
    }

    #[test]
    fn diagnostic_gate_uses_running_core_and_exact_role() {
        let (mut store, watch) = fixture(Role::Viewer);
        let visible = DiagnosticGuard::capture(&store, &watch).unwrap();
        assert_eq!(
            visible.kinds,
            [DiagnosticKind::AclHits, DiagnosticKind::PortalDevices]
        );
        for role in [Role::Control, Role::Admin] {
            store.negotiated.as_mut().unwrap().role = role;
            let guard = DiagnosticGuard::capture(&store, &watch).unwrap();
            assert_eq!(guard.kinds, watch.kinds().collect::<Vec<_>>());
            assert_ne!(guard, visible);
        }
        let negotiated = store.negotiated.as_mut().unwrap();
        negotiated
            .capabilities
            .retain(|cap| cap != capability::QUERY_LOCAL_NODE);
        assert!(!diagnostic_available(
            &store,
            &watch.instance,
            DiagnosticKind::LocalNode
        ));
        let LoadState::Loaded(catalog) = &mut store.cores else {
            unreachable!()
        };
        catalog.cores[1]
            .operation_capabilities
            .retain(|cap| cap != capability::QUERY_CONNECTIONS);
        assert!(!diagnostic_available(
            &store,
            &watch.instance,
            DiagnosticKind::Connections(7)
        ));
        store.negotiated.as_mut().unwrap().role = Role::Unspecified;
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
    }

    #[test]
    fn diagnostic_gate_fails_closed_for_old_unsynced_or_ambiguous_profiles() {
        let (mut store, watch) = fixture(Role::Control);
        store.negotiated.as_mut().unwrap().minor = 1;
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
        store.negotiated.as_mut().unwrap().minor = VERSION_MINOR;
        store.sync = SyncState::Stale;
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
        store.sync = SyncState::Synced;
        store.cores = LoadState::Idle;
        assert!(catalog_needed(&store, &watch));
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
        let (mut store, watch) = fixture(Role::Control);
        let LoadState::Loaded(catalog) = &mut store.cores else {
            unreachable!()
        };
        catalog.cores.push(catalog.cores[1].clone());
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
        let (mut store, watch) = fixture(Role::Control);
        store
            .instances
            .get_mut(&watch.instance)
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .epoch = 0;
        assert!(DiagnosticGuard::capture(&store, &watch).is_none());
    }

    #[test]
    fn diagnostic_guard_changes_with_epoch_peer_role_and_connection() {
        let (mut store, mut watch) = fixture(Role::Control);
        let guard = DiagnosticGuard::capture(&store, &watch).unwrap();
        store
            .instances
            .get_mut(&watch.instance)
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .epoch = 10;
        let restarted = DiagnosticGuard::capture(&store, &watch).unwrap();
        assert_ne!(guard, restarted);
        watch.connections = Some(8);
        let selected = DiagnosticGuard::capture(&store, &watch).unwrap();
        assert_ne!(restarted, selected);
        store.connection_generation = Some(5);
        let reconnected = DiagnosticGuard::capture(&store, &watch).unwrap();
        assert_ne!(selected, reconnected);
        store.negotiated.as_mut().unwrap().role = Role::Viewer;
        let downgraded = DiagnosticGuard::capture(&store, &watch).unwrap();
        assert_ne!(reconnected, downgraded);
        assert!(
            downgraded
                .kinds
                .iter()
                .all(|kind| !kind.exposes_endpoints())
        );
        assert!(
            DiagnosticSnapshot::new(&downgraded)
                .states
                .values()
                .all(|state| *state == DiagnosticState::Loading)
        );
    }

    fn response(epoch: u64, result: query_response::Result) -> QueryResponse {
        QueryResponse {
            epoch,
            at_unix_ms: 50,
            truncated: true,
            result: Some(result),
        }
    }

    #[test]
    fn diagnostic_result_shape_epoch_and_peer_are_checked_and_partial_sources_retained() {
        use query_response::Result as Wire;
        let (_, watch) = fixture(Role::Control);
        let (store, _) = fixture(Role::Control);
        let guard = DiagnosticGuard::capture(&store, &watch).unwrap();
        let mut samples = DiagnosticSnapshot::new(&guard);
        let sources = ProxySessionList {
            items: vec![],
            unavailable: vec![ProxySource {
                transport: ProxyTransport::Quic as i32,
                side: ProxySide::Server as i32,
            }],
        };
        samples.publish(
            DiagnosticKind::ProxySessions,
            Ok(response(9, Wire::ProxySessions(sources.clone()))),
        );
        let DiagnosticState::Ready(sample) = &samples.states[&DiagnosticKind::ProxySessions] else {
            panic!("partial is ready")
        };
        assert!(sample.truncated);
        assert!(
            matches!(&sample.payload, DiagnosticPayload::ProxySessions(value) if *value == sources)
        );
        samples.publish(
            DiagnosticKind::AclHits,
            Ok(response(
                8,
                Wire::AclHits(AclHitList {
                    items: vec![AclHit::default()],
                }),
            )),
        );
        assert_eq!(
            samples.states[&DiagnosticKind::AclHits],
            DiagnosticState::Failed(DiagnosticError::InvalidResponse)
        );
        samples.publish(
            DiagnosticKind::PortalDevices,
            Ok(response(9, Wire::LocalNode(LocalNode::default()))),
        );
        assert_eq!(
            samples.states[&DiagnosticKind::PortalDevices],
            DiagnosticState::Failed(DiagnosticError::InvalidResponse)
        );
        samples.publish(
            DiagnosticKind::Connections(7),
            Ok(response(
                9,
                Wire::Connections(ConnectionList {
                    items: vec![ConnectionDetail {
                        peer_id: 8,
                        ..Default::default()
                    }],
                }),
            )),
        );
        assert_eq!(
            samples.states[&DiagnosticKind::Connections(7)],
            DiagnosticState::Failed(DiagnosticError::InvalidResponse)
        );
        assert!(matches!(
            samples.states[&DiagnosticKind::ProxySessions],
            DiagnosticState::Ready(_)
        ));
    }
}
