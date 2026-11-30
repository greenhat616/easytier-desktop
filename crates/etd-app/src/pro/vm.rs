//! Professional navigation, host permissions and confirmation guards.
use super::telemetry::SessionExitHistory;
use crate::{
    HostLink, InstanceCondition, InstanceEntry, StateStore, SyncState, ui_prefs::UiPreferences,
};
use etd_client::CallError;
use etd_contract::{
    Desired, HostMode, HostPhase, InstanceId, RequestId, Revision, Role, capability,
    v1::{NoticeLevel, ReclaimStatus},
};

/// Why changing host state is not currently possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyReason {
    NoHost,
    Connecting,
    Reconnecting,
    UpgradeRequired,
    Unverified,
    Unsynchronized,
    HostNotServing,
    Viewer,
    Unsupported,
}

/// Mutating controls require a verified, synchronized, serving host.
pub fn read_only_reason(store: &StateStore) -> Option<ReadOnlyReason> {
    use ReadOnlyReason as R;
    if store.unverified_host.is_some() {
        return Some(R::Unverified);
    }
    match store.link {
        HostLink::Connected => {}
        HostLink::Reconnecting { .. } => return Some(R::Reconnecting),
        HostLink::UpgradeRequired { .. } => return Some(R::UpgradeRequired),
        HostLink::Connecting | HostLink::Launching(_) => return Some(R::Connecting),
        _ => return Some(R::NoHost),
    }
    if store.sync != SyncState::Synced {
        return Some(R::Unsynchronized);
    }
    if store.phase != HostPhase::Serving {
        return Some(R::HostNotServing);
    }
    if !crate::simple::vm::can_control(store) {
        return Some(R::Viewer);
    }
    if !store.has_capability(capability::INSTANCES) {
        return Some(R::Unsupported);
    }
    None
}

/// Captures the shown host run, observed connection and revision. Keep it
/// across the confirmation dialog for revalidation before dispatch.
///
/// This is not an atomic transport-session binding: `HostClient` selects
/// its live session independently after the guard is checked. A reconnect
/// in that interval can invalidate the confirmation. Do not enable purge
/// or allow-list writes in the UI until the client accepts and enforces an
/// expected-session guard on the administrative RPC itself (topic#73,
/// msg#2819).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminGuard {
    generation: u64,
    pub(crate) stream_id: String,
    pub(crate) revision: Revision,
}

impl AdminGuard {
    /// Returns no guard without a current verified administrative session.
    pub fn capture(store: &StateStore) -> Option<Self> {
        if read_only_reason(store).is_some() {
            return None;
        }
        let negotiated = store.negotiated.as_ref()?;
        let cursor = store.cursor.as_ref()?;
        if negotiated.role != Role::Admin
            || cursor.stream_id.is_empty()
            || cursor.stream_id != negotiated.stream_id
        {
            return None;
        }
        Some(Self {
            generation: store.connection_generation?,
            stream_id: cursor.stream_id.clone(),
            revision: store.revision,
        })
    }

    pub(crate) fn permits(&self, store: &StateStore, capability: &str) -> bool {
        self.failure(store, capability).is_none()
    }

    pub(crate) fn failure(&self, store: &StateStore, capability: &str) -> Option<CallError> {
        let Some(negotiated) = store.negotiated.as_ref() else {
            return Some(CallError::Unavailable(
                "the host is not connected; confirm again after connecting".into(),
            ));
        };
        if negotiated.role != Role::Admin {
            return Some(CallError::PermissionDenied {
                required: Role::Admin,
            });
        }
        if !store.has_capability(capability) {
            return Some(CallError::Unsupported(capability.into()));
        }
        if store.connection_generation != Some(self.generation)
            || negotiated.stream_id != self.stream_id
        {
            return Some(CallError::Unavailable("the host connection or its state changed; review the current state and confirm again".into()));
        }
        if store.revision != self.revision {
            return Some(CallError::Conflict {
                current: store.revision,
            });
        }
        if Self::capture(store).is_none() {
            return Some(CallError::Unavailable("the host is not currently synchronized and serving; review and confirm again when it is ready".into()));
        }
        None
    }

    /// UI calls this only after the second, explicit purge confirmation.
    /// A confirmation is still refused if the guard became stale.
    pub fn confirm_purge(self) -> PurgeConfirmation {
        PurgeConfirmation(self)
    }
}

/// Explicit proof of the UI's second confirmation; not constructible from
/// a bare boolean or a store snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeConfirmation(pub(crate) AdminGuard);

/// Display dot independent of toolkit colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusDot {
    Idle,
    Busy,
    Running,
    Attention,
    Error,
    Stale,
}

/// The supported lifecycle action, distinct from a status label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAction {
    Start,
    Stop,
    RetryStart,
    RetryReclaim,
    RetryConfirmStop,
    None,
}

/// One navigation row. Saved-only rows contain labels, never a profile spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRow {
    pub id: InstanceId,
    pub name: String,
    pub condition: InstanceCondition,
    pub desired: Desired,
    pub dot: StatusDot,
    pub simple: bool,
    pub saved_only: bool,
    /// Non-self peers with an assigned virtual IPv4; only the watched
    /// network has a count, and only while its node query is available.
    pub peer_count: Option<usize>,
    pub action: NetworkAction,
    /// A prior mutation whose outcome is unknown; UI may use RetryOperation.
    pub retry_operation: Option<RequestId>,
}

pub(crate) fn pending(store: &StateStore, id: &InstanceId) -> bool {
    store
        .operations
        .iter()
        .any(|op| op.instance.as_ref() == Some(id) && !op.status.is_finished())
}

pub(crate) fn action(entry: &InstanceEntry) -> NetworkAction {
    use InstanceCondition as C;
    use NetworkAction as A;
    if entry.desired.is_none() {
        return A::None;
    }
    match entry.condition() {
        C::Stopped if entry.desired_state() == Desired::Running => A::Stop,
        C::Stopped => A::Start,
        C::Starting | C::Running | C::RunningBasic | C::Backoff | C::Waiting => A::Stop,
        C::GaveUp => A::RetryStart,
        C::Quarantined => A::RetryReclaim,
        C::CutUnconfirmed => A::RetryConfirmStop,
        C::Unknown | C::Stopping | C::Reclaiming => A::None,
    }
}

fn dot(entry: &InstanceEntry) -> StatusDot {
    use InstanceCondition as C;
    let condition = match entry.condition() {
        C::Stopped => StatusDot::Idle,
        C::Starting | C::Stopping | C::Reclaiming => StatusDot::Busy,
        C::Running | C::RunningBasic => StatusDot::Running,
        C::Backoff | C::CutUnconfirmed | C::Waiting | C::Unknown => StatusDot::Attention,
        C::GaveUp | C::Quarantined => StatusDot::Error,
    };
    match entry.notice.as_ref().map(|notice| notice.level()) {
        Some(NoticeLevel::Error) => StatusDot::Error,
        Some(NoticeLevel::Warning) if condition != StatusDot::Error => StatusDot::Attention,
        _ => condition,
    }
}

/// Capability-controlled detail tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkTab {
    Overview,
    Nodes,
    Routes,
    Traffic,
    Logs,
    Configuration,
}

/// Professional system navigation items, always independent of selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemPage {
    Logs,
    Cleanup,
    Cores,
    Access,
    Settings,
}

/// Typed host-level banner; launch and host error details remain in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostHint {
    NoHost,
    LaunchFailed,
    SessionExited,
    Connecting,
    Reconnecting,
    UpgradeRequired,
    Unverified,
    SelfCheck,
    Diagnostic,
    ShuttingDown,
    UnknownHostPhase,
    CoreUnavailable,
}

/// Complete UI-agnostic professional navigation and control state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProVm {
    pub networks: Vec<NetworkRow>,
    pub tabs: Vec<NetworkTab>,
    pub system_pages: Vec<SystemPage>,
    pub read_only: Option<ReadOnlyReason>,
    pub host_hint: Option<HostHint>,
    pub cleanup_count: usize,
    /// Recent exit events for the professional session event list.
    pub session_exits: SessionExitHistory,
    /// Role, host state and capability allow selection; UI also needs a core.
    pub can_select_core: bool,
    /// Access permission; saving additionally requires a current loaded list.
    pub can_set_allow_list: bool,
    /// Permission to offer confirmation, not permission to purge without it.
    pub can_purge: bool,
}

/// Actionable reclaim items: individually confirmable candidates and
/// quarantined generations that need retry. Conflicts are display-only;
/// awaiting-confirmation generations are already counted by their candidates.
pub fn cleanup_count(store: &StateStore) -> usize {
    store.reclaim.candidates.len()
        + store
            .reclaim
            .instances
            .iter()
            .filter(|item| item.status() == ReclaimStatus::Quarantined)
            .count()
}

impl ProVm {
    /// Derives presentation without I/O or retaining any config secrets.
    pub fn derive(store: &StateStore, prefs: &UiPreferences) -> Self {
        let read_only = read_only_reason(store);
        let fresh = store.link == HostLink::Connected
            && store.sync == SyncState::Synced
            && store.unverified_host.is_none();
        let simple = |id: &InstanceId| {
            prefs
                .simple_instance
                .is_some_and(|selected| uuid::Uuid::parse_str(&id.0).ok() == Some(selected))
        };
        let mut networks: Vec<_> = store
            .instances
            .values()
            .map(|entry| {
                let condition = entry.condition();
                NetworkRow {
                    id: entry.id.clone(),
                    name: entry.display_name().to_owned(),
                    condition,
                    desired: entry.desired_state(),
                    dot: if fresh { dot(entry) } else { StatusDot::Stale },
                    simple: simple(&entry.id),
                    saved_only: false,
                    peer_count: (fresh && entry.management_available())
                        .then(|| {
                            store
                                .watched
                                .as_ref()
                                .filter(|w| {
                                    w.id == entry.id
                                        && w.errors
                                            .iter()
                                            .all(|(k, _)| *k != etd_contract::QueryKind::Nodes)
                                })
                                .and_then(|w| {
                                    w.nodes.as_ref().map(|nodes| {
                                        nodes
                                            .iter()
                                            .filter(|node| {
                                                !node.is_self
                                                    && node.ipv4_cidr.split('/').next().is_some_and(
                                                        |ip| {
                                                            ip.parse::<std::net::Ipv4Addr>().is_ok()
                                                        },
                                                    )
                                            })
                                            .count()
                                    })
                                })
                        })
                        .flatten(),
                    action: if read_only.is_none() && !pending(store, &entry.id) {
                        action(entry)
                    } else {
                        NetworkAction::None
                    },
                    retry_operation: read_only
                        .is_none()
                        .then(|| {
                            store
                                .operations
                                .iter()
                                .rev()
                                .find(|op| {
                                    op.instance.as_ref() == Some(&entry.id)
                                        && matches!(
                                            op.status,
                                            crate::OperationStatus::Unconfirmed(_)
                                        )
                                })
                                .map(|op| op.request_id.clone())
                        })
                        .flatten(),
                }
            })
            .collect();
        networks.extend(
            store
                .profiles
                .iter()
                .filter(|p| !store.instances.contains_key(&p.instance_id))
                .map(|p| NetworkRow {
                    id: p.instance_id.clone(),
                    name: if !p.spec.display_name.is_empty() {
                        p.spec.display_name.clone()
                    } else if !p.spec.network_name.is_empty() {
                        p.spec.network_name.clone()
                    } else {
                        p.instance_id.0.clone()
                    },
                    condition: InstanceCondition::Unknown,
                    desired: Desired::Unspecified,
                    dot: if fresh {
                        StatusDot::Idle
                    } else {
                        StatusDot::Stale
                    },
                    simple: simple(&p.instance_id),
                    saved_only: fresh,
                    peer_count: None,
                    action: NetworkAction::None,
                    retry_operation: None,
                }),
        );
        networks.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        let mut tabs = vec![NetworkTab::Overview];
        for (cap, tab) in [
            (capability::QUERY_NODES, NetworkTab::Nodes),
            (capability::QUERY_ROUTES, NetworkTab::Routes),
            (capability::QUERY_TRAFFIC, NetworkTab::Traffic),
            (capability::LOGS, NetworkTab::Logs),
        ] {
            if store.has_capability(cap) {
                tabs.push(tab);
            }
        }
        tabs.push(NetworkTab::Configuration);
        let mut system_pages = Vec::new();
        if store.has_capability(capability::LOGS) {
            system_pages.push(SystemPage::Logs);
        }
        if store.has_capability(capability::RECLAIM) {
            system_pages.push(SystemPage::Cleanup);
        }
        if store.has_capability(capability::ADMIN_CORES) {
            system_pages.push(SystemPage::Cores);
        }
        let access = store.has_capability(capability::ADMIN_ALLOW_LIST)
            && store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.role == Role::Admin && n.host_mode == HostMode::Service);
        if access {
            system_pages.push(SystemPage::Access);
        }
        system_pages.push(SystemPage::Settings);
        let admin = AdminGuard::capture(store).is_some();
        let host_hint = if store.unverified_host.is_some() {
            Some(HostHint::Unverified)
        } else if store.session_host_exited {
            Some(HostHint::SessionExited)
        } else {
            match store.link {
                HostLink::NoHost | HostLink::Idle | HostLink::Closed => Some(HostHint::NoHost),
                HostLink::LaunchFailed(_) => Some(HostHint::LaunchFailed),
                HostLink::Launching(_) | HostLink::Connecting => Some(HostHint::Connecting),
                HostLink::Reconnecting { .. } => Some(HostHint::Reconnecting),
                HostLink::UpgradeRequired { .. } => Some(HostHint::UpgradeRequired),
                HostLink::Connected => match store.phase {
                    HostPhase::SelfCheck => Some(HostHint::SelfCheck),
                    HostPhase::DiagnosticOnly => Some(HostHint::Diagnostic),
                    HostPhase::ShuttingDown => Some(HostHint::ShuttingDown),
                    HostPhase::Serving => None,
                    _ => Some(HostHint::UnknownHostPhase),
                },
            }
        };
        let host_hint = host_hint.or_else(|| {
            store
                .operations
                .iter()
                .rev()
                .find(|op| op.status.is_finished())
                .and_then(|op| {
                    if let crate::OperationStatus::Failed(failure) = &op.status
                        && failure.code() == Some(etd_contract::ErrorCode::CoreUnavailable)
                    {
                        return Some(HostHint::CoreUnavailable);
                    }
                    None
                })
        });
        Self {
            networks,
            tabs,
            system_pages,
            read_only,
            host_hint,
            cleanup_count: cleanup_count(store),
            session_exits: store.session_exits.clone(),
            can_select_core: admin && store.has_capability(capability::ADMIN_CORES),
            can_set_allow_list: admin && access,
            can_purge: admin && store.has_capability(capability::ADMIN_PURGE),
        }
    }
}
