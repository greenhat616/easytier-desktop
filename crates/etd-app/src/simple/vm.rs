//! Simple-mode read model. The host snapshot is authoritative; the UI only
//! translates these typed presentation states and sends explicit commands.
use super::online_preset;
use crate::{
    ConfigRejection, Failure, HostLink, InstanceCondition, InstanceEntry, LaunchFailure,
    LaunchFailureKind, OperationKind, OperationStatus, StateStore, SyncState, UserCommand,
    launcher_session::HostChoice,
};
use etd_contract::{
    Desired, HostMode, HostPhase, InstanceId, NetworkSpec, QueryKind, RequestId, Role, capability,
    v1::{ManagementAccess, Node},
};
use std::net::IpAddr;

/// Main lobby presentation, independent of the host's transport state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimplePhase {
    Lobby,
    Connecting,
    Connected,
    Disconnecting,
    Failed,
    GaveUp,
}

/// The one primary action allowed for the currently observed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimpleAction {
    Connect,
    Disconnect,
    RetryStart,
    RetryReclaim,
    RetryConfirmStop,
    RetryOperation(RequestId),
    None,
}

/// Localized by the UI, with structured failures kept for the details area.
#[derive(Debug, Clone, PartialEq)]
pub enum SimpleBanner {
    ChooseHost,
    HostPending,
    HostReconnecting,
    HostUnverified,
    UpgradeRequired,
    SessionExited,
    LaunchFailed(LaunchFailure),
    HostSelfCheck,
    HostDiagnostic,
    HostShuttingDown,
    UnknownHostPhase,
    HostSwitchBlocked,
    PermissionDenied,
    Starting,
    ManagementUnavailable,
    Stopping,
    Reclaiming,
    Backoff { next_restart_unix_ms: i64 },
    GaveUp,
    Quarantined,
    CutUnconfirmed,
    Waiting,
    UnknownInstance,
    OperationFailed(Failure),
    ConfigRejected(ConfigRejection),
    OperationUnconfirmed(Failure),
    JoinNotApplied(SimpleJoinFailure),
}

/// Why the user's new settings were not sent to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleJoinFailure {
    PrivilegedHostRequired,
    ActiveSession,
    HostOrRoleMismatch,
    RoomAlreadyActive,
    RoomIdentityChanged,
}

/// Node information for the selected instance only. Missing/failed queries
/// must never be mistaken for an empty, successfully queried room.
#[derive(Debug, Clone, PartialEq)]
pub enum MembersState {
    Disconnected,
    Unsupported,
    Pending,
    Unavailable,
    Loading,
    Failed(Failure),
    Ready(Vec<Node>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct SimpleVm {
    pub phase: SimplePhase,
    pub action: SimpleAction,
    pub banner: Option<SimpleBanner>,
    pub room_name: Option<String>,
    /// Preferred observed address, without CIDR length (IPv4 before IPv6).
    pub ip: Option<String>,
    /// Other currently ready instances. Only these IDs are offered to Stop all.
    pub other_running: Vec<InstanceId>,
    /// False while the host or selected host form is not safe to mutate.
    pub can_stop_other_networks: bool,
    /// Hidden settings which differ from the online preset.
    pub advanced_settings: usize,
    pub members: MembersState,
}

/// The exact other rooms named in a stop confirmation, bound to the host
/// connection and run that supplied them. Never rebuild it after confirming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopOtherNetworks {
    pub(crate) guard: StopOtherGuard,
    ids: Vec<InstanceId>,
}

impl StopOtherNetworks {
    pub fn ids(&self) -> &[InstanceId] {
        &self.ids
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StopOtherGuard {
    generation: u64,
    stream_id: String,
    host: HostMode,
    selected: Option<InstanceId>,
}

impl StopOtherGuard {
    pub(crate) fn permits(&self, store: &StateStore, id: &InstanceId) -> bool {
        can_stop_others(store)
            && store.connection_generation == Some(self.generation)
            && store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.host_mode == self.host && n.stream_id == self.stream_id)
            && store
                .cursor
                .as_ref()
                .is_some_and(|c| c.stream_id == self.stream_id)
            && self.selected.as_ref() != Some(id)
            && store
                .instance(id)
                .is_some_and(|entry| is_ready(entry.condition()))
    }
}

/// Capture the named other networks and host identity before displaying the
/// confirmation. A stale or unauthorised store cannot create a plan.
pub fn confirm_stop_other_networks(
    store: &StateStore,
    selected: Option<&InstanceId>,
) -> Option<StopOtherNetworks> {
    let negotiated = store.negotiated.as_ref()?;
    let guard = StopOtherGuard {
        generation: store.connection_generation?,
        stream_id: negotiated.stream_id.clone(),
        host: negotiated.host_mode,
        selected: selected.cloned(),
    };
    let ids: Vec<_> = store
        .instances
        .keys()
        .filter(|id| guard.permits(store, id))
        .cloned()
        .collect();
    (!ids.is_empty()).then_some(StopOtherNetworks { guard, ids })
}

impl SimpleVm {
    /// Derive presentation from the selected instance and the intended
    /// privileged host. A stale snapshot never enables a mutation.
    pub fn derive(
        store: &StateStore,
        selected: Option<&InstanceId>,
        host: Option<HostMode>,
    ) -> Self {
        let mut vm = Self::derive_state(store, selected, host);
        if let Some((id, reason)) = &store.simple_join_failure
            && Some(id) == selected
            && vm.banner.is_none()
        {
            vm.banner = Some(SimpleBanner::JoinNotApplied(*reason));
        }
        vm
    }

    fn derive_state(
        store: &StateStore,
        selected: Option<&InstanceId>,
        host: Option<HostMode>,
    ) -> Self {
        let entry = selected.and_then(|id| store.instance(id));
        let spec = entry.and_then(|e| e.desired.as_ref()?.spec.as_ref());
        let (phase, action, banner) = instance_state(entry);
        let mut vm = Self {
            phase,
            action,
            banner,
            room_name: spec.map(|s| s.network_name.clone()),
            ip: entry.and_then(instance_ip),
            other_running: store
                .instances
                .iter()
                .filter(|(id, e)| Some(*id) != selected && is_ready(e.condition()))
                .map(|(id, _)| id.clone())
                .collect(),
            can_stop_other_networks: can_stop_others(store),
            advanced_settings: spec.map_or(0, advanced_setting_count),
            members: members_state(store, entry),
        };
        let connect_action = if host.is_some_and(privileged_host) {
            SimpleAction::Connect
        } else {
            SimpleAction::None
        };

        // A connection to the selected host may be in flight before there is
        // an Apply operation or instance. Never enable a second join then.
        if store
            .simple_connecting
            .as_ref()
            .is_some_and(|id| Some(id) == selected)
        {
            vm.phase = SimplePhase::Connecting;
            vm.action = SimpleAction::None;
            vm.banner = Some(
                if store.link == HostLink::Connected && store.phase == HostPhase::SelfCheck {
                    SimpleBanner::HostSelfCheck
                } else {
                    SimpleBanner::HostPending
                },
            );
            return vm;
        }

        if store.unverified_host.is_some() {
            vm.action = SimpleAction::None;
            vm.banner = Some(SimpleBanner::HostUnverified);
            return vm;
        }
        if store.session_host_exited {
            vm.phase = SimplePhase::Failed;
            vm.action = connect_action;
            vm.banner = Some(SimpleBanner::SessionExited);
            return vm;
        }
        match &store.link {
            HostLink::Idle | HostLink::NoHost | HostLink::Closed => {
                vm.phase = SimplePhase::Lobby;
                vm.action = connect_action;
                vm.banner = host.is_none().then_some(SimpleBanner::ChooseHost);
                return vm;
            }
            HostLink::Launching(_) | HostLink::Connecting => {
                vm.phase = SimplePhase::Connecting;
                vm.action = SimpleAction::None;
                vm.banner = Some(SimpleBanner::HostPending);
                return vm;
            }
            HostLink::LaunchFailed(failure) => {
                vm.phase = SimplePhase::Failed;
                vm.action = connect_action;
                vm.banner = Some(SimpleBanner::LaunchFailed(failure.clone()));
                return vm;
            }
            HostLink::Reconnecting { .. } => {
                vm.action = SimpleAction::None;
                vm.banner = Some(SimpleBanner::HostReconnecting);
                return vm;
            }
            HostLink::UpgradeRequired { .. } => {
                vm.phase = SimplePhase::Failed;
                vm.action = SimpleAction::None;
                vm.banner = Some(SimpleBanner::UpgradeRequired);
                return vm;
            }
            HostLink::Connected => {}
        }
        if store.sync != SyncState::Synced {
            vm.action = SimpleAction::None;
            vm.banner = Some(SimpleBanner::HostPending);
            return vm;
        }
        let current_host = store.negotiated.as_ref().map(|n| n.host_mode);
        // Installing a service changes the next join's target, not the host
        // of an already active room. Keep its real state and stop action.
        let active_room = entry.is_some_and(|e| {
            e.desired_state() == Desired::Running || e.condition() != InstanceCondition::Stopped
        }) || store.operations.iter().any(|op| {
            op.instance.as_ref() == selected
                && matches!(
                    op.kind,
                    OperationKind::Apply | OperationKind::Start | OperationKind::RetryStart
                )
                && !op.status.is_finished()
        });
        if !current_host.is_some_and(privileged_host)
            || (!active_room && host.is_some_and(|wanted| Some(wanted) != current_host))
        {
            vm.phase = SimplePhase::Lobby;
            vm.action = connect_action;
            vm.banner = host.is_none().then_some(SimpleBanner::ChooseHost);
            vm.ip = None;
            vm.members = MembersState::Disconnected;
            if host.is_some_and(|wanted| host_switch_blocked(store, current_host, wanted)) {
                vm.action = SimpleAction::None;
                vm.banner = Some(SimpleBanner::HostSwitchBlocked);
            }
            return vm;
        }
        let host_banner = match store.phase {
            HostPhase::Serving => None,
            HostPhase::SelfCheck => Some(SimpleBanner::HostSelfCheck),
            HostPhase::DiagnosticOnly => Some(SimpleBanner::HostDiagnostic),
            HostPhase::ShuttingDown => Some(SimpleBanner::HostShuttingDown),
            HostPhase::Unspecified => Some(SimpleBanner::UnknownHostPhase),
        };
        if host_banner.is_some() {
            vm.action = SimpleAction::None;
            vm.banner = host_banner;
            return vm;
        }
        if !can_control(store) {
            vm.action = SimpleAction::None;
            vm.banner = Some(SimpleBanner::PermissionDenied);
            return vm;
        }

        // The operation queue covers the gap between a user's click, the
        // receipt, and the corresponding desired/status events.
        if let Some(op) = store.operations.iter().rev().find(|op| {
            op.instance.as_ref().is_some_and(|id| Some(id) == selected)
                && matches!(
                    op.kind,
                    OperationKind::Apply
                        | OperationKind::Start
                        | OperationKind::Stop
                        | OperationKind::RetryStart
                        | OperationKind::RetryReclaim
                )
        }) {
            match &op.status {
                OperationStatus::Queued | OperationStatus::Sending => {
                    vm.phase = if op.kind == OperationKind::Stop {
                        SimplePhase::Disconnecting
                    } else {
                        SimplePhase::Connecting
                    };
                    vm.action = SimpleAction::None;
                    vm.banner = Some(if op.kind == OperationKind::Stop {
                        SimpleBanner::Stopping
                    } else {
                        SimpleBanner::Starting
                    });
                }
                OperationStatus::Unconfirmed(failure) => {
                    vm.action = SimpleAction::RetryOperation(op.request_id.clone());
                    vm.banner = Some(SimpleBanner::OperationUnconfirmed(failure.clone()));
                    if vm.phase == SimplePhase::Lobby {
                        vm.phase = SimplePhase::Failed;
                    }
                }
                OperationStatus::Failed(failure) => {
                    // Keep the actual connected/cleanup/retry state, but make
                    // the most recent failed operation visible in details.
                    vm.banner = Some(SimpleBanner::OperationFailed(failure.clone()));
                    if vm.phase == SimplePhase::Lobby {
                        vm.phase = SimplePhase::Failed;
                    }
                }
                OperationStatus::ConfigRejected(reason) => {
                    vm.banner = Some(SimpleBanner::ConfigRejected(reason.clone()));
                    if vm.phase == SimplePhase::Lobby {
                        vm.phase = SimplePhase::Failed;
                    }
                }
                OperationStatus::Accepted(receipt) if receipt.revision == store.revision => {
                    let desired = entry.map(InstanceEntry::desired_state);
                    if matches!(
                        op.kind,
                        OperationKind::Apply | OperationKind::Start | OperationKind::RetryStart
                    ) && desired != Some(Desired::Running)
                        && vm.phase == SimplePhase::Lobby
                    {
                        vm.phase = SimplePhase::Connecting;
                        vm.action = SimpleAction::None;
                        vm.banner = Some(SimpleBanner::Starting);
                    } else if op.kind == OperationKind::Stop && desired == Some(Desired::Running) {
                        vm.phase = SimplePhase::Disconnecting;
                        vm.action = SimpleAction::None;
                        vm.banner = Some(SimpleBanner::Stopping);
                    }
                }
                OperationStatus::Accepted(_) | OperationStatus::ReportChanged => {}
            }
        }
        vm
    }
}

pub(crate) fn is_ready(condition: InstanceCondition) -> bool {
    matches!(
        condition,
        InstanceCondition::RunningBasic | InstanceCondition::Running
    )
}

fn can_stop_others(store: &StateStore) -> bool {
    store.link == HostLink::Connected
        && store.sync == SyncState::Synced
        && store.phase == HostPhase::Serving
        && can_control(store)
        && store.unverified_host.is_none()
}

pub(crate) fn privileged_host(mode: HostMode) -> bool {
    matches!(mode, HostMode::Service | HostMode::ElevatedSession)
}

pub(crate) fn can_control(store: &StateStore) -> bool {
    store
        .negotiated
        .as_ref()
        .is_some_and(|n| matches!(n.role, Role::Control | Role::Admin))
}

/// Switching away from a session-form host can release its lease and stop
/// unrelated networks. Do not do that as a side effect of a simple join.
pub(crate) fn host_switch_blocked(
    store: &StateStore,
    current: Option<HostMode>,
    wanted: HostMode,
) -> bool {
    current.is_some_and(|mode| {
        mode != wanted && matches!(mode, HostMode::User | HostMode::ElevatedSession)
    }) && (store.sync != SyncState::Synced
        || store.instances.values().any(|entry| {
            entry.desired_state() == Desired::Running
                || entry.condition() != InstanceCondition::Stopped
        })
        || store.operations.iter().any(|op| {
            matches!(
                op.kind,
                OperationKind::Apply | OperationKind::Start | OperationKind::RetryStart
            ) && matches!(
                op.status,
                OperationStatus::Queued
                    | OperationStatus::Sending
                    | OperationStatus::Unconfirmed(_)
            )
        }))
}

fn instance_state(
    entry: Option<&InstanceEntry>,
) -> (SimplePhase, SimpleAction, Option<SimpleBanner>) {
    use InstanceCondition as C;
    use SimpleAction as A;
    use SimpleBanner as B;
    use SimplePhase as P;
    let Some(entry) = entry else {
        return (P::Lobby, A::Connect, None);
    };
    let stopping = entry.desired_state() == Desired::Stopped;
    match entry.condition() {
        C::Stopped if entry.desired_state() == Desired::Running => {
            (P::Connecting, A::None, Some(B::Starting))
        }
        C::Stopped => (P::Lobby, A::Connect, None),
        C::Starting if stopping => (P::Disconnecting, A::None, Some(B::Stopping)),
        C::Starting => (P::Connecting, A::None, Some(B::Starting)),
        C::RunningBasic | C::Running if stopping => (P::Disconnecting, A::None, Some(B::Stopping)),
        C::RunningBasic => (P::Connected, A::Disconnect, Some(B::ManagementUnavailable)),
        C::Running => (P::Connected, A::Disconnect, None),
        C::Stopping => (P::Disconnecting, A::None, Some(B::Stopping)),
        C::Reclaiming => (P::Disconnecting, A::None, Some(B::Reclaiming)),
        C::Backoff => (
            P::Connecting,
            if stopping { A::None } else { A::Disconnect },
            Some(B::Backoff {
                next_restart_unix_ms: entry.status.as_ref().map_or(0, |s| s.next_restart_unix_ms),
            }),
        ),
        C::GaveUp => (P::GaveUp, A::RetryStart, Some(B::GaveUp)),
        C::Quarantined => (P::Failed, A::RetryReclaim, Some(B::Quarantined)),
        C::CutUnconfirmed => (P::Failed, A::RetryConfirmStop, Some(B::CutUnconfirmed)),
        C::Waiting => (
            P::Connecting,
            if stopping { A::None } else { A::Disconnect },
            Some(B::Waiting),
        ),
        C::Unknown => (P::Connecting, A::None, Some(B::UnknownInstance)),
    }
}

fn instance_ip(entry: &InstanceEntry) -> Option<String> {
    let parsed = entry
        .status
        .as_ref()?
        .addresses
        .iter()
        .filter_map(|s| s.split('/').next()?.parse::<IpAddr>().ok());
    let mut fallback = None;
    for ip in parsed {
        if ip.is_ipv4() {
            return Some(ip.to_string());
        }
        if fallback.is_none() {
            fallback = Some(ip.to_string());
        }
    }
    fallback
}

fn members_state(store: &StateStore, entry: Option<&InstanceEntry>) -> MembersState {
    let Some(entry) = entry.filter(|e| is_ready(e.condition())) else {
        return MembersState::Disconnected;
    };
    if !store.has_capability(capability::QUERY_NODES) {
        return MembersState::Unsupported;
    }
    match entry.status.as_ref().map(|s| s.management()) {
        Some(ManagementAccess::Pending) => return MembersState::Pending,
        Some(ManagementAccess::Available) => {}
        _ => return MembersState::Unavailable,
    }
    let Some(watch) = store.watched.as_ref().filter(|w| w.id == entry.id) else {
        return MembersState::Loading;
    };
    if let Some((_, failure)) = watch
        .errors
        .iter()
        .find(|(kind, _)| *kind == QueryKind::Nodes)
    {
        return MembersState::Failed(failure.clone());
    }
    watch
        .nodes
        .clone()
        .map_or(MembersState::Loading, MembersState::Ready)
}

/// Valid existing choice, automatic sole instance, or a list for the UI's
/// explicit pro-to-simple selection. Never creates or stops an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimplePick {
    None,
    Selected(InstanceId),
    Choose(Vec<InstanceId>),
}

pub fn pick_simple_instance(store: &StateStore, preferred: Option<&InstanceId>) -> SimplePick {
    if let Some(id) = preferred.filter(|id| store.instances.contains_key(*id)) {
        return SimplePick::Selected(id.clone());
    }
    let ids: Vec<_> = store.instances.keys().cloned().collect();
    match ids.as_slice() {
        [] => SimplePick::None,
        [id] => SimplePick::Selected(id.clone()),
        _ => SimplePick::Choose(ids),
    }
}

/// Prefer an installed or already-connected service, never a user host.
/// An elevated session is only selected by an explicit saved choice or an
/// already-connected elevated session; this function does not launch it.
pub fn simple_host_mode(
    store: &StateStore,
    service_installed: bool,
    choice: Option<HostChoice>,
) -> Option<HostMode> {
    let current = store
        .negotiated
        .as_ref()
        .map(|n| n.host_mode)
        .filter(|_| store.link == HostLink::Connected);
    if service_installed
        || current == Some(HostMode::Service)
        || matches!(&store.link, HostLink::LaunchFailed(f) if f.kind == LaunchFailureKind::ServiceInstalled)
    {
        Some(HostMode::Service)
    } else {
        match choice {
            Some(HostChoice::Service) => Some(HostMode::Service),
            Some(HostChoice::ElevatedSession) => Some(HostMode::ElevatedSession),
            None if current == Some(HostMode::ElevatedSession) => Some(HostMode::ElevatedSession),
            None => None,
        }
    }
}

/// The service has no UI lease, so the selected simple room gets an explicit
/// stop before the exit gate drains queued work. Session forms instead give
/// back their lease with StopInstances. No other service instance is touched.
pub fn quit_disconnect(
    _store: &StateStore,
    selected: Option<&InstanceId>,
    disconnect_on_exit: bool,
) -> Option<UserCommand> {
    let id = selected?;
    if !disconnect_on_exit {
        return None;
    }
    // The actor checks its latest host and queue; the UI can be one state
    // behind a just-clicked Connect. Passing the exit intent even in that gap
    // avoids leaving a newly accepted service room running after quit.
    Some(UserCommand::DisconnectSimpleOnExit(id.clone()))
}

/// Count hidden settings differing from the gaming preset. Each field counts
/// once, including presence-bearing 1.1 fields; visible options and secret
/// hints are deliberately excluded.
pub fn advanced_setting_count(spec: &NetworkSpec) -> usize {
    let preset = online_preset();
    macro_rules! count_fields {
        ($left:expr, $right:expr; $($field:ident),+ $(,)?) => {
            0 $(+ usize::from($left.$field != $right.$field))+
        };
    }
    let fields = count_fields!(spec, preset;
        ipv4, listeners, no_listener, proxy_cidrs, exit_nodes, enable_exit_node, mtu, no_tun,
        socks5_port, port_forwards, magic_dns, public_ipv6_provider, secure_mode, dhcp_ipv4_cidr,
        ipv6_cidr, mapped_listeners, stun_servers, stun_servers_v6, tcp_stun_servers,
        relay_network_whitelist, proxy_networks, manual_routes, tcp_whitelist, udp_whitelist,
        managed_credentials,
    );
    let flags = spec.flags.clone().unwrap_or_default();
    let preset_flags = preset.flags.unwrap_or_default();
    fields
        + count_fields!(flags, preset_flags;
            disable_encryption, enable_kcp_proxy, enable_quic_proxy, disable_udp_hole_punching,
            relay_all_peer_rpc, multi_thread, disable_ipv6, use_smoltcp, bind_device, compression,
            default_protocol, p2p_only, lazy_p2p, need_p2p, disable_tcp_hole_punching,
            disable_sym_hole_punching, disable_upnp, disable_relay_data, prefer_peer_relay,
            disable_relay_kcp, disable_relay_quic, enable_relay_foreign_network_kcp,
            enable_relay_foreign_network_quic, foreign_relay_bps_limit, instance_recv_bps_limit,
            multi_thread_count, encryption_algorithm, disable_kcp_input, disable_quic_input,
            enable_udp_fec, enable_udp_fec_kcp, enable_udp_fec_quic,
        )
}
