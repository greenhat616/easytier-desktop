//! Simple-room creation, temporary invitations and secret-free recent names.
use super::{
    RoomShare, ShareError, SimpleView, decode_share, encode_share_link, generate_room_name,
    validate_room_name,
    vm::{can_control, is_ready, privileged_host},
};
use crate::{
    HostLink, InstanceCondition, OperationKind, OperationStatus, Secret, StateStore, SyncState,
    UserCommand, new_instance_id, ui_prefs::UiPreferences,
};
use etd_contract::{Desired, HostMode, HostPhase, InstanceId, NetworkSpec, RequestId};

/// A room form and its write-only password, held only in memory.
/// The caller passes these to `ConnectSimple`; a new room gets the existing
/// online preset in the actor. Neither a draft nor its password is serialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomDraft {
    pub view: SimpleView,
    pub password: Secret,
}

impl RoomDraft {
    /// Generate independent random room identity and password. UUID v4 uses
    /// the OS CSPRNG and leaves 122 random bits, rendered as 32 lowercase hex
    /// digits without punctuation (including the fixed version/variant bits).
    pub fn generate(current: &SimpleView) -> Self {
        let mut view = current.clone();
        view.room_name = generate_room_name();
        Self {
            view,
            password: Secret::new(uuid::Uuid::new_v4().simple().to_string()),
        }
    }

    /// Paste an official comp_cfg link or EasytierGame code. Import only
    /// room identity and servers; keep the local name and three option flags.
    /// An invalid invitation leaves the caller's current form untouched.
    pub fn import(input: &str, current: &SimpleView) -> Result<Self, ShareError> {
        let share = decode_share(input)?;
        let mut view = current.clone();
        view.room_name = share.room_name;
        view.servers = share.servers;
        Ok(Self {
            view,
            password: share.password,
        })
    }

    /// Explicit display access for the password field, never logs or storage.
    pub fn password_text(&self) -> &str {
        self.password.expose()
    }

    /// Reuse a selected room only when its current verified host snapshot has
    /// the same room name and servers. An explicitly empty password also
    /// requires an open room. Otherwise the actor creates a new instance.
    pub fn into_connect(
        self,
        host: HostMode,
        store: &StateStore,
        selected: Option<&InstanceId>,
    ) -> UserCommand {
        let instance =
            verified_room_instance(store, host, selected, &self.view, Some(&self.password))
                .unwrap_or_else(new_instance_id);
        UserCommand::ConnectSimple {
            host,
            instance,
            view: self.view,
            password: Some(self.password),
        }
    }
}

/// Select a matching room from the current host. An omitted password keeps
/// the existing secret. An explicitly open invitation requires an open room.
pub fn verified_room_instance(
    store: &StateStore,
    host: HostMode,
    selected: Option<&InstanceId>,
    view: &SimpleView,
    password: Option<&Secret>,
) -> Option<InstanceId> {
    let explicitly_passwordless = password.is_some_and(|p| p.expose().is_empty());
    selected
        .filter(|id| {
            store.link == HostLink::Connected
                && store.sync == SyncState::Synced
                && store.unverified_host.is_none()
                && store
                    .negotiated
                    .as_ref()
                    .is_some_and(|n| n.host_mode == host)
                && store
                    .instance(id)
                    .and_then(|e| e.desired.as_ref()?.spec.as_ref())
                    .is_some_and(|spec| can_reuse_room(spec, view, explicitly_passwordless))
        })
        .cloned()
}

pub(crate) fn can_reuse_room(
    spec: &NetworkSpec,
    view: &SimpleView,
    explicitly_passwordless: bool,
) -> bool {
    spec.network_name == view.room_name
        && spec.peers == view.servers
        && (!explicitly_passwordless || !spec.network_secret_set)
}

/// The official invitation URL contains the room password. The wrapper has
/// no serialization implementation, and its Debug representation is masked.
/// Only expose it to the invite dialog and the user's explicit clipboard action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteLink(Secret);

impl InviteLink {
    pub fn as_str(&self) -> &str {
        self.0.expose()
    }
}

/// Export only the room name, supplied password and servers. If the password
/// is no longer in memory, the caller must ask the user for it instead of
/// guessing from a snapshot or looking up a stored credential.
pub fn invite_link(view: &SimpleView, password: &Secret) -> Result<InviteLink, ShareError> {
    encode_share_link(&RoomShare {
        room_name: view.room_name.clone(),
        password: password.clone(),
        servers: view.servers.clone(),
    })
    .map(|link| InviteLink(Secret::new(link)))
}

/// A new-ID ConnectSimple transition. Capture the old selection and its
/// ownership before sending the command; do not mark the new ID as owned
/// until its Apply is durably accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSwitch {
    previous: Option<uuid::Uuid>,
    previous_owned: Option<uuid::Uuid>,
    replacement: InstanceId,
    host: HostMode,
}

impl RoomSwitch {
    /// Call before changing the selected ID. Reusing an existing room (pro
    /// takeover or simple room edit) is not a creation and changes no ownership.
    pub fn begin(prefs: &UiPreferences, store: &StateStore, command: &UserCommand) -> Option<Self> {
        let UserCommand::ConnectSimple { host, instance, .. } = command else {
            return None;
        };
        let id = uuid::Uuid::parse_str(instance.as_str()).ok()?;
        if prefs.simple_instance == Some(id)
            || store.instance(instance).is_some()
            || store.profiles.iter().any(|p| &p.instance_id == instance)
        {
            return None;
        }
        Some(Self {
            previous: prefs.simple_instance,
            previous_owned: prefs.simple_owned_instance,
            replacement: instance.clone(),
            host: *host,
        })
    }

    /// Check a state published after the actor has handled ConnectSimple.
    /// A pending host launch or unconfirmed Apply is not abandoned; a failed
    /// Apply or a superseded/reset creation marker can no longer transfer
    /// ownership. Do not call on the pre-command snapshot used by `begin`.
    pub fn is_abandoned(&self, store: &StateStore) -> bool {
        if store.simple_connecting.as_ref() == Some(&self.replacement) {
            return false;
        }
        let Some((instance, request)) = &store.simple_create else {
            return true;
        };
        instance != &self.replacement
            || store
                .operation(request)
                .is_none_or(|op| matches!(op.status, OperationStatus::Failed(_)))
    }

    /// Called on published states after the join. Inside the atomic prefs
    /// update, returns None until the replacement Apply is accepted. Once
    /// accepted it records the new ownership and optionally supplies the
    /// scoped retirement; send that command once, after the prefs write.
    /// If selection/ownership changed meanwhile, fail closed.
    pub fn finish(
        &self,
        prefs: &mut UiPreferences,
        store: &StateStore,
    ) -> Option<AcceptedRoomSwitch> {
        let replacement = uuid::Uuid::parse_str(self.replacement.as_str()).ok()?;
        if (prefs.simple_instance != self.previous && prefs.simple_instance != Some(replacement))
            || prefs.simple_owned_instance != self.previous_owned
            || !usable_host(store, self.host)
        {
            return None;
        }
        let (created, request) = store.simple_create.as_ref()?;
        let accepted = store.operation(request)?;
        if created != &self.replacement
            || accepted.kind != OperationKind::Apply
            || accepted.instance.as_ref() != Some(created)
            || !matches!(accepted.status, OperationStatus::Accepted(_))
        {
            return None;
        }
        let retire = self
            .previous
            .filter(|id| Some(*id) == self.previous_owned && *id != replacement)
            .and_then(|id| {
                let plan = RetireSimpleRoom {
                    previous: InstanceId(id.to_string()),
                    replacement: self.replacement.clone(),
                    accepted_apply: accepted.request_id.clone(),
                    host: self.host,
                    generation: store.connection_generation?,
                    stream: store.negotiated.as_ref()?.stream_id.clone(),
                };
                plan.permits(store)
                    .then_some(UserCommand::RetireSimpleRoom(plan))
            });
        prefs.simple_instance = Some(replacement);
        prefs.simple_owned_instance = Some(replacement);
        Some(AcceptedRoomSwitch { retire })
    }
}

/// The old Pro-owned selection is merely unlinked (retire is None). Only a
/// proven simple-created stopped room can produce a retirement command.
#[derive(Debug, Clone, PartialEq)]
pub struct AcceptedRoomSwitch {
    pub retire: Option<UserCommand>,
}

/// Sealed, session-bound proof of a previously selected simple-owned room's
/// retirement. The only constructor is `RoomSwitch::finish`, which requires
/// the old ownership marker to match; the actor revalidates host state and
/// the replacement receipt at both enqueue and dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetireSimpleRoom {
    previous: InstanceId,
    replacement: InstanceId,
    accepted_apply: RequestId,
    host: HostMode,
    generation: u64,
    stream: String,
}

impl RetireSimpleRoom {
    pub(crate) fn previous(&self) -> &InstanceId {
        &self.previous
    }

    pub(crate) fn permits(&self, store: &StateStore) -> bool {
        usable_host(store, self.host)
            && store.connection_generation == Some(self.generation)
            && store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.stream_id == self.stream)
            && store
                .cursor
                .as_ref()
                .is_some_and(|c| c.stream_id == self.stream)
            && self.previous != self.replacement
            && store
                .simple_create
                .as_ref()
                .is_some_and(|(instance, request)| {
                    instance == &self.replacement && request == &self.accepted_apply
                })
            && store.operation(&self.accepted_apply).is_some_and(|op| {
                op.kind == OperationKind::Apply
                    && op.instance.as_ref() == Some(&self.replacement)
                    && matches!(op.status, OperationStatus::Accepted(_))
            })
            && store.instance(&self.previous).is_some_and(|entry| {
                entry.desired_state() == Desired::Stopped
                    && entry.condition() == InstanceCondition::Stopped
            })
            && !store.operations.iter().any(|op| {
                op.instance.as_ref() == Some(&self.previous)
                    && matches!(
                        op.kind,
                        OperationKind::Apply | OperationKind::Start | OperationKind::RetryStart
                    )
                    && !op.status.is_finished()
            })
    }
}

fn usable_host(store: &StateStore, host: HostMode) -> bool {
    store.link == HostLink::Connected
        && store.sync == SyncState::Synced
        && store.phase == HostPhase::Serving
        && store.unverified_host.is_none()
        && privileged_host(host)
        && can_control(store)
        && store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.host_mode == host)
}

/// Remember the selected room after it actually becomes ready, never on a
/// click or an accepted Apply alone. Returns whether the preference changed.
/// The caller persists only this update through `UiPreferencesStore::update`.
/// No password, invitation, hostname or server enters the recent-room list.
pub fn remember_connected_room(
    prefs: &mut UiPreferences,
    store: &StateStore,
    selected: &InstanceId,
) -> bool {
    if store.link != HostLink::Connected
        || store.sync != SyncState::Synced
        || store.phase != HostPhase::Serving
        || store.unverified_host.is_some()
        || !store
            .negotiated
            .as_ref()
            .is_some_and(|n| privileged_host(n.host_mode))
    {
        return false;
    }
    let Some(spec) = store
        .instance(selected)
        .filter(|e| is_ready(e.condition()) && e.desired_state() == Desired::Running)
        .and_then(|entry| entry.desired.as_ref()?.spec.as_ref())
    else {
        return false;
    };
    if validate_room_name(&spec.network_name).is_err() {
        return false;
    }
    let before = prefs.recent_rooms.clone();
    prefs.remember_room(&spec.network_name);
    prefs.recent_rooms != before
}
