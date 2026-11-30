//! Simple-room creation, temporary invitations and secret-free recent names.
use super::{
    RoomShare, ShareError, SimpleView, decode_share, encode_share_link, generate_room_name,
    validate_room_name,
    vm::{is_ready, privileged_host},
};
use crate::{HostLink, Secret, StateStore, SyncState, ui_prefs::UiPreferences};
use etd_contract::{Desired, HostPhase, InstanceId};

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
    pub fn generate(hostname: String) -> Self {
        Self {
            view: SimpleView::new_room(generate_room_name(), hostname),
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
