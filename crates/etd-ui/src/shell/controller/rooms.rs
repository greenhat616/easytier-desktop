//! Keep replacement-room selection provisional until its own Apply is accepted.
//! Invitations live on the controller, outside the model and preference document.
use super::UiController;
use crate::{model::UiModel, theme};
use etd_app::{
    HostLink, InstanceCondition, Operation, OperationKind, OperationStatus, Secret, StateStore,
    SyncState, UserCommand,
    simple::{
        SimpleView,
        room::{
            InviteLink, RoomSwitch, invite_link, remember_connected_room, verified_room_instance,
        },
    },
    ui_prefs::UiMode,
};
use etd_contract::{Desired, HostMode, HostPhase, InstanceId, NetworkSpec, RequestId, Role};
use gpui_kit::App;

#[derive(Default)]
pub(super) struct RoomSession {
    pending: Option<Join>,
    invitation: Option<BoundInvitation>,
    feedback: Option<JoinFeedback>,
}

// Local transport and preference refusals precede an actor failure. Do not
// retain the rejected command: it may hold a password and invitation servers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JoinFeedback {
    Pending,
    SelectionChanged,
    SelectionChangedAfterApply,
    PreferencesUnavailable,
}

struct RoomIdentity {
    instance: InstanceId,
    host: HostMode,
    view: SimpleView,
}

impl RoomIdentity {
    fn on_host(&self, store: &StateStore) -> bool {
        matches!(self.host, HostMode::Service | HostMode::ElevatedSession)
            && !store.session_host_exited
            && store.link == HostLink::Connected
            && store.sync == SyncState::Synced
            && store.phase == HostPhase::Serving
            && store.unverified_host.is_none()
            && store.negotiated.as_ref().is_some_and(|n| {
                n.host_mode == self.host && matches!(n.role, Role::Admin | Role::Control)
            })
    }

    fn matches(&self, spec: &NetworkSpec) -> bool {
        spec.network_name == self.view.room_name && spec.peers == self.view.servers
    }
}

struct Join {
    room: RoomIdentity,
    previous: Option<InstanceId>,
    switch: Option<RoomSwitch>,
    invitation: Option<InviteLink>,
    prior_applies: Vec<RequestId>,
    before_link: HostLink,
    saw_actor: bool,
    session: Option<(u64, String)>,
    prior_failure: Option<(InstanceId, etd_app::simple::vm::SimpleJoinFailure)>,
}

impl Join {
    fn apply<'a>(&self, store: &'a StateStore) -> Option<&'a Operation> {
        store.operations.iter().rev().find(|op| {
            op.kind == OperationKind::Apply
                && op.instance.as_ref() == Some(&self.room.instance)
                && !self.prior_applies.contains(&op.request_id)
        })
    }

    /// Only the actor can associate a particular Apply with this Simple creation.
    /// Editing a room generates no such marker, so a same-ID Pro Apply cannot
    /// authorize disclosure of a password supplied to the Simple form.
    fn creation<'a>(&self, store: &'a StateStore) -> Option<&'a Operation> {
        let (id, request) = store.simple_create.as_ref()?;
        if id != &self.room.instance || self.prior_applies.contains(request) {
            return None;
        }
        store
            .operation(request)
            .filter(|op| op.kind == OperationKind::Apply && op.instance.as_ref() == Some(id))
    }

    fn failed(&mut self, store: &StateStore) -> bool {
        let id = &self.room.instance;
        self.saw_actor |=
            store.simple_connecting.as_ref() == Some(id) || self.creation(store).is_some();
        let refused = store
            .simple_join_failure
            .as_ref()
            .is_some_and(|(failed, _)| failed == id)
            && (self.saw_actor || self.prior_failure != store.simple_join_failure);
        let disconnected = (self.before_link != store.link || self.saw_actor)
            && matches!(
                store.link,
                HostLink::NoHost
                    | HostLink::Closed
                    | HostLink::LaunchFailed(_)
                    | HostLink::Reconnecting { .. }
                    | HostLink::UpgradeRequired { .. }
            );
        if self.session.is_some() && !self.room.on_host(store) {
            self.invitation = None;
        }
        let session = host_session(store);
        let changed_host = self.session.is_some() && self.session != session;
        if self.room.on_host(store) && self.session.is_none() {
            self.session = session;
        }
        refused
            || disconnected
            || changed_host
            || store.session_host_exited
            || store.unverified_host.is_some()
            || self
                .creation(store)
                .is_some_and(|op| matches!(op.status, OperationStatus::Failed(_)))
            || (self.saw_actor && self.switch.as_ref().is_some_and(|s| s.is_abandoned(store)))
    }
}

fn host_session(store: &StateStore) -> Option<(u64, String)> {
    Some((
        store.connection_generation?,
        store.negotiated.as_ref()?.stream_id.clone(),
    ))
}

struct BoundInvitation {
    room: RoomIdentity,
    generation: u64,
    stream: String,
    revision: u64,
    link: InviteLink,
    ready_epoch: Option<u64>,
}

impl BoundInvitation {
    fn valid(&self, model: &UiModel) -> bool {
        let store = &model.store;
        if model.mode != Some(UiMode::Simple)
            || model.simple_instance.as_ref() != Some(&self.room.instance)
            || model.simple_host() != Some(self.room.host)
            || !self.room.on_host(store)
            || store.connection_generation != Some(self.generation)
            || store
                .negotiated
                .as_ref()
                .is_none_or(|n| n.stream_id != self.stream)
            || store
                .cursor
                .as_ref()
                .is_none_or(|c| c.stream_id != self.stream)
            || store
                .simple_join_failure
                .as_ref()
                .is_some_and(|(id, _)| id == &self.room.instance)
            || store.revision > self.revision
        {
            return false;
        }
        let Some(entry) = store.instance(&self.room.instance) else {
            return self.ready_epoch.is_none();
        };
        if entry
            .desired
            .as_ref()
            .and_then(|d| d.spec.as_ref())
            .is_some_and(|spec| {
                !self.room.matches(spec)
                    || (store.revision == self.revision && !spec.network_secret_set)
            })
            || matches!(
                entry.condition(),
                InstanceCondition::GaveUp
                    | InstanceCondition::Quarantined
                    | InstanceCondition::Stopping
                    | InstanceCondition::Reclaiming
                    | InstanceCondition::CutUnconfirmed
                    | InstanceCondition::Backoff
            )
        {
            return false;
        }
        self.ready_epoch.is_none_or(|epoch| {
            self.ready(store) && entry.status.as_ref().is_some_and(|s| s.epoch == epoch)
        })
    }

    fn ready(&self, store: &StateStore) -> bool {
        store.revision == self.revision
            && store.instance(&self.room.instance).is_some_and(|e| {
                e.desired_state() == Desired::Running
                    && matches!(
                        e.condition(),
                        InstanceCondition::RunningBasic | InstanceCondition::Running
                    )
                    && e.desired
                        .as_ref()
                        .and_then(|d| d.spec.as_ref())
                        .is_some_and(|s| s.network_secret_set && self.room.matches(s))
            })
    }
}

impl UiController {
    pub(crate) fn join_feedback(&self) -> Option<(&'static str, &'static str)> {
        use crate::i18n::t;
        Some(match self.rooms.borrow().feedback? {
            JoinFeedback::Pending => ("simple-join-pending", t!("UI3-shell.join.pending")),
            JoinFeedback::SelectionChanged => (
                "simple-join-selection-changed",
                t!("UI3-shell.join.selection_changed"),
            ),
            JoinFeedback::SelectionChangedAfterApply => (
                "simple-join-selection-changed-after-apply",
                t!("UI3-shell.join.selection_changed_after_apply"),
            ),
            JoinFeedback::PreferencesUnavailable => (
                "simple-join-preferences",
                t!("UI3-shell.join.preferences_unavailable"),
            ),
        })
    }

    fn refuse_join(&self, reason: JoinFeedback, cx: &mut App) {
        self.rooms.borrow_mut().feedback = Some(reason);
        self.model.update(cx, |_, cx| cx.notify());
    }

    pub(crate) fn dismiss_join_feedback(&self, cx: &mut App) {
        self.rooms.borrow_mut().feedback = None;
        self.model.update(cx, |_, cx| cx.notify());
    }

    pub(crate) fn room_invitation(&self, cx: &App) -> Option<InviteLink> {
        let rooms = self.rooms.borrow();
        let invitation = rooms.invitation.as_ref()?;
        let model = self.model.read(cx);
        (invitation.valid(model) && invitation.ready(&model.store)).then(|| invitation.link.clone())
    }

    pub(crate) fn dismiss_first_connect_tip(&self, cx: &mut App) {
        self.model.update(cx, |model, cx| {
            model.first_connect_tip = false;
            cx.notify();
        });
    }

    pub(super) fn leave_room_ui(&self, cx: &mut App) {
        let mut rooms = self.rooms.borrow_mut();
        rooms.invitation = None;
        rooms.feedback = None;
        let pending = rooms.pending.take();
        drop(rooms);
        self.model.update(cx, |m, cx| {
            m.first_connect_tip = false;
            m.unowned_room_notice = None;
            if let Some(join) = pending.filter(|j| j.switch.is_some()) {
                m.simple_instance = join.previous;
            }
            cx.notify();
        });
    }

    /// The host reported a different room behind the saved ID. Give up the old
    /// removal authority before capturing the replacement switch's preconditions.
    fn relinquish_refused_room(&self, cx: &mut App) -> Result<(), JoinFeedback> {
        use etd_app::simple::vm::SimpleJoinFailure::RoomIdentityChanged;

        let model = self.model.read(cx);
        let Some((refused, RoomIdentityChanged)) = &model.store.simple_join_failure else {
            return Err(JoinFeedback::SelectionChanged);
        };
        if model.simple_instance.as_ref() != Some(refused) {
            return Err(JoinFeedback::SelectionChanged);
        }
        let cached = theme::desktop_preferences(cx);
        let selected = cached.and_then(|p| p.simple_instance);
        let owned = cached.and_then(|p| p.simple_owned_instance);
        if selected.is_some_and(|id| id.to_string() != refused.0)
            || (owned.is_some() && owned != selected)
        {
            return Err(JoinFeedback::SelectionChanged);
        }
        let updated = theme::update_room_preferences(
            |p| {
                if p.simple_instance != selected || p.simple_owned_instance != owned {
                    return false;
                }
                p.simple_owned_instance = None;
                true
            },
            cx,
        );
        // An in-memory gallery can proceed only when it had no removal authority.
        match updated {
            Some((false, _)) => Err(JoinFeedback::SelectionChanged),
            Some((true, durable)) if durable || owned.is_none() => Ok(()),
            _ => Err(JoinFeedback::PreferencesUnavailable),
        }
    }

    pub(crate) fn join_room(
        &self,
        view: SimpleView,
        password: Option<Secret>,
        force_fresh: bool,
        cx: &mut App,
    ) {
        self.cancel_startup_reconnect();
        let model = self.model.read(cx);
        let Some(host) = model.simple_host() else {
            return;
        };
        if model.needs_service_selection() {
            return;
        }
        if force_fresh && let Err(reason) = self.relinquish_refused_room(cx) {
            self.refuse_join(reason, cx);
            return;
        }
        let model = self.model.read(cx);
        let store = &model.store;
        if self.rooms.borrow().pending.is_some()
            && !force_fresh
            && !matches!(
                store.link,
                HostLink::Closed | HostLink::NoHost | HostLink::LaunchFailed(_)
            )
        {
            self.refuse_join(JoinFeedback::Pending, cx);
            return;
        }
        let selected = model.simple_instance.as_ref().filter(|_| !force_fresh);
        // An offline profile identifies the selected room but cannot confirm
        // it is open. Only the live host can establish that for an invitation.
        let explicitly_passwordless = password.as_ref().is_some_and(|p| p == &Secret::new(""));
        let offline = selected.filter(|id| {
            matches!(
                store.link,
                HostLink::Idle | HostLink::Closed | HostLink::NoHost | HostLink::LaunchFailed(_)
            ) && !explicitly_passwordless
                && store.unverified_host.is_none()
                && store.profiles.iter().any(|p| {
                    &p.instance_id == *id
                        && p.spec.network_name == view.room_name
                        && p.spec.peers == view.servers
                })
        });
        // The host snapshot itself can confirm an open room. Keep only an
        // explicitly supplied password for a protected room's invitation.
        let invitation = password
            .as_ref()
            .filter(|_| !explicitly_passwordless)
            .and_then(|p| invite_link(&view, p).ok());
        let instance = verified_room_instance(store, host, selected, &view, password.as_ref())
            .or_else(|| offline.cloned())
            .unwrap_or_else(etd_app::new_instance_id);
        let command = UserCommand::ConnectSimple {
            host,
            instance: instance.clone(),
            view: view.clone(),
            password,
        };
        let prefs = theme::desktop_preferences(cx).cloned().unwrap_or_default();
        let room = RoomIdentity {
            host,
            instance: instance.clone(),
            view,
        };
        let session = room.on_host(store).then(|| host_session(store)).flatten();
        let pending = Join {
            switch: RoomSwitch::begin(&prefs, store, &command),
            previous: prefs.simple_instance.map(|id| InstanceId(id.to_string())),
            prior_applies: store
                .operations
                .iter()
                .filter(|op| {
                    op.instance.as_ref() == Some(&instance) && op.kind == OperationKind::Apply
                })
                .map(|op| op.request_id.clone())
                .collect(),
            before_link: store.link.clone(),
            prior_failure: store.simple_join_failure.clone(),
            saw_actor: false,
            session,
            room,
            invitation,
        };
        // An edit to a verified existing instance has no creation receipt. The
        // actor checks it again before applying; any invitation needs fresh input.
        let track_creation = pending.switch.is_some()
            || !pending.room.on_host(store)
            || store.instance(&instance).is_none();
        if !self.queue_command(command) {
            return;
        }
        if model.simple_instance.as_ref() != Some(&instance) {
            self.close_members(cx);
        }
        *self.rooms.borrow_mut() = RoomSession {
            pending: track_creation.then_some(pending),
            invitation: None,
            feedback: None,
        };
        self.model.update(cx, |m, cx| {
            m.simple_instance = Some(instance);
            m.pick_on_entry = false;
            m.first_connect_tip = false;
            m.unowned_room_notice = None;
            cx.notify();
        });
        self.sync_members(cx);
    }

    /// Only actor publications reach this hook, never a local selection repaint.
    pub(super) fn observe_rooms(&self, cx: &mut App) {
        let retire = self.model.update(cx, |model, cx| {
            if model.mode != Some(UiMode::Simple) {
                return None;
            }
            let mut rooms = self.rooms.borrow_mut();
            let retire = rooms.observe_join(model, cx);
            rooms.invitation = rooms.invitation.take().filter(|b| b.valid(model));
            if let Some(b) = &mut rooms.invitation
                && b.ready_epoch.is_none()
                && b.ready(&model.store)
            {
                b.ready_epoch = model
                    .store
                    .instance(&b.room.instance)
                    .and_then(|e| e.status.as_ref())
                    .map(|s| s.epoch);
            }
            if rooms.pending.is_none() {
                if rooms.feedback == Some(JoinFeedback::Pending) {
                    rooms.feedback = None;
                }
                remember(model, cx);
            }
            drop(rooms);
            cx.notify();
            retire
        });
        self.sync_members(cx);
        if let Some(retire) = retire {
            self.send_command(retire);
        }
    }
}

impl RoomSession {
    fn observe_join(&mut self, model: &mut UiModel, cx: &mut App) -> Option<UserCommand> {
        let mut join = self.pending.take()?;
        let store = &model.store;
        if model.simple_instance.as_ref() != Some(&join.room.instance) || join.failed(store) {
            return None;
        }
        let creation = join.creation(store);
        // Existing rooms are edits. They have no actor marker for binding an invitation.
        if join.switch.is_none() && creation.is_none() && join.apply(store).is_some() {
            return None;
        }
        let accepted = creation.and_then(|op| match &op.status {
            OperationStatus::Accepted(receipt) if receipt.request_id == op.request_id.0 => {
                Some(receipt.revision)
            }
            _ => None,
        });
        let Some(revision) = accepted.filter(|_| join.room.on_host(store)) else {
            if creation.is_some_and(|op| matches!(op.status, OperationStatus::Unconfirmed(_))) {
                join.invitation = None;
            }
            self.pending = Some(join);
            return None;
        };
        let mut retire = None;
        if let Some(switch) = &join.switch {
            let result = theme::update_room_preferences(|prefs| switch.finish(prefs, store), cx);
            match result {
                Some((Some(accepted), durable)) => {
                    if durable {
                        retire = accepted.retire;
                    }
                }
                _ => {
                    self.feedback = Some(if result.is_some() {
                        JoinFeedback::SelectionChangedAfterApply
                    } else {
                        JoinFeedback::PreferencesUnavailable
                    });
                    model.simple_instance = theme::desktop_preferences(cx)
                        .map(|p| p.simple_instance.map(|id| InstanceId(id.to_string())))
                        .unwrap_or(join.previous);
                    return None;
                }
            }
        }
        if let (Some(link), Some(generation), Some(host)) = (
            join.invitation,
            store.connection_generation,
            &store.negotiated,
        ) {
            self.invitation = Some(BoundInvitation {
                room: join.room,
                generation,
                stream: host.stream_id.clone(),
                revision,
                link,
                ready_epoch: None,
            });
        }
        retire
    }
}

fn remember(model: &mut UiModel, cx: &mut App) {
    let Some(id) = model.simple_instance.as_ref() else {
        return;
    };
    let store = &model.store;
    if store.session_host_exited
        || store.simple_connecting.as_ref() == Some(id)
        || store
            .simple_join_failure
            .as_ref()
            .is_some_and(|(failed, _)| failed == id)
        || store
            .negotiated
            .as_ref()
            .is_none_or(|n| Some(n.host_mode) != model.simple_host())
        || store
            .operations
            .iter()
            .rev()
            .find(|op| op.instance.as_ref() == Some(id))
            .is_some_and(|op| !matches!(op.status, OperationStatus::Accepted(_)))
    {
        return;
    }
    let Some(cached) = theme::desktop_preferences(cx) else {
        return;
    };
    if cached
        .simple_instance
        .is_none_or(|selected| selected.to_string() != id.0)
    {
        return;
    }
    let mut preview = cached.clone();
    if !remember_connected_room(&mut preview, &model.store, id) {
        return;
    }
    if let Some((tip, _)) = theme::update_room_preferences(
        |prefs| {
            let first = prefs.recent_rooms.is_empty();
            let selected = prefs
                .simple_instance
                .is_some_and(|selected| selected.to_string() == id.0);
            selected && remember_connected_room(prefs, &model.store, id) && first
        },
        cx,
    ) {
        if let Some(prefs) = theme::desktop_preferences(cx) {
            model.recent_rooms.clone_from(&prefs.recent_rooms);
        }
        model.first_connect_tip = tip;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_app::{
        InstanceEntry,
        simple::room::RoomDraft,
        ui_prefs::{UiPreferences, UiPreferencesStore},
    };
    use etd_contract::{
        DesiredInstance, EventCursor, InstanceState, InstanceStatus, Negotiated, Receipt,
        VERSION_MAJOR, VERSION_MINOR,
    };
    use gpui_kit::TestAppContext;

    fn stopped_room_store(old: &InstanceId) -> StateStore {
        let stream = "room-test".to_owned();
        let mut store = StateStore {
            link: HostLink::Connected,
            phase: HostPhase::Serving,
            sync: SyncState::Synced,
            negotiated: Some(Negotiated {
                major: VERSION_MAJOR,
                minor: VERSION_MINOR,
                host_mode: HostMode::Service,
                host_build: String::new(),
                role: Role::Admin,
                host_phase: HostPhase::Serving,
                stream_id: stream.clone(),
                capabilities: vec![],
            }),
            connection_generation: Some(1),
            cursor: Some(EventCursor {
                stream_id: stream,
                seq: 1,
            }),
            revision: 4,
            ..Default::default()
        };
        let mut stopped = InstanceEntry::new(old.clone());
        stopped.desired = Some(DesiredInstance {
            desired: Desired::Stopped as i32,
            ..Default::default()
        });
        stopped.status = Some(InstanceStatus {
            state: InstanceState::Stopped as i32,
            ..Default::default()
        });
        store.instances.insert(old.clone(), stopped);
        store
    }

    struct TestTray;

    impl etd_app::TrayBackend for TestTray {
        fn install(&mut self, _: &str, _: &etd_app::TrayMenu) -> Result<(), etd_app::TrayError> {
            Ok(())
        }
        fn set_menu(&mut self, _: &etd_app::TrayMenu) -> Result<(), etd_app::TrayError> {
            Ok(())
        }
        fn set_indicator(
            &mut self,
            _: etd_app::TrayIndicator,
            _: &str,
        ) -> Result<(), etd_app::TrayError> {
            Ok(())
        }
        fn try_next_event(&mut self) -> Option<etd_app::TrayEvent> {
            None
        }
        fn remove(&mut self) {}
    }

    #[gpui_kit::test]
    fn manual_join_cancels_startup_and_service_removal_clears_room_ownership(
        cx: &mut TestAppContext,
    ) {
        use super::super::settings::StartupReconnect;
        use etd_app::launcher_session::{HostChoice, UiElevation};
        struct RemovedService;
        impl crate::composition::ServiceInstaller for RemovedService {
            fn install(&self) -> Result<(), crate::i18n::Diagnostic> {
                panic!("unexpected installation")
            }
            fn uninstall(&self) -> Result<(), crate::i18n::Diagnostic> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let file = UiPreferencesStore::new(dir.path().join("prefs.json"));
        let old = etd_app::new_instance_id();
        let old_uuid = old.as_str().parse().unwrap();
        file.save(&UiPreferences {
            simple_instance: Some(old_uuid),
            simple_owned_instance: Some(old_uuid),
            reconnect_at_boot: true,
            ..Default::default()
        })
        .unwrap();
        let ctrl = cx.update(|cx| {
            gpui_kit::init(cx);
            theme::install_palette(cx);
            theme::load_preferences(Some(file.clone()), cx);
            let (commands, received) = async_channel::unbounded();
            let (_, states) = async_channel::bounded(1);
            let ctrl = UiController::new_for_window(
                etd_app::AppBridge { commands, states },
                None,
                Box::new(TestTray),
                std::sync::Arc::new(RemovedService),
                false,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            ctrl.model.update(cx, |model, _| {
                model.mode = Some(UiMode::Simple);
                model.service_installed = true;
                model.host_choice = Some(HostChoice::Service);
                model.ui_elevation = Some(UiElevation::Limited);
                model.simple_instance = Some(old);
                model.reconnect_on_start = true;
            });
            ctrl.begin_startup_reconnect(cx);
            assert!(ctrl.startup_reconnect.get() == StartupReconnect::Waiting);
            ctrl.join_room(
                SimpleView::new_room("manual".into(), "computer".into()),
                None,
                false,
                cx,
            );
            assert!(ctrl.startup_reconnect.get() == StartupReconnect::Done);
            assert!(
                std::iter::from_fn(|| received.try_recv().ok())
                    .any(|cmd| matches!(cmd, UserCommand::ConnectSimple { .. }))
            );
            ctrl.confirm_service_removal(true, cx);
            ctrl.request_service_uninstall(cx);
            ctrl
        });
        cx.run_until_parked();
        let saved = file.load().unwrap();
        assert_eq!(saved.simple_instance, None);
        assert_eq!(saved.simple_owned_instance, None);
        assert!(!saved.reconnect_at_boot);
        cx.update(|cx| {
            let m = ctrl.model.read(cx);
            assert!(!m.service_installed);
            assert_eq!(m.simple_instance, None);
            assert_eq!(m.host_choice, Some(HostChoice::ElevatedSession));
        });
    }

    #[gpui_kit::test]
    fn confirmed_identity_change_relinquishes_the_old_room_before_dispatch(
        cx: &mut TestAppContext,
    ) {
        use etd_app::simple::vm::SimpleJoinFailure;

        #[derive(Clone, Copy)]
        enum Scenario {
            Accepted,
            WriteFailed,
            SelectionChanged,
            OwnershipChanged,
        }
        cx.update(|cx| {
            gpui_kit::init(cx);
            for scenario in [
                Scenario::Accepted,
                Scenario::WriteFailed,
                Scenario::SelectionChanged,
                Scenario::OwnershipChanged,
            ] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("prefs.json");
                let file = UiPreferencesStore::new(&path);
                let old = etd_app::new_instance_id();
                let old_uuid = old.as_str().parse().unwrap();
                let prefs = UiPreferences {
                    simple_instance: Some(old_uuid),
                    simple_owned_instance: Some(old_uuid),
                    ..Default::default()
                };
                file.save(&prefs).unwrap();
                theme::install_palette(cx);
                theme::load_preferences(Some(file.clone()), cx);
                let (commands, received) = async_channel::unbounded();
                let (_, states) = async_channel::bounded(1);
                let ctrl = UiController::new_for_window(
                    etd_app::AppBridge { commands, states },
                    None,
                    Box::new(TestTray),
                    std::sync::Arc::new(crate::composition::PlatformServiceInstaller::with_parts(
                        None, None, false,
                    )),
                    false,
                    std::rc::Rc::new(|_| {}),
                    cx,
                );
                let mut store = stopped_room_store(&old);
                store.simple_join_failure =
                    Some((old.clone(), SimpleJoinFailure::RoomIdentityChanged));
                ctrl.model.update(cx, |model, _| {
                    model.mode = Some(UiMode::Simple);
                    model.simple_instance = Some(old.clone());
                    model.pick_on_entry = false;
                    model.store = store.clone();
                });
                match scenario {
                    Scenario::Accepted => {}
                    Scenario::WriteFailed => {
                        let lock = path.with_added_extension("lock");
                        std::fs::remove_file(&lock).unwrap();
                        std::fs::create_dir(lock).unwrap();
                    }
                    Scenario::SelectionChanged => file
                        .update(|p| {
                            p.simple_instance =
                                Some(etd_app::new_instance_id().as_str().parse().unwrap());
                        })
                        .unwrap(),
                    Scenario::OwnershipChanged => {
                        file.update(|p| p.simple_owned_instance = None).unwrap()
                    }
                }
                let before = file.load().unwrap();
                let view = SimpleView::new_room("replacement".into(), "computer".into());
                ctrl.join_room(view, None, true, cx);
                if !matches!(scenario, Scenario::Accepted) {
                    let (id, _) = ctrl.join_feedback().expect("the refusal is visible");
                    assert_eq!(
                        id,
                        if matches!(scenario, Scenario::WriteFailed) {
                            "simple-join-preferences"
                        } else {
                            "simple-join-selection-changed"
                        }
                    );
                    assert!(
                        received.is_empty(),
                        "a refused ownership change must not send any command"
                    );
                    assert_eq!(ctrl.model.read(cx).simple_instance.as_ref(), Some(&old));
                    assert_eq!(file.load().unwrap(), before);
                    continue;
                }
                let UserCommand::ConnectSimple { instance, .. } = received.try_recv().unwrap()
                else {
                    panic!("expected fresh join");
                };
                assert_ne!(instance, old);
                let pending = file.load().unwrap();
                assert_eq!(pending.simple_instance, Some(old_uuid));
                assert_eq!(pending.simple_owned_instance, None);
                let request = RequestId(etd_app::new_instance_id().0);
                store.simple_create = Some((instance.clone(), request.clone()));
                store.operations.push(Operation {
                    request_id: request.clone(),
                    instance: Some(instance.clone()),
                    kind: OperationKind::Apply,
                    status: OperationStatus::Accepted(Receipt {
                        request_id: request.0,
                        revision: store.revision,
                        ..Default::default()
                    }),
                });
                ctrl.apply_store(store, cx);
                let saved = file.load().unwrap();
                assert_eq!(
                    saved.simple_instance,
                    Some(instance.as_str().parse().unwrap())
                );
                assert_eq!(saved.simple_owned_instance, saved.simple_instance);
                assert!(ctrl.model.read(cx).store.instance(&old).is_some());
                while let Ok(cmd) = received.try_recv() {
                    assert!(
                        matches!(cmd, UserCommand::WatchMembers(_)),
                        "unexpected command after acceptance"
                    );
                }
            }
        });
    }

    #[gpui_kit::test]
    fn a_full_queue_preserves_selection_and_allows_a_later_join(cx: &mut TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            theme::install_palette(cx);
            let (commands, received) = async_channel::bounded(1);
            commands.try_send(UserCommand::Refresh).unwrap();
            let (_, states) = async_channel::bounded(1);
            let ctrl = UiController::new_for_window(
                etd_app::AppBridge { commands, states },
                None,
                Box::new(TestTray),
                std::sync::Arc::new(crate::composition::PlatformServiceInstaller::with_parts(
                    None, None, false,
                )),
                false,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            let old = etd_app::new_instance_id();
            ctrl.model.update(cx, |m, _| {
                m.mode = Some(UiMode::Simple);
                m.store = stopped_room_store(&old);
                m.service_installed = true;
                m.simple_instance = Some(old.clone());
                m.pick_on_entry = false;
            });
            let view = SimpleView::new_room("Friday".into(), "Desktop".into());
            ctrl.join_room(view.clone(), None, false, cx);
            assert!(ctrl.join_feedback().is_none());
            assert_eq!(ctrl.model.read(cx).simple_instance.as_ref(), Some(&old));
            assert!(ctrl.rooms.borrow().pending.is_none());
            assert!(matches!(received.try_recv(), Ok(UserCommand::Refresh)));
            ctrl.join_room(view, None, false, cx);
            assert!(ctrl.join_feedback().is_none());
            assert!(matches!(
                received.try_recv(),
                Ok(UserCommand::ConnectSimple { .. })
            ));
        });
    }

    #[gpui_kit::test]
    fn switch_selection_is_written_before_retirement(cx: &mut TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            for fail_write in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("prefs.json");
                let file = UiPreferencesStore::new(&path);
                let old = etd_app::new_instance_id();
                let old_uuid = old.as_str().parse().unwrap();
                let prefs = UiPreferences {
                    simple_instance: Some(old_uuid),
                    simple_owned_instance: Some(old_uuid),
                    ..Default::default()
                };
                file.save(&prefs).unwrap();
                theme::install_palette(cx);
                theme::load_preferences(Some(file.clone()), cx);
                if fail_write {
                    // An inaccessible sidecar makes the locked update fail on every
                    // platform without changing the previous preferences document.
                    let lock = path.with_added_extension("lock");
                    std::fs::remove_file(&lock).unwrap();
                    std::fs::create_dir(&lock).unwrap();
                }
                let mut model = UiModel::new(false);
                model.mode = Some(UiMode::Simple);
                model.store = stopped_room_store(&old);
                let view = SimpleView::new_room("replacement".into(), "computer".into());
                let password = Secret::new(etd_app::new_instance_id().0);
                let draft = RoomDraft {
                    view: view.clone(),
                    password: password.clone(),
                };
                let command = draft.into_connect(HostMode::Service, &model.store, Some(&old));
                let UserCommand::ConnectSimple { instance, .. } = &command else {
                    panic!("expected a Simple join");
                };
                let switch = RoomSwitch::begin(&prefs, &model.store, &command).unwrap();
                let mut rooms = RoomSession {
                    pending: Some(Join {
                        room: RoomIdentity {
                            instance: instance.clone(),
                            host: HostMode::Service,
                            view: view.clone(),
                        },
                        invitation: invite_link(&view, &password).ok(),
                        switch: Some(switch),
                        previous: Some(old.clone()),
                        prior_applies: vec![],
                        before_link: HostLink::Connected,
                        saw_actor: false,
                        prior_failure: None,
                        session: host_session(&model.store),
                    }),
                    invitation: None,
                    feedback: None,
                };
                model.simple_instance = Some(instance.clone());
                // An older queued publication must not abandon this join. A Pro Apply
                // for the same ID is also insufficient to claim ownership or bind a secret.
                let pro = RequestId(etd_app::new_instance_id().0);
                model.store.operations.push(Operation {
                    request_id: pro.clone(),
                    instance: Some(instance.clone()),
                    kind: OperationKind::Apply,
                    status: OperationStatus::Accepted(Receipt {
                        request_id: pro.0,
                        revision: 30,
                        ..Default::default()
                    }),
                });
                assert!(rooms.observe_join(&mut model, cx).is_none());
                assert!(rooms.pending.is_some() && rooms.invitation.is_none());
                assert_eq!(file.load().unwrap().simple_instance, Some(old_uuid));
                let request = RequestId(etd_app::new_instance_id().0);
                model.store.simple_create = Some((instance.clone(), request.clone()));
                model.store.operations.insert(
                    0,
                    Operation {
                        request_id: request.clone(),
                        instance: Some(instance.clone()),
                        kind: OperationKind::Apply,
                        status: OperationStatus::Accepted(Receipt {
                            request_id: request.0,
                            revision: 4,
                            ..Default::default()
                        }),
                    },
                );
                let retire = rooms.observe_join(&mut model, cx);
                let expected = if fail_write { &old } else { instance };
                assert_eq!(model.simple_instance.as_ref(), Some(expected));
                let saved = file.load().unwrap();
                assert_eq!(
                    saved.simple_instance,
                    Some(expected.as_str().parse().unwrap())
                );
                assert_eq!(saved.simple_owned_instance, saved.simple_instance);
                assert_eq!(theme::desktop_preferences(cx).unwrap(), &saved);
                assert_eq!(
                    matches!(retire, Some(UserCommand::RetireSimpleRoom(_))),
                    !fail_write
                );
                assert_eq!(
                    rooms.invitation.as_ref().map(|b| b.revision),
                    (!fail_write).then_some(4)
                );
                assert!(rooms.observe_join(&mut model, cx).is_none());
            }
        });
    }
    #[gpui_kit::test]
    fn exit_keeps_the_owned_service_room_stop_intent(cx: &mut TestAppContext) {
        struct NoInstaller;
        impl crate::composition::ServiceInstaller for NoInstaller {
            fn install(&self) -> Result<(), crate::i18n::Diagnostic> {
                panic!("must not install during exit")
            }
            fn uninstall(&self) -> Result<(), crate::i18n::Diagnostic> {
                panic!("must not uninstall during exit")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let file = UiPreferencesStore::new(dir.path().join("prefs.json"));
        let owned = etd_app::new_instance_id();
        let id = owned.as_str().parse().unwrap();
        file.save(&UiPreferences {
            mode: Some(UiMode::Simple),
            simple_instance: Some(id),
            simple_owned_instance: Some(id),
            disconnect_on_exit: true,
            ..Default::default()
        })
        .unwrap();
        cx.update(|cx| {
            gpui_kit::init(cx);
            theme::install_palette(cx);
            theme::load_preferences(Some(file), cx);
            let (commands, received) = async_channel::unbounded();
            let (_, states) = async_channel::bounded(1);
            let ctrl = UiController::new_for_window(
                etd_app::AppBridge { commands, states },
                None,
                Box::new(TestTray),
                std::sync::Arc::new(NoInstaller),
                false,
                std::rc::Rc::new(|_| {}),
                cx,
            );
            ctrl.model.update(cx, |model, _| {
                model.mode = Some(UiMode::Simple);
                model.simple_instance = Some(owned.clone());
                model.disconnect_on_exit = true;
            });
            ctrl.prepare_simple_exit(cx);
            assert!(matches!(received.try_recv(), Ok(UserCommand::DisconnectSimpleOnExit(id)) if id == owned));
            // An unexpected closure is visible, but closure during the
            // normal exit path must not show a reopen-app banner.
            received.close();
            assert!(ctrl.background_stopped(cx));
            let _ = ctrl.window_tray.borrow_mut().handle(
                etd_app::window_tray::WindowInput::ExitRequested(
                    etd_app::window_tray::ExitReason::AppMenu,
                ),
            );
            assert!(!ctrl.background_stopped(cx));
        });
    }
}
