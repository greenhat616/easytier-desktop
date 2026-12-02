//! Reactive GPUI UI model wrapping [`etd_app::StateStore`] plus view-only
//! selection/navigation state. Never holds a network secret.

use std::collections::BTreeMap;

use etd_app::{
    OperationKind, OperationStatus, StateStore,
    launcher_session::{HostChoice, UiElevation},
};
use etd_client::CallError;
use etd_contract::{ErrorCode, InstanceId, v1::CandidateAction};

/// Only canonical registry IDs and the typed error code are retained.
/// Free-form feature strings and host diagnostic text are not copied.
#[derive(Debug, Clone)]
pub(crate) struct ApplyFieldRejection {
    pub acl: Option<crate::i18n::acl::Issue>,
    pub fields: Vec<String>,
    pub code: ErrorCode,
}

/// Top-level workspace section shown in the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Instances,
    Reclaim,
    Editor,
    HostLogs,
    Cores,
    Access,
    Settings,
}

/// Detail sub-tab for the selected instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DetailTab {
    #[default]
    Overview,
    Nodes,
    Routes,
    Traffic,
    Logs,
    Configuration,
    WireGuard,
    Timeline,
}

/// Progress of an in-app service installation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallStatus {
    InProgress,
    Succeeded,
    Failed(crate::i18n::Diagnostic),
}

/// S4 subpages, with an explicit reverse navigation to the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsPage {
    #[default]
    Root,
    Name,
    Servers,
    Service,
    Cleanup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReclaimNotice {
    Changed,
    Disconnected,
}

/// Typed result of the session cleanup, localized when displayed.
#[derive(Debug, Clone)]
pub enum CleanupStatus {
    InProgress,
    Finished(
        Result<etd_app::launcher_session::CleanupDone, etd_app::launcher_session::CleanupError>,
    ),
}

/// Shared UI state owned as a GPUI [`gpui_kit::Entity`].
///
/// The window can close to the tray and re-open later bound to this exact entity
/// without losing selection or the latest [`StateStore`].
#[derive(Debug, Clone)]
pub struct UiModel {
    pub store: StateStore,
    pub(crate) store_generation: u64,
    pub mode: Option<etd_app::ui_prefs::UiMode>,
    pub onboarding_mode: etd_app::ui_prefs::UiMode,
    pub choosing_privilege: bool,
    pub simple_settings: bool,
    pub settings_page: SettingsPage,
    pub(crate) settings_returning: bool,
    /// Verified connected room names, newest first.
    pub recent_rooms: Vec<String>,
    pub first_connect_tip: bool,
    pub simple_instance: Option<InstanceId>,
    pub(crate) unowned_room_notice: Option<InstanceId>,
    /// First consecutive successful members sample with no other peers, shared by both views.
    pub(crate) empty_members_since: Option<(InstanceId, std::time::Instant)>,
    /// Resolve the initial simple-mode choice against one synchronized snapshot.
    /// A later deletion must not silently put a different network under simple control.
    pub(crate) pick_on_entry: bool,
    pub service_installed: bool,
    pub language: etd_app::ui_prefs::LanguagePreference,
    pub disconnect_on_exit: bool,
    pub launch_at_login: bool,
    pub login_disabled_by_windows: bool,
    pub reconnect_on_start: bool,
    pub member_notifications: bool,
    pub settings_platform_busy: bool,
    pub settings_platform_error: Option<crate::i18n::Diagnostic>,
    pub uninstall_status: Option<InstallStatus>,
    pub confirm_service_uninstall: bool,
    pub is_elevated: bool,
    pub tray_available: bool,
    pub keep_window_notice: bool,
    pub(crate) background_stopped: bool,
    pub active_section: Section,
    pub selected_instance: Option<InstanceId>,
    pub detail_tab: DetailTab,
    pub(crate) new_editor_id: Option<InstanceId>,
    pub(crate) new_editor_pending: bool,
    pub(crate) new_editor_previous: Option<etd_contract::RequestId>,
    pub(crate) new_editor_observed: Option<etd_contract::RequestId>,
    pub(crate) apply_field_rejections: BTreeMap<InstanceId, ApplyFieldRejection>,
    /// Changes whenever callbacks from the previous cleanup report must expire.
    pub(crate) reclaim_generation: u64,
    /// Feedback for a particular authoritative report, shared by both layouts.
    pub(crate) reclaim_notice: Option<(u64, ReclaimNotice)>,
    /// Per-item decisions keyed by `candidate_id` or `conflict_id`.
    pub candidate_decisions: BTreeMap<String, CandidateAction>,
    pub install_status: Option<InstallStatus>,
    /// This UI's token, where the elevated session form exists (Windows).
    pub ui_elevation: Option<UiElevation>,
    /// The first-run "install the service / ask each time" choice, once made.
    pub host_choice: Option<HostChoice>,
    /// Progress of "clean up leftovers" of the elevated session.
    pub cleanup_status: Option<CleanupStatus>,
}

impl UiModel {
    pub fn new(is_elevated: bool) -> Self {
        Self {
            store: StateStore::default(),
            store_generation: 0,
            // Standalone windows retain the professional workspace. The desktop
            // controller replaces this with the saved mode (None on first run).
            mode: Some(etd_app::ui_prefs::UiMode::Pro),
            onboarding_mode: etd_app::ui_prefs::UiMode::Simple,
            choosing_privilege: false,
            simple_settings: false,
            settings_page: SettingsPage::Root,
            settings_returning: false,
            recent_rooms: Vec::new(),
            first_connect_tip: false,
            simple_instance: None,
            unowned_room_notice: None,
            empty_members_since: None,
            pick_on_entry: true,
            service_installed: false,
            language: Default::default(),
            disconnect_on_exit: false,
            launch_at_login: false,
            login_disabled_by_windows: false,
            reconnect_on_start: false,
            member_notifications: false,
            settings_platform_busy: false,
            settings_platform_error: None,
            uninstall_status: None,
            confirm_service_uninstall: false,
            is_elevated,
            tray_available: false,
            keep_window_notice: false,
            background_stopped: false,
            active_section: Section::Instances,
            selected_instance: None,
            detail_tab: DetailTab::Overview,
            new_editor_id: None,
            new_editor_pending: false,
            new_editor_previous: None,
            new_editor_observed: None,
            apply_field_rejections: BTreeMap::new(),
            reclaim_generation: 0,
            reclaim_notice: None,
            candidate_decisions: BTreeMap::new(),
            install_status: None,
            ui_elevation: None,
            host_choice: None,
            cleanup_status: None,
        }
    }

    /// Replaces the store snapshot and reconciles view-only pointers (selected
    /// instance, capability-gated tab, stale candidate decisions).
    pub fn apply_store(&mut self, store: StateStore) {
        self.store_generation = self.store_generation.wrapping_add(1);
        self.reconcile_candidate_decisions(&store);
        for operation in store
            .operations
            .iter()
            .filter(|op| op.kind == OperationKind::Apply)
        {
            let Some(id) = &operation.instance else {
                continue;
            };
            if self.new_editor_id.as_ref() == Some(id) {
                let latest =
                    store.operations.iter().rev().find(|op| {
                        op.kind == OperationKind::Apply && op.instance.as_ref() == Some(id)
                    });
                if latest.is_some_and(|op| op.request_id != operation.request_id)
                    || (self.new_editor_pending
                        && self.new_editor_previous.as_ref() == Some(&operation.request_id))
                {
                    continue;
                }
            }
            let rejection = match &operation.status {
                OperationStatus::Failed(etd_app::Failure::Call(CallError::Rejected(detail))) => {
                    let acl = crate::i18n::acl::Issue::parse(detail);
                    let fields = etd_app::pro::fields::FIELDS
                        .iter()
                        .filter(|row| {
                            (row.id == "acl" && acl.is_some())
                                || detail
                                    .features
                                    .iter()
                                    .any(|feature| row.matches_rejection(feature))
                        })
                        .map(|row| row.id.to_owned())
                        .collect::<Vec<_>>();
                    (!fields.is_empty()).then_some(ApplyFieldRejection {
                        acl,
                        fields,
                        code: detail.code(),
                    })
                }
                _ => None,
            };
            if let Some(rejection) = rejection {
                self.apply_field_rejections.insert(id.clone(), rejection);
            } else {
                self.apply_field_rejections.remove(id);
            }
        }
        self.apply_field_rejections.retain(|id, _| {
            self.new_editor_id.as_ref() == Some(id)
                || store.instance(id).is_some()
                || store
                    .profiles
                    .iter()
                    .any(|profile| &profile.instance_id == id)
        });
        let host_changed = self.store.connection_generation != store.connection_generation
            || self.store.link != store.link;
        self.store = store;
        if self.settings_read_only()
            || (self.mode == Some(etd_app::ui_prefs::UiMode::Pro) && host_changed)
        {
            self.confirm_service_uninstall = false;
        }
        self.reconcile_pro_selection();
        if self.mode != Some(etd_app::ui_prefs::UiMode::Pro)
            || self.active_section != Section::Editor
            || self.choosing_privilege
            || self.simple_settings
        {
            self.clear_new_editor();
        }
        if self.new_editor_pending
            && let Some(id) = self.new_editor_id.clone()
        {
            let operation = if let Some(observed) = &self.new_editor_observed {
                self.store
                    .operations
                    .iter()
                    .find(|op| &op.request_id == observed)
            } else {
                self.store
                    .operations
                    .iter()
                    .rev()
                    .find(|op| op.kind == OperationKind::Apply && op.instance.as_ref() == Some(&id))
                    .filter(|op| self.new_editor_previous.as_ref() != Some(&op.request_id))
            };
            if let Some(operation) = operation {
                self.new_editor_observed = Some(operation.request_id.clone());
                match &operation.status {
                    OperationStatus::Accepted(_) if self.has_network(&id) => {
                        self.selected_instance = Some(id);
                        self.active_section = Section::Instances;
                        self.detail_tab = DetailTab::Overview;
                        self.clear_new_editor();
                    }
                    OperationStatus::Failed(_)
                    | OperationStatus::ConfigRejected(_)
                    | OperationStatus::ReportChanged => {
                        self.new_editor_pending = false;
                    }
                    _ => {}
                }
            } else if self.new_editor_observed.is_some() {
                // An observed request was dismissed or evicted. An absent
                // request before the actor has observed the command is not
                // evidence that it can be submitted again.
                self.new_editor_pending = false;
                self.new_editor_observed = None;
            }
        }
    }

    pub(crate) fn clear_new_editor(&mut self) {
        if let Some(id) = self.new_editor_id.take() {
            self.apply_field_rejections.remove(&id);
        }
        self.new_editor_pending = false;
        self.new_editor_previous = None;
        self.new_editor_observed = None;
    }

    /// The elevated session form can be offered: Windows, an administrator
    /// account (elevated or not), no service in use.
    pub fn session_form_available(&self) -> bool {
        matches!(
            self.ui_elevation,
            Some(UiElevation::Limited | UiElevation::Elevated)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_app::{Failure, Operation, Profile};
    use etd_contract::{NetworkSpec, RequestId, v1::ErrorDetail};

    #[test]
    fn field_rejection_cache_contains_only_registry_ids_and_a_typed_code() {
        let id = InstanceId("profile".into());
        let mut store = StateStore::default();
        store.profiles.push(Profile {
            instance_id: id.clone(),
            spec: NetworkSpec::default(),
            updated_at: Default::default(),
        });
        store.operations.push(Operation {
            request_id: RequestId("rejected-apply".into()),
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
                code: ErrorCode::FeatureRejected as i32,
                features: vec![
                    "windows.magic_dns".into(),
                    "arbitrary diagnostic fragment".into(),
                ],
                message: "unstructured diagnostic".into(),
                ..Default::default()
            }))),
        });
        let mut model = UiModel::new(false);
        model.apply_store(store);
        let cached = &model.apply_field_rejections[&id];
        assert_eq!(cached.fields, ["magic_dns"]);
        assert_eq!(cached.code, ErrorCode::FeatureRejected);
    }
    #[test]
    fn new_editor_field_rejection_survives_missing_network_until_draft_is_discarded() {
        let id = InstanceId("new-draft".into());
        let mut model = UiModel::new(false);
        model.active_section = Section::Editor;
        model.new_editor_id = Some(id.clone());
        model.new_editor_pending = true;
        let mut store = StateStore::default();
        store.operations.push(Operation {
            request_id: RequestId("new-apply".into()),
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
                code: ErrorCode::FeatureRejected as i32,
                features: vec!["ipv6_cidr".into()],
                ..Default::default()
            }))),
        });
        model.apply_store(store.clone());
        assert!(!model.new_editor_pending);
        assert_eq!(model.apply_field_rejections[&id].fields, ["ipv6_cidr"]);
        model.clear_new_editor();
        model.apply_store(store);
        assert!(!model.apply_field_rejections.contains_key(&id));
    }
    #[test]
    fn retry_waits_for_a_distinct_apply_then_selects_accepted_new_network() {
        let id = InstanceId("new-draft".into());
        let previous = RequestId("old-apply".into());
        let mut model = UiModel::new(false);
        model.active_section = Section::Editor;
        model.new_editor_id = Some(id.clone());
        model.new_editor_pending = true;
        model.new_editor_previous = Some(previous.clone());
        let mut store = StateStore::default();
        store.operations.push(Operation {
            request_id: RequestId("older-apply".into()),
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Failed(Failure::Call(CallError::Unavailable("test".into()))),
        });
        store.operations.push(Operation {
            request_id: previous,
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Failed(Failure::Call(CallError::Rejected(ErrorDetail {
                code: ErrorCode::FeatureRejected as i32,
                features: vec!["ipv6_cidr".into()],
                ..Default::default()
            }))),
        });
        model.apply_store(store.clone());
        assert!(model.new_editor_pending);
        assert!(!model.apply_field_rejections.contains_key(&id));
        store.profiles.push(Profile {
            instance_id: id.clone(),
            spec: NetworkSpec::default(),
            updated_at: Default::default(),
        });
        store.operations.push(Operation {
            request_id: RequestId("new-apply".into()),
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Accepted(etd_contract::Receipt::default()),
        });
        model.apply_store(store);
        assert_eq!(model.active_section, Section::Instances);
        assert_eq!(model.selected_instance, Some(id));
        assert!(!model.new_editor_pending);
    }
    #[test]
    fn unconfirmed_new_apply_blocks_retry_until_the_observed_operation_disappears() {
        let id = InstanceId("new-draft".into());
        let request = RequestId("new-apply".into());
        let mut model = UiModel::new(false);
        model.active_section = Section::Editor;
        model.new_editor_id = Some(id.clone());
        model.new_editor_pending = true;
        let mut store = StateStore::default();
        model.apply_store(store.clone());
        assert!(
            model.new_editor_pending,
            "a queued command may not have reached the actor yet"
        );
        assert!(model.new_editor_observed.is_none());
        store.operations.push(Operation {
            request_id: request.clone(),
            kind: OperationKind::Apply,
            instance: Some(id.clone()),
            status: OperationStatus::Unconfirmed(Failure::Call(CallError::Unavailable(
                "test".into(),
            ))),
        });
        model.apply_store(store.clone());
        assert!(
            model.new_editor_pending,
            "an unconfirmed operation is not repeatable"
        );
        assert_eq!(model.new_editor_observed.as_ref(), Some(&request));
        store.operations.clear();
        model.apply_store(store);
        assert!(!model.new_editor_pending);
        assert!(model.new_editor_observed.is_none());
        assert_eq!(model.new_editor_id, Some(id));
        assert_eq!(model.active_section, Section::Editor);
    }
}
