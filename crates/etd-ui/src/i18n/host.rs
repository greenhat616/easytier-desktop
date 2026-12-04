//! Translate stable contract and application states at the presentation boundary.
use super::{Diagnostic, t};
use etd_app::{
    ConfigRejection, Failure, LaunchFailure, LaunchFailureKind, LocalFailure, OperationKind,
};
use etd_client::CallError;
use etd_contract::{ErrorCode, HostMode, capability::CONFIG_CONSOLE_LOG_LEVEL, v1::Notice};

pub(crate) fn error_summary(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::VersionMismatch => t!("error.version_mismatch"),
        ErrorCode::VersionMetadata => t!("error.version_metadata"),
        ErrorCode::PermissionDenied => t!("error.permission_denied"),
        ErrorCode::ElevationRequired => t!("error.elevation_required"),
        ErrorCode::RevisionConflict => t!("error.revision_conflict"),
        ErrorCode::RequestIdReused => t!("error.request_id_reused"),
        ErrorCode::UnknownInstance => t!("error.unknown_instance"),
        ErrorCode::InvalidSpec => t!("error.invalid_spec"),
        ErrorCode::FeatureRejected => t!("error.feature_rejected"),
        ErrorCode::UnmodelledEffects => t!("error.unmodelled_effects"),
        ErrorCode::SingleWriterTaken => t!("error.single_writer_taken"),
        ErrorCode::CoreUnavailable => t!("error.core_unavailable"),
        ErrorCode::LedgerUnavailable => t!("error.ledger_unavailable"),
        ErrorCode::InstanceBusy => t!("error.instance_busy"),
        ErrorCode::HostNotServing => t!("error.host_not_serving"),
        ErrorCode::ManagementUnavailable => t!("error.management_unavailable"),
        ErrorCode::UnknownCandidate => t!("error.unknown_candidate"),
        ErrorCode::PortalConfigConsumed => t!("CB-wg-ui.already_claimed"),
        ErrorCode::UnknownChangeTicket
        | ErrorCode::KernelCursorResetRequired
        | ErrorCode::Unspecified => t!("error.unknown"),
    }
}
fn notice_summary(code: &str) -> &'static str {
    match code {
        "selfcheck.quarantined" => t!("notice.selfcheck_quarantined"),
        "selfcheck.incomplete" => t!("notice.selfcheck_incomplete"),
        "selfcheck.complete" => t!("notice.selfcheck_complete"),
        "reclaim.note" => t!("notice.reclaim_note"),
        "start.failed" => t!("notice.start_failed"),
        "start.refused" => t!("notice.start_refused"),
        "start.superseded" => t!("notice.start_superseded"),
        "start.deferred" => t!("notice.start_deferred"),
        "start.preexisting" => t!("notice.start_preexisting"),
        "start.timeout" => t!("notice.start_timeout"),
        "fence.failed" => t!("notice.fence_failed"),
        "fence.unverifiable" => t!("notice.fence_unverifiable"),
        "fence.lost" => t!("notice.fence_lost"),
        "program_rule.absent" => t!("notice.program_rule_absent"),
        "program_rule.unsettled" => t!("notice.program_rule_unsettled"),
        "program_rule.conflict" => t!("notice.program_rule_conflict"),
        "management.foreign_listener" => t!("notice.management_foreign_listener"),
        "core.listener_failed" => t!("notice.core_listener_failed"),
        "process.cleanup_uncertain" => t!("notice.process_cleanup_uncertain"),
        "instance.gave_up" => t!("notice.instance_gave_up"),
        "reclaim.orphan" => t!("notice.reclaim_orphan"),
        _ => t!("notice.unknown"),
    }
}
pub(crate) fn operation(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Apply => t!("operation.apply"),
        OperationKind::Start => t!("operation.start"),
        OperationKind::Stop => t!("operation.stop"),
        OperationKind::Remove => t!("operation.remove"),
        OperationKind::RetryStart => t!("operation.retry_start"),
        OperationKind::RetryReclaim => t!("operation.retry_reclaim"),
        OperationKind::ResolveCandidates => t!("operation.resolve_candidates"),
        OperationKind::SelectCore => t!("operation.select_core"),
        OperationKind::SetAllowList => t!("operation.set_allow_list"),
        OperationKind::PurgeAllData => t!("operation.purge_all_data"),
        OperationKind::ClaimPortalClient => t!("CB-app.device_config"),
        OperationKind::RegeneratePortalServerKey => t!("CB-app.replace_wireguard_key"),
    }
}
pub(crate) fn launch_failure(failure: &LaunchFailure) -> &'static str {
    let session = failure.mode == Some(HostMode::ElevatedSession);
    match failure.kind {
        LaunchFailureKind::ElevationDenied if session => t!("session.permission_declined"),
        LaunchFailureKind::Spawn if session => t!("session.start_failed"),
        LaunchFailureKind::Unsupported if session => t!("session.account_unsupported"),
        LaunchFailureKind::SessionDirectory => t!("session.folder"),
        LaunchFailureKind::ServiceInstalled => t!("session.service_installed"),
        LaunchFailureKind::OtherUsersLeftovers => t!("session.other_users"),
        LaunchFailureKind::EndpointOccupied => t!("session.endpoint_occupied"),
        LaunchFailureKind::NotInstalled => t!("launch.not_installed"),
        LaunchFailureKind::ElevationDenied => t!("launch.elevation_denied"),
        LaunchFailureKind::Unsupported => t!("launch.unsupported"),
        LaunchFailureKind::Spawn => t!("launch.spawn"),
        LaunchFailureKind::Timeout => t!("launch.timeout"),
        LaunchFailureKind::NotAuthorized => t!("launch.not_authorized"),
        LaunchFailureKind::Other => t!("launch.other"),
    }
}
fn feature(name: &str) -> std::borrow::Cow<'_, str> {
    if let Some(endpoint) = name.strip_prefix("tcp-forward/") {
        return t!("POLISH.forward", endpoint = endpoint).into();
    }
    match name {
        "no_tun" => t!("UI3-editor.no_tun"),
        "magic_dns" | "windows.magic_dns" => t!("UI3-editor.enable_magic_dns"),
        "peers" => t!("UI3-editor.peers"),
        "listeners" => t!("UI3-editor.listeners"),
        "proxy_cidrs" => t!("UI3-editor.proxy_cidrs"),
        "exit_nodes" => t!("UI3-editor.exit_nodes"),
        "enable_exit_node" => t!("UI3-editor.act_as_exit_node"),
        "socks5_port" => t!("UI3-editor.socks5_port"),
        "port_forwards" => t!("UI3-detail.network.port_forwards"),
        "public_ipv6_provider" => t!("UI3-detail.network.public_ipv6_provider"),
        _ => name,
    }
    .into()
}

fn held(resource: &str, holder: &str, store: &etd_app::StateStore) -> Option<String> {
    if !resource.starts_with("tcp-forward/") || holder.is_empty() {
        return None;
    }
    let network = store
        .instance(&etd_contract::InstanceId(holder.into()))
        .map_or(holder, |entry| entry.display_name());
    Some(t!(
        "POLISH.held",
        feature = feature(resource),
        network = network
    ))
}

pub(crate) fn start_wait(message: &str, store: &etd_app::StateStore) -> Option<String> {
    let (resource, holder) = message
        .strip_prefix("waiting for ")?
        .split_once(", held by instance ")?;
    held(resource, holder, store)
}

fn console_level_rejected(detail: &etd_contract::ErrorDetail) -> bool {
    detail.code() == ErrorCode::FeatureRejected
        && matches!(detail.features.as_slice(), [row] if row == CONFIG_CONSOLE_LOG_LEVEL)
}

// PlanFailure::Prerequisite carries the feature separately in RPC rejections.
// The supervisor's start.refused notice carries only its "feature: reason" message.
fn console_level_prerequisite(message: &str) -> bool {
    message
        .split_once(": ")
        .is_some_and(|(row, _)| row == CONFIG_CONSOLE_LOG_LEVEL)
}

pub(crate) fn operation_failure(
    kind: OperationKind,
    cause: &Failure,
    store: &etd_app::StateStore,
) -> Diagnostic {
    if matches!(kind, OperationKind::Start | OperationKind::RetryStart)
        && let Failure::Call(CallError::Rejected(detail)) = cause
        && console_level_rejected(detail)
    {
        return Diagnostic::new(t!("error.console_log_level"), "");
    }
    if kind == OperationKind::ClaimPortalClient
        && let Failure::Call(error) = cause
    {
        return Diagnostic::new(crate::pages::pro::wireguard::claim_failure(error), "");
    }
    let mut message = network_failure(cause, store);
    if kind == OperationKind::SetAllowList
        && matches!(cause, Failure::Call(CallError::Rejected(detail)) if detail.code() == ErrorCode::InvalidSpec)
    {
        message.summary = t!("UI3-admin.access.invalid_list").to_owned();
    }
    message
}

pub(crate) fn network_failure(cause: &Failure, store: &etd_app::StateStore) -> Diagnostic {
    if let Failure::Call(CallError::Rejected(detail)) = cause
        && detail.code() == ErrorCode::SingleWriterTaken
        && let [resource] = detail.features.as_slice()
    {
        // Some responses identify the requesting instance in instance_id;
        // the desired-claim and ledger errors name the actual holder in the message.
        let holder = detail
            .message
            .split_once(" is already used by instance ")
            .filter(|(reported, _)| reported == resource)
            .map(|(_, id)| id)
            .or_else(|| {
                (detail.message == "Single-writer feature already in use")
                    .then_some(detail.instance_id.as_str())
            });
        if let Some(summary) = holder.and_then(|id| held(resource, id, store)) {
            return Diagnostic::new(summary, "");
        }
    }
    failure(cause)
}

pub(crate) fn network_notice(n: &Notice, store: &etd_app::StateStore) -> Diagnostic {
    if n.code == "start.deferred"
        && let Some(summary) = start_wait(&n.message, store)
    {
        return Diagnostic::new(summary, "");
    }
    notice(n)
}

pub(crate) fn config_rejection(reason: &ConfigRejection) -> Diagnostic {
    let summary = match reason {
        ConfigRejection::UnsupportedRow(cap) => {
            let row = match cap.as_str() {
                etd_contract::capability::CONFIG_ACL => t!("CB-app.access_rules"),
                etd_contract::capability::CONFIG_VPN_PORTAL => t!("CB-app.wireguard_devices"),
                etd_contract::capability::CONFIG_DNS => t!("CB-app.dns_records"),
                _ => t!("CB-app.advanced_setting"),
            };
            t!("CB-app.unsupported_row", row = row)
        }
        ConfigRejection::AclSecretRequired { group } => {
            t!("CB-app.acl_secret_required", group = group)
        }
        ConfigRejection::AclDeclarationsInvalid => t!("CB-app.acl_choices_invalid").to_owned(),
        ConfigRejection::CatalogUnavailable => t!("CB-app.catalog_unavailable").to_owned(),
    };
    Diagnostic::new(summary, "")
}

pub(crate) fn failure(failure: &Failure) -> Diagnostic {
    let error = match failure {
        Failure::Call(error) => error,
        Failure::Local(reason) => {
            let summary = match reason {
                LocalFailure::HostNotReady => t!("error.host_not_ready"),
                LocalFailure::AllowListChanged => t!("error.allow_list_changed"),
                LocalFailure::OtherNetworkChanged => t!("error.other_network_changed"),
                LocalFailure::PreviousRoomChanged => t!("error.previous_room_changed"),
                LocalFailure::NotConnected => t!("error.not_connected"),
                LocalFailure::LogsEnded => t!("error.logs_ended"),
                LocalFailure::ReceiptHostChanged => t!("error.receipt_host_changed"),
                LocalFailure::Timeout => t!("error.timeout"),
            };
            return Diagnostic::new(summary, "");
        }
    };
    let summary = match error {
        error if etd_client::grpc::is_deadline(error) => t!("error.timeout"),
        CallError::Rejected(detail) => {
            if console_level_rejected(detail) && console_level_prerequisite(&detail.message) {
                return Diagnostic::new(t!("error.console_log_level"), "");
            }
            if let Some(issue) = super::acl::Issue::parse(detail) {
                return Diagnostic::new(issue.message(), "");
            }
            if let Some(issue) = etd_app::pro::portal::rules::Issue::host(detail) {
                return Diagnostic::new(super::portal::summary(issue), "");
            }
            if let Some(problem) = crate::pages::pro::editor::dns::host_problem(detail) {
                return Diagnostic::new(problem.summary(), "");
            }
            let details = if detail.features.is_empty() {
                detail.message.clone()
            } else {
                let features = detail
                    .features
                    .iter()
                    .map(|name| feature(name))
                    .collect::<Vec<_>>()
                    .join(t!("host.list_separator"));
                if detail.code() == ErrorCode::SingleWriterTaken {
                    return Diagnostic::new(
                        t!("error.feature_in_use", features = features),
                        detail.message.clone(),
                    );
                }
                t!(
                    "error.feature_details",
                    features = features,
                    reason = detail.message
                )
            };
            if detail.code() == ErrorCode::Unspecified && detail.code != 0 {
                return Diagnostic::new(t!("error.unrecognized_code", code = detail.code), details);
            }
            return Diagnostic::new(error_summary(detail.code()), details);
        }
        CallError::Unavailable(_) => t!("error.unreachable"),
        CallError::SessionChanged => t!("error.session_changed"),
        CallError::HostNotVerified(_) => t!("host.unverified_endpoint"),
        CallError::Unsupported(_) => t!("error.feature_rejected"),
        CallError::PermissionDenied { .. } => t!("error.permission_denied"),
        CallError::VersionMismatch { .. } => t!("error.version_mismatch"),
        CallError::ElevationRequired => t!("error.elevation_required"),
        CallError::Conflict { .. } => t!("error.revision_conflict"),
        CallError::RequestIdReused => t!("error.request_id_reused"),
        CallError::Cancelled => t!("error.cancelled"),
        CallError::Transport(_) => t!("error.transport"),
        _ => t!("error.unknown"),
    };
    Diagnostic::new(summary, error.to_string())
}

pub(crate) fn failed_sweep(notice: &Notice) -> Option<&str> {
    if notice.code == "reclaim.note" {
        notice.message.strip_prefix("sweep failed:")
    } else {
        None
    }
}

pub(crate) fn notice(notice: &Notice) -> Diagnostic {
    if notice.code == "start.refused"
        && let Some(issue) = etd_app::pro::portal::rules::Issue::message(&notice.message)
    {
        return Diagnostic::new(super::portal::summary(issue), "");
    }
    if notice.code == "start.refused" && console_level_prerequisite(&notice.message) {
        return Diagnostic::new(t!("error.console_log_level"), "");
    }
    if notice.code == "start.refused"
        && let Some(problem) = crate::pages::pro::editor::dns::resolver_problem(&notice.message)
    {
        return Diagnostic::new(problem.summary(), "");
    }
    if let Some(note) = failed_sweep(notice) {
        return super::cleanup::sweep_note(note, &notice.message);
    }
    let details = if notice.code.is_empty() {
        notice.message.clone()
    } else {
        t!(
            "UI3-detail.network.coded_detail",
            code = notice.code,
            message = notice.message
        )
    };
    Diagnostic::new(notice_summary(&notice.code), details)
}
