//! The requests the bridge sends and how a lost reply is settled.
use super::{ApplyDraft, BridgeConfig, clearable_peer};
use crate::{
    Failure, LocalFailure, OperationKind, SecretInput, StateStore,
    pro::{
        portal::{
            PortalClaimDelivery, PortalClaimGuard, PortalClaimResult, PortalDeviceConfig,
            PortalRotationGuard,
        },
        reclaim::ReclaimGuard,
        runtime::{RuntimeGuard, RuntimePreview},
        telemetry::LoadState,
        toml_transfer::{ImportPreview, TomlGuard, changed_failure, safe_failure},
        vm::{AdminGuard, PurgeConfirmation},
    },
    simple::{room::RetireSimpleRoom, vm::StopOtherGuard},
};
use etd_client::{CallError, ConfirmedMutation, ConnectionState, HostClient};
use etd_contract::v1::{
    AllowEntry, ApplyRequest, ApplyRuntimeRequest, ClaimPortalClientRequest,
    CommitTomlImportRequest, MutationHeader, PurgeAllDataRequest, RegeneratePortalServerKeyRequest,
    RemoveInstanceRequest, ResolveCandidatesRequest, RetryReclaimRequest, RetryStartRequest,
    SelectCoreRequest, SetAllowListRequest, SetDesiredRequest,
};
use etd_contract::{
    CandidateDecision, Desired, HostMode, InstanceId, Receipt, RequestId, Revision, Role,
    capability,
};
use std::time::Duration;
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

/// What the user asked for, before it gets a request id's header.
pub(super) enum Intent {
    Apply(Box<ApplyDraft>),
    CommitTomlImport {
        preview: Box<ImportPreview>,
        guard: TomlGuard,
    },
    RuntimeApply {
        draft: Box<ApplyDraft>,
        guard: RuntimeGuard,
        preview: RuntimePreview,
    },
    /// A simple join prepared from a snapshot; re-check the identity before
    /// dispatch, as another mutation may have changed it while queued.
    SimpleApply {
        draft: Box<ApplyDraft>,
        creating: bool,
        // Both an omitted and an explicitly empty password merge as Keep on edit.
        // Preserve the distinction until the dispatch snapshot has been checked.
        explicitly_passwordless: bool,
    },
    SetDesired(InstanceId, Desired),
    StartRememberedRoom(InstanceId, HostMode),
    StopOther(InstanceId, StopOtherGuard),
    Remove(InstanceId),
    RetireSimpleRoom(RetireSimpleRoom),
    RetryStart(InstanceId),
    RetryReclaim(InstanceId),
    Resolve(Vec<CandidateDecision>, ReclaimGuard),
    SelectCore(String, AdminGuard),
    SetAllowList(Vec<AllowEntry>, AdminGuard),
    PurgeAllData(PurgeConfirmation),
    ClaimPortalClient(PortalClaimGuard, PortalClaimDelivery),
    RegeneratePortalServerKey(PortalRotationGuard),
}

impl Intent {
    pub(super) fn admin_permitted(&self, store: &StateStore) -> bool {
        self.admin_failure(store).is_none()
    }

    pub(super) fn admin_failure(&self, store: &StateStore) -> Option<Failure> {
        match self {
            Self::CommitTomlImport { preview, guard } => {
                (!preview.permits(guard, store)).then(changed_failure)
            }
            Self::RuntimeApply { draft, guard, preview } => {
                if preview.permits(guard, store, draft) { None }
                else if guard.revision != store.revision {
                    Some(Failure::Call(CallError::Conflict { current: store.revision }))
                } else { Some(Failure::Call(CallError::SessionChanged)) }
            }
            Self::SelectCore(_, guard) => guard.failure(store, capability::ADMIN_CORES),
            Self::SetAllowList(_, guard) => {
                guard.failure(store, capability::ADMIN_ALLOW_LIST).or_else(|| {
                    if !store.negotiated.as_ref().is_some_and(|n| n.host_mode == HostMode::Service) {
                        Some(Failure::Call(CallError::Unsupported(capability::ADMIN_ALLOW_LIST.into())))
                    } else if !matches!(&store.allow_list, LoadState::Loaded(list) if list.revision == guard.revision) {
                        Some(Failure::Local(LocalFailure::AllowListChanged))
                    } else { None }
                })
            }
            Self::PurgeAllData(confirmation) => {
                confirmation.0.failure(store, capability::ADMIN_PURGE)
            }
            Self::ClaimPortalClient(guard, delivery) => guard.failure(store).or_else(|| (!delivery.is_open()).then_some(Failure::Call(CallError::Cancelled))),
            Self::RegeneratePortalServerKey(guard) => guard.failure(store),
            _ => None,
        }
    }

    pub(super) fn claim_delivery(&self) -> Option<&PortalClaimDelivery> {
        match self {
            Self::ClaimPortalClient(_, delivery) => Some(delivery),
            _ => None,
        }
    }

    pub(super) fn describe(&self) -> (OperationKind, Option<InstanceId>) {
        match self {
            Self::CommitTomlImport { preview, .. } => {
                (OperationKind::Apply, Some(preview.instance.clone()))
            }

            Self::Apply(draft)
            | Self::SimpleApply { draft, .. }
            | Self::RuntimeApply { draft, .. } => {
                (OperationKind::Apply, Some(draft.instance_id.clone()))
            }
            Self::SetDesired(id, Desired::Stopped) | Self::StopOther(id, _) => {
                (OperationKind::Stop, Some(id.clone()))
            }
            Self::SetDesired(id, _) | Self::StartRememberedRoom(id, _) => {
                (OperationKind::Start, Some(id.clone()))
            }
            Self::Remove(id) => (OperationKind::Remove, Some(id.clone())),
            Self::RetireSimpleRoom(plan) => (OperationKind::Remove, Some(plan.previous().clone())),
            Self::RetryStart(id) => (OperationKind::RetryStart, Some(id.clone())),
            Self::RetryReclaim(id) => (OperationKind::RetryReclaim, Some(id.clone())),
            Self::Resolve(..) => (OperationKind::ResolveCandidates, None),
            Self::SelectCore(..) => (OperationKind::SelectCore, None),
            Self::SetAllowList(..) => (OperationKind::SetAllowList, None),
            Self::PurgeAllData(_) => (OperationKind::PurgeAllData, None),
            Self::ClaimPortalClient(guard, _) => (
                OperationKind::ClaimPortalClient,
                Some(guard.instance.clone()),
            ),
            Self::RegeneratePortalServerKey(guard) => (
                OperationKind::RegeneratePortalServerKey,
                Some(guard.instance.clone()),
            ),
        }
    }

    pub(super) fn into_request(
        self,
        request_id: &RequestId,
        expected_revision: Revision,
    ) -> Request {
        // The confirmation covers this revision, never a newer one obtained
        // while another mutation was in flight.
        let expected_revision = match &self {
            Self::Resolve(_, guard) => guard.host.revision,
            Self::SelectCore(_, guard) | Self::SetAllowList(_, guard) => guard.revision,
            Self::PurgeAllData(confirmation) => confirmation.0.revision,
            Self::ClaimPortalClient(guard, _) => guard.admin.revision,
            Self::RegeneratePortalServerKey(guard) => guard.admin.revision,
            _ => expected_revision,
        };
        let header = Some(MutationHeader {
            request_id: request_id.0.clone(),
            expected_revision,
        });
        match self {
            Self::CommitTomlImport { preview, guard } => Request::CommitTomlImport(
                Box::new(CommitTomlImportRequest {
                    header: Some(MutationHeader {
                        request_id: request_id.0.clone(),
                        expected_revision: guard.revision,
                    }),
                    instance_id: preview.instance.0,
                    patch: Some(preview.patch),
                }),
                guard,
            ),

            Self::RuntimeApply { draft, guard, .. } => {
                let Request::Apply(proposed) =
                    Self::Apply(draft).into_request(request_id, guard.revision)
                else {
                    unreachable!("Apply draft produces Apply request");
                };
                Request::RuntimeApply(
                    Box::new(ApplyRuntimeRequest {
                        proposed: Some(*proposed),
                        expected_epoch: guard.epoch,
                    }),
                    guard,
                )
            }
            Self::Apply(draft) | Self::SimpleApply { draft, .. } => {
                let mut spec = draft.spec.get().clone();
                for uri in &mut spec.peers {
                    if draft.spec.2.contains(uri)
                        && let Some((scheme, rest)) = clearable_peer(uri)
                    {
                        *uri = format!("{scheme}://@{rest}");
                    }
                }
                spec.network_secret = match &draft.secret {
                    SecretInput::Keep => None,
                    SecretInput::Clear => Some(String::new()),
                    SecretInput::Set(secret) => Some(secret.expose().to_owned()),
                };
                draft.extended_secrets.write_into(&mut spec);
                Request::Apply(Box::new(ApplyRequest {
                    header,
                    instance_id: draft.instance_id.0,
                    spec: Some(spec),
                    desired: draft.desired as i32,
                    understood_config_capabilities: draft.spec.1.clone(),
                }))
            }
            Self::SetDesired(id, desired) => Request::SetDesired(SetDesiredRequest {
                header,
                instance_id: id.0,
                desired: desired as i32,
            }),
            Self::StartRememberedRoom(id, _) => Request::StartRememberedRoom(SetDesiredRequest {
                header,
                instance_id: id.0,
                desired: Desired::Running as i32,
            }),
            Self::StopOther(id, _) => Request::SetDesired(SetDesiredRequest {
                header,
                instance_id: id.0,
                desired: Desired::Stopped as i32,
            }),
            Self::Remove(id) => Request::Remove(RemoveInstanceRequest {
                header,
                instance_id: id.0,
            }),
            Self::RetireSimpleRoom(plan) => Request::Remove(RemoveInstanceRequest {
                header,
                instance_id: plan.previous().0.clone(),
            }),
            Self::RetryStart(id) => Request::RetryStart(RetryStartRequest {
                header,
                instance_id: id.0,
            }),
            Self::RetryReclaim(id) => Request::RetryReclaim(RetryReclaimRequest {
                header,
                instance_id: id.0,
            }),
            Self::Resolve(decisions, guard) => {
                Request::Resolve(ResolveCandidatesRequest { header, decisions }, guard.host)
            }
            Self::SelectCore(version, guard) => {
                Request::SelectCore(SelectCoreRequest { header, version }, guard)
            }
            Self::SetAllowList(entries, guard) => {
                Request::SetAllowList(SetAllowListRequest { header, entries }, guard)
            }
            Self::PurgeAllData(confirmation) => Request::PurgeAllData(
                PurgeAllDataRequest {
                    header,
                    confirm: true,
                },
                confirmation.0,
            ),
            Self::ClaimPortalClient(guard, delivery) => Request::ClaimPortalClient(
                ClaimPortalClientRequest {
                    header,
                    instance_id: guard.instance.0,
                    expected_epoch: guard.epoch,
                    device_name: guard.device,
                },
                guard.admin,
                delivery,
            ),
            Self::RegeneratePortalServerKey(guard) => Request::RegeneratePortalServerKey(
                RegeneratePortalServerKeyRequest {
                    header,
                    instance_id: guard.instance.0,
                    expected_key_generation: guard.generation,
                },
                guard.admin,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simple::SimpleView;
    use etd_contract::{NetworkSpec, v1::StringList};

    #[tokio::test(start_paused = true)]
    async fn local_deadline_is_typed_without_changing_opaque_client_errors() {
        let deadline = limited::<()>(Duration::from_secs(1), std::future::pending()).await;
        assert_eq!(deadline, Err(Failure::Local(LocalFailure::Timeout)));
        let client = limited::<()>(Duration::from_secs(1), async {
            Err(CallError::Unavailable("client diagnostic".into()))
        })
        .await;
        assert_eq!(
            client,
            Err(Failure::Call(CallError::Unavailable(
                "client diagnostic".into()
            )))
        );
    }

    #[tokio::test]
    async fn administrative_confirmation_reports_current_host_not_ready() {
        use etd_testkit::fakes::host::FakeHostClient;
        let host = FakeHostClient::new(HostMode::Service);
        let mut negotiated = host.negotiated().unwrap();
        negotiated.role = Role::Admin;
        negotiated.capabilities.push(capability::ADMIN_CORES.into());
        host.set_connection(ConnectionState::Connected(Box::new(negotiated)));
        let mut store = StateStore::default();
        crate::reducer::apply_connection(&mut store, host.connection().borrow().clone());
        store.connection_generation = Some(1);
        crate::reducer::apply_snapshot(&mut store, host.snapshot().await.unwrap());
        let guard = AdminGuard::capture(&store).unwrap();
        store.sync = crate::SyncState::Stale;
        assert_eq!(
            guard.failure(&store, capability::ADMIN_CORES),
            Some(Failure::Local(LocalFailure::HostNotReady))
        );
    }

    #[tokio::test]
    async fn resolve_send_retains_the_observed_connection_until_the_rpc() {
        use crate::pro::reclaim::ReclaimGuard;
        use etd_contract::v1::{Candidate, CandidateAction};
        use etd_testkit::fakes::host::{FakeHostClient, HostCall};

        let host = FakeHostClient::new(HostMode::Service);
        let mut negotiated = host.negotiated().unwrap();
        negotiated.role = Role::Admin;
        host.set_connection(ConnectionState::Connected(Box::new(negotiated)));
        let observed = host.connection();
        let mut store = StateStore::default();
        crate::reducer::apply_connection(&mut store, observed.borrow().clone());
        store.connection_generation = Some(1);
        let mut snapshot = host.snapshot().await.unwrap();
        snapshot.reclaim = Some(etd_contract::ReclaimReport {
            candidates: vec![Candidate {
                candidate_id: "candidate".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        crate::reducer::apply_snapshot(&mut store, snapshot);
        let guard = ReclaimGuard::capture(&store).unwrap();
        let decisions = vec![CandidateDecision {
            candidate_id: "candidate".into(),
            action: CandidateAction::Keep as i32,
        }];
        assert!(guard.permits(&store, &decisions));
        let request = Intent::Resolve(decisions, guard)
            .into_request(&RequestId("confirmed-cleanup".into()), store.revision);
        let Outcome::Accepted(receipt) = request.send(&host, &observed).await.unwrap() else {
            panic!("expected receipt")
        };
        assert_eq!(receipt.revision, store.revision + 1);
        assert!(matches!(
            host.mutations().as_slice(),
            [HostCall::ResolveCandidates(_)]
        ));

        // The dispatch guard already ran; even a same-host reconnect must
        // be refused at the final send boundary, before the legacy RPC.
        host.reconnecting(1);
        host.reconnected();
        assert!(matches!(
            request.send(&host, &observed).await,
            Err(CallError::SessionChanged)
        ));
        assert_eq!(host.mutations().len(), 1);
        assert_eq!(host.committed_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_receipt_recovery_never_resends_when_receipt_is_missing() {
        use etd_testkit::fakes::host::{FakeHostClient, HostCall, MutationReply};
        let host = FakeHostClient::new(HostMode::Service);
        let negotiated = host.negotiated().unwrap();
        let id = RequestId("fixture-request".into());
        let guard = RuntimeGuard {
            instance: InstanceId("fixture-instance".into()),
            revision: 0,
            epoch: 8,
            generation: 1,
            stream_id: negotiated.stream_id,
            role: negotiated.role,
            core_version: "fixture".into(),
            running: true,
        };
        let request = Request::RuntimeApply(
            Box::new(ApplyRuntimeRequest {
                proposed: Some(ApplyRequest {
                    header: Some(MutationHeader {
                        request_id: id.0.clone(),
                        expected_revision: 0,
                    }),
                    instance_id: guard.instance.0.clone(),
                    spec: Some(Default::default()),
                    desired: Desired::Unspecified as i32,
                    ..Default::default()
                }),
                expected_epoch: guard.epoch,
            }),
            guard,
        );
        host.script(MutationReply::Reject(CallError::Transport(
            "fixture ambiguous failure".into(),
        )));
        let submission = Submission::new(request, &host.negotiated().unwrap());
        let result = execute(
            &host,
            &submission,
            &id,
            BridgeConfig::default(),
            host.connection(),
            false,
        )
        .await;
        assert!(matches!(result, Outcome::Unconfirmed(_)));
        assert!(matches!(
            host.mutations().as_slice(),
            [HostCall::ApplyRuntime(_)]
        ));
        assert!(
            host.calls()
                .iter()
                .any(|call| matches!(call, HostCall::Receipt(request) if request == &id))
        );
        assert_eq!(host.committed_count(), 0);
    }

    #[test]
    fn simple_apply_declares_only_carried_through_rows() {
        let view = SimpleView::new_room("room".into(), "computer".into());
        let existing = NetworkSpec {
            // A present empty list is distinct from an absent list in 1.1.
            stun_servers: Some(StringList { values: Vec::new() }),
            ..Default::default()
        };
        let (created, create_secret) = view.create_spec(None);
        let mut created_wire = created.clone();
        created_wire.network_secret = Some(String::new());
        let (merged, _) = view.merge(&existing, None);
        let drafts = [
            ApplyDraft::create(created.clone(), create_secret),
            view.apply_draft(
                InstanceId("existing".into()),
                &existing,
                None,
                Desired::Running,
            ),
        ];
        for (draft, expected) in drafts.into_iter().zip([created_wire, merged]) {
            let Request::Apply(request) =
                Intent::Apply(Box::new(draft)).into_request(&RequestId("request".into()), 1)
            else {
                panic!("expected Apply");
            };
            assert_eq!(
                request.understood_config_capabilities,
                etd_contract::configured_capabilities(&expected)
            );
            assert_eq!(request.spec, Some(expected));
        }
    }
}

/// A request as sent. An Apply holds the secret, so this type has no
/// `Debug` and lives only as long as the request may be resent.
#[derive(Clone)]
pub(super) enum Request {
    Apply(Box<ApplyRequest>),
    RuntimeApply(Box<ApplyRuntimeRequest>, RuntimeGuard),
    CommitTomlImport(Box<CommitTomlImportRequest>, TomlGuard),
    SetDesired(SetDesiredRequest),
    StartRememberedRoom(SetDesiredRequest),
    Remove(RemoveInstanceRequest),
    RetryStart(RetryStartRequest),
    RetryReclaim(RetryReclaimRequest),
    Resolve(ResolveCandidatesRequest, AdminGuard),
    SelectCore(SelectCoreRequest, AdminGuard),
    SetAllowList(SetAllowListRequest, AdminGuard),
    PurgeAllData(PurgeAllDataRequest, AdminGuard),
    ClaimPortalClient(ClaimPortalClientRequest, AdminGuard, PortalClaimDelivery),
    RegeneratePortalServerKey(RegeneratePortalServerKeyRequest, AdminGuard),
}

impl Request {
    pub(super) fn admin_guard(&self) -> Option<(&AdminGuard, &'static str)> {
        match self {
            Self::Resolve(_, guard) => Some((guard, capability::RECLAIM_CANDIDATES)),
            Self::SelectCore(_, guard) => Some((guard, capability::ADMIN_CORES)),
            Self::SetAllowList(_, guard) => Some((guard, capability::ADMIN_ALLOW_LIST)),
            Self::PurgeAllData(_, guard) => Some((guard, capability::ADMIN_PURGE)),
            Self::ClaimPortalClient(_, guard, _) => Some((guard, capability::PORTAL_CLAIM_CLIENT)),
            Self::RegeneratePortalServerKey(_, guard) => {
                Some((guard, capability::PORTAL_REGENERATE_KEY))
            }
            _ => None,
        }
    }

    pub(super) fn confirmation_stream(&self) -> Option<&str> {
        match self {
            Self::RuntimeApply(_, guard) => Some(&guard.stream_id),
            _ => self
                .admin_guard()
                .map(|(guard, _)| guard.stream_id.as_str()),
        }
    }

    pub(super) fn pinned(&self) -> bool {
        self.receipt_only() || self.confirmation_stream().is_some()
    }

    pub(super) fn is_typed_commit(&self) -> bool {
        matches!(self, Self::RuntimeApply(..) | Self::CommitTomlImport(..))
    }

    fn is_toml_commit(&self) -> bool {
        matches!(self, Self::CommitTomlImport(..))
    }

    fn is_portal_action(&self) -> bool {
        matches!(
            self,
            Self::ClaimPortalClient(..) | Self::RegeneratePortalServerKey(..)
        )
    }

    pub(super) fn claim_delivery(&self) -> Option<&PortalClaimDelivery> {
        match self {
            Self::ClaimPortalClient(_, _, delivery) => Some(delivery),
            _ => None,
        }
    }

    pub(super) fn receipt_only(&self) -> bool {
        self.is_typed_commit() || self.is_portal_action()
    }

    pub(super) fn claim_exposure_permitted(&self, store: &StateStore) -> bool {
        let Self::ClaimPortalClient(request, admin, _) = self else {
            return false;
        };
        admin.same_connection(store)
            && PortalClaimGuard::capture(
                store,
                &InstanceId(request.instance_id.clone()),
                &request.device_name,
            )
            .is_some_and(|guard| guard.epoch == request.expected_epoch)
    }

    pub(super) fn receipt_matches(&self, id: &RequestId, receipt: &Receipt) -> bool {
        match self {
            Self::CommitTomlImport(_, guard) => {
                receipt.request_id == id.0
                    && !receipt.ticket.is_empty()
                    && guard.revision.checked_add(1) == Some(receipt.revision)
            }
            Self::RuntimeApply(_, guard) => {
                receipt.request_id == id.0
                    && !receipt.ticket.is_empty()
                    && guard.revision.checked_add(1) == Some(receipt.revision)
            }
            _ => !self.is_portal_action() || (!id.0.is_empty() && receipt.request_id == id.0),
        }
    }

    fn redacted_error(&self, error: CallError) -> CallError {
        if self.is_toml_commit() {
            let Failure::Call(error) = safe_failure(Failure::Call(error), capability::TOML_COMMIT)
            else {
                unreachable!("call failure remains a call failure")
            };
            error
        } else if self.is_portal_action() {
            etd_client::grpc::redact_portal_error(
                error,
                self.admin_guard()
                    .expect("portal action requires admin guard")
                    .1,
            )
        } else {
            error
        }
    }

    fn same_admin_host(&self, client: &dyn HostClient) -> bool {
        if self.is_toml_commit() {
            return matches!(&*client.connection().borrow(), ConnectionState::Connected(n)
                if matches!(n.role, Role::Control | Role::Admin) && n.minor >= 2 && n.has_capability(capability::TOML_COMMIT));
        }
        if self.is_typed_commit() {
            return matches!(&*client.connection().borrow(), ConnectionState::Connected(n)
                if matches!(n.role, Role::Viewer | Role::Control | Role::Admin));
        }
        self.admin_guard().is_none_or(|(guard, cap)| {
            matches!(&*client.connection().borrow(), ConnectionState::Connected(n)
                if n.stream_id == guard.stream_id && n.role == Role::Admin && n.has_capability(cap)
                    && (!self.is_portal_action() || (n.minor >= 2
                        && matches!(n.host_mode, HostMode::Service | HostMode::ElevatedSession)
                        && n.has_capability(capability::CONFIG_VPN_PORTAL))))
        })
    }

    async fn send(
        &self,
        client: &dyn HostClient,
        expected: &watch::Receiver<ConnectionState>,
    ) -> Result<Outcome, CallError> {
        let receipt = match self.clone() {
            Self::Apply(request) => client.apply(*request).await,
            Self::RuntimeApply(request, _) => {
                client.apply_runtime(expected.clone(), *request).await
            }
            Self::CommitTomlImport(request, _) => {
                client.commit_toml_import(expected.clone(), *request).await
            }
            Self::SetDesired(request) | Self::StartRememberedRoom(request) => {
                client.set_desired(request).await
            }
            Self::Remove(request) => client.remove_instance(request).await,
            Self::RetryStart(request) => client.retry_start(request).await,
            Self::RetryReclaim(request) => client.retry_reclaim(request).await,
            Self::Resolve(request, _) => {
                client
                    .confirmed_mutation(
                        expected.clone(),
                        ConfirmedMutation::ResolveCandidates(request),
                    )
                    .await
            }
            Self::SelectCore(request, _) => {
                client
                    .confirmed_mutation(expected.clone(), ConfirmedMutation::SelectCore(request))
                    .await
            }
            Self::SetAllowList(request, _) => {
                client
                    .confirmed_mutation(expected.clone(), ConfirmedMutation::SetAllowList(request))
                    .await
            }
            Self::PurgeAllData(request, _) => {
                client
                    .confirmed_mutation(expected.clone(), ConfirmedMutation::PurgeAllData(request))
                    .await
            }
            Self::RegeneratePortalServerKey(request, _) => {
                client
                    .confirmed_mutation(
                        expected.clone(),
                        ConfirmedMutation::RegeneratePortalServerKey(request),
                    )
                    .await
            }
            Self::ClaimPortalClient(request, _, delivery) => {
                if !delivery.is_open() {
                    return Err(CallError::Cancelled);
                }
                let request_id = request
                    .header
                    .as_ref()
                    .map(|header| header.request_id.clone())
                    .unwrap_or_default();
                let response = client
                    .confirmed_claim_portal_client(expected.clone(), request)
                    .await
                    .map_err(|err| self.redacted_error(err))?;
                // Own the decoded bytes before validating anything that may
                // discard the response. The disposable wrapper clears on drop.
                let configuration = PortalDeviceConfig::new(response.client_config_utf8);
                let receipt = response
                    .receipt
                    .filter(|receipt| receipt.request_id == request_id && !request_id.is_empty())
                    .ok_or_else(|| {
                        CallError::Transport("device operation returned no matching receipt".into())
                    })?;
                let configuration =
                    if !expected.has_changed().unwrap_or(true) && self.same_admin_host(client) {
                        configuration
                    } else {
                        None
                    };
                return Ok(Outcome::Claimed(PortalClaimResult {
                    receipt,
                    configuration,
                }));
            }
        };
        let receipt = receipt.map_err(|err| self.redacted_error(err))?;
        if let Self::RegeneratePortalServerKey(request, _) = self {
            let id = RequestId(
                request
                    .header
                    .as_ref()
                    .map(|header| header.request_id.clone())
                    .unwrap_or_default(),
            );
            if !self.receipt_matches(&id, &receipt) {
                return Err(CallError::Transport(
                    "device operation returned no matching receipt".into(),
                ));
            }
        }
        Ok(Outcome::Accepted(receipt))
    }
}

pub(super) enum Body {
    New(Intent),
    /// An earlier request, unchanged.
    Resend(Submission),
}

/// Receipt authority is captured once when the request is first submitted.
/// It contains no request body, so metadata tasks never clone its secrets.
#[derive(Clone)]
pub(super) struct ReceiptAuthority {
    mode: HostMode,
    major: u32,
    min_minor: u32,
    admin_cap: Option<&'static str>,
    portal: bool,
    stream: Option<String>,
}

impl ReceiptAuthority {
    fn capture(request: &Request, n: &etd_contract::Negotiated) -> Self {
        let portal = request.is_portal_action();
        Self {
            mode: n.host_mode,
            major: n.major,
            min_minor: if request.is_typed_commit() || portal {
                2
            } else {
                0
            },
            admin_cap: request.admin_guard().map(|(_, cap)| cap),
            portal,
            // Portal and TOML metadata may outlive a host process; runtime
            // and other administrative confirmations remain stream-scoped.
            stream: if portal {
                None
            } else {
                request.confirmation_stream().map(str::to_owned)
            },
        }
    }

    fn same_host(&self, n: &etd_contract::Negotiated) -> bool {
        n.host_mode == self.mode && n.major == self.major
    }

    fn permits(&self, n: &etd_contract::Negotiated) -> bool {
        self.same_host(n)
            && n.minor >= self.min_minor
            && matches!(n.role, Role::Viewer | Role::Control | Role::Admin)
            && n.has_capability(capability::INSTANCES)
            && self
                .stream
                .as_ref()
                .is_none_or(|stream| *stream == n.stream_id)
            && self
                .admin_cap
                .is_none_or(|cap| n.role == Role::Admin && n.has_capability(cap))
            && (!self.portal
                || (matches!(n.host_mode, HostMode::Service | HostMode::ElevatedSession)
                    && n.has_capability(capability::CONFIG_VPN_PORTAL)))
    }

    pub(super) fn permits_store(&self, store: &StateStore) -> bool {
        store.link == crate::HostLink::Connected
            && store.unverified_host.is_none()
            && !store.session_host_exited
            && store.negotiated.as_ref().is_some_and(|n| self.permits(n))
    }

    fn permits_connection(&self, connection: &watch::Receiver<ConnectionState>) -> bool {
        matches!(&*connection.borrow(), ConnectionState::Connected(n) if self.permits(n))
    }
}

#[derive(Clone)]
pub(super) struct Submission {
    pub(super) request: Request,
    pub(super) authority: ReceiptAuthority,
}

impl Submission {
    pub(super) fn new(request: Request, n: &etd_contract::Negotiated) -> Self {
        let authority = ReceiptAuthority::capture(&request, n);
        Self { request, authority }
    }
}

/// Check the live client before and after reading metadata. The connection
/// receiver also rejects replies that cross a reconnect while in flight.
pub(super) async fn lookup_receipt(
    client: &dyn HostClient,
    authority: &ReceiptAuthority,
    id: &RequestId,
    limit: Duration,
) -> Result<Option<Receipt>, Failure> {
    let connection = client.connection();
    if !authority.permits_connection(&connection) {
        return Err(Failure::Local(LocalFailure::ReceiptHostChanged));
    }
    let result = limited(limit, client.receipt(id.clone())).await;
    if connection.has_changed().unwrap_or(true) || !authority.permits_connection(&connection) {
        return Err(Failure::Local(LocalFailure::ReceiptHostChanged));
    }
    result
}

pub(super) struct Job {
    pub(super) id: RequestId,
    pub(super) body: Body,
}

pub(super) enum Outcome {
    ReportChanged,
    Accepted(Receipt),
    /// Transient one-time result; finish delivers it outside StateStore.
    Claimed(PortalClaimResult),
    Rejected(Failure),
    /// The reply is missing and the lookups did not settle it.
    Unconfirmed(Failure),
}

fn outcome_unknown(error: &Failure) -> bool {
    matches!(
        error,
        Failure::Local(LocalFailure::Timeout)
            | Failure::Call(
                CallError::Unavailable(_) | CallError::Transport(_) | CallError::Cancelled
            )
    )
}

pub(super) async fn limited<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, CallError>>,
) -> Result<T, Failure> {
    timeout(limit, call)
        .await
        .map_err(|_| Failure::Local(LocalFailure::Timeout))?
        .map_err(Failure::Call)
}

pub(super) fn doubled(delay: Duration, config: &BridgeConfig) -> Duration {
    (delay * 2).min(config.retry_max)
}

/// Sends once. When the reply is lost: look the receipt up, and resend the
/// identical request only after the host said it has no record of it.
pub(super) async fn execute(
    client: &dyn HostClient,
    submission: &Submission,
    id: &RequestId,
    config: BridgeConfig,
    connection: watch::Receiver<ConnectionState>,
    resending: bool,
) -> Outcome {
    let request = &submission.request;
    let authority = &submission.authority;
    if !request.same_admin_host(client)
        || !matches!(&*client.connection().borrow(), ConnectionState::Connected(n) if authority.same_host(n))
        || (request.pinned() && connection.has_changed().unwrap_or(true))
    {
        if matches!(request, Request::Resolve(..)) {
            return Outcome::ReportChanged;
        }
        let failure = Failure::Call(CallError::SessionChanged);
        return if resending {
            Outcome::Unconfirmed(failure)
        } else {
            Outcome::Rejected(failure)
        };
    }
    let mut last = if resending && request.receipt_only() {
        Failure::Call(CallError::Unavailable(
            if request.is_toml_commit() {
                "TOML import result not confirmed"
            } else if request.is_typed_commit() {
                "runtime change result not confirmed"
            } else {
                "device operation result not confirmed"
            }
            .into(),
        ))
    } else {
        match limited(config.call_timeout, request.send(client, &connection)).await {
            Ok(Outcome::Accepted(receipt))
                if request.is_typed_commit() && !request.receipt_matches(id, &receipt) =>
            {
                Failure::Call(CallError::Transport(
                    if request.is_toml_commit() {
                        "invalid TOML commit receipt"
                    } else {
                        "invalid runtime receipt"
                    }
                    .into(),
                ))
            }
            Ok(outcome) => return outcome,
            // A claim may commit before the service rechecks ADMIN for delivery.
            // PermissionDenied is ambiguous here; recover only the receipt.
            Err(error)
                if outcome_unknown(&error)
                    || (matches!(request, Request::ClaimPortalClient(..))
                        && matches!(&error, Failure::Call(CallError::PermissionDenied { .. }))) =>
            {
                error
            }
            Err(error @ Failure::Call(CallError::SessionChanged)) if resending => {
                return Outcome::Unconfirmed(error);
            }
            Err(error) => return Outcome::Rejected(error),
        }
    };
    let mut delay = config.retry_min;
    for _ in 0..config.recovery_attempts {
        sleep(delay).await;
        delay = doubled(delay, &config);
        if !authority.permits_connection(&client.connection()) {
            if matches!(&*connection.borrow(), ConnectionState::Connected(_)) {
                return Outcome::Unconfirmed(last);
            }
            // Receipt lookup may still succeed when this host reconnects.
            continue;
        }
        match lookup_receipt(client, authority, id, config.call_timeout).await {
            Ok(Some(receipt)) if request.receipt_matches(id, &receipt) => {
                return Outcome::Accepted(receipt);
            }
            Ok(Some(_)) if request.is_typed_commit() => continue,
            Ok(None) if request.is_typed_commit() => continue,
            Ok(Some(_)) => {
                return Outcome::Unconfirmed(Failure::Call(CallError::Unavailable(
                    "device operation returned no matching receipt".into(),
                )));
            }
            // An old confirmation is not permission for a new connection.
            // Only recover its receipt; a fresh confirmation is required to
            // initiate a new request if there is no receipt.
            Ok(None) if matches!(request, Request::Resolve(..)) || request.receipt_only() => {
                return Outcome::Unconfirmed(last);
            }
            Ok(None)
                if request.admin_guard().is_some() && connection.has_changed().unwrap_or(true) =>
            {
                return Outcome::Unconfirmed(last);
            }
            Ok(None) if !authority.permits_connection(&client.connection()) => {
                return Outcome::Unconfirmed(last);
            }
            Ok(None) => match limited(config.call_timeout, request.send(client, &connection)).await
            {
                Ok(outcome) => return outcome,
                Err(error) if outcome_unknown(&error) => last = error,
                Err(Failure::Call(CallError::SessionChanged)) => return Outcome::Unconfirmed(last),
                // The first send may still commit between the lookup and this
                // answer; a conflict is then about our own change.
                Err(error) => {
                    return match lookup_receipt(client, authority, id, config.call_timeout).await {
                        Ok(Some(receipt)) => Outcome::Accepted(receipt),
                        _ => Outcome::Rejected(error),
                    };
                }
            },
            Err(Failure::Call(error)) => last = Failure::Call(request.redacted_error(error)),
            Err(error) => last = error,
        }
    }
    Outcome::Unconfirmed(last)
}
