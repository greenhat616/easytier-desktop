//! Batch D read-only validation, one-shot confirmation, and ticket readback.
use super::{Actor, ApplyDraft, Intent, Msg, Request, limited, spawn_cancellable};
use crate::{
    Failure, OperationStatus,
    pro::runtime::{
        PreviewPlan, RuntimeChange, RuntimeChangeState, RuntimeFailure, RuntimeGuard,
        RuntimePreview, RuntimePreviewState, RuntimePreviewUnavailable,
    },
};
use etd_client::{CallError, ConnectionState};
use etd_contract::{
    RequestId, Role, capability,
    v1::{ChangeStatusRequest, ChangeStatusResponse, ValidateApplyRequest, ValidateApplyResponse},
};
use tokio_util::sync::CancellationToken;

pub(super) struct PreviewTask {
    id: u64,
    guard: RuntimeGuard,
    draft: Option<Box<ApplyDraft>>,
    cancel: CancellationToken,
}

impl Actor {
    pub(super) fn stop_runtime_preview(&mut self) {
        if let Some(preview) = self.runtime_preview.take() {
            preview.cancel.cancel();
        }
        if self.store.runtime_preview.take().is_some() {
            self.dirty = true;
        }
    }

    pub(super) fn stop_runtime_reads(&mut self) {
        self.stop_runtime_preview();
        for (_, (_, cancel)) in std::mem::take(&mut self.runtime_status_tasks) {
            cancel.cancel();
        }
    }

    pub(super) fn preview_runtime(&mut self, draft: Box<ApplyDraft>) {
        self.stop_runtime_preview();
        let id = self.fresh_id();
        let instance = draft.instance_id.clone();
        let guard = match RuntimeGuard::capture(&self.store, &instance) {
            Ok(guard) => guard,
            Err(reason) => {
                self.runtime_preview_unavailable(id, instance, reason);
                return;
            }
        };
        let plan = match guard.plan(&self.store, &draft) {
            Ok(plan) => plan,
            Err(reason) => {
                self.runtime_preview_unavailable(id, instance, reason);
                return;
            }
        };
        let (Some(connection), Some(session)) = (self.current_connection(), &self.session) else {
            self.runtime_preview_unavailable(id, instance, RuntimePreviewUnavailable::HostNotReady);
            return;
        };
        if let PreviewPlan::Local(mode) = plan {
            self.store.runtime_preview = Some(RuntimePreviewState::Ready(RuntimePreview::local(
                id, &guard, mode,
            )));
            // Keep the guard to invalidate this local classification, but no
            // draft, especially not a draft containing write-only values.
            self.runtime_preview = Some(PreviewTask {
                id,
                guard,
                draft: None,
                cancel: session.cancel.child_token(),
            });
            self.dirty = true;
            return;
        }
        let client = session.client.clone();
        let cancel = session.cancel.child_token();
        // The plan admits only a single proven live row with no write-only
        // edits; non-live drafts never cross this read-only RPC. Use exactly
        // the same secret-free wire representation as the confirmed submission.
        let Request::Apply(proposed) =
            Intent::Apply(draft.clone()).into_request(&RequestId(String::new()), guard.revision)
        else {
            unreachable!("Apply draft produces Apply request");
        };
        let request = ValidateApplyRequest {
            instance_id: instance.0.clone(),
            spec: proposed.spec,
            expected_revision: guard.revision,
            understood_config_capabilities: proposed.understood_config_capabilities,
        };
        self.store.runtime_preview = Some(RuntimePreviewState::Loading { id, instance });
        self.runtime_preview = Some(PreviewTask {
            id,
            guard,
            draft: Some(draft),
            cancel: cancel.clone(),
        });
        let inbox = self.inbox.clone();
        let timeout = self.config.call_timeout;
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = limited(timeout, client.validate_apply(connection, request)).await;
                let _ = inbox
                    .send(Msg::RuntimeValidated {
                        preview: id,
                        result,
                    })
                    .await;
            }));
        self.dirty = true;
    }

    fn runtime_preview_unavailable(
        &mut self,
        id: u64,
        instance: etd_contract::InstanceId,
        reason: RuntimePreviewUnavailable,
    ) {
        self.store.runtime_preview = Some(RuntimePreviewState::Unavailable {
            id,
            instance,
            reason,
        });
        self.dirty = true;
    }

    fn runtime_preview_failed(
        &mut self,
        id: u64,
        instance: etd_contract::InstanceId,
        error: Failure,
    ) {
        self.store.runtime_preview = Some(RuntimePreviewState::Failed {
            id,
            instance,
            error: RuntimeFailure(error),
        });
        self.dirty = true;
    }

    pub(super) fn on_runtime_validated(
        &mut self,
        id: u64,
        result: Result<ValidateApplyResponse, Failure>,
    ) {
        let Some(task) = &self.runtime_preview else {
            return;
        };
        if task.id != id {
            return;
        }
        if self.current_connection().is_none() || !task.guard.current(&self.store) {
            self.stop_runtime_preview();
            return;
        }
        let Some(draft) = task.draft.as_deref() else {
            return;
        };
        match result.and_then(|response| {
            RuntimePreview::classify(id, &task.guard, &self.store, draft, response)
        }) {
            Ok(preview) => {
                self.store.runtime_preview = Some(RuntimePreviewState::Ready(preview));
                self.dirty = true;
            }
            Err(error) => {
                let instance = task.guard.instance.clone();
                self.stop_runtime_preview();
                self.runtime_preview_failed(id, instance, error);
            }
        }
    }

    pub(super) fn confirm_runtime(&mut self, id: u64, current_draft: &ApplyDraft) {
        let Some(RuntimePreviewState::Ready(preview)) = self.store.runtime_preview.as_ref() else {
            return;
        };
        let Some(task) = &self.runtime_preview else {
            return;
        };
        if preview.id != id || task.id != id {
            return;
        }
        let Some(draft) = task.draft.as_deref() else {
            return;
        };
        if draft != current_draft {
            self.stop_runtime_preview();
            return;
        }
        if self.current_connection().is_none() || !preview.permits(&task.guard, &self.store, draft)
        {
            let instance = task.guard.instance.clone();
            self.stop_runtime_preview();
            self.runtime_preview_failed(id, instance, Failure::Call(CallError::SessionChanged));
            return;
        }
        let preview = preview.clone();
        let task = self.runtime_preview.take().expect("confirmed preview");
        task.cancel.cancel();
        self.store.runtime_preview = None;
        let guard = task.guard;
        let request_id = self.enqueue(Intent::RuntimeApply {
            draft: task.draft.expect("host-validated draft"),
            guard: guard.clone(),
            preview,
        });
        self.store.runtime_changes.insert(
            request_id.clone(),
            RuntimeChange {
                request_id,
                instance: guard.instance,
                epoch: guard.epoch,
                expected_revision: guard.revision,
                stream_id: guard.stream_id,
                state: RuntimeChangeState::Submitting,
            },
        );
        self.dirty = true;
    }

    pub(super) fn refresh_runtime(&mut self) {
        if self.runtime_preview.as_ref().is_some_and(|task| {
            self.exiting || self.current_connection().is_none() || !task.guard.current(&self.store)
        }) {
            self.stop_runtime_preview();
        }
        // The ordinary operation queue owns acceptance and lost-reply recovery.
        // Reflect it in the separate realization model; never label a receipt applied.
        self.store
            .runtime_changes
            .retain(|id, _| self.store.operations.iter().any(|op| &op.request_id == id));
        for (id, change) in &mut self.store.runtime_changes {
            if !matches!(
                change.state,
                RuntimeChangeState::Submitting | RuntimeChangeState::Unconfirmed(_)
            ) {
                continue;
            }
            let Some(op) = self.store.operations.iter().find(|op| &op.request_id == id) else {
                continue;
            };
            let state = match &op.status {
                OperationStatus::Accepted(receipt)
                    if receipt.request_id == id.0
                        && !receipt.ticket.is_empty()
                        && change.expected_revision.checked_add(1) == Some(receipt.revision) =>
                {
                    RuntimeChangeState::Accepted(receipt.clone())
                }
                OperationStatus::Unconfirmed(error) => {
                    RuntimeChangeState::Unconfirmed(RuntimeFailure(error.clone()))
                }
                OperationStatus::Failed(error) => {
                    RuntimeChangeState::Failed(RuntimeFailure(error.clone()))
                }
                _ => continue,
            };
            if change.state != state {
                change.state = state;
                self.dirty = true;
            }
        }
        // Every status read pins the *newly observed* connection. A restarted
        // host at this same HostTarget can still report the original ticket.
        // Explicit target switches clear StateStore and cancel these tasks.
        let current = self.current_connection().filter(|connection| {
            !self.exiting
                && self.store.unverified_host.is_none()
                && matches!(&*connection.borrow(), ConnectionState::Connected(n)
                    if n.minor >= 2 && matches!(n.role, Role::Viewer | Role::Control | Role::Admin)
                    && n.has_capability(capability::RUNTIME_STATUS))
        });
        self.runtime_status_tasks.retain(|id, (_, cancel)| {
            let keep = current.is_some()
                && self
                    .store
                    .runtime_changes
                    .get(id)
                    .is_some_and(|change| change.receipt().is_some());
            if !keep {
                cancel.cancel();
            }
            keep
        });
        let (Some(connection), Some(session)) = (current, &self.session) else {
            return;
        };
        let client = session.client.clone();
        let root = session.cancel.clone();
        let work: Vec<_> = self
            .store
            .runtime_changes
            .iter()
            .filter_map(|(id, change)| {
                if self.runtime_status_tasks.contains_key(id) {
                    return None;
                }
                Some((id.clone(), change.receipt()?.ticket.clone()))
            })
            .collect();
        for (id, ticket) in work {
            let watch = self.fresh_id();
            let cancel = root.child_token();
            self.runtime_status_tasks
                .insert(id.clone(), (watch, cancel.clone()));
            let (client, connection, inbox, config) = (
                client.clone(),
                connection.clone(),
                self.inbox.clone(),
                self.config,
            );
            self.subscription_tasks.retain(|task| !task.is_finished());
            self.subscription_tasks
                .push(spawn_cancellable(cancel, async move {
                    loop {
                        if connection.has_changed().unwrap_or(true) {
                            return;
                        }
                        let result = limited(
                            config.call_timeout,
                            client.change_status(
                                connection.clone(),
                                ChangeStatusRequest {
                                    ticket: ticket.clone(),
                                },
                            ),
                        )
                        .await;
                        if connection.has_changed().unwrap_or(true) {
                            return;
                        }
                        if inbox
                            .send(Msg::RuntimeStatus {
                                watch,
                                id: id.clone(),
                                result,
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                        tokio::time::sleep(config.query_interval).await;
                    }
                }));
        }
    }

    pub(super) fn on_runtime_status(
        &mut self,
        watch: u64,
        id: RequestId,
        result: Result<ChangeStatusResponse, Failure>,
    ) {
        let Some(connection) = self.current_connection() else {
            return;
        };
        if !self
            .runtime_status_tasks
            .get(&id)
            .is_some_and(|(current, _)| *current == watch)
        {
            return;
        }
        let Some(change) = self.store.runtime_changes.get_mut(&id) else {
            return;
        };
        if !matches!(&*connection.borrow(), ConnectionState::Connected(n) if n.has_capability(capability::RUNTIME_STATUS) && matches!(n.role, Role::Viewer | Role::Control | Role::Admin))
        {
            return;
        }
        change.readback(result);
        self.dirty = true;
    }
}
