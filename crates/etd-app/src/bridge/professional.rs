//! Professional read tasks and admission of guarded administrative intents.
use super::{Actor, Intent, Msg, limited, spawn_cancellable};
use crate::{
    Failure, HostLink, LocalFailure, Operation, OperationStatus,
    pro::telemetry::{LOG_LIMIT, LoadState, LogBuffer, LogTarget},
};
use etd_client::{CallError, ConnectionState, HostClient, new_request_id};
use etd_contract::{HostMode, Role, capability, v1::StreamLogsRequest};
use futures_util::StreamExt;
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

impl Actor {
    /// Reject a confirmation even if the connection-change message is still
    /// waiting in the actor inbox.
    pub(super) fn current_connection(&self) -> Option<watch::Receiver<ConnectionState>> {
        let receiver = self.session.as_ref()?.observed_connection.as_ref()?;
        (!receiver.has_changed().unwrap_or(true)
            && matches!(&*receiver.borrow(), ConnectionState::Connected(_)))
        .then(|| receiver.clone())
    }
    pub(super) fn stop_logs(&mut self) {
        if let Some((_, cancel)) = self.log_watch.take() {
            cancel.cancel();
        }
        if self.store.logs.take().is_some() {
            self.dirty = true;
        }
    }

    pub(super) fn clear_professional_reads(&mut self) {
        self.stop_diagnostics();
        self.stop_runtime_reads();
        self.stop_toml_reads();
        self.stop_timeline_task();
        self.stop_logs();
        if let Some((_, cancel)) = self.cores_load.take() {
            cancel.cancel();
        }
        if let Some((_, cancel)) = self.allow_list_load.take() {
            cancel.cancel();
        }
        self.store.cores = LoadState::Idle;
        self.store.allow_list = LoadState::Idle;
        self.dirty = true;
    }

    pub(super) fn refresh_logs(&mut self) {
        if self.exiting
            || self.store.link != HostLink::Connected
            || self.store.unverified_host.is_some()
            || !self.store.has_capability(capability::LOGS)
            || self.current_connection().is_none()
        {
            self.stop_logs();
            return;
        }
        let Some(target) = self.log_intent.clone() else {
            return;
        };
        if self.log_watch.is_some() {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let (client, cancel) = (session.client.clone(), session.cancel.child_token());
        let watch = self.fresh_id();
        let request = StreamLogsRequest {
            instance_id: match &target {
                LogTarget::Host => String::new(),
                LogTarget::Instance(id) => id.0.clone(),
            },
            tail_lines: LOG_LIMIT as u32,
            follow: true,
        };
        let inbox = self.inbox.clone();
        self.store.logs = Some(LogBuffer::new(target));
        self.log_watch = Some((watch, cancel.clone()));
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let mut logs = client.logs(request);
                while let Some(result) = logs.next().await {
                    let failed = result.is_err();
                    if inbox
                        .send(Msg::Log {
                            watch,
                            result: result.map_err(Failure::Call),
                        })
                        .await
                        .is_err()
                        || failed
                    {
                        return;
                    }
                }
                let _ = inbox
                    .send(Msg::Log {
                        watch,
                        result: Err(Failure::Local(LocalFailure::LogsEnded)),
                    })
                    .await;
            }));
        self.dirty = true;
    }

    fn read_client(
        &self,
        capability: &str,
    ) -> Result<(Arc<dyn HostClient>, CancellationToken), Failure> {
        if self.store.link != HostLink::Connected
            || self.store.unverified_host.is_some()
            || self.current_connection().is_none()
        {
            return Err(Failure::Local(LocalFailure::NotConnected));
        }
        if !self.store.has_capability(capability) {
            return Err(Failure::Call(CallError::Unsupported(capability.into())));
        }
        let session = self
            .session
            .as_ref()
            .ok_or(Failure::Local(LocalFailure::NotConnected))?;
        Ok((session.client.clone(), session.cancel.child_token()))
    }

    pub(super) fn load_cores(&mut self) {
        if let Some((_, cancel)) = self.cores_load.take() {
            cancel.cancel();
        }
        let (client, cancel) = match self.read_client(capability::ADMIN_CORES) {
            Ok(value) => value,
            Err(error) => {
                self.store.cores = LoadState::Failed(error);
                return;
            }
        };
        let load = self.fresh_id();
        let (inbox, limit) = (self.inbox.clone(), self.config.call_timeout);
        self.store.cores = LoadState::Loading;
        self.cores_load = Some((load, cancel.clone()));
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = limited(limit, client.cores()).await;
                let _ = inbox.send(Msg::Cores { load, result }).await;
            }));
    }

    pub(super) fn load_allow_list(&mut self) {
        if let Some((_, cancel)) = self.allow_list_load.take() {
            cancel.cancel();
        }
        if !self
            .store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.role == Role::Admin)
        {
            self.store.allow_list = LoadState::Failed(Failure::Call(CallError::PermissionDenied {
                required: Role::Admin,
            }));
            return;
        }
        if !self
            .store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.host_mode == HostMode::Service)
        {
            self.store.allow_list = LoadState::Failed(Failure::Call(CallError::Unsupported(
                capability::ADMIN_ALLOW_LIST.into(),
            )));
            return;
        }
        let (client, cancel) = match self.read_client(capability::ADMIN_ALLOW_LIST) {
            Ok(value) => value,
            Err(error) => {
                self.store.allow_list = LoadState::Failed(error);
                return;
            }
        };
        let load = self.fresh_id();
        let (inbox, limit) = (self.inbox.clone(), self.config.call_timeout);
        self.store.allow_list = LoadState::Loading;
        self.allow_list_load = Some((load, cancel.clone()));
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = limited(limit, client.allow_list()).await;
                let _ = inbox.send(Msg::AllowList { load, result }).await;
            }));
    }

    pub(super) fn enqueue_admin(&mut self, intent: Intent) {
        let failure = intent.admin_failure(&self.store).or_else(|| {
            self.current_connection()
                .is_none()
                .then_some(Failure::Call(CallError::SessionChanged))
        });
        if let Some(error) = failure {
            if let Some(delivery) = intent.claim_delivery() {
                delivery.complete(Err(crate::pro::portal::delivery_error(error.clone())));
            }
            let (kind, instance) = intent.describe();
            self.store.put_operation(Operation {
                request_id: new_request_id(),
                kind,
                instance,
                status: OperationStatus::Failed(error),
            });
        } else {
            self.enqueue(intent);
        }
    }
}
