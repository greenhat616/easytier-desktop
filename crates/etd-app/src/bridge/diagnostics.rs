//! Batch C reads are bound to an explicit view, observed connection,
//! negotiated role, running core and epoch. No query is sent by discovery.
use super::{Actor, BridgeConfig, Msg, limited, spawn_cancellable};
use crate::{
    Failure,
    pro::diagnostics::{
        DiagnosticError, DiagnosticGuard, DiagnosticKind, DiagnosticSnapshot, DiagnosticState,
        catalog_needed, pauses_kind,
    },
};
use etd_client::{ConnectionState, HostClient};
use etd_contract::{
    QueryKind, QueryResponse,
    v1::{EndpointQueryKind, EndpointQueryRequest},
};
use std::{collections::BTreeSet, sync::Arc};
use tokio::{
    sync::{mpsc, watch},
    time::sleep,
};

impl Actor {
    pub(super) fn stop_diagnostics(&mut self) {
        if let Some((_, _, cancel, _)) = self.diagnostic_task.take() {
            cancel.cancel();
        }
        if self.store.diagnostics.take().is_some() {
            self.dirty = true;
        }
    }

    pub(super) fn refresh_diagnostics(&mut self) {
        let Some(intent) = self.diagnostic_intent.clone().filter(|_| !self.exiting) else {
            self.stop_diagnostics();
            return;
        };
        let Some(connection) = self.current_connection() else {
            self.stop_diagnostics();
            return;
        };
        if catalog_needed(&self.store, &intent) {
            self.load_cores();
        }
        let Some(guard) = DiagnosticGuard::capture(&self.store, &intent) else {
            self.stop_diagnostics();
            return;
        };
        if self.resynced_diagnostic_guard.as_ref() != Some(&guard) {
            self.resynced_diagnostic_guard = None;
        } else if self.store.diagnostics.as_ref().is_some_and(|snapshot| {
            snapshot
                .states
                .values()
                .any(|s| matches!(s, DiagnosticState::Failed(DiagnosticError::SessionChanged)))
        }) {
            return;
        }
        let same_guard = self
            .diagnostic_task
            .as_ref()
            .is_some_and(|(_, current, _, _)| *current == guard);
        if same_guard {
            let (_, _, cancel, task) = self.diagnostic_task.as_ref().expect("same guard");
            if !task.is_finished() && !cancel.is_cancelled() {
                return;
            }
            cancel.cancel();
        } else {
            self.stop_diagnostics();
        }
        let Some(session) = &self.session else {
            return;
        };
        let client = session.client.clone();
        let cancel = session.cancel.child_token();
        let watch = self.fresh_id();
        if !same_guard {
            self.store.diagnostics = Some(DiagnosticSnapshot::new(&guard));
        }
        let paused = self
            .store
            .diagnostics
            .iter()
            .flat_map(|snapshot| &snapshot.states)
            .filter_map(|(kind, state)| match state {
                DiagnosticState::Failed(DiagnosticError::Request(failure))
                    if pauses_kind(failure) =>
                {
                    Some(*kind)
                }
                _ => None,
            })
            .collect();
        self.subscription_tasks.retain(|task| !task.is_finished());
        let poll = poll_diagnostics(
            watch,
            guard.clone(),
            connection,
            client,
            self.inbox.clone(),
            self.config,
            paused,
        );
        let inbox = self.inbox.clone();
        let task = spawn_cancellable(cancel.clone(), async move {
            poll.await;
            let _ = inbox.send(Msg::DiagnosticEnded { watch }).await;
        });
        let handle = task.abort_handle();
        self.subscription_tasks.push(task);
        self.diagnostic_task = Some((watch, guard, cancel, handle));
        self.dirty = true;
    }

    pub(super) fn retry_diagnostic(&mut self, expected: &DiagnosticGuard, kind: DiagnosticKind) {
        if self
            .diagnostic_intent
            .as_ref()
            .and_then(|w| DiagnosticGuard::capture(&self.store, w))
            .as_ref()
            != Some(expected)
        {
            return;
        }
        match self
            .store
            .diagnostics
            .as_ref()
            .and_then(|s| s.states.get(&kind))
        {
            Some(DiagnosticState::Failed(DiagnosticError::SessionChanged)) => {
                self.stop_diagnostics();
                self.request_resync();
                self.resynced_diagnostic_guard = Some(expected.clone());
            }
            Some(state) if state.busy() => {
                if let Some((_, guard, cancel, _)) = &self.diagnostic_task
                    && guard == expected
                {
                    cancel.cancel();
                }
            }
            _ => {}
        }
    }

    pub(super) fn on_diagnostic_query(
        &mut self,
        watch: u64,
        kind: DiagnosticKind,
        result: Result<QueryResponse, Failure>,
    ) {
        // Check the live watch even if the connection-change message has not
        // yet reached the actor. Recompute permissions and epoch from the
        // latest reduced snapshot before publishing either success or failure.
        if self.current_connection().is_none() || self.exiting {
            return;
        }
        let Some((id, guard, _, _)) = &self.diagnostic_task else {
            return;
        };
        if *id != watch
            || !guard.kinds.contains(&kind)
            || self
                .diagnostic_intent
                .as_ref()
                .and_then(|intent| DiagnosticGuard::capture(&self.store, intent))
                .as_ref()
                != Some(guard)
        {
            return;
        }
        if matches!(
            result,
            Err(Failure::Call(etd_client::CallError::SessionChanged))
        ) {
            // The kernel's management session can change without advancing the
            // epoch. Reload once, then let a repeated refusal wait for the user.
            let guard = guard.clone();
            self.stop_diagnostics();
            if self.resynced_diagnostic_guard.as_ref() == Some(&guard) {
                let mut failed = DiagnosticSnapshot::new(&guard);
                for state in failed.states.values_mut() {
                    *state = DiagnosticState::Failed(DiagnosticError::SessionChanged);
                }
                self.store.diagnostics = Some(failed);
            } else {
                self.resynced_diagnostic_guard = Some(guard);
                self.request_resync();
            }
            return;
        }
        if let Some(snapshot) = self.store.diagnostics.as_mut() {
            snapshot.publish(kind, result);
            if self.resynced_diagnostic_guard.as_ref() == Some(guard)
                && snapshot
                    .states
                    .values()
                    .all(|s| matches!(s, DiagnosticState::Ready(_)))
            {
                self.resynced_diagnostic_guard = None;
            }
            self.dirty = true;
        }
    }
}

async fn poll_diagnostics(
    watch: u64,
    guard: DiagnosticGuard,
    connection: watch::Receiver<ConnectionState>,
    client: Arc<dyn HostClient>,
    inbox: mpsc::Sender<Msg>,
    config: BridgeConfig,
    mut paused: BTreeSet<DiagnosticKind>,
) {
    loop {
        for &kind in &guard.kinds {
            if connection.has_changed().unwrap_or(true) {
                return;
            }
            if paused.contains(&kind) {
                continue;
            }
            let result = limited(config.call_timeout, async {
                match kind {
                    DiagnosticKind::AclHits | DiagnosticKind::PortalDevices => {
                        let kind = match kind {
                            DiagnosticKind::AclHits => QueryKind::AclHits,
                            _ => QueryKind::PortalDevices,
                        };
                        client
                            .query_at_epoch(
                                connection.clone(),
                                guard.instance.clone(),
                                kind,
                                guard.epoch,
                            )
                            .await
                    }
                    _ => {
                        let (kind, peer_id) = match kind {
                            DiagnosticKind::LocalNode => (EndpointQueryKind::LocalNode, None),
                            DiagnosticKind::Connections(peer) => {
                                (EndpointQueryKind::Connections, Some(peer))
                            }
                            DiagnosticKind::ProxySessions => {
                                (EndpointQueryKind::ProxySessions, None)
                            }
                            _ => unreachable!("viewer-safe kinds use Query"),
                        };
                        client
                            .query_endpoints(
                                connection.clone(),
                                EndpointQueryRequest {
                                    instance_id: guard.instance.0.clone(),
                                    kind: kind as i32,
                                    peer_id,
                                    expected_epoch: guard.epoch,
                                },
                            )
                            .await
                    }
                }
            })
            .await;
            if connection.has_changed().unwrap_or(true) {
                return;
            }
            if result.as_ref().is_err_and(pauses_kind) {
                paused.insert(kind);
            }
            if inbox
                .send(Msg::DiagnosticQueried {
                    watch,
                    kind,
                    result,
                })
                .await
                .is_err()
            {
                return;
            }
        }
        sleep(config.query_interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::{HostMode, InstanceId, Role};
    use etd_testkit::fakes::host::{FakeHostClient, HostCall};
    use tokio_util::sync::CancellationToken;

    #[tokio::test(start_paused = true)]
    async fn diagnostic_poll_pauses_refused_kind_but_continues_other_reads() {
        let host = Arc::new(FakeHostClient::new(HostMode::Service));
        let negotiated = host.negotiated().unwrap();
        host.set_endpoint_query(
            EndpointQueryKind::LocalNode,
            None,
            Err(etd_client::CallError::PermissionDenied {
                required: Role::Control,
            }),
        );
        let guard = DiagnosticGuard {
            instance: InstanceId("fixture".into()),
            epoch: 4,
            generation: 1,
            stream_id: negotiated.stream_id,
            role: Role::Control,
            core_version: "fixture-core".into(),
            kinds: vec![DiagnosticKind::LocalNode, DiagnosticKind::AclHits],
        };
        let (inbox, mut received) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let config = BridgeConfig::default();
        let task = spawn_cancellable(
            cancel.clone(),
            poll_diagnostics(
                7,
                guard,
                host.connection(),
                host.clone(),
                inbox,
                config,
                BTreeSet::new(),
            ),
        );
        assert!(matches!(
            received.recv().await,
            Some(Msg::DiagnosticQueried {
                kind: DiagnosticKind::LocalNode,
                result: Err(_),
                ..
            })
        ));
        for _ in 0..3 {
            assert!(matches!(
                received.recv().await,
                Some(Msg::DiagnosticQueried {
                    kind: DiagnosticKind::AclHits,
                    ..
                })
            ));
            tokio::time::advance(config.query_interval).await;
        }
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(
            host.calls()
                .iter()
                .filter(|call| matches!(call, HostCall::QueryEndpoints(_)))
                .count(),
            1
        );
        assert!(
            host.calls()
                .iter()
                .filter(|call| matches!(call, HostCall::QueryAtEpoch(_)))
                .count()
                >= 3
        );
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostic_poll_stops_at_connection_change_without_following_new_role() {
        let host = Arc::new(FakeHostClient::new(HostMode::Service));
        let mut negotiated = host.negotiated().unwrap();
        negotiated.role = Role::Control;
        host.set_connection(ConnectionState::Connected(Box::new(negotiated.clone())));
        let guard = DiagnosticGuard {
            instance: InstanceId("fixture".into()),
            epoch: 4,
            generation: 1,
            stream_id: negotiated.stream_id.clone(),
            role: Role::Control,
            core_version: "fixture-core".into(),
            kinds: vec![DiagnosticKind::LocalNode, DiagnosticKind::AclHits],
        };
        let (inbox, mut received) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let config = BridgeConfig::default();
        let task = spawn_cancellable(
            cancel.clone(),
            poll_diagnostics(
                7,
                guard,
                host.connection(),
                host.clone(),
                inbox,
                config,
                BTreeSet::new(),
            ),
        );
        assert!(matches!(
            received.recv().await,
            Some(Msg::DiagnosticQueried {
                watch: 7,
                kind: DiagnosticKind::LocalNode,
                ..
            })
        ));
        assert!(matches!(
            received.recv().await,
            Some(Msg::DiagnosticQueried {
                watch: 7,
                kind: DiagnosticKind::AclHits,
                ..
            })
        ));
        negotiated.role = Role::Viewer;
        host.set_connection(ConnectionState::Connected(Box::new(negotiated)));
        tokio::time::advance(config.query_interval).await;
        task.await.unwrap();
        assert!(received.try_recv().is_err());
        let calls = host.calls();
        assert_eq!(calls.len(), 2);
        assert!(
            matches!(&calls[0], HostCall::QueryEndpoints(request) if request.expected_epoch == 4)
        );
        assert!(
            matches!(&calls[1], HostCall::QueryAtEpoch(request) if request.expected_epoch == Some(4))
        );
    }
}
