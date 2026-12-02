//! One visible, epoch-bound timeline. Reconnect resumes the last validated
//! cursor using a fresh verified connection; an invalid old cursor resets once.
use super::{Actor, Msg, spawn_cancellable};
use crate::{
    Failure,
    pro::{
        telemetry::LoadState,
        timeline::{KernelTimeline, TimelineFailure, TimelineGuard, TimelineUnavailable},
        toml_transfer::safe_failure,
    },
};
use etd_client::CallError;
use etd_contract::{
    ErrorCode, InstanceId, Role, capability,
    v1::{KernelTimelineItem, StreamKernelEventsRequest},
};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

pub(super) struct TimelineTask {
    watch: u64,
    guard: TimelineGuard,
    cancel: CancellationToken,
}

impl Actor {
    pub(super) fn stop_timeline_task(&mut self) {
        if let Some(task) = self.timeline_task.take() {
            task.cancel.cancel();
        }
        if let Some(timeline) = &mut self.store.kernel_timeline
            && timeline.connected
        {
            timeline.connected = false;
            self.dirty = true;
        }
    }

    fn clear_timeline(&mut self) {
        self.stop_timeline_task();
        if self.store.kernel_timeline.take().is_some() {
            self.dirty = true;
        }
        self.timeline_blocked = None;
        self.timeline_reset = None;
    }

    pub(super) fn watch_kernel_timeline(&mut self, instance: Option<InstanceId>) {
        if self.timeline_intent != instance {
            self.clear_timeline();
            self.timeline_intent = instance;
            self.set_timeline_unavailable(None);
        }
    }

    pub(super) fn retry_kernel_timeline(&mut self) {
        self.stop_timeline_task();
        self.timeline_blocked = None;
        self.timeline_reset = None;
        if let Some(timeline) = &mut self.store.kernel_timeline {
            timeline.error = None;
            self.dirty = true;
        }
    }

    fn set_timeline_unavailable(&mut self, reason: Option<TimelineUnavailable>) {
        if self.store.timeline_unavailable != reason {
            self.store.timeline_unavailable = reason;
            self.dirty = true;
        }
    }

    pub(super) fn refresh_timeline(&mut self) {
        let Some(instance) = self.timeline_intent.clone().filter(|_| !self.exiting) else {
            self.clear_timeline();
            self.set_timeline_unavailable(None);
            return;
        };
        // Lose the history and cursor immediately on a confirmed capability
        // or role downgrade, even if the new snapshot has not arrived yet.
        if self.store.unverified_host.is_some()
            || self.store.session_host_exited
            || self.store.negotiated.as_ref().is_some_and(|n| {
                n.minor < 2
                    || !matches!(n.role, Role::Viewer | Role::Control | Role::Admin)
                    || !n.has_capability(capability::EVENTS_KERNEL)
            })
        {
            self.clear_timeline();
        }
        let Some(connection) = self.current_connection() else {
            self.stop_timeline_task();
            self.set_timeline_unavailable(Some(TimelineUnavailable::HostNotReady));
            return;
        };
        let guard = match TimelineGuard::capture(&self.store, &instance) {
            Ok(guard) => guard,
            Err(reason) => {
                self.stop_timeline_task();
                if matches!(
                    reason,
                    TimelineUnavailable::OlderHost
                        | TimelineUnavailable::Role
                        | TimelineUnavailable::HostUnsupported
                        | TimelineUnavailable::CoreUnsupported
                        | TimelineUnavailable::CatalogUnavailable
                ) {
                    self.clear_timeline();
                }
                if reason == TimelineUnavailable::CatalogPending
                    && matches!(self.store.cores, LoadState::Idle)
                    && self.store.has_capability(capability::ADMIN_CORES)
                {
                    self.load_cores();
                }
                self.set_timeline_unavailable(Some(reason));
                return;
            }
        };
        self.set_timeline_unavailable(None);
        if self
            .timeline_task
            .as_ref()
            .is_some_and(|task| task.guard == guard)
        {
            return;
        }
        self.stop_timeline_task();
        if self.timeline_blocked.as_ref() == Some(&guard) {
            return;
        }
        self.timeline_blocked = None;
        if self.timeline_reset.as_ref() != Some(&guard) {
            self.timeline_reset = None;
        }
        if self
            .store
            .kernel_timeline
            .as_ref()
            .is_none_or(|timeline| timeline.instance != instance)
        {
            self.store.kernel_timeline = Some(KernelTimeline::new(instance.clone()));
            self.dirty = true;
        }
        let Some(session) = &self.session else {
            return;
        };
        let client = session.client.clone();
        let cancel = session.cancel.child_token();
        let watch = self.fresh_id();
        let request = StreamKernelEventsRequest {
            instance_id: instance.0.clone(),
            expected_epoch: guard.epoch,
            after: self
                .store
                .kernel_timeline
                .as_ref()
                .and_then(|timeline| timeline.cursor.clone()),
        };
        let inbox = self.inbox.clone();
        let delay = self.config.retry_min;
        self.timeline_task = Some(TimelineTask {
            watch,
            guard,
            cancel: cancel.clone(),
        });
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let mut stream = client.stream_kernel_events(connection.clone(), request);
                let result = loop {
                    if connection.has_changed().unwrap_or(true) {
                        return;
                    }
                    match stream.next().await {
                        Some(Ok(item)) => {
                            if connection.has_changed().unwrap_or(true) {
                                return;
                            }
                            if inbox.send(Msg::TimelineItem { watch, item }).await.is_err() {
                                return;
                            }
                        }
                        Some(Err(error)) => {
                            break Some(safe_failure(
                                Failure::Call(error),
                                capability::EVENTS_KERNEL,
                            ));
                        }
                        None => break None,
                    }
                };
                if connection.has_changed().unwrap_or(true) {
                    return;
                }
                // Explicit refusals and cursor resets are actionable now.
                // Only retryable stream loss backs off; never delay revocation.
                if result.as_ref().is_none_or(|failure| {
                    failure.code().is_none()
                        && !matches!(failure, Failure::Call(CallError::Unsupported(_)))
                }) {
                    tokio::time::sleep(delay).await;
                }
                let _ = inbox.send(Msg::TimelineEnded { watch, result }).await;
            }));
    }

    pub(super) fn on_timeline_item(&mut self, watch: u64, item: KernelTimelineItem) {
        let Some(task) = &self.timeline_task else {
            return;
        };
        if task.watch != watch
            || self.current_connection().is_none()
            || TimelineGuard::capture(&self.store, &task.guard.instance)
                .as_ref()
                .ok()
                != Some(&task.guard)
        {
            return;
        }
        let Some(timeline) = &mut self.store.kernel_timeline else {
            return;
        };
        match timeline.accept(&task.guard, item) {
            Ok(changed) => self.dirty |= changed,
            Err(error) => {
                timeline.error = Some(error);
                self.timeline_blocked = Some(task.guard.clone());
                self.stop_timeline_task();
                self.dirty = true;
            }
        }
    }

    pub(super) fn on_timeline_ended(&mut self, watch: u64, result: Option<Failure>) {
        let Some(task) = &self.timeline_task else {
            return;
        };
        if task.watch != watch
            || self.current_connection().is_none()
            || TimelineGuard::capture(&self.store, &task.guard.instance)
                .as_ref()
                .ok()
                != Some(&task.guard)
        {
            return;
        }
        let guard = task.guard.clone();
        self.stop_timeline_task();
        let Some(timeline) = &mut self.store.kernel_timeline else {
            return;
        };
        match result {
            Some(error) if error.code() == Some(ErrorCode::KernelCursorResetRequired) => {
                if self.timeline_reset.as_ref() != Some(&guard) && timeline.cursor.is_some() {
                    timeline.reset_cursor();
                    self.timeline_reset = Some(guard);
                } else {
                    timeline.error = Some(TimelineFailure::Request(error));
                    self.timeline_blocked = Some(guard);
                }
            }
            Some(error)
                if matches!(
                    error.code(),
                    Some(ErrorCode::PermissionDenied | ErrorCode::FeatureRejected)
                ) || matches!(error, Failure::Call(CallError::Unsupported(_))) =>
            {
                // A refusal may be newer than the cached Welcome. No old
                // cursor or history remains authorized.
                let mut empty = KernelTimeline::new(guard.instance.clone());
                empty.error = Some(TimelineFailure::Request(error));
                self.store.kernel_timeline = Some(empty);
                self.timeline_blocked = Some(guard);
            }
            Some(error) if error.code().is_some() => {
                timeline.error = Some(TimelineFailure::Request(error));
                self.timeline_blocked = Some(guard);
            }
            Some(error) => timeline.error = Some(TimelineFailure::Request(error)),
            None => timeline.error = Some(TimelineFailure::Ended),
        }
        self.dirty = true;
    }
}
