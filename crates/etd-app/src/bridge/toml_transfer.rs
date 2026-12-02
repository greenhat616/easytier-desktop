//! Bounded transient TOML input, typed previews and one-shot commit.
use super::{Actor, Intent, Msg, limited, spawn_cancellable};
use crate::{
    Failure,
    pro::toml_transfer::{
        ExportPreview, ExportState, ImportPreview, ImportState, TOML_MAX_BYTES, TomlFailure,
        TomlGuard, TomlInput, TomlOperation, TomlUnavailable, safe_failure,
    },
};
use etd_contract::{
    InstanceId, RequestId, capability,
    v1::{ExportTomlRequest, ExportTomlResponse, ImportTomlRequest, ImportTomlResponse},
};
use tokio_util::sync::CancellationToken;

pub(super) struct TransferTask {
    id: u64,
    guard: TomlGuard,
    cancel: CancellationToken,
}

impl Actor {
    pub(super) fn cancel_toml_import(&mut self) {
        if let Some(task) = self.toml_import_task.take() {
            task.cancel.cancel();
        }
        let state = self.store.toml_import.take();
        let tag = self.store.toml_import_tag.take();
        self.dirty |= state.is_some() || tag.is_some();
    }

    pub(super) fn cancel_toml_export(&mut self) {
        if let Some(task) = self.toml_export_task.take() {
            task.cancel.cancel();
        }
        let state = self.store.toml_export.take();
        let tag = self.store.toml_export_tag.take();
        self.dirty |= state.is_some() || tag.is_some();
    }

    pub(super) fn stop_toml_reads(&mut self) {
        if let Some(task) = self.toml_import_task.take() {
            task.cancel.cancel();
        }
        // A submitted request follows the ordinary metadata receipt history,
        // not the read preview; preserve only that handle across reconnect.
        if !matches!(self.store.toml_import, Some(ImportState::Submitted { .. })) {
            self.cancel_toml_import();
        }
        self.cancel_toml_export();
    }

    pub(super) fn preview_toml_import(
        &mut self,
        instance: InstanceId,
        text: TomlInput,
        tag: Option<RequestId>,
    ) {
        self.cancel_toml_import();
        self.store.toml_import_tag = tag;
        if text.as_str().len() > TOML_MAX_BYTES {
            self.store.toml_import = Some(ImportState::Failed(TomlFailure::TooLarge));
            self.dirty = true;
            return;
        }
        let guard = match TomlGuard::capture(&self.store, &instance, TomlOperation::Import) {
            Ok(guard) => guard,
            Err(reason) => {
                self.store.toml_import = Some(ImportState::Unavailable(reason));
                self.dirty = true;
                return;
            }
        };
        let (Some(connection), Some(session)) = (self.current_connection(), &self.session) else {
            self.store.toml_import = Some(ImportState::Unavailable(TomlUnavailable::HostNotReady));
            self.dirty = true;
            return;
        };
        let client = session.client.clone();
        let cancel = session.cancel.child_token();
        let id = self.fresh_id();
        let request = ImportTomlRequest {
            instance_id: instance.0.clone(),
            expected_revision: guard.revision,
            toml: text.as_str().to_owned(),
        };
        self.store.toml_import = Some(ImportState::Loading { id, instance });
        self.toml_import_task = Some(TransferTask {
            id,
            guard,
            cancel: cancel.clone(),
        });
        let inbox = self.inbox.clone();
        let timeout = self.config.call_timeout;
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = limited(timeout, client.import_toml(connection, request))
                    .await
                    .map_err(|error| safe_failure(error, capability::TOML_IMPORT));
                let _ = inbox.send(Msg::TomlImported { id, result }).await;
            }));
        self.dirty = true;
    }

    pub(super) fn on_toml_imported(
        &mut self,
        id: u64,
        result: Result<ImportTomlResponse, Failure>,
    ) {
        let Some(task) = &self.toml_import_task else {
            return;
        };
        if task.id != id {
            return;
        }
        if self.current_connection().is_none()
            || !task.guard.current(&self.store, TomlOperation::Import)
        {
            self.cancel_toml_import();
            return;
        }
        self.store.toml_import = Some(
            match result
                .map_err(TomlFailure::from_request)
                .and_then(|response| ImportPreview::from_response(id, &task.guard, response))
            {
                Ok(preview) => ImportState::Ready(Box::new(preview)),
                Err(error) => ImportState::Failed(error),
            },
        );
        self.dirty = true;
    }

    pub(super) fn confirm_toml_import(&mut self, id: u64) {
        let Some(ImportState::Ready(preview)) = &self.store.toml_import else {
            return;
        };
        let Some(task) = &self.toml_import_task else {
            return;
        };
        if preview.id != id || task.id != id {
            return;
        }
        if self.current_connection().is_none() || !preview.permits(&task.guard, &self.store) {
            let reason = preview
                .commit_availability(&self.store)
                .err()
                .unwrap_or(TomlUnavailable::HostNotReady);
            let tag = self.store.toml_import_tag.take();
            self.cancel_toml_import();
            self.store.toml_import_tag = tag;
            self.store.toml_import = Some(ImportState::Unavailable(reason));
            self.dirty = true;
            return;
        }
        let preview = preview.clone();
        let instance = preview.instance.clone();
        let task = self.toml_import_task.take().expect("confirmed preview");
        task.cancel.cancel();
        let request_id = self.enqueue(Intent::CommitTomlImport {
            preview,
            guard: task.guard,
        });
        self.store.toml_import = Some(ImportState::Submitted {
            instance,
            request_id,
        });
        self.dirty = true;
    }

    pub(super) fn export_toml(&mut self, instance: InstanceId, tag: Option<RequestId>) {
        self.cancel_toml_export();
        self.store.toml_export_tag = tag;
        let guard = match TomlGuard::capture(&self.store, &instance, TomlOperation::Export) {
            Ok(guard) => guard,
            Err(reason) => {
                self.store.toml_export = Some(ExportState::Unavailable(reason));
                self.dirty = true;
                return;
            }
        };
        let (Some(connection), Some(session)) = (self.current_connection(), &self.session) else {
            self.store.toml_export = Some(ExportState::Unavailable(TomlUnavailable::HostNotReady));
            self.dirty = true;
            return;
        };
        let client = session.client.clone();
        let cancel = session.cancel.child_token();
        let id = self.fresh_id();
        let request = ExportTomlRequest {
            instance_id: instance.0.clone(),
            expected_revision: guard.revision,
        };
        self.store.toml_export = Some(ExportState::Loading { id, instance });
        self.toml_export_task = Some(TransferTask {
            id,
            guard,
            cancel: cancel.clone(),
        });
        let inbox = self.inbox.clone();
        let timeout = self.config.call_timeout;
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = limited(timeout, client.export_toml(connection, request))
                    .await
                    .map_err(|error| safe_failure(error, capability::TOML_EXPORT));
                let _ = inbox.send(Msg::TomlExported { id, result }).await;
            }));
        self.dirty = true;
    }

    pub(super) fn on_toml_exported(
        &mut self,
        id: u64,
        result: Result<ExportTomlResponse, Failure>,
    ) {
        let Some(task) = &self.toml_export_task else {
            return;
        };
        if task.id != id {
            return;
        }
        if self.current_connection().is_none()
            || !task.guard.current(&self.store, TomlOperation::Export)
        {
            self.cancel_toml_export();
            return;
        }
        self.store.toml_export = Some(
            match result
                .map_err(TomlFailure::from_request)
                .and_then(|response| ExportPreview::from_response(id, &task.guard, response))
            {
                Ok(preview) => ExportState::Ready(preview),
                Err(error) => ExportState::Failed(error),
            },
        );
        self.dirty = true;
    }

    pub(super) fn refresh_toml(&mut self) {
        if self.toml_import_task.as_ref().is_some_and(|task| {
            self.exiting
                || self.current_connection().is_none()
                || !task.guard.current(&self.store, TomlOperation::Import)
        }) {
            self.cancel_toml_import();
        }
        if self.toml_export_task.as_ref().is_some_and(|task| {
            self.exiting
                || self.current_connection().is_none()
                || !task.guard.current(&self.store, TomlOperation::Export)
        }) {
            self.cancel_toml_export();
        }
    }
}
