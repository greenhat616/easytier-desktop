//! Read-only classification and durable submission of a running change.
mod classify;
mod submit;
#[cfg(test)]
mod tests;
use self::classify::Difference;
use super::*;
use etd_sysfx::{Epoch, RuntimeError};

const ROWS: &[&str] = &[
    capability::RUNTIME_VALIDATE,
    capability::RUNTIME_APPLY,
    capability::RUNTIME_STATUS,
    capability::RUNTIME_HOSTNAME,
    capability::RUNTIME_ACL,
    capability::RUNTIME_PORT_FORWARDS,
    capability::RUNTIME_PORTAL_DEVICES,
    capability::CONFIG_CONSOLE_LOG_LEVEL,
];

pub(super) fn hide_unproved_capabilities(rows: &mut Vec<String>) {
    rows.retain(|row| !ROWS.contains(&row.as_str()));
}

fn busy() -> Status {
    rejection(
        ErrorCode::InstanceBusy,
        "Runtime instance or configuration changed",
    )
}
fn runtime_error(e: RuntimeError) -> Status {
    match e {
        RuntimeError::Ledger(e) => ledger_error(e),
        RuntimeError::Busy => busy(),
        RuntimeError::Unsupported => {
            rejection(ErrorCode::FeatureRejected, "Runtime changes unavailable")
        }
    }
}
struct Preview {
    spec: NetworkSpec,
    epoch: u64,
    difference: Difference,
}

impl ContractService {
    fn runtime_cap(&self, cap: &'static str) -> Result<(), Status> {
        if self.inner.capabilities.iter().any(|c| c == cap) {
            Ok(())
        } else {
            Err(config_rejection([cap], "Runtime capability unavailable"))
        }
    }

    async fn prepare_runtime(
        &self,
        id: &InstanceId,
        input: &NetworkSpec,
        understood: &[String],
        expected: u64,
        expected_epoch: Option<u64>,
    ) -> Result<Preview, Status> {
        if self.inner.handle.view().snapshot.phase() != HostPhase::Serving {
            return Err(host_closed());
        }
        let (revision, instances) = self.inner.ledger.desired().await.map_err(ledger_error)?;
        if expected != revision {
            return Err(ledger_error(LedgerError::Conflict { current: revision }));
        }
        let desired = instances
            .iter()
            .find(|item| item.instance_id == id.as_str())
            .ok_or_else(|| rejection(ErrorCode::UnknownInstance, "Unknown instance"))?;
        let stored = desired
            .spec
            .as_ref()
            .ok_or_else(|| invalid("Missing saved specification"))?;
        if let Some(p) = &input.vpn_portal {
            portal::check_apply_input(self.inner.mode, p)?;
        }
        if input.dns.is_some() && !input.magic_dns {
            return Err(invalid("DNS requires Magic DNS"));
        }
        if input.console_log_level.is_some_and(|v| {
            !matches!(
                KernelLogLevel::try_from(v),
                Ok(KernelLogLevel::Off
                    | KernelLogLevel::Error
                    | KernelLogLevel::Warn
                    | KernelLogLevel::Info
                    | KernelLogLevel::Debug
                    | KernelLogLevel::Trace)
            )
        }) {
            return Err(invalid("Invalid console log level"));
        }
        let mut required: BTreeSet<_> = etd_contract::configured_capabilities(input)
            .into_iter()
            .collect();
        required.extend(etd_contract::configured_capabilities(stored));
        require_understood(&required, understood)?;
        let mut spec = crate::lifecycle::plan::merge_secret(input.clone(), Some(stored))
            .map_err(|_| invalid("Invalid configuration"))?;
        if let (Some(row), Some(old)) = (&mut spec.vpn_portal, &stored.vpn_portal) {
            row.key_generation = old.key_generation;
        }
        let active: BTreeSet<_> = etd_contract::configured_capabilities(&spec)
            .into_iter()
            .collect();
        require_understood(&active, understood)?;
        let status = self
            .inner
            .handle
            .view()
            .snapshot
            .instances
            .iter()
            .filter_map(|i| i.status.as_ref())
            .find(|s| s.instance_id == id.as_str())
            .cloned();
        let running = desired.desired() == Desired::Running;
        let epoch = status.as_ref().map_or(0, |s| s.epoch);
        if running
            && status.as_ref().is_none_or(|s| {
                s.state() != InstanceState::ReadyFull
                    || s.management() != ManagementAccess::Available
            })
            || expected_epoch.is_some_and(|e| !running || e == 0 || epoch != e)
        {
            return Err(busy());
        }
        if !running
            && status
                .as_ref()
                .is_some_and(|s| s.state() != InstanceState::Stopped)
        {
            return Err(busy());
        }
        let profile = if running {
            let (core, entry) = self
                .ask(|reply| Command::RunningRuntimeProfile {
                    instance: id.clone(),
                    epoch: Epoch(epoch),
                    reply,
                })
                .await?;
            if status
                .as_ref()
                .is_none_or(|s| s.core_version != core.descriptor.version)
            {
                return Err(busy());
            }
            Some((core, entry))
        } else if let Some(profiles) = &self.inner.portable_profiles {
            let selected = self
                .inner
                .ledger
                .settings()
                .await
                .map_err(ledger_error)?
                .selected_core;
            // Missing or changed verification leaves the conservative restart classification.
            profiles.verified(selected).await.ok()
        } else {
            None
        };
        // Field evidence alone cannot authorize a write to the read-only epoch config.
        let supported = |row: &str| {
            let Some((core, entry)) = &profile else {
                return false;
            };
            let crate::core_store::CoreUsage::Profiled(adapter) = &core.usage else {
                return false;
            };
            running
                && self
                    .inner
                    .memory_only_patch_profiles
                    .contains(&adapter.id.as_str())
                && self.inner.capabilities.iter().any(|c| c == row)
                && entry.operation_capabilities.iter().any(|c| c == row)
        };
        let mut difference = classify::compare(stored, &spec, running, supported);
        if let Some((core, entry)) = profile {
            let missing: Vec<_> = active
                .iter()
                .copied()
                .filter(|row| !entry.config_capabilities.iter().any(|c| c == row))
                .collect();
            if !missing.is_empty() {
                return Err(config_rejection(
                    missing,
                    "Unsupported kernel configuration",
                ));
            }
            let probe = difference
                .action
                .as_ref()
                .and_then(|(_, edit)| edit.clone());
            let result = self
                .ask(|reply| Command::PreviewRuntime {
                    probe,
                    instance: id.clone(),
                    epoch: running.then_some(Epoch(epoch)),
                    core: Box::new(core),
                    spec: Box::new(spec.clone()),
                    reply,
                })
                .await;
            if let Err(status) = result {
                let ambiguity = ErrorDetail::decode(status.details()).ok().is_some_and(|d| {
                    matches!(
                        d.code(),
                        ErrorCode::ManagementUnavailable | ErrorCode::SingleWriterTaken
                    )
                });
                if !ambiguity {
                    return Err(status);
                }
                difference.mode = ChangeMode::Restart;
                difference.action = None;
            }
        } else if running {
            return Err(rejection(
                ErrorCode::CoreUnavailable,
                "Running core profile unavailable",
            ));
        } else {
            difference.mode = ChangeMode::Restart;
            difference.action = None;
        }
        if self.inner.ledger.desired().await.map_err(ledger_error)?.0 != revision {
            return Err(busy());
        }
        if running {
            self.diagnostic_epoch(id, Some(epoch))?;
        }
        Ok(Preview {
            spec,
            epoch,
            difference,
        })
    }

    pub(super) async fn preview_change(
        &self,
        request: &Request<ValidateApplyRequest>,
    ) -> Result<ValidateApplyResponse, Status> {
        self.guard(request, "ValidateApply")?;
        self.runtime_cap(capability::RUNTIME_VALIDATE)?;
        let body = request.get_ref();
        let mut markers = body.understood_config_capabilities.clone();
        normalize_config_marker(&mut markers)?;
        let id = instance_id(&body.instance_id)?;
        let preview = self
            .prepare_runtime(
                &id,
                body.spec
                    .as_ref()
                    .ok_or_else(|| invalid("Missing network specification"))?,
                &markers,
                body.expected_revision,
                None,
            )
            .await?;
        self.guard(request, "ValidateApply")?;
        Ok(ValidateApplyResponse {
            revision: body.expected_revision,
            epoch: preview.epoch,
            mode: preview.difference.mode as i32,
            changed_paths: preview.difference.paths,
        })
    }
    pub(super) async fn read_runtime_status(
        &self,
        request: &Request<ChangeStatusRequest>,
    ) -> Result<ChangeStatusResponse, Status> {
        let (peer, role) = self.guard(request, "ChangeStatus")?;
        self.runtime_cap(capability::RUNTIME_STATUS)?;
        let caller = canonical_caller(&peer)?;
        let read = self
            .inner
            .ledger
            .runtime_status(
                &request.get_ref().ticket,
                (role != Role::Admin).then_some(caller.as_str()),
            )
            .await
            .map_err(runtime_error)?;
        if self.guard(request, "ChangeStatus")?.1 != role {
            return Err(rejection(
                ErrorCode::PermissionDenied,
                "Authorization changed",
            ));
        }
        read.ok_or_else(|| rejection(ErrorCode::UnknownChangeTicket, "Unknown change ticket"))
    }
}
