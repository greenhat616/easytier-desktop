use super::*;
use etd_contract::{NetworkSpec, v1::Realization};
use etd_core_api::RuntimeEdit;
use std::net::SocketAddr;

pub(super) fn same_running_spec(a: &NetworkSpec, b: &NetworkSpec) -> bool {
    if a.console_log_level == b.console_log_level {
        return plan::same_kernel_spec(a, b);
    }
    let mut saved = a.clone();
    saved.console_log_level = b.console_log_level;
    plan::same_kernel_spec(&saved, b)
}

impl Supervisor {
    /// Readback and durable settlement may be separated by an ordinary save.
    /// Only the settlement decides whether this generation can keep running.
    pub(super) async fn runtime_settlement_requires_restart(&mut self, live: &mut Live) -> bool {
        let Some(ticket) = &live.awaiting_runtime_settlement else {
            return false;
        };
        let Ok(Some(record)) = self.ctx.deps.ledger.runtime_status(ticket, None).await else {
            return false;
        };
        if record.instance_id != self.id.as_str() || record.epoch != live.epoch.0 {
            return false;
        }
        match record.state() {
            Realization::NeedsReconcile => true,
            Realization::Verified | Realization::Superseded => {
                live.awaiting_runtime_settlement = None;
                false
            }
            _ => false,
        }
    }

    pub(super) async fn desired_requires_restart(&mut self, live: &mut Live) -> bool {
        live.recheck_desired = false;
        let Some(spec) = self.desired.as_ref().and_then(|d| d.spec.as_ref()) else {
            return false;
        };
        if same_running_spec(
            spec,
            live.applied_spec.as_ref().unwrap_or(&live.inputs.spec),
        ) {
            return false;
        }
        let ledger = self.ctx.deps.ledger.as_ref();
        match Self::ordinary_revision_requires_restart(ledger, &self.id, live.epoch, spec).await {
            Some(restart) => restart,
            None => {
                // The receipt may already be complete. Keep the obligation in
                // this live generation and retry on its next supervisor tick.
                live.recheck_desired = true;
                false
            }
        }
    }

    async fn ordinary_revision_requires_restart(
        ledger: &dyn etd_sysfx::Ledger,
        id: &InstanceId,
        epoch: Epoch,
        spec: &NetworkSpec,
    ) -> Option<bool> {
        let revision = ledger.spec_revision(id).await.ok()?;
        let (_, desired) = ledger.desired().await.ok()?;
        if !desired
            .iter()
            .any(|i| i.instance_id == id.as_str() && i.spec.as_ref() == Some(spec))
        {
            return None;
        }
        let runtime_epoch = ledger.runtime_epoch_for_spec(id, revision).await.ok()?;
        (ledger.spec_revision(id).await.ok()? == revision).then_some(runtime_epoch != Some(epoch))
    }

    pub(super) async fn realize_runtime(
        &mut self,
        epoch: Epoch,
        ticket: Option<&str>,
        edit: &RuntimeEdit,
    ) -> Result<(), ErrorDetail> {
        let failed = || {
            error(
                ErrorCode::ManagementUnavailable,
                "Runtime change awaits reconciliation",
                self.id.as_str(),
            )
        };
        let ledger = &self.ctx.deps.ledger;
        let receipt = if let Some(ticket) = ticket {
            let receipt = ledger
                .runtime_status(ticket, None)
                .await
                .map_err(|_| failed())?
                .filter(|s| {
                    s.instance_id == self.id.as_str()
                        && s.epoch == epoch.0
                        && s.state() == Realization::Pending
                })
                .ok_or_else(failed)?;
            if ledger.spec_revision(&self.id).await.map_err(|_| failed())? != receipt.revision {
                return Err(failed());
            }
            Some(receipt)
        } else {
            None
        };
        let Phase::Live(live) = &self.phase else {
            return Err(failed());
        };
        if live.epoch != epoch || !live.basic {
            return Err(failed());
        }
        let session = live.session.clone().ok_or_else(failed)?;
        let process = live.handle.identity().clone();
        let pid = live.pid;
        let management = live.inputs.management;
        let fence = match live.inputs.guard {
            ManagementGuard::Fence
                if live.fence_ok && live.fence_lost == 0 && live.fence_unverifiable == 0 =>
            {
                Some((
                    self.ctx.deps.fence.clone().ok_or_else(failed)?,
                    live.fence.clone().ok_or_else(failed)?,
                ))
            }
            ManagementGuard::Unguarded if live.inputs.privilege == etd_sysfx::Privilege::User => {
                None
            }
            _ => return Err(failed()),
        };
        let deps = &self.ctx.deps;
        let identity = || async {
            if deps.process.liveness(&process).await != etd_proc::Liveness::Same {
                return false;
            }
            if let Some((fence, spec)) = &fence {
                matches!(
                    fence_seq::recheck(deps.observer.as_ref(), fence.as_ref(), spec, pid).await,
                    fence_seq::Recheck::Verified
                )
            } else {
                deps.observer
                    .listener(management)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.pid == pid && p.address == management)
            }
        };
        let binding = if let RuntimeEdit::PortForward { rule, present } = edit {
            let bind: SocketAddr = rule.bind.parse().map_err(|_| failed())?;
            if !etd_sysfx::sqlite::forward_claims::supports_runtime_bind(bind) {
                return Err(failed());
            }
            Some((bind, *present))
        } else {
            None
        };
        let checked = async {
            if !identity().await {
                return Err(failed());
            }
            let before = session
                .observe_runtime(&self.id, edit)
                .await
                .map_err(|_| failed())?;
            if let Some((bind, present)) = binding {
                let owner = self
                    .ctx
                    .deps
                    .observer
                    .listener(bind)
                    .await
                    .map_err(|_| failed())?;
                let owned = owner
                    .as_ref()
                    .is_some_and(|p| p.address == bind && p.pid == pid);
                if owner.is_some() && !owned || before != (owned == present) {
                    return Err(failed());
                }
            }
            if receipt.is_none() {
                return if identity().await {
                    Ok(())
                } else {
                    Err(failed())
                };
            }
            if !before {
                let current = receipt.as_ref().ok_or_else(failed)?;
                let (_, desires) = ledger.desired().await.map_err(|_| failed())?;
                if !desires
                    .iter()
                    .any(|d| d.instance_id == self.id.as_str() && d.desired() == Desired::Running)
                    || ledger.spec_revision(&self.id).await.map_err(|_| failed())?
                        != current.revision
                    || !identity().await
                {
                    return Err(failed());
                }
                // A transport failure can follow partial application. Read back
                // even after an RPC error, and never issue a second patch.
                tokio::select! {
                    _ = deps.clock.sleep(Duration::from_secs(3)) => {}
                    _ = session.patch_runtime(&self.id, edit) => {}
                }
            }
            if !session
                .observe_runtime(&self.id, edit)
                .await
                .map_err(|_| failed())?
            {
                return Err(failed());
            }
            if let Some((bind, present)) = binding {
                let owner = self
                    .ctx
                    .deps
                    .observer
                    .listener(bind)
                    .await
                    .map_err(|_| failed())?;
                if !match (owner, present) {
                    (None, false) => true,
                    (Some(p), true) => p.address == bind && p.pid == pid,
                    _ => false,
                } {
                    return Err(failed());
                }
            }
            if !identity().await {
                return Err(failed());
            }
            Ok(())
        };
        tokio::select! {
            _ = deps.clock.sleep(Duration::from_secs(8)) => return Err(failed()),
            result = checked => result?,
        }
        let Some(receipt) = receipt else {
            return Ok(());
        };
        let (_, desired) = ledger.desired().await.map_err(|_| failed())?;
        let spec = desired
            .into_iter()
            .find(|d| d.instance_id == self.id.as_str())
            .and_then(|d| d.spec)
            .ok_or_else(failed)?;
        if ledger.spec_revision(&self.id).await.map_err(|_| failed())? != receipt.revision {
            return Err(failed());
        }
        if let Phase::Live(live) = &mut self.phase {
            live.applied_spec = Some(spec);
        }
        Ok(())
    }
}
