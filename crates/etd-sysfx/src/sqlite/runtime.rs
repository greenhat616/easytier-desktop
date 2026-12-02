//! Metadata for runtime changes survives the process and the desired instance.
//! Pending work from a prior host is never dispatched for a second time.
use super::state::LedgerState;
use crate::*;
use etd_contract::{
    Desired, DesiredInstance, ErrorCode, InstanceId, Revision,
    v1::{ChangeStatusResponse, Realization},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Outcome {
    Pending,
    Verified,
    NeedsReconcile,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    instance: String,
    caller: String,
    revision: Revision,
    epoch: Epoch,
    target: RuntimeTarget,
    outcome: Outcome,
    #[serde(default)]
    equivalent_revision: Option<Revision>,
}

impl Entry {
    pub(super) fn valid(&self, ticket: &str, current: Revision) -> bool {
        self.revision != 0
            && self.revision <= current
            && self
                .equivalent_revision
                .is_none_or(|r| r >= self.revision && r <= current)
            && self.epoch.0 != 0
            && !self.instance.is_empty()
            && !self.caller.is_empty()
            && ticket == format!("ticket-{:020}", self.revision)
    }
}

fn same_effective_config(a: &etd_contract::NetworkSpec, b: &etd_contract::NetworkSpec) -> bool {
    let mut a = a.clone();
    a.display_name.clone_from(&b.display_name);
    a.console_log_level = b.console_log_level;
    a == *b
}

impl LedgerState {
    fn latest_kernel_ticket(&self, id: &InstanceId, epoch: Epoch) -> Option<&String> {
        self.runtime
            .iter()
            .rev()
            .find(|(_, e)| {
                e.instance == id.as_str()
                    && e.epoch == epoch
                    && !matches!(
                        e.target,
                        RuntimeTarget::NoChange | RuntimeTarget::DisplayName
                    )
            })
            .map(|(key, _)| key)
    }

    pub(super) fn carry_runtime_baseline(
        &mut self,
        id: &InstanceId,
        proposed: &etd_contract::NetworkSpec,
    ) {
        let Some(epoch) = self.high_water.get(id) else {
            return;
        };
        let Some(key) = self.latest_kernel_ticket(id, *epoch).cloned() else {
            return;
        };
        let Some(saved) = self.instances.get(id).and_then(|(d, _)| d.spec.as_ref()) else {
            return;
        };
        let entry = self.runtime.get_mut(&key).expect("ticket exists");
        if entry.outcome != Outcome::NeedsReconcile
            && self.spec_revisions.get(id)
                == Some(&entry.equivalent_revision.unwrap_or(entry.revision))
            && same_effective_config(saved, proposed)
        {
            entry.equivalent_revision = Some(self.revision);
        }
    }

    pub fn runtime_epoch_for_spec(&self, id: &InstanceId, revision: Revision) -> Option<Epoch> {
        self.runtime
            .get(&format!("ticket-{revision:020}"))
            .filter(|entry| {
                entry.instance == id.as_str() && entry.outcome != Outcome::NeedsReconcile
            })
            .map(|entry| entry.epoch)
            .or_else(|| {
                let epoch = *self.high_water.get(id)?;
                let key = self.latest_kernel_ticket(id, epoch)?;
                let entry = &self.runtime[key];
                (entry.outcome != Outcome::NeedsReconcile
                    && entry.equivalent_revision == Some(revision))
                .then_some(epoch)
            })
    }

    pub(super) fn forward_claims(&self) -> Vec<ClaimHold> {
        use super::forward_claims::{binds, resource};
        use std::collections::BTreeSet;
        let mut claims = Vec::new();
        for (instance, (desired, _)) in &self.instances {
            if desired.desired() == Desired::Running
                && let Some(spec) = &desired.spec
            {
                claims.extend(binds(spec).map(|bind| ClaimHold {
                    instance: instance.clone(),
                    source: ClaimSource::Desired,
                    resource: resource(bind),
                }));
            }
        }
        for ((instance, epoch), generation) in &self.generations {
            if !self.open_generation(instance, *epoch) {
                continue;
            }
            let mut held: BTreeSet<_> = binds(&generation.inputs.spec).collect();
            // Fixed-width revision keys apply edits in commit order. An
            // uncertain removal still owns its listener until reclamation.
            for entry in self
                .runtime
                .values()
                .filter(|e| e.instance == instance.as_str() && e.epoch == *epoch)
            {
                if let RuntimeTarget::PortForward { bind, present } = entry.target {
                    let bind = super::forward_claims::canonical_bind(bind);
                    if present || entry.outcome != Outcome::Verified {
                        held.insert(bind);
                    } else {
                        held.remove(&bind);
                    }
                }
            }
            claims.extend(held.into_iter().map(|bind| ClaimHold {
                instance: instance.clone(),
                source: ClaimSource::Generation(*epoch),
                resource: resource(bind),
            }));
        }
        claims
    }

    pub(super) fn check_forwards(
        &self,
        id: &InstanceId,
        spec: &etd_contract::NetworkSpec,
    ) -> Result<(), LedgerError> {
        if spec.port_forwards.is_empty() {
            return Ok(());
        }
        if let Some(hold) = super::forward_claims::conflict(id, spec, &self.forward_claims()) {
            return Err(LedgerError::ExclusiveTaken {
                holder: hold.instance.clone(),
                resource: hold.resource.clone(),
            });
        }
        Ok(())
    }

    fn applied_process(&self, id: &InstanceId, epoch: Epoch) -> bool {
        self.high_water.get(id) == Some(&epoch)
            && self.effects.values().any(|effect| {
                effect.scope.generation() == Some((id, epoch))
                    && effect.kind == EffectKind::Process
                    && effect.state == EffectState::Applied
                    && matches!(
                        effect
                            .observation
                            .as_ref()
                            .and_then(|o| o.credential.as_ref()),
                        Some(Credential::Process { .. })
                    )
            })
    }

    pub fn commit_runtime(
        &mut self,
        expected: Revision,
        request: RequestRecord,
        change: RuntimeCommit,
        boot: &BootId,
    ) -> Result<RuntimeReceipt, RuntimeError> {
        match self.request_status(&request) {
            RequestStatus::Done(receipt) => return Ok(RuntimeReceipt::Replay(receipt)),
            RequestStatus::Reused => {
                return Err(LedgerError::RequestReused(request.request_id).into());
            }
            RequestStatus::New => {}
        }
        if self.revision != expected {
            return Err(LedgerError::Conflict {
                current: self.revision,
            }
            .into());
        }
        if let RuntimeTarget::PortForward { bind, .. } = change.target
            && !super::forward_claims::supports_runtime_bind(bind)
        {
            return Err(RuntimeError::Unsupported);
        }
        let id = &change.instance;
        let (old, claims) = self
            .instances
            .get(id)
            .ok_or_else(|| LedgerError::UnknownInstance(id.clone()))?;
        if self.has_pending_purge()
            || self.removal_pending.contains(id)
            || old.desired() != Desired::Running
            || !self.applied_process(id, change.epoch)
        {
            return Err(RuntimeError::Busy);
        }
        if self.runtime.values().any(|entry| {
            entry.instance == id.as_str()
                && entry.epoch == change.epoch
                && entry.outcome != Outcome::Verified
        }) {
            return Err(RuntimeError::Busy);
        }
        let saved = old.spec.as_ref().ok_or(RuntimeError::Busy)?;
        let launch = &self
            .generations
            .get(&(id.clone(), change.epoch))
            .ok_or(RuntimeError::Busy)?
            .inputs;
        let aligned = if let Some(key) = self.latest_kernel_ticket(id, change.epoch) {
            let entry = &self.runtime[key];
            entry.outcome == Outcome::Verified
                && self.spec_revisions.get(id)
                    == Some(&entry.equivalent_revision.unwrap_or(entry.revision))
        } else {
            same_effective_config(&launch.spec, saved)
        };
        if !aligned {
            return Err(RuntimeError::Busy);
        }
        if change.target == RuntimeTarget::DisplayName {
            let mut display_only = saved.clone();
            display_only
                .display_name
                .clone_from(&change.spec.display_name);
            if display_only != change.spec {
                return Err(RuntimeError::Busy);
            }
        }
        self.check_forwards(id, &change.spec)?;
        let immediate = matches!(
            change.target,
            RuntimeTarget::DisplayName | RuntimeTarget::NoChange
        );
        let entry = Entry {
            instance: id.to_string(),
            caller: request.caller.clone(),
            epoch: change.epoch,
            revision: expected
                .checked_add(1)
                .ok_or(LedgerError::CounterExhausted("revision"))?,
            target: change.target,
            equivalent_revision: None,
            outcome: if immediate {
                Outcome::Verified
            } else {
                Outcome::Pending
            },
        };
        let changes = match entry.target {
            RuntimeTarget::NoChange if old.spec.as_ref() == Some(&change.spec) => Vec::new(),
            RuntimeTarget::NoChange => return Err(RuntimeError::Busy),
            _ => vec![Change::PutInstance {
                instance: Box::new(DesiredInstance {
                    instance_id: id.to_string(),
                    desired: Desired::Running as i32,
                    spec: Some(change.spec),
                }),
                claims: claims.clone(),
            }],
        };
        let receipt = self.commit(
            expected,
            ChangeSet {
                request,
                changes,
                generations: vec![],
            },
            boot,
            jiff::Timestamp::now(),
        )?;
        self.runtime.insert(receipt.ticket.clone(), entry);
        Ok(RuntimeReceipt::Committed(receipt))
    }

    pub fn settle_runtime(
        &mut self,
        ticket: &str,
        epoch: Epoch,
        verified: bool,
    ) -> Result<(), RuntimeError> {
        let entry = self
            .runtime
            .get(ticket)
            .ok_or_else(|| LedgerError::UnknownTicket(ticket.to_owned()))?;
        let id = InstanceId(entry.instance.clone());
        if entry.epoch != epoch || entry.outcome != Outcome::Pending {
            return Err(RuntimeError::Busy);
        }
        let same_target = self.applied_process(&id, epoch)
            && self
                .instances
                .get(&id)
                .is_some_and(|(d, _)| d.desired() == Desired::Running)
            && self.spec_revisions.get(&id) == Some(&entry.revision);
        let outcome = if verified && same_target {
            Outcome::Verified
        } else {
            Outcome::NeedsReconcile
        };
        self.runtime
            .get_mut(ticket)
            .expect("ticket was found")
            .outcome = outcome;
        Ok(())
    }

    pub(super) fn interrupt_runtime(&mut self) -> bool {
        let mut changed = false;
        for entry in self.runtime.values_mut() {
            if entry.outcome == Outcome::Pending {
                entry.outcome = Outcome::NeedsReconcile;
                changed = true;
            }
        }
        changed
    }

    pub fn runtime_status(
        &self,
        ticket: &str,
        caller: Option<&str>,
    ) -> Option<ChangeStatusResponse> {
        let entry = self.runtime.get(ticket)?;
        if caller.is_some_and(|caller| caller != entry.caller) {
            return None;
        }
        let id = InstanceId(entry.instance.clone());
        let state = match entry.outcome {
            Outcome::Verified => Realization::Verified,
            _ if !self.open_generation(&id, entry.epoch) => Realization::Superseded,
            Outcome::Pending if self.applied_process(&id, entry.epoch) => Realization::Pending,
            _ => Realization::NeedsReconcile,
        };
        Some(ChangeStatusResponse {
            state: state as i32,
            instance_id: entry.instance.clone(),
            epoch: entry.epoch.0,
            revision: entry.revision,
            error: if matches!(state, Realization::NeedsReconcile | Realization::Superseded) {
                ErrorCode::InstanceBusy as i32
            } else {
                0
            },
        })
    }
}
