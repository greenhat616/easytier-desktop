//! Metadata for runtime changes survives the process and the desired instance.
//! Pending work from a prior host is never dispatched for a second time.
use super::state::LedgerState;
use crate::*;
use etd_contract::{
    Desired, DesiredInstance, ErrorCode, InstanceId, Receipt, Revision,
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
}

impl Entry {
    pub(super) fn valid(&self, ticket: &str, current: Revision) -> bool {
        self.revision != 0
            && self.revision <= current
            && self.epoch.0 != 0
            && !self.instance.is_empty()
            && !self.caller.is_empty()
            && ticket == format!("ticket-{:020}", self.revision)
    }
}

impl LedgerState {
    pub fn runtime_epoch_for_spec(&self, id: &InstanceId, revision: Revision) -> Option<Epoch> {
        self.runtime
            .get(&format!("ticket-{revision:020}"))
            .filter(|entry| entry.instance == id.as_str())
            .map(|entry| entry.epoch)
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
        for entry in self.runtime.values() {
            let owner = InstanceId(entry.instance.clone());
            if !self.open_generation(&owner, entry.epoch) {
                continue;
            }
            if owner == *id && entry.outcome != Outcome::Verified {
                return Err(RuntimeError::Busy);
            }
            if owner != *id
                && let (
                    RuntimeTarget::PortForward { bind, .. },
                    RuntimeTarget::PortForward { bind: held, .. },
                ) = (&change.target, &entry.target)
                && bind == held
            {
                return Err(RuntimeError::Busy);
            }
        }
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
