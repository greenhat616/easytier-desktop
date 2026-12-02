//! Per-installation identity allocation and device claim state. Only metadata
//! is serializable; the private key is bound separately as a SQLite BLOB.
use super::state::LedgerState;
use crate::*;
use etd_contract::{Desired, InstanceId, Revision, v1::PortalSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PortalMetadata {
    pub(super) retired_generations: BTreeSet<u64>,
    retired_devices: BTreeSet<String>,
    consumed: BTreeSet<String>,
    pub(super) requests: BTreeSet<String>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct PrivateGeneration {
    pub(super) generation: u64,
    pub(super) master: Option<Zeroizing<[u8; 32]>>,
    pub(super) metadata: PortalMetadata,
}

impl PrivateGeneration {
    fn retire(&mut self) {
        if self.master.take().is_some() {
            self.metadata.retired_generations.insert(self.generation);
        }
        self.metadata.retired_devices.clear();
        self.metadata.consumed.clear();
    }
}

impl LedgerState {
    fn allocate_portal(&mut self, id: &InstanceId) -> Result<(), LedgerError> {
        let next = self
            .portals
            .values()
            .map(|p| p.generation)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(LedgerError::CounterExhausted("portal generation"))?;
        let entry = self.portals.entry(id.clone()).or_default();
        entry.retire();
        entry.generation = next;
        entry.master = Some(Zeroizing::new(rand::random()));
        Ok(())
    }

    pub(super) fn retire_portal(&mut self, id: &InstanceId) {
        if let Some(entry) = self.portals.get_mut(id) {
            entry.retire();
        }
    }

    pub(super) fn configure_portal(
        &mut self,
        id: &InstanceId,
        next: Option<&mut PortalSpec>,
    ) -> Result<(), LedgerError> {
        if next.is_some() && self.has_pending_purge() {
            return Err(LedgerError::RemovalPending {
                instance: id.clone(),
            });
        }
        let invalid = || LedgerError::InvalidPlan {
            instance: id.clone(),
            reason: "invalid or retired portal device identity".into(),
        };
        if next.is_some() && self.portals.get(id).is_none_or(|p| p.master.is_none()) {
            self.allocate_portal(id)?;
        }
        let Some(entry) = self.portals.get_mut(id) else {
            return Ok(());
        };
        let previous = self
            .instances
            .get(id)
            .and_then(|(i, _)| i.spec.as_ref()?.vpn_portal.as_ref());
        let mut names = BTreeSet::new();
        if let Some(portal) = next {
            if portal.key_generation != 0 && portal.key_generation != entry.generation {
                return Err(invalid());
            }
            for device in &portal.devices {
                if device.name.is_empty()
                    || device.name.len() > 64
                    || !device
                        .name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                    || !names.insert(device.name.clone())
                    || entry.metadata.retired_devices.contains(&device.name)
                {
                    return Err(invalid());
                }
            }
            portal.key_generation = entry.generation;
        }
        if let Some(old) = previous {
            entry.metadata.retired_devices.extend(
                old.devices
                    .iter()
                    .filter(|d| !names.contains(&d.name))
                    .map(|d| d.name.clone()),
            );
        }
        Ok(())
    }

    pub(super) fn portal_key(&self, id: &InstanceId) -> Option<PortalServerKey> {
        let entry = self.portals.get(id)?;
        let key = entry.master.as_ref()?;
        Some(PortalServerKey::from_bytes(entry.generation, **key))
    }

    pub(super) fn commit_portal(
        &mut self,
        id: &InstanceId,
        expected: Revision,
        request: RequestRecord,
        mutation: PortalMutation,
        boot: &BootId,
    ) -> Result<PortalCommit, PortalError> {
        match self.request_status(&request) {
            RequestStatus::Done(receipt) => return Ok(PortalCommit::Replay(receipt)),
            RequestStatus::Reused => {
                return Err(LedgerError::RequestReused(request.request_id).into());
            }
            RequestStatus::New => {}
        }
        self.reject_pending_removal(id)?;
        let entry = self
            .portals
            .get(id)
            .filter(|p| p.master.is_some())
            .ok_or(PortalError::Stale)?;
        let (desired, _) = self.instances.get(id).ok_or(PortalError::Stale)?;
        let portal = desired
            .spec
            .as_ref()
            .and_then(|s| s.vpn_portal.as_ref())
            .ok_or(PortalError::Stale)?;
        if portal.key_generation != entry.generation {
            return Err(PortalError::Stale);
        }
        if let PortalMutation::Claim {
            key_generation,
            device,
            ..
        } = &mutation
            && *key_generation == entry.generation
            && entry.metadata.consumed.contains(device)
        {
            return Err(PortalError::Consumed);
        }
        if expected != self.revision {
            return Err(LedgerError::Conflict {
                current: self.revision,
            }
            .into());
        }
        let applied = |epoch, kind| {
            self.effects.values().any(|e| {
                e.scope.generation() == Some((id, epoch))
                    && e.kind == kind
                    && e.state == EffectState::Applied
            })
        };
        let current_desired = desired.desired();
        match mutation {
            PortalMutation::Claim {
                epoch,
                key_generation,
                device,
            } => {
                let run = self
                    .generations
                    .get(&(id.clone(), epoch))
                    .ok_or(PortalError::Stale)?;
                if desired.desired() != Desired::Running
                    || !portal.enabled
                    || entry.generation != key_generation
                    || self.high_water.get(id) != Some(&epoch)
                    || !self.open_generation(id, epoch)
                    || !applied(epoch, EffectKind::Process)
                    || ![
                        EffectKind::WinFenceFilter,
                        EffectKind::LinuxFenceRule,
                        EffectKind::MacFenceRule,
                    ]
                    .into_iter()
                    .any(|kind| applied(epoch, kind))
                    || run.inputs.guard != ManagementGuard::Fence
                    || run.inputs.privilege != Privilege::System
                    || run.inputs.spec_revision != self.spec_revision(id)?
                    || run.inputs.spec.vpn_portal.as_ref() != Some(portal)
                    || !portal.devices.iter().any(|d| d.name == device)
                {
                    return Err(PortalError::Stale);
                }
                self.portals
                    .get_mut(id)
                    .ok_or(PortalError::Stale)?
                    .metadata
                    .consumed
                    .insert(device);
            }
            PortalMutation::Rotate {
                expected_key_generation,
            } => {
                if desired.desired() != Desired::Stopped
                    || entry.generation != expected_key_generation
                {
                    return Err(PortalError::Stale);
                }
                self.ensure_closed(id)?;
                self.allocate_portal(id)?;
                let portal = self
                    .instances
                    .get_mut(id)
                    .and_then(|(i, _)| i.spec.as_mut()?.vpn_portal.as_mut())
                    .ok_or(PortalError::Stale)?;
                portal.devices.clear();
                portal.key_generation = self.portals[id].generation;
                self.spec_revisions.insert(
                    id.clone(),
                    expected
                        .checked_add(1)
                        .ok_or(LedgerError::CounterExhausted("revision"))?,
                );
            }
        }
        self.portals
            .get_mut(id)
            .ok_or(PortalError::Stale)?
            .metadata
            .requests
            .insert(request.request_id.0.clone());
        let changes = ChangeSet {
            request,
            changes: vec![Change::SetDesired {
                instance: id.clone(),
                desired: current_desired,
            }],
            generations: vec![],
        };
        let receipt = self.commit(expected, changes, boot, jiff::Timestamp::now())?;
        Ok(PortalCommit::Applied(receipt))
    }
}
