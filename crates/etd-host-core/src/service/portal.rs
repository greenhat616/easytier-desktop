//! The WireGuard portal rows have a Linux native proof on the system service
//! host only (topic#118, run 46987578148). The configuration row comes from the
//! verified profile; claim and key rotation are offered on the service host
//! only. Device inventory and runtime device edits stay hidden until proven.
use super::{config_rejection, invalid};
use etd_contract::{HostMode, capability, v1::PortalSpec};
use tonic::Status;

/// The feature a claim names when its device is not in the committed
/// configuration (removed, or never added). Clients map it to a clear message.
pub(super) const PORTAL_DEVICE_UNKNOWN: &str = "portal_device=unknown";

// Host form is a prerequisite. The active generation must separately prove its Fence.
pub(super) fn require_privileged_host(
    mode: HostMode,
    capability: &'static str,
) -> Result<(), Status> {
    match mode {
        HostMode::Service => Ok(()),
        HostMode::ElevatedSession | HostMode::User | HostMode::Unspecified => Err(
            config_rejection([capability], "WireGuard requires the system service host"),
        ),
    }
}

pub(super) fn check_apply_input(mode: HostMode, portal: &PortalSpec) -> Result<(), Status> {
    require_privileged_host(mode, capability::CONFIG_VPN_PORTAL)?;
    if portal.key_generation != 0 {
        return Err(invalid("vpn_portal.key_generation is output-only"));
    }
    Ok(())
}

pub(super) fn hide_unproved_capabilities(rows: &mut Vec<String>, mode: HostMode) {
    rows.retain(|row| match row.as_str() {
        capability::CONFIG_VPN_PORTAL
        | capability::PORTAL_CLAIM_CLIENT
        | capability::PORTAL_REGENERATE_KEY => mode == HostMode::Service,
        capability::QUERY_PORTAL_DEVICES | capability::RUNTIME_PORTAL_DEVICES => false,
        _ => true,
    });
}

use super::{
    ContractService, DigestMessage, canonical_caller, host_closed, instance_id, ledger_error,
    rejection, request_digest,
};
use crate::api::Command;
use etd_contract::{
    ErrorCode, HostPhase, RequestId,
    v1::{
        ApplyResponse, ClaimPortalClientRequest, ClaimPortalClientResponse, MutationHeader,
        RegeneratePortalServerKeyRequest,
    },
};
use etd_sysfx::{
    Epoch, LedgerError, PortalCommit, PortalError, PortalMutation, RequestRecord, RequestStatus,
};
use tonic::Request;

fn mutation_error(error: PortalError) -> Status {
    match error {
        PortalError::Consumed => rejection(
            ErrorCode::PortalConfigConsumed,
            "Device configuration already consumed",
        ),
        PortalError::Stale => rejection(
            ErrorCode::InstanceBusy,
            "Portal device or generation changed",
        ),
        PortalError::Unsupported => rejection(ErrorCode::FeatureRejected, "Portal unavailable"),
        PortalError::Ledger(e) => ledger_error(e),
    }
}

impl ContractService {
    fn portal_record<T: DigestMessage>(
        &self,
        request: &Request<T>,
        header: Option<&MutationHeader>,
        method: &str,
        capability: &'static str,
    ) -> Result<(u64, RequestRecord), Status> {
        let (peer, _) = self.guard(request, method)?;
        require_privileged_host(self.inner.mode, capability)?;
        if !self.inner.capabilities.iter().any(|c| c == capability) {
            return Err(config_rejection([capability], "Capability unavailable"));
        }
        let header = header
            .filter(|h| !h.request_id.is_empty() && h.request_id.len() <= 256)
            .ok_or_else(|| invalid("Invalid mutation header"))?;
        let caller = canonical_caller(&peer)?;
        let digest = request_digest(
            method,
            &caller,
            header.expected_revision,
            request.get_ref(),
            &self.inner.install_key,
        );
        Ok((
            header.expected_revision,
            RequestRecord {
                request_id: RequestId(header.request_id.clone()),
                caller,
                digest,
            },
        ))
    }

    // Once submitted, finish durable work and notify the actor even if the
    // connection disappears. The private file stays with the original caller.
    async fn persist_portal(
        &self,
        instance: etd_contract::InstanceId,
        expected: u64,
        record: RequestRecord,
        mutation: PortalMutation,
    ) -> Result<PortalCommit, Status> {
        let service = self.clone();
        tokio::spawn(async move {
            let committed = service
                .inner
                .ledger
                .commit_portal(&instance, expected, record, mutation)
                .await
                .map_err(mutation_error)?;
            if let PortalCommit::Applied(receipt) = &committed {
                let _ = service
                    .inner
                    .handle
                    .send(Command::Committed {
                        receipt: receipt.clone(),
                    })
                    .await;
            }
            Ok(committed)
        })
        .await
        .map_err(|_| host_closed())?
    }

    async fn portal_replay(
        &self,
        expected: u64,
        record: &RequestRecord,
    ) -> Result<Option<etd_contract::Receipt>, Status> {
        let ledger = &self.inner.ledger;
        match ledger.request_status(record).await.map_err(ledger_error)? {
            RequestStatus::Done(receipt) => return Ok(Some(receipt)),
            RequestStatus::Reused => {
                return Err(rejection(ErrorCode::RequestIdReused, "Request id reused"));
            }
            RequestStatus::New => {}
            _ => return Err(host_closed()),
        }
        if self.inner.handle.view().snapshot.phase() != HostPhase::Serving {
            return Err(host_closed());
        }
        let (current, _) = ledger.desired().await.map_err(ledger_error)?;
        if current != expected {
            return Err(ledger_error(LedgerError::Conflict { current }));
        }
        Ok(None)
    }

    pub(super) async fn claim_device(
        &self,
        request: Request<ClaimPortalClientRequest>,
    ) -> Result<ClaimPortalClientResponse, Status> {
        self.guard(&request, "ClaimPortalClient")?;
        let _lock = self.inner.mutations.lock().await;
        let body = request.get_ref();
        let (expected, record) = self.portal_record(
            &request,
            body.header.as_ref(),
            "ClaimPortalClient",
            capability::PORTAL_CLAIM_CLIENT,
        )?;
        if let Some(receipt) = self.portal_replay(expected, &record).await? {
            return Ok(ClaimPortalClientResponse {
                receipt: Some(receipt),
                client_config_utf8: Vec::new(),
            });
        }
        let instance = instance_id(&body.instance_id)?;
        if body.expected_epoch == 0
            || body.device_name.is_empty()
            || body.device_name.len() > 64
            || !body
                .device_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(invalid("Invalid device name or epoch"));
        }
        // A device absent from the committed configuration has no file: say so,
        // before asking the running kernel (which only knows "no such client").
        let (_, desired) = self.inner.ledger.desired().await.map_err(ledger_error)?;
        if let Some(committed) = desired.iter().find(|d| d.instance_id == body.instance_id)
            && !committed
                .spec
                .as_ref()
                .and_then(|spec| spec.vpn_portal.as_ref())
                .is_some_and(|portal| portal.devices.iter().any(|d| d.name == body.device_name))
        {
            return Err(config_rejection(
                [PORTAL_DEVICE_UNKNOWN],
                "Portal device is not in the configuration",
            ));
        }
        let epoch = Epoch(body.expected_epoch);
        let device = body.device_name.clone();
        let (key_generation, file) = self
            .ask(|reply| Command::PortalClient {
                instance: instance.clone(),
                epoch,
                device: device.clone(),
                reply,
            })
            .await?;
        self.guard(&request, "ClaimPortalClient")?;
        if self.inner.handle.view().snapshot.phase() != HostPhase::Serving {
            return Err(host_closed());
        }
        let committed = self
            .persist_portal(
                instance,
                expected,
                record,
                PortalMutation::Claim {
                    epoch,
                    key_generation,
                    device,
                },
            )
            .await?;
        let (receipt, file) = match committed {
            PortalCommit::Replay(r) => (r, None),
            PortalCommit::Applied(r) => (r, Some(file)),
        };
        // Revocation after durable consumption has the same outcome as a lost
        // reply. Only receipt metadata is recoverable; a current admin can rotate.
        self.guard(&request, "ClaimPortalClient")?;
        Ok(ClaimPortalClientResponse {
            receipt: Some(receipt),
            client_config_utf8: file.map(|f| f.into_bytes()).unwrap_or_default(),
        })
    }

    pub(super) async fn rotate_portal(
        &self,
        request: Request<RegeneratePortalServerKeyRequest>,
    ) -> Result<ApplyResponse, Status> {
        self.guard(&request, "RegeneratePortalServerKey")?;
        let _lock = self.inner.mutations.lock().await;
        let body = request.get_ref();
        let (expected, record) = self.portal_record(
            &request,
            body.header.as_ref(),
            "RegeneratePortalServerKey",
            capability::PORTAL_REGENERATE_KEY,
        )?;
        if let Some(receipt) = self.portal_replay(expected, &record).await? {
            return Ok(ApplyResponse {
                receipt: Some(receipt),
            });
        }
        let instance = instance_id(&body.instance_id)?;
        if body.expected_key_generation == 0 {
            return Err(invalid("Missing portal key generation"));
        }
        let view = self.inner.handle.view();
        if view
            .snapshot
            .instances
            .iter()
            .find(|i| {
                i.desired
                    .as_ref()
                    .is_some_and(|d| d.instance_id == body.instance_id)
            })
            .and_then(|i| i.status.as_ref())
            .is_none_or(|s| s.state() != etd_contract::InstanceState::Stopped)
        {
            return Err(rejection(
                ErrorCode::InstanceBusy,
                "Portal rotation requires a stopped, reclaimed instance",
            ));
        }
        // Replays above return the existing receipt. A new rotation must still
        // be granted by the selected verified kernel, even when stopped.
        self.selected_operation_profile(capability::PORTAL_REGENERATE_KEY)
            .await?;
        let committed = self
            .persist_portal(
                instance,
                expected,
                record,
                PortalMutation::Rotate {
                    expected_key_generation: body.expected_key_generation,
                },
            )
            .await?;
        let (PortalCommit::Applied(receipt) | PortalCommit::Replay(receipt)) = committed;
        Ok(ApplyResponse {
            receipt: Some(receipt),
        })
    }
}

#[cfg(test)]
mod tests;
