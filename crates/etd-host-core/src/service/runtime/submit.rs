use super::*;
use etd_sysfx::RuntimeCommit;
impl DigestMessage for ApplyRuntimeRequest {
    fn digest_domain(&self) -> &'static [u8] {
        b"etd.v1/runtime/v1\0"
    }
    fn digest_bytes(&self, key: &InstallKey, _: &[u8]) -> Vec<u8> {
        let mut bytes = self.expected_epoch.to_be_bytes().to_vec();
        if let Some(proposed) = &self.proposed {
            bytes.extend(proposed.digest_bytes(key, b"etd.v1/request/v4\0"));
        }
        bytes
    }
}
impl ContractService {
    pub(in crate::service) async fn submit_runtime(
        &self,
        mut request: Request<ApplyRuntimeRequest>,
    ) -> Result<ApplyResponse, Status> {
        self.guard(&request, "ApplyRuntime")?;
        self.runtime_cap(capability::RUNTIME_APPLY)?;
        self.runtime_cap(capability::RUNTIME_STATUS)?;
        let proposed = request
            .get_mut()
            .proposed
            .as_mut()
            .ok_or_else(|| invalid("Missing proposed change"))?;
        if proposed.desired != Desired::Unspecified as i32 {
            return Err(invalid("Runtime changes cannot change desired state"));
        }
        normalize_config_marker(&mut proposed.understood_config_capabilities)?;
        let service = self.clone();
        tokio::spawn(async move {
            let _lock = service.inner.mutations.lock().await;
            let (peer, _) = service.guard(&request, "ApplyRuntime")?;
            let caller = canonical_caller(&peer)?;
            let body = request.get_ref();
            let proposed = body
                .proposed
                .as_ref()
                .ok_or_else(|| invalid("Missing proposed change"))?;
            let header = proposed
                .header
                .as_ref()
                .filter(|h| !h.request_id.is_empty() && h.request_id.len() <= 256)
                .ok_or_else(|| invalid("Invalid mutation header"))?;
            let expected = header.expected_revision;
            let record = RequestRecord {
                request_id: RequestId(header.request_id.clone()),
                digest: request_digest(
                    "ApplyRuntime",
                    &caller,
                    expected,
                    body,
                    &service.inner.install_key,
                ),
                caller,
            };
            match service
                .inner
                .ledger
                .request_status(&record)
                .await
                .map_err(ledger_error)?
            {
                RequestStatus::Done(receipt) => {
                    return Ok(ApplyResponse {
                        receipt: Some(receipt),
                    });
                }
                RequestStatus::New => {}
                RequestStatus::Reused => {
                    return Err(rejection(ErrorCode::RequestIdReused, "Request id reused"));
                }
                _ => return Err(host_closed()),
            }
            let id = instance_id(&proposed.instance_id)?;
            let preview = service
                .prepare_runtime(
                    &id,
                    proposed
                        .spec
                        .as_ref()
                        .ok_or_else(|| invalid("Missing network specification"))?,
                    &proposed.understood_config_capabilities,
                    expected,
                    Some(body.expected_epoch),
                )
                .await?;
            let (target, edit) = preview
                .difference
                .action
                .filter(|_| {
                    matches!(
                        preview.difference.mode,
                        ChangeMode::NoChange | ChangeMode::Live
                    )
                })
                .ok_or_else(|| {
                    rejection(
                        ErrorCode::FeatureRejected,
                        "Change cannot be applied online",
                    )
                })?;
            service.guard(&request, "ApplyRuntime")?;
            service.diagnostic_epoch(&id, Some(preview.epoch))?;
            let epoch = Epoch(preview.epoch);
            let receipt = service
                .inner
                .ledger
                .commit_runtime(
                    expected,
                    record,
                    RuntimeCommit {
                        instance: id.clone(),
                        epoch,
                        spec: preview.spec,
                        target,
                    },
                )
                .await
                .map_err(runtime_error)?;
            let receipt = match receipt {
                etd_sysfx::RuntimeReceipt::Committed(receipt) => receipt,
                etd_sysfx::RuntimeReceipt::Replay(receipt) => {
                    return Ok(ApplyResponse {
                        receipt: Some(receipt),
                    });
                }
            };
            let _ = service
                .inner
                .handle
                .send(Command::Committed {
                    receipt: receipt.clone(),
                })
                .await;
            if let Some(edit) = edit {
                let worker = service.clone();
                let ticket = receipt.ticket.clone();
                tokio::spawn(async move {
                    let verified = worker
                        .ask(|reply| Command::RealizeRuntime {
                            instance: id,
                            epoch,
                            ticket: ticket.clone(),
                            edit,
                            reply,
                        })
                        .await
                        .is_ok();
                    let mut closing = worker.inner.closing.subscribe();
                    while let Err(RuntimeError::Ledger(LedgerError::Unavailable(_))) = worker
                        .inner
                        .ledger
                        .settle_runtime(&ticket, epoch, verified)
                        .await
                    {
                        tokio::select! {
                            _ = closing.wait_for(|closed| *closed) => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                        }
                    }
                });
            }
            Ok(ApplyResponse {
                receipt: Some(receipt),
            })
        })
        .await
        .map_err(|_| host_closed())?
    }
}
