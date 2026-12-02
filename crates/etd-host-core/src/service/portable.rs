//! Typed TOML operations use the selected verified profile. Timeline reads use the running epoch.
mod projection;
#[cfg(test)]
mod tests;
mod timeline;
use super::*;
use etd_core_api::{PortableProblem, PortableToml};
use etd_sysfx::{
    PortableLedgerError,
    sqlite::portable::{ImportDraft, ImportSource, apply_patch},
};

pub(super) fn hide_unproved(rows: &mut Vec<String>) {
    rows.retain(|r| {
        !matches!(
            r.as_str(),
            capability::TOML_IMPORT
                | capability::TOML_COMMIT
                | capability::TOML_EXPORT
                | capability::EVENTS_KERNEL
        )
    });
}
fn invalid_portable(p: PortableProblem) -> Status {
    let mut features = Vec::new();
    if let Some(field) = p.field
        && matches!(
            field,
            "hostname"
                | "ipv4"
                | "dhcp"
                | "ipv6"
                | "peers"
                | "listeners"
                | "proxy_cidrs"
                | "port_forwards"
                | "flags.mtu"
                | "flags.disable_relay_data"
                | "flags.prefer_peer_relay"
        )
    {
        features.push(format!("toml_field={field}"));
    }
    if let Some(row @ 1..=4096) = p.row {
        features.push(format!("toml_row={row}"));
    }
    status(ErrorDetail {
        code: ErrorCode::InvalidSpec as i32,
        features,
        ..Default::default()
    })
}
fn portable_error(e: PortableLedgerError) -> Status {
    match e {
        PortableLedgerError::Ledger(e) => ledger_error(e),
        PortableLedgerError::Busy => rejection(ErrorCode::InstanceBusy, "Instance is busy"),
        PortableLedgerError::Invalid => invalid_portable(PortableProblem::default()),
        PortableLedgerError::Reset => rejection(
            ErrorCode::KernelCursorResetRequired,
            "Kernel cursor needs reset",
        ),
        PortableLedgerError::Unsupported => {
            rejection(ErrorCode::FeatureRejected, "Capability unavailable")
        }
    }
}
impl DigestMessage for CommitTomlImportRequest {
    fn digest_bytes(&self, key: &InstallKey, domain: &[u8]) -> Vec<u8> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts the installation key");
        mac.update(domain);
        mac.update(&self.encode_to_vec());
        mac.finalize().into_bytes().to_vec()
    }
    fn digest_domain(&self) -> &'static [u8] {
        b"etd.v1/portable/commit/v1"
    }
}
impl ContractService {
    fn portable_cap(&self, cap: &str) -> Result<(), Status> {
        self.inner
            .capabilities
            .iter()
            .any(|r| r == cap)
            .then_some(())
            .ok_or_else(|| rejection(ErrorCode::FeatureRejected, "Capability unavailable"))
    }
    async fn selected_portable_profile(&self, operation: &str) -> Result<CoreEntry, Status> {
        self.portable_cap(operation)?;
        let selected = self
            .inner
            .ledger
            .settings()
            .await
            .map_err(ledger_error)?
            .selected_core;
        let unavailable = || {
            rejection(
                ErrorCode::CoreUnavailable,
                "Verified core profile unavailable",
            )
        };
        let (_, entry) = self
            .inner
            .portable_profiles
            .as_ref()
            .ok_or_else(unavailable)?
            .verified(selected)
            .await
            .map_err(|_| unavailable())?;
        if !entry
            .operation_capabilities
            .iter()
            .any(|cap| cap == operation)
        {
            return Err(rejection(
                ErrorCode::FeatureRejected,
                "Selected core does not support this operation",
            ));
        }
        Ok(entry)
    }
    fn codec(&self) -> Result<&dyn PortableToml, Status> {
        self.inner
            .portable_codec
            .as_deref()
            .ok_or_else(|| rejection(ErrorCode::FeatureRejected, "Portable adapter unavailable"))
    }
    async fn portable_target(
        &self,
        id: &InstanceId,
        expected: u64,
    ) -> Result<DesiredInstance, Status> {
        let (revision, items) = self.inner.ledger.desired().await.map_err(ledger_error)?;
        if revision != expected {
            return Err(ledger_error(LedgerError::Conflict { current: revision }));
        }
        items
            .into_iter()
            .find(|i| i.instance_id == id.as_str())
            .ok_or_else(|| rejection(ErrorCode::UnknownInstance, "Unknown instance"))
    }
    async fn protected_values(
        &self,
        id: &InstanceId,
        s: &NetworkSpec,
    ) -> Result<crate::lifecycle::logs::Secrets, Status> {
        let mut secrets = crate::lifecycle::logs::Secrets::default();
        secrets.remember(s);
        if s.vpn_portal.is_some()
            && let Some(key) = self
                .inner
                .ledger
                .portal_key(id)
                .await
                .map_err(|_| host_closed())?
        {
            secrets.include_portal_key(key.expose());
        }
        secrets.include_portable_encodings();
        Ok(secrets)
    }
    async fn checked_import(
        &self,
        id: &InstanceId,
        stored: &NetworkSpec,
        entry: &CoreEntry,
        p: &TomlPatch,
    ) -> Result<Vec<String>, Status> {
        if self.inner.start_blocker.is_some() {
            return Err(rejection(
                ErrorCode::FeatureRejected,
                "Host prerequisites unavailable",
            ));
        }
        if p.encoded_len() > 1024 * 1024 {
            return Err(invalid_portable(PortableProblem::default()));
        }
        let codec = self.codec()?;
        codec.validate(p).map_err(invalid_portable)?;
        let secrets = self.protected_values(id, stored).await?;
        projection::check_edit(stored, p, codec, &secrets)?;
        let (merged, paths) = apply_patch(stored, p).map_err(portable_error)?;
        crate::lifecycle::plan::check_prerequisites(self.inner.mode, &merged)
            .map_err(|_| invalid_portable(PortableProblem::default()))?;
        for (field, cap) in [
            ("ipv6", capability::CONFIG_IPV6_CIDR),
            (
                "flags.disable_relay_data",
                capability::CONFIG_DISABLE_RELAY_DATA,
            ),
            (
                "flags.prefer_peer_relay",
                capability::CONFIG_PREFER_PEER_RELAY,
            ),
        ] {
            if paths.iter().any(|p| p == field)
                && !entry.config_capabilities.iter().any(|c| c == cap)
            {
                return Err(invalid_portable(PortableProblem {
                    field: Some(field),
                    row: None,
                }));
            }
        }
        codec
            .validate_target(entry, &merged, self.inner.mode)
            .map_err(invalid_portable)?;
        Ok(paths)
    }
    pub(super) async fn preview_import(
        &self,
        mut request: Request<ImportTomlRequest>,
    ) -> Result<ImportTomlResponse, Status> {
        let source = ImportSource::new(std::mem::take(&mut request.get_mut().toml));
        self.guard(&request, "ImportToml")?;
        let entry = self
            .selected_portable_profile(capability::TOML_IMPORT)
            .await?;
        let id = instance_id(&request.get_ref().instance_id)?;
        let revision = request.get_ref().expected_revision;
        let target = self.portable_target(&id, revision).await?;
        let codec = self.codec()?;
        if source.as_str().len() > 1024 * 1024 {
            return Err(invalid_portable(PortableProblem::default()));
        }
        let patch = ImportDraft(codec.parse(source.as_str()).map_err(invalid_portable)?);
        drop(source);
        let paths = self
            .checked_import(
                &id,
                target
                    .spec
                    .as_ref()
                    .ok_or_else(|| invalid("Missing saved configuration"))?,
                &entry,
                &patch.0,
            )
            .await?;
        self.portable_target(&id, revision).await?;
        self.guard(&request, "ImportToml")?;
        Ok(ImportTomlResponse {
            patch: Some(patch.take()),
            changed_paths: paths,
            revision,
        })
    }
    pub(super) async fn export_portable(
        &self,
        request: Request<ExportTomlRequest>,
    ) -> Result<ExportTomlResponse, Status> {
        self.guard(&request, "ExportToml")?;
        self.selected_portable_profile(capability::TOML_EXPORT)
            .await?;
        let input = request.get_ref();
        let id = instance_id(&input.instance_id)?;
        let target = self.portable_target(&id, input.expected_revision).await?;
        let codec = self.codec()?;
        let spec = target
            .spec
            .as_ref()
            .ok_or_else(|| invalid("Missing saved configuration"))?;
        if spec.no_listener && !spec.listeners.is_empty() {
            return Err(invalid_portable(PortableProblem {
                field: Some("listeners"),
                row: None,
            }));
        }
        let secrets = self.protected_values(&id, spec).await?;
        let (patch, omitted) = projection::project(spec, codec, &secrets);
        self.portable_target(&id, input.expected_revision).await?;
        let toml = codec.render(&patch).map_err(invalid_portable)?;
        self.guard(&request, "ExportToml")?;
        Ok(ExportTomlResponse {
            toml,
            omitted_paths: omitted,
            revision: input.expected_revision,
        })
    }
    pub(super) async fn commit_import(
        &self,
        request: Request<CommitTomlImportRequest>,
    ) -> Result<ApplyResponse, Status> {
        self.guard(&request, "CommitTomlImport")?;
        self.portable_cap(capability::TOML_COMMIT)?;
        let service = self.clone();
        tokio::spawn(async move {
            let _guard = service.inner.mutations.lock().await;
            let (peer, _) = service.guard(&request, "CommitTomlImport")?;
            let entry = service
                .selected_portable_profile(capability::TOML_COMMIT)
                .await?;
            let caller = canonical_caller(&peer)?;
            let body = request.get_ref();
            let header = body
                .header
                .as_ref()
                .filter(|h| !h.request_id.is_empty() && h.request_id.len() <= 256)
                .ok_or_else(|| invalid("Invalid mutation header"))?;
            let expected = header.expected_revision;
            let id = instance_id(&body.instance_id)?;
            let rec = RequestRecord {
                request_id: RequestId(header.request_id.clone()),
                digest: request_digest(
                    "CommitTomlImport",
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
                .request_status(&rec)
                .await
                .map_err(ledger_error)?
            {
                RequestStatus::Done(receipt) => {
                    service.guard(&request, "CommitTomlImport")?;
                    return Ok(ApplyResponse {
                        receipt: Some(receipt),
                    });
                }
                RequestStatus::Reused => {
                    return Err(rejection(ErrorCode::RequestIdReused, "Request id reused"));
                }
                RequestStatus::New => {}
                _ => return Err(host_closed()),
            }
            if service.inner.handle.view().snapshot.phase() != HostPhase::Serving
                || *service.inner.closing.borrow()
            {
                return Err(host_closed());
            }
            let target = service.portable_target(&id, expected).await?;
            if target.desired() != Desired::Stopped {
                return Err(portable_error(PortableLedgerError::Busy));
            }
            let patch = body
                .patch
                .as_ref()
                .ok_or_else(|| invalid_portable(PortableProblem::default()))?;
            service
                .checked_import(
                    &id,
                    target
                        .spec
                        .as_ref()
                        .ok_or_else(|| invalid("Missing saved configuration"))?,
                    &entry,
                    patch,
                )
                .await?;
            service.guard(&request, "CommitTomlImport")?;
            let receipt = service
                .inner
                .ledger
                .commit_toml(expected, rec, &id, patch.clone())
                .await
                .map_err(portable_error)?;
            let _ = service
                .inner
                .handle
                .send(Command::Committed {
                    receipt: receipt.clone(),
                })
                .await;
            Ok(ApplyResponse {
                receipt: Some(receipt),
            })
        })
        .await
        .map_err(|_| host_closed())?
    }
}
