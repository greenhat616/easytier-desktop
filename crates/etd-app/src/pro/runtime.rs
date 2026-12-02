//! Batch D preview and readback model. A receipt is not proof of realization.
use crate::{
    ApplyDraft, Failure, HostLink, SecretFreeSpec, SecretInput, StateStore, SyncState,
    pro::telemetry::LoadState,
};
use etd_client::CallError;
use etd_contract::{
    HostPhase, InstanceId, InstanceState, Receipt, RequestId, Revision, Role, VERSION_MAJOR,
    capability,
    v1::{
        ChangeMode, ChangeStatusResponse, CoreSupport, KernelLogLevel, Realization,
        ValidateApplyResponse,
    },
};
use std::fmt;

/// Validation and confirmation are tied to the revision and observed session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeGuard {
    pub instance: InstanceId,
    pub revision: Revision,
    pub epoch: u64,
    pub generation: u64,
    pub stream_id: String,
    pub role: Role,
    pub core_version: String,
    pub running: bool,
}

impl RuntimeGuard {
    pub(crate) fn capture(store: &StateStore, instance: &InstanceId) -> Option<Self> {
        let n = store.negotiated.as_ref()?;
        if store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || store.unverified_host.is_some()
            || store.session_host_exited
            || store.phase != HostPhase::Serving
            || n.major != VERSION_MAJOR
            || n.minor < 2
            || !matches!(n.role, Role::Control | Role::Admin)
            || !n.has_capability(capability::RUNTIME_VALIDATE)
            || n.stream_id.is_empty()
            || store.cursor.as_ref()?.stream_id != n.stream_id
        {
            return None;
        }
        let entry = store.instance(instance)?;
        entry.desired.as_ref()?.spec.as_ref()?;
        let status = entry.status.as_ref();
        Some(Self {
            instance: instance.clone(),
            revision: store.revision,
            epoch: status.map_or(0, |status| status.epoch),
            generation: store.connection_generation?,
            stream_id: n.stream_id.clone(),
            role: n.role,
            core_version: status.map_or_else(String::new, |status| status.core_version.clone()),
            running: status.is_some_and(|status| {
                matches!(
                    status.state(),
                    InstanceState::ReadyBasic | InstanceState::ReadyFull
                ) && entry.management_available()
                    && status.epoch != 0
            }),
        })
    }

    pub(crate) fn current(&self, store: &StateStore) -> bool {
        Self::capture(store, &self.instance).as_ref() == Some(self)
    }

    fn supports(&self, store: &StateStore, cap: &str) -> bool {
        if !self.current(store)
            || !self.running
            || self.core_version.is_empty()
            || !store.has_capability(capability::RUNTIME_APPLY)
            || !store.has_capability(cap)
            || !store.has_capability(capability::RUNTIME_STATUS)
        {
            return false;
        }
        let LoadState::Loaded(catalog) = &store.cores else {
            return false;
        };
        let mut cores = catalog
            .cores
            .iter()
            .filter(|core| core.version == self.core_version);
        let Some(core) = cores.next() else {
            return false;
        };
        cores.next().is_none()
            && core.support() == CoreSupport::Profiled
            && core.operation_capabilities.iter().any(|value| value == cap)
    }
}

/// Only four independently proven live fields. DNS and log level are not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeField {
    Acl,
    PortForwards,
    PortalDevices,
    Hostname,
}

impl RuntimeField {
    pub const fn capability(self) -> &'static str {
        match self {
            Self::Acl => capability::RUNTIME_ACL,
            Self::PortForwards => capability::RUNTIME_PORT_FORWARDS,
            Self::PortalDevices => capability::RUNTIME_PORTAL_DEVICES,
            Self::Hostname => capability::RUNTIME_HOSTNAME,
        }
    }

    fn path(path: &str) -> Option<Self> {
        match path {
            "acl" | "acl.chains" | "acl.members" => Some(Self::Acl),
            "port_forwards" => Some(Self::PortForwards),
            "vpn_portal.devices" => Some(Self::PortalDevices),
            "hostname" => Some(Self::Hostname),
            _ => None,
        }
    }
}

/// Local full-spec comparison is deliberately conservative: the host still
/// classifies the merged effective change. No other changed row is live.
fn live_field(store: &StateStore, draft: &ApplyDraft) -> Option<RuntimeField> {
    if draft.desired != etd_contract::Desired::Unspecified
        || draft.secret != SecretInput::Keep
        || draft.extended_secrets != Default::default()
        || draft.spec.has_peer_credential_clears()
    {
        return None;
    }
    let current = store
        .instance(&draft.instance_id)?
        .desired
        .as_ref()?
        .spec
        .as_ref()?;
    if !draft.spec.understands_config_rows(current) {
        return None;
    }
    let mut old = SecretFreeSpec::new(current.clone()).get().clone();
    let new = draft.spec.get();
    old.display_name = new.display_name.clone();
    let fields = [
        RuntimeField::Acl,
        RuntimeField::PortForwards,
        RuntimeField::PortalDevices,
        RuntimeField::Hostname,
    ];
    fields.into_iter().find(|&field| {
        let mut candidate = old.clone();
        match field {
            RuntimeField::Acl => {
                // Group declarations and their write-only material cannot be edited live.
                let (Some(before), Some(after)) = (&mut candidate.acl, &new.acl) else {
                    return false;
                };
                before.chains = after.chains.clone();
                before.members = after.members.clone();
            }
            RuntimeField::PortForwards => candidate.port_forwards = new.port_forwards.clone(),
            RuntimeField::PortalDevices => {
                let (Some(before), Some(after)) = (&mut candidate.vpn_portal, &new.vpn_portal)
                else {
                    return false;
                };
                if !before.enabled || !after.enabled {
                    return false;
                }
                before.devices = after.devices.clone();
            }
            RuntimeField::Hostname if !new.hostname.is_empty() => {
                candidate.hostname = new.hostname.clone()
            }
            RuntimeField::Hostname => return false,
        }
        candidate != old && &candidate == new
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePreview {
    pub id: u64,
    pub instance: InstanceId,
    pub revision: Revision,
    pub epoch: u64,
    pub mode: ChangeMode,
    pub live_field: Option<RuntimeField>,
}

impl RuntimePreview {
    pub(crate) fn classify(
        id: u64,
        guard: &RuntimeGuard,
        store: &StateStore,
        draft: &ApplyDraft,
        response: ValidateApplyResponse,
    ) -> Result<Self, Failure> {
        if !guard.current(store)
            || guard.revision != response.revision
            || guard.epoch != response.epoch
            || response.mode() == ChangeMode::Unspecified
        {
            return Err(Failure::Call(CallError::SessionChanged));
        }
        let live_field = (response.mode() == ChangeMode::Live)
            .then(|| {
                let field = live_field(store, draft)?;
                // A change outside the exact row (except the UI display name)
                // requires restart. Unknown host paths fail closed.
                let mut paths = response
                    .changed_paths
                    .iter()
                    .filter(|path| path.as_str() != "display_name");
                let first = paths.next()?;
                if RuntimeField::path(first) != Some(field)
                    || paths.any(|path| RuntimeField::path(path) != Some(field))
                    || !guard.supports(store, field.capability())
                {
                    return None;
                }
                Some(field)
            })
            .flatten();
        Ok(Self {
            id,
            instance: guard.instance.clone(),
            revision: guard.revision,
            epoch: guard.epoch,
            mode: response.mode(),
            live_field,
        })
    }

    pub(crate) fn permits(
        &self,
        guard: &RuntimeGuard,
        store: &StateStore,
        draft: &ApplyDraft,
    ) -> bool {
        self.instance == guard.instance
            && self.revision == guard.revision
            && self.epoch == guard.epoch
            && self.mode == ChangeMode::Live
            && self.live_field.is_some_and(|field| {
                live_field(store, draft) == Some(field) && guard.supports(store, field.capability())
            })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuntimePreviewState {
    Loading {
        id: u64,
        instance: InstanceId,
    },
    Ready(RuntimePreview),
    Failed {
        id: u64,
        instance: InstanceId,
        error: RuntimeFailure,
    },
}

/// Failure details may include host prose; do not include them in generic Debug.
#[derive(Clone, PartialEq)]
pub struct RuntimeFailure(pub Failure);
impl fmt::Debug for RuntimeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RuntimeFailure(..)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuntimeChangeState {
    Submitting,
    Accepted(Receipt),
    PendingCheck {
        receipt: Receipt,
        error: Option<RuntimeFailure>,
    },
    Applied(Receipt),
    NeedsReconcile {
        receipt: Receipt,
        error: etd_contract::ErrorCode,
    },
    Superseded(Receipt),
    Unconfirmed(RuntimeFailure),
    Failed(RuntimeFailure),
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeChange {
    pub request_id: RequestId,
    pub instance: InstanceId,
    pub epoch: u64,
    pub expected_revision: Revision,
    pub stream_id: String,
    pub state: RuntimeChangeState,
}

impl RuntimeChange {
    pub(crate) fn receipt(&self) -> Option<&Receipt> {
        match &self.state {
            RuntimeChangeState::Accepted(receipt)
            | RuntimeChangeState::PendingCheck { receipt, .. } => Some(receipt),
            _ => None,
        }
    }

    pub(crate) fn readback(&mut self, result: Result<ChangeStatusResponse, Failure>) {
        let Some(receipt) = self.receipt().cloned() else {
            return;
        };
        self.state = match result {
            Ok(status)
                if status.instance_id == self.instance.0
                    && status.epoch == self.epoch
                    && status.revision == receipt.revision =>
            {
                match status.state() {
                    Realization::Pending => RuntimeChangeState::PendingCheck {
                        receipt,
                        error: None,
                    },
                    Realization::Verified => RuntimeChangeState::Applied(receipt),
                    Realization::NeedsReconcile => RuntimeChangeState::NeedsReconcile {
                        receipt,
                        error: status.error(),
                    },
                    Realization::Superseded => RuntimeChangeState::Superseded(receipt),
                    _ => RuntimeChangeState::PendingCheck {
                        receipt,
                        error: Some(RuntimeFailure(Failure::Call(CallError::Transport(
                            "invalid realization state".into(),
                        )))),
                    },
                }
            }
            result => RuntimeChangeState::PendingCheck {
                receipt,
                error: Some(RuntimeFailure(result.err().unwrap_or_else(|| {
                    Failure::Call(CallError::Transport("invalid realization response".into()))
                }))),
            },
        };
    }
}

/// Saved and effective levels have different provenance. Absence of the
/// effective field means unknown, never inferred from saved configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleLogLevels {
    pub saved: Option<KernelLogLevel>,
    pub effective: Option<KernelLogLevel>,
    pub next_start_differs: bool,
}

pub fn console_log_levels(store: &StateStore, instance: &InstanceId) -> Option<ConsoleLogLevels> {
    let entry = store.instance(instance)?;
    let spec = entry.desired.as_ref()?.spec.as_ref()?;
    let known = |raw| {
        KernelLogLevel::try_from(raw)
            .ok()
            .filter(|level| *level != KernelLogLevel::Unspecified)
    };
    let saved = match spec.console_log_level {
        Some(raw) => Some(known(raw)?),
        None => None,
    };
    let effective = entry
        .status
        .as_ref()
        .and_then(|status| status.effective_console_log_level)
        .and_then(known);
    Some(ConsoleLogLevels {
        saved,
        effective,
        next_start_differs: effective
            .is_some_and(|level| level != saved.unwrap_or(KernelLogLevel::Info)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstanceEntry;
    use etd_contract::{
        EventCursor, HostMode, Negotiated, NetworkSpec, VERSION_MINOR,
        v1::{
            CoreEntry, DesiredInstance, DnsSpec, InstanceStatus, ListCoresResponse,
            ManagementAccess,
        },
    };
    fn fixture() -> (StateStore, ApplyDraft) {
        let instance = InstanceId("fixture".into());
        let caps = vec![
            capability::RUNTIME_VALIDATE.into(),
            capability::RUNTIME_APPLY.into(),
            capability::RUNTIME_STATUS.into(),
            capability::RUNTIME_HOSTNAME.into(),
            capability::ADMIN_CORES.into(),
        ];
        let mut old = NetworkSpec {
            hostname: "old-host".into(),
            ..Default::default()
        };
        let mut entry = InstanceEntry::new(instance.clone());
        entry.desired = Some(DesiredInstance {
            instance_id: instance.0.clone(),
            spec: Some(old.clone()),
            desired: etd_contract::Desired::Running as i32,
        });
        entry.status = Some(InstanceStatus {
            instance_id: instance.0.clone(),
            state: InstanceState::ReadyFull as i32,
            epoch: 8,
            management: ManagementAccess::Available as i32,
            core_version: "running".into(),
            ..Default::default()
        });
        let store = StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            phase: HostPhase::Serving,
            connection_generation: Some(3),
            revision: 5,
            negotiated: Some(Negotiated {
                major: VERSION_MAJOR,
                minor: VERSION_MINOR,
                role: Role::Control,
                host_mode: HostMode::Service,
                host_phase: HostPhase::Serving,
                capabilities: caps,
                stream_id: "fixture".into(),
                host_build: "fake".into(),
            }),
            cursor: Some(EventCursor {
                stream_id: "fixture".into(),
                seq: 1,
            }),
            instances: [(instance.clone(), entry)].into_iter().collect(),
            cores: LoadState::Loaded(ListCoresResponse {
                default_version: "selected".into(),
                cores: vec![
                    CoreEntry {
                        version: "selected".into(),
                        support: CoreSupport::Profiled as i32,
                        operation_capabilities: vec![capability::RUNTIME_HOSTNAME.into()],
                        ..Default::default()
                    },
                    CoreEntry {
                        version: "running".into(),
                        support: CoreSupport::Profiled as i32,
                        operation_capabilities: vec![capability::RUNTIME_HOSTNAME.into()],
                        ..Default::default()
                    },
                ],
            }),
            ..Default::default()
        };
        old.hostname = "new-host".into();
        (
            store,
            ApplyDraft {
                instance_id: instance,
                spec: SecretFreeSpec::new(old),
                secret: SecretInput::Keep,
                extended_secrets: Default::default(),
                desired: etd_contract::Desired::Unspecified,
            },
        )
    }

    fn response(mode: ChangeMode, path: &str) -> ValidateApplyResponse {
        ValidateApplyResponse {
            revision: 5,
            epoch: 8,
            mode: mode as i32,
            changed_paths: vec![path.into()],
        }
    }

    #[test]
    fn runtime_live_requires_running_core_proof_and_exact_single_field() {
        let (mut store, draft) = fixture();
        let guard = RuntimeGuard::capture(&store, &draft.instance_id).unwrap();
        let preview = RuntimePreview::classify(
            1,
            &guard,
            &store,
            &draft,
            response(ChangeMode::Live, "hostname"),
        )
        .unwrap();
        assert_eq!(preview.live_field, Some(RuntimeField::Hostname));
        assert!(preview.permits(&guard, &store, &draft));
        let mut dns = draft.clone();
        let mut proposed = dns.spec.get().clone();
        proposed.dns = Some(DnsSpec::default());
        dns.spec = SecretFreeSpec::from_preserved_spec(proposed);
        assert_eq!(
            RuntimePreview::classify(
                2,
                &guard,
                &store,
                &dns,
                response(ChangeMode::Live, "hostname")
            )
            .unwrap()
            .live_field,
            None
        );
        assert_eq!(
            RuntimePreview::classify(
                3,
                &guard,
                &store,
                &dns,
                response(ChangeMode::Restart, "dns")
            )
            .unwrap()
            .mode,
            ChangeMode::Restart
        );
        assert_eq!(
            RuntimePreview::classify(4, &guard, &store, &draft, response(ChangeMode::Live, "dns"))
                .unwrap()
                .live_field,
            None
        );
        let LoadState::Loaded(catalog) = &mut store.cores else {
            unreachable!()
        };
        catalog.cores[1].operation_capabilities.clear();
        assert!(!preview.permits(&guard, &store, &draft));
        assert_eq!(
            RuntimePreview::classify(
                5,
                &guard,
                &store,
                &draft,
                response(ChangeMode::Live, "hostname")
            )
            .unwrap()
            .live_field,
            None
        );
        store.revision += 1;
        assert!(!guard.current(&store));
        store.revision -= 1;
        store.connection_generation = Some(4);
        assert!(!guard.current(&store));
        store.negotiated.as_mut().unwrap().role = Role::Viewer;
        assert!(RuntimeGuard::capture(&store, &draft.instance_id).is_none());
    }

    #[test]
    fn runtime_only_matching_verified_readback_becomes_applied() {
        let id = RequestId("fixture-request".into());
        let receipt = Receipt {
            request_id: id.0.clone(),
            revision: 6,
            ticket: "fixture-ticket".into(),
            ..Default::default()
        };
        let mut change = RuntimeChange {
            request_id: id,
            instance: InstanceId("fixture".into()),
            epoch: 8,
            expected_revision: 5,
            stream_id: "fixture".into(),
            state: RuntimeChangeState::Accepted(receipt.clone()),
        };
        let reply = ChangeStatusResponse {
            state: Realization::Verified as i32,
            revision: 6,
            epoch: 9,
            instance_id: "fixture".into(),
            ..Default::default()
        };
        change.readback(Ok(reply.clone()));
        assert!(matches!(
            change.state,
            RuntimeChangeState::PendingCheck { error: Some(_), .. }
        ));
        change.readback(Ok(ChangeStatusResponse { epoch: 8, ..reply }));
        assert_eq!(change.state, RuntimeChangeState::Applied(receipt));
    }

    #[test]
    fn runtime_console_level_never_guesses_effective_from_saved() {
        let (mut store, draft) = fixture();
        let entry = store.instances.get_mut(&draft.instance_id).unwrap();
        entry
            .desired
            .as_mut()
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .console_log_level = Some(KernelLogLevel::Trace as i32);
        let levels = console_log_levels(&store, &draft.instance_id).unwrap();
        assert_eq!(levels.saved, Some(KernelLogLevel::Trace));
        assert_eq!(levels.effective, None);
        assert!(!levels.next_start_differs);
    }
}
