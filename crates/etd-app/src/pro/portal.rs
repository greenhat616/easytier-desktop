//! Session-bound portal action admission and one-time result delivery.
use crate::{
    Failure, InstanceCondition, StateStore,
    pro::{fields::selected_config_core, telemetry::LoadState, vm::AdminGuard},
};
use etd_client::CallError;
use etd_contract::{
    Desired, ErrorDetail, HostMode, InstanceId, Receipt, capability,
    v1::{CoreEntry, CoreSupport},
};
use std::{
    fmt,
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;

fn privileged_1_2(store: &StateStore) -> bool {
    store.negotiated.as_ref().is_some_and(|welcome| {
        welcome.minor >= 2
            && matches!(
                welcome.host_mode,
                HostMode::Service | HostMode::ElevatedSession
            )
    })
}

fn running_core<'a>(store: &'a StateStore, version: &str) -> Option<&'a CoreEntry> {
    if version.is_empty() {
        return None;
    }
    let LoadState::Loaded(catalog) = &store.cores else {
        return None;
    };
    let mut matching = catalog
        .cores
        .iter()
        .filter(|entry| entry.version == version);
    let core = matching.next()?;
    (matching.next().is_none() && core.support() == CoreSupport::Profiled).then_some(core)
}

/// Whether a selected network may expose portal metadata once its exact core is proven.
pub fn page_candidate(store: &StateStore, instance: &InstanceId) -> bool {
    store.sync == crate::SyncState::Synced && page_declared(store, instance)
}

fn page_declared(store: &StateStore, instance: &InstanceId) -> bool {
    store.link == crate::HostLink::Connected
        && store.phase == etd_contract::HostPhase::Serving
        && store.unverified_host.is_none()
        && !store.session_host_exited
        && privileged_1_2(store)
        && store.has_capability(capability::INSTANCES)
        && store.has_capability(capability::CONFIG_VPN_PORTAL)
        && store.instance(instance).is_some_and(|entry| {
            entry
                .desired
                .as_ref()
                .and_then(|d| d.spec.as_ref())
                .is_some_and(|spec| spec.vpn_portal.is_some())
        })
}

/// Portal tab admission requires the exact profiled running core, or the
/// selected catalog default for a stopped network. Operation roles and
/// additional capabilities are checked by the individual action guards.
pub fn page_available(store: &StateStore, instance: &InstanceId) -> bool {
    if !page_candidate(store, instance) {
        return false;
    }
    let Some(entry) = store.instance(instance) else {
        return false;
    };
    let core = match entry.condition() {
        InstanceCondition::Stopped => selected_config_core(store),
        _ => entry
            .status
            .as_ref()
            .and_then(|status| running_core(store, &status.core_version)),
    };
    core.is_some_and(|core| {
        core.config_capabilities
            .iter()
            .any(|cap| cap == capability::CONFIG_VPN_PORTAL)
    })
}

/// Keep an already-open running page mounted through a same-connection
/// snapshot refresh. This is not proof for new actions or displaying bytes.
pub fn page_retained(store: &StateStore, instance: &InstanceId) -> bool {
    store.sync == crate::SyncState::Stale
        && page_declared(store, instance)
        && store.instance(instance).is_some_and(|entry| {
            entry.condition() == InstanceCondition::Running
                && entry
                    .status
                    .as_ref()
                    .and_then(|status| running_core(store, &status.core_version))
                    .is_some_and(|core| {
                        core.config_capabilities
                            .iter()
                            .any(|cap| cap == capability::CONFIG_VPN_PORTAL)
                    })
        })
}

/// Receipt lookup is metadata only; a fresh claim/rotation confirmation
/// and current running/default kernel proof are not needed to read it.
pub fn receipt_available(store: &StateStore, operation: &str) -> bool {
    AdminGuard::capture(store).is_some()
        && privileged_1_2(store)
        && store.has_capability(capability::CONFIG_VPN_PORTAL)
        && store.has_capability(operation)
}

fn proven(store: &StateStore, core: &CoreEntry, operation: &str) -> bool {
    privileged_1_2(store)
        && store.has_capability(capability::INSTANCES)
        && store.has_capability(capability::CONFIG_VPN_PORTAL)
        && store.has_capability(operation)
        && core
            .config_capabilities
            .iter()
            .any(|cap| cap == capability::CONFIG_VPN_PORTAL)
        && core
            .operation_capabilities
            .iter()
            .any(|cap| cap == operation)
}

fn claim_context<'a>(
    store: &'a StateStore,
    instance: &InstanceId,
    device: &str,
) -> Option<&'a etd_contract::InstanceStatus> {
    let entry = store.instance(instance)?;
    let status = entry.status.as_ref()?;
    if entry.condition() != InstanceCondition::Running
        || entry.desired_state() != Desired::Running
        || !entry.management_available()
        || status.epoch == 0
        || device.is_empty()
    {
        return None;
    }
    let portal = entry.desired.as_ref()?.spec.as_ref()?.vpn_portal.as_ref()?;
    if !portal.enabled
        || portal.key_generation == 0
        || portal
            .devices
            .iter()
            .filter(|value| value.name == device)
            .count()
            != 1
        || !proven(
            store,
            running_core(store, &status.core_version)?,
            capability::PORTAL_CLAIM_CLIENT,
        )
    {
        return None;
    }
    Some(status)
}

/// During a same-connection refresh, keep a pending disposable delivery
/// hidden only while the last observed authority and running context agree.
/// The caller must compare its captured connection/run/device identity;
/// this does not admit an action or expose the configuration.
pub fn claim_display_retained(store: &StateStore, instance: &InstanceId, device: &str) -> bool {
    page_retained(store, instance)
        && store.connection_generation.is_some()
        && store.negotiated.as_ref().is_some_and(|n| {
            n.role == etd_contract::Role::Admin
                && store.cursor.as_ref().is_some_and(|cursor| {
                    !cursor.stream_id.is_empty() && cursor.stream_id == n.stream_id
                })
        })
        && claim_context(store, instance, device).is_some()
}

/// Captured from the running instance and the inventory the user reviewed.
/// A new confirmation is required after any session/revision/epoch change.
#[derive(Clone, PartialEq, Eq)]
pub struct PortalClaimGuard {
    pub(crate) admin: AdminGuard,
    pub(crate) instance: InstanceId,
    pub(crate) epoch: u64,
    pub(crate) device: String,
    core_version: String,
}

impl fmt::Debug for PortalClaimGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalClaimGuard").finish_non_exhaustive()
    }
}

impl PortalClaimGuard {
    pub fn capture(store: &StateStore, instance: &InstanceId, device: &str) -> Option<Self> {
        let admin = AdminGuard::capture(store)?;
        let status = claim_context(store, instance, device)?;
        Some(Self {
            admin,
            instance: instance.clone(),
            epoch: status.epoch,
            device: device.to_owned(),
            core_version: status.core_version.clone(),
        })
    }

    pub fn instance(&self) -> &InstanceId {
        &self.instance
    }
    pub fn device(&self) -> &str {
        &self.device
    }

    pub(crate) fn failure(&self, store: &StateStore) -> Option<Failure> {
        self.admin
            .failure(store, capability::PORTAL_CLAIM_CLIENT)
            .or_else(|| {
                (Self::capture(store, &self.instance, &self.device).as_ref() != Some(self))
                    .then_some(Failure::Call(CallError::Conflict {
                        current: store.revision,
                    }))
            })
    }
}

/// Rotation is allowed only while stopped with no observed open residues.
/// The background service still authoritatively verifies durable cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalRotationGuard {
    pub(crate) admin: AdminGuard,
    pub(crate) instance: InstanceId,
    pub(crate) generation: u64,
    core_version: String,
}

impl PortalRotationGuard {
    pub fn capture(store: &StateStore, instance: &InstanceId) -> Option<Self> {
        let admin = AdminGuard::capture(store)?;
        let entry = store.instance(instance)?;
        let status = entry.status.as_ref()?;
        let portal = entry.desired.as_ref()?.spec.as_ref()?.vpn_portal.as_ref()?;
        let core = selected_config_core(store)?;
        if entry.condition() != InstanceCondition::Stopped
            || entry.desired_state() != Desired::Stopped
            || status.open_residues != 0
            || portal.key_generation == 0
            || !proven(store, core, capability::PORTAL_REGENERATE_KEY)
        {
            return None;
        }
        Some(Self {
            admin,
            instance: instance.clone(),
            generation: portal.key_generation,
            core_version: core.version.clone(),
        })
    }
    pub fn instance(&self) -> &InstanceId {
        &self.instance
    }
    pub fn key_generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn failure(&self, store: &StateStore) -> Option<Failure> {
        self.admin
            .failure(store, capability::PORTAL_REGENERATE_KEY)
            .or_else(|| {
                (Self::capture(store, &self.instance).as_ref() != Some(self)).then_some(
                    Failure::Call(CallError::Conflict {
                        current: store.revision,
                    }),
                )
            })
    }
}

/// A disposable app-side owner of returned device configuration bytes. Not
/// Clone, serializable or part of any StateStore/operation or profile. Drop
/// clears the initialized owned bytes, best effort; it cannot clear copies in
/// transport, allocator or a caller that has taken ownership.
pub struct PortalDeviceConfig(Vec<u8>);
impl PortalDeviceConfig {
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Self> {
        (!bytes.is_empty()).then_some(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Explicit export transfers responsibility for clearing the buffer to the
    /// caller. Dropping this wrapper otherwise clears its owned bytes.
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
    fn clear(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}
impl Drop for PortalDeviceConfig {
    fn drop(&mut self) {
        self.clear();
    }
}
impl fmt::Debug for PortalDeviceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PortalDeviceConfig(***)")
    }
}

/// Receipt-only recovery means the one-time configuration cannot be recovered.
#[derive(Debug)]
pub struct PortalClaimResult {
    pub receipt: Receipt,
    pub configuration: Option<PortalDeviceConfig>,
}

type ClaimResult = Result<PortalClaimResult, CallError>;

/// Cloneable command handle, not a cache: only one receiver can obtain the
/// result, and the sender is consumed on the first delivery.
#[derive(Clone)]
pub struct PortalClaimDelivery(Arc<Mutex<Option<oneshot::Sender<ClaimResult>>>>);
impl PortalClaimDelivery {
    pub fn channel() -> (Self, oneshot::Receiver<ClaimResult>) {
        let (send, receive) = oneshot::channel();
        (Self(Arc::new(Mutex::new(Some(send)))), receive)
    }
    pub(crate) fn is_open(&self) -> bool {
        self.0
            .lock()
            .expect("claim delivery lock")
            .as_ref()
            .is_some_and(|sender| !sender.is_closed())
    }
    pub(crate) fn complete(&self, result: ClaimResult) {
        if let Some(sender) = self.0.lock().expect("claim delivery lock").take() {
            let _ = sender.send(result);
        }
    }
}
impl PartialEq for PortalClaimDelivery {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl fmt::Debug for PortalClaimDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalClaimDelivery")
            .finish_non_exhaustive()
    }
}

/// A device action must not publish arbitrary strings, even from a fake
/// or older service. Preserve typed failure classification and numbers only.
pub(crate) fn redact_error(error: CallError, operation: &'static str) -> CallError {
    match error {
        CallError::Rejected(detail) => CallError::Rejected(ErrorDetail {
            code: detail.code,
            current_revision: detail.current_revision,
            host_major: detail.host_major,
            host_minor: detail.host_minor,
            message: "device operation rejected".into(),
            ..Default::default()
        }),
        CallError::Unavailable(_) => {
            CallError::Unavailable("device operation result unavailable".into())
        }
        CallError::Transport(_) => {
            CallError::Transport("device operation result unavailable".into())
        }
        CallError::HostNotVerified(_) => {
            CallError::HostNotVerified("background service verification failed".into())
        }
        CallError::Unsupported(_) => CallError::Unsupported(operation.into()),
        other @ (CallError::VersionMismatch { .. }
        | CallError::PermissionDenied { .. }
        | CallError::ElevationRequired
        | CallError::Conflict { .. }
        | CallError::RequestIdReused
        | CallError::SessionChanged
        | CallError::Cancelled) => other,
        _ => CallError::Transport("device operation failed".into()),
    }
}

// The one-shot result retains its CallError API; typed local failures remain
// typed in operation history, and the receiver gets a fixed safe refusal.
pub(crate) fn delivery_error(failure: Failure) -> CallError {
    match failure {
        Failure::Call(error) => redact_error(error, capability::PORTAL_CLAIM_CLIENT),
        Failure::Local(_) => CallError::Unavailable("device operation result unavailable".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposable_config_clear_and_export() {
        let mut config = PortalDeviceConfig::new(vec![1, 2, 3, 4]).unwrap();
        // Drop calls this exact routine. Observe the initialized bytes before
        // deallocation; examining freed memory would not be safe or reliable.
        config.clear();
        assert_eq!(config.as_bytes(), [0; 4]);

        let config = PortalDeviceConfig::new(vec![1, 2, 3, 4]).unwrap();
        assert_eq!(config.into_bytes(), [1, 2, 3, 4]);
    }

    #[test]
    fn cancelled_one_shot_delivery_discards_config() {
        let (delivery, receiver) = PortalClaimDelivery::channel();
        drop(receiver);
        assert!(!delivery.is_open());
        delivery.complete(Ok(PortalClaimResult {
            receipt: Receipt::default(),
            configuration: PortalDeviceConfig::new(vec![1, 2, 3, 4]),
        }));
        assert!(delivery.0.lock().unwrap().is_none());
    }
}
