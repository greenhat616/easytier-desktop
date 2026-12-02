//! Frozen kernel-adapter interface (F0). The only real implementation is in
//! etd-core-easytier.
use crate::*;
use async_trait::async_trait;
use etd_contract::{QueryKind, QueryResponse};
use std::{path::Path, time::Instant};

/// One validated device's client configuration. Only the first, durably
/// accepted claim transfers these bytes to the authenticated response.
pub struct PortalClientFile(zeroize::Zeroizing<Vec<u8>>);

impl PortalClientFile {
    /// Adopt the bounded, already allocated response without copying its bytes.
    pub fn new(contents: Vec<u8>) -> Self {
        Self(zeroize::Zeroizing::new(contents))
    }

    /// Transfer ownership only after durable consumption to the original IPC reply.
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }
}

impl std::fmt::Debug for PortalClientFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PortalClientFile(..)")
    }
}

/// A single instance-scoped runtime target. The host verifies authorization,
/// epoch, claims and the durable ticket before granting a session this edit.
/// Never format the ACL or use a raw configuration as an error.
#[non_exhaustive]
pub enum RuntimeEdit {
    Hostname(String),
    Acl(etd_contract::v1::AclPolicy),
    PortForward {
        rule: etd_contract::v1::PortForward,
        present: bool,
    },
    PortalDevice {
        device: etd_contract::v1::PortalDevice,
        present: bool,
    },
}

#[async_trait]
pub trait CoreDriver: Send + Sync {
    /// Ask a binary what it is (version, proto revision).
    async fn identify(&self, binary: &Path) -> Result<CoreDescriptor, CoreError>;
    /// The adapter profile paired with this exact kernel, if any. Privileged
    /// hosts refuse kernels without one; user hosts run them lifecycle-only.
    fn profile(&self, core: &CoreDescriptor) -> Option<AdapterProfile>;
    /// Verified configuration rows for this exact core and host privilege.
    /// Drivers which have not verified any rows advertise none.
    fn config_capabilities(
        &self,
        _core: &CoreDescriptor,
        _privilege: Privilege,
    ) -> Vec<&'static str> {
        Vec::new()
    }
    /// Pure: command line, files to write, readiness, and the side effects
    /// this kernel version will cause with this configuration. Returns
    /// `Err(UnmodelledEffects)` for features whose write set is unknown or
    /// decided at run time, `Err(FeatureRejected)` for disabled features.
    ///
    /// Deterministic in `ctx` alone (which includes the spec): the host
    /// replays a committed generation by calling it again with the persisted
    /// inputs and requires the same effects.
    fn plan_launch(&self, ctx: &LaunchContext) -> Result<LaunchPlan, CoreError>;
    /// The protected launch path receives the ledger's private key separately
    /// from the public generation inputs. Drivers must never synthesize one.
    fn plan_launch_with_portal(
        &self,
        _ctx: &LaunchContext,
        _key: &etd_sysfx::PortalServerKey,
    ) -> Result<LaunchPlan, CoreError> {
        Err(CoreError::Unsupported("private portal launch".into()))
    }
    /// Open a management session; RPC method numbers come from the profile
    /// of `core`, never guessed.
    async fn attach(
        &self,
        ep: &CoreEndpoint,
        core: &CoreDescriptor,
    ) -> Result<Box<dyn CoreSession>, CoreError>;
}

#[async_trait]
pub trait CoreSession: Send + Sync {
    /// Return only the named client's validated template from this instance's
    /// fenced session. No public QueryResponse ever carries this material.
    async fn portal_client_file(
        &self,
        _instance: &etd_contract::InstanceId,
        _device: &etd_contract::v1::PortalDevice,
        _key: &etd_sysfx::PortalServerKey,
    ) -> Result<PortalClientFile, CoreError> {
        Err(CoreError::Unsupported(
            "private portal client configuration".into(),
        ))
    }

    /// Apply exactly one already-committed edit to the named instance.
    /// RPC success alone is never an observation of the effective state.
    async fn patch_runtime(
        &self,
        _instance: &etd_contract::InstanceId,
        _edit: &RuntimeEdit,
    ) -> Result<(), CoreError> {
        Err(CoreError::Unsupported("runtime patch".into()))
    }

    /// Compare the effective state of the named instance with the target.
    /// Return an error when the kernel cannot supply conclusive evidence.
    /// Listener ownership is additionally verified by the host.
    async fn observe_runtime(
        &self,
        _instance: &etd_contract::InstanceId,
        _edit: &RuntimeEdit,
    ) -> Result<bool, CoreError> {
        Err(CoreError::Unsupported("runtime readback".into()))
    }

    /// Full readiness (management RPC answers, node info read back). Basic
    /// readiness is judged by the host from `LaunchPlan::readiness` with
    /// system observation and never goes through here.
    async fn wait_ready(&self, deadline: Instant) -> Result<CoreRuntimeInfo, CoreError>;
    async fn query(&self, kind: QueryKind) -> Result<QueryResponse, CoreError>;
    /// CONTROL-only endpoint diagnostics. Older drivers reject every selector.
    async fn query_endpoints(
        &self,
        _kind: etd_contract::v1::EndpointQueryKind,
        _peer_id: Option<u32>,
    ) -> Result<QueryResponse, CoreError> {
        Err(CoreError::Unsupported("endpoint diagnostics".into()))
    }

    /// Kernel events after `since` (from the start when `None`). The kernel
    /// has no streaming RPC; the host polls (about 1 s with subscribers,
    /// 30 s health checks without).
    async fn poll_events(
        &self,
        since: Option<CoreEventCursor>,
    ) -> Result<Vec<CoreEvent>, CoreError>;

    /// Reconcile a rolling upstream journal with the last successfully delivered
    /// window of this epoch. Hosts keep the ordered digests across attaches.
    /// Adapters without rolling windows retain their original polling behavior.
    async fn poll_epoch_events(
        &self,
        since: Option<CoreEventCursor>,
        _window: &mut Vec<[u8; 32]>,
    ) -> Result<Vec<CoreEvent>, CoreError> {
        self.poll_events(since).await
    }
}

/// Coordinates are drawn only from the portable registry. Parser text and
/// source fragments never cross the adapter boundary.
#[derive(Clone, Copy, Default)]
pub struct PortableProblem {
    pub field: Option<&'static str>,
    pub row: Option<u32>,
}

/// A composition root may supply a pure portable file adapter. Each operation
/// defaults to refusal. Export receives only an allowlisted patch.
pub trait PortableToml: Send + Sync {
    fn parse(&self, _source: &str) -> Result<etd_contract::v1::TomlPatch, PortableProblem> {
        Err(PortableProblem::default())
    }
    fn validate(&self, _patch: &etd_contract::v1::TomlPatch) -> Result<(), PortableProblem> {
        Err(PortableProblem::default())
    }
    fn render(&self, _patch: &etd_contract::v1::TomlPatch) -> Result<String, PortableProblem> {
        Err(PortableProblem::default())
    }
    fn validate_target(
        &self,
        _entry: &etd_contract::v1::CoreEntry,
        _spec: &etd_contract::NetworkSpec,
        _mode: etd_contract::HostMode,
    ) -> Result<(), PortableProblem> {
        Err(PortableProblem::default())
    }
}
