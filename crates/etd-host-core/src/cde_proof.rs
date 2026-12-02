//! Temporary Linux installed-service proof gates. Never merge this module.
use etd_contract::{
    HostMode, capability,
    v1::{CoreEntry, CoreSupport},
};

pub(crate) const OPERATIONS: &[&str] = &[
    capability::QUERY_NODES,
    capability::QUERY_ROUTES,
    capability::QUERY_TRAFFIC,
    capability::QUERY_LOCAL_NODE,
    capability::QUERY_CONNECTIONS,
    capability::QUERY_PROXY_SESSIONS,
    capability::RUNTIME_VALIDATE,
    capability::RUNTIME_APPLY,
    capability::RUNTIME_STATUS,
    capability::RUNTIME_HOSTNAME,
    capability::RUNTIME_PORT_FORWARDS,
    capability::TOML_IMPORT,
    capability::TOML_COMMIT,
    capability::TOML_EXPORT,
    capability::EVENTS_KERNEL,
];

pub(crate) fn eligible(mode: HostMode, entry: &CoreEntry) -> bool {
    cfg!(all(
        feature = "cde-proof",
        target_os = "linux",
        target_arch = "x86_64"
    )) && mode == HostMode::Service
        && entry.support() == CoreSupport::Profiled
        && entry.version == "2.7.1"
        && entry.proto_revision == "0d9c52b1"
        && entry.sha256 == "442d846bae32b644b42e69edbc15080c31ca0c5ae078e8e593d61b5ecf38114f"
}

pub(crate) fn add_ops(mode: HostMode, entry: &mut CoreEntry) {
    if eligible(mode, entry) {
        entry
            .operation_capabilities
            .extend(OPERATIONS.iter().map(|s| (*s).to_owned()));
    }
}
