//! Field-proven operation rows shared by catalog, selected and running profiles.
use etd_contract::{
    HostMode, capability,
    v1::{CoreEntry, CoreSupport},
};

pub(crate) const ROWS: &[&str] = &[
    capability::QUERY_NODES,
    capability::QUERY_ROUTES,
    capability::QUERY_TRAFFIC,
    capability::QUERY_LOCAL_NODE,
    capability::QUERY_CONNECTIONS,
    capability::QUERY_PROXY_SESSIONS,
    capability::TOML_IMPORT,
    capability::TOML_COMMIT,
    capability::TOML_EXPORT,
    capability::EVENTS_KERNEL,
];
const RELEASE_SHA256: &str = "442d846bae32b644b42e69edbc15080c31ca0c5ae078e8e593d61b5ecf38114f";

pub(crate) fn supported_host(mode: HostMode) -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64")) && mode == HostMode::Service
}

pub(crate) fn eligible(mode: HostMode, entry: &CoreEntry) -> bool {
    supported_host(mode)
        && entry.support() == CoreSupport::Profiled
        && entry.version == "2.7.1"
        && entry.proto_revision == "0d9c52b1"
        && entry.sha256 == RELEASE_SHA256
}

pub(crate) fn restrict_console_level(mode: HostMode, entry: &mut CoreEntry) {
    if !eligible(mode, entry) {
        entry
            .config_capabilities
            .retain(|row| row != capability::CONFIG_CONSOLE_LOG_LEVEL);
    }
}

pub(crate) fn for_entry(mode: HostMode, mut entry: CoreEntry) -> CoreEntry {
    restrict_console_level(mode, &mut entry);
    if eligible(mode, &entry) {
        entry
            .operation_capabilities
            .extend(ROWS.iter().map(|s| (*s).to_owned()));
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_require_the_exact_service_release() {
        let release = CoreEntry {
            support: CoreSupport::Profiled as i32,
            version: "2.7.1".into(),
            proto_revision: "0d9c52b1".into(),
            sha256: RELEASE_SHA256.into(),
            config_capabilities: vec![capability::CONFIG_CONSOLE_LOG_LEVEL.into()],
            ..Default::default()
        };
        let service = for_entry(HostMode::Service, release.clone());
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(
                service.config_capabilities,
                [capability::CONFIG_CONSOLE_LOG_LEVEL]
            );
            let expected = [
                capability::TOML_IMPORT,
                capability::TOML_COMMIT,
                capability::TOML_EXPORT,
                capability::EVENTS_KERNEL,
                capability::QUERY_NODES,
                capability::QUERY_ROUTES,
                capability::QUERY_TRAFFIC,
                capability::QUERY_LOCAL_NODE,
                capability::QUERY_CONNECTIONS,
                capability::QUERY_PROXY_SESSIONS,
            ];
            assert_eq!(service.operation_capabilities.len(), expected.len());
            assert!(expected.iter().all(|row| {
                service
                    .operation_capabilities
                    .iter()
                    .any(|actual| actual == *row)
            }));
        } else {
            assert!(service.config_capabilities.is_empty());
            assert!(service.operation_capabilities.is_empty());
        }
        for mode in [
            HostMode::User,
            HostMode::ElevatedSession,
            HostMode::Unspecified,
        ] {
            let entry = for_entry(mode, release.clone());
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
        for entry in [
            CoreEntry {
                sha256: "different".into(),
                ..release.clone()
            },
            CoreEntry {
                proto_revision: "c97f36b".into(),
                ..release.clone()
            },
            CoreEntry {
                version: "2.7.2".into(),
                ..release.clone()
            },
            CoreEntry {
                support: CoreSupport::LifecycleOnly as i32,
                ..release
            },
        ] {
            let entry = for_entry(HostMode::Service, entry);
            assert!(entry.config_capabilities.is_empty());
            assert!(entry.operation_capabilities.is_empty());
        }
    }
}
