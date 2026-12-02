//! TCP forward reservations shared by preview and transactional admission.
use crate::ClaimHold;
use etd_contract::{InstanceId, NetworkSpec, v1::TransportProtocol};
use std::net::SocketAddr;

const PREFIX: &str = "tcp-forward/";

/// One reservation key for a native IPv4 socket and its IPv4-mapped spelling.
pub fn canonical_bind(bind: SocketAddr) -> SocketAddr {
    let ip = bind.ip().to_canonical();
    if ip == bind.ip() {
        bind
    } else {
        SocketAddr::new(ip, bind.port())
    }
}

/// Online changes require a concrete address whose representation agrees with
/// the kernel configuration and the listener observer on every supported host.
pub fn supports_runtime_bind(bind: SocketAddr) -> bool {
    bind.port() != 0 && !bind.ip().is_unspecified() && canonical_bind(bind) == bind
}

pub(crate) fn binds(spec: &NetworkSpec) -> impl Iterator<Item = SocketAddr> + '_ {
    spec.port_forwards
        .iter()
        .filter(|r| r.protocol == TransportProtocol::Tcp as i32)
        .filter_map(|r| r.bind.parse::<SocketAddr>().ok())
        .filter(|addr| addr.port() != 0)
        .map(canonical_bind)
}

pub(crate) fn resource(bind: SocketAddr) -> String {
    format!("{PREFIX}{bind}")
}

pub fn conflict<'a>(
    id: &InstanceId,
    spec: &NetworkSpec,
    claims: &'a [ClaimHold],
) -> Option<&'a ClaimHold> {
    claims.iter().find(|claim| {
        if &claim.instance == id {
            return false;
        }
        let Some(held) = claim
            .resource
            .strip_prefix(PREFIX)
            .and_then(|s| s.parse::<SocketAddr>().ok())
        else {
            return false;
        };
        let held = canonical_bind(held);
        binds(spec).any(|bind| {
            bind.port() == held.port()
                && (bind.ip() == held.ip()
                    || bind.ip().is_unspecified()
                    || held.ip().is_unspecified())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClaimSource, ListenerInfo};
    use etd_contract::v1::PortForward;
    #[test]
    fn mapped_and_native_listener_observations_hold_the_same_reservation() {
        let native: SocketAddr = "127.0.0.1:9842".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:9842".parse().unwrap();
        assert!(supports_runtime_bind(native));
        assert!(!supports_runtime_bind(mapped));
        for (observed, requested) in [(mapped, native), (native, mapped)] {
            let listener = ListenerInfo {
                pid: 42,
                address: observed,
            };
            let spec = NetworkSpec {
                port_forwards: vec![PortForward {
                    bind: requested.to_string(),
                    protocol: TransportProtocol::Tcp as i32,
                    ..Default::default()
                }],
                ..Default::default()
            };
            let claims = [ClaimHold {
                instance: "original".into(),
                source: ClaimSource::Desired,
                resource: resource(listener.address),
            }];
            assert_eq!(canonical_bind(listener.address), canonical_bind(requested));
            assert!(conflict(&"next".into(), &spec, &claims).is_some());
        }
    }
}
