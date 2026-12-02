//! TCP forward reservations shared by preview and transactional admission.
use crate::ClaimHold;
use etd_contract::{InstanceId, NetworkSpec, v1::TransportProtocol};
use std::net::SocketAddr;

const PREFIX: &str = "tcp-forward/";

pub(crate) fn binds(spec: &NetworkSpec) -> impl Iterator<Item = SocketAddr> + '_ {
    spec.port_forwards
        .iter()
        .filter(|r| r.protocol == TransportProtocol::Tcp as i32)
        .filter_map(|r| r.bind.parse::<SocketAddr>().ok())
        .filter(|addr| addr.port() != 0)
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
        binds(spec).any(|bind| {
            bind.port() == held.port()
                && (bind.ip().to_canonical() == held.ip().to_canonical()
                    || bind.ip().is_unspecified()
                    || held.ip().is_unspecified())
        })
    })
}
