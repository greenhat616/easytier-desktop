//! Validate typed results against the running generation before publication.
mod sampling;

use etd_contract::v1::{query_response::Result as Data, *};
use prost::Message;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use uuid::Uuid;

fn limit<T>(rows: &mut Vec<T>, cap: usize, truncated: &mut bool) {
    if rows.len() > cap {
        rows.truncate(cap);
        *truncated = true;
    }
}

fn protocol(value: &str) -> &str {
    match value {
        "tcp" | "udp" | "quic" | "kcp" | "wg" | "ws" | "wss" | "faketcp" => value,
        _ => "unknown",
    }
}

fn listener(value: &str) -> Option<String> {
    let (scheme, addr) = value.split_once("://")?;
    let addr: SocketAddr = addr.trim_end_matches('/').parse().ok()?;
    (protocol(scheme) != "unknown" && addr.port() != 0).then(|| format!("{scheme}://{addr}"))
}

fn normalize_list(
    list: &mut Vec<String>,
    parse: impl Fn(&str) -> Option<String>,
    truncated: &mut bool,
) {
    *list = list.drain(..).filter_map(|s| parse(&s)).collect();
    list.sort_unstable();
    list.dedup();
    limit(list, 32, truncated);
}

fn socket(value: &mut Option<SocketEndpoint>) {
    *value = value.take().and_then(|v| {
        let ip: IpAddr = v.ip.parse().ok()?;
        (v.port > 0 && v.port <= u32::from(u16::MAX)).then(|| SocketEndpoint {
            ip: ip.to_string(),
            port: v.port,
        })
    });
}

fn source(transport: i32, side: i32) -> bool {
    matches!(
        (
            ProxyTransport::try_from(transport),
            ProxySide::try_from(side)
        ),
        (Ok(ProxyTransport::Tcp), Ok(ProxySide::Native))
            | (
                Ok(ProxyTransport::Kcp | ProxyTransport::Quic),
                Ok(ProxySide::Client | ProxySide::Server)
            )
    )
}

fn endpoint_key(socket: &Option<SocketEndpoint>) -> Option<(&str, u32)> {
    socket.as_ref().map(|s| (s.ip.as_str(), s.port))
}

pub(super) fn endpoints(
    response: &mut QueryResponse,
    kind: EndpointQueryKind,
    peer: Option<u32>,
) -> bool {
    let truncated = &mut response.truncated;
    match (kind, response.result.as_mut()) {
        (EndpointQueryKind::LocalNode, Some(Data::LocalNode(node))) if peer.is_none() => {
            let ip = |s: &str| s.parse::<IpAddr>().ok().map(|ip| ip.to_string());
            normalize_list(&mut node.public_ips, ip, truncated);
            normalize_list(&mut node.interface_ips, ip, truncated);
            normalize_list(&mut node.listeners, listener, truncated);
            node.udp_nat = node.udp_nat() as i32;
            node.tcp_nat = node.tcp_nat() as i32;
        }
        (EndpointQueryKind::Connections, Some(Data::Connections(list))) if peer.is_some() => {
            list.items.retain_mut(|row| {
                let Ok(id) = Uuid::parse_str(&row.id) else {
                    return false;
                };
                if Some(row.peer_id) != peer {
                    return false;
                }
                row.id = id.hyphenated().to_string();
                row.protocol = protocol(&row.protocol).to_owned();
                row.loss_ratio = row.loss_ratio.filter(|n| (0.0..=1.0).contains(n));
                socket(&mut row.local);
                socket(&mut row.remote);
                true
            });
            list.items.sort_by(|a, b| a.id.cmp(&b.id));
            limit(&mut list.items, 256, truncated);
        }
        (EndpointQueryKind::ProxySessions, Some(Data::ProxySessions(list))) if peer.is_none() => {
            list.unavailable.retain(|s| source(s.transport, s.side));
            list.unavailable.sort_by_key(|s| (s.transport, s.side));
            list.unavailable.dedup_by_key(|s| (s.transport, s.side));
            if list.unavailable.len() == 5 {
                return false;
            }
            list.items.retain_mut(|s| {
                socket(&mut s.source);
                socket(&mut s.destination);
                s.state = s.state() as i32;
                source(s.transport, s.side)
                    && s.source.is_some()
                    && s.destination.is_some()
                    && !list
                        .unavailable
                        .iter()
                        .any(|u| (u.transport, u.side) == (s.transport, s.side))
            });
            list.items.sort_by(|a, b| {
                (
                    a.transport,
                    a.side,
                    endpoint_key(&a.source),
                    endpoint_key(&a.destination),
                    a.started_unix_ms,
                    a.state,
                )
                    .cmp(&(
                        b.transport,
                        b.side,
                        endpoint_key(&b.source),
                        endpoint_key(&b.destination),
                        b.started_unix_ms,
                        b.state,
                    ))
            });
            limit(&mut list.items, 256, truncated);
        }
        _ => return false,
    }
    trim_wire(response);
    true
}

// A lookup by name is meaningful only when the generation defines it once.
fn unique_names<'a, T>(
    entries: impl Iterator<Item = (&'a str, T)>,
) -> BTreeMap<&'a str, Option<T>> {
    let mut result = BTreeMap::new();
    for (name, value) in entries {
        result
            .entry(name)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(value));
    }
    result
}

// The adapter can also return two conflicting samples for a single device/rule.
fn sorted_unique<T>(rows: &mut Vec<T>, name: impl Fn(&T) -> &str) {
    rows.sort_by(|a, b| name(a).cmp(name(b)));
    let duplicates: std::collections::BTreeSet<String> = rows
        .windows(2)
        .filter(|pair| name(&pair[0]) == name(&pair[1]))
        .map(|pair| name(&pair[0]).to_owned())
        .collect();
    rows.retain(|row| !duplicates.contains(name(row)));
}

pub(super) fn viewer(
    response: &mut QueryResponse,
    kind: QueryKind,
    spec: &NetworkSpec,
    secrets: &crate::lifecycle::logs::Secrets,
) -> bool {
    let patterns = secrets.patterns();
    let safe_name = |name: &str| {
        !name.is_empty()
            && name.len() <= 255
            && !name.chars().any(char::is_control)
            && !patterns.iter().any(|pattern| {
                name.as_bytes()
                    .windows(pattern.len())
                    .any(|bytes| bytes == *pattern)
            })
    };
    match (kind, response.result.as_mut()) {
        (QueryKind::AclHits, Some(Data::AclHits(list))) => {
            let configured = unique_names(
                spec.acl
                    .iter()
                    .flat_map(|a| &a.chains)
                    .flat_map(|c| &c.rules)
                    .map(|r| (r.name.as_str(), r)),
            );
            list.items.retain(|r| {
                safe_name(&r.rule_name)
                    && configured
                        .get(r.rule_name.as_str())
                        .copied()
                        .flatten()
                        .and_then(|rule| rule.priority)
                        == Some(r.priority)
            });
            sorted_unique(&mut list.items, |r| r.rule_name.as_str());
            limit(&mut list.items, 256, &mut response.truncated);
        }
        (QueryKind::PortalDevices, Some(Data::PortalDevices(list))) => {
            let configured = unique_names(
                spec.vpn_portal
                    .iter()
                    .filter(|p| p.enabled)
                    .flat_map(|p| &p.devices)
                    .map(|d| (d.name.as_str(), d.virtual_ipv4_cidr.as_str())),
            );
            list.devices.retain_mut(|d| {
                let Some(Some(cidr)) = configured.get(d.name.as_str()) else {
                    return false;
                };
                let Some((addr, prefix)) = cidr.split_once('/') else {
                    return false;
                };
                let (Ok(ip), Ok(bits)) = (addr.parse::<Ipv4Addr>(), prefix.parse::<u8>()) else {
                    return false;
                };
                if bits > 32
                    || !safe_name(&d.name)
                    || (d.virtual_ipv4_cidr != **cidr
                        && d.virtual_ipv4_cidr.parse::<Ipv4Addr>() != Ok(ip))
                {
                    return false;
                }
                d.virtual_ipv4_cidr = format!("{ip}/{bits}");
                d.state = d.state() as i32;
                true
            });
            sorted_unique(&mut list.devices, |d| d.name.as_str());
            limit(&mut list.devices, 256, &mut response.truncated);
        }
        _ => return false,
    }
    trim_wire(response);
    true
}

// Include the typed envelope, actual epoch and sampling timestamp in the limit.
fn trim_wire(response: &mut QueryResponse) {
    while response.encoded_len() > 64 * 1024 {
        response.truncated = true;
        match response.result.as_mut() {
            Some(Data::AclHits(r)) => {
                r.items.pop();
            }
            Some(Data::PortalDevices(r)) => {
                r.devices.pop();
            }
            Some(Data::Connections(r)) => {
                r.items.pop();
            }
            Some(Data::ProxySessions(r)) => {
                r.items.pop();
            }
            // LocalNode contains at most three lists of 32 canonical numeric
            // IPs or socket URLs, so even IPv6 stays well below 64 KiB.
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::logs::Secrets;

    #[test]
    fn viewer_accepts_only_configured_rule_metadata_and_device_addresses() {
        let spec = NetworkSpec {
            acl: Some(AclPolicy {
                chains: vec![AclChain {
                    rules: vec![AclRule {
                        name: "known".into(),
                        priority: Some(2),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            vpn_portal: Some(PortalSpec {
                enabled: true,
                devices: vec![PortalDevice {
                    name: "phone".into(),
                    virtual_ipv4_cidr: "10.3.0.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut reply = QueryResponse {
            result: Some(Data::AclHits(AclHitList {
                items: vec![
                    AclHit {
                        rule_name: "known".into(),
                        priority: 2,
                        packets: u64::MAX,
                        bytes: 77,
                    },
                    AclHit {
                        rule_name: "unexpected".into(),
                        ..Default::default()
                    },
                ],
            })),
            ..Default::default()
        };
        assert!(viewer(
            &mut reply,
            QueryKind::AclHits,
            &spec,
            &Secrets::default()
        ));
        let Some(Data::AclHits(hits)) = reply.result else {
            panic!()
        };
        assert_eq!(hits.items.len(), 1);
        assert_eq!(hits.items[0].packets, u64::MAX);
        let device = PortalStatus {
            name: "phone".into(),
            virtual_ipv4_cidr: "10.3.0.1".into(),
            state: PortalState::Online as i32,
            peer_id: Some(8),
        };
        let mut reply = QueryResponse {
            result: Some(Data::PortalDevices(PortalStatusList {
                devices: vec![
                    PortalStatus {
                        name: "not-configured".into(),
                        ..device.clone()
                    },
                    PortalStatus {
                        virtual_ipv4_cidr: "203.0.113.7".into(),
                        ..device.clone()
                    },
                    device,
                ],
            })),
            ..Default::default()
        };
        assert!(viewer(
            &mut reply,
            QueryKind::PortalDevices,
            &spec,
            &Secrets::default()
        ));
        let Some(Data::PortalDevices(list)) = reply.result else {
            panic!()
        };
        assert_eq!(list.devices.len(), 1);
        assert_eq!(list.devices[0].virtual_ipv4_cidr, "10.3.0.1/24");
    }

    #[test]
    fn listener_projection_only_keeps_numeric_addresses_and_known_schemes() {
        let mut reply = QueryResponse {
            result: Some(Data::LocalNode(LocalNode {
                public_ips: vec!["127.0.0.1".into(), "arbitrary".into(), "127.0.0.1".into()],
                interface_ips: (1..=40).map(|i| format!("10.0.0.{i}")).collect(),
                listeners: [
                    "udp://[::1]:123",
                    "udp://name@127.0.0.1:123",
                    "tcp://127.0.0.1:1/path",
                    "invalid://127.0.0.1:1",
                ]
                .map(String::from)
                .to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert!(endpoints(&mut reply, EndpointQueryKind::LocalNode, None));
        assert!(reply.truncated);
        let Some(Data::LocalNode(node)) = reply.result else {
            panic!()
        };
        assert_eq!(node.interface_ips.len(), 32);
        assert_eq!(node.public_ips, ["127.0.0.1"]);
        assert_eq!(node.listeners, ["udp://[::1]:123"]);
    }

    #[test]
    fn sorted_complete_rows_fit_both_record_and_encoded_size_limits() {
        let mut rules = Vec::new();
        let mut items = Vec::new();
        for priority in (0..300).rev() {
            let name = format!("{priority:03}{}", "x".repeat(252));
            rules.push(AclRule {
                name: name.clone(),
                priority: Some(priority),
                ..Default::default()
            });
            items.push(AclHit {
                rule_name: name,
                priority,
                packets: u64::MAX,
                bytes: u64::MAX,
            });
        }
        let spec = NetworkSpec {
            acl: Some(AclPolicy {
                chains: vec![AclChain {
                    rules,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut q = QueryResponse {
            result: Some(Data::AclHits(AclHitList { items })),
            epoch: u64::MAX,
            at_unix_ms: i64::MAX,
            ..Default::default()
        };
        assert!(viewer(
            &mut q,
            QueryKind::AclHits,
            &spec,
            &Secrets::default()
        ));
        assert!(q.truncated && q.encoded_len() <= 64 * 1024);
        let Some(Data::AclHits(hits)) = q.result else {
            panic!()
        };
        assert!(!hits.items.is_empty() && hits.items.len() < 256);
        for (index, hit) in hits.items.iter().enumerate() {
            assert_eq!(hit.priority, index as u32);
        }
    }
}
