//! Instance-scoped diagnostics. Each source has a fixed service, method and domain.
pub(super) mod rpc;
mod wire;
use super::{State, TunnelDialer, Uuid};
use easytier_proto::{api::instance as kernel, common};
use etd_contract::v1::{query_response::Result as Data, *};
use etd_core_api::CoreError;
use rpc::{read, unavailable};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::time::timeout;

fn response(result: Data) -> QueryResponse {
    QueryResponse {
        result: Some(result),
        at_unix_ms: jiff::Timestamp::now().as_millisecond(),
        ..Default::default()
    }
}

fn proto(s: &str) -> &str {
    match s {
        "tcp" | "udp" | "kcp" | "quic" | "ws" | "wss" | "faketcp" | "wg" => s,
        _ => "unknown",
    }
}

fn parse_url(s: &str) -> Option<(&str, SocketAddr)> {
    let (scheme, addr) = s.split_once("://")?;
    let addr = addr
        .strip_suffix('/')
        .unwrap_or(addr)
        .parse::<SocketAddr>()
        .ok()?;
    (proto(scheme) != "unknown" && addr.port() != 0).then_some((scheme, addr))
}
fn endpoint(s: SocketAddr) -> SocketEndpoint {
    SocketEndpoint {
        ip: s.ip().to_string(),
        port: u32::from(s.port()),
    }
}

fn node(row: wire::Node) -> LocalNode {
    let mut result = LocalNode {
        peer_id: row.peer_id,
        ..Default::default()
    };
    if let Some(stun) = row.stun {
        result.udp_nat = NatClass::try_from(stun.udp_nat_type).unwrap_or_default() as i32;
        result.tcp_nat = NatClass::try_from(stun.tcp_nat_type).unwrap_or_default() as i32;
        result.public_ips.extend(
            stun.public_ip
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_string()),
        );
    }
    let mut listeners = row.listeners;
    if let Some(ips) = row.ips {
        result
            .public_ips
            .extend(ips.public_ipv4.map(|ip| Ipv4Addr::from(ip).to_string()));
        result
            .public_ips
            .extend(ips.public_ipv6.map(|ip| Ipv6Addr::from(ip).to_string()));
        result.interface_ips.extend(
            ips.interface_ipv4s
                .into_iter()
                .map(|ip| Ipv4Addr::from(ip).to_string()),
        );
        result.interface_ips.extend(
            ips.interface_ipv6s
                .into_iter()
                .map(|ip| Ipv6Addr::from(ip).to_string()),
        );
        listeners.extend(ips.listeners.into_iter().map(|u| u.url));
    }
    result.listeners = listeners
        .iter()
        .filter_map(|s| parse_url(s))
        .map(|(proto, addr)| format!("{proto}://{addr}"))
        .collect();
    result
}

fn connection(peer_id: u32, conn: wire::Connection) -> Option<ConnectionDetail> {
    if conn.peer_id != peer_id {
        return None;
    }
    let id = Uuid::parse_str(&conn.id).ok()?.hyphenated().to_string();
    let tunnel = conn.tunnel.unwrap_or_default();
    let socket = |url: Option<common::Url>| {
        url.and_then(|u| parse_url(&u.url).map(|(_, addr)| endpoint(addr)))
    };
    Some(ConnectionDetail {
        id,
        peer_id,
        protocol: proto(&tunnel.tunnel_type).into(),
        local: socket(tunnel.local_addr),
        remote: socket(tunnel.resolved_remote_addr).or_else(|| socket(tunnel.remote_addr)),
        latency_us: conn.stats.as_ref().map(|s| s.latency_us),
        rx_bytes: conn.stats.as_ref().map(|s| s.rx_bytes),
        tx_bytes: conn.stats.as_ref().map(|s| s.tx_bytes),
        loss_ratio: conn
            .loss
            .filter(|loss| (0.0..=1.0).contains(loss))
            .map(f64::from),
        is_client: conn.client,
        closed: conn.closed,
    })
}

const SOURCES: [(&str, ProxyTransport, ProxySide); 5] = [
    ("tcp", ProxyTransport::Tcp, ProxySide::Native),
    ("kcp_src", ProxyTransport::Kcp, ProxySide::Client),
    ("kcp_dst", ProxyTransport::Kcp, ProxySide::Server),
    ("quic_src", ProxyTransport::Quic, ProxySide::Client),
    ("quic_dst", ProxyTransport::Quic, ProxySide::Server),
];

fn proxy_row(
    transport: ProxyTransport,
    side: ProxySide,
    row: kernel::TcpProxyEntry,
) -> Option<ProxySession> {
    let socket = |v: Option<common::SocketAddr>| {
        let s = v?;
        (s.ip.is_some() && s.port > 0 && s.port <= u32::from(u16::MAX)).then(|| endpoint(s.into()))
    };
    if row.transport_type != transport as i32 - 1 {
        return None;
    }
    Some(ProxySession {
        transport: transport as i32,
        side: side as i32,
        source: Some(socket(row.src)?),
        destination: Some(socket(row.dst)?),
        state: ProxyState::try_from(row.state).unwrap_or_default() as i32,
        started_unix_ms: i64::try_from(row.start_time).ok()?.checked_mul(1000)?,
    })
}

fn append_proxy_source(
    list: &mut ProxySessionList,
    transport: ProxyTransport,
    side: ProxySide,
    reply: Option<kernel::ListTcpProxyEntryResponse>,
) {
    match reply {
        Some(reply) => list.items.extend(
            reply
                .entries
                .into_iter()
                .filter_map(|r| proxy_row(transport, side, r)),
        ),
        None => list.unavailable.push(ProxySource {
            transport: transport as i32,
            side: side as i32,
        }),
    }
}

async fn proxies<D: TunnelDialer>(
    c: &tokio::sync::Mutex<State<D>>,
    id: Uuid,
) -> Result<ProxySessionList, CoreError> {
    let mut list = ProxySessionList::default();
    for (domain, transport, side) in SOURCES {
        let fetch = read::<kernel::TcpProxyRpcDescriptor, kernel::ListTcpProxyEntryResponse, _>(
            c,
            id,
            domain,
            kernel::TcpProxyRpcMethodDescriptor::ListTcpProxyEntry,
        );
        let reply = timeout(Duration::from_secs(1), fetch)
            .await
            .ok()
            .and_then(Result::ok);
        append_proxy_source(&mut list, transport, side, reply);
    }
    if list.unavailable.len() == SOURCES.len() {
        Err(unavailable())
    } else {
        Ok(list)
    }
}

pub(super) async fn endpoints<D: TunnelDialer>(
    c: &tokio::sync::Mutex<State<D>>,
    id: Uuid,
    kind: EndpointQueryKind,
    peer: Option<u32>,
) -> Result<QueryResponse, CoreError> {
    Ok(response(match (kind, peer) {
        (EndpointQueryKind::LocalNode, None) => {
            let reply = read::<kernel::PeerManageRpcDescriptor, wire::NodeReply, _>(
                c,
                id,
                "",
                kernel::PeerManageRpcMethodDescriptor::ShowNodeInfo,
            )
            .await?;
            Data::LocalNode(node(reply.node.ok_or_else(unavailable)?))
        }
        (EndpointQueryKind::Connections, Some(peer)) => {
            let reply = read::<kernel::PeerManageRpcDescriptor, wire::Peers, _>(
                c,
                id,
                "",
                kernel::PeerManageRpcMethodDescriptor::ListPeer,
            )
            .await?;
            Data::Connections(ConnectionList {
                items: reply
                    .peers
                    .into_iter()
                    .filter(|p| p.peer_id == peer)
                    .flat_map(|p| p.connections)
                    .filter_map(|conn| connection(peer, conn))
                    .collect(),
            })
        }
        (EndpointQueryKind::ProxySessions, None) => Data::ProxySessions(proxies(c, id).await?),
        _ => return Err(unavailable()),
    }))
}

pub(super) async fn viewer<D: TunnelDialer>(
    c: &tokio::sync::Mutex<State<D>>,
    id: Uuid,
    kind: QueryKind,
) -> Result<QueryResponse, CoreError> {
    let mut truncated = false;
    let mut result = response(match kind {
        QueryKind::AclHits => {
            let reply = read::<kernel::AclManageRpcDescriptor, wire::AclReply, _>(
                c,
                id,
                "",
                kernel::AclManageRpcMethodDescriptor::GetAclStats,
            )
            .await?;
            let items = reply
                .stats
                .ok_or_else(unavailable)?
                .rules
                .into_iter()
                .filter_map(|row| {
                    let (rule, stat) = (row.rule?, row.counts?);
                    if rule.name.len() > 255 {
                        truncated = true;
                        return None;
                    }
                    Some(AclHit {
                        rule_name: rule.name,
                        priority: rule.priority,
                        packets: stat.packet_count,
                        bytes: stat.byte_count,
                    })
                })
                .collect();
            Data::AclHits(AclHitList { items })
        }
        QueryKind::PortalDevices => {
            let reply = read::<kernel::VpnPortalRpcDescriptor, wire::PortalReply, _>(
                c,
                id,
                "",
                kernel::VpnPortalRpcMethodDescriptor::GetVpnPortalInfo,
            )
            .await?;
            let portal = reply
                .portal
                .filter(|p| p.kind == "wireguard")
                .ok_or_else(unavailable)?;
            let devices = portal
                .devices
                .into_iter()
                .filter_map(|d| {
                    let ip = d.ip.parse::<Ipv4Addr>().ok()?;
                    if d.name.len() > 255 {
                        truncated = true;
                        return None;
                    }
                    Some(PortalStatus {
                        name: d.name,
                        virtual_ipv4_cidr: ip.to_string(),
                        state: PortalState::try_from(d.state).unwrap_or_default() as i32,
                        peer_id: d.peer_id,
                    })
                })
                .collect();
            Data::PortalDevices(PortalStatusList { devices })
        }
        _ => return Err(unavailable()),
    });
    result.truncated = truncated;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn node_projection_omits_configuration_and_sanitizes_listeners() {
        let raw = kernel::ShowNodeInfoResponse {
            node_info: Some(kernel::NodeInfo {
                peer_id: 17,
                config: "synthetic withheld config".into(),
                listeners: vec![
                    "tcp://127.0.0.1:12".into(),
                    "udp://test.invalid:44/path".into(),
                ],
                ..Default::default()
            }),
        };
        let decoded = wire::NodeReply::decode(raw.encode_to_vec().as_slice()).unwrap();
        assert!(
            !decoded
                .encode_to_vec()
                .windows(9)
                .any(|s| s == b"synthetic")
        );
        let projection = node(decoded.node.unwrap());
        assert_eq!(projection.peer_id, 17);
        assert_eq!(projection.listeners, ["tcp://127.0.0.1:12"]);
    }

    #[test]
    #[allow(deprecated)]
    fn portal_status_skips_all_templates_endpoints_and_raw_errors() {
        let marker = "synthetic private field";
        let raw = kernel::GetVpnPortalInfoResponse {
            vpn_portal_info: Some(kernel::VpnPortalInfo {
                vpn_type: "wireguard".into(),
                client_config: marker.into(),
                listener: Some(marker.into()),
                clients: vec![kernel::VpnPortalClientInfo {
                    name: "phone".into(),
                    virtual_ip: "10.0.0.2".into(),
                    client_config: marker.into(),
                    endpoint: Some(marker.into()),
                    error: Some(marker.into()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        let decoded = wire::PortalReply::decode(raw.encode_to_vec().as_slice()).unwrap();
        assert!(
            !decoded
                .encode_to_vec()
                .windows(marker.len())
                .any(|s| s == marker.as_bytes())
        );
        assert_eq!(decoded.portal.unwrap().devices[0].name, "phone");
    }

    #[test]
    fn available_empty_and_unavailable_proxy_sources_are_distinct() {
        let mut list = ProxySessionList::default();
        for (_, transport, side) in SOURCES {
            let online =
                (side != ProxySide::Server).then(kernel::ListTcpProxyEntryResponse::default);
            append_proxy_source(&mut list, transport, side, online);
        }
        assert!(list.items.is_empty());
        assert_eq!(list.unavailable.len(), 2);
        assert_eq!(list.unavailable[0].transport(), ProxyTransport::Kcp);
        assert_eq!(list.unavailable[1].side(), ProxySide::Server);
    }

    #[test]
    fn connection_and_proxy_reject_invalid_identifiers_metrics_and_ports() {
        let mut c = wire::Connection {
            peer_id: 4,
            id: Uuid::nil().to_string(),
            loss: Some(f32::NAN),
            ..Default::default()
        };
        let projected = connection(4, c.clone()).unwrap();
        assert_eq!(projected.loss_ratio, None);
        assert_eq!(projected.latency_us, None);
        assert!(connection(9, c.clone()).is_none());
        c.id = "bad".into();
        assert!(connection(4, c).is_none());
        let s = common::SocketAddr::from("127.0.0.1:9".parse::<SocketAddr>().unwrap());
        let mut r = kernel::TcpProxyEntry {
            src: Some(s),
            dst: Some(s),
            start_time: 7,
            ..Default::default()
        };
        let projected = proxy_row(ProxyTransport::Tcp, ProxySide::Native, r).unwrap();
        assert_eq!(projected.started_unix_ms, 7000);
        r.src.as_mut().unwrap().port = 65536;
        assert!(proxy_row(ProxyTransport::Tcp, ProxySide::Native, r).is_none());
    }
}
