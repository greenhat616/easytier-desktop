//! Diagnostic payloads already authorized for this network, run and role.
use crate::{
    i18n::t,
    kit::{
        description::description_list,
        progress::empty_state,
        table::{Column, LiveTable, Presentation, Row, RowStyle, padded_text_width},
        theme_transition::Move,
    },
    pages::pro::{overview::timestamp, traffic::format_bytes},
};
use etd_app::pro::diagnostics::{
    DiagnosticKind as Kind, DiagnosticPayload as Payload, DiagnosticSample,
};
use etd_contract::v1::{
    AclHitList, ConnectionList, LocalNode, NatClass, PortalState, PortalStatusList,
    ProxySessionList, ProxySide, ProxyState, ProxyTransport, SocketEndpoint,
};
use gpui_kit::{
    AnyElement, App, IntoElement, ParentElement as _, RenderOnce, SharedString, Window, div, px,
};
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    net::{IpAddr, SocketAddr},
};

fn socket(endpoint: Option<&SocketEndpoint>) -> String {
    endpoint
        .and_then(|e| {
            Some(SocketAddr::new(
                e.ip.parse().ok()?,
                u16::try_from(e.port).ok()?,
            ))
        })
        .map_or_else(|| "—".into(), |s| s.to_string())
}
fn ips(values: &[String]) -> String {
    let addresses: Vec<_> = values
        .iter()
        .filter_map(|v| v.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .collect();
    if addresses.is_empty() {
        "—".to_owned()
    } else {
        addresses.join(", ")
    }
}

fn source(proto: ProxyTransport, side: ProxySide) -> String {
    let proto = match proto {
        ProxyTransport::Tcp => "TCP",
        ProxyTransport::Quic => "QUIC",
        ProxyTransport::Kcp => "KCP",
        _ => "—",
    };
    let side = match side {
        ProxySide::Client => t!("CC-ui.client"),
        ProxySide::Server => t!("CC-ui.server"),
        ProxySide::Native => t!("CC-ui.native"),
        _ => "—",
    };
    t!("CC-ui.source", protocol = proto, side = side)
}

fn nat(value: NatClass) -> &'static str {
    match value {
        NatClass::Open => t!("CC-ui.nat_open"),
        NatClass::NoPat => t!("CC-ui.nat_no_pat"),
        NatClass::FullCone => t!("CC-ui.nat_full"),
        NatClass::Restricted => t!("CC-ui.nat_restricted"),
        NatClass::PortRestricted => t!("CC-ui.nat_port"),
        NatClass::Symmetric => t!("CC-ui.nat_sym"),
        NatClass::SymUdpFirewall => t!("CC-ui.nat_firewall"),
        NatClass::EasyInc => t!("CC-ui.nat_inc"),
        NatClass::EasyDec => t!("CC-ui.nat_dec"),
        _ => "—",
    }
}

pub(super) fn contents(
    kind: Kind,
    sample: &DiagnosticSample,
    viewer: bool,
    scope: SharedString,
    cx: &App,
) -> AnyElement {
    match (kind, &sample.payload) {
        (Kind::LocalNode, Payload::LocalNode(n)) if !viewer => local_node(n, cx),
        (Kind::Connections(peer), Payload::Connections(v)) if !viewer => {
            connections(peer, v, scope, cx)
        }
        (Kind::ProxySessions, Payload::ProxySessions(v)) if !viewer => proxy_sessions(v, scope, cx),
        (Kind::AclHits, Payload::AclHits(v)) => acl_hits(v, viewer, scope, cx),
        (Kind::PortalDevices, Payload::PortalDevices(v)) => portal_devices(v, viewer, scope, cx),
        _ => div().child(t!("CC-ui.invalid")).into_any_element(),
    }
}

fn local_node(n: &LocalNode, cx: &App) -> AnyElement {
    let listeners = n
        .listeners
        .iter()
        .filter_map(|s| {
            let (protocol, address) = s.split_once("://")?;
            let address: SocketAddr = address.parse().ok()?;
            protocol
                .chars()
                .all(|c| c.is_ascii_alphanumeric())
                .then(|| format!("{protocol}://{address}"))
        })
        .collect::<Vec<_>>();
    let fields = [
        (t!("UI3-detail.data.peer_id"), n.peer_id.to_string()),
        (t!("UI3-detail.data.public_address"), ips(&n.public_ips)),
        (t!("CC-ui.interfaces"), ips(&n.interface_ips)),
        (
            t!("UI3-editor.listeners"),
            if listeners.is_empty() {
                "—".into()
            } else {
                listeners.join(", ")
            },
        ),
        (t!("CC-ui.udp_nat"), nat(n.udp_nat()).into()),
        (t!("CC-ui.tcp_nat"), nat(n.tcp_nat()).into()),
    ];
    description_list(
        "cc-local-fields",
        fields.into_iter().map(|(k, v)| (k.into(), v.into())),
        cx,
    )
}

fn connections(peer: u32, v: &ConnectionList, scope: SharedString, cx: &App) -> AnyElement {
    let rows = v.items.iter().filter(|r| r.peer_id == peer).map(|r| {
        (
            r.id.clone(),
            vec![
                r.protocol.clone(),
                socket(r.local.as_ref()),
                socket(r.remote.as_ref()),
                r.latency_us.map_or_else(
                    || "—".into(),
                    |us| {
                        t!(
                            "CC-ui.latency_ms",
                            value = format!("{:.1}", us as f64 / 1000.)
                        )
                    },
                ),
                r.loss_ratio
                    .filter(|v| v.is_finite())
                    .map_or_else(|| "—".into(), |v| format!("{:.1}%", 100. * v)),
                if r.closed {
                    t!("CC-ui.closed")
                } else {
                    t!("CC-ui.connected")
                }
                .into(),
                if r.is_client {
                    t!("CC-ui.client")
                } else {
                    t!("CC-ui.server")
                }
                .into(),
                r.rx_bytes.map_or_else(|| "—".into(), format_bytes),
                r.tx_bytes.map_or_else(|| "—".into(), format_bytes),
            ],
        )
    });
    table(
        "cc-connection-rows",
        scope,
        &[
            t!("CC-ui.protocol"),
            t!("CC-ui.local_address"),
            t!("CC-ui.remote_address"),
            t!("UI3-detail.nodes.latency"),
            t!("UI3-detail.nodes.loss"),
            t!("UI3-detail.network.state"),
            t!("CC-ui.side"),
            t!("CC-ui.received"),
            t!("CC-ui.sent"),
        ],
        rows,
        cx,
    )
}

fn proxy_sessions(v: &ProxySessionList, scope: SharedString, cx: &App) -> AnyElement {
    let rows = v
        .items
        .iter()
        .map(|r| {
            let from = socket(r.source.as_ref());
            let to = socket(r.destination.as_ref());
            let name = source(r.transport(), r.side());
            let status = match r.state() {
                ProxyState::SynReceived => t!("CC-ui.requested"),
                ProxyState::Connecting => t!("CC-ui.connecting"),
                ProxyState::Connected => t!("CC-ui.connected"),
                ProxyState::Closed => t!("CC-ui.closed"),
                ProxyState::ClosingSource => t!("CC-ui.closing_source"),
                ProxyState::ClosingDestination => t!("CC-ui.closing_destination"),
                _ => "—",
            };
            (
                format!(
                    "{}:{}:{from}:{to}:{}",
                    r.transport, r.side, r.started_unix_ms
                ),
                vec![
                    name,
                    from,
                    to,
                    status.into(),
                    timestamp(r.started_unix_ms).unwrap_or_else(|| "—".into()),
                ],
            )
        })
        .chain(v.unavailable.iter().map(|s| {
            (
                format!("unavailable:{}:{}", s.transport, s.side),
                vec![
                    source(s.transport(), s.side()),
                    "—".into(),
                    "—".into(),
                    t!("CC-ui.source_unavailable").into(),
                    "—".into(),
                ],
            )
        }));
    table(
        "cc-session-rows",
        scope,
        &[
            t!("CC-ui.service"),
            t!("CC-ui.from"),
            t!("CC-ui.to"),
            t!("UI3-detail.network.state"),
            t!("CC-ui.started"),
        ],
        rows,
        cx,
    )
}

fn acl_hits(v: &AclHitList, viewer: bool, scope: SharedString, cx: &App) -> AnyElement {
    if viewer {
        return description_list(
            "cc-rule-counts",
            [
                (t!("CC-ui.rules").into(), v.items.len().to_string().into()),
                (
                    t!("CC-ui.packets").into(),
                    v.items
                        .iter()
                        .map(|r| r.packets)
                        .fold(0u64, u64::saturating_add)
                        .to_string()
                        .into(),
                ),
                (
                    t!("CC-ui.bytes").into(),
                    format_bytes(
                        v.items
                            .iter()
                            .map(|r| r.bytes)
                            .fold(0u64, u64::saturating_add),
                    )
                    .into(),
                ),
            ],
            cx,
        );
    }
    let rows = v.items.iter().map(|r| {
        (
            format!("{}:{}", r.priority, r.rule_name),
            vec![
                r.rule_name.clone(),
                r.priority.to_string(),
                r.packets.to_string(),
                format_bytes(r.bytes),
            ],
        )
    });
    table(
        "cc-rule-rows",
        scope,
        &[
            t!("CC-ui.rule"),
            t!("CC-ui.priority"),
            t!("CC-ui.packets"),
            t!("CC-ui.bytes"),
        ],
        rows,
        cx,
    )
}

fn portal_devices(v: &PortalStatusList, viewer: bool, scope: SharedString, cx: &App) -> AnyElement {
    let rows = v.devices.iter().map(|r| {
        let status = match r.state() {
            PortalState::Online => t!("CC-ui.online"),
            PortalState::Offline => t!("CC-ui.offline"),
            PortalState::Connecting => t!("CC-ui.connecting"),
            PortalState::Error => t!("CC-ui.device_error"),
            _ => "—",
        };
        let cells = if viewer {
            vec![r.virtual_ipv4_cidr.clone(), status.into()]
        } else {
            vec![r.name.clone(), r.virtual_ipv4_cidr.clone(), status.into()]
        };
        (
            format!("{}:{}", r.name, r.peer_id.unwrap_or_default()),
            cells,
        )
    });
    let mut cols = vec![t!("CC-ui.virtual_address"), t!("UI3-detail.network.state")];
    if !viewer {
        cols.insert(0, t!("CC-ui.device"));
    }
    table("cc-device-rows", scope, &cols, rows, cx)
}

fn indexed_rows(
    id: &'static str,
    values: impl Iterator<Item = (String, Vec<String>)>,
) -> Vec<(SharedString, Row)> {
    let mut occurrences = HashMap::new();
    values
        .map(|(identity, cells)| {
            let mut hash = DefaultHasher::new();
            identity.hash(&mut hash);
            let key = hash.finish();
            // Index within matching sessions so an unrelated insertion preserves this key.
            let duplicate_row_index = occurrences.entry(key).or_insert(0usize);
            let row_id = format!("{id}-{key:x}-{duplicate_row_index}");
            *duplicate_row_index += 1;
            (
                row_id.into(),
                Row {
                    cells: cells.into_iter().map(Into::into).collect(),
                    details: None,
                },
            )
        })
        .collect()
}

fn table(
    id: &'static str,
    scope: SharedString,
    labels: &[&'static str],
    values: impl Iterator<Item = (String, Vec<String>)>,
    cx: &App,
) -> AnyElement {
    let rows = indexed_rows(id, values);
    if rows.is_empty() {
        return empty_state(
            format!("{id}-empty"),
            "fluent/document-text.svg",
            t!("CC-ui.empty"),
            "",
            None,
            cx,
        );
    }
    let height = px(rows.len().min(5) as f32 * 42.);
    let styles = rows
        .iter()
        .map(|_| RowStyle {
            accent: false,
            leaving: None,
            numeric: vec![],
        })
        .collect();
    DiagnosticTable(LiveTable {
        id,
        scope,
        height,
        rows,
        columns: labels
            .iter()
            .map(|&label| Column {
                label: label.into(),
                width: px(108.),
            })
            .collect(),
        presentation: Presentation {
            columns: labels.to_vec(),
            rows: styles,
            movement: Move::make_room(),
        },
    })
    .into_any_element()
}

/// Fit the payload to the scrollable table, including complete IPv6 endpoints.
#[derive(IntoElement)]
struct DiagnosticTable(LiveTable);

impl RenderOnce for DiagnosticTable {
    fn render(mut self, window: &mut Window, _: &mut App) -> impl IntoElement {
        for (ix, column) in self.0.columns.iter_mut().enumerate() {
            column.width = self
                .0
                .rows
                .iter()
                .map(|(_, row)| padded_text_width(&row.cells[ix], window))
                .fold(column.width, |width, measured| width.max(measured));
        }
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_session_tuples_have_distinct_stable_row_indices() {
        let keys = |tuples: &[&str]| {
            indexed_rows(
                "cc-session-rows",
                tuples.iter().map(|tuple| (tuple.to_string(), vec![])),
            )
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
        };
        let original = keys(&["tcp:same", "tcp:same"]);
        assert_ne!(original[0], original[1]);
        assert_eq!(original, keys(&["quic:other", "tcp:same", "tcp:same"])[1..]);
    }
}
