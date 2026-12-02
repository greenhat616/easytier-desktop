use super::*;
use easytier_proto::api::instance::{
    ListTcpProxyEntryRequest, ListTcpProxyEntryResponse, TcpProxyEntry, TcpProxyEntryTransportType,
    TcpProxyRpc, TcpProxyRpcServer, instance_identifier::Selector,
};
use easytier_proto::rpc_types::error::Result as RpcResult;
use etd_contract::v1::{EndpointQueryKind, ProxySide, ProxyTransport};

#[derive(Clone)]
struct Source {
    instance: Uuid,
    transport: TcpProxyEntryTransportType,
    // Test-only gate lets the snapshot run with a confirmed RPC in flight.
    gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

#[async_trait::async_trait]
impl TcpProxyRpc for Source {
    type Controller = BaseController;
    async fn list_tcp_proxy_entry(
        &self,
        _: BaseController,
        input: ListTcpProxyEntryRequest,
    ) -> RpcResult<ListTcpProxyEntryResponse> {
        assert_eq!(
            input.instance.and_then(|i| i.selector),
            Some(Selector::Id(self.instance.into()))
        );
        if let Some((started, release)) = &self.gate {
            started.notify_one();
            release.notified().await;
        }
        let entries = if self.transport == TcpProxyEntryTransportType::Tcp {
            vec![TcpProxyEntry {
                transport_type: self.transport as i32,
                src: Some(
                    "127.0.0.1:10"
                        .parse::<std::net::SocketAddr>()
                        .unwrap()
                        .into(),
                ),
                dst: Some("[::1]:20".parse::<std::net::SocketAddr>().unwrap().into()),
                start_time: 42,
                ..Default::default()
            }]
        } else {
            vec![]
        };
        Ok(ListTcpProxyEntryResponse { entries })
    }
}

#[tokio::test]
async fn proxy_query_scopes_the_real_rpc_and_keeps_available_sources() {
    let id = Uuid::from_u128(91);
    let (server, dialer, _snapshot) = fixture(vec![id]);
    for (domain, transport) in [
        ("tcp", TcpProxyEntryTransportType::Tcp),
        ("kcp_dst", TcpProxyEntryTransportType::Kcp),
    ] {
        server.rpc_server().registry().register(
            TcpProxyRpcServer::new(Source {
                instance: id,
                transport,
                gate: None,
            }),
            domain,
        );
    }
    let session = Session::connect(dialer).await.unwrap();
    let query = session
        .query_endpoints(EndpointQueryKind::ProxySessions, None)
        .await
        .unwrap();
    let Some(QueryResult::ProxySessions(list)) = query.result else {
        panic!("expected proxy projection")
    };
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].started_unix_ms, 42000);
    assert_eq!(list.items[0].destination.as_ref().unwrap().ip, "::1");
    let unavailable: Vec<_> = list
        .unavailable
        .iter()
        .map(|s| (s.transport(), s.side()))
        .collect();
    assert_eq!(
        unavailable,
        [
            (ProxyTransport::Kcp, ProxySide::Client),
            (ProxyTransport::Quic, ProxySide::Client),
            (ProxyTransport::Quic, ProxySide::Server)
        ]
    );
}

#[tokio::test]
async fn snapshot_finishes_while_a_proxy_rpc_is_waiting() {
    let id = Uuid::from_u128(92);
    let (server, dialer, _) = fixture(vec![id]);
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    server.rpc_server().registry().register(
        TcpProxyRpcServer::new(Source {
            instance: id,
            transport: TcpProxyEntryTransportType::Tcp,
            gate: Some((started.clone(), release.clone())),
        }),
        "tcp",
    );
    let session = Arc::new(Session::connect(dialer).await.unwrap());
    let diagnostics = session.clone();
    let task = tokio::spawn(async move {
        diagnostics
            .query_endpoints(EndpointQueryKind::ProxySessions, None)
            .await
    });
    timeout(RPC_TIMEOUT, started.notified()).await.unwrap();
    let snapshot = timeout(Duration::from_millis(750), session.query(QueryKind::Nodes))
        .await
        .expect("snapshot waited for the held proxy RPC")
        .unwrap();
    assert!(matches!(snapshot.result, Some(QueryResult::Nodes(_))));
    release.notify_one();
    let Some(QueryResult::ProxySessions(list)) = task.await.unwrap().unwrap().result else {
        panic!()
    };
    assert_eq!(list.items.len(), 1);
}
