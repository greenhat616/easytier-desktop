use super::*;
use crate::{
    api::{HostView, OrchestratorPort, orchestrator_channel},
    core_store::{CoreSelector, StoreError, VerifiedCore},
};
use etd_ipc::OsUserId;
use etd_testkit::fakes::ledger::MemoryLedger;

const INSTANCE: &str = "16b11e82-12df-41a6-a67c-d0ff7240f857";
struct UnusedStore;
#[async_trait::async_trait]
impl CoreStore for UnusedStore {
    async fn list(&self) -> Result<Vec<CoreEntry>, StoreError> {
        unreachable!()
    }
    async fn resolve(&self, _: &CoreSelector) -> Result<VerifiedCore, StoreError> {
        unreachable!()
    }
    async fn remove(&self, _: &str) -> Result<(), StoreError> {
        unreachable!()
    }
}

fn at(epoch: u64) -> Arc<HostView> {
    Arc::new(HostView {
        seq: epoch,
        snapshot: HostSnapshot {
            phase: HostPhase::Serving as i32,
            instances: vec![InstanceView {
                status: Some(InstanceStatus {
                    instance_id: INSTANCE.into(),
                    epoch,
                    state: InstanceState::ReadyFull as i32,
                    management: ManagementAccess::Available as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        },
    })
}

fn setup() -> (ContractService, OrchestratorPort, Arc<AllowListAuthorizer>) {
    let auth = Arc::new(AllowListAuthorizer::new(HostMode::Service, None));
    auth.replace(
        [Role::Control, Role::Viewer]
            .into_iter()
            .map(|role| AllowEntry {
                principal: Some(OsPrincipal {
                    id: Some(os_principal::Id::UnixUid(role as u32)),
                }),
                role: role as i32,
                ..Default::default()
            })
            .collect(),
    );
    let (handle, port) = orchestrator_channel(8, Arc::unwrap_or_clone(at(7)));
    let mut svc = ContractService::new(
        HostMode::Service,
        Arc::new(MemoryLedger::default()),
        etd_sysfx::InstallKey([3; 32]),
        auth.clone(),
        Arc::new(UnusedStore),
        handle,
        vec![],
        8,
    );
    Arc::get_mut(&mut svc.inner).unwrap().capabilities.extend(
        [
            capability::QUERY_CONNECTIONS,
            capability::QUERY_PORTAL_DEVICES,
        ]
        .map(String::from),
    );
    (svc, port, auth)
}

fn req<T>(body: T, role: Role) -> Request<T> {
    let mut req = Request::new(body);
    req.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().unwrap(),
    );
    req.extensions_mut().insert(PeerIdentity {
        user: OsUserId::UnixUid(role as u32),
        groups: vec![],
        pid: 1,
        session: None,
        elevated: false,
    });
    req
}

fn connections(epoch: u64) -> EndpointQueryRequest {
    EndpointQueryRequest {
        instance_id: INSTANCE.into(),
        peer_id: Some(3),
        kind: EndpointQueryKind::Connections as i32,
        expected_epoch: epoch,
    }
}

#[tokio::test]
async fn permission_is_checked_before_and_after_the_endpoint_read() {
    let (svc, mut port, auth) = setup();
    let denied = svc
        .query_endpoints(req(connections(7), Role::Viewer))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    assert!(port.commands.try_recv().is_err());
    let revoke = async {
        let Command::Diagnostic { reply, .. } = port.commands.recv().await.unwrap() else {
            panic!()
        };
        auth.invalidate();
        reply
            .send(Ok(QueryResponse {
                epoch: 7,
                result: Some(Data::Connections(ConnectionList::default())),
                ..Default::default()
            }))
            .unwrap();
    };
    let (out, ()) = tokio::join!(
        svc.query_endpoints(req(connections(7), Role::Control)),
        revoke
    );
    assert_eq!(out.unwrap_err().code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn changed_epoch_before_or_during_read_discards_the_result() {
    let (svc, mut port, _) = setup();
    let stale = svc
        .query_endpoints(req(connections(6), Role::Control))
        .await
        .unwrap_err();
    assert_eq!(
        ErrorDetail::decode(stale.details()).unwrap().code(),
        ErrorCode::InstanceBusy
    );
    assert!(port.commands.try_recv().is_err());
    let rotate = async {
        let Command::Diagnostic { reply, .. } = port.commands.recv().await.unwrap() else {
            panic!()
        };
        port.view.send_replace(at(8));
        reply
            .send(Ok(QueryResponse {
                epoch: 7,
                result: Some(Data::Connections(ConnectionList::default())),
                ..Default::default()
            }))
            .unwrap();
    };
    let (out, ()) = tokio::join!(
        svc.query_endpoints(req(connections(7), Role::Control)),
        rotate
    );
    assert_eq!(
        ErrorDetail::decode(out.unwrap_err().details())
            .unwrap()
            .code(),
        ErrorCode::InstanceBusy
    );
}
