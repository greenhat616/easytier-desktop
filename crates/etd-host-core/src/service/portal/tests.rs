use super::*;
use crate::{
    api::{HostView, orchestrator_channel},
    auth::allow_list::AllowListAuthorizer,
    core_store::{CoreSelector, CoreStore, StoreError, VerifiedCore},
    stub::host_service_server::HostService,
};
use etd_contract::{VERSION_METADATA_KEY, v1::*, version_metadata_value};
use etd_ipc::{OsUserId, PeerIdentity};
use etd_sysfx::{
    sqlite::{OpenOptions, SqliteLedger},
    *,
};
use etd_testkit::conformance::ledger::{changes, plan_at, put};
use prost::Message;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const ID: &str = "3ce74f67-4c9b-4cbc-9e76-a7fadca72714";

struct UnusedStore;
#[async_trait::async_trait]
impl CoreStore for UnusedStore {
    async fn resolve(&self, _: &CoreSelector) -> Result<VerifiedCore, StoreError> {
        unreachable!()
    }
    async fn list(&self) -> Result<Vec<CoreEntry>, StoreError> {
        unreachable!()
    }
    async fn remove(&self, _: &str) -> Result<(), StoreError> {
        unreachable!()
    }
}

fn request<T>(body: T, uid: u32) -> Request<T> {
    let mut req = Request::new(body);
    req.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().unwrap(),
    );
    req.extensions_mut().insert(PeerIdentity {
        user: OsUserId::UnixUid(uid),
        groups: vec![],
        pid: 7,
        session: Some(1),
        elevated: true,
    });
    req
}

async fn seed(path: &Path) {
    let db = SqliteLedger::open(path, BootId("test".into()))
        .await
        .unwrap();
    let mut edit = put(ID, Desired::Running, &[]);
    let mut plan = plan_at(ID, 1, &[], 1);
    let Change::PutInstance { instance, .. } = &mut edit else {
        unreachable!()
    };
    instance.spec.as_mut().unwrap().vpn_portal = Some(PortalSpec {
        enabled: true,
        listen_socket: "10.0.0.1:51820".into(),
        devices: vec![PortalDevice {
            name: "phone".into(),
            virtual_ipv4_cidr: "10.0.0.2/32".into(),
            groups: vec![],
        }],
        key_generation: 0,
    });
    plan.inputs.spec = instance.spec.clone().unwrap();
    plan.inputs.privilege = Privilege::System;
    plan.inputs.guard = ManagementGuard::Fence;
    let mut fence = plan.effects[0].clone();
    fence.kind = EffectKind::LinuxFenceRule;
    fence.key = ObjectKey::Fence {
        container: "test".into(),
        rule: "test".into(),
        port: 10001,
    };
    plan.effects.push(fence);
    db.commit(0, changes("start", 1, vec![edit], vec![plan]))
        .await
        .unwrap();
    for e in db.open_effects(&ScopeFilter::all()).await.unwrap() {
        db.transition(&e.id, EffectState::Applied, None)
            .await
            .unwrap();
    }
    db.close().await.unwrap();
}

fn roles() -> Vec<AllowEntry> {
    [(7, Role::Admin), (8, Role::Admin), (9, Role::Viewer)]
        .into_iter()
        .map(|(uid, role)| AllowEntry {
            principal: Some(OsPrincipal {
                id: Some(os_principal::Id::UnixUid(uid)),
            }),
            role: role as i32,
            ..Default::default()
        })
        .collect()
}

async fn service(
    path: &Path,
    read_only: bool,
    revoke_at_commit: bool,
) -> (ContractService, Arc<AtomicUsize>, Arc<SqliteLedger>) {
    let auth = Arc::new(AllowListAuthorizer::new(HostMode::Service, None));
    auth.replace(roles());
    let on_commit = auth.clone();
    let db = SqliteLedger::open_with_options(
        path,
        BootId("test".into()),
        OpenOptions {
            read_only,
            commit_observer: Some(Arc::new(move |stage| {
                if revoke_at_commit && stage == sqlite::CommitStage::Committed {
                    on_commit.invalidate();
                }
            })),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let db = Arc::new(db);
    let (handle, mut port) = orchestrator_channel(
        16,
        HostView {
            seq: 0,
            snapshot: HostSnapshot {
                phase: HostPhase::Serving as i32,
                ..Default::default()
            },
        },
    );
    let mut service = ContractService::new(
        HostMode::Service,
        db.clone(),
        InstallKey([3; 32]),
        auth,
        Arc::new(UnusedStore),
        handle,
        vec![],
        16,
    );
    // Exercise admission against a simulated proof; production construction
    // removes unproved capabilities even when requested by the composition root.
    Arc::get_mut(&mut service.inner)
        .unwrap()
        .capabilities
        .push(capability::PORTAL_CLAIM_CLIENT.into());
    let reads = Arc::new(AtomicUsize::new(0));
    let n = reads.clone();
    tokio::spawn(async move {
        while let Some(cmd) = port.commands.recv().await {
            if let Command::PortalClient { reply, .. } = cmd {
                n.fetch_add(1, Ordering::SeqCst);
                let _ = reply.send(Ok((
                    1,
                    etd_core_api::PortalClientFile::new(b"synthetic device file".to_vec()),
                )));
            }
        }
    });
    (service, reads, db)
}

fn claim() -> ClaimPortalClientRequest {
    ClaimPortalClientRequest {
        header: Some(MutationHeader {
            request_id: "issue".into(),
            expected_revision: 1,
        }),
        instance_id: ID.into(),
        expected_epoch: 1,
        device_name: "phone".into(),
    }
}

#[tokio::test]
async fn private_bytes_released_once_after_commit_and_only_to_request_owner() {
    let path =
        std::env::temp_dir().join(format!("etd-portal-test-{}.sqlite", uuid::Uuid::new_v4()));
    seed(&path).await;
    let (ro, reads, db) = service(&path, true, false).await;
    assert!(ro.claim_device(request(claim(), 7)).await.is_err());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    drop(ro);
    Arc::into_inner(db).unwrap().close().await.unwrap();
    let (svc, reads, db) = service(&path, false, false).await;
    assert!(svc.claim_device(request(claim(), 9)).await.is_err());
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    let (a, b) = tokio::join!(
        svc.claim_device(request(claim(), 7)),
        svc.claim_device(request(claim(), 7))
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.receipt, b.receipt);
    assert_eq!(
        [a.client_config_utf8.len(), b.client_config_utf8.len()]
            .into_iter()
            .filter(|n| *n > 0)
            .count(),
        1
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert!(svc.claim_device(request(claim(), 8)).await.is_err());
    let mut second = claim();
    second.header = Some(MutationHeader {
        request_id: "again".into(),
        expected_revision: 2,
    });
    let err = svc.claim_device(request(second, 7)).await.unwrap_err();
    assert_eq!(
        ErrorDetail::decode(err.details()).unwrap().code(),
        ErrorCode::PortalConfigConsumed
    );
    let receipt = || GetReceiptRequest {
        request_id: "issue".into(),
    };
    assert!(
        svc.get_receipt(request(receipt(), 9))
            .await
            .unwrap()
            .into_inner()
            .receipt
            .is_none()
    );
    assert_eq!(
        svc.get_receipt(request(receipt(), 8))
            .await
            .unwrap()
            .into_inner()
            .receipt,
        a.receipt
    );
    drop(svc);
    Arc::into_inner(db).unwrap().close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn revocation_after_durable_claim_discards_file_and_replay_returns_only_receipt() {
    let path =
        std::env::temp_dir().join(format!("etd-portal-test-{}.sqlite", uuid::Uuid::new_v4()));
    seed(&path).await;
    let (svc, reads, db) = service(&path, false, true).await;
    let revoked = svc.claim_device(request(claim(), 7)).await.unwrap_err();
    assert_eq!(revoked.code(), tonic::Code::PermissionDenied);
    svc.inner.authorizer.replace(roles());
    let replay = svc.claim_device(request(claim(), 7)).await.unwrap();
    assert!(replay.receipt.is_some());
    assert!(replay.client_config_utf8.is_empty());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    drop(svc);
    Arc::into_inner(db).unwrap().close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn claim_for_a_device_not_in_the_configuration_names_it_unknown() {
    let path =
        std::env::temp_dir().join(format!("etd-portal-test-{}.sqlite", uuid::Uuid::new_v4()));
    seed(&path).await;
    let (svc, reads, db) = service(&path, false, false).await;
    let mut removed = claim();
    removed.device_name = "laptop".into();
    let err = svc.claim_device(request(removed, 7)).await.unwrap_err();
    let detail = ErrorDetail::decode(err.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::FeatureRejected);
    assert_eq!(detail.features, [super::PORTAL_DEVICE_UNKNOWN]);
    // Refused before the kernel is asked and before anything is recorded.
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert!(svc.claim_device(request(claim(), 7)).await.is_ok());
    drop(svc);
    Arc::into_inner(db).unwrap().close().await.unwrap();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn rotation_checks_the_selected_profile_before_mutating_but_replays_a_committed_receipt() {
    use std::sync::atomic::AtomicBool;
    struct Profile(AtomicBool);
    #[async_trait::async_trait]
    impl crate::service::PortableProfiles for Profile {
        async fn verified(
            &self,
            version: Option<String>,
        ) -> Result<(VerifiedCore, CoreEntry), StoreError> {
            assert_eq!(version.as_deref(), Some("selected"));
            let core = VerifiedCore {
                binary: "inert".into(),
                descriptor: etd_core_api::CoreDescriptor {
                    version: "selected".into(),
                    proto_revision: "test".into(),
                },
                sha256: [0; 32],
                usage: crate::core_store::CoreUsage::Profiled(etd_core_api::AdapterProfile {
                    id: "fixture".into(),
                    deny_all_verified: false,
                }),
            };
            let mut entry = CoreEntry {
                version: "selected".into(),
                support: CoreSupport::Profiled as i32,
                ..Default::default()
            };
            if self.0.load(Ordering::SeqCst) {
                entry
                    .operation_capabilities
                    .push(capability::PORTAL_REGENERATE_KEY.into());
            }
            Ok((core, entry))
        }
    }

    let path =
        std::env::temp_dir().join(format!("etd-portal-test-{}.sqlite", uuid::Uuid::new_v4()));
    seed(&path).await;
    let (mut svc, _, db) = service(&path, false, false).await;
    let id = etd_contract::InstanceId(ID.into());
    db.commit(
        1,
        changes(
            "stop",
            2,
            vec![
                Change::SetDesired {
                    instance: id.clone(),
                    desired: Desired::Stopped,
                },
                Change::SelectCore(Some("selected".into())),
            ],
            vec![],
        ),
    )
    .await
    .unwrap();
    for effect in db.open_effects(&ScopeFilter::all()).await.unwrap() {
        db.transition(&effect.id, EffectState::Reclaimed, None)
            .await
            .unwrap();
    }
    let before = db.desired().await.unwrap();
    let generation = db.portal_key(&id).await.unwrap().unwrap().generation;
    let portal = before.1[0]
        .spec
        .as_ref()
        .unwrap()
        .vpn_portal
        .as_ref()
        .unwrap();
    assert_eq!(portal.devices.len(), 1);
    let (handle, _port) = orchestrator_channel(
        4,
        HostView {
            seq: 0,
            snapshot: HostSnapshot {
                phase: HostPhase::Serving as i32,
                instances: vec![InstanceView {
                    desired: Some(before.1[0].clone()),
                    status: Some(InstanceStatus {
                        state: InstanceState::Stopped as i32,
                        ..Default::default()
                    }),
                }],
                ..Default::default()
            },
        },
    );
    let profile = Arc::new(Profile(AtomicBool::new(false)));
    let inner = Arc::get_mut(&mut svc.inner).unwrap();
    inner.handle = handle;
    inner
        .capabilities
        .push(capability::PORTAL_REGENERATE_KEY.into());
    inner.portable_profiles = Some(profile.clone());
    let rotation = RegeneratePortalServerKeyRequest {
        header: Some(MutationHeader {
            request_id: "rotate".into(),
            expected_revision: before.0,
        }),
        instance_id: ID.into(),
        expected_key_generation: generation,
    };
    let denied = svc
        .rotate_portal(request(rotation.clone(), 7))
        .await
        .unwrap_err();
    assert_eq!(
        ErrorDetail::decode(denied.details()).unwrap().code(),
        ErrorCode::FeatureRejected
    );
    assert_eq!(db.desired().await.unwrap(), before);
    assert_eq!(
        db.portal_key(&id).await.unwrap().unwrap().generation,
        generation
    );
    profile.0.store(true, Ordering::SeqCst);
    let receipt = svc
        .rotate_portal(request(rotation.clone(), 7))
        .await
        .unwrap()
        .receipt
        .unwrap();
    profile.0.store(false, Ordering::SeqCst);
    let replay = svc.rotate_portal(request(rotation, 7)).await.unwrap();
    assert_eq!(replay.receipt, Some(receipt));
    let after = db.desired().await.unwrap();
    let rotated = db.portal_key(&id).await.unwrap().unwrap().generation;
    assert_eq!(after.0, before.0 + 1);
    let denied = svc
        .rotate_portal(request(
            RegeneratePortalServerKeyRequest {
                header: Some(MutationHeader {
                    request_id: "new-rotation".into(),
                    expected_revision: after.0,
                }),
                instance_id: ID.into(),
                expected_key_generation: rotated,
            },
            7,
        ))
        .await
        .unwrap_err();
    assert_eq!(
        ErrorDetail::decode(denied.details()).unwrap().code(),
        ErrorCode::FeatureRejected
    );
    assert_eq!(db.desired().await.unwrap(), after);
    assert_eq!(
        db.portal_key(&id).await.unwrap().unwrap().generation,
        rotated
    );
    drop(svc);
    Arc::into_inner(db).unwrap().close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}
