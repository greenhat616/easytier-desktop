use super::*;
use crate::{
    api::{HostView, orchestrator_channel},
    core_store::{CoreUsage, StoreError, VerifiedCore},
};
use etd_sysfx::{Credential, EffectState, Observation, ScopeFilter};
use etd_testkit::{
    conformance::ledger::{changes, plan_at, put},
    fakes::ledger::MemoryLedger,
};
use std::sync::atomic::AtomicUsize;

const ID: &str = "16b11e82-12df-41a6-a67c-d0ff7240f857";
const STOPPED: &str = "38b66bb1-87e7-4118-860a-e16b59a74f69";
struct Profile;
#[async_trait::async_trait]
impl CoreStore for Profile {
    async fn list(&self) -> Result<Vec<CoreEntry>, StoreError> {
        unreachable!("preview may only access the cache")
    }
    async fn resolve(&self, _: &CoreSelector) -> Result<VerifiedCore, StoreError> {
        unreachable!("preview must not launch identification")
    }
    async fn remove(&self, _: &str) -> Result<(), StoreError> {
        unreachable!()
    }
}
struct SelectedProfile(AtomicBool);
#[async_trait::async_trait]
impl PortableProfiles for SelectedProfile {
    async fn verified(
        &self,
        selected: Option<String>,
    ) -> Result<(VerifiedCore, CoreEntry), StoreError> {
        assert_eq!(selected.as_deref(), Some("selected"));
        if !self.0.load(Ordering::SeqCst) {
            return Err(StoreError::NoProfile {
                version: "selected".into(),
            });
        }
        Ok(fixture_profile("selected"))
    }
}
fn fixture_profile(version: &str) -> (VerifiedCore, CoreEntry) {
    let (revision, profile_id) = if version == "2.7.1" {
        ("0d9c52b1", "2.7.1-0d9c52b")
    } else {
        ("test", "test")
    };
    (
        VerifiedCore {
            binary: "core".into(),
            descriptor: etd_core_api::CoreDescriptor {
                version: version.into(),
                proto_revision: revision.into(),
            },
            sha256: [0; 32],
            usage: CoreUsage::Profiled(etd_core_api::AdapterProfile {
                id: profile_id.into(),
                deny_all_verified: false,
            }),
        },
        CoreEntry {
            version: version.into(),
            proto_revision: revision.into(),
            support: CoreSupport::Profiled as i32,
            operation_capabilities: vec![capability::RUNTIME_HOSTNAME.into()],
            ..Default::default()
        },
    )
}
fn request<T>(body: T, role: Role) -> Request<T> {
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
        elevated: role == Role::Admin,
    });
    req
}
async fn runtime_service(
    version: &str,
    spec: NetworkSpec,
) -> (
    ContractService,
    Arc<MemoryLedger>,
    crate::api::OrchestratorPort,
) {
    let mut plan = plan_at(ID, 1, &[], 1);
    let (core, _) = fixture_profile(version);
    let CoreUsage::Profiled(profile) = core.usage else {
        unreachable!()
    };
    plan.inputs.core.version = core.descriptor.version;
    plan.inputs.core.proto_revision = core.descriptor.proto_revision;
    plan.inputs.core.profile = Some(profile.id);
    plan.inputs.spec = spec.clone();
    plan.inputs.guard = etd_sysfx::ManagementGuard::Fence;
    plan.inputs.privilege = etd_sysfx::Privilege::System;
    let running = Change::PutInstance {
        instance: Box::new(DesiredInstance {
            instance_id: ID.into(),
            desired: Desired::Running as i32,
            spec: Some(spec),
        }),
        claims: vec![],
    };
    let db = Arc::new(MemoryLedger::default());
    db.commit(
        0,
        changes(
            "start",
            1,
            vec![
                running,
                put(STOPPED, Desired::Stopped, &[]),
                Change::SelectCore(Some("selected".into())),
            ],
            vec![plan],
        ),
    )
    .await
    .unwrap();
    let effect = db
        .open_effects(&ScopeFilter::all())
        .await
        .unwrap()
        .remove(0);
    db.transition(
        &effect.id,
        EffectState::Applied,
        Some(Observation {
            credential: Some(Credential::Process {
                pid: 42,
                start_token: "synthetic".into(),
            }),
            key: Some(effect.key),
            observed_at: jiff::Timestamp::UNIX_EPOCH,
            detail: None,
        }),
    )
    .await
    .unwrap();
    let auth = Arc::new(AllowListAuthorizer::new(HostMode::Service, None));
    auth.replace(
        [Role::Control, Role::Viewer, Role::Admin]
            .into_iter()
            .map(|r| AllowEntry {
                principal: Some(OsPrincipal {
                    id: Some(os_principal::Id::UnixUid(r as u32)),
                }),
                role: r as i32,
                ..Default::default()
            })
            .collect(),
    );
    let (handle, port) = orchestrator_channel(
        16,
        HostView {
            seq: 1,
            snapshot: HostSnapshot {
                phase: HostPhase::Serving as i32,
                instances: vec![InstanceView {
                    status: Some(InstanceStatus {
                        instance_id: ID.into(),
                        epoch: 1,
                        state: InstanceState::ReadyFull as i32,
                        management: ManagementAccess::Available as i32,
                        core_version: version.into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            },
        },
    );
    let svc = ContractService::new(
        HostMode::Service,
        db.clone(),
        InstallKey([3; 32]),
        auth,
        Arc::new(Profile),
        handle,
        vec![],
        16,
    );
    (svc, db, port)
}

#[tokio::test]
async fn rpc_preview_is_pure_and_only_the_durable_submission_can_dispatch() {
    let (svc, db, mut port) = runtime_service(
        "fixture",
        NetworkSpec {
            network_name: ID.into(),
            ..Default::default()
        },
    )
    .await;
    let mut svc = svc.with_memory_only_patch_profiles(&["test"]);
    let proposed = ApplyRequest {
        instance_id: ID.into(),
        header: Some(MutationHeader {
            request_id: "rename".into(),
            expected_revision: 1,
        }),
        spec: Some(NetworkSpec {
            network_name: ID.into(),
            hostname: "new-host".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let preview = ValidateApplyRequest {
        instance_id: ID.into(),
        spec: proposed.spec.clone(),
        expected_revision: 1,
        ..Default::default()
    };
    let runtime = ApplyRuntimeRequest {
        proposed: Some(proposed),
        expected_epoch: 1,
    };
    assert!(
        svc.validate_apply(request(preview.clone(), Role::Admin))
            .await
            .is_err()
    );
    Arc::get_mut(&mut svc.inner)
        .unwrap()
        .capabilities
        .extend(ROWS.iter().map(|r| r.to_string()));
    // No actor is serving commands yet. The store methods panic if consulted.
    let stopped = ValidateApplyRequest {
        instance_id: STOPPED.into(),
        spec: Some(NetworkSpec {
            network_name: STOPPED.into(),
            hostname: "changed".into(),
            ..Default::default()
        }),
        expected_revision: 1,
        ..Default::default()
    };
    let selected = Arc::new(SelectedProfile(AtomicBool::new(false)));
    Arc::get_mut(&mut svc.inner).unwrap().portable_profiles = Some(selected.clone());
    let cold = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        svc.validate_apply(request(stopped.clone(), Role::Control)),
    )
    .await
    .unwrap()
    .unwrap()
    .into_inner();
    assert_eq!(cold.mode(), ChangeMode::Restart);
    assert_eq!(cold.epoch, 0);
    assert_eq!(cold.changed_paths, ["hostname"]);
    let worker_db = db.clone();
    let writes = Arc::new(AtomicUsize::new(0));
    let counted = writes.clone();
    let (ready, pending) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    let worker = tokio::spawn(async move {
        let mut gate = Some((ready, resume));
        while let Some(cmd) = port.commands.recv().await {
            match cmd {
                Command::RunningRuntimeProfile { reply, .. } => {
                    let _ = reply.send(Ok(fixture_profile("fixture")));
                }
                Command::PreviewRuntime {
                    instance,
                    epoch,
                    core,
                    reply,
                    probe,
                    spec,
                } => {
                    if instance.as_str() == STOPPED {
                        assert_eq!(epoch, None);
                        assert!(probe.is_none());
                        assert_eq!(core.descriptor.version, "selected");
                    } else {
                        assert_eq!(epoch, Some(Epoch(1)));
                        assert_eq!(core.descriptor.version, "fixture");
                    }
                    let result = if instance.as_str() == STOPPED && spec.hostname == "claimed" {
                        Err(ErrorDetail {
                            code: ErrorCode::SingleWriterTaken as i32,
                            ..Default::default()
                        })
                    } else if matches!(probe.as_deref(), Some(etd_core_api::RuntimeEdit::Hostname(name)) if name == "unobservable")
                    {
                        Err(ErrorDetail {
                            code: ErrorCode::ManagementUnavailable as i32,
                            ..Default::default()
                        })
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                Command::Committed { .. } => {}
                Command::RealizeRuntime {
                    epoch,
                    ticket,
                    reply,
                    ..
                } => {
                    assert_eq!(epoch, Epoch(1));
                    assert_eq!(
                        worker_db
                            .runtime_status(&ticket, None)
                            .await
                            .unwrap()
                            .unwrap()
                            .state(),
                        Realization::Pending
                    );
                    counted.fetch_add(1, Ordering::SeqCst);
                    let (ready, resume) = gate.take().expect("single dispatch");
                    ready.send(()).unwrap();
                    resume.await.unwrap();
                    let _ = reply.send(Ok(()));
                }
                _ => panic!("unexpected mutation or start"),
            }
        }
    });
    selected.0.store(true, Ordering::SeqCst);
    let warm = svc
        .validate_apply(request(stopped.clone(), Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(warm.mode(), ChangeMode::Stopped);
    assert_eq!(warm.changed_paths, ["hostname"]);
    assert_eq!(warm.epoch, 0);
    let mut claimed = stopped.clone();
    claimed.spec.as_mut().unwrap().hostname = "claimed".into();
    let claimed = svc
        .validate_apply(request(claimed, Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(claimed.mode(), ChangeMode::Restart);
    let mut unchanged = stopped;
    unchanged.spec.as_mut().unwrap().hostname.clear();
    let unchanged = svc
        .validate_apply(request(unchanged, Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(unchanged.mode(), ChangeMode::NoChange);
    assert!(unchanged.changed_paths.is_empty());
    assert_eq!(writes.load(Ordering::SeqCst), 0);
    assert_eq!(db.desired().await.unwrap().0, 1);
    let mut ambiguous = preview.clone();
    ambiguous.spec.as_mut().unwrap().hostname = "unobservable".into();
    assert_eq!(
        svc.validate_apply(request(ambiguous.clone(), Role::Control))
            .await
            .unwrap()
            .into_inner()
            .mode(),
        ChangeMode::Restart
    );
    let mut strict = runtime.clone();
    strict.proposed.as_mut().unwrap().spec = ambiguous.spec;
    assert!(
        svc.apply_runtime(request(strict, Role::Control))
            .await
            .is_err()
    );
    let result = svc
        .validate_apply(request(preview, Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(result.mode(), ChangeMode::Live);
    assert_eq!(result.changed_paths, ["hostname"]);
    assert_eq!(db.desired().await.unwrap().0, 1);
    assert_eq!(writes.load(Ordering::SeqCst), 0);
    assert!(
        svc.apply_runtime(request(runtime.clone(), Role::Viewer))
            .await
            .is_err()
    );
    let mut stale = runtime.clone();
    stale.expected_epoch = 2;
    assert!(
        svc.apply_runtime(request(stale, Role::Control))
            .await
            .is_err()
    );
    let receipt = svc
        .apply_runtime(request(runtime.clone(), Role::Control))
        .await
        .unwrap()
        .into_inner()
        .receipt
        .unwrap();
    pending.await.unwrap();
    let read = |role| {
        svc.change_status(request(
            ChangeStatusRequest {
                ticket: receipt.ticket.clone(),
            },
            role,
        ))
    };
    assert_eq!(
        read(Role::Control).await.unwrap().into_inner().state(),
        Realization::Pending
    );
    assert!(read(Role::Viewer).await.is_err());
    assert_eq!(
        svc.apply_runtime(request(runtime.clone(), Role::Control))
            .await
            .unwrap()
            .into_inner()
            .receipt,
        Some(receipt.clone())
    );
    let mut different = runtime;
    different
        .proposed
        .as_mut()
        .unwrap()
        .spec
        .as_mut()
        .unwrap()
        .hostname = "mismatch".into();
    assert!(
        svc.apply_runtime(request(different, Role::Control))
            .await
            .is_err()
    );
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while read(Role::Admin).await.unwrap().into_inner().state() != Realization::Verified {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(db.desired().await.unwrap().0, 2);
    drop(svc);
    worker.await.unwrap();
}

#[tokio::test]
async fn bundled_release_rejects_persisting_patches_before_commit() {
    let base = NetworkSpec {
        network_name: ID.into(),
        acl: Some(AclPolicy::default()),
        vpn_portal: Some(PortalSpec {
            enabled: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (svc, db, mut port) = runtime_service("2.7.1", base.clone()).await;
    let config_rows = [
        capability::CONFIG_ACL,
        capability::CONFIG_VPN_PORTAL,
        capability::CONFIG_CONSOLE_LOG_LEVEL,
    ]
    .map(str::to_owned)
    .to_vec();
    let capabilities = config_rows.clone();
    // A different profile can patch in memory; the running release cannot.
    let mut svc = svc.with_memory_only_patch_profiles(&["test"]);
    Arc::get_mut(&mut svc.inner)
        .unwrap()
        .capabilities
        .extend(ROWS.iter().map(|r| r.to_string()));
    let worker = tokio::spawn(async move {
        while let Some(cmd) = port.commands.recv().await {
            match cmd {
                Command::RunningRuntimeProfile { reply, .. } => {
                    let (core, mut entry) = fixture_profile("2.7.1");
                    entry.config_capabilities.clone_from(&capabilities);
                    entry.operation_capabilities = ROWS.iter().map(|r| r.to_string()).collect();
                    let _ = reply.send(Ok((core, entry)));
                }
                Command::PreviewRuntime { probe, reply, .. } => {
                    assert!(probe.is_none());
                    let _ = reply.send(Ok(()));
                }
                _ => panic!("unexpected dispatch on the bundled release"),
            }
        }
    });
    let mut acl = base.clone();
    acl.acl.as_mut().unwrap().members.push("office".into());
    let mut portal = base.clone();
    portal
        .vpn_portal
        .as_mut()
        .unwrap()
        .devices
        .push(PortalDevice {
            name: "device".into(),
            virtual_ipv4_cidr: "192.0.2.5/32".into(),
            groups: vec![],
        });
    let hostname = NetworkSpec {
        hostname: "new-host".into(),
        ..base.clone()
    };
    let tcp = NetworkSpec {
        port_forwards: vec![PortForward {
            protocol: TransportProtocol::Tcp as i32,
            bind: "127.0.0.1:22001".into(),
            destination: "192.0.2.10:80".into(),
        }],
        ..base.clone()
    };
    let rename = NetworkSpec {
        display_name: "label".into(),
        ..base.clone()
    };
    let log = NetworkSpec {
        console_log_level: Some(KernelLogLevel::Info as i32),
        ..base.clone()
    };
    for (name, spec, mode) in [
        ("hostname", hostname, ChangeMode::Restart),
        ("tcp", tcp, ChangeMode::Restart),
        ("acl", acl, ChangeMode::Restart),
        ("portal", portal, ChangeMode::Restart),
        ("display", rename, ChangeMode::Live),
        ("log", log, ChangeMode::DeferredNextEpoch),
        ("noop", base, ChangeMode::NoChange),
    ] {
        let preview = ValidateApplyRequest {
            expected_revision: 1,
            instance_id: ID.into(),
            spec: Some(spec.clone()),
            understood_config_capabilities: config_rows.clone(),
        };
        assert_eq!(
            svc.validate_apply(request(preview, Role::Control))
                .await
                .unwrap()
                .into_inner()
                .mode(),
            mode,
            "{name}"
        );
        if mode == ChangeMode::Restart {
            let strict = ApplyRuntimeRequest {
                expected_epoch: 1,
                proposed: Some(ApplyRequest {
                    header: Some(MutationHeader {
                        request_id: name.into(),
                        expected_revision: 1,
                    }),
                    spec: Some(spec),
                    instance_id: ID.into(),
                    understood_config_capabilities: config_rows.clone(),
                    ..Default::default()
                }),
            };
            let err = svc
                .apply_runtime(request(strict, Role::Control))
                .await
                .unwrap_err();
            assert_eq!(
                ErrorDetail::decode(err.details()).unwrap().code(),
                ErrorCode::FeatureRejected
            );
            assert!(db.receipt(&RequestId(name.into())).await.unwrap().is_none());
        }
    }
    assert_eq!(db.desired().await.unwrap().0, 1);
    drop(svc);
    worker.await.unwrap();
}
