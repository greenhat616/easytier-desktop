mod common;
use common::*;
use etd_contract::{capability, v1::*};
use etd_host_core::stub::host_service_server::HostService;
use etd_sysfx::Ledger;
use futures_util::StreamExt;
use prost::Message;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn legacy_uri_edit_without_a_planned_generation_keeps_only_matching_userinfo() {
    use etd_sysfx::{Change, ChangeSet, RequestDigest, RequestRecord};
    use std::sync::Arc;
    let mut fixture = Fixture::new().await;
    let synthetic = uuid::Uuid::new_v4().to_string();
    let authenticated = format!("https://{synthetic}@relay.example.invalid/path");
    let clean = "https://relay.example.invalid/path";
    let instance = DesiredInstance {
        instance_id: INSTANCE.into(),
        spec: Some(NetworkSpec {
            network_name: "room".into(),
            peers: vec![authenticated.clone()],
            ..Default::default()
        }),
        desired: Desired::Stopped as i32,
    };
    let seed = fixture
        .ledger
        .commit(
            1,
            ChangeSet {
                request: RequestRecord {
                    request_id: "legacy-seed".into(),
                    caller: "fixture".into(),
                    digest: RequestDigest([0x44; 32]),
                },
                changes: vec![Change::PutInstance {
                    instance: Box::new(instance.clone()),
                    claims: vec![],
                }],
                generations: vec![],
            },
        )
        .await
        .unwrap();
    // The actual contract snapshot redaction, not a manually edited URI.
    fixture.port.view.send_modify(|view| {
        let snapshot = &mut Arc::make_mut(view).snapshot;
        snapshot.revision = seed.revision;
        snapshot.instances = vec![InstanceView {
            desired: Some(instance),
            status: None,
        }];
    });
    fixture.start_commands();
    let snapshot = fixture
        .service
        .snapshot(request(SnapshotRequest {}, Role::Viewer))
        .await
        .unwrap()
        .into_inner();
    let mut edit = snapshot.instances[0]
        .desired
        .as_ref()
        .unwrap()
        .spec
        .clone()
        .unwrap();
    assert!(edit.peers == [clean], "snapshot retained URI userinfo");
    edit.hostname = "renamed-computer".into();
    let apply = |request_id: &str, revision, spec| ApplyRequest {
        header: Some(MutationHeader {
            request_id: request_id.into(),
            expected_revision: revision,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(spec),
        desired: Desired::Stopped as i32,
        ..Default::default()
    };
    let accepted = fixture
        .service
        .apply(request(
            apply("legacy-edit", seed.revision, edit.clone()),
            Role::Control,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt
        .unwrap();
    let (_, stored) = fixture.ledger.desired().await.unwrap();
    assert!(stored[0].spec.as_ref().unwrap().peers == [authenticated]);
    // Explicit empty userinfo replaces rather than inherits stored authentication.
    let cleared = "https://@relay.example.invalid/path";
    edit.peers = vec![cleared.into()];
    let receipt = fixture
        .service
        .apply(request(
            apply("legacy-clear", accepted.revision, edit.clone()),
            Role::Control,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt
        .unwrap();
    let (_, stored) = fixture.ledger.desired().await.unwrap();
    assert!(
        stored[0].spec.as_ref().unwrap().peers == [cleared],
        "explicit clear retained authentication"
    );
    // A later redacted edit must not resurrect the earlier credential.
    edit.peers = vec![clean.into()];
    let receipt = fixture
        .service
        .apply(request(
            apply("legacy-edit-after-clear", receipt.revision, edit.clone()),
            Role::Control,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt
        .unwrap();
    let (_, stored) = fixture.ledger.desired().await.unwrap();
    assert!(stored[0].spec.as_ref().unwrap().peers == [cleared]);
    let different = "https://other.example.invalid/path";
    edit.peers = vec![different.into()];
    fixture
        .service
        .apply(request(
            apply("legacy-move", receipt.revision, edit),
            Role::Control,
        ))
        .await
        .unwrap();
    let (_, stored) = fixture.ledger.desired().await.unwrap();
    assert!(
        stored[0].spec.as_ref().unwrap().peers == [different],
        "changed endpoint retained URI userinfo"
    );
}

async fn assert_rejected(
    spec: NetworkSpec,
    marker: Vec<String>,
    expected_features: &[&str],
    synthetic_value: &str,
) {
    let mut fixture = Fixture::new().await;
    let plans = fixture.start_commands();
    let before = fixture.ledger.desired().await.unwrap();
    let request_id = "unsupported-config";
    let error = fixture
        .service
        .apply(request(
            ApplyRequest {
                header: Some(MutationHeader {
                    request_id: request_id.into(),
                    expected_revision: before.0,
                }),
                instance_id: INSTANCE.into(),
                spec: Some(spec),
                desired: Desired::Running as i32,
                understood_config_capabilities: marker,
            },
            Role::Control,
        ))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(error.details()).unwrap();
    if expected_features.is_empty() {
        assert_eq!(detail.code(), ErrorCode::InvalidSpec);
        assert!(detail.features.is_empty());
    } else {
        assert_eq!(detail.code(), ErrorCode::FeatureRejected);
        assert_eq!(detail.features, expected_features);
    }
    // Even invalid, secret-shaped input is never reflected in the status.
    assert!(!detail.message.contains(synthetic_value));
    assert!(!String::from_utf8_lossy(error.details()).contains(synthetic_value));
    assert_eq!(plans.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.ledger.desired().await.unwrap(), before);
    assert!(
        fixture
            .service
            .get_receipt(request(
                GetReceiptRequest {
                    request_id: request_id.into(),
                },
                Role::Control
            ))
            .await
            .unwrap()
            .into_inner()
            .receipt
            .is_none()
    );
    let snapshot = fixture
        .service
        .snapshot(request(SnapshotRequest {}, Role::Viewer))
        .await
        .unwrap()
        .into_inner();
    assert!(snapshot.instances.is_empty());
    // Rejection before planning means no generation/log source was created.
    let mut logs = fixture
        .service
        .stream_logs(request(
            StreamLogsRequest {
                instance_id: INSTANCE.into(),
                ..Default::default()
            },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(logs.next().await.is_none());
}

#[tokio::test]
async fn portal_generation_is_output_only_even_when_the_portal_is_disabled() {
    let marker = uuid::Uuid::new_v4().to_string();
    assert_rejected(
        NetworkSpec {
            vpn_portal: Some(PortalSpec {
                key_generation: 1,
                ..Default::default()
            }),
            ..Default::default()
        },
        vec![capability::CONFIG_VPN_PORTAL.into()],
        &[],
        &marker,
    )
    .await;
}

#[tokio::test]
async fn unproved_rows_with_understood_markers_never_reach_planning() {
    let marker = uuid::Uuid::new_v4().to_string();
    let declaration = AclDeclaration {
        name: "group".into(),
        secret: Some(marker.clone()),
        ..Default::default()
    };
    for (row, spec) in [
        (
            capability::CONFIG_ACL,
            NetworkSpec {
                acl: Some(AclPolicy::default()),
                ..Default::default()
            },
        ),
        (
            capability::CONFIG_ACL,
            NetworkSpec {
                acl: Some(AclPolicy {
                    declares: vec![declaration],
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            capability::CONFIG_VPN_PORTAL,
            NetworkSpec {
                vpn_portal: Some(PortalSpec::default()),
                ..Default::default()
            },
        ),
        (
            capability::CONFIG_DNS,
            NetworkSpec {
                magic_dns: true,
                dns: Some(DnsSpec::default()),
                ..Default::default()
            },
        ),
        (
            capability::CONFIG_CONSOLE_LOG_LEVEL,
            NetworkSpec {
                console_log_level: Some(0),
                ..Default::default()
            },
        ),
    ] {
        assert_rejected(spec, vec![row.into()], &[row], &marker).await;
    }
}

#[tokio::test]
async fn secure_mode_own_keys_are_rejected_before_planning() {
    let synthetic = uuid::Uuid::new_v4().to_string();
    assert_rejected(
        NetworkSpec {
            secure_mode: Some(SecureMode {
                key_source: Some(secure_mode::KeySource::OwnKeys(OwnKeys {
                    private_key: Some(synthetic.clone()),
                    public_key: Some(synthetic.clone()),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        },
        vec![],
        &[capability::CONFIG_SECURE_MODE],
        &synthetic,
    )
    .await;
}

#[tokio::test]
async fn credential_join_is_rejected_before_planning() {
    let synthetic = uuid::Uuid::new_v4().to_string();
    assert_rejected(
        NetworkSpec {
            secure_mode: Some(SecureMode {
                key_source: Some(secure_mode::KeySource::Credential(CredentialJoin {
                    secret: Some(synthetic.clone()),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        },
        vec![],
        &[
            capability::CONFIG_CREDENTIAL,
            capability::CONFIG_SECURE_MODE,
        ],
        &synthetic,
    )
    .await;
}

#[tokio::test]
async fn managed_credentials_are_rejected_before_planning() {
    let synthetic = uuid::Uuid::new_v4().to_string();
    assert_rejected(
        NetworkSpec {
            managed_credentials: Some(ManagedCredentials {
                values: vec![ManagedCredential {
                    credential_secret: Some(synthetic.clone()),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        },
        vec![],
        &[capability::CONFIG_MANAGED_CREDENTIALS],
        &synthetic,
    )
    .await;
}

#[tokio::test]
async fn marker_only_is_rejected_without_reflecting_unknown_names() {
    let synthetic = uuid::Uuid::new_v4().to_string();
    assert_rejected(
        NetworkSpec::default(),
        vec![capability::CONFIG_MANUAL_ROUTES.into(), synthetic.clone()],
        &[],
        &synthetic,
    )
    .await;
}

#[tokio::test]
async fn explicit_clear_requires_marker_and_receipt_precedes_current_capabilities() {
    use etd_core_api::{AdapterProfile, CoreDescriptor};
    use etd_host_core::core_store::{CoreUsage, VerifiedCore};
    use etd_testkit::fakes::store::FakeCoreStore;
    use std::sync::Arc;

    let store = Arc::new(FakeCoreStore::new(
        Some("profiled".into()),
        vec![VerifiedCore {
            binary: "fake".into(),
            descriptor: CoreDescriptor {
                version: "profiled".into(),
                proto_revision: "fake".into(),
            },
            sha256: [3; 32],
            usage: CoreUsage::Profiled(AdapterProfile {
                id: "fake".into(),
                deny_all_verified: false,
            }),
        }],
    ));
    // Batch B rows are proven for the exact release binary only (topic#118):
    // a profile that lists them for any other binary grants nothing.
    store.set_config_capabilities(
        "profiled",
        &[
            capability::CONFIG_STUN_SERVERS,
            capability::CONFIG_VPN_PORTAL,
            capability::CONFIG_DNS,
        ],
    );
    let mut fixture = Fixture::with_core_store(None, store.clone()).await;
    let welcome = fixture
        .service
        .handshake(request(
            Hello {
                major: etd_contract::VERSION_MAJOR,
                minor: etd_contract::VERSION_MINOR,
                ..Default::default()
            },
            Role::Control,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(
        welcome
            .capabilities
            .iter()
            .any(|row| row == capability::CONFIG_STUN_SERVERS)
    );
    for row in [capability::CONFIG_VPN_PORTAL, capability::CONFIG_DNS] {
        assert!(!welcome.capabilities.iter().any(|c| c == row), "{row}");
    }
    let cores = fixture
        .service
        .list_cores(request(ListCoresRequest {}, Role::Admin))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        cores.cores[0].config_capabilities,
        [capability::CONFIG_STUN_SERVERS]
    );
    let plans = fixture.start_commands();
    let mut body = ApplyRequest {
        header: Some(MutationHeader {
            request_id: "create-extended".into(),
            expected_revision: 1,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(NetworkSpec {
            stun_servers: Some(StringList::default()),
            ..Default::default()
        }),
        desired: Desired::Stopped as i32,
        understood_config_capabilities: vec![capability::CONFIG_STUN_SERVERS.into()],
    };
    let receipt = fixture
        .service
        .apply(request(body.clone(), Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(plans.load(Ordering::SeqCst), 1);
    body.understood_config_capabilities
        .push(capability::CONFIG_STUN_SERVERS.into());
    store.set_config_capabilities("profiled", &[]);
    // No row is reserved before submission any more: DNS is an ordinary
    // profile row (topic#118), so reusing an accepted request id with it is
    // RequestIdReused like any other changed body. The old body still replays.
    let mut reserved = body.clone();
    reserved.spec.as_mut().unwrap().magic_dns = true;
    reserved.spec.as_mut().unwrap().dns = Some(DnsSpec::default());
    reserved
        .understood_config_capabilities
        .push(capability::CONFIG_DNS.into());
    let reserved_body = reserved.clone();
    let refused = fixture
        .service
        .apply(request(reserved, Role::Control))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(refused.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::RequestIdReused);
    // A fresh request with DNS is refused by name: the profile now lists no
    // rows at all, so STUN is named as well.
    let mut fresh = reserved_body;
    fresh.header = Some(MutationHeader {
        request_id: "dns-unlisted".into(),
        expected_revision: 2,
    });
    let refused = fixture
        .service
        .apply(request(fresh, Role::Control))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(refused.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::FeatureRejected);
    assert_eq!(
        detail.features,
        [capability::CONFIG_DNS, capability::CONFIG_STUN_SERVERS]
    );
    let replay = fixture
        .service
        .apply(request(body, Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(replay, receipt);
    assert_eq!(plans.load(Ordering::SeqCst), 1);
    let before = fixture.ledger.desired().await.unwrap();
    let rejected = fixture
        .service
        .set_desired(request(
            SetDesiredRequest {
                header: Some(MutationHeader {
                    request_id: "resume-extended".into(),
                    expected_revision: before.0,
                }),
                instance_id: INSTANCE.into(),
                desired: Desired::Running as i32,
            },
            Role::Control,
        ))
        .await
        .unwrap_err();
    assert_eq!(code(rejected), ErrorCode::FeatureRejected);
    let rejected = fixture
        .service
        .select_core(request(
            SelectCoreRequest {
                header: Some(MutationHeader {
                    request_id: "select-incompatible".into(),
                    expected_revision: before.0,
                }),
                version: "profiled".into(),
            },
            Role::Admin,
        ))
        .await
        .unwrap_err();
    assert_eq!(code(rejected), ErrorCode::FeatureRejected);
    assert_eq!(fixture.ledger.desired().await.unwrap(), before);
    let mut clear = ApplyRequest {
        header: Some(MutationHeader {
            request_id: "clear-extended".into(),
            expected_revision: before.0,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(NetworkSpec::default()),
        desired: Desired::Stopped as i32,
        ..Default::default()
    };
    let error = fixture
        .service
        .apply(request(clear.clone(), Role::Control))
        .await
        .unwrap_err();
    assert_eq!(code(error), ErrorCode::FeatureRejected);
    assert_eq!(fixture.ledger.desired().await.unwrap(), before);
    clear.understood_config_capabilities = vec![capability::CONFIG_STUN_SERVERS.into()];
    fixture
        .service
        .apply(request(clear, Role::Control))
        .await
        .unwrap();
    let stored = fixture.ledger.desired().await.unwrap().1;
    assert!(stored[0].spec.as_ref().unwrap().stun_servers.is_none());
}

#[tokio::test]
async fn redacted_extended_edit_preserves_write_only_material() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use etd_core_api::{AdapterProfile, CoreDescriptor};
    use etd_host_core::core_store::{CoreUsage, VerifiedCore};
    use etd_testkit::fakes::store::FakeCoreStore;
    use std::sync::Arc;
    // ACL is proven for the exact release binary on the Linux x86_64 service
    // host only (topic#118); elsewhere the row is never offered.
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return;
    }
    const RELEASE: &str = "442d846bae32b644b42e69edbc15080c31ca0c5ae078e8e593d61b5ecf38114f";
    let store = Arc::new(FakeCoreStore::new(
        Some("2.7.1".into()),
        vec![VerifiedCore {
            binary: "fake".into(),
            descriptor: CoreDescriptor {
                version: "2.7.1".into(),
                proto_revision: "0d9c52b1".into(),
            },
            sha256: std::array::from_fn(|i| {
                u8::from_str_radix(&RELEASE[i * 2..i * 2 + 2], 16).unwrap()
            }),
            usage: CoreUsage::Profiled(AdapterProfile {
                id: "fake".into(),
                deny_all_verified: false,
            }),
        }],
    ));
    let rows = [
        capability::CONFIG_ACL,
        capability::CONFIG_SECURE_MODE,
        capability::CONFIG_MANAGED_CREDENTIALS,
    ];
    store.set_config_capabilities("2.7.1", &rows);
    let mut fixture = Fixture::with_core_store(None, store.clone()).await;
    fixture.start_commands();
    let spec = NetworkSpec {
        network_name: "room".into(),
        network_secret: Some(uuid::Uuid::new_v4().to_string()),
        acl: Some(AclPolicy {
            declares: vec![AclDeclaration {
                name: "members".into(),
                secret: Some(uuid::Uuid::new_v4().to_string()),
                secret_set: false,
            }],
            ..Default::default()
        }),
        secure_mode: Some(SecureMode {
            key_source: Some(secure_mode::KeySource::OwnKeys(OwnKeys {
                private_key: Some(
                    STANDARD.encode(std::array::from_fn::<_, 32, _>(|i| i as u8 + 1)),
                ),
                ..Default::default()
            })),
        }),
        managed_credentials: Some(ManagedCredentials {
            values: vec![ManagedCredential {
                credential_id: "entry".into(),
                credential_secret: Some(
                    STANDARD.encode(std::array::from_fn::<_, 32, _>(|i| i as u8 + 32)),
                ),
                ..Default::default()
            }],
        }),
        ..Default::default()
    };
    let apply = |request_id: &str, revision, spec| ApplyRequest {
        header: Some(MutationHeader {
            request_id: request_id.into(),
            expected_revision: revision,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(spec),
        desired: Desired::Stopped as i32,
        understood_config_capabilities: rows.iter().map(|row| (*row).into()).collect(),
    };
    let response = fixture
        .service
        .apply(request(apply("create", 1, spec.clone()), Role::Control))
        .await
        .unwrap()
        .into_inner();
    store.set_config_capabilities("2.7.1", &[]);
    let replay = fixture
        .service
        .apply(request(apply("create", 1, spec.clone()), Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response, replay);
    store.set_config_capabilities("2.7.1", &rows);
    let mut edit = spec.clone();
    edit.network_secret = None;
    edit.network_secret_set = true;
    etd_contract::redact_config_secrets(&mut edit);
    edit.hostname = "new-computer".into();
    fixture
        .service
        .apply(request(
            apply("edit", response.receipt.unwrap().revision, edit),
            Role::Control,
        ))
        .await
        .unwrap();
    let (revision, desired) = fixture.ledger.desired().await.unwrap();
    let mut unaware = apply("old-editor", revision, NetworkSpec::default());
    unaware
        .understood_config_capabilities
        .retain(|row| row != capability::CONFIG_ACL);
    let refused = fixture
        .service
        .apply(request(unaware, Role::Control))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(refused.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::FeatureRejected);
    assert_eq!(detail.features, [capability::CONFIG_ACL]);
    assert!(fixture.ledger.desired().await.unwrap().1 == desired);
    let mut expected = spec;
    expected.hostname = "new-computer".into();
    assert!(desired[0].spec.as_ref() == Some(&expected));
    expected.acl = None;
    let clear = apply("clear-acl", revision, expected);
    let first = fixture
        .service
        .apply(request(clear.clone(), Role::Control))
        .await
        .unwrap()
        .into_inner();
    let cleared = fixture.ledger.desired().await.unwrap();
    assert!(cleared.1[0].spec.as_ref().unwrap().acl.is_none());
    store.set_config_capabilities("2.7.1", &[]);
    let replay = fixture
        .service
        .apply(request(clear, Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(replay, first);
    assert!(fixture.ledger.desired().await.unwrap() == cleared);
}

#[tokio::test]
async fn acl_marker_replays_a_pre_upgrade_v3_receipt_only_for_the_original_request() {
    assert_v3_marker_replays(capability::CONFIG_ACL).await;
}

#[tokio::test]
async fn dns_marker_replays_a_pre_upgrade_v3_receipt_only_for_the_original_request() {
    assert_v3_marker_replays(capability::CONFIG_DNS).await;
}

async fn assert_v3_marker_replays(marker: &str) {
    use etd_ipc::OsUserId;
    use etd_sysfx::{ChangeSet, RequestDigest, RequestRecord};
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new().await;
    let caller = match peer(Role::Control).user {
        OsUserId::WindowsSid(sid) => sid.to_ascii_uppercase(),
        OsUserId::UnixUid(uid) => uid.to_string(),
        _ => unreachable!(),
    };
    let mut body = ApplyRequest {
        header: Some(MutationHeader {
            request_id: "prior-v3".into(),
            expected_revision: 1,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(NetworkSpec {
            peers: vec!["udp://192.0.2.1:1234".into()],
            ..Default::default()
        }),
        understood_config_capabilities: vec![marker.into()],
        ..Default::default()
    };
    // Reproduce the pre-upgrade wire bytes independently. With no secrets or
    // hints, the earlier canonical body is this single-marker protobuf verbatim.
    let mut hash = Sha256::new();
    hash.update(b"etd.v1/request/v3\0");
    for field in [b"Apply".as_slice(), caller.as_bytes()] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.update(1_u64.to_be_bytes());
    let wire = body.encode_to_vec();
    hash.update((wire.len() as u64).to_be_bytes());
    hash.update(wire);
    let old = fixture
        .ledger
        .commit(
            1,
            ChangeSet {
                request: RequestRecord {
                    request_id: "prior-v3".into(),
                    caller,
                    digest: RequestDigest(hash.finalize().into()),
                },
                changes: vec![],
                generations: vec![],
            },
        )
        .await
        .unwrap();
    let replay = fixture
        .service
        .apply(request(body.clone(), Role::Control))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(replay.receipt, Some(old));
    body.spec.as_mut().unwrap().hostname = "different".into();
    let err = fixture
        .service
        .apply(request(body, Role::Control))
        .await
        .unwrap_err();
    assert_eq!(code(err), ErrorCode::RequestIdReused);
}

#[tokio::test]
async fn clearing_stored_dns_requires_the_marker_but_no_kernel_capability() {
    assert_unproved_row_can_be_cleared(
        capability::CONFIG_DNS,
        NetworkSpec {
            dns: Some(DnsSpec {
                domain: Some("team.test".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await;
}

#[tokio::test]
async fn clearing_stored_console_level_requires_the_marker_but_no_kernel_capability() {
    assert_unproved_row_can_be_cleared(
        capability::CONFIG_CONSOLE_LOG_LEVEL,
        NetworkSpec {
            console_log_level: Some(KernelLogLevel::Debug as i32),
            ..Default::default()
        },
    )
    .await;
}

async fn assert_unproved_row_can_be_cleared(row: &str, spec: NetworkSpec) {
    use etd_sysfx::Change;
    use etd_testkit::conformance::ledger::changes;
    let mut fixture = Fixture::new().await;
    let saved = DesiredInstance {
        instance_id: INSTANCE.into(),
        desired: Desired::Stopped as i32,
        spec: Some(spec),
    };
    let revision = fixture
        .ledger
        .commit(
            1,
            changes(
                "seed-stored-row",
                1,
                vec![Change::PutInstance {
                    instance: Box::new(saved.clone()),
                    claims: vec![],
                }],
                vec![],
            ),
        )
        .await
        .unwrap()
        .revision;
    let plans = fixture.start_commands();
    let mut clear = ApplyRequest {
        header: Some(MutationHeader {
            request_id: "clear-row".into(),
            expected_revision: revision,
        }),
        instance_id: INSTANCE.into(),
        spec: Some(NetworkSpec::default()),
        desired: Desired::Stopped as i32,
        understood_config_capabilities: vec![],
    };
    let error = fixture
        .service
        .apply(request(clear.clone(), Role::Control))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(error.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::FeatureRejected);
    assert_eq!(detail.features, [row]);
    assert_eq!(plans.load(Ordering::SeqCst), 0);
    assert!(fixture.ledger.desired().await.unwrap() == (revision, vec![saved]));
    clear.understood_config_capabilities.push(row.into());
    fixture
        .service
        .apply(request(clear, Role::Control))
        .await
        .unwrap();
    let (after, desired) = fixture.ledger.desired().await.unwrap();
    assert_eq!(after, revision + 1);
    assert!(etd_contract::configured_capabilities(desired[0].spec.as_ref().unwrap()).is_empty());
    assert_eq!(plans.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dns_without_magic_dns_reports_invalid_spec() {
    let fixture = Fixture::new().await;
    let error = fixture
        .service
        .apply(request(
            ApplyRequest {
                spec: Some(NetworkSpec {
                    dns: Some(DnsSpec::default()),
                    ..Default::default()
                }),
                understood_config_capabilities: vec![capability::CONFIG_DNS.into()],
                ..Default::default()
            },
            Role::Control,
        ))
        .await
        .unwrap_err();
    let detail = ErrorDetail::decode(error.details()).unwrap();
    assert_eq!(detail.code(), ErrorCode::InvalidSpec);
    assert_eq!(detail.message, "dns: Magic DNS must be on");
}
