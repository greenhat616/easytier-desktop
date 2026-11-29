mod common;
use common::*;
use etd_contract::{capability, v1::*};
use etd_host_core::stub::host_service_server::HostService;
use etd_sysfx::Ledger;
use futures_util::StreamExt;
use prost::Message;
use std::sync::atomic::Ordering;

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
    assert_eq!(detail.code(), ErrorCode::FeatureRejected);
    assert_eq!(detail.features, expected_features);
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
            capability::CONFIG_SECURE_MODE,
            capability::CONFIG_CREDENTIAL,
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
        &[capability::CONFIG_MANUAL_ROUTES],
        &synthetic,
    )
    .await;
}
