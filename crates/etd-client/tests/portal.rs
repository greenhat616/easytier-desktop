//! Batch B device operations against the in-memory scripted server.
mod common;

use common::*;
use etd_client::{CallError, ConfirmedMutation, HostClient};
use etd_contract::{
    ErrorCode, ErrorDetail, HostMode, Role, capability,
    v1::{ClaimPortalClientRequest, RegeneratePortalServerKeyRequest},
};
use etd_testkit::scripted_server::{ScriptedHost, rejection};
use tonic::Code;

fn portal_host() -> ScriptedHost {
    let host = ScriptedHost::start();
    host.set_capabilities(&[
        capability::INSTANCES,
        capability::CONFIG_VPN_PORTAL,
        capability::PORTAL_CLAIM_CLIENT,
        capability::PORTAL_REGENERATE_KEY,
    ]);
    host
}

fn claim(id: &str, revision: u64) -> ClaimPortalClientRequest {
    ClaimPortalClientRequest {
        header: header(id, revision),
        instance_id: "network".into(),
        expected_epoch: 7,
        device_name: "device".into(),
    }
}

fn rotate(id: &str, revision: u64) -> ConfirmedMutation {
    ConfirmedMutation::RegeneratePortalServerKey(RegeneratePortalServerKeyRequest {
        header: header(id, revision),
        instance_id: "network".into(),
        expected_key_generation: 2,
    })
}

#[tokio::test]
async fn claim_returns_configuration_exactly_once_and_redacts_debug() {
    let host = portal_host();
    let marker = uuid::Uuid::new_v4().to_string();
    host.set_portal_config("network", "device", marker.as_bytes().to_vec());
    let client = connected(&host).await;
    let request = claim("one", 0);
    let result = within(client.confirmed_claim_portal_client(client.connection(), request.clone()))
        .await
        .unwrap();
    assert_eq!(result.client_config_utf8, marker.as_bytes());
    assert!(!format!("{result:?}").contains(&marker));
    let receipt = result.receipt.unwrap();
    let replay = within(client.confirmed_claim_portal_client(client.connection(), request))
        .await
        .unwrap();
    assert_eq!(replay.receipt, Some(receipt));
    assert!(replay.client_config_utf8.is_empty());
    let second = within(client.confirmed_claim_portal_client(client.connection(), claim("two", 1)))
        .await
        .unwrap_err();
    assert!(
        matches!(second, CallError::Rejected(detail) if detail.code() == ErrorCode::PortalConfigConsumed)
    );
    assert_eq!(host.executed(), ["one"]);
}

#[tokio::test]
async fn a_lost_claim_reply_recovers_only_the_receipt_and_never_replays() {
    let host = portal_host();
    host.set_portal_config(
        "network",
        "device",
        uuid::Uuid::new_v4().to_string().into_bytes(),
    );
    let client = connected(&host).await;
    host.lose_next_reply("ClaimPortalClient");
    let result =
        within(client.confirmed_claim_portal_client(client.connection(), claim("lost", 0)))
            .await
            .unwrap();
    assert_eq!(result.receipt.unwrap().request_id, "lost");
    assert!(result.client_config_utf8.is_empty());
    assert_eq!(host.count("ClaimPortalClient"), 1);
    assert!(host.count("GetReceipt") >= 1);
    wait_connected(&client).await;
    let consumed =
        within(client.confirmed_claim_portal_client(client.connection(), claim("new", 1)))
            .await
            .unwrap_err();
    assert!(
        matches!(consumed, CallError::Rejected(detail) if detail.code() == ErrorCode::PortalConfigConsumed)
    );
    assert_eq!(host.executed(), ["lost"]);
}

#[tokio::test]
async fn a_dropped_claim_has_no_automatic_second_send() {
    let host = portal_host();
    let client = connected(&host).await;
    host.drop_next_request("ClaimPortalClient");
    let result =
        within(client.confirmed_claim_portal_client(client.connection(), claim("missing", 0)))
            .await;
    assert!(matches!(
        result,
        Err(CallError::Unavailable(_) | CallError::Transport(_))
    ));
    assert_eq!(host.count("ClaimPortalClient"), 1);
    assert!(host.executed().is_empty());
}

#[tokio::test]
async fn rotate_uses_the_confirmed_session_and_recovers_a_receipt() {
    let host = portal_host();
    let client = connected(&host).await;
    let other = connected(&host).await;
    let stale = other.connection();
    assert!(matches!(
        client
            .confirmed_mutation(stale.clone(), rotate("wrong", 0))
            .await,
        Err(CallError::SessionChanged)
    ));
    assert!(matches!(
        client
            .confirmed_claim_portal_client(stale, claim("wrong-claim", 0))
            .await,
        Err(CallError::SessionChanged)
    ));
    assert_eq!(host.count("RegeneratePortalServerKey"), 0);
    assert_eq!(host.count("ClaimPortalClient"), 0);
    host.lose_next_reply("RegeneratePortalServerKey");
    let receipt = within(client.confirmed_mutation(client.connection(), rotate("rotate", 0)))
        .await
        .unwrap();
    assert_eq!(receipt.request_id, "rotate");
    assert_eq!(host.count("RegeneratePortalServerKey"), 1);
    assert!(host.count("GetReceipt") >= 1);
}

#[tokio::test]
async fn device_rpcs_require_admin_privileged_1_2_and_both_capabilities() {
    for (minor, mode, role, proof) in [
        (1, HostMode::Service, Role::Admin, true),
        (2, HostMode::User, Role::Admin, true),
        (2, HostMode::Service, Role::Control, true),
        (2, HostMode::Service, Role::Admin, false),
    ] {
        let host = portal_host();
        host.edit_welcome(|welcome| {
            welcome.minor = minor;
            welcome.host_mode = mode as i32;
            welcome.role = role as i32;
            if !proof {
                welcome
                    .capabilities
                    .retain(|cap| cap != capability::CONFIG_VPN_PORTAL);
            }
        });
        let client = connected(&host).await;
        assert!(matches!(
            client
                .confirmed_claim_portal_client(client.connection(), claim("blocked", 0))
                .await,
            Err(CallError::Unsupported(_) | CallError::PermissionDenied { .. })
        ));
        assert!(matches!(
            client
                .confirmed_mutation(client.connection(), rotate("blocked-rotation", 0))
                .await,
            Err(CallError::Unsupported(_) | CallError::PermissionDenied { .. })
        ));
        assert_eq!(host.count("ClaimPortalClient"), 0);
        assert_eq!(host.count("RegeneratePortalServerKey"), 0);
    }
}

#[tokio::test]
async fn device_rpc_errors_never_copy_opaque_detail_strings() {
    let host = portal_host();
    let client = connected(&host).await;
    let marker = uuid::Uuid::new_v4().to_string();
    for method in ["ClaimPortalClient", "RegeneratePortalServerKey"] {
        host.fail_next(
            method,
            rejection(
                Code::FailedPrecondition,
                ErrorDetail {
                    code: ErrorCode::FeatureRejected as i32,
                    message: marker.clone(),
                    features: vec![marker.clone()],
                    instance_id: marker.clone(),
                    ..Default::default()
                },
            ),
        );
    }
    let claim_error = client
        .confirmed_claim_portal_client(client.connection(), claim("bad", 0))
        .await
        .unwrap_err();
    let rotate_error = client
        .confirmed_mutation(client.connection(), rotate("bad-rotation", 0))
        .await
        .unwrap_err();
    for error in [claim_error, rotate_error] {
        assert!(!format!("{error:?} {error}").contains(&marker));
        assert!(
            matches!(error, CallError::Rejected(detail) if detail.code() == ErrorCode::FeatureRejected && detail.features.is_empty() && detail.instance_id.is_empty())
        );
    }
}

#[tokio::test]
async fn only_a_claim_keeps_the_exact_removed_device_reason() {
    let host = portal_host();
    let client = connected(&host).await;
    for method in ["ClaimPortalClient", "RegeneratePortalServerKey"] {
        host.fail_next(
            method,
            rejection(
                Code::FailedPrecondition,
                ErrorDetail {
                    code: ErrorCode::FeatureRejected as i32,
                    features: vec!["portal_device=unknown".into()],
                    message: "opaque message".into(),
                    instance_id: "opaque id".into(),
                    ..Default::default()
                },
            ),
        );
    }
    let claim = client
        .confirmed_claim_portal_client(client.connection(), claim("removed", 0))
        .await
        .unwrap_err();
    let rotate = client
        .confirmed_mutation(client.connection(), rotate("rotation", 0))
        .await
        .unwrap_err();
    for (error, expected) in [(claim, true), (rotate, false)] {
        let CallError::Rejected(detail) = error else {
            panic!("expected typed rejection")
        };
        assert_eq!(
            etd_client::grpc::is_unknown_portal_device(&detail),
            expected
        );
        assert!(detail.instance_id.is_empty());
        assert_ne!(detail.message, "opaque message");
    }
}
