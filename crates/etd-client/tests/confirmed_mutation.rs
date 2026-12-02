//! Confirmed administrative mutations never migrate to a later transport.
mod common;

use common::*;
use etd_client::{CallError, ConfirmedMutation, ConnectionState, HostClient};
use etd_contract::v1::{
    PurgeAllDataRequest, ResolveCandidatesRequest, SelectCoreRequest, SetAllowListRequest,
};
use etd_testkit::scripted_server::ScriptedHost;

fn mutations(revision: u64) -> [(&'static str, ConfirmedMutation); 4] {
    [
        (
            "SetAllowList",
            ConfirmedMutation::SetAllowList(SetAllowListRequest {
                header: header("allow", revision),
                ..Default::default()
            }),
        ),
        (
            "SelectCore",
            ConfirmedMutation::SelectCore(SelectCoreRequest {
                header: header("core", revision + 1),
                ..Default::default()
            }),
        ),
        (
            "ResolveCandidates",
            ConfirmedMutation::ResolveCandidates(ResolveCandidatesRequest {
                header: header("resolve", revision + 2),
                ..Default::default()
            }),
        ),
        (
            "PurgeAllData",
            ConfirmedMutation::PurgeAllData(PurgeAllDataRequest {
                header: header("purge", revision + 3),
                confirm: true,
            }),
        ),
    ]
}

#[tokio::test]
async fn confirmed_mutations_execute_on_the_observed_session() {
    let host = ScriptedHost::start();
    let client = connected(&host).await;
    let observed = client.connection();
    for (method, request) in mutations(0) {
        let receipt = within(client.confirmed_mutation(observed.clone(), request))
            .await
            .unwrap();
        assert_eq!(host.count(method), 1, "{method}");
        assert_eq!(host.revision(), receipt.revision);
    }
    assert_eq!(host.executed(), ["allow", "core", "resolve", "purge"]);
    assert_eq!(host.dials().len(), 1);
}

#[tokio::test]
async fn same_host_reconnect_refuses_every_stale_confirmation() {
    let host = ScriptedHost::start();
    let client = connected(&host).await;
    let observed = client.connection();
    let handshake = observed.borrow().clone();
    host.disconnect();
    let mut later = observed.clone();
    within(later.changed()).await.unwrap();
    within(later.wait_for(|state| matches!(state, ConnectionState::Connected(_))))
        .await
        .unwrap();
    assert_eq!(*later.borrow(), handshake);
    assert!(observed.has_changed().unwrap());
    for (method, request) in mutations(0) {
        assert!(
            matches!(
                within(client.confirmed_mutation(observed.clone(), request)).await,
                Err(CallError::SessionChanged)
            ),
            "{method}"
        );
        assert_eq!(host.count(method), 0, "{method}");
    }
    assert!(host.executed().is_empty());
    assert_eq!(host.revision(), 0);
}

#[tokio::test]
async fn identical_handshake_from_another_client_is_not_the_same_session() {
    let host = ScriptedHost::start();
    let client = connected(&host).await;
    let other = connected(&host).await;
    let observed = other.connection();
    assert_eq!(*observed.borrow(), *client.connection().borrow());
    for (method, request) in mutations(0) {
        assert!(
            matches!(
                within(client.confirmed_mutation(observed.clone(), request)).await,
                Err(CallError::SessionChanged)
            ),
            "{method}"
        );
        assert_eq!(host.count(method), 0, "{method}");
    }
    assert!(host.executed().is_empty());
}

#[tokio::test]
async fn fake_client_delegates_current_legacy_confirmations_and_rejects_stale_ones() {
    use etd_contract::HostMode;
    use etd_testkit::fakes::host::FakeHostClient;
    let host = FakeHostClient::new(HostMode::Service);
    let observed = host.connection();
    for (_, request) in mutations(host.revision()) {
        host.confirmed_mutation(observed.clone(), request)
            .await
            .unwrap();
    }
    assert_eq!(host.committed_count(), 4);
    assert_eq!(host.mutations().len(), 4);
    host.reconnecting(1);
    host.reconnected();
    for (_, request) in mutations(host.revision()) {
        assert!(matches!(
            host.confirmed_mutation(observed.clone(), request).await,
            Err(CallError::SessionChanged)
        ));
    }
    assert_eq!(host.committed_count(), 4);
    assert_eq!(host.mutations().len(), 4);
}

#[tokio::test]
async fn toml_commit_recovery_requires_authorized_reconnect_and_never_resends() {
    use etd_contract::{
        HostMode, Role, capability,
        v1::{CommitTomlImportRequest, TomlPatch},
    };
    for (minor, role, mode, instances, permitted) in [
        (2, Role::Viewer, HostMode::Service, true, true),
        (1, Role::Admin, HostMode::Service, true, false),
        (2, Role::Unspecified, HostMode::Service, true, false),
        (2, Role::Admin, HostMode::User, true, false),
        (2, Role::Admin, HostMode::Service, false, false),
    ] {
        let host = ScriptedHost::start();
        host.edit_welcome(|welcome| {
            welcome.minor = 2;
            welcome.capabilities.push(capability::TOML_COMMIT.into());
        });
        // The fake's original handshake is Admin/1.2; edit only the next one.
        let client = connected(&host).await;
        host.edit_welcome(|welcome| {
            welcome.minor = minor;
            welcome.role = role as i32;
            welcome.host_mode = mode as i32;
            welcome.stream_id = "new-run".into();
            if !instances {
                welcome
                    .capabilities
                    .retain(|cap| cap != capability::INSTANCES);
            }
        });
        host.lose_next_reply("CommitTomlImport");
        let reply = within(client.commit_toml_import(
            client.connection(),
            CommitTomlImportRequest {
                instance_id: "fixture".into(),
                header: header("import", 0),
                patch: Some(TomlPatch {
                    mtu: Some(1400),
                    ..Default::default()
                }),
            },
        ))
        .await;
        if permitted {
            let receipt = reply.unwrap();
            assert_eq!(receipt.request_id, "import");
            assert_eq!(receipt.revision, 1);
        } else {
            assert!(reply.is_err());
        }
        assert_eq!(host.count("GetReceipt"), usize::from(permitted));
        assert_eq!(host.count("CommitTomlImport"), 1);
        assert_eq!(host.executed(), ["import"]);
    }
}
