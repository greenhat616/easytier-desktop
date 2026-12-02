use etd_contract::{
    Desired, InstanceId, NetworkSpec,
    v1::{GapReason, KernelCursor, ProxyNetworks, StringList, TomlPatch},
};
use etd_sysfx::{
    sqlite::{SqliteLedger, portable::apply_patch},
    *,
};
use etd_testkit::conformance::ledger::{changes, plan_at, put, request};
const ID: &str = "23963421-7860-422f-b35f-2f06b74c375c";
#[test]
fn listener_and_proxy_presence_preserve_or_replace_the_complete_row() {
    let inherited = NetworkSpec::default();
    let disable = TomlPatch {
        listeners: Some(StringList::default()),
        ..Default::default()
    };
    let (off, paths) = apply_patch(&inherited, &disable).unwrap();
    assert!(off.no_listener && off.listeners.is_empty());
    assert_eq!(paths, ["listeners"]);
    let enable = TomlPatch {
        listeners: Some(StringList {
            values: vec!["udp://127.0.0.1:9".into()],
        }),
        ..Default::default()
    };
    let (on, _) = apply_patch(&off, &enable).unwrap();
    assert!(!on.no_listener && on.listeners.len() == 1);
    assert_eq!(apply_patch(&on, &TomlPatch::default()).unwrap().0, on);
    let structured = NetworkSpec {
        proxy_networks: Some(ProxyNetworks::default()),
        ..off
    };
    let replace = TomlPatch {
        proxy_cidrs: Some(StringList::default()),
        ..Default::default()
    };
    assert!(apply_patch(&structured, &replace).is_err());
    assert_eq!(
        apply_patch(&structured, &TomlPatch::default()).unwrap().0,
        structured
    );
}
#[tokio::test]
async fn stopped_intent_with_an_open_generation_is_busy_until_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let db = SqliteLedger::open(&path, BootId("boot".into()))
        .await
        .unwrap();
    let id = InstanceId(ID.into());
    db.commit(
        0,
        changes(
            "start",
            1,
            vec![put(ID, Desired::Running, &[])],
            vec![plan_at(ID, 1, &[], 1)],
        ),
    )
    .await
    .unwrap();
    db.commit(
        1,
        changes("stop", 2, vec![put(ID, Desired::Stopped, &[])], vec![]),
    )
    .await
    .unwrap();
    let patch = TomlPatch {
        mtu: Some(1340),
        ..Default::default()
    };
    assert!(matches!(
        db.commit_toml(2, request("edit", 3), &id, patch.clone())
            .await,
        Err(PortableLedgerError::Busy)
    ));
    let effect = db
        .open_effects(&ScopeFilter::all())
        .await
        .unwrap()
        .remove(0);
    db.transition(&effect.id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    let receipt = db
        .commit_toml(2, request("edit", 3), &id, patch.clone())
        .await
        .unwrap();
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, BootId("new".into()))
        .await
        .unwrap();
    assert_eq!(
        db.commit_toml(2, request("edit", 3), &id, patch.clone())
            .await
            .unwrap(),
        receipt
    );
    assert!(matches!(
        db.commit_toml(2, request("edit", 4), &id, patch.clone())
            .await,
        Err(PortableLedgerError::Ledger(LedgerError::RequestReused(_)))
    ));
    assert!(matches!(
        db.commit_toml(2, request("other", 3), &id, patch).await,
        Err(PortableLedgerError::Ledger(LedgerError::Conflict {
            current: 3
        }))
    ));
}
#[tokio::test]
async fn issued_namespaces_survive_reopen_then_expire_in_issue_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let db = SqliteLedger::open(&path, BootId("boot".into()))
        .await
        .unwrap();
    let id = InstanceId(ID.into());
    db.commit(
        0,
        changes(
            "start",
            1,
            vec![put(ID, Desired::Running, &[])],
            vec![plan_at(ID, 1, &[], 1)],
        ),
    )
    .await
    .unwrap();
    let old = KernelCursor {
        instance_id: ID.into(),
        stream_id: uuid::Uuid::new_v4().to_string(),
        epoch: 1,
        seq: u64::MAX,
    };
    assert_eq!(
        db.issue_kernel_cursor(&id, &old.stream_id, Epoch(1), None)
            .await
            .unwrap(),
        None
    );
    let effect = db
        .open_effects(&ScopeFilter::all())
        .await
        .unwrap()
        .remove(0);
    db.transition(&effect.id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    db.commit(
        1,
        changes(
            "restart",
            2,
            vec![put(ID, Desired::Running, &[])],
            vec![plan_at(ID, 2, &[], 2)],
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        db.issue_kernel_cursor(&id, &old.stream_id, Epoch(2), Some(&old))
            .await
            .unwrap(),
        Some(GapReason::NewEpoch)
    );
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, BootId("after".into()))
        .await
        .unwrap();
    let stream = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        db.issue_kernel_cursor(&id, &stream, Epoch(2), Some(&old))
            .await
            .unwrap(),
        Some(GapReason::HostRestart)
    );
    let current = KernelCursor {
        stream_id: stream.clone(),
        epoch: 2,
        seq: 0,
        ..old.clone()
    };
    assert_eq!(
        db.issue_kernel_cursor(&id, &stream, Epoch(2), Some(&current))
            .await
            .unwrap(),
        None
    );
    for _ in 0..6 {
        db.issue_kernel_cursor(&id, &uuid::Uuid::new_v4().to_string(), Epoch(2), None)
            .await
            .unwrap();
    }
    assert!(matches!(
        db.issue_kernel_cursor(&id, &stream, Epoch(2), Some(&old))
            .await,
        Err(PortableLedgerError::Reset)
    ));
    assert!(matches!(
        db.issue_kernel_cursor(
            &id,
            &stream,
            Epoch(2),
            Some(&KernelCursor {
                epoch: 3,
                ..current
            })
        )
        .await,
        Err(PortableLedgerError::Invalid)
    ));
}
