use etd_contract::{Desired, InstanceId, NetworkSpec, v1::Realization};
use etd_sysfx::{sqlite::SqliteLedger, *};
use etd_testkit::conformance::ledger::{changes, plan_at, put, request};

fn change(target: RuntimeTarget, hostname: &str, epoch: u64) -> RuntimeCommit {
    RuntimeCommit {
        instance: "net".into(),
        epoch: Epoch(epoch),
        spec: NetworkSpec {
            network_name: "net".into(),
            hostname: hostname.into(),
            ..Default::default()
        },
        target,
    }
}
async fn start(db: &SqliteLedger) -> Effect {
    db.commit(
        0,
        changes(
            "start",
            1,
            vec![put("net", Desired::Running, &[])],
            vec![plan_at("net", 1, &[], 1)],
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
                start_token: "test-start".into(),
            }),
            key: Some(effect.key.clone()),
            observed_at: jiff::Timestamp::UNIX_EPOCH,
            detail: None,
        }),
    )
    .await
    .unwrap();
    effect
}
fn newly(result: RuntimeReceipt) -> etd_contract::Receipt {
    match result {
        RuntimeReceipt::Committed(r) => r,
        RuntimeReceipt::Replay(_) => panic!("unexpected replay"),
    }
}
fn replay(result: RuntimeReceipt) -> etd_contract::Receipt {
    match result {
        RuntimeReceipt::Replay(r) => r,
        RuntimeReceipt::Committed(_) => panic!("unexpected new submission"),
    }
}
#[tokio::test]
async fn no_op_replays_once_and_status_is_caller_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let db = SqliteLedger::open(dir.path().join("ledger"), BootId("test".into()))
        .await
        .unwrap();
    start(&db).await;
    let commit = || change(RuntimeTarget::NoChange, "", 1);
    let receipt = newly(
        db.commit_runtime(1, request("noop", 2), commit())
            .await
            .unwrap(),
    );
    assert_eq!(receipt.revision, 2);
    assert_eq!(
        replay(
            db.commit_runtime(1, request("noop", 2), commit())
                .await
                .unwrap()
        ),
        receipt
    );
    assert_eq!(
        db.runtime_status(&receipt.ticket, Some("test"))
            .await
            .unwrap()
            .unwrap()
            .state(),
        Realization::Verified
    );
    assert!(
        db.runtime_status(&receipt.ticket, Some("other"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.runtime_status("missing", None).await.unwrap().is_none());
    assert!(
        db.commit_runtime(1, request("fresh", 3), commit())
            .await
            .is_err()
    );
    assert!(
        db.commit_runtime(
            2,
            request("fresh", 3),
            change(RuntimeTarget::Hostname, "new", 2)
        )
        .await
        .is_err()
    );
    assert_eq!(db.desired().await.unwrap().0, 2);
    db.close().await.unwrap();
}
#[tokio::test]
async fn reopened_pending_ticket_blocks_writes_until_its_original_generation_is_reclaimed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let db = SqliteLedger::open(&path, BootId("first".into()))
        .await
        .unwrap();
    let process = start(&db).await;
    let receipt = newly(
        db.commit_runtime(
            1,
            request("rename", 2),
            change(RuntimeTarget::Hostname, "new", 1),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        db.runtime_status(&receipt.ticket, None)
            .await
            .unwrap()
            .unwrap()
            .state(),
        Realization::Pending
    );
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, BootId("second".into()))
        .await
        .unwrap();
    let status = || db.runtime_status(&receipt.ticket, None);
    assert_eq!(
        status().await.unwrap().unwrap().state(),
        Realization::NeedsReconcile
    );
    assert!(
        db.commit_runtime(
            2,
            request("later", 3),
            change(RuntimeTarget::Hostname, "later", 1)
        )
        .await
        .is_err()
    );
    assert_eq!(
        replay(
            db.commit_runtime(
                1,
                request("rename", 2),
                change(RuntimeTarget::Hostname, "new", 1)
            )
            .await
            .unwrap()
        ),
        receipt
    );
    assert!(
        db.settle_runtime(&receipt.ticket, Epoch(2), true)
            .await
            .is_err()
    );
    db.transition(&process.id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    db.commit(
        2,
        changes(
            "remove",
            4,
            vec![Change::RemoveInstance(InstanceId::from("net"))],
            vec![],
        ),
    )
    .await
    .unwrap();
    let terminal = status().await.unwrap().unwrap();
    assert_eq!(terminal.state(), Realization::Superseded);
    assert_eq!(terminal.epoch, 1);
    db.close().await.unwrap();
}

#[tokio::test]
async fn a_pending_tcp_removal_blocks_a_foreign_start_until_verified() {
    use etd_contract::v1::{PortForward, TransportProtocol};
    let dir = tempfile::tempdir().unwrap();
    let db = SqliteLedger::open(dir.path().join("ledger"), BootId("test".into()))
        .await
        .unwrap();
    start(&db).await;
    let bind: std::net::SocketAddr = "127.0.0.1:9842".parse().unwrap();
    let row = PortForward {
        protocol: TransportProtocol::Tcp as i32,
        bind: bind.to_string(),
        destination: "10.1.0.2:80".into(),
    };
    let mut add = change(
        RuntimeTarget::PortForward {
            bind,
            present: true,
        },
        "",
        1,
    );
    add.spec.port_forwards.push(row.clone());
    let receipt = newly(db.commit_runtime(1, request("add", 2), add).await.unwrap());
    db.settle_runtime(&receipt.ticket, Epoch(1), true)
        .await
        .unwrap();
    let removal = change(
        RuntimeTarget::PortForward {
            bind,
            present: false,
        },
        "",
        1,
    );
    let receipt = newly(
        db.commit_runtime(2, request("remove-row", 3), removal)
            .await
            .unwrap(),
    );
    let mut other = put("other", Desired::Running, &[]);
    let Change::PutInstance { instance, .. } = &mut other else {
        unreachable!()
    };
    let mut wildcard = row;
    wildcard.bind = "0.0.0.0:9842".into();
    instance.spec.as_mut().unwrap().port_forwards.push(wildcard);
    let mut plan = plan_at("other", 1, &[], 4);
    plan.inputs.spec = instance.spec.clone().unwrap();
    let start = || changes("other-start", 4, vec![other.clone()], vec![plan.clone()]);
    assert!(matches!(
        db.commit(3, start()).await,
        Err(LedgerError::ExclusiveTaken { .. })
    ));
    assert_eq!(db.desired().await.unwrap().0, 3);
    db.settle_runtime(&receipt.ticket, Epoch(1), true)
        .await
        .unwrap();
    db.commit(3, start()).await.unwrap();
    db.close().await.unwrap();
}

#[tokio::test]
async fn metadata_cannot_verify_a_kernel_edit_and_an_ordinary_restart_cannot_be_overtaken() {
    let dir = tempfile::tempdir().unwrap();
    let db = SqliteLedger::open(dir.path().join("ledger"), BootId("test".into()))
        .await
        .unwrap();
    start(&db).await;
    assert!(matches!(
        db.commit_runtime(
            1,
            request("false-metadata", 2),
            change(RuntimeTarget::DisplayName, "other", 1)
        )
        .await,
        Err(RuntimeError::Busy)
    ));
    let mut ordinary = put("net", Desired::Running, &[]);
    let Change::PutInstance { instance, .. } = &mut ordinary else {
        unreachable!()
    };
    instance.spec.as_mut().unwrap().mtu = 1300;
    db.commit(1, changes("ordinary", 2, vec![ordinary], vec![]))
        .await
        .unwrap();
    assert!(matches!(
        db.commit_runtime(
            2,
            request("overshoot", 3),
            change(RuntimeTarget::Hostname, "new", 1)
        )
        .await,
        Err(RuntimeError::Busy)
    ));
    db.close().await.unwrap();
}
