use etd_contract::{
    Desired, InstanceId,
    v1::{PortalDevice, PortalSpec},
};
use etd_sysfx::{
    sqlite::{OpenOptions, SqliteLedger},
    *,
};
use etd_testkit::conformance::ledger::{changes, plan_at, put, request};

fn edit(desired: Desired, names: Option<&[&str]>) -> Change {
    let mut edit = put("net", desired, &[]);
    if let Change::PutInstance { instance, .. } = &mut edit {
        instance.spec.as_mut().unwrap().vpn_portal = names.map(|names| PortalSpec {
            enabled: true,
            listen_socket: "192.0.2.1:51820".into(),
            devices: names
                .iter()
                .enumerate()
                .map(|(i, n)| PortalDevice {
                    name: (*n).into(),
                    virtual_ipv4_cidr: format!("10.0.0.{}/32", i + 2),
                    groups: vec![],
                })
                .collect(),
            key_generation: 0,
        });
    }
    edit
}

#[tokio::test]
async fn master_survives_clear_reopen_and_retires_after_removal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let boot = BootId("boot".into());
    let id: InstanceId = "net".into();
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    db.commit(
        0,
        changes(
            "configure",
            1,
            vec![edit(Desired::Stopped, Some(&["A"]))],
            vec![],
        ),
    )
    .await
    .unwrap();
    let initial = db.portal_key(&id).await.unwrap().unwrap();
    assert_eq!(format!("{initial:?}"), "PortalServerKey(..)");
    db.commit(
        1,
        changes("clear", 2, vec![edit(Desired::Stopped, None)], vec![]),
    )
    .await
    .unwrap();
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let current = db.portal_key(&id).await.unwrap().unwrap();
    assert!(current.expose() == initial.expose());
    assert_eq!(initial.generation, current.generation);
    assert!(
        db.commit(
            2,
            changes(
                "restore",
                3,
                vec![edit(Desired::Stopped, Some(&["A"]))],
                vec![]
            )
        )
        .await
        .is_err()
    );
    db.commit(
        2,
        changes("new", 4, vec![edit(Desired::Stopped, Some(&["a"]))], vec![]),
    )
    .await
    .unwrap();
    db.commit(
        3,
        changes(
            "remove",
            5,
            vec![Change::RemoveInstance(id.clone())],
            vec![],
        ),
    )
    .await
    .unwrap();
    assert!(db.portal_key(&id).await.unwrap().is_none());
    db.commit(
        4,
        changes(
            "recreate",
            6,
            vec![edit(Desired::Stopped, Some(&["A"]))],
            vec![],
        ),
    )
    .await
    .unwrap();
    let recreated = db.portal_key(&id).await.unwrap().unwrap();
    assert!(recreated.generation > initial.generation && recreated.expose() != initial.expose());
    db.close().await.unwrap();
}

#[tokio::test]
async fn only_one_claim_commits_and_rotation_waits_for_all_effects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let boot = BootId("boot".into());
    let id: InstanceId = "net".into();
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let edit = edit(Desired::Running, Some(&["A"]));
    let mut plan = plan_at("net", 1, &[], 1);
    let Change::PutInstance { instance, .. } = &edit else {
        unreachable!()
    };
    plan.inputs.spec = instance.spec.clone().unwrap();
    assert!(
        db.commit(
            0,
            changes("unguarded", 0, vec![edit.clone()], vec![plan.clone()])
        )
        .await
        .is_err()
    );
    assert!(db.portal_key(&id).await.unwrap().is_none());
    plan.inputs.guard = ManagementGuard::Fence;
    plan.inputs.privilege = Privilege::System;
    let mut fence = plan.effects[0].clone();
    fence.kind = EffectKind::WinFenceFilter;
    fence.key = ObjectKey::Fence {
        container: "test".into(),
        rule: "test".into(),
        port: 10001,
    };
    plan.effects.push(fence);
    db.commit(0, changes("start", 1, vec![edit], vec![plan]))
        .await
        .unwrap();
    let master = db.portal_key(&id).await.unwrap().unwrap();
    let claim = || PortalMutation::Claim {
        epoch: Epoch(1),
        key_generation: master.generation,
        device: "A".into(),
    };
    let rotate = || PortalMutation::Rotate {
        expected_key_generation: master.generation,
    };
    assert!(matches!(
        db.commit_portal(&id, 1, request("early", 2), claim()).await,
        Err(PortalError::Stale)
    ));
    let effects = db.open_effects(&ScopeFilter::all()).await.unwrap();
    for effect in &effects {
        db.transition(&effect.id, EffectState::Applied, None)
            .await
            .unwrap();
    }
    db.close().await.unwrap();
    let db = SqliteLedger::open_with_options(
        &path,
        boot.clone(),
        OpenOptions {
            read_only: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        db.commit_portal(&id, 1, request("one", 2), claim()).await,
        Err(PortalError::Ledger(LedgerError::Unavailable(
            StorageFault::ReadOnly
        )))
    ));
    assert!(db.receipt(&"one".into()).await.unwrap().is_none());
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let req = request("one", 2);
    let (first, second) = tokio::join!(
        db.commit_portal(&id, 1, req.clone(), claim()),
        db.commit_portal(&id, 1, req.clone(), claim())
    );
    let (fresh, replay) = match (first.unwrap(), second.unwrap()) {
        (PortalCommit::Applied(a), PortalCommit::Replay(b))
        | (PortalCommit::Replay(b), PortalCommit::Applied(a)) => (a, b),
        _ => panic!("expected one durable claim and one receipt replay"),
    };
    assert_eq!(fresh, replay);
    assert!(matches!(
        db.commit_portal(&id, 2, request("two", 3), claim()).await,
        Err(PortalError::Consumed)
    ));
    let mut other = req.clone();
    other.caller = "other".into();
    assert!(matches!(
        db.commit_portal(&id, 1, other, claim()).await,
        Err(PortalError::Ledger(LedgerError::RequestReused(_)))
    ));
    db.commit(
        2,
        changes(
            "stop",
            4,
            vec![Change::SetDesired {
                instance: id.clone(),
                desired: Desired::Stopped,
            }],
            vec![],
        ),
    )
    .await
    .unwrap();
    assert!(
        db.commit_portal(&id, 3, request("rotate", 5), rotate())
            .await
            .is_err()
    );
    for effect in &effects {
        db.transition(&effect.id, EffectState::Reclaimed, None)
            .await
            .unwrap();
    }
    assert!(matches!(
        db.commit_portal(&id, 3, request("rotate", 5), rotate())
            .await
            .unwrap(),
        PortalCommit::Applied(_)
    ));
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, boot).await.unwrap();
    let rotated = db.portal_key(&id).await.unwrap().unwrap();
    assert!(rotated.generation > master.generation && rotated.expose() != master.expose());
    assert!(
        db.desired().await.unwrap().1[0]
            .spec
            .as_ref()
            .unwrap()
            .vpn_portal
            .as_ref()
            .unwrap()
            .devices
            .is_empty()
    );
    assert!(
        matches!(db.commit_portal(&id,1,req,claim()).await.unwrap(),PortalCommit::Replay(r) if r == fresh)
    );
    assert!(matches!(
        db.commit_portal(&id, 3, request("rotate", 5), rotate())
            .await
            .unwrap(),
        PortalCommit::Replay(_)
    ));
    db.close().await.unwrap();
}
