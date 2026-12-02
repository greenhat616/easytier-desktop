use etd_testkit::{conformance::ledger, fakes::ledger::MemoryLedger};

#[tokio::test]
async fn memory_idempotency() {
    ledger::idempotency(&MemoryLedger::default()).await;
}

#[tokio::test]
async fn memory_revision_and_atomicity() {
    ledger::revision_and_atomicity(&MemoryLedger::default()).await;
}

#[tokio::test]
async fn memory_claims_replacement_while_reclaiming() {
    ledger::claims_while_reclaiming(&MemoryLedger::default(), true).await;
}

#[tokio::test]
async fn memory_claims_stop_while_reclaiming() {
    ledger::claims_while_reclaiming(&MemoryLedger::default(), false).await;
}

#[tokio::test]
async fn memory_epochs_and_compaction() {
    ledger::epochs_and_compaction(&MemoryLedger::default()).await;
}

#[tokio::test]
async fn memory_concurrent_revision() {
    ledger::concurrent_revision(&MemoryLedger::default()).await;
}

use etd_sysfx::{BootId, sqlite::SqliteLedger};

async fn sqlite_case(
    test: impl for<'a> FnOnce(
        &'a SqliteLedger,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let ledger = SqliteLedger::open(&path, BootId("test-boot".into()))
        .await
        .unwrap();
    test(&ledger).await;
    ledger.close().await.unwrap();
}
#[tokio::test]
async fn sqlite_idempotency() {
    sqlite_case(|l| Box::pin(ledger::idempotency(l))).await;
}
#[tokio::test]
async fn sqlite_revision_and_atomicity() {
    sqlite_case(|l| Box::pin(ledger::revision_and_atomicity(l))).await;
}
#[tokio::test]
async fn sqlite_claims_replacement_while_reclaiming() {
    sqlite_case(|l| Box::pin(ledger::claims_while_reclaiming(l, true))).await;
}
#[tokio::test]
async fn sqlite_claims_stop_while_reclaiming() {
    sqlite_case(|l| Box::pin(ledger::claims_while_reclaiming(l, false))).await;
}
#[tokio::test]
async fn sqlite_epochs_and_compaction() {
    sqlite_case(|l| Box::pin(ledger::epochs_and_compaction(l))).await;
}
#[tokio::test]
async fn sqlite_concurrent_revision() {
    sqlite_case(|l| Box::pin(ledger::concurrent_revision(l))).await;
}

#[tokio::test]
async fn memory_shared_effects() {
    ledger::shared_effects(&MemoryLedger::default()).await;
}

#[tokio::test]
async fn sqlite_shared_effects() {
    sqlite_case(|l| Box::pin(ledger::shared_effects(l))).await;
}

#[tokio::test]
async fn memory_remove_while_reclaiming() {
    ledger::remove_while_reclaiming(&MemoryLedger::default()).await;
}

#[tokio::test]
async fn sqlite_remove_while_reclaiming() {
    sqlite_case(|l| Box::pin(ledger::remove_while_reclaiming(l))).await;
}

#[tokio::test]
async fn sqlite_refuses_reserved_rows_atomically() {
    use etd_contract::{Desired, DesiredInstance, NetworkSpec};
    use etd_sysfx::{Change, Ledger, LedgerError};
    use etd_testkit::conformance::ledger::{changes, put};
    let dir = tempfile::tempdir().unwrap();
    let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite"), BootId("test-boot".into()))
        .await
        .unwrap();
    ledger
        .commit(
            0,
            changes("seed", 1, vec![put("a", Desired::Stopped, &[])], vec![]),
        )
        .await
        .unwrap();
    let before = ledger.desired().await.unwrap();
    {
        let spec = NetworkSpec {
            console_log_level: Some(0),
            ..Default::default()
        };
        let edit = Change::PutInstance {
            instance: Box::new(DesiredInstance {
                instance_id: "a".into(),
                desired: Desired::Stopped as i32,
                spec: Some(spec),
            }),
            claims: vec![],
        };
        let refused = changes("reserved", 2, vec![edit], vec![]);
        let id = refused.request.request_id.clone();
        assert!(matches!(
            ledger.commit(before.0, refused).await,
            Err(LedgerError::InvalidPlan { .. })
        ));
        assert_eq!(ledger.desired().await.unwrap(), before);
        assert!(ledger.receipt(&id).await.unwrap().is_none());
    }
    ledger.close().await.unwrap();
}

#[tokio::test]
async fn sqlite_acl_survives_reopen_in_desired_and_generation() {
    use etd_contract::v1::*;
    let marker = uuid::Uuid::new_v4().to_string();
    let spec = NetworkSpec {
        acl: Some(AclPolicy {
            chains: vec![AclChain {
                name: "saved".into(),
                direction: AclDirection::In as i32,
                enabled: false,
                default_action: AclVerdict::Drop as i32,
                description: "kept".into(),
                rules: vec![AclRule {
                    name: "limit".into(),
                    description: "editor".into(),
                    priority: Some(0),
                    enabled: true,
                    protocol: AclProtocol::Tcp as i32,
                    action: AclVerdict::Allow as i32,
                    source_cidrs: vec!["192.0.2.1".into()],
                    destination_cidrs: vec!["2001:db8::/64".into()],
                    source_ports: vec![PortRange {
                        first: 100,
                        last: 200,
                    }],
                    destination_ports: vec![PortRange {
                        first: 443,
                        last: 443,
                    }],
                    source_groups: vec!["g".into()],
                    destination_groups: vec!["g".into()],
                    packets_per_second: 20,
                    burst: 4,
                    stateful: true,
                }],
            }],
            declares: vec![AclDeclaration {
                name: "g".into(),
                secret: Some(marker),
                secret_set: false,
            }],
            members: vec!["g".into()],
        }),
        ..Default::default()
    };
    assert_spec_survives_reopen(spec).await;
}

#[tokio::test]
async fn sqlite_dns_survives_reopen_in_desired_and_generation() {
    use etd_contract::v1::*;
    let records = vec![ZoneRecord {
        owner: "host".into(),
        r#type: ZoneRecordType::Aaaa as i32,
        ttl_seconds: None,
        value: "2001:db8::1".into(),
    }];
    let zones = vec![DnsZone {
        origin: "team.test.".into(),
        ttl_seconds: Some(0),
        records,
    }];
    for dns in [
        None,
        Some(DnsSpec::default()),
        Some(DnsSpec {
            domain: Some("team.test".into()),
            zones,
        }),
    ] {
        assert_spec_survives_reopen(NetworkSpec {
            dns,
            ..Default::default()
        })
        .await;
    }
}

async fn assert_spec_survives_reopen(spec: etd_contract::NetworkSpec) {
    use etd_contract::{InstanceId, v1::*};
    use etd_sysfx::Epoch;
    use etd_sysfx::{Change, Ledger};
    use etd_testkit::conformance::ledger::{changes, plan_at};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let boot = BootId("config-test".into());
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let desired = DesiredInstance {
        instance_id: "a".into(),
        spec: Some(spec.clone()),
        desired: Desired::Running as i32,
    };
    let mut generation = plan_at("a", 1, &[], 1);
    generation.inputs.spec = spec.clone();
    db.commit(
        0,
        changes(
            "store",
            1,
            vec![Change::PutInstance {
                instance: Box::new(desired.clone()),
                claims: vec![],
            }],
            vec![generation],
        ),
    )
    .await
    .unwrap();
    db.close().await.unwrap();
    let db = SqliteLedger::open(&path, boot).await.unwrap();
    assert!(db.desired().await.unwrap().1 == [desired]);
    assert!(
        db.generation(&InstanceId("a".into()), Epoch(1))
            .await
            .unwrap()
            .unwrap()
            .inputs
            .spec
            == spec
    );
    db.close().await.unwrap();
}

#[tokio::test]
async fn sqlite_pending_removal_survives_reopen() {
    use etd_contract::Desired;
    use etd_sysfx::*;
    use etd_testkit::conformance::ledger::{changes, plan, put};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let boot = BootId("boot".into());
    let l = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    l.commit(
        0,
        changes(
            "start",
            1,
            vec![put("a", Desired::Running, &["X"])],
            vec![plan("a", 1, &["X"])],
        ),
    )
    .await
    .unwrap();
    l.commit(
        1,
        changes(
            "remove",
            2,
            vec![Change::RemoveInstance("a".into())],
            vec![],
        ),
    )
    .await
    .unwrap();
    l.close().await.unwrap();
    let l = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    assert!(matches!(
        l.commit(
            2,
            changes("revive", 3, vec![put("a", Desired::Running, &[])], vec![])
        )
        .await,
        Err(LedgerError::RemovalPending { .. })
    ));
    let id = l
        .open_effects(&ScopeFilter::all())
        .await
        .unwrap()
        .remove(0)
        .id;
    l.transition(&id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    l.close().await.unwrap();
    let l = SqliteLedger::open(&path, boot).await.unwrap();
    assert_eq!(l.desired().await.unwrap(), (3, vec![]));
    assert!(l.claims().await.unwrap().is_empty());
    l.close().await.unwrap();
}

#[tokio::test]
async fn memory_reservation_validation() {
    ledger::reservation_validation(&MemoryLedger::default()).await;
}
#[tokio::test]
async fn sqlite_reservation_validation() {
    sqlite_case(|l| Box::pin(ledger::reservation_validation(l))).await;
}
#[tokio::test]
async fn memory_caller_and_purge() {
    ledger::caller_and_purge(&MemoryLedger::default()).await;
}
#[tokio::test]
async fn sqlite_caller_and_purge() {
    sqlite_case(|l| Box::pin(ledger::caller_and_purge(l))).await;
}

#[tokio::test]
async fn memory_per_instance_spec_revision() {
    ledger::per_instance_spec_revision(&MemoryLedger::default()).await;
}
#[tokio::test]
async fn sqlite_per_instance_spec_revision() {
    sqlite_case(|l| Box::pin(ledger::per_instance_spec_revision(l))).await;
}

#[tokio::test]
async fn clearing_an_old_failure_detail_preserves_newer_failures_and_quarantine() {
    use etd_contract::Desired;
    use etd_sysfx::{EffectState, Ledger, ScopeFilter};
    use etd_testkit::conformance::ledger::{changes, plan, put};
    sqlite_case(|db| {
        Box::pin(async move {
            db.commit(
                0,
                changes(
                    "begin",
                    1,
                    vec![put("a", Desired::Running, &[])],
                    vec![plan("a", 1, &[])],
                ),
            )
            .await
            .unwrap();
            let filter = ScopeFilter::all();
            let id = db.open_effects(&filter).await.unwrap().remove(0).id;
            db.transition(&id, EffectState::Reclaiming, None)
                .await
                .unwrap();
            db.record_failure(&id, "first").await.unwrap();
            let first = db.open_effects(&filter).await.unwrap().remove(0);
            db.record_failure(&id, "second").await.unwrap();
            db.transition(&id, EffectState::Quarantined, None)
                .await
                .unwrap();
            assert!(!db.clear_failure_detail(&first).await.unwrap());
            let latest = db.open_effects(&filter).await.unwrap().remove(0);
            assert_eq!(latest.last_error.as_deref(), Some("second"));
            assert!(db.clear_failure_detail(&latest).await.unwrap());
            let after = db.open_effects(&filter).await.unwrap().remove(0);
            assert!(after.last_error.is_none());
            assert_eq!(after.failures, 2);
            assert_eq!(after.state, EffectState::Quarantined);
        })
    })
    .await;
}
