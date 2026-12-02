use etd_sysfx::{sqlite::SqliteLedger, *};

const FIXTURE: &str = r#"-- Hand-authored v0 database fixture: a prior boot left a planned product
-- effect and a compacted instance's epoch high-water mark.
UPDATE meta SET next_effect='1' WHERE singleton=1;
INSERT INTO high_water VALUES ('old-instance','17');
INSERT INTO effects VALUES ('00000000000000000001', CAST('{"scope":"product","kind":"driver","key":{"type":"service","name":"fixture-driver"},"undo":{"type":"ensure_absent"},"persistence":"persistent","state":"planned","boot":"previous-boot","observation":null,"failures":0,"last_error":null,"recorded_at":"2025-01-01T00:00:00Z"}' AS BLOB));
"#;

#[tokio::test]
async fn migrate_v0_preserves_open_record_and_high_water() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/000_baseline.sql"))
            .unwrap();
        conn.execute_batch(FIXTURE).unwrap();
    }
    let ledger = SqliteLedger::open(&path, BootId("current-boot".into()))
        .await
        .unwrap();
    assert_eq!(ledger.settings().await.unwrap(), HostSettings::default());
    assert_eq!(
        ledger.next_epoch(&"old-instance".into()).await.unwrap(),
        Epoch(18)
    );
    let effects = ledger.open_effects(&ScopeFilter::all()).await.unwrap();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].boot, BootId("previous-boot".into()));
    assert_eq!(effects[0].kind, EffectKind::Driver);
    ledger
        .transition(&effects[0].id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    ledger.close().await.unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap(),
        4
    );
}

#[tokio::test]
async fn newer_schema_not_modified() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE new_data (payload TEXT); INSERT INTO new_data VALUES ('fixture'); PRAGMA user_version=99;").unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        SqliteLedger::open(&path, BootId("boot".into())).await,
        Err(LedgerError::SchemaTooNew {
            found: 99,
            supported: 4
        })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn unknown_effect_kind_not_migrated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/000_baseline.sql"))
            .unwrap();
        let fixture = FIXTURE.replace("\"kind\":\"driver\"", "\"kind\":\"future.effect\"");
        conn.execute_batch(&fixture).unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        SqliteLedger::open(&path, BootId("boot".into())).await,
        Err(LedgerError::Unreadable(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn migrate_scrubs_legacy_completed_ticket() {
    use etd_contract::Desired;
    use etd_testkit::conformance::ledger::{changes, put};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let boot = BootId("boot".into());
    let ledger = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let mut change = put("a", Desired::Stopped, &[]);
    if let Change::PutInstance { instance, .. } = &mut change {
        instance.spec.as_mut().unwrap().network_secret = Some("legacy-fixture".into());
    }
    let receipt = ledger
        .commit(0, changes("one", 1, vec![change], vec![]))
        .await
        .unwrap();
    ledger.close().await.unwrap();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let data: Vec<u8> = conn
            .query_row("SELECT payload FROM requests WHERE id='one'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut old: serde_json::Value = serde_json::from_slice(&data).unwrap();
        old["done"] = serde_json::Value::Bool(true);
        conn.execute(
            "UPDATE requests SET payload=?1 WHERE id='one'",
            [serde_json::to_vec(&old).unwrap()],
        )
        .unwrap();
        conn.execute_batch("DROP TABLE kernel_namespaces; DROP TABLE runtime_changes; DROP TABLE portal_generations; DROP TABLE settings; DROP TABLE removal_pending; DROP TABLE spec_revisions; PRAGMA user_version=0;").unwrap();
    }
    let ledger = SqliteLedger::open(&path, boot).await.unwrap();
    assert_eq!(ledger.receipt(&"one".into()).await.unwrap(), Some(receipt));
    assert!(ledger.pending_tickets().await.unwrap().is_empty());
    assert_eq!(ledger.spec_revision(&"a".into()).await.unwrap(), 1);
    assert_eq!(
        ledger.desired().await.unwrap().1[0]
            .spec
            .as_ref()
            .unwrap()
            .network_secret
            .as_deref(),
        Some("legacy-fixture")
    );
    ledger.close().await.unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let data: Vec<u8> = conn
        .query_row("SELECT payload FROM requests WHERE id='one'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(stored["changes"], serde_json::json!([]));
    assert_eq!(stored["generations"], serde_json::json!([]));
    assert!(!String::from_utf8(data).unwrap().contains("legacy-fixture"));
}

#[tokio::test]
async fn populated_v2_migrates_without_rewriting_existing_rows() {
    use etd_contract::{Desired, InstanceId, v1::PortalSpec};
    use etd_testkit::conformance::ledger::{changes, put};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v2.sqlite");
    let id = InstanceId::from("network");
    let boot = BootId("fixture".into());
    let db = SqliteLedger::open(&path, boot.clone()).await.unwrap();
    let mut change = put("network", Desired::Stopped, &[]);
    let Change::PutInstance { instance, .. } = &mut change else {
        unreachable!()
    };
    instance.spec.as_mut().unwrap().vpn_portal = Some(PortalSpec::default());
    let receipt = db
        .commit(0, changes("save", 1, vec![change], vec![]))
        .await
        .unwrap();
    db.complete_ticket(&receipt.ticket).await.unwrap();
    let desired = db.desired().await.unwrap();
    let key = db.portal_key(&id).await.unwrap().unwrap();
    db.close().await.unwrap();
    let rows = |conn: &rusqlite::Connection| -> (Vec<u8>, Vec<u8>, String, Vec<u8>) {
        conn.query_row("SELECT i.payload,r.payload,p.generation,p.metadata FROM instances i JOIN portal_generations p ON p.id=i.id JOIN requests r ON r.id='save' WHERE i.id='network'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
    };
    let original = {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE kernel_namespaces; DROP TABLE runtime_changes; PRAGMA user_version=2;",
        )
        .unwrap();
        rows(&conn)
    };
    let db = SqliteLedger::open(&path, boot).await.unwrap();
    assert!(db.desired().await.unwrap() == desired);
    assert_eq!(db.receipt(&"save".into()).await.unwrap(), Some(receipt));
    assert!(db.pending_tickets().await.unwrap().is_empty());
    let reopened_key = db.portal_key(&id).await.unwrap().unwrap();
    assert_eq!(key.generation, reopened_key.generation);
    assert!(key.expose() == reopened_key.expose());
    db.close().await.unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert!(rows(&conn) == original);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM runtime_changes", [], |r| r
            .get::<_, i32>(0))
            .unwrap(),
        0
    );
}
