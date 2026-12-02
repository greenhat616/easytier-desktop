mod lifecycle_common;
use etd_contract::{
    Desired, InstanceId,
    v1::{PortalDevice, PortalSpec, event::Payload},
};
use etd_host_core::{
    api::{Command, orchestrator_channel},
    lifecycle::Orchestrator,
};
use etd_sysfx::{BootId, Change, Ledger, PortalCommit, PortalMutation, sqlite::SqliteLedger};
use etd_testkit::conformance::ledger::{changes, put, request};
use lifecycle_common::World;
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn rotation_publishes_new_generation_and_empty_devices() {
    let world = World::new();
    let db = Arc::new(
        SqliteLedger::open(
            world.dirs.state_dir.join("ledger.sqlite"),
            BootId("test".into()),
        )
        .await
        .unwrap(),
    );
    let id = InstanceId::from("d0b4dd01-fc5d-452d-a9b5-739878a4ef26");
    let mut edit = put(&id.0, Desired::Stopped, &[]);
    if let Change::PutInstance { instance, .. } = &mut edit {
        instance.spec.as_mut().unwrap().vpn_portal = Some(PortalSpec {
            devices: vec![PortalDevice {
                name: "tablet".into(),
                virtual_ipv4_cidr: "10.0.0.2/24".into(),
                groups: vec![],
            }],
            ..Default::default()
        });
    }
    let first = db
        .commit(0, changes("first", 1, vec![edit], vec![]))
        .await
        .unwrap();
    db.complete_ticket(&first.ticket).await.unwrap();
    let old = db.portal_key(&id).await.unwrap().unwrap().generation;
    let mut deps = world.deps();
    Arc::get_mut(&mut deps).unwrap().ledger = db.clone();
    let (handle, port) = orchestrator_channel(64, Default::default());
    let mut events = handle.subscribe();
    let mut views = handle.watch_view();
    let actor = tokio::spawn(Orchestrator::with_config(deps, port, world.config.clone()).run());
    tokio::time::timeout(
        Duration::from_secs(5),
        views.wait_for(|v| v.snapshot.phase() == etd_contract::HostPhase::Serving),
    )
    .await
    .unwrap()
    .unwrap();
    let PortalCommit::Applied(receipt) = db
        .commit_portal(
            &id,
            1,
            request("rotate", 2),
            PortalMutation::Rotate {
                expected_key_generation: old,
            },
        )
        .await
        .unwrap()
    else {
        panic!("first rotation must apply")
    };
    handle
        .send(Command::Committed {
            receipt: receipt.clone(),
        })
        .await
        .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Payload::DesiredChanged(change) = events.recv().await.unwrap().payload
                && change.ticket == receipt.ticket
            {
                break change;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(event.revision, receipt.revision);
    let row = event.instance.unwrap().spec.unwrap().vpn_portal.unwrap();
    assert!(row.key_generation > old && row.devices.is_empty());
    actor.abort();
    let _ = actor.await;
}
