mod common;
mod lifecycle_common;

use common::{admin_entries, request};
use etd_contract::{HostMode, Role, v1::*};
use etd_host_core::{
    auth::allow_list::AllowListAuthorizer, service::ContractService,
    stub::host_service_server::HostService,
};
use etd_sysfx::{Change, InstallKey, Ledger};
use etd_testkit::conformance::ledger::changes;
use futures_util::StreamExt;
use lifecycle_common::World;
use std::{sync::Arc, time::Duration};

async fn snapshot(service: &ContractService) -> HostSnapshot {
    service
        .snapshot(request(SnapshotRequest {}, Role::Admin))
        .await
        .unwrap()
        .into_inner()
}

// Read through the contract as a subscribed client. Use the refreshed snapshot
// (not the receipt) for the next expected_revision.
async fn refreshed(
    service: &ContractService,
    before: &HostSnapshot,
    receipt: Option<Receipt>,
) -> HostSnapshot {
    let mut events = service
        .subscribe(request(
            SubscribeRequest {
                after: before.cursor.clone(),
            },
            Role::Admin,
        ))
        .await
        .unwrap()
        .into_inner();
    let cursor = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.next().await.unwrap().unwrap();
            if matches!(event.payload, Some(event::Payload::ResyncRequired(_))) {
                break event.cursor.unwrap();
            }
        }
    })
    .await
    .unwrap();
    let next = snapshot(service).await;
    assert!(next.cursor.as_ref().unwrap().seq >= cursor.seq);
    assert!(next.revision > before.revision);
    assert_eq!(next.revision, receipt.unwrap().revision);
    next
}

fn header(id: &str, snapshot: &HostSnapshot) -> Option<MutationHeader> {
    Some(MutationHeader {
        request_id: id.into(),
        expected_revision: snapshot.revision,
    })
}

#[tokio::test]
async fn a_failed_startup_settings_read_recovers_without_a_new_ticket() {
    let world = World::new();
    let seed = world
        .ledger
        .commit(
            0,
            changes(
                "select-before-start",
                1,
                vec![Change::SelectCore(Some("test-alternate".into()))],
                vec![],
            ),
        )
        .await
        .unwrap();
    world.ledger.complete_ticket(&seed.ticket).await.unwrap();
    world
        .ledger
        .fail_settings_once
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let mut host = world.start();
    host.wait_serving().await;
    assert!(host.snapshot().default_core_version.is_empty());
    assert!(world.ledger.pending_tickets().await.unwrap().is_empty());
    let mut events = host.handle.subscribe();
    host.until("startup core settings retried", |h| {
        h.snapshot().default_core_version == "test-alternate"
    })
    .await;
    drop(host.logs("").await.unwrap()); // drain the actor command after the retry
    assert_eq!(host.snapshot().revision, seed.revision);
    assert!(
        std::iter::from_fn(|| events.try_recv().ok())
            .any(|event| matches!(event.payload, event::Payload::ResyncRequired(_)))
    );
    host.shutdown().await;
}

#[tokio::test]
async fn allow_list_select_core_and_empty_purge_publish_a_usable_revision() {
    let world = World::new();
    let seed = world
        .ledger
        .commit(
            0,
            changes(
                "seed",
                1,
                vec![Change::SetAllowList(admin_entries())],
                vec![],
            ),
        )
        .await
        .unwrap();
    world.ledger.complete_ticket(&seed.ticket).await.unwrap();
    let mut host = world.start();
    host.wait_serving().await;
    let auth = Arc::new(AllowListAuthorizer::new(HostMode::Service, None));
    auth.load(world.ledger.as_ref()).await.unwrap();
    let service = ContractService::new(
        HostMode::Service,
        world.ledger.clone(),
        InstallKey([7; 32]),
        auth,
        world.store.clone(),
        host.handle.clone(),
        vec![],
        64,
    );

    let start = snapshot(&service).await;
    let allow = SetAllowListRequest {
        header: header("allow", &start),
        entries: admin_entries(),
    };
    let receipt = service
        .set_allow_list(request(allow.clone(), Role::Admin))
        .await
        .unwrap()
        .into_inner()
        .receipt;
    let allowed = refreshed(&service, &start, receipt.clone()).await;
    assert_ne!(start.default_core_version, "test-alternate");
    world
        .ledger
        .fail_settings_once
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let select = service
        .select_core(request(
            SelectCoreRequest {
                header: header("select", &allowed),
                version: "test-alternate".into(),
            },
            Role::Admin,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt;
    // The commit notification precedes this actor command. The failed settings
    // read must leave the ticket pending and the projection at its old revision.
    drop(host.logs("").await.unwrap());
    assert_eq!(snapshot(&service).await.revision, allowed.revision);
    assert_eq!(
        snapshot(&service).await.default_core_version,
        start.default_core_version
    );
    assert_eq!(world.ledger.pending_tickets().await.unwrap().len(), 1);
    host.until("selected core after settings retry", |h| {
        h.snapshot().default_core_version == "test-alternate"
    })
    .await;
    let selected = refreshed(&service, &allowed, select).await;
    assert_eq!(selected.default_core_version, "test-alternate");
    let replay = service
        .set_allow_list(request(allow, Role::Admin))
        .await
        .unwrap()
        .into_inner()
        .receipt;
    assert_eq!(replay, receipt);
    assert_eq!(snapshot(&service).await.revision, selected.revision);

    let purge = service
        .purge_all_data(request(
            PurgeAllDataRequest {
                header: header("purge", &selected),
                confirm: true,
            },
            Role::Admin,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt;
    let purged = refreshed(&service, &selected, purge).await;
    assert!(purged.instances.is_empty());
    assert_eq!(purged.default_core_version, start.default_core_version);
    let next = service
        .set_allow_list(request(
            SetAllowListRequest {
                header: header("after-purge", &purged),
                entries: admin_entries(),
            },
            Role::Admin,
        ))
        .await
        .unwrap()
        .into_inner()
        .receipt
        .unwrap();
    assert_eq!(next.revision, purged.revision + 1);
    host.shutdown().await;
}

#[tokio::test]
async fn an_older_instance_event_does_not_consume_a_queued_settings_revision() {
    let world = World::new();
    let mut host = world.start();
    host.wait_serving().await;
    let mut events = host.handle.subscribe();
    host.hold();
    let instance = host
        .apply("a", lifecycle_common::spec("net"), Desired::Stopped)
        .await;
    let settings = world
        .ledger
        .commit(
            instance.revision,
            changes(
                "settings",
                2,
                vec![Change::SetAllowList(admin_entries())],
                vec![],
            ),
        )
        .await
        .unwrap();
    // A single wake drains both durable tickets in order.
    host.notify().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut saw_instance = false;
        loop {
            match events.recv().await.unwrap().payload {
                event::Payload::DesiredChanged(change) => {
                    assert_eq!(change.revision, instance.revision);
                    saw_instance = true;
                }
                event::Payload::ResyncRequired(_) => {
                    assert!(saw_instance);
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(host.snapshot().revision, settings.revision);
    host.shutdown().await;
}

#[tokio::test]
async fn gone_does_not_publish_the_revision_of_an_unapplied_core_selection() {
    let world = World::new();
    let mut host = world.start();
    host.wait_serving().await;
    host.apply("a", lifecycle_common::spec("net"), Desired::Stopped)
        .await;
    host.wait_state("a", InstanceState::Stopped).await;
    let mut events = host.handle.subscribe();
    host.hold();
    let removal = host.remove("a").await;
    // The actor has applied removal when the supervisor reports Gone. Pause the
    // actor's desired-state read so the later commit is durable and enqueued
    // when it reads the ledger revision for this earlier report.
    let (entered, resume) = world.ledger.pause_desired_after_ticket(removal.ticket);
    host.notify().await;
    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .unwrap()
        .unwrap();
    let select = world
        .ledger
        .commit(
            removal.revision,
            changes(
                "select",
                3,
                vec![Change::SelectCore(Some("test-alternate".into()))],
                vec![],
            ),
        )
        .await
        .unwrap();
    host.handle
        .send(etd_host_core::api::Command::Committed {
            receipt: select.clone(),
        })
        .await
        .unwrap();
    resume.send(Ok(())).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut removed = false;
        loop {
            match events.recv().await.unwrap().payload {
                event::Payload::InstanceRemoved(event) => {
                    assert_eq!(event.revision, removal.revision);
                    removed = true;
                }
                event::Payload::ResyncRequired(_) if removed => break,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    let view = host.snapshot();
    assert_eq!(view.revision, select.revision);
    assert_eq!(view.default_core_version, "test-alternate");
    assert!(view.instances.is_empty());
    host.shutdown().await;
}
