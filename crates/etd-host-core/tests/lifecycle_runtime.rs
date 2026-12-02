//! Runtime tickets and deferred settings use the ordinary generation supervisor.
mod lifecycle_common;
use etd_contract::{
    Desired, InstanceState as S,
    v1::{KernelLogLevel, Realization},
};
use etd_host_core::api::Command;
use etd_sysfx::{Epoch, Ledger, RuntimeCommit, RuntimeReceipt, RuntimeTarget};
use etd_testkit::conformance::ledger::request;
use lifecycle_common::*;

#[tokio::test]
async fn partial_patch_is_decided_by_readback_and_never_restarts_the_epoch() {
    for (matched, timeout) in [(true, false), (false, false), (true, true), (false, true)] {
        let world = World::new();
        let mut h = world.start();
        h.wait_serving().await;
        let mut target = spec("net");
        h.apply("a", target.clone(), Desired::Running).await;
        h.wait_state("a", S::ReadyFull).await;
        let epoch = Epoch(h.status("a").unwrap().epoch);
        let (profile_tx, profile_rx) = tokio::sync::oneshot::channel();
        h.handle
            .send(Command::RunningRuntimeProfile {
                instance: "a".into(),
                epoch,
                reply: profile_tx,
            })
            .await
            .unwrap();
        let (core, entry) = profile_rx.await.unwrap().unwrap();
        assert_eq!(core.sha256, SHA);
        assert_eq!(entry.version, h.status("a").unwrap().core_version);
        assert!(entry.operation_capabilities.is_empty());
        let original = world.last_kernel();
        let revision = world.ledger.desired().await.unwrap().0;
        target.hostname = "new-node".into();
        let result = world
            .ledger
            .commit_runtime(
                revision,
                request("change", 11),
                RuntimeCommit {
                    instance: "a".into(),
                    epoch,
                    spec: target,
                    target: RuntimeTarget::Hostname,
                },
            )
            .await
            .unwrap();
        let RuntimeReceipt::Committed(receipt) = result else {
            panic!("new receipt required")
        };
        world.driver.runtime_reads([Ok(false), Ok(matched)]);
        if timeout {
            world.driver.stall_runtime_patch();
        }
        world
            .ledger
            .fail_runtime_lookup_once
            .store(true, std::sync::atomic::Ordering::SeqCst);
        h.handle
            .send(Command::Committed {
                receipt: receipt.clone(),
            })
            .await
            .unwrap();
        h.until_still("original desired-state lookup failed", |_| {
            !world
                .ledger
                .fail_runtime_lookup_once
                .load(std::sync::atomic::Ordering::SeqCst)
        })
        .await;
        world.clock.advance(std::time::Duration::from_secs(1));
        h.settle().await;
        assert_eq!(h.status("a").unwrap().epoch, epoch.0);
        let (tx, rx) = tokio::sync::oneshot::channel();
        h.handle
            .send(Command::RealizeRuntime {
                instance: "a".into(),
                epoch,
                ticket: receipt.ticket.clone(),
                edit: std::sync::Arc::new(etd_core_api::RuntimeEdit::Hostname("new-node".into())),
                reply: tx,
            })
            .await
            .unwrap();
        if timeout {
            h.until_still("one stalled patch", |_| world.driver.runtime_patches() == 1)
                .await;
            world.clock.advance(std::time::Duration::from_secs(3));
        }
        let verified = rx.await.unwrap().is_ok();
        world
            .ledger
            .settle_runtime(&receipt.ticket, epoch, verified)
            .await
            .unwrap();
        h.settle().await;
        assert_eq!(world.driver.runtime_patches(), 1);
        assert_eq!(verified, matched);
        let outcome = world
            .ledger
            .runtime_status(&receipt.ticket, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            outcome.state(),
            if matched {
                Realization::Verified
            } else {
                Realization::NeedsReconcile
            }
        );
        assert_eq!(h.status("a").unwrap().epoch, epoch.0);
        assert_eq!(world.last_kernel(), original);
        h.shutdown().await;
    }
}

#[tokio::test]
async fn saved_console_level_follows_the_next_launch_only() {
    let world = World::new();
    world
        .driver
        .set_config_capabilities(&[etd_contract::capability::CONFIG_CONSOLE_LOG_LEVEL]);
    let mut h = world.start();
    h.wait_serving().await;
    let mut target = spec("net");
    h.apply("a", target.clone(), Desired::Running).await;
    h.wait_state("a", S::ReadyFull).await;
    let status = h.status("a").unwrap();
    let epoch = status.epoch;
    assert_eq!(
        status.effective_console_log_level,
        Some(KernelLogLevel::Info as i32)
    );
    world
        .ledger
        .fail_runtime_lookup_once
        .store(true, std::sync::atomic::Ordering::SeqCst);
    target.console_log_level = Some(KernelLogLevel::Warn as i32);
    h.apply("a", target.clone(), Desired::Running).await;
    h.settle().await;
    assert_eq!(h.status("a").unwrap().epoch, epoch);
    assert_eq!(
        h.status("a").unwrap().effective_console_log_level,
        Some(KernelLogLevel::Info as i32)
    );
    assert_eq!(
        world.ledger.desired().await.unwrap().1[0]
            .spec
            .as_ref()
            .unwrap()
            .console_log_level,
        target.console_log_level
    );
    assert!(
        world
            .ledger
            .fail_runtime_lookup_once
            .load(std::sync::atomic::Ordering::SeqCst),
        "a console-only save needs no restart lookup"
    );
    h.set_desired("a", Desired::Stopped).await.unwrap();
    h.wait_state("a", S::Stopped).await;
    assert_eq!(h.status("a").unwrap().effective_console_log_level, None);
    h.set_desired("a", Desired::Running).await.unwrap();
    h.wait_state("a", S::ReadyFull).await;
    assert!(h.status("a").unwrap().epoch > epoch);
    assert_eq!(
        h.status("a").unwrap().effective_console_log_level,
        target.console_log_level
    );
    h.shutdown().await;
}

#[tokio::test]
async fn ordinary_apply_retries_after_a_transient_ledger_lookup_failure() {
    use std::sync::atomic::Ordering;
    let world = World::new();
    let mut h = world.start();
    h.wait_serving().await;
    let mut target = spec("net");
    h.apply("a", target.clone(), Desired::Running).await;
    h.wait_state("a", S::ReadyFull).await;
    let epoch = h.status("a").unwrap().epoch;
    world
        .ledger
        .fail_runtime_lookup_once
        .store(true, Ordering::SeqCst);
    target.hostname = "updated".into();
    h.apply("a", target.clone(), Desired::Running).await;
    h.until_still("one failed desired-state lookup", |_| {
        !world.ledger.fail_runtime_lookup_once.load(Ordering::SeqCst)
    })
    .await;
    assert_eq!(h.status("a").unwrap().epoch, epoch);
    h.until("ordinary configuration starts without another save", |h| {
        h.status("a")
            .is_some_and(|s| s.epoch > epoch && s.state() == S::ReadyFull)
    })
    .await;
    let launched = world
        .ledger
        .generation(&"a".into(), Epoch(h.status("a").unwrap().epoch))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(launched.inputs.spec.hostname, target.hostname);
    h.shutdown().await;
}
