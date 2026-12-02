//! The early config cleanup uses the process identity gate even when the
//! rest of the generation stays quarantined.
mod reclaim_support;

use etd_contract::InstanceId;
use etd_sysfx::{
    EffectKind, Epoch, GenerationOutcome, ReclaimEngine, ReclaimError, ReclaimScope, ResidueReason,
};
use etd_testkit::fakes::system::{Fault, Step};
use reclaim_support::World;

#[tokio::test]
async fn config_cleanup_rechecks_a_quarantined_process_without_releasing_the_epoch() {
    let w = World::new();
    let effects = w.running("a").await;
    let process = effects
        .iter()
        .find(|e| e.kind == EffectKind::Process)
        .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let config = scratch.path().join("config.toml");
    std::fs::write(&config, b"fixture").unwrap();
    let target = config.clone();
    let engine = w.engine().with_epoch_config_cleanup(move |_, mode| {
        assert_eq!(mode, etd_sysfx::engine::ConfigCleanup::RetainedDirectory);
        std::fs::remove_file(&target)
    });
    w.sys
        .inject(Fault::on(Step::Probe).kind(EffectKind::Process));
    let first = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert!(
        first
            .notes
            .iter()
            .any(|n| n.contains("config.toml retained"))
    );
    assert!(first.generations[0].residues.iter().any(|r|
        r.kind == EffectKind::RuntimeDir
        && matches!(&r.reason, ResidueReason::Indeterminate(why) if why.contains("config.toml retained"))));
    assert_eq!(std::fs::read(&config).unwrap(), b"fixture");

    w.sys.clear_faults();
    assert!(w.sys.vanish(EffectKind::Process, &process.key));
    let second = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert!(matches!(
        second.generations[0].outcome,
        GenerationOutcome::Quarantined(_)
    ));
    assert!(!config.exists());
    assert!(
        w.open()
            .await
            .iter()
            .any(|e| e.kind == EffectKind::RuntimeDir)
    );
}

#[tokio::test]
async fn confirmed_exit_removes_config_before_a_failed_lower_rank() {
    let w = World::new();
    w.running("a").await;
    w.sys.inject(
        Fault::on(Step::Reclaim)
            .kind(EffectKind::WinTunAdapter)
            .fail(ReclaimError::Busy("in use".into())),
    );
    let scratch = tempfile::tempdir().unwrap();
    let config = scratch.path().join("config.toml");
    std::fs::write(&config, b"fixture").unwrap();
    let target = config.clone();
    let engine = w.engine().with_epoch_config_cleanup(move |_, mode| {
        assert_eq!(mode, etd_sysfx::engine::ConfigCleanup::RetainedDirectory);
        std::fs::remove_file(&target)
    });
    let report = engine
        .reclaim_generation(&InstanceId::from("a"), Epoch(1))
        .await
        .unwrap();
    assert_eq!(report.outcome, GenerationOutcome::Pending);
    assert!(!config.exists());
    assert!(
        w.open()
            .await
            .iter()
            .any(|e| e.kind == EffectKind::RuntimeDir)
    );
}

#[tokio::test]
async fn standalone_unlink_failure_still_runs_normal_directory_reclaim() {
    let w = World::new();
    w.running("a").await;
    let engine = w
        .engine()
        .with_epoch_config_cleanup(|_, _| Err(std::io::Error::other("file busy")));
    let report = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert!(report.notes.iter().any(|note| note.contains("file busy")));
    assert_eq!(report.generations[0].outcome, GenerationOutcome::Closed);
    assert!(w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
    w.assert_clean();
}

#[tokio::test]
async fn a_released_process_record_still_requires_verified_exit() {
    let w = World::new();
    let records = w.running("a").await;
    let process = records
        .iter()
        .find(|e| e.kind == EffectKind::Process)
        .unwrap();
    // An administrator can release a conflicting record while its identity
    // is still live. A closed row by itself cannot authorize either removal.
    use etd_sysfx::{EffectState, Ledger};
    w.memory
        .transition(&process.id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    let engine = w
        .engine()
        .with_epoch_config_cleanup(|_, _| panic!("live epoch"));
    let first = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert!(
        first
            .notes
            .iter()
            .any(|note| note.contains("kernel process still present"))
    );
    assert!(!w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
}

#[tokio::test]
async fn repeated_unlink_failure_quarantines_the_directory_and_later_removes_only_the_config() {
    use etd_sysfx::{EffectState, QUARANTINE_AFTER, engine::ConfigCleanup};
    let w = World::new();
    w.running("a").await;
    w.sys.inject(
        Fault::on(Step::Reclaim)
            .kind(EffectKind::WinTunAdapter)
            .fail(ReclaimError::Busy("in use".into())),
    );
    let scratch = tempfile::tempdir().unwrap();
    let config = scratch.path().join("config.toml");
    let log = scratch.path().join("diagnostic.log");
    let busy = scratch.path().join("busy");
    for path in [&config, &log, &busy] {
        std::fs::write(path, b"fixture").unwrap();
    }
    let (target, lock) = (config.clone(), busy.clone());
    let engine = w.engine().with_epoch_config_cleanup(move |_, mode| {
        assert_eq!(mode, ConfigCleanup::RetainedDirectory);
        if lock.exists() {
            return Err(std::io::Error::other("file in use"));
        }
        std::fs::remove_file(&target)
    });
    let a = InstanceId::from("a");
    for failures in 1..=QUARANTINE_AFTER {
        engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
        let dir = w
            .open()
            .await
            .into_iter()
            .find(|e| e.kind == EffectKind::RuntimeDir)
            .unwrap();
        assert_eq!(dir.failures, failures);
        assert_eq!(
            dir.state == EffectState::Quarantined,
            failures == QUARANTINE_AFTER
        );
        assert!(dir.last_error.unwrap().contains("file in use"));
        assert_eq!(std::fs::read(&config).unwrap(), b"fixture");
        assert!(log.exists());
    }
    std::fs::remove_file(busy).unwrap();
    let report = engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
    assert!(matches!(report.outcome, GenerationOutcome::Quarantined(_)));
    assert!(!config.exists());
    for current in [&report, &w.engine().report().await.unwrap().generations[0]] {
        let dir = current
            .residues
            .iter()
            .find(|r| r.kind == EffectKind::RuntimeDir)
            .unwrap();
        assert_eq!(dir.reason, ResidueReason::Pending);
    }
    assert_eq!(std::fs::read(&log).unwrap(), b"fixture");
    assert!(!w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
}

#[tokio::test]
async fn legacy_ownership_doubt_is_persisted_once_while_directory_is_held() {
    let w = World::new();
    w.running("a").await;
    w.sys.inject(
        Fault::on(Step::Reclaim)
            .kind(EffectKind::WinTunAdapter)
            .fail(ReclaimError::Busy("in use".into())),
    );
    let engine = w.engine().with_epoch_config_cleanup(|_, _| {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "legacy directory identity unavailable",
        ))
    });
    let a = InstanceId::from("a");
    for _ in 0..2 {
        engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
        let dir = w
            .open()
            .await
            .into_iter()
            .find(|e| e.kind == EffectKind::RuntimeDir)
            .unwrap();
        assert_eq!(dir.failures, 1);
        assert!(
            dir.last_error
                .unwrap()
                .contains("legacy directory identity unavailable")
        );
    }
    w.sys.clear_faults();
    assert_eq!(
        engine
            .reclaim_generation(&a, Epoch(1))
            .await
            .unwrap()
            .outcome,
        GenerationOutcome::Closed
    );
}

#[tokio::test]
async fn mismatched_generation_directory_skips_config_but_allows_ranked_reclaim() {
    use etd_sysfx::{EffectState, Ledger, ObjectKey};
    use reclaim_support::Fate;
    let w = World::new();
    w.add_instance("a").await;
    let mut intents = w.windows_intents("a", 1);
    let dir = intents
        .iter_mut()
        .find(|e| e.kind == EffectKind::RuntimeDir)
        .unwrap();
    dir.key = ObjectKey::Path {
        path: "run/a/legacy".into(),
    };
    for row in w.begin("a", intents).await {
        if row.kind == EffectKind::Process {
            w.memory
                .transition(&row.id, EffectState::Reclaimed, None)
                .await
                .unwrap();
        } else {
            w.settle(&row, Fate::Applied).await;
        }
    }
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = calls.clone();
    let engine = w.engine().with_epoch_config_cleanup(move |_, _| {
        observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    });
    // An earlier rank can keep the directory around for a pass. The
    // structural error must also skip standalone cleanup in that case.
    w.sys.inject(
        Fault::on(Step::Reclaim)
            .kind(EffectKind::WinTunAdapter)
            .times(1)
            .fail(ReclaimError::Busy("retry".into())),
    );
    let first = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert_eq!(first.generations[0].outcome, GenerationOutcome::Pending);
    assert!(
        first
            .notes
            .iter()
            .any(|note| note.contains("marker does not identify this directory"))
    );
    let second = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert_eq!(second.generations[0].outcome, GenerationOutcome::Closed);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
    w.assert_clean();
}

#[tokio::test]
async fn indeterminate_process_rechecks_count_once_each_pass_and_recover_in_place() {
    use etd_sysfx::{EffectState, Ledger, QUARANTINE_AFTER};
    let w = World::new();
    let rows = w.running("a").await;
    let process = rows.iter().find(|e| e.kind == EffectKind::Process).unwrap();
    w.memory
        .transition(&process.id, EffectState::Reclaimed, None)
        .await
        .unwrap();
    let engine = w.engine().with_epoch_config_cleanup(|_, _| Ok(()));
    w.sys
        .inject(Fault::on(Step::Probe).kind(EffectKind::Process));
    let a = InstanceId::from("a");
    for failures in 1..=QUARANTINE_AFTER {
        engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
        let row = w
            .open()
            .await
            .into_iter()
            .find(|e| e.kind == EffectKind::RuntimeDir)
            .unwrap();
        assert_eq!(row.failures, failures);
        assert_eq!(
            row.state == EffectState::Quarantined,
            failures == QUARANTINE_AFTER
        );
        assert!(
            row.last_error
                .as_deref()
                .unwrap()
                .contains("config.toml retained")
        );
    }
    assert!(!w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
    w.sys.clear_faults();
    assert!(w.sys.vanish(EffectKind::Process, &process.key));
    let report = engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
    assert!(matches!(report.outcome, GenerationOutcome::Quarantined(_)));
    let row = w
        .open()
        .await
        .into_iter()
        .find(|e| e.kind == EffectKind::RuntimeDir)
        .unwrap();
    assert!(row.last_error.is_none());
    assert_eq!(row.state, EffectState::Quarantined);
    assert_eq!(row.failures, QUARANTINE_AFTER);
}
