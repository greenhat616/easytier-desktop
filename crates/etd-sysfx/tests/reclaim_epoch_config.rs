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
    let engine = w
        .engine()
        .with_epoch_config_cleanup(move |_| std::fs::remove_file(&target));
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
    let engine = w
        .engine()
        .with_epoch_config_cleanup(move |_| std::fs::remove_file(&target));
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
        .with_epoch_config_cleanup(|_| Err(std::io::Error::other("file busy")));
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
        .with_epoch_config_cleanup(|_| panic!("live epoch"));
    let first = engine.reclaim_all(ReclaimScope::Instances).await.unwrap();
    assert!(
        first
            .notes
            .iter()
            .any(|note| note.contains("kernel process still present"))
    );
    assert!(!w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
}
