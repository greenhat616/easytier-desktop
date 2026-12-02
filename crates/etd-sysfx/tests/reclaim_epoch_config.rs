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
async fn failed_config_unlink_keeps_the_directory_open_for_the_next_pass() {
    let w = World::new();
    w.running("a").await;
    let a = InstanceId::from("a");
    let scratch = tempfile::tempdir().unwrap();
    let busy = scratch.path().join("busy");
    std::fs::write(&busy, b"fixture").unwrap();
    let lock = busy.clone();
    let engine = w.engine().with_epoch_config_cleanup(move |_| {
        if lock.exists() {
            return Err(std::io::Error::other("file busy"));
        }
        Ok(())
    });
    let first = engine.reclaim_generation(&a, Epoch(1)).await.unwrap();
    assert!(first.residues.iter().any(|r| r.kind == EffectKind::RuntimeDir &&
        matches!(&r.reason, ResidueReason::Indeterminate(why) if why.contains("file busy"))));
    assert!(!w.sys.reclaim_order().contains(&EffectKind::RuntimeDir));
    std::fs::remove_file(busy).unwrap();
    assert_eq!(
        engine
            .reclaim_generation(&a, Epoch(1))
            .await
            .unwrap()
            .outcome,
        GenerationOutcome::Closed
    );
}
