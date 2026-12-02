//! Scrub the generated configuration independently of the directory's reclaim rank.
//! Process quarantine still holds every other effect until explicit retry.
use super::{Ctx, ReclaimEngineImpl};
use crate::{
    Effect, EffectId, EffectKind, EffectState, LedgerError, ObjectKey, Probe, StoredGeneration,
};
use std::{collections::BTreeMap, io};

/// How the current reclaim pass will dispose of this directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigCleanup {
    /// Wipe best-effort. The ordinary directory reclaimer will remove the entry.
    WholeDirectory,
    /// The directory remains open. Wipe best-effort and unlink just the config.
    RetainedDirectory,
}

pub(super) type EpochConfigCleanup = dyn Fn(&Effect, ConfigCleanup) -> io::Result<()> + Send + Sync;

pub(super) fn eligible(dir: &Effect) -> bool {
    dir.kind == EffectKind::RuntimeDir
        && dir.scope.generation().is_some()
        && !matches!(dir.state, EffectState::Candidate | EffectState::Conflict)
}

impl ReclaimEngineImpl {
    pub(super) async fn confirm_config_processes(
        &self,
        ctx: &mut Ctx<'_>,
        records: &[Effect],
        held: &mut Option<String>,
    ) -> Result<BTreeMap<EffectId, String>, LedgerError> {
        let mut holds = BTreeMap::new();
        if self.epoch_config_cleanup.is_none() {
            return Ok(holds);
        }
        for dir in records {
            let Some((instance, epoch)) = dir.scope.generation() else {
                continue;
            };
            if !eligible(dir) {
                continue;
            }
            let generation = ctx.ledger.generation(instance, epoch).await?;
            if let Err(why) = self.config_exit_check(ctx, dir, generation.as_ref()).await {
                held.get_or_insert_with(|| why.clone());
                let note = format!("config.toml retained ({why}). Cleanup will retry.");
                ctx.notes
                    .push(format!("{} epoch {}: {note}", instance, epoch.0));
                holds.insert(dir.id.clone(), note);
            }
        }
        Ok(holds)
    }

    pub(super) async fn clean_config(&self, dir: &Effect, mode: ConfigCleanup) -> io::Result<()> {
        let Some(cleanup) = self.epoch_config_cleanup.clone() else {
            return Ok(());
        };
        let record = dir.clone();
        tokio::task::spawn_blocking(move || cleanup(&record, mode))
            .await
            .map_err(io::Error::other)?
    }

    /// Only directories left behind by the ranked pass need standalone unlink.
    /// A stable ownership refusal is recorded once. Retryable I/O uses the
    /// ledger's ordinary five-failure quarantine.
    pub(super) async fn clean_retained_configs(
        &self,
        ctx: &mut Ctx<'_>,
        open: &[Effect],
        holds: &BTreeMap<EffectId, String>,
        directory_failures: &BTreeMap<EffectId, u32>,
    ) -> Result<bool, LedgerError> {
        if self.epoch_config_cleanup.is_none() {
            return Ok(false);
        }
        let mut changed = false;
        for dir in open {
            if !eligible(dir) || holds.contains_key(&dir.id) {
                continue;
            }
            let Some(previous_failures) = directory_failures.get(&dir.id) else {
                continue;
            };
            let Err(error) = self
                .clean_config(dir, ConfigCleanup::RetainedDirectory)
                .await
            else {
                if dir
                    .last_error
                    .as_deref()
                    .is_some_and(|note| note.starts_with("Standalone config.toml cleanup failed"))
                {
                    ctx.notes.push(format!(
                        "{}: config.toml cleanup has succeeded. The directory remains open.",
                        dir.id.0
                    ));
                }
                continue;
            };
            let note = format!("Standalone config.toml cleanup failed ({error}).");
            ctx.notes.push(format!("{}: {note}", dir.id.0));
            // The full-directory attempt and standalone unlink can encounter the
            // same busy file in one pass. That counts as one failed pass.
            if dir.failures > *previous_failures {
                continue;
            }
            if error.kind() == io::ErrorKind::InvalidData || dir.state == EffectState::Quarantined {
                if dir.last_error.as_deref() != Some(&note) {
                    ctx.ledger.record_failure(&dir.id, &note).await?;
                    changed = true;
                }
            } else {
                ctx.reclaiming(dir).await?;
                ctx.fail(dir, &note).await?;
                changed = true;
            }
        }
        Ok(changed)
    }

    // A closed process record can also mean an administrator released a
    // conflict. A quarantined one may now be gone. Read both without changing
    // their state and accept only a verified absence (or a different boot).
    async fn config_exit_check(
        &self,
        ctx: &Ctx<'_>,
        dir: &Effect,
        generation: Option<&StoredGeneration>,
    ) -> Result<(), String> {
        let generation = generation.ok_or("missing generation plan")?;
        if !matches!(&dir.key, ObjectKey::Path { path } if path == &generation.inputs.runtime_dir) {
            return Err("kernel generation marker does not identify this directory".into());
        }
        let processes: Vec<_> = generation
            .effects
            .iter()
            .filter(|e| e.scope == dir.scope && e.kind == EffectKind::Process)
            .collect();
        if processes.is_empty() {
            return Err("missing process record".into());
        }
        for process in processes {
            if !matches!(&process.key, ObjectKey::Process { exe, cmdline_marker }
                if exe == &generation.inputs.core.binary && cmdline_marker == &generation.inputs.runtime_dir)
            {
                return Err("process identity key differs from the generation plan".into());
            }
            if ctx.boot.as_ref().is_some_and(|boot| *boot != process.boot) {
                continue;
            }
            let reclaimer = self
                .reclaimers
                .get(&EffectKind::Process)
                .ok_or("missing process reclaimer")?;
            match reclaimer.probe(process).await {
                Probe::Absent => {}
                Probe::Present(_) => return Err("kernel process still present".into()),
                Probe::Indeterminate(why) => return Err(why),
            }
        }
        Ok(())
    }
}
