//! Scrub the generated configuration independently of the directory's reclaim rank.
//! Process quarantine still holds every other effect until explicit retry.
use super::{Ctx, ReclaimEngineImpl};
use crate::{
    Effect, EffectId, EffectKind, EffectState, LedgerError, ObjectKey, Probe, StoredGeneration,
};
use std::{collections::BTreeMap, io, sync::Arc};

pub(super) type EpochConfigCleanup = dyn Fn(&Effect) -> io::Result<()> + Send + Sync;

impl ReclaimEngineImpl {
    pub(super) async fn clean_epoch_configs(
        &self,
        ctx: &mut Ctx<'_>,
        records: &[Effect],
        held: &mut Option<String>,
    ) -> Result<BTreeMap<EffectId, String>, LedgerError> {
        let mut holds = BTreeMap::new();
        let Some(cleanup) = &self.epoch_config_cleanup else {
            return Ok(holds);
        };
        for dir in records {
            let Some((instance, epoch)) = dir.scope.generation() else {
                continue;
            };
            if dir.kind != EffectKind::RuntimeDir
                || matches!(dir.state, EffectState::Candidate | EffectState::Conflict)
            {
                continue;
            }
            let generation = ctx.ledger.generation(instance, epoch).await?;
            if let Err(why) = self.config_exit_check(ctx, dir, generation.as_ref()).await {
                held.get_or_insert_with(|| why.clone());
                let note = format!("config.toml retained ({why}). Cleanup will retry.");
                ctx.notes
                    .push(format!("{} epoch {}: {note}", instance, epoch.0));
                holds.insert(dir.id.clone(), note);
                continue;
            }

            if !matches!((&dir.key, &generation), (ObjectKey::Path { path }, Some(g)) if path == &g.inputs.runtime_dir)
            {
                let note = "config.toml cleanup refused because the directory differs from the generation plan";
                ctx.notes
                    .push(format!("{} epoch {}: {note}", instance, epoch.0));
                holds.insert(dir.id.clone(), note.into());
                continue;
            }
            let cleanup = Arc::clone(cleanup);
            let record = dir.clone();
            let result = tokio::task::spawn_blocking(move || cleanup(&record))
                .await
                .map_err(io::Error::other)
                .and_then(|result| result);
            if let Err(why) = result {
                let note = format!("standalone config.toml cleanup failed ({why})");
                ctx.notes
                    .push(format!("{} epoch {}: {note}", instance, epoch.0));
                holds.insert(dir.id.clone(), note);
            }
        }
        Ok(holds)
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
