//! Discovery after a crash, separate from proving a ledgered generation gone.
use super::*;
use crate::identity::OrphanCandidate;
use std::collections::BTreeSet;

#[derive(PartialEq, Eq, Debug)]
enum Evidence {
    Foreign,
    Unattributed,
    Candidate,
}

fn evidence(owner: Option<bool>, image: Option<bool>, argv: Option<bool>) -> Evidence {
    if [owner, image, argv].contains(&Some(false)) {
        Evidence::Foreign
    } else if image == Some(true) || argv == Some(true) {
        Evidence::Candidate
    } else {
        Evidence::Unattributed
    }
}

fn skipped(pid: u32, name: &OsStr) {
    // An OS process name can contain separators, control characters or be absent.
    let name = Path::new(name).file_name().unwrap_or(OsStr::new("unknown"));
    tracing::info!(pid, ?name, "skipped process without installation evidence");
}

fn epoch_directory<'a>(argv: &[OsString], dirs: &'a [PathBuf]) -> Option<&'a PathBuf> {
    let mut matching = dirs
        .iter()
        .filter(|dir| argv_under(argv, dir) == Some(true));
    let dir = matching.next()?;
    matching.next().is_none().then_some(dir)
}

/// Discover unregistered kernels. A positive clue admits a process to strict
/// verification. It never supplies the verified identity required by the killer.
pub fn discover_orphans(
    marker: &ProcessMarker,
    dirs: &[PathBuf],
    known: &BTreeSet<(u32, String)>,
) -> Result<Vec<OrphanCandidate>, ProcessError> {
    #[cfg(target_os = "macos")]
    let listed = identity::all_pids()
        .map_err(|e| ProcessError::Enumeration(format!("kernel PID list: {e}")))?;
    let snapshot = identity::snapshot(ProcessesToUpdate::All)?;
    let own = snapshot
        .process(identity::pid(std::process::id()))
        .and_then(|p| p.user_id())
        .ok_or_else(|| ProcessError::Enumeration("cannot determine host user".into()))?;
    let mut found = Vec::new();
    let mut bindings = Vec::new();
    let mut count = 0usize;
    for process in snapshot.processes().values() {
        if identity::minimal_process(process) {
            continue;
        }
        let pid = process.pid().as_u32();
        match evidence(
            process.user_id().map(|uid| uid == own),
            process
                .exe()
                .and_then(|exe| marker_image::under(exe, &marker.exe_root)),
            argv_under(process.cmd(), &marker.cmdline_root),
        ) {
            Evidence::Foreign => continue,
            Evidence::Unattributed => {
                skipped(pid, process.name());
                count += 1;
                continue;
            }
            Evidence::Candidate => {}
        }
        // A PID alone cannot exclude a new orphan after PID reuse.
        if known
            .range((pid, String::new())..)
            .next()
            .is_some_and(|(p, _)| *p == pid)
            && read_token(pid)
                .ok()
                .flatten()
                .is_some_and(|token| known.contains(&(pid, token)))
        {
            continue;
        }
        let mut epoch_dir = epoch_directory(process.cmd(), dirs).cloned();
        let mut query = ProcessMarker {
            exe_root: marker.exe_root.clone(),
            cmdline_root: epoch_dir
                .clone()
                .unwrap_or_else(|| marker.cmdline_root.clone()),
        };
        let mut verified = marked_candidate(process, own, &query, MarkerUse::OrphanDiscovery);
        if epoch_dir.is_some() && matches!(verified, Ok(None)) {
            // The process may have changed its arguments between observations.
            // Losing one epoch marker does not exclude the installation.
            epoch_dir = None;
            query = marker.clone();
            verified = marked_candidate(process, own, &query, MarkerUse::OrphanDiscovery);
        }
        let identity = match verified {
            Ok(None) => continue,
            Ok(Some(id)) => {
                bindings.push((id.clone(), query));
                Ok(id)
            }
            Err(error) => Err(error),
        };
        found.push(OrphanCandidate {
            epoch_dir,
            identity,
        });
    }
    #[cfg(target_os = "macos")]
    for pid in listed {
        if pid != 0 && snapshot.process(identity::pid(pid)).is_none() {
            let name = identity::bsd_state(pid).ok().flatten().map(|s| s.name);
            skipped(pid, OsStr::new(name.as_deref().unwrap_or("unknown")));
            count += 1;
        }
    }
    tracing::info!(count, "processes skipped without installation evidence");
    let mut registry = marker_registry().lock().unwrap();
    registry.retain(|id, existing| {
        known.contains(&(id.pid, id.start_token.clone()))
            || existing.exe_root != marker.exe_root
            || !existing.cmdline_root.starts_with(&marker.cmdline_root)
    });
    registry.extend(bindings);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_process_with_only_owner_is_skipped() {
        assert_eq!(evidence(Some(true), None, None), Evidence::Unattributed);
        assert_eq!(evidence(None, None, None), Evidence::Unattributed);
    }

    #[test]
    fn only_one_matching_epoch_can_receive_a_scoped_hold() {
        let run = std::env::temp_dir();
        let dirs = [run.join("a/1"), run.join("b/1")];
        let mut argv = vec!["core".into(), dirs[0].join("config").into_os_string()];
        assert_eq!(epoch_directory(&argv, &dirs), Some(&dirs[0]));
        argv.push(dirs[1].join("config").into_os_string());
        assert_eq!(epoch_directory(&argv, &dirs), None);
        assert_eq!(epoch_directory(&[], &dirs), None);
    }

    #[test]
    fn a_single_installation_clue_needs_full_verification() {
        for (owner, image, argv) in [(Some(true), Some(true), None), (None, None, Some(true))] {
            assert_eq!(evidence(owner, image, argv), Evidence::Candidate);
            assert!(match_criteria(owner, image, argv).is_err());
        }
        assert_eq!(evidence(Some(false), Some(true), None), Evidence::Foreign);
        assert_eq!(evidence(None, Some(true), Some(false)), Evidence::Foreign);
    }
}
