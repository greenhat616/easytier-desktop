//! Admission and generation attribution for process marker queries.
use super::*;

/// Whether the observed fields tie a process to the requested installation marker.
#[derive(PartialEq, Eq, Debug)]
pub enum MarkerEvidence {
    Foreign,
    Unattributed,
    Candidate,
}

fn evidence(owner: Option<bool>, image: Option<bool>, argv: Option<bool>) -> MarkerEvidence {
    if [owner, image, argv].contains(&Some(false)) {
        MarkerEvidence::Foreign
    } else if image == Some(true) || argv == Some(true) {
        MarkerEvidence::Candidate
    } else {
        MarkerEvidence::Unattributed
    }
}

pub(super) fn log_skipped(pid: u32, name: &OsStr) {
    // An OS process name can contain separators, control characters or be absent.
    let name = Path::new(name).file_name().unwrap_or(OsStr::new("unknown"));
    tracing::info!(pid, ?name, "skipped process without installation evidence");
}

/// Admission to strict verification, shared by every marker query.
pub fn marker_evidence(
    marker: &ProcessMarker,
    owner: Option<bool>,
    image: Option<&Path>,
    argv: &[OsString],
) -> MarkerEvidence {
    evidence(
        owner,
        image.and_then(|exe| marker_image::under(exe, &marker.exe_root)),
        argv_under(argv, &marker.cmdline_root),
    )
}

impl identity::UnconfirmedMarker {
    pub fn new(
        pid: u32,
        start_token: Option<String>,
        argv: &[OsString],
        root: &Path,
        error: ProcessError,
    ) -> Self {
        Self {
            pid,
            start_token,
            argument_under_root: argv_under(argv, root) == Some(true),
            directory_hint: directory_hint(argv, root),
            error,
        }
    }
}

/// Return only the first two directory components (instance and epoch for
/// an installation-wide query). Ambiguous or unresolved paths stay unscoped.
pub(super) fn directory_hint(argv: &[OsString], root: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let normalized_root = identity::normalized(root).ok();
    let mut hint = None;
    for arg in argv
        .iter()
        .skip(1)
        .map(Path::new)
        .filter(|arg| identity::under(arg, root))
    {
        let normalized = identity::normalized(arg).ok();
        let relative = normalized
            .as_deref()
            .zip(normalized_root.as_deref())
            .and_then(|(arg, root)| arg.strip_prefix(root).ok())
            .or_else(|| arg.strip_prefix(root).ok())?;
        let mut parts = relative.components();
        let (Some(Component::Normal(instance)), Some(Component::Normal(epoch))) =
            (parts.next(), parts.next())
        else {
            return None;
        };
        let dir = root.join(instance).join(epoch);
        if hint.as_ref().is_some_and(|old| *old != dir) {
            return None;
        }
        hint = Some(dir);
    }
    hint
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_process_with_only_owner_is_skipped() {
        assert_eq!(
            evidence(Some(true), None, None),
            MarkerEvidence::Unattributed
        );
        assert_eq!(evidence(None, None, None), MarkerEvidence::Unattributed);
    }

    #[test]
    fn only_one_matching_epoch_can_receive_a_scoped_hold() {
        let run = std::env::temp_dir();
        let dirs = [run.join("a/1"), run.join("b/1")];
        let mut argv = vec!["core".into(), dirs[0].join("config").into_os_string()];
        assert_eq!(directory_hint(&argv, &run), Some(dirs[0].clone()));
        argv.push(dirs[1].join("config").into_os_string());
        assert_eq!(directory_hint(&argv, &run), None);
        assert_eq!(directory_hint(&[], &run), None);
    }

    #[test]
    fn a_single_installation_clue_needs_full_verification() {
        for (owner, image, argv) in [(Some(true), Some(true), None), (None, None, Some(true))] {
            assert_eq!(evidence(owner, image, argv), MarkerEvidence::Candidate);
            assert!(match_criteria(owner, image, argv).is_err());
        }
        assert_eq!(
            evidence(Some(false), Some(true), None),
            MarkerEvidence::Foreign
        );
        assert_eq!(
            evidence(None, Some(true), Some(false)),
            MarkerEvidence::Foreign
        );
    }
}
