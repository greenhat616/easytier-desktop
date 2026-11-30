//! Present elevated-session results and Reclaim Report sweep notices.
//! Claims about ownership and cleanup come from the report's typed fields.
use super::{Diagnostic, t};
use etd_app::{
    SessionRefusal,
    cleanup_report::{CauseClass, CleanupReport, LeftInPlace, LeftStanding, MAX_DETAILS, clean},
    launcher_session::{CleanupDone, CleanupError},
};

// The host writes `reason [build=…] [rule="…"]: detail`. The quoted rule
// can contain colons and arbitrary words, including names of failure modes.
fn firewall_detail<'a>(text: &'a str, reason: &str) -> Option<&'a str> {
    let (_, tail) = text.split_once(reason)?;
    let after_rule = match tail.split_once("rule=\"") {
        Some((prefix, rule)) if !prefix.contains(": ") => rule.split_once('"')?.1,
        _ => tail,
    };
    after_rule.split_once(": ").map(|(_, detail)| detail.trim())
}

fn sweep_summary(
    component: Option<&str>,
    reason: Option<&str>,
    build: Option<&str>,
    text: &str,
) -> String {
    let detail = reason
        .and_then(|reason| firewall_detail(text, reason))
        .unwrap_or_default();
    let message = match reason {
        Some("fw_unavailable") => t!("UI3-reclaim.sweep.unavailable"),
        Some("fw_service_stopped") => t!("UI3-reclaim.sweep.service_stopped"),
        Some("fw_check_interrupted") => t!("UI3-reclaim.sweep.interrupted"),
        Some("fw_powershell_failed") if detail.starts_with("the host ended PowerShell") => {
            t!("UI3-reclaim.sweep.powershell_stopped")
        }
        Some("fw_powershell_failed") if detail.contains(" is not started: ") => {
            t!("UI3-reclaim.sweep.powershell_verification")
        }
        Some("fw_powershell_failed") => t!("UI3-reclaim.sweep.powershell_failed"),
        Some("fw_timeout") if detail.contains("PowerShell") => {
            t!("UI3-reclaim.sweep.powershell_timeout")
        }
        Some("fw_timeout") => t!("UI3-reclaim.sweep.timeout"),
        Some("fw_list_incomplete") => t!("UI3-reclaim.sweep.incomplete"),
        Some("fw_rule_damaged") => t!("UI3-reclaim.sweep.damaged"),
        Some("fw_rule_changed") => t!("UI3-reclaim.sweep.changed"),
        Some("fw_still_present") => t!("UI3-reclaim.sweep.still_present"),
        _ if component == Some("firewall") => t!("UI3-reclaim.sweep.firewall"),
        _ => {
            let part = match component {
                Some("interfaces") => t!("UI3-reclaim.sweep.interfaces"),
                Some("profiles") => t!("UI3-reclaim.sweep.profiles"),
                Some("drivers") => t!("UI3-reclaim.sweep.drivers"),
                Some("wfp") => t!("UI3-reclaim.sweep.wfp"),
                Some("magic") => t!("UI3-reclaim.sweep.magic"),
                Some("registry_rows") => t!("UI3-reclaim.sweep.registry"),
                _ => return t!("UI3-reclaim.sweep.unknown").to_owned(),
            };
            return t!("UI3-reclaim.sweep.part", part = part);
        }
    };
    match build {
        Some(build) => t!(
            "UI3-reclaim.sweep.on_build",
            summary = message,
            build = build
        ),
        None => message.to_owned(),
    }
}

/// Live reclaim notes carry the sweep reason in their text (the session result
/// carries it separately). Never infer a reason or build from a quoted rule name.
pub(super) fn sweep_note(note: &str, original: &str) -> Diagnostic {
    let header = note.split_once("rule=\"").map_or(note, |(head, _)| head);
    let mut words = header
        .split_whitespace()
        .map(|word| word.trim_end_matches([':', ',', ';', '.', ')']));
    let component = header
        .split_once("sweep class ")
        .and_then(|(_, rest)| rest.split_whitespace().next());
    let reason = words.clone().find(|word| word.starts_with("fw_"));
    let build = words
        .find_map(|word| word.strip_prefix("build="))
        .or_else(|| {
            header
                .split_once("on this Windows build: ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
        })
        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit() || c == b'.'));
    Diagnostic::new(sweep_summary(component, reason, build, note), original)
}

fn cleanup_details(left: &LeftInPlace, firewall_fallback: Option<&str>) -> Vec<String> {
    let mut lines: Vec<_> = left
        .items
        .iter()
        .take(MAX_DETAILS)
        .map(|item| item.text.clone())
        .collect();
    let hidden = (left.items.len() - lines.len()).saturating_add(left.omitted);
    if hidden != 0 {
        lines.push(t!("session.more_items", count = hidden));
    }
    if let Some(line) = firewall_fallback {
        // The app report includes the worker/version and the reason for using
        // it. Translate its fixed introduction and keep the diagnostic intact.
        const PREFIX: &str =
            "Firewall rules were handled through PowerShell on this Windows version: ";
        lines.push(match line.strip_prefix(PREFIX) {
            Some(description) => t!(
                "UI3-reclaim.sweep.powershell_used",
                description = description
            ),
            None => line.to_owned(),
        });
    }
    lines
}

pub(crate) fn done(done: &CleanupDone) -> Diagnostic {
    let left = &done.left_in_place;
    let mut unproven = 0;
    let mut shared = 0;
    for item in &left.items {
        match item.standing {
            LeftStanding::NotProvenOurs => unproven += 1,
            LeftStanding::SharedDriver | LeftStanding::PreexistingDriver => shared += 1,
        }
    }
    let mut summary = vec![t!("session.done_detail").to_owned()];
    if unproven != 0 {
        summary.push(t!("session.unproven", count = unproven));
    }
    if shared != 0 {
        summary.push(t!("session.shared", count = shared));
    }
    if left.omitted != 0 {
        summary.push(t!("session.more_items", count = left.omitted));
    }
    Diagnostic::new(
        summary.join(" "),
        cleanup_details(left, done.firewall_fallback.as_deref()).join("\n"),
    )
}

pub(crate) fn failure(error: &CleanupError) -> Diagnostic {
    let message = match error {
        CleanupError::Declined => t!("session.cleanup_declined"),
        CleanupError::Unsupported => t!("session.cleanup_unsupported"),
        CleanupError::Start(reason) => {
            return Diagnostic::new(t!("session.cleanup_start"), clean(reason));
        }
        CleanupError::Io(reason) => {
            return Diagnostic::new(t!("session.cleanup_io"), clean(reason));
        }
        CleanupError::Timeout(limit) => {
            return Diagnostic::new(t!("session.cleanup_timeout", seconds = limit.as_secs()), "");
        }
        CleanupError::Refused(reason) => match reason {
            SessionRefusal::ServiceInstalled => t!("session.cleanup_service"),
            SessionRefusal::NotConforming => t!("session.folder"),
            SessionRefusal::OtherUsersLeftovers => t!("session.other_users"),
            SessionRefusal::EndpointOccupied => t!("session.endpoint_occupied"),
            _ => return Diagnostic::new(t!("session.cleanup_refused"), reason.to_string()),
        },
        CleanupError::Failed { code, report } => {
            return match report {
                Some(report) => report_failure(*code, report),
                None => Diagnostic::new(t!("session.no_report", code = code), ""),
            };
        }
    };
    Diagnostic::new(message, "")
}

fn report_failure(code: u32, report: &CleanupReport) -> Diagnostic {
    let mut records = 0;
    let mut candidates = 0;
    let mut conflicts = 0;
    let mut errors = false;
    let mut findings = Vec::new();
    let mut lines = Vec::new();
    for cause in &report.causes {
        let label = match cause.class {
            CauseClass::OpenRecord => {
                records += 1;
                t!("session.open_record")
            }
            CauseClass::Generation => {
                records += 1;
                t!("session.generation")
            }
            CauseClass::Candidate => {
                candidates += 1;
                t!("session.candidate")
            }
            CauseClass::Conflict => {
                conflicts += 1;
                t!("session.conflict")
            }
            CauseClass::Refused => {
                errors = true;
                findings.push(t!("session.cleanup_refused").to_owned());
                t!("session.refused")
            }
            CauseClass::Error => {
                errors = true;
                findings.push(t!("session.report_error").to_owned());
                t!("session.error")
            }
            CauseClass::SweepUnverified => {
                findings.push(sweep_summary(
                    cause.component.as_deref(),
                    cause.reason.as_deref(),
                    cause.windows_build.as_deref(),
                    &cause.text,
                ));
                t!("session.unchecked")
            }
        };
        if lines.len() < MAX_DETAILS {
            lines.push(t!(
                "control.error_detail",
                title = label,
                reason = cause.text
            ));
        }
    }
    let hidden = (report.causes.len() - lines.len()).saturating_add(report.omitted);
    if hidden != 0 {
        lines.push(t!("session.more_causes", count = hidden));
    }
    lines.extend(cleanup_details(
        &report.left_in_place,
        report.firewall_fallback.as_deref(),
    ));

    let mut summary = Vec::new();
    if records != 0 {
        summary.push(t!("session.retry_records", count = records));
    } else if !report.causes.is_empty() && report.own_ledger_only && !errors && report.omitted == 0
    {
        summary.push(t!("session.records_closed").to_owned());
    }
    if candidates != 0 {
        summary.push(t!("session.candidates", count = candidates));
    }
    if conflicts != 0 {
        summary.push(t!("session.conflicts", count = conflicts));
    }
    findings.dedup();
    summary.extend(findings);
    if report.omitted != 0 {
        summary.push(t!("session.more_causes", count = report.omitted));
    }
    if summary.is_empty() {
        summary.push(t!("session.exit_code", code = code));
    }
    Diagnostic::new(summary.join(" "), lines.join("\n"))
}
