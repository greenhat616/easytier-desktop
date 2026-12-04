//! What the elevated clean-up reports back (topic#51 msg#2333, msg#2337,
//! msg#2338): `etd-host reclaim --mode elevated-session --result-nonce <hex>`
//! writes a small JSON document to a protected file only it can write; the
//! UI reads it after the process exits and names the cause in plain words.
//!
//! The file is only ever a source of *reasons*. Success or failure, and the
//! kind of failure, come from the real exit code alone; the file's causes
//! are used only if its nonce is this run's and its `exit_code` equals the
//! real one. Everything in it is treated as hostile text: unknown fields,
//! another version or an unknown class reject the whole document, and every
//! string is stripped of control and bidi characters and capped.
//!
//! Format (version 1, written by etd-host `cleanup_result`):
//! `{"version":1,"nonce":"<32 hex>","exit_code":N,"causes":[{"class":…,"text":…,
//! "component"?,"reason"?,"windows_build"?,"subject"?}],"omitted"?:N,
//! "left_in_place":[{"standing":…,"text":…}],"left_omitted"?:N}`.
use serde::Deserialize;

/// The format this UI reads.
pub const VERSION: u32 = 1;
/// Lines shown under Details at most.
pub const MAX_DETAILS: usize = 50;
/// Characters per shown line at most.
pub const MAX_LINE: usize = 300;

/// A fresh nonce for one clean-up run: 32 lower-case hex characters.
pub fn new_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Why a clean-up stopped, by kind (the closed set etd-host writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CauseClass {
    OpenRecord,
    Candidate,
    Conflict,
    Generation,
    SweepUnverified,
    Refused,
    Error,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCause {
    class: CauseClass,
    text: String,
    #[serde(default)]
    component: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    windows_build: Option<String>,
    #[serde(default)]
    subject: Option<String>,
}

/// Why an object was left in place (the closed set etd-host writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftStanding {
    /// Found by EasyTier's prefix or a shared name only: not proven
    /// EasyTier's own.
    NotProvenOurs,
    /// A shared driver service (wintun, WinDivert) EasyTier installed.
    SharedDriver,
    /// A shared driver service that already existed or is another
    /// program's.
    PreexistingDriver,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeft {
    standing: LeftStanding,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResult {
    version: u32,
    nonce: String,
    exit_code: u32,
    causes: Vec<RawCause>,
    #[serde(default)]
    omitted: u32,
    left_in_place: Vec<RawLeft>,
    #[serde(default)]
    left_omitted: u32,
    /// Present only when firewall rules went through the PowerShell
    /// fallback (doc#27 Phase 2); optional within version 1.
    #[serde(default)]
    firewall_fallback: Option<String>,
}

/// The most causes or left-in-place items kept from one document (etd-host
/// writes at most 100 of each).
const MAX_ITEMS: usize = 200;

/// One object left in place, cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftItem {
    pub standing: LeftStanding,
    pub text: String,
}

/// What a finished clean-up left in place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftInPlace {
    pub items: Vec<LeftItem>,
    /// Items the clean-up counted but left out of its result.
    pub omitted: usize,
}

impl LeftInPlace {
    fn count(&self, standings: &[LeftStanding]) -> usize {
        self.items
            .iter()
            .filter(|item| standings.contains(&item.standing))
            .count()
    }

    /// The sentences after "Leftovers cleaned up.", by standing (opus
    /// msg#2353 m2): only shared drivers are "also used by other
    /// software"; the rest EasyTier could not prove were its own.
    pub fn summary(&self) -> Option<String> {
        let unproven = self.count(&[LeftStanding::NotProvenOurs]);
        let shared = self.count(&[LeftStanding::SharedDriver, LeftStanding::PreexistingDriver]);
        let mut sentences = Vec::new();
        if unproven > 0 {
            sentences.push(format!(
                "{} Easytier++ couldn't prove {} its own {} left in place.",
                plural(unproven, "item", "items"),
                if unproven == 1 { "was" } else { "were" },
                if unproven == 1 { "was" } else { "were" },
            ));
        }
        if shared > 0 {
            sentences.push(format!(
                "{} also used by other software {} left in place.",
                plural(shared, "shared driver", "shared drivers"),
                if shared == 1 { "was" } else { "were" },
            ));
        }
        if self.omitted > 0 {
            sentences.push(format!(
                "{} more {} not listed.",
                self.omitted,
                if self.omitted == 1 { "was" } else { "were" },
            ));
        }
        (!sentences.is_empty()).then(|| format!("{} See Details.", sentences.join(" ")))
    }

    /// One line per item, for Details.
    pub fn details(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .items
            .iter()
            .map(|item| item.text.clone())
            .take(MAX_DETAILS)
            .collect();
        let hidden = self.items.len() - lines.len() + self.omitted;
        if hidden > 0 {
            lines.push(format!("… and {hidden} more"));
        }
        lines
    }
}

/// One reason, cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    pub class: CauseClass,
    pub text: String,
    /// The sweep part that could not run (`firewall`), `[a-z_]` only.
    pub component: Option<String>,
    /// The firewall reason code (`fw_unavailable`, …), `[a-z_]` only.
    pub reason: Option<String>,
    /// Digits and dots only.
    pub windows_build: Option<String>,
    /// The object named (a firewall rule), cleaned.
    pub subject: Option<String>,
}

/// The causes and the left-in-place lines of one clean-up run, cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// Every cause the document holds (the headline counts all of them;
    /// only Details is capped, opus msg#2353 m1).
    pub causes: Vec<Cause>,
    /// Causes the clean-up counted but left out of its result: nothing is
    /// claimed about them.
    pub omitted: usize,
    pub left_in_place: LeftInPlace,
    /// Only the current user's ledger was judged (not `--all-users`), so
    /// "its records are all closed" can be proven.
    pub own_ledger_only: bool,
    /// The Details line saying firewall rules went through PowerShell, if
    /// they did (not an error; doc#27 section 8).
    pub firewall_fallback: Option<String>,
}

/// Text shown to the user: control and bidi characters removed, whitespace
/// runs collapsed, at most [`MAX_LINE`] characters.
pub fn clean(text: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    let mut out = String::new();
    for c in text.chars() {
        if bidi(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
    }
    let out = out.trim_end().to_owned();
    if out.chars().count() > MAX_LINE {
        let mut cut: String = out.chars().take(MAX_LINE - 1).collect();
        cut.push('…');
        cut
    } else {
        out
    }
}

fn word(value: Option<String>) -> Option<String> {
    value.filter(|v| {
        !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    })
}

fn build(value: Option<String>) -> Option<String> {
    value.filter(|v| {
        !v.is_empty() && v.len() <= 32 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

/// The report in `content`, if it is this run's: the nonce matches and its
/// exit code is the real one. Anything malformed is `None`, and the UI
/// falls back to the exit code's own text.
pub fn parse(
    content: &[u8],
    nonce: &str,
    exit_code: u32,
    own_ledger_only: bool,
) -> Option<CleanupReport> {
    let raw: RawResult = serde_json::from_slice(content).ok()?;
    if raw.version != VERSION || raw.nonce != nonce || raw.exit_code != exit_code {
        return None;
    }
    let kept = raw.causes.len().min(MAX_ITEMS);
    let omitted = raw.causes.len() - kept + raw.omitted as usize;
    let causes = raw
        .causes
        .into_iter()
        .take(MAX_ITEMS)
        .map(|cause| Cause {
            class: cause.class,
            text: clean(&cause.text),
            component: word(cause.component),
            reason: word(cause.reason),
            windows_build: build(cause.windows_build),
            subject: cause.subject.map(|s| clean(&s)).filter(|s| !s.is_empty()),
        })
        .collect();
    let left_kept = raw.left_in_place.len().min(MAX_ITEMS);
    let left_in_place = LeftInPlace {
        omitted: raw.left_in_place.len() - left_kept + raw.left_omitted as usize,
        items: raw
            .left_in_place
            .into_iter()
            .take(MAX_ITEMS)
            .map(|item| LeftItem {
                standing: item.standing,
                text: clean(&item.text),
            })
            .collect(),
    };
    Some(CleanupReport {
        causes,
        omitted,
        left_in_place,
        own_ledger_only,
        firewall_fallback: raw.firewall_fallback.as_deref().map(fallback_line),
    })
}

/// The Details line for a clean-up whose firewall rules went through the
/// PowerShell fallback (the same words as the host's reclaim note).
fn fallback_line(description: &str) -> String {
    clean(&format!(
        "Firewall rules were handled through PowerShell on this Windows version: {description}"
    ))
}

/// What a firewall cause says after its reason code (and its `build=` and
/// `rule="…"`): `fw_<reason> build=<n> rule="<name>": <details>`.
fn firewall_details(cause: &Cause) -> Option<&str> {
    let reason = cause.reason.as_deref()?;
    let rest = &cause.text[cause.text.find(reason)? + reason.len()..];
    // A rule name is quoted and may hold ": ".
    let rest = match rest.find("rule=\"") {
        Some(at) => {
            let name = &rest[at + "rule=\"".len()..];
            &name[name.find('"')? + 1..]
        }
        None => rest,
    };
    let details = rest.split_once(": ")?.1.trim();
    (!details.is_empty()).then_some(details)
}

/// The sentence of a PowerShell fallback that failed (doc#27 section 8),
/// naming what happened in plain words.
fn powershell_failed(cause: &Cause) -> String {
    let details = firewall_details(cause).unwrap_or("");
    if details.contains("the host ended PowerShell") {
        "The clean-up was stopped while PowerShell was removing firewall rules, so it isn't known whether all of Easytier++'s firewall rules are gone. Press Clean Up to try again.".into()
    } else if let Some((_, why)) = details.split_once(" is not started: ") {
        format!(
            "PowerShell wasn't used to remove firewall rules because it failed Easytier++'s safety check of its files: {why}. Firewall rules weren't removed. Press Clean Up to try again."
        )
    } else if details.is_empty() {
        "Removing firewall rules through PowerShell failed. Press Clean Up to try again.".into()
    } else {
        format!(
            "Removing firewall rules through PowerShell failed: {details}. Press Clean Up to try again."
        )
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The clean-up sentence of a sweep part that could not be checked
/// (doc#27 section 8, by reason code). Speaks of that part only.
fn unverified(cause: &Cause) -> String {
    let version = match &cause.windows_build {
        Some(build) => format!("on this Windows version (build {build})"),
        None => "on this Windows version".into(),
    };
    let rule = |text: &str| match &cause.subject {
        Some(name) => text.replace("{rule}", &format!(" (\"{name}\")")),
        None => text.replace("{rule}", ""),
    };
    match cause.reason.as_deref() {
        Some("fw_unavailable") => format!(
            "Firewall rules can't be checked {version}, so it isn't known whether any of Easytier++'s firewall rules remain."
        ),
        Some("fw_service_stopped") => "The Windows Defender Firewall service isn't running, so firewall rules couldn't be checked. Start that service, then press Clean Up again.".into(),
        Some("fw_check_interrupted") => "The check of Windows Firewall was interrupted before it finished, so firewall rules weren't checked. Press Clean Up to try again.".into(),
        Some("fw_powershell_failed") => powershell_failed(cause),
        // In the fallback a request may have been carried out before the
        // time ran out: say what is not known (the next clean-up checks).
        Some("fw_timeout") if firewall_details(cause).is_some_and(|d| d.contains("PowerShell")) => "PowerShell didn't finish removing firewall rules in time, so it isn't known whether all of Easytier++'s firewall rules are gone. Press Clean Up to try again; the next clean-up checks again.".into(),
        Some("fw_timeout") => "Windows Firewall didn't answer in time, so firewall rules weren't checked. Press Clean Up to try again.".into(),
        Some("fw_list_incomplete") => "Windows returned some firewall rules that couldn't be read, so it isn't known whether any of Easytier++'s rules remain. Press Clean Up to try again.".into(),
        Some("fw_rule_damaged") => rule("A firewall rule that looks like one of Easytier++'s{rule} can't be read, so it was left in place. You can remove it in Windows Firewall settings."),
        Some("fw_rule_changed") => rule("A firewall rule Easytier++ created{rule} was changed by something else, so it was left in place. You can remove it in Windows Firewall settings."),
        Some("fw_still_present") => rule("Windows accepted the request to remove a firewall rule{rule}, but the rule is still there. Press Clean Up to try again."),
        _ => match cause.component.as_deref() {
            Some("firewall") => format!(
                "Firewall rules couldn't be checked {version}, so it isn't known whether any of Easytier++'s firewall rules remain."
            ),
            Some(part) => format!(
                "The {part} part of the clean-up couldn't be checked, so it isn't known whether any of Easytier++'s changes there remain."
            ),
            None => "Part of the clean-up couldn't be checked, so it isn't known whether all of Easytier++'s changes are gone.".into(),
        },
    }
}

impl CleanupReport {
    fn count(&self, classes: &[CauseClass]) -> usize {
        self.causes
            .iter()
            .filter(|cause| classes.contains(&cause.class))
            .count()
    }

    /// Why the clean-up stopped, in plain words, built only from the
    /// classes present and claiming only what they prove (msg#2336).
    /// `None` when the report names no cause.
    pub fn headline(&self) -> Option<String> {
        if self.causes.is_empty() {
            return None;
        }
        let mut sentences = Vec::new();
        let records = self.count(&[CauseClass::OpenRecord, CauseClass::Generation]);
        let failed = self.count(&[CauseClass::Error, CauseClass::Refused]);
        if records > 0 {
            sentences.push(format!(
                "{} Easytier++ made could not be undone yet; they stay on record, and the next Clean Up or Connect retries them.",
                plural(records, "network change", "network changes")
            ));
        } else if self.own_ledger_only && failed == 0 && self.omitted == 0 {
            sentences
                .push("Easytier++'s records of its own network changes are all closed.".into());
        }
        let candidates = self.count(&[CauseClass::Candidate]);
        if candidates > 0 {
            sentences.push(format!(
                "{} named for this Easytier++ installation could not be removed.",
                plural(candidates, "object", "objects")
            ));
        }
        let conflicts = self.count(&[CauseClass::Conflict]);
        if conflicts > 0 {
            sentences.push(format!(
                "{} Easytier++ used now belong to something else, so they were left alone.",
                plural(conflicts, "name", "names")
            ));
        }
        for cause in &self.causes {
            match cause.class {
                CauseClass::SweepUnverified => sentences.push(unverified(cause)),
                CauseClass::Refused => {
                    sentences.push(format!("{}.", cause.text.trim_end_matches('.')))
                }
                CauseClass::Error => sentences.push(format!(
                    "The clean-up stopped with an error: {}.",
                    cause.text.trim_end_matches('.')
                )),
                _ => (),
            }
        }
        if self.omitted > 0 {
            sentences.push(format!(
                "{} more {} not recorded; see Details.",
                self.omitted,
                if self.omitted == 1 {
                    "reason was"
                } else {
                    "reasons were"
                },
            ));
        }
        sentences.dedup();
        Some(sentences.join(" "))
    }

    /// Every cause and every object left in place, one line each, for the
    /// Details expander.
    pub fn details(&self) -> Vec<String> {
        let label = |class: CauseClass| match class {
            CauseClass::OpenRecord => "Not undone yet",
            CauseClass::Generation => "Not closed yet",
            CauseClass::Candidate => "Not removed",
            CauseClass::Conflict => "Name taken",
            CauseClass::SweepUnverified => "Not checked",
            CauseClass::Refused => "Refused",
            CauseClass::Error => "Error",
        };
        let mut lines: Vec<String> = self
            .causes
            .iter()
            .map(|cause| format!("{}: {}", label(cause.class), cause.text))
            .take(MAX_DETAILS)
            .collect();
        let hidden = self.causes.len() - lines.len() + self.omitted;
        if hidden > 0 {
            lines.push(format!("… and {hidden} more reasons"));
        }
        lines.extend(self.left_in_place.details());
        lines.extend(self.firewall_fallback.clone());
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    /// What etd-host writes for the human's machine (msg#2320); the same
    /// document as etd-host's `the_document_is_the_one_the_ui_reads`.
    const SMOKE: &str = r#"{"version":1,"nonce":"0123456789abcdef0123456789abcdef","exit_code":1,"causes":[{"class":"sweep_unverified","text":"sweep failed: indeterminate: Windows sweep class firewall failed: firewall cleanup not supported on this Windows build: 10.0.26300 is not listed","component":"firewall","windows_build":"10.0.26300"}],"left_in_place":[{"standing":"not_proven_ours","text":"left in place: driver service wintun; found, not proven ours"}]}"#;

    #[test]
    fn the_smoke_machines_result_names_the_firewall_and_the_build() {
        let report = parse(SMOKE.as_bytes(), NONCE, 1, true).unwrap();
        assert_eq!(
            report.headline().unwrap(),
            "Easytier++'s records of its own network changes are all closed. Firewall rules couldn't be checked on this Windows version (build 10.0.26300), so it isn't known whether any of Easytier++'s firewall rules remain."
        );
        assert_eq!(report.details().len(), 2);
        assert!(report.details()[0].starts_with("Not checked: sweep failed"));
        // With --all-users only the first failing root was judged.
        let all = parse(SMOKE.as_bytes(), NONCE, 1, false).unwrap();
        assert!(!all.headline().unwrap().contains("all closed"));
    }

    #[test]
    fn only_this_runs_result_with_the_real_exit_code_counts() {
        assert!(parse(SMOKE.as_bytes(), NONCE, 1, true).is_some());
        // Another run's nonce.
        assert!(
            parse(
                SMOKE.as_bytes(),
                "ffffffffffffffffffffffffffffffff",
                1,
                true
            )
            .is_none()
        );
        // The file cannot turn a failure into another failure, or a success.
        assert!(parse(SMOKE.as_bytes(), NONCE, 0, true).is_none());
        assert!(parse(SMOKE.as_bytes(), NONCE, 4, true).is_none());
    }

    #[test]
    fn a_hostile_or_foreign_document_is_rejected_whole() {
        let cases = [
            SMOKE.replace(r#""version":1"#, r#""version":2"#),
            SMOKE.replace(r#""left_in_place""#, r#""extra":1,"left_in_place""#),
            SMOKE.replace(
                r#""component":"firewall""#,
                r#""component":"firewall","x":1"#,
            ),
            SMOKE.replace("sweep_unverified", "all_clean"),
            SMOKE.replace(r#""exit_code":1"#, r#""exit_code":-1"#),
            "[]".into(),
            String::new(),
            "{".repeat(10_000),
        ];
        for case in &cases {
            assert!(
                parse(case.as_bytes(), NONCE, 1, true).is_none(),
                "{case:.80}"
            );
        }
        assert!(parse(&[0xff, 0xfe], NONCE, 1, true).is_none());
    }

    #[test]
    fn shown_text_is_cleaned_and_capped() {
        assert_eq!(clean("a\u{202E}b\u{2066}c\u{200F}"), "abc");
        assert_eq!(clean("line1\r\nline2\t\x07x"), "line1 line2 x");
        let long = clean(&"x".repeat(1000));
        assert_eq!(long.chars().count(), MAX_LINE);
        assert!(long.ends_with('…'));
        // Codes and builds that are not codes or builds are dropped.
        let odd = SMOKE
            .replace(r#""component":"firewall""#, r#""component":"Fire wall""#)
            .replace(
                r#""windows_build":"10.0.26300""#,
                r#""windows_build":"26300; rm""#,
            );
        let report = parse(odd.as_bytes(), NONCE, 1, true).unwrap();
        assert_eq!(report.causes[0].component, None);
        assert_eq!(report.causes[0].windows_build, None);
        assert!(
            report
                .headline()
                .unwrap()
                .contains("Part of the clean-up couldn't be checked")
        );
        // Many left-in-place items: Details is capped and says so.
        let many = SMOKE.replace(
            r#""left_in_place":["#,
            &format!(
                r#""left_in_place":[{}"#,
                r#"{"standing":"shared_driver","text":"x"},"#.repeat(150)
            ),
        );
        let report = parse(many.as_bytes(), NONCE, 1, true).unwrap();
        let details = report.left_in_place.details();
        assert_eq!(details.len(), MAX_DETAILS + 1);
        assert_eq!(details.last().unwrap(), "… and 101 more");
        // An unknown standing rejects the document.
        let odd = SMOKE.replace("not_proven_ours", "ours");
        assert!(parse(odd.as_bytes(), NONCE, 1, true).is_none());
    }

    #[test]
    fn each_firewall_reason_has_its_own_sentence() {
        let cause = |reason: &str, build: Option<&str>, subject: Option<&str>| Cause {
            class: CauseClass::SweepUnverified,
            text: "sweep failed".into(),
            component: Some("firewall".into()),
            reason: Some(reason.into()),
            windows_build: build.map(Into::into),
            subject: subject.map(Into::into),
        };
        assert_eq!(
            unverified(&cause("fw_unavailable", Some("26300"), None)),
            "Firewall rules can't be checked on this Windows version (build 26300), so it isn't known whether any of Easytier++'s firewall rules remain."
        );
        assert_eq!(
            unverified(&cause(
                "fw_rule_damaged",
                None,
                Some("EasyTier x - Inbound")
            )),
            "A firewall rule that looks like one of Easytier++'s (\"EasyTier x - Inbound\") can't be read, so it was left in place. You can remove it in Windows Firewall settings."
        );
        assert_eq!(
            unverified(&cause("fw_still_present", None, None)),
            "Windows accepted the request to remove a firewall rule, but the rule is still there. Press Clean Up to try again."
        );
        for reason in [
            "fw_service_stopped",
            "fw_check_interrupted",
            "fw_timeout",
            "fw_list_incomplete",
            "fw_rule_changed",
        ] {
            let text = unverified(&cause(reason, None, None));
            assert!(
                !text.contains("couldn't be checked on this Windows version")
                    || reason == "fw_unavailable",
                "{reason}: {text}"
            );
            assert!(!text.to_lowercase().contains("everything"), "{text}");
        }
    }

    #[test]
    fn a_headline_claims_only_what_the_classes_prove() {
        let report = |classes: &[CauseClass]| CleanupReport {
            causes: classes
                .iter()
                .map(|&class| Cause {
                    class,
                    text: "x".into(),
                    component: None,
                    reason: None,
                    windows_build: None,
                    subject: None,
                })
                .collect(),
            omitted: 0,
            left_in_place: LeftInPlace::default(),
            own_ledger_only: true,
            firewall_fallback: None,
        };
        let open = report(&[CauseClass::OpenRecord, CauseClass::Generation])
            .headline()
            .unwrap();
        assert!(
            open.starts_with("2 network changes Easytier++ made could not be undone yet"),
            "{open}"
        );
        assert!(!open.contains("all closed"));
        let error = report(&[CauseClass::Error]).headline().unwrap();
        assert_eq!(error, "The clean-up stopped with an error: x.");
        let candidate = report(&[CauseClass::Candidate]).headline().unwrap();
        assert!(
            candidate.contains("1 object named for this Easytier++ installation"),
            "{candidate}"
        );
        assert_eq!(report(&[]).headline(), None);
    }

    /// opus msg#2353 m1: 61 candidates, then a generation and a firewall
    /// part: counted from the whole list, never "all closed".
    #[test]
    fn the_headline_counts_every_cause_not_only_the_shown_ones() {
        let cause = |class: &str| serde_json::json!({ "class": class, "text": "x" });
        let mut causes: Vec<_> = (0..61).map(|_| cause("candidate")).collect();
        causes.push(cause("generation"));
        causes.push(serde_json::json!({
            "class": "sweep_unverified",
            "text": "sweep failed",
            "component": "firewall",
            "reason": "fw_timeout"
        }));
        let document = serde_json::json!({
            "version": 1,
            "nonce": NONCE,
            "exit_code": 1,
            "causes": causes,
            "left_in_place": []
        });
        let report = parse(document.to_string().as_bytes(), NONCE, 1, true).unwrap();
        let headline = report.headline().unwrap();
        assert!(!headline.contains("all closed"), "{headline}");
        assert!(
            headline.starts_with("1 network change Easytier++ made"),
            "{headline}"
        );
        assert!(headline.contains("61 objects named"), "{headline}");
        assert!(
            headline.contains("Windows Firewall didn't answer in time"),
            "{headline}"
        );
        assert!(!headline.contains("error"), "{headline}");
        let details = report.details();
        assert_eq!(details.len(), MAX_DETAILS + 1);
        assert_eq!(details.last().unwrap(), "… and 13 more reasons");

        // Causes the clean-up left out: no claim about them, and not an
        // error either.
        let mut document = document;
        document["causes"] = serde_json::json!([cause("candidate")]);
        document["omitted"] = serde_json::json!(5);
        let report = parse(document.to_string().as_bytes(), NONCE, 1, true).unwrap();
        let headline = report.headline().unwrap();
        assert!(
            !headline.contains("all closed") && !headline.contains("error"),
            "{headline}"
        );
        assert!(
            headline.contains("5 more reasons were not recorded"),
            "{headline}"
        );
    }

    /// doc#27 Phase 2: the fallback's failures in plain words, and the
    /// optional field saying it was used.
    #[test]
    fn the_powershell_fallback_is_worded_by_what_happened() {
        let sweep = |reason: &str, details: &str| Cause {
            class: CauseClass::SweepUnverified,
            text: format!(
                "sweep failed: indeterminate: Windows sweep class firewall failed: {reason} rule=\"EasyTier a: b\": {details}"
            ),
            component: Some("firewall".into()),
            reason: Some(reason.into()),
            windows_build: None,
            subject: Some("EasyTier a: b".into()),
        };
        let ended = unverified(&sweep(
            "fw_powershell_failed",
            "the host ended PowerShell while this firewall operation ran; nothing more was asked of it",
        ));
        assert!(
            ended.starts_with("The clean-up was stopped while PowerShell"),
            "{ended}"
        );
        let checks = unverified(&sweep(
            "fw_powershell_failed",
            r"C:\Program Files\PowerShell\7\pwsh.exe is not started: C:\Program Files\PowerShell\7 is not protected from non-administrators: Users may write",
        ));
        assert!(
            checks.contains("failed Easytier++'s safety check of its files: C:\\Program Files\\PowerShell\\7 is not protected"),
            "{checks}"
        );
        let other = unverified(&sweep(
            "fw_powershell_failed",
            "the rule could not be removed: Access is denied",
        ));
        assert_eq!(
            other,
            "Removing firewall rules through PowerShell failed: the rule could not be removed: Access is denied. Press Clean Up to try again."
        );
        let late = unverified(&sweep(
            "fw_timeout",
            "the time for this firewall operation was used up; nothing more was asked of PowerShell",
        ));
        assert!(late.contains("isn't known whether"), "{late}");
        // A native timeout keeps its own sentence.
        assert!(
            unverified(&sweep("fw_timeout", "no answer"))
                .starts_with("Windows Firewall didn't answer")
        );

        // The field is optional: without it nothing is said; with it,
        // Details has one line, and the document is still version 1.
        assert_eq!(
            parse(SMOKE.as_bytes(), NONCE, 1, true)
                .unwrap()
                .firewall_fallback,
            None
        );
        let used = SMOKE.replacen(
            r#""version":1,"#,
            r#""version":1,"firewall_fallback":"PowerShell fallback (pwsh 7.6.10, C:\\P\\pwsh.exe): unreadable","#,
            1,
        );
        let report = parse(used.as_bytes(), NONCE, 1, true).unwrap();
        assert_eq!(
            report.details().last().unwrap(),
            r"Firewall rules were handled through PowerShell on this Windows version: PowerShell fallback (pwsh 7.6.10, C:\P\pwsh.exe): unreadable"
        );
        // Any other unknown field still rejects the document.
        let odd = SMOKE.replacen(r#""version":1,"#, r#""version":1,"powershell":true,"#, 1);
        assert!(parse(odd.as_bytes(), NONCE, 1, true).is_none());
    }

    /// opus msg#2353 m2: what was left in place is worded by standing.
    #[test]
    fn what_was_left_in_place_is_worded_by_standing() {
        let left = |standings: &[LeftStanding]| LeftInPlace {
            items: standings
                .iter()
                .map(|&standing| LeftItem {
                    standing,
                    text: "x".into(),
                })
                .collect(),
            omitted: 0,
        };
        assert_eq!(left(&[]).summary(), None);
        assert_eq!(
            left(&[LeftStanding::NotProvenOurs, LeftStanding::NotProvenOurs])
                .summary()
                .unwrap(),
            "2 items Easytier++ couldn't prove were its own were left in place. See Details."
        );
        assert_eq!(
            left(&[
                LeftStanding::SharedDriver,
                LeftStanding::NotProvenOurs,
                LeftStanding::PreexistingDriver
            ])
            .summary()
            .unwrap(),
            "1 item Easytier++ couldn't prove was its own was left in place. 2 shared drivers also used by other software were left in place. See Details."
        );
        assert!(
            !left(&[LeftStanding::NotProvenOurs])
                .summary()
                .unwrap()
                .contains("other software")
        );
    }

    #[test]
    fn a_nonce_is_32_lower_case_hex() {
        let nonce = new_nonce();
        assert_eq!(nonce.len(), 32);
        assert!(
            nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_ne!(nonce, new_nonce());
    }
}
