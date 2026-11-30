//! The elevated clean-up's result for the unelevated UI (topic#51 msg#2333,
//! msg#2338): `reclaim --mode elevated-session --result-nonce <hex>` writes
//! what stopped it, or what it left in place, to the protected results file
//! the UI reads (`etd_sysfx_os::service::read_cleanup_result`). The UI starts
//! the clean-up through UAC, which cannot carry its output back.
//!
//! The format, version 1, one JSON object:
//! `{"version":1,"nonce":"<32 hex>","exit_code":<0..255>,"causes":[…],
//! "omitted"?:N,"left_in_place":[…],"left_omitted"?:N}`.
//! A cause is `{"class":"<class>","text":"…"}` plus, for `sweep_unverified`,
//! `"component"`, `"reason"`, `"windows_build"` and `"subject"` when known.
//! Classes: `open_record`, `candidate`, `conflict`, `generation`,
//! `sweep_unverified`, `refused`, `error`. A left-in-place item is
//! `{"standing":"not_proven_ours"|"shared_driver"|"preexisting_driver","text":"…"}`.
//! `omitted` and `left_omitted` count what was left out to fit.
//! `"firewall_fallback"?:"…"` is present only when firewall rules went
//! through the PowerShell fallback: the description
//! `etd_sysfx_os::windows::firewall_fallback_active` gives. It is optional
//! within version 1: a file without it is the same as before, and the
//! reader that ships with this writer accepts both. The UI
//! (etd-app `cleanup_report`) rejects anything else.
// main.rs uses the writer on Windows only (the elevated session form);
// tests that include host.rs do not use it.
#![cfg_attr(any(test, not(windows)), allow(dead_code))]
use super::SessionRefusal;
use serde::Serialize;
use std::sync::Mutex;

pub const VERSION: u32 = 1;
/// Lines kept per list; the rest is counted in the last line.
const MAX_LINES: usize = 100;

/// Why a clean-up stopped, by kind (a closed set the UI maps to words).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CauseClass {
    /// A record of this ledger whose change is not undone yet.
    OpenRecord,
    /// An object this installation can prove it made that was not removed.
    Candidate,
    /// A name a record holds now belongs to another object.
    Conflict,
    /// A generation that could not be closed.
    Generation,
    /// A part of the machine-wide check could not run, so nothing is proven
    /// for that part.
    SweepUnverified,
    /// The session host refused (its own exit codes 3 to 6).
    Refused,
    /// Any other error.
    Error,
}

/// One reason, as the CLI prints it after `blocking: `.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cause {
    pub class: CauseClass,
    pub text: String,
    /// `sweep_unverified` only: the sweep class that failed (`firewall`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// `sweep_unverified` only: the reason code (`fw_unavailable`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `sweep_unverified` only: the Windows build its message names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_build: Option<String>,
    /// `sweep_unverified` only: the object it names (a firewall rule).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

impl Cause {
    pub fn new(class: CauseClass, text: String) -> Self {
        Self {
            class,
            text,
            component: None,
            reason: None,
            windows_build: None,
            subject: None,
        }
    }

    /// A failed sweep note (`sweep failed: …`), with what it names when it
    /// names it (the contract with the firewall sweep, msg#2350): the sweep
    /// class (`sweep class <name> failed`), a reason code (the first
    /// `fw_…` token), the Windows build (`build=<digits>`, or the older
    /// `on this Windows build: <version>`) and a rule (`rule="<name>"`).
    pub fn sweep(note: &str) -> Self {
        let after = |marker: &str| note.find(marker).map(|at| &note[at + marker.len()..]);
        let token =
            |text: &str| -> String { text.trim_end_matches([':', ',', ';', '.', ')']).to_owned() };
        let component = after("sweep class ")
            .and_then(|rest| rest.split_whitespace().next())
            .map(token);
        // A rule name can hold anything: the reason and the build are read
        // only before it (opus msg#2357 n2).
        let head = note.split_once("rule=\"").map_or(note, |(head, _)| head);
        let reason = head.split_whitespace().map(token).find(|word| {
            word.len() > 3
                && word.starts_with("fw_")
                && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        });
        let digits = |build: &str| {
            !build.is_empty() && build.chars().all(|c| c.is_ascii_digit() || c == '.')
        };
        let windows_build = head
            .split_whitespace()
            .find_map(|word| word.strip_prefix("build="))
            .map(token)
            .or_else(|| {
                head.find("on this Windows build: ")
                    .map(|at| &head[at + "on this Windows build: ".len()..])
                    .and_then(|rest| rest.split_whitespace().next())
                    .map(token)
            })
            .filter(|build| digits(build));
        let subject = after("rule=\"")
            .and_then(|rest| rest.split_once('"'))
            .map(|(name, _)| name.to_owned())
            .filter(|name| !name.is_empty());
        Self {
            class: CauseClass::SweepUnverified,
            text: note.to_owned(),
            component,
            reason,
            windows_build,
            subject,
        }
    }
}

/// `reclaim` stopped on these; nothing it could not prove was released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimIncomplete {
    pub blockers: Vec<Cause>,
}

impl std::fmt::Display for ReclaimIncomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("reclaim incomplete; keeping ownership data for retry")?;
        for blocker in &self.blockers {
            write!(f, "\n  blocking: {}", blocker.text)?;
        }
        Ok(())
    }
}

impl std::error::Error for ReclaimIncomplete {}

/// Why an object was left in place, as the UI words it (opus msg#2353 m2):
/// only a shared driver is "also used by other software".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftStanding {
    /// Found by our prefix or a shared name only: not proven ours.
    NotProvenOurs,
    /// A shared driver service of ours (a purge).
    SharedDriver,
    /// A shared driver service that already existed or is another
    /// program's (a purge).
    PreexistingDriver,
}

/// One object left in place, with the line the CLI printed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Left {
    pub standing: LeftStanding,
    pub text: String,
}

static LEFT_IN_PLACE: Mutex<Vec<Left>> = Mutex::new(Vec::new());

/// A "left in place" line the reclaim printed, kept for the result.
pub fn record_left_in_place(standing: LeftStanding, line: &str) {
    let mut left = LEFT_IN_PLACE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    left.push(Left {
        standing,
        text: line.to_owned(),
    });
}

/// The causes of `result`: the blockers of an incomplete reclaim, a
/// refusal, or the error itself.
pub fn causes(result: &anyhow::Result<()>) -> Vec<Cause> {
    let Err(error) = result else {
        return Vec::new();
    };
    if let Some(incomplete) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ReclaimIncomplete>())
    {
        return incomplete.blockers.clone();
    }
    let class = if SessionRefusal::find(error).is_some() {
        CauseClass::Refused
    } else {
        CauseClass::Error
    };
    vec![Cause::new(class, format!("{error:#}"))]
}

#[derive(Serialize)]
struct Document<'a> {
    version: u32,
    nonce: &'a str,
    exit_code: u8,
    causes: &'a [Cause],
    /// Causes left out to fit (opus msg#2353 m1): the reader knows the list
    /// is incomplete and claims nothing from what it does not see.
    #[serde(skip_serializing_if = "is_zero")]
    omitted: usize,
    left_in_place: &'a [Left],
    #[serde(skip_serializing_if = "is_zero")]
    left_omitted: usize,
    /// How firewall rules were handled when not natively (doc#27 Phase 2).
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall_fallback: Option<&'a str>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Shorten `text` to at most `max` bytes, on a character boundary.
fn shorten(text: &mut String, max: usize) {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
}

/// The result document, at most `limit` bytes: at most [`MAX_LINES`] of
/// each list, then long texts, then the left-in-place items, then the
/// causes are shortened until it fits; what is left out is counted.
pub fn render(
    nonce: &str,
    exit_code: u8,
    causes: Vec<Cause>,
    left_in_place: Vec<Left>,
    firewall_fallback: Option<String>,
    limit: usize,
) -> Vec<u8> {
    let (causes_total, left_total) = (causes.len(), left_in_place.len());
    let firewall_fallback = firewall_fallback.map(|mut text| {
        shorten(&mut text, 300);
        text
    });
    let mut causes = causes;
    let mut left = left_in_place;
    causes.truncate(MAX_LINES);
    left.truncate(MAX_LINES);
    let mut shortened = false;
    loop {
        let document = serde_json::to_vec(&Document {
            version: VERSION,
            nonce,
            exit_code,
            causes: &causes,
            omitted: causes_total - causes.len(),
            left_in_place: &left,
            left_omitted: left_total - left.len(),
            firewall_fallback: firewall_fallback.as_deref(),
        })
        .expect("a result serializes");
        if document.len() <= limit || (causes.is_empty() && left.is_empty()) {
            return document;
        }
        if !shortened {
            for text in causes
                .iter_mut()
                .map(|cause| &mut cause.text)
                .chain(left.iter_mut().map(|item| &mut item.text))
            {
                shorten(text, 200);
            }
            shortened = true;
        } else if !left.is_empty() {
            left.truncate(left.len() / 2);
        } else {
            causes.truncate(causes.len() / 2);
        }
    }
}

/// A `--result-nonce`: exactly 32 lower-case hex characters.
pub fn nonce(text: &str) -> Result<String, String> {
    if text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(text.to_owned())
    } else {
        Err("expected 32 lower-case hex characters".into())
    }
}

/// Write the result of this run for the UI. A failure to write is reported
/// on stderr and changes nothing else: the UI then falls back to the exit
/// code.
#[cfg(windows)]
pub fn publish(nonce: &str, result: &anyhow::Result<()>) {
    use etd_sysfx_os::service::{HostFilesystem as _, NativeHostFilesystem, RESULT_LIMIT};
    let exit_code = match result {
        Ok(()) => 0,
        Err(error) => super::exit_status(error),
    };
    let left = std::mem::take(
        &mut *LEFT_IN_PLACE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let document = render(
        nonce,
        exit_code,
        causes(result),
        left,
        etd_sysfx_os::windows::firewall_fallback_active(),
        RESULT_LIMIT,
    );
    if let Err(error) = NativeHostFilesystem.write_cleanup_result(&document) {
        eprintln!("etd-host: the clean-up result for the app was not written: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_nonce_is_32_lower_case_hex() {
        assert_eq!(nonce(NONCE).unwrap(), NONCE);
        for bad in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef 123456789abcdef",
        ] {
            assert!(nonce(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_failed_sweep_names_its_part_and_the_windows_build() {
        // The human's output, msg#2320.
        let note = "sweep failed: indeterminate: Windows sweep class firewall failed: Windows error 50: firewall cleanup not supported on this Windows build: 10.0.26300 is not listed and its self-check failed: firewall cleanup not supported on this Windows build: rule CDPSvc-WFD-In-TCP has status 0x20000 (status 50)";
        let cause = Cause::sweep(note);
        assert_eq!(cause.class, CauseClass::SweepUnverified);
        assert_eq!(cause.component.as_deref(), Some("firewall"));
        assert_eq!(cause.windows_build.as_deref(), Some("10.0.26300"));
        assert_eq!((cause.reason, cause.subject), (None, None));
        assert_eq!(cause.text, note);
        let bare = Cause::sweep("sweep failed: indeterminate");
        assert_eq!((bare.component, bare.windows_build), (None, None));
    }

    #[test]
    fn a_failed_sweep_carries_the_firewall_reason_code() {
        let unavailable = Cause::sweep(
            "sweep failed: indeterminate: Windows sweep class firewall failed: fw_unavailable build=26300: layout unreadable",
        );
        assert_eq!(unavailable.reason.as_deref(), Some("fw_unavailable"));
        assert_eq!(unavailable.windows_build.as_deref(), Some("26300"));
        let damaged = Cause::sweep(
            "sweep failed: indeterminate: Windows sweep class firewall failed: fw_rule_damaged rule=\"EasyTier etd0a1b2c3d - Inbound\": status 0x80001",
        );
        assert_eq!(damaged.reason.as_deref(), Some("fw_rule_damaged"));
        assert_eq!(
            damaged.subject.as_deref(),
            Some("EasyTier etd0a1b2c3d - Inbound")
        );
        // A rule name that looks like a build or a reason is only a name.
        let named = Cause::sweep(
            "sweep failed: indeterminate: Windows sweep class firewall failed: fw_rule_changed rule=\"EasyTier build=7 fw_timeout\": why",
        );
        assert_eq!(named.reason.as_deref(), Some("fw_rule_changed"));
        assert_eq!(named.windows_build, None);
        assert_eq!(
            named.subject.as_deref(),
            Some("EasyTier build=7 fw_timeout")
        );
        // Not a code: upper case, or a bare prefix.
        assert_eq!(Cause::sweep("sweep failed: FW_X fw_ x").reason, None);
    }

    #[test]
    fn the_causes_are_the_blockers_or_the_error() {
        let blockers = vec![Cause::sweep("sweep failed: x")];
        let incomplete: anyhow::Result<()> = Err(anyhow::Error::new(ReclaimIncomplete {
            blockers: blockers.clone(),
        })
        .context("elevated session of S-1-5-21-1"));
        assert_eq!(causes(&incomplete), blockers);
        let other: anyhow::Result<()> = Err(anyhow::anyhow!("the ledger is locked"));
        assert_eq!(
            causes(&other),
            [Cause::new(CauseClass::Error, "the ledger is locked".into())]
        );
        let refused: anyhow::Result<()> = Err(SessionRefusal::ServiceInstalled.into());
        assert_eq!(causes(&refused)[0].class, CauseClass::Refused);
        assert!(causes(&Ok(())).is_empty());
    }

    /// The document the UI parses (etd-app `cleanup_report`, which has the
    /// same example).
    #[test]
    fn the_document_is_the_one_the_ui_reads() {
        let document = render(
            NONCE,
            1,
            vec![Cause::sweep(
                "sweep failed: indeterminate: Windows sweep class firewall failed: firewall cleanup not supported on this Windows build: 10.0.26300 is not listed",
            )],
            vec![Left {
                standing: LeftStanding::NotProvenOurs,
                text: "left in place: driver service wintun; found, not proven ours".into(),
            }],
            None,
            64 * 1024,
        );
        let value: serde_json::Value = serde_json::from_slice(&document).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "version": 1,
                "nonce": NONCE,
                "exit_code": 1,
                "causes": [{
                    "class": "sweep_unverified",
                    "text": "sweep failed: indeterminate: Windows sweep class firewall failed: firewall cleanup not supported on this Windows build: 10.0.26300 is not listed",
                    "component": "firewall",
                    "windows_build": "10.0.26300"
                }],
                "left_in_place": [{
                    "standing": "not_proven_ours",
                    "text": "left in place: driver service wintun; found, not proven ours"
                }]
            })
        );
    }

    #[test]
    fn a_long_result_is_shortened_to_fit() {
        let causes = (0..500)
            .map(|n| Cause::new(CauseClass::Candidate, format!("{n} {}", "x".repeat(400))))
            .collect();
        let left = (0..500)
            .map(|n| Left {
                standing: LeftStanding::SharedDriver,
                text: format!("{n} {}", "y".repeat(400)),
            })
            .collect();
        let document = render(NONCE, 1, causes, left, None, 64 * 1024);
        assert!(document.len() <= 64 * 1024, "{}", document.len());
        let value: serde_json::Value = serde_json::from_slice(&document).unwrap();
        let kept = value["causes"].as_array().unwrap().len();
        assert!(kept > 0);
        assert_eq!(value["omitted"].as_u64().unwrap() as usize + kept, 500);
        assert!(
            value["causes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|cause| cause["class"] == "candidate"),
            "no marker among the causes"
        );
        // Nothing omitted: no field.
        let small = render(NONCE, 1, Vec::new(), Vec::new(), None, 64 * 1024);
        let small = String::from_utf8(small).unwrap();
        assert!(!small.contains("omitted") && !small.contains("firewall_fallback"));
        // The fallback, when used, travels as one field.
        let fallback = r"PowerShell fallback (pwsh 7.6.10, C:\Program Files\PowerShell\7\pwsh.exe): the firewall rules of this Windows build cannot be read reliably";
        let value: serde_json::Value = serde_json::from_slice(&render(
            NONCE,
            0,
            Vec::new(),
            Vec::new(),
            Some(fallback.into()),
            64 * 1024,
        ))
        .unwrap();
        assert_eq!(value["firewall_fallback"], fallback);
        // A multi-byte text is cut on a character boundary.
        let mut text = "é".repeat(150);
        shorten(&mut text, 201);
        assert!(text.ends_with('…'));
    }
}
