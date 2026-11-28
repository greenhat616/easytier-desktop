//! The firewall self-check of an unlisted Windows build, with the real
//! FirewallAPI.dll and the real child process, on disposable Windows CI
//! runners only (doc#27 section 9, T-1, T-4, T-5, T-7, T-10). Every test
//! starts host processes and reads the firewall store, read-only; nothing
//! needs administrator rights and nothing is changed.
//!
//! The runner images are listed builds, so `ETD_CI_FW=unlisted` (a
//! `ci-test-fixtures` knob) makes the host check them as if they were not.
#![cfg(windows)]

use etd_testkit::no_window::NoWindow;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// A copy of the host image in a folder of its own, as the portable layout
/// has it: in a place the user can write.
struct Image {
    dir: tempfile::TempDir,
}
impl Image {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::copy(
            env!("CARGO_BIN_EXE_etd-host"),
            dir.path().join("etd-host.exe"),
        )
        .unwrap();
        Self { dir }
    }
    fn path(&self) -> PathBuf {
        self.dir.path().join("etd-host.exe")
    }
    fn doctor(&self, knobs: &str) -> Command {
        let mut command = Command::new(self.path());
        command
            .no_window()
            .arg("doctor")
            .env("ETD_CI_FW", knobs)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
    /// Doctor's firewall line, and how long doctor took.
    fn line(&self, knobs: &str) -> (String, Duration) {
        let started = Instant::now();
        let output = self.doctor(knobs).output().unwrap();
        let took = started.elapsed();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{stdout}{:?}", output.status);
        (firewall_line(&stdout), took)
    }
}

fn firewall_line(stdout: &str) -> String {
    stdout
        .lines()
        .find(|line| line.starts_with("Firewall cleanup: "))
        .unwrap_or_else(|| panic!("no firewall line in: {stdout}"))
        .to_owned()
}

/// `T=412 X=0 ...` as numbers, in that order.
fn counts(line: &str) -> Vec<u64> {
    ["T=", "X=", "U=", "R=", "C=", "A="]
        .iter()
        .map(|key| {
            let rest = &line[line.find(key).unwrap_or_else(|| panic!("{key} in {line}")) + 2..];
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect()
}

fn kill(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// T-1: the thresholds against a real store. A runner's rules read through
/// the 2.27 layout (the parity gate shows that), so the check must accept
/// them, with nearly every rule borne out by the registry.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_real_store_passes_the_self_check() {
    let image = Image::new();
    let (listed, _) = image.line("");
    assert_eq!(listed, "Firewall cleanup: supported (listed)");
    let (line, took) = image.line("unlisted");
    println!("{line} in {took:?}");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    let [t, x, u, r, c, a] = counts(&line)[..] else {
        panic!("{line}")
    };
    // The verdict's own thresholds, with room: a runner's store is the
    // easy case, and a count near a threshold here means the threshold is
    // wrong.
    assert!(t > 0 && x == 0, "{line}");
    assert!(r * 100 >= u * 95, "usable rules that read: {line}");
    assert!(c >= r.min(20), "comparable: {line}");
    assert!(a * 100 >= c * 95, "agreeing: {line}");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// T-5: a child that faults while reading is a verdict against the layout.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_faulting_check_makes_cleanup_unavailable() {
    let (line, _) = Image::new().line("unlisted,crash");
    assert!(
        line.starts_with("Firewall cleanup: not available: fw_unavailable build="),
        "{line}"
    );
    assert!(line.contains("crashed (status 0xc0000005)"), "{line}");
}

/// T-4: a child that does not finish is killed at its limit, and nothing
/// is concluded from it.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_stalled_check_is_undetermined() {
    let (line, took) = Image::new().line("unlisted,hang");
    assert!(
        line.starts_with("Firewall cleanup: undetermined: fw_check_interrupted build="),
        "{line}"
    );
    assert!(line.contains("did not finish within 10 s"), "{line}");
    assert!(
        took > Duration::from_secs(9) && took < Duration::from_secs(25),
        "{took:?}"
    );
}

/// T-10 and T-7: while a host runs, its image cannot be renamed, deleted or
/// rewritten; a DLL planted beside it is not loaded by the host or by the
/// child; and the child does not outlive the host.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_running_host_pins_its_image_and_owns_its_child() {
    let image = Image::new();
    let path = image.path();
    // Not a DLL at all: a process that tried to load one of these from its
    // own folder would not start.
    for import in [
        "version.dll",
        "kernel32.dll",
        "FirewallAPI.dll",
        "bcrypt.dll",
    ] {
        fs::write(image.dir.path().join(import), b"not a library").unwrap();
    }
    let (line, _) = image.line("unlisted");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: "),
        "host and child run beside the planted files: {line}"
    );
    let mut host = image.doctor("unlisted,hang").spawn().unwrap();
    // The pin is the first thing the host does; the child follows within a
    // moment and then stalls for a minute.
    std::thread::sleep(Duration::from_secs(5));
    let moved = path.with_extension("moved");
    let renamed = fs::rename(&path, &moved);
    let deleted = fs::remove_file(&path);
    let rewritten = fs::OpenOptions::new().write(true).open(&path);
    let alive = host.try_wait().unwrap().is_none();
    kill(host);
    assert!(alive, "the host ended early");
    assert!(renamed.is_err(), "the running image was renamed");
    assert!(deleted.is_err(), "the running image was deleted");
    assert!(
        rewritten.is_err(),
        "the running image was opened for writing"
    );
    // The host is gone. Its child ran from the same file and would stall
    // for a minute: the file can go only once the job has ended the child.
    let deadline = Instant::now() + Duration::from_secs(8);
    while let Err(error) = fs::remove_file(&path) {
        assert!(
            Instant::now() < deadline,
            "the child outlived the host: {error}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// T-10: an image replaced before the host could pin it is never started
/// again. `pindelay` holds the pin back for a few seconds; in that time the
/// running file is moved away and another file takes its path.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_swapped_image_is_never_started() {
    let image = Image::new();
    let path = image.path();
    let host = image.doctor("unlisted,pindelay").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let original = swap(&path);
    let output = host.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = firewall_line(&stdout);
    assert!(
        line.starts_with("Firewall cleanup: undetermined: fw_check_interrupted build="),
        "{line}"
    );
    assert!(
        line.contains("the host image could not be verified"),
        "{line}"
    );
    assert!(
        line.contains("is not the file this process runs from"),
        "{line}"
    );
    let _ = fs::remove_file(original);
}

/// Move the file at `path` away and put a copy of it there: the same bytes
/// in another file. Returns where the original went.
fn swap(path: &Path) -> PathBuf {
    let original = path.with_extension("original");
    fs::rename(path, &original).expect("an unpinned running image can be renamed");
    fs::copy(&original, path).unwrap();
    original
}
