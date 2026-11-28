//! The firewall self-check of an unlisted Windows build, with the real
//! FirewallAPI.dll and the real child process, on disposable Windows CI
//! runners only (doc#27 section 9, T-1, T-4, T-5, T-7, T-10; opus B2, msg#2357). Every test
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

/// T-7 and the planted files: host and child run beside files named like
/// their imports without loading them, and the child does not outlive the
/// host. A running host's image can be renamed once the child is started,
/// as an upgrade's rollback does (`service::image`), with host and child
/// both alive.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_host_owns_its_child_and_leaves_its_image_to_an_upgrade() {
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
    // The child follows within a moment and then stalls for a minute.
    std::thread::sleep(Duration::from_secs(5));
    let failed = path.with_extension("failed");
    let renamed = fs::rename(&path, &failed);
    let alive = host.try_wait().unwrap().is_none();
    kill(host);
    assert!(alive, "the host ended early");
    renamed.expect("a running image is renamed, as a rollback does");
    // The host is gone. Its child ran from the same file and would stall
    // for a minute: the file can go only once the job has ended the child.
    let deadline = Instant::now() + Duration::from_secs(8);
    while let Err(error) = fs::remove_file(&failed) {
        assert!(
            Instant::now() < deadline,
            "the child outlived the host: {error}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// T-10: from the moment the host has identified its image until the child
/// exists (`holdspawn` keeps that open for six seconds), the image cannot
/// be renamed, deleted or rewritten, and neither folder above it can be
/// renamed.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn the_image_is_held_while_the_child_is_started() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("outer").join("inner");
    fs::create_dir_all(&parent).unwrap();
    let path = parent.join("etd-host.exe");
    fs::copy(env!("CARGO_BIN_EXE_etd-host"), &path).unwrap();
    let mut command = Command::new(&path);
    command
        .no_window()
        .arg("doctor")
        .env("ETD_CI_FW", "unlisted,holdspawn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let host = command.spawn().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let moved = path.with_extension("moved");
    let renamed = fs::rename(&path, &moved);
    let deleted = fs::remove_file(&path);
    let rewritten = fs::OpenOptions::new().write(true).open(&path);
    let inner = fs::rename(&parent, root.path().join("outer").join("other"));
    let outer = fs::rename(root.path().join("outer"), root.path().join("other"));
    let output = host.wait_with_output().unwrap();
    let line = firewall_line(&String::from_utf8_lossy(&output.stdout));
    assert!(renamed.is_err(), "the held image was renamed");
    assert!(deleted.is_err(), "the held image was deleted");
    assert!(rewritten.is_err(), "the held image was opened for writing");
    assert!(inner.is_err(), "the image's folder was renamed");
    assert!(outer.is_err(), "the folder above the image's was renamed");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: "),
        "{line}"
    );
}

/// T-10: the child is the file the host runs from, whatever is at the path
/// the host was started with. The running file is moved away and something
/// that is no program takes its place before the check: the check still
/// runs, from the moved file.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_file_put_in_the_image_s_place_is_never_started() {
    let image = Image::new();
    let path = image.path();
    let host = image.doctor("unlisted,checkdelay").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let original = path.with_extension("original");
    fs::rename(&path, &original).expect("a running image can be renamed");
    fs::write(&path, b"not a program").unwrap();
    let output = host.wait_with_output().unwrap();
    let line = firewall_line(&String::from_utf8_lossy(&output.stdout));
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: "),
        "{line}"
    );
    let _ = fs::remove_file(original);
}

fn junction(link: &Path, target: &Path) {
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let mut command = Command::new(cmd);
    command
        .no_window()
        .arg("/c")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = command.status();
}

/// B2 (opus, msg#2357): a host started through a junction, while the
/// junction is pointed back and forth between its folder and one holding
/// another `etd-host.exe`. The child is the real file every time; the other
/// file is never started. `checkdelay` and `holdspawn` keep the host inside
/// the check for ten seconds while the junction flips.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_flipping_junction_never_gets_another_file_started() {
    let image = Image::new();
    let other = tempfile::tempdir().unwrap();
    // If this were started it would not be a host: the check would read
    // something that is no result.
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    fs::copy(cmd, other.path().join("etd-host.exe")).unwrap();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("app");
    for round in 0..3 {
        junction(&link, image.dir.path());
        let mut command = Command::new(link.join("etd-host.exe"));
        command
            .no_window()
            .arg("doctor")
            .env("ETD_CI_FW", "unlisted,checkdelay,holdspawn")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let host = command.spawn().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flipper = {
            let (stop, link) = (stop.clone(), link.clone());
            let (real, other) = (image.dir.path().to_owned(), other.path().to_owned());
            std::thread::spawn(move || {
                let mut flips = 0u32;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = fs::remove_dir(&link);
                    junction(
                        &link,
                        if flips.is_multiple_of(2) {
                            &other
                        } else {
                            &real
                        },
                    );
                    flips += 1;
                }
                let _ = fs::remove_dir(&link);
                flips
            })
        };
        let output = host.wait_with_output().unwrap();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let flips = flipper.join().unwrap();
        let line = firewall_line(&String::from_utf8_lossy(&output.stdout));
        println!("round {round}: {flips} flips: {line}");
        assert!(flips > 10, "the junction flipped only {flips} times");
        assert!(
            line.starts_with("Firewall cleanup: supported (self-checked: "),
            "{line}"
        );
    }
}
