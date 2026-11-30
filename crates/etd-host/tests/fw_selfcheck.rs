//! The firewall self-check of an unlisted Windows build, with the real
//! FirewallAPI.dll and the real child process, on disposable Windows CI
//! runners only (doc#27 section 9, T-1, T-4, T-5, T-7, T-10; opus B2, msg#2357, B3,
//! msg#2365, m1 and m2, msg#2369). Every test starts host processes and reads the firewall store,
//! read-only; nothing is changed, except by the package-rule test, which
//! creates and removes firewall rules of its own.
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

/// B3 (opus, msg#2365): the child has none of the host's rights, and reads
/// the store all the same. The runner's token is elevated, so the host's
/// is; with the `token` knob a child says nothing unless Administrators is
/// deny-only in its token and its integrity is Medium.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn the_child_runs_without_the_host_s_rights() {
    use etd_sysfx_os::windows::elevation::{Elevation, elevation};
    assert_eq!(
        elevation().unwrap(),
        Elevation::Elevated,
        "this test needs an elevated runner"
    );
    let image = Image::new();
    // The knob tells the two apart: started with this elevated token, as
    // the host is, the same command says nothing.
    let mut direct = Command::new(image.path());
    direct
        .no_window()
        .arg("fw-selfcheck")
        .env("ETD_CI_FW", "token")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let direct = direct.output().unwrap();
    assert_eq!(direct.status.code(), Some(3), "{direct:?}");
    assert!(direct.stdout.is_empty(), "{direct:?}");
    // Started by the host, it answers, with the counts of an unrestricted
    // read.
    let (line, _) = image.line("unlisted,token");
    println!("{line}");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    let (plain, _) = image.line("unlisted");
    assert_eq!(counts(&line), counts(&plain), "{line} / {plain}");
    assert!(counts(&line)[0] > 0, "{line}");
}

/// B3: the running image is renamed away and a copy of cmd.exe takes its
/// name, back and forth, for the whole check. Whatever is started has no
/// rights of the host (the test above); here the host must end with a
/// verdict from its own image or with no verdict, and never fail.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_renamed_running_image_gives_a_verdict_or_none() {
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let (mut verdicts, mut none) = (0, 0);
    for round in 0..4 {
        let image = Image::new();
        let path = image.path();
        let aside = path.with_extension("aside");
        let other = path.with_extension("other");
        fs::copy(&cmd, &other).unwrap();
        let host = image.doctor("unlisted,checkdelay,token").spawn().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flipper = {
            let stop = stop.clone();
            let (path, aside, other) = (path.clone(), aside.clone(), other.clone());
            std::thread::spawn(move || {
                // The running image aside, the other file in its place,
                // and back. A step fails while the host holds the image
                // and is tried again.
                let steps = [
                    (&path, &aside),
                    (&other, &path),
                    (&path, &other),
                    (&aside, &path),
                ];
                let (mut step, mut flips) = (0, 0u32);
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let (from, to) = steps[step];
                    if fs::rename(from, to).is_ok() {
                        step = (step + 1) % steps.len();
                        flips += 1;
                    }
                }
                flips
            })
        };
        let output = host.wait_with_output().unwrap();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let flips = flipper.join().unwrap();
        let line = firewall_line(&String::from_utf8_lossy(&output.stdout));
        println!("round {round}: {flips} flips: {line}");
        assert!(output.status.success(), "{:?}", output.status);
        assert!(flips > 100, "the image changed places only {flips} times");
        if line.starts_with("Firewall cleanup: supported (self-checked: ") {
            verdicts += 1;
        } else {
            assert!(
                line.starts_with("Firewall cleanup: undetermined: fw_check_interrupted build="),
                "{line}"
            );
            none += 1;
        }
    }
    println!("{verdicts} verdicts, {none} without");
}

/// m2 (opus, msg#2369): the user's other processes cannot open the child
/// or its first thread. With `openchild` the host opens both as itself
/// (which must work), and on a thread with the user's own Medium token
/// tries the process for writing and the thread for setting its context
/// and for rewriting its access list (which must all fail); it gives no
/// verdict otherwise. The child still answers. The threads the child
/// starts later are not covered (see `Guard` in `fw/check.rs`).
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn the_user_s_own_token_cannot_open_the_child() {
    let image = Image::new();
    let (line, _) = image.line("unlisted,openchild,token");
    println!("{line}");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    let (plain, _) = image.line("unlisted");
    assert_eq!(counts(&line), counts(&plain), "{line} / {plain}");
}

/// m1 (opus, msg#2369 and msg#2377): a host that another account started
/// does not run the check. `otheruser` puts another account in place of
/// the one that started the host; `parent` makes the host say who started
/// it and who it runs as, which here are the same.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_host_of_another_account_does_not_run_the_check() {
    let (line, took) = Image::new().line("unlisted,otheruser");
    println!("{line}");
    assert!(
        line.starts_with("Firewall cleanup: undetermined: fw_check_interrupted build="),
        "{line}"
    );
    assert!(line.contains("another account started"), "{line}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    let (said, _) = Image::new().line("unlisted,parent");
    println!("{said}");
    let (_, users) = said.split_once(": ci: started by ").expect(&said);
    let (parent, own) = users.split_once(", running as ").expect(&said);
    assert!(parent.starts_with("S-1-5-"), "{said}");
    assert_eq!(parent, own, "{said}");
}

/// m1 (msg#2380): who started the host is read once, when it starts. Here
/// the host is started by a command processor that ends at once, and the
/// check comes four seconds later (`checkdelay`): it runs all the same.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts that read the firewall store"]
fn a_starter_that_has_ended_is_still_known() {
    let image = Image::new();
    let out = image.dir.path().join("doctor.txt");
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let mut starter = Command::new(cmd);
    starter
        .no_window()
        .args(["/c", "start", "", "/b"])
        .arg(image.path())
        .arg("doctor")
        .env("ETD_CI_FW", "unlisted,checkdelay")
        .stdin(Stdio::null())
        .stdout(fs::File::create(&out).unwrap())
        .stderr(Stdio::null());
    let started = Instant::now();
    assert!(starter.status().unwrap().success());
    let ended = started.elapsed();
    assert!(
        ended < Duration::from_secs(3),
        "the starter waited for the host: {ended:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(40);
    let line = loop {
        let text = fs::read_to_string(&out).unwrap_or_default();
        if let Some(line) = text.lines().find(|l| l.starts_with("Firewall cleanup: ")) {
            break line.to_owned();
        }
        assert!(Instant::now() < deadline, "no firewall line in: {text}");
        std::thread::sleep(Duration::from_millis(200));
    };
    println!("{line} (the starter ended after {ended:?})");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    // The host still has the file open for a moment; the folder goes with
    // the test either way.
    std::thread::sleep(Duration::from_secs(2));
}

const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

/// Fixture set-up, not the code under test.
fn ps(script: &str) -> String {
    let output = Command::new(POWERSHELL)
        .no_window()
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

const STORE: &str =
    r"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

/// Removes the rules of a group, and what is left of them in the registry.
struct Rules(&'static str);
impl Drop for Rules {
    fn drop(&mut self) {
        let script = format!(
            "Remove-NetFirewallRule -Group '{0}' -ErrorAction SilentlyContinue; \
             (Get-Item -LiteralPath '{STORE}').Property | Where-Object {{ $_ -like '{0}-*' }} | \
               ForEach-Object {{ Remove-ItemProperty -LiteralPath '{STORE}' -Name $_ -ErrorAction SilentlyContinue }}",
            self.0
        );
        let _ = Command::new(POWERSHELL)
            .no_window()
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output();
    }
}

/// The MSIX trigger (msg#2391): rules of a package or of a user, which
/// anybody can have added and which need not read like the others, never
/// move the verdict. Sixty are made here with long and odd names; then the
/// registry text of forty is replaced by text no rule has (an unknown
/// direction, a name of 5000 characters, a version from the future, fields
/// without values), still naming the package or the user. The evidence
/// stays what it was each time.
#[test]
#[ignore = "disposable Windows CI runner: creates firewall rules"]
fn package_and_user_rules_never_move_the_verdict() {
    let image = Image::new();
    let (before, _) = image.line("unlisted");
    println!("before: {before}");
    assert!(
        before.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{before}"
    );
    let user = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value");
    let _rules = Rules("etd-fw2-scoped");
    ps(&format!(
        "$ErrorActionPreference = 'Stop'; \
         1..30 | ForEach-Object {{ New-NetFirewallRule -Name ('etd-fw2-scoped-' + $_) \
           -DisplayName ('EasyTier ' + [char]0x202E + ('x' * 200) + ' \"q'' ' + $_) -Group 'etd-fw2-scoped' \
           -Direction Inbound -Program ('C:\\etd-fw2\\' + $_ + '.exe') -Action Allow \
           -Package 'S-1-15-2-1-2-3-4-5-6-7' | Out-Null }}; \
         31..60 | ForEach-Object {{ New-NetFirewallRule -Name ('etd-fw2-scoped-' + $_) \
           -DisplayName ('EasyTier C:\\x\\core.exe (Inbound) ' + $_) -Group 'etd-fw2-scoped' \
           -Direction Outbound -Action Allow -Owner '{user}' | Out-Null }}"
    ));
    let (line, _) = image.line("unlisted");
    println!("with 60 rules of a package and of a user: {line}");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    // Status, usable, readable, comparable, agreeing: as before.
    assert_eq!(counts(&line)[1..], counts(&before)[1..], "{line}");

    let seen = ps(&format!(
        "$ErrorActionPreference = 'Stop'; \
         $p = 'AppPkgId=S-1-15-2-1-2-3-4-5-6-7'; $u = 'LUOwn={user}'; \
         $texts = {{ param($scope) \
           \"v2.30|Action=Allow|Active=TRUE|Dir=Sideways|$scope|Name=x|\", \
           (\"v2.30|$scope|Name=\" + ('x' * 5000)), \
           \"v9.99|Action=Allow|Active=TRUE|Dir=In|$scope|Name=x|Bogus=1|\", \
           \"$scope|||||\" }}; \
         $n = 0; foreach ($i in (1..20) + (31..50)) {{ \
           $scope = if ($i -le 30) {{ $p }} else {{ $u }}; \
           Set-ItemProperty -LiteralPath '{STORE}' -Name ('etd-fw2-scoped-' + $i) -Value (& $texts $scope)[$n++ % 4] }}; \
         Start-Sleep -Seconds 3; \
         try {{ $r = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -like 'etd-fw2-scoped-*'); \
           'the cmdlets see ' + $r.Count + ' of them; statuses: ' + (($r | Group-Object PrimaryStatus | ForEach-Object {{ $_.Name + '=' + $_.Count }}) -join ' ') }} \
         catch {{ 'the cmdlets fail: ' + $_.Exception.Message }}"
    ));
    println!("after 40 registry texts were replaced: {seen}");
    let (line, _) = image.line("unlisted");
    println!("with those: {line}");
    assert!(
        line.starts_with("Firewall cleanup: supported (self-checked: T="),
        "{line}"
    );
    assert_eq!(counts(&line)[1..], counts(&before)[1..], "{line}");
}

/// Run the image's doctor as LocalSystem through a one-off scheduled task,
/// with `knobs`; its output.
fn doctor_as_system(image: &Image, knobs: &str) -> String {
    let dir = tempfile::Builder::new()
        .prefix("etd-fw2-doctor-")
        .tempdir_in(r"C:\Windows\Temp")
        .unwrap();
    let log = dir.path().join("out.txt");
    let script = dir.path().join("run.cmd");
    fs::write(
        &script,
        format!(
            "@set ETD_CI_FW={knobs}\r\n@\"{}\" doctor > \"{}\" 2>&1\r\n@exit /b %errorlevel%\r\n",
            image.path().display(),
            log.display()
        ),
    )
    .unwrap();
    let schtasks = |args: &[&str]| {
        let out = Command::new(r"C:\Windows\System32\schtasks.exe")
            .no_window()
            .args(args)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };
    const TASK: &str = "etd-fw2-ci-doctor";
    let tr = format!("\"{}\"", script.display());
    let (created, detail) = schtasks(&[
        "/create", "/f", "/tn", TASK, "/ru", "SYSTEM", "/rl", "HIGHEST", "/sc", "once", "/st",
        "00:00", "/tr", &tr,
    ]);
    assert!(created, "{detail}");
    let (ran, detail) = schtasks(&["/run", "/tn", TASK]);
    assert!(ran, "{detail}");
    let until = Instant::now() + Duration::from_secs(180);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let (_, listing) = schtasks(&["/query", "/tn", TASK, "/fo", "list", "/v"]);
        let field = |name: &str| {
            listing
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|v| v.trim().to_owned())
        };
        let status = field("Status:").unwrap_or_default();
        let result = field("Last Result:").and_then(|v| v.parse::<i64>().ok());
        match result {
            // 267009: running; 267011: not yet run.
            Some(code) if status != "Running" && code != 267009 && code != 267011 => break,
            _ => assert!(
                Instant::now() < until,
                "the SYSTEM task did not finish: {listing}"
            ),
        }
    }
    let _ = schtasks(&["/delete", "/f", "/tn", TASK]);
    fs::read_to_string(&log).unwrap_or_default()
}

/// T-21 and what the user reads (msg#2391): on a build whose layout the
/// child reports unreadable (`unreadable` stands in for that verdict),
/// doctor of the system service names the fallback, its shell and the
/// reason, with what that means on the next line; doctor of a host under a
/// user's token says cleanup is not available and why PowerShell is not
/// used.
#[test]
#[ignore = "disposable Windows CI runner: starts hosts, one as LocalSystem"]
fn doctor_names_the_powershell_fallback() {
    let image = Image::new();
    for (knobs, shell) in [
        ("unlisted,unreadable", "pwsh 7."),
        ("unlisted,unreadable,nopwsh", "Windows PowerShell, "),
    ] {
        let stdout = doctor_as_system(&image, knobs);
        println!("as LocalSystem, {knobs}:\n{stdout}");
        let line = firewall_line(&stdout);
        assert!(
            line.starts_with(&format!("Firewall cleanup: PowerShell fallback ({shell}"))
                && line.contains("cannot be read reliably"),
            "{line}"
        );
        let next = stdout
            .lines()
            .skip_while(|l| !l.starts_with("Firewall cleanup: "))
            .nth(1)
            .unwrap_or_default();
        assert!(
            next.contains("through PowerShell") && next.contains("runs as SYSTEM"),
            "{stdout}"
        );
    }
    let (line, _) = image.line("unlisted,unreadable");
    println!("under the runner's token: {line}");
    assert!(
        line.starts_with("Firewall cleanup: not available: fw_unavailable build=")
            && line.contains("PowerShell is not used instead: ")
            && line.contains("is used by the system service only"),
        "{line}"
    );
}
