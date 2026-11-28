//! The self-check of an unlisted Windows build, in a child process (doc#27
//! section 3.4). Reading rules through a layout that does not fit can fault
//! or damage the heap, so the host never does it itself before a verdict:
//! it starts its own image as `etd-host fw-selfcheck`, which reads the
//! store read-only, prints one line and exits. Nothing is written to disk.
//!
//! The image is started by path, and in the portable layout that path is in
//! a folder the user can write. [`pin`] keeps the file from being replaced
//! while the host runs, and [`verified`] checks it before every start.
use super::verdict::{Counts, Verdict, count, verdict};
use super::{Api, ListError, LoadError, Store, StoredValue, WinError};
use ::windows::Win32::Foundation::{CloseHandle, HANDLE};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

/// How long the child may take.
pub(super) const LIMIT: Duration = Duration::from_secs(10);
/// The child prints one short line; more than this is not a result.
const MAX_OUTPUT: usize = 4096;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_ALL: u32 = 7;
/// Exit statuses that mean the child faulted while reading the store:
/// access violation, heap corruption, stack buffer overrun (fail fast),
/// stack overflow, illegal instruction. Any other abnormal end (a logoff
/// kill, a debugger, a shim) says nothing about the layout.
const FAULTS: [u32; 5] = [
    0xC000_0005,
    0xC000_0374,
    0xC000_0409,
    0xC000_00FD,
    0xC000_001D,
];
/// FWOpenPolicyStore or FWEnumFirewallRules answers these when the firewall
/// service cannot be reached: RPC_S_SERVER_UNAVAILABLE,
/// EPT_S_NOT_REGISTERED, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_DISABLED.
const SERVICE_STOPPED: [i64; 4] = [1722, 1753, 1062, 1058];
/// The service refuses the request itself: ERROR_NOT_SUPPORTED,
/// ERROR_INVALID_PARAMETER, RPC_S_PROCNUM_OUT_OF_RANGE, RPC_X_BAD_STUB_DATA.
/// At binary version 2.27 with fixed arguments, that is about the version.
const REFUSED: [i64; 4] = [50, 87, 1745, 1783];

pub(super) fn service_stopped(e: &WinError) -> bool {
    SERVICE_STOPPED.contains(&e.code)
}

/// CI runners only (`ETD_CI_FW`, a comma-separated list): `unlisted` treats
/// the build as unlisted; `crash` and `hang` make the child fault or stall;
/// `pindelay` delays the image pin. Never in a product build.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci(knob: &str) -> bool {
    crate::ci_test_fixtures_build();
    std::env::var(CI_KNOBS).is_ok_and(|v| v.split(',').any(|k| k == knob))
}
#[cfg(not(feature = "ci-test-fixtures"))]
pub(super) fn ci(_: &str) -> bool {
    false
}
#[cfg(feature = "ci-test-fixtures")]
const CI_KNOBS: &str = "ETD_CI_FW";

// ---- What the child says ----

/// The child's complete result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Report {
    pub kind: Kind,
    pub reason: String,
    pub counts: Counts,
    /// File version of the FirewallAPI.dll the child read through.
    pub dll: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Accepted,
    Unreadable,
    ServiceStopped,
    CouldNotCheck,
}
impl Kind {
    const ALL: [(Kind, &'static str); 4] = [
        (Kind::Accepted, "accepted"),
        (Kind::Unreadable, "unreadable"),
        (Kind::ServiceStopped, "service_stopped"),
        (Kind::CouldNotCheck, "could_not_check"),
    ];
    fn as_str(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("", |(_, s)| s)
    }
}
impl Report {
    fn new(kind: Kind, reason: impl Into<String>, dll: &str) -> Self {
        Self {
            kind,
            reason: reason.into(),
            counts: Counts::default(),
            dll: dll.to_owned(),
        }
    }
    fn line(&self) -> String {
        let c = &self.counts;
        json!({
            "verdict": self.kind.as_str(),
            "reason": self.reason,
            "t": c.total, "x": c.unknown, "u": c.usable,
            "r": c.readable, "c": c.comparable, "a": c.agreeing,
            "dll": self.dll,
        })
        .to_string()
    }
    /// Exactly one line holding exactly the fields [`Report::line`] writes.
    fn parse(out: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(out).ok()?;
        let line = text.strip_suffix('\n')?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(['\n', '\r']) {
            return None;
        }
        let value: Value = serde_json::from_str(line).ok()?;
        let object = value.as_object()?;
        if object.len() != 9 {
            return None;
        }
        let number = |key: &str| {
            object
                .get(key)?
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
        };
        let verdict = object.get("verdict")?.as_str()?;
        Some(Self {
            kind: Kind::ALL.iter().find(|(_, s)| *s == verdict)?.0,
            reason: object.get("reason")?.as_str()?.to_owned(),
            counts: Counts {
                total: number("t")?,
                unknown: number("x")?,
                usable: number("u")?,
                readable: number("r")?,
                comparable: number("c")?,
                agreeing: number("a")?,
            },
            dll: object.get("dll")?.as_str()?.to_owned(),
        })
    }
}

/// What the host learned from one run of the child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Outcome {
    /// A complete result with exit status 0.
    Reported(Report),
    /// No result, and an exit status of [`FAULTS`].
    Crashed(u32),
    /// Nothing learned; why.
    Interrupted(String),
}

/// How one run of the child ended.
#[derive(Debug, Default)]
pub(super) struct Raw {
    /// `None`: it was still running at [`LIMIT`] and was killed.
    pub exit: Option<u32>,
    pub out: Vec<u8>,
}

/// Only a complete result followed by exit status 0 counts; only a fault
/// status with no output counts as a crash. Everything else is nothing
/// learned.
pub(super) fn outcome(raw: &Raw) -> Outcome {
    let Some(exit) = raw.exit else {
        return Outcome::Interrupted(format!(
            "the check did not finish within {} s",
            LIMIT.as_secs()
        ));
    };
    if raw.out.is_empty() {
        return if FAULTS.contains(&exit) {
            Outcome::Crashed(exit)
        } else {
            Outcome::Interrupted(format!(
                "the check ended with status {exit:#x} and no result"
            ))
        };
    }
    match Report::parse(&raw.out) {
        Some(report) if exit == 0 => Outcome::Reported(report),
        Some(_) => Outcome::Interrupted(format!(
            "the check printed a result and ended with status {exit:#x}"
        )),
        None => Outcome::Interrupted("the check printed something that is not a result".into()),
    }
}

// ---- The child ----

/// `etd-host fw-selfcheck`: read the store through the 2.27 layout, judge
/// it and print one line; the process then ends with status 0. Opens the
/// store read-only and changes nothing.
pub(in crate::windows) fn child() {
    if ci("crash") {
        // SAFETY: none; a CI fixture that faults on purpose, standing in
        // for a layout that reads a wild pointer.
        unsafe { std::ptr::read_volatile(8 as *const u32) };
    }
    if ci("hang") {
        std::thread::sleep(LIMIT * 6);
    }
    let report = report();
    println!("{}", report.line());
}

fn report() -> Report {
    let (api, dll) = match super::load_api() {
        Ok(loaded) => loaded,
        Err(LoadError::MissingExport(name)) => {
            return Report::new(
                Kind::Unreadable,
                format!("FirewallAPI.dll lacks {name}"),
                "",
            );
        }
        Err(LoadError::Other(e)) => return Report::new(Kind::CouldNotCheck, e.message, ""),
    };
    let report = read(api, &dll);
    if heap_damaged() {
        return Report::new(
            Kind::Unreadable,
            "the process heap was damaged while the rules were read",
            &dll,
        );
    }
    report
}

fn failed(e: &WinError, dll: &str) -> Report {
    let text = format!("{} failed (status {})", e.message, e.code);
    let kind = if service_stopped(e) {
        Kind::ServiceStopped
    } else if REFUSED.contains(&e.code) {
        Kind::Unreadable
    } else {
        Kind::CouldNotCheck
    };
    Report::new(kind, text, dll)
}

fn read(api: Api, dll: &str) -> Report {
    let store = match Store::open(api, false) {
        Ok(store) => store,
        Err(e) => return failed(&e, dll),
    };
    let rules = match store.seen() {
        Ok(rules) => rules,
        Err(ListError::Structure(what)) => return Report::new(Kind::Unreadable, what, dll),
        Err(ListError::Call(e)) => return failed(&e, dll),
    };
    drop(store);
    let stored = match super::Hklm::open().and_then(|key| super::Stored::all(&key)) {
        Ok(stored) => stored,
        Err(e) => return Report::new(Kind::CouldNotCheck, e.message, dll),
    };
    let counts = count(&rules, |id| {
        stored
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(id))
            .and_then(|(_, value)| match value {
                StoredValue::Text(text) => Some(text.clone()),
                _ => None,
            })
    });
    let (kind, reason) = match verdict(rules.len(), stored.len(), &counts) {
        Verdict::Accepted => (Kind::Accepted, String::new()),
        Verdict::Unreadable(why) => (Kind::Unreadable, why.to_owned()),
        Verdict::Insufficient => (
            Kind::CouldNotCheck,
            "no rule to judge the layout by".to_owned(),
        ),
    };
    Report {
        kind,
        reason,
        counts,
        dll: dll.to_owned(),
    }
}

fn heap_damaged() -> bool {
    use ::windows::Win32::System::Memory::{GetProcessHeap, HEAP_FLAGS, HeapValidate};
    // SAFETY: the process heap, validated as a whole; no pointer of ours.
    match unsafe { GetProcessHeap() } {
        Ok(heap) => !unsafe { HeapValidate(heap, HEAP_FLAGS(0), None) }.as_bool(),
        Err(_) => true,
    }
}

// ---- The host side ----

/// Run the child once and say what was learned. Blocks up to [`LIMIT`].
pub(super) fn run() -> Outcome {
    let image = match verified() {
        Ok(image) => image,
        Err(why) => {
            return Outcome::Interrupted(format!("the host image could not be verified: {why}"));
        }
    };
    match spawn(&image) {
        Ok(raw) => outcome(&raw),
        Err(e) => Outcome::Interrupted(format!("the check could not be started: {e}")),
    }
}

/// A job that kills its processes when the handle closes: the child never
/// outlives the host.
struct Job(HANDLE);
// SAFETY: a job handle may be used and closed from any thread.
unsafe impl Send for Job {}
impl Job {
    fn new() -> io::Result<Self> {
        use ::windows::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        // SAFETY: an unnamed job with default security.
        let job = Self(unsafe { CreateJobObjectW(None, ::windows::core::PCWSTR::null()) }?);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `info` is the structure of this class, with its size.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }?;
        Ok(job)
    }
    fn assign(&self, child: &std::process::Child) -> io::Result<()> {
        // SAFETY: both handles are open for the call.
        unsafe {
            ::windows::Win32::System::JobObjects::AssignProcessToJobObject(
                self.0,
                HANDLE(child.as_raw_handle()),
            )
        }?;
        Ok(())
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: created by CreateJobObjectW, closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Start `image fw-selfcheck` like every elevated child: by absolute path,
/// with a fixed environment (the user's is untrusted under an elevated
/// token), in System32, without a window, in a kill-on-close job.
fn spawn(image: &Path) -> io::Result<Raw> {
    let windows =
        crate::windows::driver_refs::windows_dir().map_err(|e| io::Error::other(e.message))?;
    let mut command = Command::new(image);
    command
        .arg("fw-selfcheck")
        .creation_flags(CREATE_NO_WINDOW)
        .env_clear()
        .env("SystemRoot", &windows)
        .env("windir", &windows)
        .current_dir(windows.join("System32"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(feature = "ci-test-fixtures")]
    if let Ok(knobs) = std::env::var(CI_KNOBS) {
        command.env(CI_KNOBS, knobs);
    }
    let job = Job::new()?;
    let mut child = command.spawn()?;
    let end = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    if let Err(e) = job.assign(&child) {
        end(&mut child);
        return Err(e);
    }
    let Some(out) = child.stdout.take() else {
        end(&mut child);
        return Err(io::Error::other("the check has no output pipe"));
    };
    let reader = std::thread::Builder::new()
        .name("etd-fw-check".into())
        .spawn(move || {
            let mut buffer = Vec::new();
            let _ = out.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut buffer);
            buffer
        });
    let reader = match reader {
        Ok(reader) => reader,
        Err(e) => {
            end(&mut child);
            return Err(e);
        }
    };
    let deadline = Instant::now() + LIMIT;
    let exit = loop {
        match child.try_wait() {
            // The NTSTATUS a faulting process ends with, as it is.
            Ok(Some(status)) => break status.code().map(|code| code as u32),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) | Err(_) => {
                end(&mut child);
                break None;
            }
        }
    };
    drop(job);
    Ok(Raw {
        exit,
        out: reader.join().unwrap_or_default(),
    })
}

// ---- The image pin (opus B1, msg#2348) ----

/// Volume serial number and file id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId(u64, [u8; 16]);

fn file_id(file: &File) -> io::Result<FileId> {
    use ::windows::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `info` is the structure of this class, with its size.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }?;
    Ok(FileId(info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Open for reading, letting every other open go on.
fn open_shared(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_ALL)
        .open(path)
}

/// The file this process's image is mapped from, by its current name (a
/// name the kernel keeps up to date when the file is renamed), as a path
/// that can be opened.
fn mapped_image() -> io::Result<PathBuf> {
    use ::windows::Win32::System::{
        LibraryLoader::GetModuleHandleW, ProcessStatus::K32GetMappedFileNameW,
        Threading::GetCurrentProcess,
    };
    // SAFETY: the module handle of this image, which is its base address.
    let base = unsafe { GetModuleHandleW(::windows::core::PCWSTR::null()) }?;
    let mut name = vec![0u16; 32768];
    // SAFETY: the buffer is writable for its length; the address is mapped.
    let n = unsafe { K32GetMappedFileNameW(GetCurrentProcess(), base.0, &mut name) } as usize;
    if n == 0 || n >= name.len() {
        return Err(io::Error::last_os_error());
    }
    let device = String::from_utf16(&name[..n])
        .map_err(|_| io::Error::other("the image name is not UTF-16"))?;
    Ok(PathBuf::from(format!(r"\\?\GLOBALROOT{device}")))
}

struct Pin {
    /// Held for the life of the process: while it is open without write or
    /// delete sharing, the file cannot be renamed, deleted or rewritten.
    file: File,
    path: PathBuf,
    id: FileId,
}

fn pin_now() -> Result<Pin, String> {
    let step = |what: &str, e: io::Error| format!("{what}: {e}");
    let path = std::env::current_exe().map_err(|e| step("no image path", e))?;
    if ci("pindelay") {
        std::thread::sleep(Duration::from_secs(4));
    }
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .map_err(|e| step("the image cannot be pinned", e))?;
    let id = file_id(&file).map_err(|e| step("the image has no file id", e))?;
    // A swap made before the pin: the file at our path is then not the one
    // this process runs from. With the pin held the path cannot be bound to
    // another file, so equal ids now mean the same file from here on.
    let mapped = mapped_image()
        .and_then(|path| open_shared(&path))
        .and_then(|file| file_id(&file))
        .map_err(|e| step("the running image cannot be identified", e))?;
    if mapped != id {
        return Err(format!(
            "{} is not the file this process runs from",
            path.display()
        ));
    }
    Ok(Pin { file, path, id })
}

static PIN: OnceLock<Result<Pin, String>> = OnceLock::new();

/// Pin this process's image file. Called first thing by the host; a failure
/// is kept and only stops the self-check child from being started.
pub(in crate::windows) fn pin() {
    if let Err(why) = PIN.get_or_init(pin_now) {
        tracing::warn!(stage = "firewall.image_pin", error = %why, "the host image is not pinned; the firewall self-check will not be started");
    }
}

/// The pinned image path, after checking that it still names the pinned
/// file.
fn verified() -> Result<PathBuf, String> {
    let pin = PIN.get_or_init(pin_now).as_ref().map_err(Clone::clone)?;
    // The pin itself must still be a live handle on that file.
    let held = file_id(&pin.file).map_err(|e| format!("the pin is lost: {e}"))?;
    let now = open_shared(&pin.path)
        .and_then(|file| file_id(&file))
        .map_err(|e| format!("{}: {e}", pin.path.display()))?;
    if !same_file(pin.id, held, now) {
        return Err(format!("{} was replaced", pin.path.display()));
    }
    Ok(pin.path.clone())
}

fn same_file(pinned: FileId, held: FileId, now: FileId) -> bool {
    pinned == held && pinned == now
}

/// The file version of `path`, as `a.b.c.d`.
pub(super) fn file_version(path: &Path) -> Result<String, WinError> {
    use ::windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    use ::windows::core::{HSTRING, w};
    let name = HSTRING::from(path.as_os_str());
    // SAFETY: a NUL-terminated path.
    let size = unsafe { GetFileVersionInfoSizeW(&name, None) };
    if size == 0 {
        return Err(WinError::invalid("FirewallAPI.dll has no version resource"));
    }
    let mut block = vec![0u8; size as usize];
    // SAFETY: the block holds `size` bytes.
    unsafe { GetFileVersionInfoW(&name, None, size, block.as_mut_ptr().cast()) }
        .map_err(WinError::windows)?;
    let mut info: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: the block was filled by GetFileVersionInfoW; the root block is
    // a VS_FIXEDFILEINFO inside it.
    let found = unsafe { VerQueryValueW(block.as_ptr().cast(), w!("\\"), &mut info, &mut len) };
    if !found.as_bool() || info.is_null() || (len as usize) < size_of::<VS_FIXEDFILEINFO>() {
        return Err(WinError::invalid("FirewallAPI.dll has no fixed version"));
    }
    // SAFETY: checked above; unaligned because it lies inside a byte block.
    let fixed = unsafe { info.cast::<VS_FIXEDFILEINFO>().read_unaligned() };
    Ok(format!(
        "{}.{}.{}.{}",
        fixed.dwFileVersionMS >> 16,
        fixed.dwFileVersionMS & 0xFFFF,
        fixed.dwFileVersionLS >> 16,
        fixed.dwFileVersionLS & 0xFFFF
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted() -> Report {
        Report {
            kind: Kind::Accepted,
            reason: String::new(),
            counts: Counts {
                total: 412,
                unknown: 0,
                usable: 410,
                readable: 410,
                comparable: 398,
                agreeing: 398,
            },
            dll: "10.0.26300.1".into(),
        }
    }
    fn raw(exit: Option<u32>, out: impl AsRef<[u8]>) -> Raw {
        Raw {
            exit,
            out: out.as_ref().to_vec(),
        }
    }
    fn line(report: &Report) -> String {
        format!("{}\n", report.line())
    }

    #[test]
    fn a_result_survives_the_pipe() {
        for kind in Kind::ALL.map(|(k, _)| k) {
            let report = Report {
                kind,
                reason: "why \"so\"".into(),
                ..accepted()
            };
            assert_eq!(
                Report::parse(line(&report).as_bytes()),
                Some(report.clone())
            );
            let crlf = format!("{}\r\n", report.line());
            assert_eq!(Report::parse(crlf.as_bytes()), Some(report));
        }
    }

    /// U-9: only a complete result with exit status 0 counts; a crash is a
    /// fault status with no output; everything else is nothing learned.
    #[test]
    fn what_the_host_learns_from_the_child() {
        let good = line(&accepted());
        assert_eq!(outcome(&raw(Some(0), &good)), Outcome::Reported(accepted()));
        for status in FAULTS {
            assert_eq!(outcome(&raw(Some(status), "")), Outcome::Crashed(status));
        }
        let nothing = |raw: Raw| matches!(outcome(&raw), Outcome::Interrupted(_));
        // Killed at the limit.
        assert!(nothing(raw(None, "")));
        assert!(nothing(raw(None, &good)));
        // A logoff kill, a plain failure, a kill by another process.
        for status in [0xC000_013A, 0x4001_0004, 1, 0, 0xC000_0142] {
            assert!(nothing(raw(Some(status), "")), "{status:#x}");
        }
        // A result and then a fault or a failure.
        assert!(nothing(raw(Some(0xC000_0005), &good)));
        assert!(nothing(raw(Some(1), &good)));
        // Truncated, extra or foreign output.
        let cut = &good[..good.len() - 1];
        assert!(nothing(raw(Some(0), cut)));
        assert!(nothing(raw(Some(0), &good[..20])));
        assert!(nothing(raw(Some(0), format!("{good}{good}"))));
        assert!(nothing(raw(Some(0), format!("warning\n{good}"))));
        assert!(nothing(raw(Some(0), "accepted\n")));
        assert!(nothing(raw(Some(0), [0xFFu8, 0xFE, b'\n'])));
        for edit in [
            |v: &mut Value| v["verdict"] = json!("fine"),
            |v: &mut Value| v["t"] = json!(-1),
            |v: &mut Value| v["a"] = json!("3"),
            |v: &mut Value| v["extra"] = json!(1),
            |v: &mut Value| {
                v.as_object_mut().unwrap().remove("dll");
            },
        ] {
            let mut v: Value = serde_json::from_str(good.trim()).unwrap();
            edit(&mut v);
            assert!(nothing(raw(Some(0), format!("{v}\n"))), "{v}");
        }
    }

    #[test]
    fn call_failures_are_sorted_by_what_they_say() {
        let kind = |code| failed(&WinError::new(code, "FWOpenPolicyStore"), "1.2.3.4").kind;
        for code in SERVICE_STOPPED {
            assert_eq!(kind(code), Kind::ServiceStopped);
        }
        for code in REFUSED {
            assert_eq!(kind(code), Kind::Unreadable);
        }
        // Access denied, a timeout, out of memory: nothing about the layout.
        for code in [5, 1460, 14, -1] {
            assert_eq!(kind(code), Kind::CouldNotCheck);
        }
    }

    /// T-10's decision, without a file system: the child is started only
    /// when the pin, the handle held and the path all name one file.
    #[test]
    fn a_replaced_image_is_never_started() {
        let a = FileId(7, [1; 16]);
        let b = FileId(7, [2; 16]);
        let other_volume = FileId(8, [1; 16]);
        assert!(same_file(a, a, a));
        assert!(!same_file(a, a, b));
        assert!(!same_file(a, b, a));
        assert!(!same_file(a, a, other_volume));
    }
}
