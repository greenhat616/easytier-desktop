//! The self-check of an unlisted Windows build, in a child process (doc#27
//! section 3.4). Reading rules through a layout that does not fit can fault
//! or damage the heap, so the host never does it itself before a verdict:
//! it starts its own image as `etd-host fw-selfcheck`, which reads the
//! store read-only, prints one line and exits. Nothing is written to disk.
//!
//! The child never has the host's rights: it runs under a restricted copy
//! of the host's token ([`spawn`]). The image is started by path, and in the
//! portable layout that path is in a folder the user can write; no check of
//! a name can rule out that another file is there at the moment the child
//! is created. [`hold`] still finds the running image by a path with
//! nothing left to redirect and keeps the file from being replaced while
//! the child is created, as a second line.
use super::verdict::{Counts, Verdict, count, verdict};
use super::{Api, ListError, LoadError, Store, StoredValue, WinError};
use crate::windows::token::HostToken;
use ::windows::Win32::Foundation::{CloseHandle, HANDLE};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, Instant},
};

/// How long the child may take.
pub(super) const LIMIT: Duration = Duration::from_secs(10);
/// The child prints one short line; more than this is not a result.
const MAX_OUTPUT: usize = 4096;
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

pub(super) fn service_stopped(e: &WinError) -> bool {
    SERVICE_STOPPED.contains(&e.code)
}

/// CI runners only (`ETD_CI_FW`, a comma-separated list): `unlisted` treats
/// the build as unlisted; `crash` and `hang` make the child fault or stall;
/// `checkdelay` waits before the check, `holdspawn` between holding the
/// image and starting the child; with `token` the child says nothing unless
/// it runs without the host's rights; `otheruser` has another account
/// start the host and `parent` only says who did; `openchild` checks who
/// can open the child and its first thread. `unreadable` and `crashed`
/// stand in for the child's verdict or crash; `nopwsh` and `nopowershell`
/// take a candidate of the fallback away. Never in a product build.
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
    if ci("token") && !restricted() {
        // A CI fixture: a child that still has the host's rights says
        // nothing, which the host reads as no result.
        std::process::exit(3);
    }
    let report = report();
    println!("{}", report.line());
}

/// Whether this process runs the way [`spawn`] starts it: Administrators
/// deny-only and not enabled, not LocalSystem, Medium integrity.
fn restricted() -> bool {
    use crate::windows::token::{ProbeIdentity, process_identity};
    process_identity().is_ok_and(|identity| {
        identity.admins_deny_only
            && !identity.admins_enabled
            && !identity.local_system
            && identity.integrity == ProbeIdentity::MEDIUM
    })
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
    // No status of a call is a verdict. ERROR_NOT_SUPPORTED, invalid
    // parameter or an RPC stub error may mean the service refuses 2.27 for
    // good, but that is not measured, and a wrong guess would make cleanup
    // unavailable until the host restarts (opus m1, msg#2357).
    let kind = if service_stopped(e) {
        Kind::ServiceStopped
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
        Err(ListError::Call(e) | ListError::Fault(e)) => return failed(&e, dll),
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
    if ci("checkdelay") {
        std::thread::sleep(Duration::from_secs(4));
    }
    // CI fixtures standing in for a build the layout does not read: the
    // verdict "unreadable", or a crash, without a child (a test binary has
    // no `fw-selfcheck` of its own).
    if ci("crashed") {
        return Outcome::Crashed(FAULTS[0]);
    }
    if ci("unreadable") {
        let dll = crate::windows::driver_refs::windows_dir()
            .map(|dir| dir.join("System32").join("FirewallAPI.dll"))
            .and_then(|path| file_version(&path));
        return match dll {
            Ok(dll) => Outcome::Reported(Report::new(Kind::Unreadable, "ci: forced", &dll)),
            Err(e) => Outcome::Interrupted(e.message),
        };
    }
    if let Err(why) = same_user() {
        return Outcome::Interrupted(why);
    }
    let image = match hold() {
        Ok(image) => image,
        Err(why) => {
            return Outcome::Interrupted(format!("the host image could not be verified: {why}"));
        }
    };
    if ci("holdspawn") {
        std::thread::sleep(Duration::from_secs(6));
    }
    match spawn(image) {
        Ok(raw) => outcome(&raw),
        Err(e) => Outcome::Interrupted(format!("the check could not be started: {e}")),
    }
}

/// Whether a host running as `own`, started by a process of `parent`, may
/// start the child (opus m1, msg#2369 and msg#2377). The child runs as the
/// host's user without that user's administrator rights. When a UAC prompt
/// was answered with another administrator's password, the host is that
/// administrator and the process that asked is the person at the desktop;
/// a file that person got started would then run as the administrator's
/// account: no administrator rights, but that account's files. The service
/// is not a person and its image is where only administrators write.
fn user_allowed(form: HostToken, own: &str, parent: &str) -> bool {
    form == HostToken::System || parent == own
}

/// The user of the process that started this host, read once (msg#2380):
/// at host start, while that process is surely there, and kept for the life
/// of the host, so that a user interface closed since does not stop later
/// checks. A failure is kept too: the starter is then unknown for good.
static STARTER: OnceLock<Result<String, String>> = OnceLock::new();

fn starter() -> &'static Result<String, String> {
    STARTER.get_or_init(|| crate::windows::token::parent_user().map_err(|e| e.message))
}

/// Called first thing by the host.
pub(in crate::windows) fn note_starter() {
    if let Err(why) = starter() {
        tracing::debug!(stage = "firewall.starter", error = %why, "the process that started this host is not identified; an unlisted build's firewall self-check will not run");
    }
}

fn same_user() -> Result<(), String> {
    use crate::windows::token::{host_token, host_user};
    let read = |e: WinError| format!("the user of this host could not be read: {}", e.message);
    let form = host_token().map_err(read)?;
    if form == HostToken::System {
        return Ok(());
    }
    let own = host_user().map_err(read)?;
    // A parent this token may not open is another account's too.
    let mut parent = starter().clone().map_err(|why| {
        format!(
            "the check is not run when the process that started this host cannot be identified: {why}"
        )
    })?;
    if ci("parent") {
        return Err(format!("ci: started by {parent}, running as {own}"));
    }
    if ci("otheruser") {
        parent = "S-1-5-21-1-2-3-1001".into();
    }
    if user_allowed(form, &own, &parent) {
        Ok(())
    } else {
        Err("the check is not run by a host that another account started".into())
    }
}

/// What others may do with the child process and its thread (opus m2,
/// msg#2369): SYSTEM and Administrators everything, nobody else anything,
/// and nothing below High integrity may read or write it. The child runs as
/// the user at Medium integrity, and by default every process of that user
/// could open it and make it print a result of their own.
///
/// This covers the process and its first thread, not the threads the child
/// starts later (opus m2', msg#2377). Those take their access list from the
/// child's token, which names the user, and the user's processes can open
/// them. Closing that list was tried on Windows Server 2022 and 2025 in
/// seven forms (no entry for the user; read-only entries; the user denied
/// only the rights to set a thread's context and rewrite its access list):
/// with every form that takes any right from the user, the child ends in
/// STATUS_DLL_INIT_FAILED before it runs. So a process of the same user
/// can still make the child print a result of its own, by way of such a
/// thread. What that gains is a wrong verdict about the user's own machine;
/// rules are deleted by recorded id only.
///
/// The owner and the access list are given when the process is created, so
/// there is no moment it is open. The label is not: with it in the
/// creation call, Windows Server 2022 and 2025 refuse to create the process
/// (ERROR_PRIVILEGE_NOT_HELD; why is not established). It is set on the
/// suspended process and its thread before they run.
struct Guard {
    open: Descriptor,
    label: Descriptor,
}
struct Descriptor(::windows::Win32::Security::PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn new(sddl: &str) -> io::Result<Self> {
        use ::windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut descriptor = ::windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        // SAFETY: the descriptor is allocated by the call and freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &::windows::core::HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }?;
        Ok(Self(descriptor))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
        // SAFETY: allocated by the conversion, freed once.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}
impl Guard {
    /// `None` for a host without administrator rights, which may not name
    /// that owner or that label; its child is no more open than itself.
    fn new() -> io::Result<Option<Self>> {
        let form = crate::windows::token::host_token().map_err(|e| io::Error::other(e.message))?;
        if form == HostToken::Standard {
            return Ok(None);
        }
        Ok(Some(Self {
            open: Descriptor::new("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)")?,
            label: Descriptor::new("S:(ML;;NWNR;;;HI)")?,
        }))
    }
    fn attributes(&self) -> ::windows::Win32::Security::SECURITY_ATTRIBUTES {
        ::windows::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: size_of::<::windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.open.0.0,
            bInheritHandle: false.into(),
        }
    }
    /// Put the label on a process or thread this host created.
    fn label(&self, object: HANDLE) -> io::Result<()> {
        use ::windows::Win32::Security::{
            Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo},
            GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION,
        };
        let (mut present, mut defaulted) = (false.into(), false.into());
        let mut sacl = std::ptr::null_mut();
        // SAFETY: a descriptor made by `Descriptor::new`; the list points
        // into it and is used while it lives. The handle is one the process
        // creation returned, with every access.
        let code = unsafe {
            GetSecurityDescriptorSacl(self.label.0, &mut present, &mut sacl, &mut defaulted)?;
            SetSecurityInfo(
                object,
                SE_KERNEL_OBJECT,
                LABEL_SECURITY_INFORMATION,
                None,
                None,
                None,
                Some(sacl),
            )
        };
        if code.0 != 0 {
            return Err(io::Error::other(format!(
                "the child could not be labelled: {}",
                io::Error::from_raw_os_error(code.0 as i32)
            )));
        }
        Ok(())
    }
}

/// A CI fixture for [`Guard`]: this host can open its child and the
/// child's first thread, and a thread of this host with the user's own kind
/// of token (Medium integrity, Administrators deny-only) can open neither:
/// not the process for writing, not the thread to set its context or to
/// rewrite its access list.
#[cfg(feature = "ci-test-fixtures")]
fn guard_holds(child: HANDLE, first_thread: u32) -> io::Result<()> {
    use ::windows::Win32::{
        Security::RevertToSelf,
        System::Threading::{
            GetProcessId, OpenProcess, OpenThread, PROCESS_VM_WRITE, SetThreadToken,
            THREAD_ACCESS_RIGHTS, THREAD_SET_CONTEXT,
        },
    };
    /// WRITE_DAC.
    const REWRITE: THREAD_ACCESS_RIGHTS = THREAD_ACCESS_RIGHTS(0x0004_0000);
    let closed = |opened: ::windows::core::Result<HANDLE>| {
        opened.map(|handle| {
            // SAFETY: just opened.
            let _ = unsafe { CloseHandle(handle) };
        })
    };
    // SAFETY: each opens an object by id; the handle is closed at once.
    let process = |pid: u32| closed(unsafe { OpenProcess(PROCESS_VM_WRITE, false, pid) });
    let thread = |access: THREAD_ACCESS_RIGHTS| {
        // SAFETY: as above.
        closed(unsafe { OpenThread(access, false, first_thread) })
    };
    let fail = |what: String| Err(io::Error::other(format!("ci: {what}")));
    // SAFETY: an open process handle.
    let pid = unsafe { GetProcessId(child) };
    if let Err(e) = process(pid).and_then(|()| thread(THREAD_SET_CONTEXT)) {
        return fail(format!("the host cannot open its child: {e}"));
    }
    let token = crate::windows::token::restricted_impersonation()
        .map_err(|e| io::Error::other(e.message))?;
    // SAFETY: an impersonation token of this process's own user.
    unsafe { SetThreadToken(None, Some(token.0)) }?;
    let mut opened = Vec::new();
    if process(pid).is_ok() {
        opened.push("the process for writing");
    }
    if thread(THREAD_SET_CONTEXT).is_ok() {
        opened.push("the first thread to set its context");
    }
    if thread(REWRITE).is_ok() {
        opened.push("the first thread to rewrite its access list");
    }
    // SAFETY: ends this thread's impersonation.
    if unsafe { RevertToSelf() }.is_err() {
        // Never go on as an identity that is not the host's.
        std::process::abort();
    }
    if opened.is_empty() {
        Ok(())
    } else {
        fail(format!("the user's own token opened {}", opened.join(", ")))
    }
}

/// A job that kills its processes when the handle closes: the child never
/// outlives the host.
pub(super) struct Job(HANDLE);
// SAFETY: a job handle may be used and closed from any thread.
unsafe impl Send for Job {}
// SAFETY: every use of the handle is a system call that takes it by value.
unsafe impl Sync for Job {}
impl Job {
    pub(super) fn new() -> io::Result<Self> {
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
    pub(super) fn assign(&self, child: HANDLE) -> io::Result<()> {
        // SAFETY: both handles are open for the call.
        unsafe { ::windows::Win32::System::JobObjects::AssignProcessToJobObject(self.0, child) }?;
        Ok(())
    }
    /// End every process of the job now.
    pub(super) fn terminate(&self) -> io::Result<()> {
        // SAFETY: an open job handle.
        unsafe { ::windows::Win32::System::JobObjects::TerminateJobObject(self.0, 1) }?;
        Ok(())
    }
    /// How many processes of the job are still running.
    pub(super) fn active(&self) -> io::Result<u32> {
        use ::windows::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: an open job handle; the buffer is the structure of this
        // information class, of the stated size.
        unsafe {
            QueryInformationJobObject(
                Some(self.0),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                None,
            )
        }?;
        Ok(info.ActiveProcesses)
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: created by CreateJobObjectW, closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// The attribute list that limits what the child inherits to one handle.
struct Inherit {
    /// The list's storage; `u64` for its alignment.
    list: Vec<u64>,
    /// The handle array the list points at, which must outlive it.
    _handles: Box<[HANDLE; 1]>,
}
impl Inherit {
    fn only(handle: HANDLE) -> io::Result<Self> {
        use ::windows::Win32::System::Threading::{
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, UpdateProcThreadAttribute,
        };
        let mut size = 0usize;
        // SAFETY: the sizing call, which fails by design and sets `size`.
        let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = vec![0u64; size.div_ceil(8)];
        let handles = Box::new([handle]);
        let pointer = LPPROC_THREAD_ATTRIBUTE_LIST(list.as_mut_ptr().cast());
        // SAFETY: the buffer has the size the sizing call asked for; the
        // handle array is boxed and kept beside the list, so the pointer
        // stored in the list stays valid while the list is used.
        unsafe {
            InitializeProcThreadAttributeList(Some(pointer), 1, None, &mut size)?;
            UpdateProcThreadAttribute(
                pointer,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                size_of::<[HANDLE; 1]>(),
                None,
                None,
            )?;
        }
        Ok(Self {
            list,
            _handles: handles,
        })
    }
    fn pointer(&mut self) -> ::windows::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
        ::windows::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST(
            self.list.as_mut_ptr().cast(),
        )
    }
}
impl Drop for Inherit {
    fn drop(&mut self) {
        let pointer = self.pointer();
        // SAFETY: initialized in `only`, deleted once.
        unsafe { ::windows::Win32::System::Threading::DeleteProcThreadAttributeList(pointer) };
    }
}

pub(super) fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().chain(Some(0)).collect()
}

/// A started child: ended when dropped, if it still runs.
pub(super) struct Child(OwnedHandle);
impl Child {
    pub(super) fn new(process: OwnedHandle) -> Self {
        Self(process)
    }
    pub(super) fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
    /// End it now, if it still runs.
    pub(super) fn end(&self) {
        // SAFETY: an open process handle; ending an ended process fails
        // without effect.
        let _ = unsafe { ::windows::Win32::System::Threading::TerminateProcess(self.handle(), 1) };
    }
    /// The exit status once the child has ended; `None` at `deadline`. The
    /// status is the NTSTATUS a faulting process ends with, as it is.
    pub(super) fn wait(&self, deadline: Instant) -> Option<u32> {
        use ::windows::Win32::{
            Foundation::WAIT_OBJECT_0,
            System::Threading::{GetExitCodeProcess, WaitForSingleObject},
        };
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        // SAFETY: an open process handle with SYNCHRONIZE.
        if unsafe { WaitForSingleObject(self.handle(), left) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: an open process handle and a writable u32.
        unsafe { GetExitCodeProcess(self.handle(), &mut code) }.ok()?;
        Some(code)
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        self.end();
    }
}

/// Start `image fw-selfcheck` without the host's rights (opus B3,
/// msg#2365): under a restricted copy of the host's own token, with
/// BUILTIN\Administrators deny-only, no privileges and Medium integrity.
/// Reading the store needs no more, and whatever file ends up being
/// started, it runs with no more rights than the user who could have put
/// it there.
///
/// Like every child of an elevated process it is started by absolute path,
/// with a fixed environment (the user's is untrusted), in System32, without
/// a window. It inherits one handle, the pipe it writes to. It is created
/// suspended and put in a kill-on-close job before it runs.
///
/// `image` is held until the child exists and released then, before the
/// wait: the child runs from the file by then.
fn spawn(image: Held) -> io::Result<Raw> {
    use ::windows::Win32::{
        Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
        System::Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, PROCESS_INFORMATION, ResumeThread,
            STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    };
    use ::windows::core::{PCWSTR, PWSTR};
    let windows =
        crate::windows::driver_refs::windows_dir().map_err(|e| io::Error::other(e.message))?;
    let token =
        crate::windows::token::restricted_copy().map_err(|e| io::Error::other(e.message))?;
    let guard = Guard::new()?;
    let attributes = guard.as_ref().map(Guard::attributes);
    let attributes = attributes.as_ref().map(std::ptr::from_ref);
    let (out, write) = io::pipe()?;
    // The child gets a copy made for it; the pipe's own end stays as it
    // was made and is closed here.
    let mut copy = HANDLE::default();
    // SAFETY: an open handle of this process, copied within it; the copy is
    // owned below.
    let write = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            HANDLE(write.as_raw_handle()),
            GetCurrentProcess(),
            &mut copy,
            0,
            true,
            DUPLICATE_SAME_ACCESS,
        )?;
        drop(write);
        OwnedHandle::from_raw_handle(copy.0)
    };
    let write_handle = HANDLE(write.as_raw_handle());
    let mut inherit = Inherit::only(write_handle)?;

    let application = wide(image.path.as_os_str());
    // A final path holds no quote: the file system has no such names.
    let mut command_line = wide(std::ffi::OsStr::new(&format!(
        "\"{}\" fw-selfcheck",
        image.path.display()
    )));
    let mut variables = vec![("SystemRoot", windows.clone().into_os_string())];
    variables.push(("windir", windows.clone().into_os_string()));
    #[cfg(feature = "ci-test-fixtures")]
    if let Some(knobs) = std::env::var_os(CI_KNOBS) {
        variables.push((CI_KNOBS, knobs));
    }
    let mut environment: Vec<u16> = Vec::new();
    for (key, value) in &variables {
        use std::os::windows::ffi::OsStrExt;
        environment.extend(key.encode_utf16());
        environment.push(u16::from(b'='));
        environment.extend(value.encode_wide());
        environment.push(0);
    }
    environment.push(0);
    let directory = wide(windows.join("System32").as_os_str());

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    // No input and no error stream; the output is the pipe.
    startup.StartupInfo.hStdOutput = write_handle;
    startup.lpAttributeList = inherit.pointer();
    let job = Job::new()?;
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer outlives the call and the command line is
    // mutable, as the call requires; the security attributes point at
    // `guard`, which lives to the end of this function; the token is a
    // restricted copy of this process's primary token; `startup` is the extended structure the flag
    // announces; the returned handles are taken over below.
    unsafe {
        CreateProcessAsUserW(
            Some(token.0),
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command_line.as_mut_ptr())),
            attributes,
            attributes,
            true,
            CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_SUSPENDED
                | EXTENDED_STARTUPINFO_PRESENT,
            Some(environment.as_ptr().cast()),
            PCWSTR(directory.as_ptr()),
            (&raw const startup).cast(),
            &mut info,
        )
    }?;
    // SAFETY: the call returned both handles to us.
    let (child, thread) = unsafe {
        (
            Child(OwnedHandle::from_raw_handle(info.hProcess.0)),
            OwnedHandle::from_raw_handle(info.hThread.0),
        )
    };
    drop(image);
    // The child holds its own copy; with ours closed, the pipe ends when
    // the child does.
    drop(write);
    job.assign(child.handle())?;
    if let Some(guard) = &guard {
        guard.label(child.handle())?;
        guard.label(HANDLE(thread.as_raw_handle()))?;
    }
    // SAFETY: the suspended main thread of the child.
    if unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    #[cfg(feature = "ci-test-fixtures")]
    if ci("openchild") {
        // SAFETY: an open thread handle.
        let first = unsafe {
            ::windows::Win32::System::Threading::GetThreadId(HANDLE(thread.as_raw_handle()))
        };
        guard_holds(child.handle(), first)?;
    }
    drop(thread);
    let (done, read) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("etd-fw-check".into())
        .spawn(move || {
            let mut buffer = Vec::new();
            let _ = out.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut buffer);
            let _ = done.send(buffer);
        })?;
    let exit = child.wait(Instant::now() + LIMIT);
    // Ends the child if it still runs, and with it the pipe.
    drop(child);
    drop(job);
    // The pipe ends with the child, unless another process started by this
    // host in the instant the copy existed inherited it too (opus n1). Then
    // the read is left behind, and nothing counts as read.
    let out = read
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();
    Ok(Raw { exit, out })
}

// ---- The image the child is started from (opus B1 msg#2348, B2 msg#2357) ----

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

/// The file this process's image is mapped from, opened by the name the
/// kernel has for it now (kept up to date when the file is renamed). Never
/// by the path the process was started with: that path is the caller's, and
/// may run through a junction the user can point elsewhere at any time.
fn running_image() -> io::Result<File> {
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
    // Read access, every sharing: this open disturbs nobody.
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_ALL)
        .open(format!(r"\\?\GLOBALROOT{device}"))
}

/// The path of an open file with every link, junction and short name
/// resolved (`\\?\C:\...`).
fn final_path(file: &File) -> io::Result<PathBuf> {
    use ::windows::Win32::Storage::FileSystem::{
        GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    };
    use std::os::windows::ffi::OsStringExt;
    let mut name = vec![0u16; 32768];
    // SAFETY: an open file and a buffer writable for its length. Flags 0:
    // the normalized name with a DOS volume.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(file.as_raw_handle()),
            &mut name,
            GETFINALPATHNAMEBYHANDLE_FLAGS(0),
        )
    } as usize;
    if n == 0 || n >= name.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&name[..n])))
}

/// The image to start, held open for the start.
struct Held {
    /// Open without write or delete sharing: until it is dropped the file
    /// at `path` cannot be renamed, deleted or rewritten.
    _file: File,
    path: PathBuf,
}

/// Find the file this process runs from, by a path with nothing left to
/// redirect, and hold it for the start of the child:
///
/// 1. open the running image by its kernel name and take its final path;
/// 2. open that path without write or delete sharing;
/// 3. require that this is the running image, by volume and file id.
///
/// While the handle of step 2 is held the last component cannot be rebound,
/// and no directory above it can be renamed or replaced by a junction (it
/// holds an open file and a running image). So the path names the running
/// image from step 3 until the handle is dropped, and the child is created
/// in between. The handle is not kept longer: an upgrade renames a running
/// image (`service::image`), and must go on doing so.
fn hold() -> Result<Held, String> {
    let step = |what: &str, e: io::Error| format!("{what}: {e}");
    let running = running_image().map_err(|e| step("the running image cannot be opened", e))?;
    let path = final_path(&running).map_err(|e| step("the running image has no path", e))?;
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .map_err(|e| step("the image cannot be held", e))?;
    let ids = file_id(&running).and_then(|running| Ok((running, file_id(&file)?)));
    let (running, held) = ids.map_err(|e| step("the image has no file id", e))?;
    if !same_file(running, held) {
        return Err(format!(
            "{} is not the file this process runs from",
            path.display()
        ));
    }
    Ok(Held { _file: file, path })
}

fn same_file(running: FileId, held: FileId) -> bool {
    running == held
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
        // Nothing about the layout, whatever the status: a refusal that
        // might be about the version, access denied, a timeout, no memory.
        for code in [50, 87, 1745, 1783, 5, 1460, 14, -1] {
            assert_eq!(kind(code), Kind::CouldNotCheck);
        }
    }

    /// m1: a host that another account started does not start the child;
    /// the service does.
    #[test]
    fn a_host_of_another_account_does_not_check() {
        let (alice, bob) = ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002");
        assert!(user_allowed(HostToken::Elevated, alice, alice));
        assert!(!user_allowed(HostToken::Elevated, alice, bob));
        assert!(!user_allowed(HostToken::Standard, alice, bob));
        assert!(user_allowed(HostToken::System, "S-1-5-18", bob));
    }

    /// The child is started only from the file this process runs from.
    #[test]
    fn another_file_at_the_path_is_never_started() {
        let a = FileId(7, [1; 16]);
        assert!(same_file(a, a));
        assert!(!same_file(a, FileId(7, [2; 16])));
        assert!(!same_file(a, FileId(8, [1; 16])));
    }
}
