//! Firewall rules through FirewallAPI.dll's flat functions: no COM, local
//! RPC to the firewall service, rules listed and deleted by rule id.
//!
//! Pinned (doc#17 v2, msg#1959): the store is opened at binary version 2.27
//! and every rule list is freed with `FWFreeFirewallRulesByHandle` (the
//! newest-layout `FWFreeFirewallRules` corrupts a 2.27 list). The DLL is
//! loaded from System32 only, its dependencies too. No `RESOLVE_*` flag is
//! ever passed: both resolve through the process environment.
//!
//! Which Windows builds (doc#27 section 3): the ones the parity gate has
//! passed on are used as they are. On any other build the 2.27 layout is
//! first judged in a child process ([`check`]), by counts over the whole
//! store ([`verdict`]); only an unreadable layout makes cleanup unavailable,
//! and a failure that may pass (a stopped service, a timeout, a killed
//! child) is never remembered.
//!
//! A build whose layout the child reported unreadable is not left without
//! cleanup (section 4, human ruling msg#2390): the two operations then go
//! through the firewall cmdlets of a PowerShell this host starts ([`ps`]).
//! Only a verdict the child returned leads there; in the system service a
//! crash of the child does too. Missing evidence never does.
//!
//! On every call (section 3.3) a rule that could be ours and cannot be read
//! stops the call, a foreign one is skipped, and a rule is absent only when
//! the registry agrees.
//!
//! Every error names its cause with a token at the start of the message
//! ([`reason`]): `fw_<reason> build=<n> rule="<name>": <details>`. The app
//! words what the user sees from that token (msg#2350).
//!
//! Every call runs on one module-owned thread ([`call`]). A caller waits at
//! most [`CALL_BOUND`]; a call that outlives it stays on that thread, and
//! [`shutdown`] reports it, so the host keeps its lock until the process
//! ends (doc#17 v2 #firewall).
use super::super::{
    WinError,
    registry::{Key, utf16},
};
use ::windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    ffi::c_void,
    fmt::Write as _,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub(in crate::windows) mod check;
pub(in crate::windows) mod ps;
mod verdict;

pub use verdict::Counts;
use verdict::{Field, Seen};
#[cfg(test)]
use verdict::{STATUS_OK as FW_RULE_STATUS_OK, STATUS_PARTIALLY_IGNORED};

/// Windows builds (major 10, minor 0) accepted without the self-check: the
/// ones the parity gate has run on, and 26200 (an enablement package over
/// 26100, same binaries). Any other build is accepted only by the
/// self-check ([`check`], human ruling msg#1980).
const SUPPORTED_BUILDS: &[u32] = &[20348, 26100, 26200];
/// FW_VERSION(2, 27).
const BINARY_VERSION: u16 = 0x021B;
const FW_STORE_TYPE_LOCAL: i32 = 2;
const FW_POLICY_ACCESS_RIGHT_READ: i32 = 1;
const FW_POLICY_ACCESS_RIGHT_READ_WRITE: i32 = 2;
const FW_RULE_STATUS_CLASS_ALL: u32 = 0xFFFF_0000;
const FW_PROFILE_TYPE_ALL: u32 = 0x7FFF_FFFF;
/// FW_ENUM_RULES_FLAG_NONE: no name or application resolution.
const FW_ENUM_RULES_FLAG_NONE: u16 = 0;
const FW_DIR_IN: i32 = 1;
/// More rules than this is not a firewall store we understand.
const MAX_RULES: u32 = 1_000_000;
/// Longest string read from a rule, in UTF-16 units.
const MAX_TEXT: usize = 32 * 1024;
/// How long a caller waits for one firewall call.
const CALL_BOUND: Duration = Duration::from_secs(10);
/// How long [`shutdown`] waits for a call in flight: the host's helper
/// budget (etd-host `stop_worst_case`, within the uninstaller's wait).
pub(crate) const SHUTDOWN_WAIT: Duration = Duration::from_secs(7);
const RULES_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

/// The cause every firewall error starts with. The app maps each to a
/// sentence; anything it does not know it shows as it is.
pub(in crate::windows) mod reason {
    /// The 2.27 layout does not read this build's rules (or the build is
    /// not Windows 10/11 x64). Decided once per process.
    pub const UNAVAILABLE: &str = "fw_unavailable";
    /// The firewall service cannot be reached.
    pub const SERVICE_STOPPED: &str = "fw_service_stopped";
    /// The self-check did not produce a verdict; nothing is remembered.
    pub const CHECK_INTERRUPTED: &str = "fw_check_interrupted";
    /// A call outlived its bound; its outcome is not known.
    pub const TIMEOUT: &str = "fw_timeout";
    /// The rule list cannot be trusted to hold every rule of ours.
    pub const LIST_INCOMPLETE: &str = "fw_list_incomplete";
    /// A rule that could be ours cannot be read.
    pub const RULE_DAMAGED: &str = "fw_rule_damaged";
    /// The rule is no longer what was recorded.
    pub const RULE_CHANGED: &str = "fw_rule_changed";
    /// The rule is still there after its deletion.
    pub const STILL_PRESENT: &str = "fw_still_present";
    /// The PowerShell fallback could not be started, ended, or answered
    /// with an error.
    pub const POWERSHELL_FAILED: &str = "fw_powershell_failed";
}

/// The running build number once known, for the `build=` of an error.
static BUILD: AtomicU32 = AtomicU32::new(0);

/// `fw_<reason> build=<n> rule="<name>": <details>`. `build=` goes with the
/// two reasons that are about the build; a quote in the name becomes `'`.
fn fault(reason: &str, rule: Option<&str>, details: impl std::fmt::Display) -> WinError {
    let mut message = reason.to_owned();
    let build = BUILD.load(Ordering::Relaxed);
    if build != 0 && matches!(reason, reason::UNAVAILABLE | reason::CHECK_INTERRUPTED) {
        let _ = write!(message, " build={build}");
    }
    if let Some(rule) = rule {
        let _ = write!(message, " rule=\"{}\"", rule.replace('"', "'"));
    }
    WinError::invalid(format!("{message}: {details}"))
}

/// A failed FWOpenPolicyStore, FWEnumFirewallRules or FWDeleteFirewallRule:
/// a stopped service by its reason, anything else as the call and its
/// status.
fn call_failed(e: WinError) -> WinError {
    if check::service_stopped(&e) {
        fault(
            reason::SERVICE_STOPPED,
            None,
            format_args!("{} failed (status {})", e.message, e.code),
        )
    } else {
        WinError::new(e.code, format!("{} failed", e.message))
    }
}

// ---- FW_RULE, binary version 2.27 ([MS-FASP] revision 36.1) ----

/// Any `{ unsigned long count; T* items; }` list of [MS-FASP] (2.2.13,
/// 2.2.17, 2.2.18, 2.2.31, 2.2.101 and the address lists of 2.2.22).
#[repr(C)]
#[derive(Clone, Copy)]
struct List {
    count: u32,
    items: *mut c_void,
}
/// FW_PORTS.
#[repr(C)]
#[derive(Clone, Copy)]
struct Ports {
    keywords: u16,
    ports: List,
}
/// The anonymous union after wIpProtocol: the two FW_PORTS, or an
/// FW_ICMP_TYPE_CODE_LIST.
#[repr(C)]
#[derive(Clone, Copy)]
union PortsOrIcmp {
    ports: [Ports; 2],
    icmp: List,
}
/// FW_ADDRESSES.
#[repr(C)]
#[derive(Clone, Copy)]
struct Addresses {
    v4_keywords: u32,
    v6_keywords: u32,
    v4_subnets: List,
    v4_ranges: List,
    v6_subnets: List,
    v6_ranges: List,
}
/// FW_RULE as of binary version 2.27: `FW_RULE2_27`, [MS-FASP] 2.2.107, the
/// members of `FW_RULE` (2.2.37) up to `compartmentId`.
#[repr(C)]
struct Rule {
    next: *mut Rule,
    schema_version: u16,
    rule_id: *const u16,
    name: *const u16,
    description: *const u16,
    profiles: u32,
    direction: i32,
    ip_protocol: u16,
    ports: PortsOrIcmp,
    local_addresses: Addresses,
    remote_addresses: Addresses,
    local_interface_ids: List,
    local_interface_types: u32,
    local_application: *const u16,
    local_service: *const u16,
    action: i32,
    flags: u16,
    remote_machine_authorization: *const u16,
    remote_user_authorization: *const u16,
    embedded_context: *const u16,
    platform_validity: List,
    status: u32,
    origin: i32,
    gpo_name: *const u16,
    reserved: u32,
    metadata: *mut c_void,
    local_user_authorization: *const u16,
    package_id: *const u16,
    local_user_owner: *const u16,
    trust_tuple_keywords: u32,
    on_network_names: List,
    security_realm_id: *const u16,
    flags2: u16,
    remote_out_server_names: List,
    fqbn: *const u16,
    compartment_id: u32,
}

/// The x64/ARM64 C layout (natural alignment) of `FW_RULE2_27` ([MS-FASP]
/// 2.2.107) and the structures it references: 2.2.13 FW_PORT_RANGE_LIST,
/// 2.2.15 FW_PORTS, 2.2.17 FW_ICMP_TYPE_CODE_LIST, 2.2.18
/// FW_INTERFACE_LUIDS, 2.2.22 FW_ADDRESSES, 2.2.31 FW_OS_PLATFORM_LIST,
/// 2.2.101 FW_NETWORK_NAMES; cross-checked with learn.microsoft.com's
/// FW_RULE page. No public SDK header declares it. At run time the parity
/// gate reads id, name, group, application, direction and status through
/// these offsets on each runner image and compares them with PowerShell.
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<List>() == 16 && align_of::<List>() == 8);
    assert!(size_of::<Ports>() == 24 && offset_of!(Ports, ports) == 8);
    assert!(size_of::<PortsOrIcmp>() == 48 && align_of::<PortsOrIcmp>() == 8);
    assert!(size_of::<Addresses>() == 72 && offset_of!(Addresses, v4_subnets) == 8);
    assert!(offset_of!(Rule, next) == 0);
    assert!(offset_of!(Rule, schema_version) == 8);
    assert!(offset_of!(Rule, rule_id) == 16);
    assert!(offset_of!(Rule, name) == 24);
    assert!(offset_of!(Rule, description) == 32);
    assert!(offset_of!(Rule, profiles) == 40);
    assert!(offset_of!(Rule, direction) == 44);
    assert!(offset_of!(Rule, ip_protocol) == 48);
    assert!(offset_of!(Rule, ports) == 56);
    assert!(offset_of!(Rule, local_addresses) == 104);
    assert!(offset_of!(Rule, remote_addresses) == 176);
    assert!(offset_of!(Rule, local_interface_ids) == 248);
    assert!(offset_of!(Rule, local_interface_types) == 264);
    assert!(offset_of!(Rule, local_application) == 272);
    assert!(offset_of!(Rule, local_service) == 280);
    assert!(offset_of!(Rule, action) == 288);
    assert!(offset_of!(Rule, flags) == 292);
    assert!(offset_of!(Rule, remote_machine_authorization) == 296);
    assert!(offset_of!(Rule, remote_user_authorization) == 304);
    assert!(offset_of!(Rule, embedded_context) == 312);
    assert!(offset_of!(Rule, platform_validity) == 320);
    assert!(offset_of!(Rule, status) == 336);
    assert!(offset_of!(Rule, origin) == 340);
    assert!(offset_of!(Rule, gpo_name) == 344);
    assert!(offset_of!(Rule, reserved) == 352);
    assert!(offset_of!(Rule, metadata) == 360);
    assert!(offset_of!(Rule, local_user_authorization) == 368);
    assert!(offset_of!(Rule, package_id) == 376);
    assert!(offset_of!(Rule, local_user_owner) == 384);
    assert!(offset_of!(Rule, trust_tuple_keywords) == 392);
    assert!(offset_of!(Rule, on_network_names) == 400);
    assert!(offset_of!(Rule, security_realm_id) == 416);
    assert!(offset_of!(Rule, flags2) == 424);
    assert!(offset_of!(Rule, remote_out_server_names) == 432);
    assert!(offset_of!(Rule, fqbn) == 448);
    assert!(offset_of!(Rule, compartment_id) == 456);
    assert!(size_of::<Rule>() == 464 && align_of::<Rule>() == 8);
};

// ---- The flat API ----

type Open = unsafe extern "system" fn(u16, *const u16, i32, i32, u32, *mut *mut c_void) -> u32;
type Close = unsafe extern "system" fn(*mut c_void) -> u32;
type Enumerate =
    unsafe extern "system" fn(*mut c_void, u32, u32, u16, *mut u32, *mut *mut Rule) -> u32;
type Delete = unsafe extern "system" fn(*mut c_void, *const u16) -> u32;
type Free = unsafe extern "system" fn(*mut c_void, *mut Rule) -> u32;

/// The five functions, from FirewallAPI.dll (or a test's fakes).
#[derive(Clone, Copy)]
struct Api {
    open: Open,
    close: Close,
    enumerate: Enumerate,
    delete: Delete,
    free: Free,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetModuleFileNameW(module: *mut c_void, buf: *mut u16, size: u32) -> u32;
}
/// LOAD_LIBRARY_SEARCH_SYSTEM32: the DLL and its dependencies from System32
/// only.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// The running Windows build, from the kernel (not the compatibility shim).
fn build() -> Result<(u32, u32, u32), WinError> {
    use ::windows::{
        Wdk::System::SystemServices::RtlGetVersion,
        Win32::System::SystemInformation::OSVERSIONINFOW,
    };
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is sized for the call.
    let status = unsafe { RtlGetVersion(&mut info) };
    if status.0 != 0 {
        return Err(WinError::new(i64::from(status.0), "RtlGetVersion"));
    }
    Ok((info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber))
}

/// How this Windows build was accepted for firewall cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acceptance {
    /// On [`SUPPORTED_BUILDS`].
    Listed,
    /// Not listed; the read-only self-check accepted the layout, by these
    /// counts.
    SelfChecked(Counts),
    /// The 2.27 layout does not read this build (`why`); firewall rules are
    /// handled through this PowerShell instead.
    Fallback { shell: ps::Shell, why: String },
}
/// What every description of the fallback starts with; doctor and the
/// reclaim report tell it from the native path by this.
pub(in crate::windows) const FALLBACK_PREFIX: &str = "PowerShell fallback (";
impl std::fmt::Display for Acceptance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Listed => f.write_str("listed"),
            Self::SelfChecked(counts) => write!(f, "self-checked: {counts}"),
            Self::Fallback { shell, why } => write!(f, "{FALLBACK_PREFIX}{shell}): {why}"),
        }
    }
}

/// What the two operations go through.
#[derive(Clone)]
enum Backend {
    /// FirewallAPI.dll's flat functions, in this process.
    Native(Api),
    /// The firewall cmdlets of a PowerShell this host starts.
    Shell(Arc<ps::Shell>),
}
impl From<Api> for Backend {
    fn from(api: Api) -> Self {
        Self::Native(api)
    }
}

/// A backend for one operation, and when that operation must be over. Only
/// the fallback uses the time: each of its steps is given what is left of
/// it, and none starts afterwards.
struct Timed {
    backend: Backend,
    until: Instant,
}
impl From<Backend> for Timed {
    fn from(backend: Backend) -> Self {
        Self {
            backend,
            until: Instant::now() + ps::OPERATION,
        }
    }
}
impl From<Api> for Timed {
    fn from(api: Api) -> Self {
        Backend::from(api).into()
    }
}

/// `Some(true)`: a listed build. `Some(false)`: the self-check decides.
/// `None`: never (not Windows 10/11, or a 32-bit build whose layout is
/// unchecked).
fn check_build((major, minor, build): (u32, u32, u32)) -> Option<bool> {
    (cfg!(target_pointer_width = "64") && (major, minor) == (10, 0))
        .then(|| SUPPORTED_BUILDS.contains(&build))
}

/// Why FirewallAPI.dll could not be used.
#[derive(Debug)]
enum LoadError {
    /// The DLL has no such function: this build's API is another one.
    MissingExport(String),
    /// Anything that may pass.
    Other(WinError),
}

/// FirewallAPI.dll from System32, with its file version. Loading runs none
/// of the layout: it is safe before a verdict.
fn load_api() -> Result<(Api, String), LoadError> {
    let name: Vec<u16> = "FirewallAPI.dll\0".encode_utf16().collect();
    // SAFETY: a NUL-terminated name; System32-only search.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(LoadError::Other(WinError::new(
            i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)),
            "load FirewallAPI.dll",
        )));
    }
    let mut path = vec![0u16; 32768];
    // SAFETY: the buffer holds `path.len()` characters.
    let n = unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) } as usize;
    let loaded = String::from_utf16_lossy(&path[..n.min(path.len())]);
    let expected = super::super::driver_refs::windows_dir()
        .map_err(LoadError::Other)?
        .join("System32")
        .join("FirewallAPI.dll");
    if n == 0 || !loaded.eq_ignore_ascii_case(&expected.to_string_lossy()) {
        return Err(LoadError::Other(WinError::invalid(format!(
            "FirewallAPI.dll loaded from an unexpected path: {loaded}"
        ))));
    }
    let get = |symbol: &std::ffi::CStr| -> Result<*mut c_void, LoadError> {
        // SAFETY: a loaded module and a NUL-terminated export name.
        let p = unsafe { GetProcAddress(module, symbol.as_ptr().cast()) };
        if p.is_null() {
            Err(LoadError::MissingExport(
                symbol.to_string_lossy().into_owned(),
            ))
        } else {
            Ok(p)
        }
    };
    // SAFETY: each export has the prototype of its type (learn.microsoft.com
    // firewall API pages, and
    // FWFreeFirewallRulesByHandle as observed in the spike).
    let api = unsafe {
        Api {
            open: std::mem::transmute::<*mut c_void, Open>(get(c"FWOpenPolicyStore")?),
            close: std::mem::transmute::<*mut c_void, Close>(get(c"FWClosePolicyStore")?),
            enumerate: std::mem::transmute::<*mut c_void, Enumerate>(get(c"FWEnumFirewallRules")?),
            delete: std::mem::transmute::<*mut c_void, Delete>(get(c"FWDeleteFirewallRule")?),
            free: std::mem::transmute::<*mut c_void, Free>(get(c"FWFreeFirewallRulesByHandle")?),
        }
    };
    let version = check::file_version(&expected).map_err(LoadError::Other)?;
    Ok((api, version))
}

fn status(code: u32, what: &str) -> Result<(), WinError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WinError::new(i64::from(code), what))
    }
}

/// Why a rule list could not be read.
#[derive(Debug)]
enum ListError {
    /// FWEnumFirewallRules failed.
    Call(WinError),
    /// The list is not what its count says: evidence against the layout in
    /// the self-check, an incomplete list on a call.
    Structure(String),
    /// The fallback could not list the rules; the error names its cause.
    Fault(WinError),
}

/// The rules of the persistent store, by either way of reaching them.
trait Rules {
    /// Every rule as it reads. `recorded`: the rule the caller has on
    /// record (the fallback reads its application condition too).
    fn seen(&self, recorded: &[&str]) -> Result<Vec<Seen>, ListError>;
    /// Delete the rule with the id of `c`.
    fn delete(&self, c: &Credential) -> Result<(), WinError>;
}
impl Rules for Store {
    fn seen(&self, _: &[&str]) -> Result<Vec<Seen>, ListError> {
        Store::seen(self)
    }
    fn delete(&self, c: &Credential) -> Result<(), WinError> {
        // By the id on record, never by a string read through the layout.
        Store::delete(self, &c.id).map_err(call_failed)
    }
}
/// The cmdlets' view of the store. `stored`: the registry, which says which
/// rules belong to a package or a user.
struct Cmdlets<'a> {
    shell: &'a ps::Shell,
    stored: &'a dyn Stored,
    /// What the operation this view is for may still ask of the shell.
    budget: ps::Budget,
}
impl Rules for Cmdlets<'_> {
    fn seen(&self, recorded: &[&str]) -> Result<Vec<Seen>, ListError> {
        ps::seen(self.shell, recorded, self.stored, self.budget)
    }
    fn delete(&self, c: &Credential) -> Result<(), WinError> {
        ps::delete(self.shell, c, self.budget)
    }
}

/// The store through `timed`; `write`: for a deletion.
fn open<'a>(
    timed: &'a Timed,
    write: bool,
    stored: &'a dyn Stored,
) -> Result<Box<dyn Rules + 'a>, WinError> {
    Ok(match &timed.backend {
        Backend::Native(api) => Box::new(Store::open(*api, write).map_err(call_failed)?),
        Backend::Shell(shell) => Box::new(Cmdlets {
            shell,
            stored,
            budget: ps::Budget::until(timed.until),
        }),
    })
}

/// An open local policy store, closed on drop.
struct Store {
    api: Api,
    handle: *mut c_void,
}
impl Store {
    /// `write`: READ_WRITE (deletion); otherwise READ (listing, self-check).
    /// The error is the call's name and status.
    fn open(api: Api, write: bool) -> Result<Self, WinError> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: local store (no machine name), out pointer valid.
        status(
            unsafe {
                (api.open)(
                    BINARY_VERSION,
                    std::ptr::null(),
                    FW_STORE_TYPE_LOCAL,
                    if write {
                        FW_POLICY_ACCESS_RIGHT_READ_WRITE
                    } else {
                        FW_POLICY_ACCESS_RIGHT_READ
                    },
                    0,
                    &mut handle,
                )
            },
            "FWOpenPolicyStore",
        )?;
        if handle.is_null() {
            return Err(WinError::invalid("FWOpenPolicyStore (no store)"));
        }
        Ok(Self { api, handle })
    }

    /// Every rule of the store as it reads, copied out; the list is freed
    /// exactly once before this returns, whatever happens while reading it.
    fn seen(&self) -> Result<Vec<Seen>, ListError> {
        let mut count = 0u32;
        let mut head: *mut Rule = std::ptr::null_mut();
        // SAFETY: an open store and valid out pointers; no resolve flag.
        let rc = unsafe {
            (self.api.enumerate)(
                self.handle,
                FW_RULE_STATUS_CLASS_ALL,
                FW_PROFILE_TYPE_ALL,
                FW_ENUM_RULES_FLAG_NONE,
                &mut count,
                &mut head,
            )
        };
        let list = RuleList { store: self, head };
        status(rc, "FWEnumFirewallRules").map_err(ListError::Call)?;
        list.read(count)
    }

    fn delete(&self, id: &str) -> Result<(), WinError> {
        let id: Vec<u16> = id.encode_utf16().chain([0]).collect();
        // SAFETY: an open store and a NUL-terminated id.
        status(
            unsafe { (self.api.delete)(self.handle, id.as_ptr()) },
            "FWDeleteFirewallRule",
        )
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: opened by FWOpenPolicyStore, closed once.
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}

/// A rule list from FWEnumFirewallRules, freed by its store on drop.
struct RuleList<'a> {
    store: &'a Store,
    head: *mut Rule,
}
impl RuleList<'_> {
    /// The rules, walking at most `count` links; the list must end exactly
    /// there.
    fn read(&self, count: u32) -> Result<Vec<Seen>, ListError> {
        let wrong = |what: String| Err(ListError::Structure(what));
        if count > MAX_RULES {
            return wrong(format!("the store reports {count} rules"));
        }
        let mut out = Vec::with_capacity(count as usize);
        let mut at = self.head;
        for _ in 0..count {
            if at.is_null() {
                return wrong("the rule list is shorter than its count".into());
            }
            // SAFETY: a non-null link of the list the store returned, valid
            // until the list is freed.
            let rule = unsafe { &*at };
            out.push(read_rule(rule));
            at = rule.next;
        }
        if !at.is_null() {
            return wrong("the rule list is longer than its count".into());
        }
        Ok(out)
    }
}
impl Drop for RuleList<'_> {
    fn drop(&mut self) {
        if !self.head.is_null() {
            // SAFETY: the head of a list this store returned, freed once.
            unsafe {
                (self.store.api.free)(self.store.handle, self.head);
            }
        }
    }
}

/// The text at `p`, at most [`MAX_TEXT`] units.
///
/// SAFETY: `p` is null or points at a NUL-terminated string that stays
/// valid for the call.
unsafe fn text(p: *const u16) -> Field {
    if p.is_null() {
        return Field::Null;
    }
    let mut len = 0;
    // SAFETY: per the contract, every unit up to the terminator is readable.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
        if len > MAX_TEXT {
            return Field::Bad;
        }
    }
    // SAFETY: `len` units were just read.
    let units = unsafe { std::slice::from_raw_parts(p, len) };
    String::from_utf16(units).map_or(Field::Bad, Field::Text)
}

fn read_rule(rule: &Rule) -> Seen {
    // SAFETY: the string fields of a rule in a live list.
    unsafe {
        Seen {
            status: rule.status,
            id: text(rule.rule_id),
            name: text(rule.name),
            group: text(rule.embedded_context),
            application: text(rule.local_application),
            direction: rule.direction,
            scoped: !rule.package_id.is_null() || !rule.local_user_owner.is_null(),
        }
    }
}

/// A rule whose status is usable and whose fields all read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleRow {
    id: String,
    name: Option<String>,
    group: Option<String>,
    application: Option<String>,
    direction: i32,
}
impl RuleRow {
    fn of(rule: &Seen) -> Option<Self> {
        let own = |field: &Field| field.text().map(str::to_owned);
        (rule.usable() && rule.readable()).then(|| Self {
            id: own(&rule.id).unwrap_or_default(),
            name: own(&rule.name),
            group: own(&rule.group),
            application: own(&rule.application),
            direction: rule.direction,
        })
    }
    fn direction(&self) -> &'static str {
        if self.direction == FW_DIR_IN {
            "Inbound"
        } else {
            "Outbound"
        }
    }
    /// The application condition as Get-NetFirewallApplicationFilter shows
    /// it: the stored path, or "Any".
    fn program(&self) -> &str {
        self.application.as_deref().unwrap_or("Any")
    }
}

// ---- The registry copy of the store ----

/// What the `FirewallRules` key holds under a rule id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredValue {
    Absent,
    /// A string value: the rule in the grammar of [MS-GPFAS] 2.2.2.
    Text(String),
    /// A value of another type, or text that is not UTF-16.
    Other,
}

/// The persistent rules as the registry holds them (or a test's fake).
trait Stored {
    fn get(&self, id: &str) -> Result<StoredValue, WinError>;
    fn all(&self) -> Result<Vec<(String, StoredValue)>, WinError>;
}

/// `HKLM\...\FirewallPolicy\FirewallRules`; no key is an empty store.
struct Hklm(Option<Key>);
impl Hklm {
    fn open() -> Result<Self, WinError> {
        Key::open(HKEY_LOCAL_MACHINE, RULES_KEY, KEY_READ).map(Self)
    }
}
impl Stored for Hklm {
    fn get(&self, id: &str) -> Result<StoredValue, WinError> {
        let Some(value) = self.0.as_ref().map(|k| k.read(id)).transpose()?.flatten() else {
            return Ok(StoredValue::Absent);
        };
        if value.ty != REG_SZ {
            return Ok(StoredValue::Other);
        }
        let Ok(mut units) = utf16(&value) else {
            return Ok(StoredValue::Other);
        };
        if units.last() == Some(&0) {
            units.pop();
        }
        Ok(String::from_utf16(&units).map_or(StoredValue::Other, StoredValue::Text))
    }
    fn all(&self) -> Result<Vec<(String, StoredValue)>, WinError> {
        let Some(key) = &self.0 else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for name in key.value_names()? {
            // A value deleted since its name was read is not one.
            match self.get(&name)? {
                StoredValue::Absent => {}
                value => out.push((name, value)),
            }
        }
        Ok(out)
    }
}

// ---- Whose rule (doc#27 section 3.3) ----

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Whether an enumerated rule could be one of ours: its id is a recorded
/// id, its name starts with `EasyTier `, or its group is EasyTier. A rule
/// scoped to a package or a user (one anybody can create by installing a
/// package named `EasyTier x`) only by a recorded id (opus, msg#2348).
fn could_be_ours(rule: &Seen, recorded: &[&str]) -> bool {
    let by_id = rule
        .id
        .text()
        .is_some_and(|id| recorded.iter().any(|r| same(id, r)));
    let by_name = rule
        .name
        .text()
        .and_then(|n| n.get(..9))
        .is_some_and(|p| same(p, "EasyTier "));
    let by_group = rule.group.text().is_some_and(|g| same(g, "EasyTier"));
    by_id || (!rule.scoped && (by_name || by_group))
}

/// The same question of a registry value, without parsing it: its name is
/// a recorded id, or its text mentions EasyTier and no package or user.
fn stored_could_be_ours(name: &str, value: &StoredValue, recorded: &[&str]) -> bool {
    if recorded.iter().any(|r| same(name, r)) {
        return true;
    }
    let StoredValue::Text(text) = value else {
        return false;
    };
    let text = text.to_lowercase();
    text.contains("easytier") && !text.contains("|apppkgid=") && !text.contains("|luown=")
}

/// The rules of the store that can be relied on, and every id that was
/// read (lower case), whatever the rule's state.
#[derive(Debug)]
struct Survey {
    rows: Vec<RuleRow>,
    ids: HashSet<String>,
}
impl Survey {
    fn lists(&self, id: &str) -> bool {
        self.ids.contains(&id.to_lowercase())
    }
}

/// Read the store for one operation. Fails with
/// - [`reason::RULE_DAMAGED`] when a rule that could be ours has a status
///   that is not usable or fields that do not read: it is neither listed
///   nor skipped, so no sweep passes over it (opus M2);
/// - [`reason::LIST_INCOMPLETE`] when the list disagrees with its count, or
///   holds a rule without a readable id while the registry holds a rule
///   that could be ours and is not in the list by id.
///
/// A foreign rule that cannot be read is logged and left out.
fn survey(store: &dyn Rules, stored: &dyn Stored, recorded: &[&str]) -> Result<Survey, WinError> {
    let seen = store.seen(recorded).map_err(|e| match e {
        ListError::Call(e) => call_failed(e),
        ListError::Structure(what) => fault(reason::LIST_INCOMPLETE, None, what),
        ListError::Fault(e) => e,
    })?;
    let mut rows = Vec::new();
    let mut ids = HashSet::new();
    let mut damaged: Vec<(&str, u32)> = Vec::new();
    let mut unidentified = 0usize;
    for rule in &seen {
        let id = rule.id.text().filter(|id| !id.is_empty());
        match id {
            Some(id) => {
                ids.insert(id.to_lowercase());
            }
            None => unidentified += 1,
        }
        if let Some(row) = RuleRow::of(rule) {
            rows.push(row);
            continue;
        }
        // A rule whose own fields do not say whose it is: the registry
        // value of its id does. Never for a package's or a user's rule.
        let ours = could_be_ours(rule, recorded)
            || match id {
                Some(id) if !rule.scoped => stored_could_be_ours(id, &stored.get(id)?, recorded),
                _ => false,
            };
        if ours {
            let label = rule.name.text().or(id).unwrap_or("(no id)");
            damaged.push((label, rule.status));
        } else {
            tracing::warn!(stage = "firewall.rule_skipped", id = ?rule.id.text(), status = rule.status, "a foreign firewall rule could not be read at 2.27; skipped");
        }
    }
    if let Some((first, _)) = damaged.first() {
        let all: Vec<String> = damaged
            .iter()
            .map(|(label, status)| format!("{label} (status {status:#x})"))
            .collect();
        return Err(fault(
            reason::RULE_DAMAGED,
            Some(first),
            format_args!(
                "Windows Firewall reports a rule that could be EasyTier's in a state that cannot be read: {}",
                all.join(", ")
            ),
        ));
    }
    if unidentified > 0 {
        for (name, value) in stored.all()? {
            if stored_could_be_ours(&name, &value, recorded) && !ids.contains(&name.to_lowercase())
            {
                return Err(fault(
                    reason::LIST_INCOMPLETE,
                    Some(&name),
                    format_args!(
                        "{unidentified} rule(s) of the list have no readable id, and this rule of the registry is not in the list"
                    ),
                ));
            }
        }
    }
    Ok(Survey { rows, ids })
}

/// A recorded rule the list does not hold is absent only when the registry
/// does not hold it either (sol, msg#2341): otherwise the list is short.
fn absence_proven(survey: &Survey, stored: &dyn Stored, id: &str) -> Result<(), WinError> {
    if !survey.lists(id) && stored.get(id)? != StoredValue::Absent {
        return Err(fault(
            reason::LIST_INCOMPLETE,
            Some(id),
            "the registry holds this rule and the rule list does not",
        ));
    }
    Ok(())
}

// ---- The module-owned thread ----

type Job = Box<dyn FnOnce() + Send>;
/// One thread runs every firewall call, one at a time. A job carries the
/// epoch it was queued in; [`Worker::settle`] starts a new epoch, so a job
/// queued before it never runs after it returns.
struct Worker {
    queue: Mutex<Option<mpsc::Sender<(u64, Job)>>>,
    busy: Mutex<Busy>,
    idle: Condvar,
}
#[derive(Default)]
struct Busy {
    in_flight: bool,
    closed: bool,
    epoch: u64,
}
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
impl Worker {
    fn start() -> &'static Worker {
        let (tx, rx) = mpsc::channel::<(u64, Job)>();
        let w: &'static Worker = Box::leak(Box::new(Worker {
            queue: Mutex::new(Some(tx)),
            busy: Mutex::new(Busy::default()),
            idle: Condvar::new(),
        }));
        let spawned = std::thread::Builder::new()
            .name("etd-firewall".into())
            .spawn(move || w.serve(rx));
        if spawned.is_err() {
            lock(&w.queue).take();
        }
        w
    }
    fn serve(&self, rx: mpsc::Receiver<(u64, Job)>) {
        for (epoch, job) in rx {
            {
                let mut busy = lock(&self.busy);
                if busy.closed || epoch != busy.epoch {
                    continue; // dropping the job tells its caller it never ran
                }
                busy.in_flight = true;
            }
            job();
            lock(&self.busy).in_flight = false;
            self.idle.notify_all();
        }
    }
    /// Run `work` on the thread, waiting at most `bound` for its result.
    fn run<R: Send + 'static>(
        &self,
        bound: Duration,
        work: impl FnOnce() -> Result<R, WinError> + Send + 'static,
    ) -> Result<R, WinError> {
        let (tx, rx) = mpsc::sync_channel(1);
        let epoch = lock(&self.busy).epoch;
        {
            let queue = lock(&self.queue);
            let Some(queue) = queue.as_ref() else {
                return Err(WinError::invalid("the firewall thread is shut down"));
            };
            queue
                .send((
                    epoch,
                    Box::new(move || {
                        let _ = tx.send(work());
                    }),
                ))
                .map_err(|_| WinError::invalid("the firewall thread is gone"))?;
        }
        match rx.recv_timeout(bound) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(fault(
                reason::TIMEOUT,
                None,
                format_args!(
                    "a firewall call exceeded {}s; its outcome is indeterminate",
                    bound.as_secs()
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(WinError::invalid(
                "the firewall call was not run (the host lock was being released)",
            )),
        }
    }
    /// No queued call runs after this returns, and the call in flight, if
    /// any, has finished: wait up to `wait` for it. `close`: admit nothing
    /// afterwards either. `Err`: a call is still in flight; admission is
    /// then closed for good and the caller must keep its lock until the
    /// process ends.
    fn settle(&self, wait: Duration, close: bool) -> Result<(), WinError> {
        if close {
            lock(&self.queue).take();
        }
        let started = Instant::now();
        let deadline = started + wait;
        // A call in flight through the fallback gets this long, then its
        // PowerShell is ended, which ends the call.
        let mut drain = Some(started + ps::DRAIN.min(wait));
        let mut busy = lock(&self.busy);
        busy.epoch += 1;
        busy.closed |= close;
        while busy.in_flight {
            let mut left = deadline.saturating_duration_since(Instant::now());
            if let Some(at) = drain {
                let until = at.saturating_duration_since(Instant::now());
                if until.is_zero() {
                    drain = None;
                    drop(busy);
                    let stopped = ps::stop();
                    busy = lock(&self.busy);
                    if let Err(e) = stopped {
                        // A PowerShell that may still run may still change
                        // a rule: as a call in flight.
                        busy.closed = true;
                        drop(busy);
                        lock(&self.queue).take();
                        return Err(e);
                    }
                    continue;
                }
                left = left.min(until);
            }
            if left.is_zero() {
                busy.closed = true;
                drop(busy);
                lock(&self.queue).take();
                return Err(WinError::invalid(
                    "a firewall call is still in flight; the lock is kept until the process ends",
                ));
            }
            busy = self
                .idle
                .wait_timeout(busy, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Ok(())
    }
}
static WORKER: std::sync::OnceLock<&'static Worker> = std::sync::OnceLock::new();
fn worker() -> &'static Worker {
    WORKER.get_or_init(Worker::start)
}

// ---- Whether this build is accepted ----

/// What deciding needs from the system (or a test's fakes).
trait Platform {
    fn build(&self) -> Result<(u32, u32, u32), WinError>;
    /// CI only: treat a listed build as unlisted.
    fn unlisted(&self) -> bool;
    fn load(&self) -> Result<(Api, String), LoadError>;
    /// Run the self-check child once.
    fn check(&self) -> check::Outcome;
    /// The PowerShell to fall back to, or why there is none. `crashed`: the
    /// child crashed instead of returning a verdict.
    fn fallback(&self, crashed: bool) -> Result<ps::Shell, String>;
}
struct System;
impl Platform for System {
    fn build(&self) -> Result<(u32, u32, u32), WinError> {
        build()
    }
    fn unlisted(&self) -> bool {
        check::ci("unlisted")
    }
    fn load(&self) -> Result<(Api, String), LoadError> {
        load_api()
    }
    fn check(&self) -> check::Outcome {
        check::run()
    }
    fn fallback(&self, crashed: bool) -> Result<ps::Shell, String> {
        let form = crate::windows::token::host_token()
            .map_err(|e| format!("the form of this host could not be read: {}", e.message))?;
        ps::choose(form, crashed)
    }
}

/// The answer, and whether it holds for the life of the process. Only a
/// verdict is remembered: accepted, or the layout does not read this build.
/// A failure that may pass is answered and asked again next time.
struct Decision {
    result: Result<(Backend, Acceptance), WinError>,
    lasting: bool,
}

fn decide(platform: &impl Platform) -> Decision {
    let lasting = |result| Decision {
        result,
        lasting: true,
    };
    let passing = |error| Decision {
        result: Err(error),
        lasting: false,
    };
    let interrupted = |why: String| passing(fault(reason::CHECK_INTERRUPTED, None, why));
    // The native path is given up for good (doc#27 section 4.1): through
    // PowerShell if there is one this host may use, otherwise not at all.
    let not_accepted = |why: String, crashed: bool| match platform.fallback(crashed) {
        Ok(shell) => lasting(Ok((
            Backend::Shell(Arc::new(shell.clone())),
            Acceptance::Fallback { shell, why },
        ))),
        Err(none) => lasting(Err(fault(
            reason::UNAVAILABLE,
            None,
            format_args!("{why}; PowerShell is not used instead: {none}"),
        ))),
    };
    let version = match platform.build() {
        Ok(version) => version,
        Err(e) => return interrupted(format!("{} failed (status {})", e.message, e.code)),
    };
    let (major, minor, build) = version;
    BUILD.store(build, Ordering::Relaxed);
    let Some(listed) = check_build(version) else {
        return lasting(Err(fault(
            reason::UNAVAILABLE,
            None,
            format_args!("Windows {major}.{minor}.{build} is not a 64-bit Windows 10 or 11"),
        )));
    };
    let (api, dll) = match platform.load() {
        Ok(loaded) => loaded,
        Err(LoadError::MissingExport(name)) => {
            return lasting(Err(fault(
                reason::UNAVAILABLE,
                None,
                format_args!("FirewallAPI.dll lacks {name}"),
            )));
        }
        Err(LoadError::Other(e)) => {
            return interrupted(format!("{} (status {})", e.message, e.code));
        }
    };
    if listed && !platform.unlisted() {
        return lasting(Ok((api.into(), Acceptance::Listed)));
    }
    let report = match platform.check() {
        check::Outcome::Reported(report) => report,
        check::Outcome::Crashed(status) => {
            return not_accepted(
                format!("the read-only check of the firewall rules crashed (status {status:#x})"),
                true,
            );
        }
        check::Outcome::Interrupted(why) => return interrupted(why),
    };
    // A verdict is about the DLL the child read through. This process has
    // its own copy loaded: if Windows replaced the file in between, the
    // verdict is about another DLL and is discarded (sol, msg#2347).
    if matches!(report.kind, check::Kind::Accepted | check::Kind::Unreadable) && report.dll != dll {
        return interrupted(format!(
            "FirewallAPI.dll changed during the check ({dll} loaded, {} checked)",
            report.dll
        ));
    }
    match report.kind {
        check::Kind::Accepted => lasting(Ok((api.into(), Acceptance::SelfChecked(report.counts)))),
        check::Kind::Unreadable => not_accepted(
            format!(
                "the firewall rules of this Windows build cannot be read reliably: {} ({}; FirewallAPI.dll {dll})",
                report.reason, report.counts
            ),
            false,
        ),
        check::Kind::ServiceStopped => passing(fault(reason::SERVICE_STOPPED, None, report.reason)),
        check::Kind::CouldNotCheck => interrupted(report.reason),
    }
}

/// The lasting decision of this process, once there is one.
static DECIDED: Mutex<Option<Result<(Backend, Acceptance), WinError>>> = Mutex::new(None);

/// The last answer that was not lasting, and when it was reached.
static PASSING: Mutex<Option<(Instant, WinError)>> = Mutex::new(None);

/// Whether a failure reached at `reached` also answers a call made at
/// `asked`: only a call that was already waiting then. Calls queue behind
/// one another on the firewall thread; without this each of them would run
/// the self-check again, one limit after the other, and the later ones
/// would time out instead of hearing why. A call made after the answer is
/// a new question.
fn answers(reached: Instant, asked: Instant) -> bool {
    asked <= reached
}

/// FirewallAPI and how the build was accepted, for a call made at `asked`.
/// Runs on the firewall thread; on an unlisted build the first call (host
/// start) runs the self-check.
fn loaded(asked: Instant) -> Result<(Backend, Acceptance), WinError> {
    if let Some(decided) = lock(&DECIDED).clone() {
        return decided;
    }
    if let Some((reached, error)) = lock(&PASSING).clone()
        && answers(reached, asked)
    {
        return Err(error);
    }
    let decision = decide(&System);
    match &decision.result {
        Ok((_, acceptance)) => tracing::info!(
            stage = "firewall.accepted",
            build = BUILD.load(Ordering::Relaxed),
            accepted_by = %acceptance,
            "firewall cleanup accepted for this Windows build"
        ),
        Err(e) => tracing::warn!(
            stage = "firewall.unsupported",
            error = %e,
            lasting = decision.lasting,
            "firewall cleanup is not available"
        ),
    }
    if decision.lasting {
        *lock(&DECIDED) = Some(decision.result.clone());
    } else if let Err(error) = &decision.result {
        *lock(&PASSING) = Some((Instant::now(), error.clone()));
    }
    decision.result
}

/// Run `work` on the firewall thread, waiting at most [`CALL_BOUND`], and
/// the self-check's limit more while the build is not decided yet.
///
/// Through the fallback the whole operation has [`ps::OPERATION`] from the
/// moment it was asked for (from the decision, if this call decides the
/// build), whatever it consists of and however long it was queued: no step
/// of it starts after that, and one that reaches it is ended. The caller waits [`ps::SETTLE`] longer, so it hears the
/// operation's own answer and never gives up on one that goes on.
fn call<R: Send + 'static>(
    work: impl FnOnce(Timed) -> Result<R, WinError> + Send + 'static,
) -> Result<R, WinError> {
    let through_shell = ps::OPERATION + ps::SETTLE;
    let bound = match &*lock(&DECIDED) {
        Some(Ok((Backend::Shell(_), _))) => through_shell,
        Some(_) => CALL_BOUND,
        None => check::LIMIT + CALL_BOUND.max(through_shell),
    };
    let asked = Instant::now();
    let latest = asked + bound - ps::SETTLE;
    worker().run(bound, move || {
        loaded(asked).and_then(|(backend, _)| {
            // A host's first call decides the build first; the operation's
            // time then runs from the decision.
            let until = latest.min(Instant::now() + ps::OPERATION);
            work(Timed { backend, until })
        })
    })
}

/// Host shutdown: admit no further call, drop queued ones, and wait up to
/// [`SHUTDOWN_WAIT`] for the call in flight. `Err`: one is still in flight;
/// the host then keeps its lock until the process ends.
pub(crate) fn shutdown() -> Result<(), WinError> {
    let settled = worker().settle(SHUTDOWN_WAIT, true);
    // The idle PowerShell of the fallback, if there is one. One that cannot
    // be confirmed gone counts as a call in flight.
    settled.and(ps::stop())
}

/// Before a host lock is released (rule 4, doc#17): drop queued calls and
/// wait up to [`SHUTDOWN_WAIT`] for the call in flight, so no firewall
/// mutation started under the lock outlives it. Admission stays open on
/// success. `Err`: still in flight, or a PowerShell of the fallback could
/// not be confirmed ended; the lock must be kept until the process ends.
/// Starts nothing in a process that never used the firewall.
pub(crate) fn quiesce() -> Result<(), WinError> {
    let settled = WORKER
        .get()
        .map_or(Ok(()), |w| w.settle(SHUTDOWN_WAIT, false));
    settled.and(ps::stop())
}

// ---- Operations ----

/// Upstream program rules: `EasyTier <absolute path> (Inbound|Outbound)`.
fn program_rule_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("EasyTier ") else {
        return false;
    };
    let Some(path) = rest
        .strip_suffix(" (Inbound)")
        .or_else(|| rest.strip_suffix(" (Outbound)"))
    else {
        return false;
    };
    let b = path.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = b.len() > 2 && b.starts_with(br"\\");
    drive || unc
}

/// One row per persistent rule (optionally only those named `name`):
/// `{name, group, id, program, direction, description}`, the description
/// being the rule's raw registry string. `recorded`: the id of the rule the
/// caller has on record, so that not finding it is checked against the
/// registry.
pub(super) fn rows(name: Option<String>, recorded: Option<String>) -> Result<Vec<Value>, WinError> {
    call(move |backend| {
        rows_with(
            backend,
            name.as_deref(),
            recorded.as_deref(),
            &Hklm::open()?,
        )
    })
}

fn rows_with(
    backend: impl Into<Timed>,
    name: Option<&str>,
    recorded: Option<&str>,
    stored: &dyn Stored,
) -> Result<Vec<Value>, WinError> {
    let backend = backend.into();
    let store = open(&backend, false, stored)?;
    let recorded: Vec<&str> = recorded.into_iter().collect();
    let survey = survey(&*store, stored, &recorded)?;
    drop(store);
    for id in &recorded {
        absence_proven(&survey, stored, id)?;
    }
    let mut out = Vec::new();
    for rule in &survey.rows {
        let display = rule.name.clone().unwrap_or_default();
        if name.is_some_and(|n| !same(n, &display)) {
            continue;
        }
        let program = program_rule_name(&display).then(|| rule.program().to_owned());
        let description = match stored.get(&rule.id)? {
            StoredValue::Text(text) => text,
            _ => json!({
                "DisplayName": display,
                "Group": rule.group,
                "Direction": rule.direction(),
            })
            .to_string(),
        };
        out.push(json!({
            "name": display,
            "group": rule.group,
            "id": rule.id,
            "program": program,
            "direction": rule.direction(),
            "description": description,
        }));
    }
    Ok(out)
}

/// What a deletion must find before it deletes.
#[derive(Debug, Clone)]
pub(super) struct Credential {
    pub id: String,
    pub name: String,
    pub group: Option<String>,
    /// Program rules: the application path and direction.
    pub program: Option<(String, String)>,
}

/// Delete the one rule with `c.id` after checking `c` on it, then verify it
/// is gone from a fresh enumeration and from the registry.
pub(super) fn delete(c: Credential) -> Result<&'static str, WinError> {
    call(move |backend| delete_with(backend, &c, &Hklm::open()?))
}

fn delete_with(
    backend: impl Into<Timed>,
    c: &Credential,
    stored: &dyn Stored,
) -> Result<&'static str, WinError> {
    let backend = backend.into();
    let store = open(&backend, true, stored)?;
    let before = survey(&*store, stored, &[&c.id])?;
    let matching: Vec<&RuleRow> = before
        .rows
        .iter()
        .filter(|r| {
            same(&r.id, &c.id)
                && same(r.name.as_deref().unwrap_or(""), &c.name)
                && c.group
                    .as_deref()
                    .filter(|g| !g.is_empty())
                    .is_none_or(|g| same(r.group.as_deref().unwrap_or(""), g))
        })
        .collect();
    let [rule] = matching.as_slice() else {
        absence_proven(&before, stored, &c.id)?;
        return Err(fault(
            reason::RULE_CHANGED,
            Some(&c.name),
            "the rule is not the one that was recorded (id, name or group differ); not deleted",
        ));
    };
    if let Some((program, direction)) = &c.program {
        let actual = rule.program().replace(r"\\?\", "");
        if !same(&actual, program) || !same(rule.direction(), direction) {
            return Err(fault(
                reason::RULE_CHANGED,
                Some(&c.name),
                "the rule's program or direction is not the one that was recorded; not deleted",
            ));
        }
    }
    // By the id on record, never by a string read through the layout.
    store.delete(c)?;
    let after = survey(&*store, stored, &[&c.id])?;
    if after.lists(&c.id) || stored.get(&c.id)? != StoredValue::Absent {
        return Err(fault(
            reason::STILL_PRESENT,
            Some(&c.name),
            "the rule is still present after its deletion",
        ));
    }
    Ok("removed")
}

/// Queue [`loaded`] on the firewall thread without waiting for it.
pub(super) fn warm() {
    let w = worker();
    let epoch = lock(&w.busy).epoch;
    let asked = Instant::now();
    if let Some(queue) = lock(&w.queue).as_ref() {
        let _ = queue.send((
            epoch,
            Box::new(move || {
                let _ = loaded(asked);
            }),
        ));
    }
}

/// Whether firewall cleanup is available here and how the build was
/// accepted, for doctor and the launch gate: decides on the firewall thread
/// if no call has yet.
pub(super) fn supported() -> Result<Acceptance, WinError> {
    // Decided for good: answer without queueing behind a call.
    if let Some(decided) = lock(&DECIDED).clone() {
        return decided.map(|(_, acceptance)| acceptance);
    }
    let asked = Instant::now();
    call(move |_| loaded(asked).map(|(_, acceptance)| acceptance))
}

/// The fallback this process has decided on, described, if it has: for the
/// reclaim report. Decides nothing.
pub(in crate::windows) fn fallback_active() -> Option<String> {
    match &*lock(&DECIDED) {
        Some(Ok((_, acceptance @ Acceptance::Fallback { .. }))) => Some(acceptance.to_string()),
        _ => None,
    }
}

/// Disposable CI runners only: a request answered through the fallback,
/// whatever this build is. `shell` names the shell (`pwsh`, `powershell`),
/// `options` how it is started when not as the product starts it.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_fallback(request: &Value) -> Result<Vec<Value>, WinError> {
    let text = |key: &str| {
        request[key]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    };
    let need = |key: &str| text(key).ok_or_else(|| WinError::invalid(format!("missing {key}")));
    let op = need("op")?;
    match op.as_str() {
        "vet" => {
            return ps::ci_vet(std::path::Path::new(&need("path")?))
                .map(|()| Vec::new())
                .map_err(WinError::invalid);
        }
        "pid" => return Ok(vec![json!(ps::last_pid())]),
        "token" => {
            use crate::windows::token;
            let identity = token::process_identity()?;
            return Ok(vec![json!({
                "form": format!("{:?}", token::host_token()?),
                "elevation_type": token::elevation_type()?,
                "integrity": identity.integrity,
                "administrators_enabled": identity.admins_enabled,
                "local_system": identity.local_system,
            })]);
        }
        "fallback" => return Ok(vec![json!(fallback_active())]),
        "quiesce" => return quiesce().map(|()| Vec::new()),
        // The shells ended, without the wait for the call in flight; how
        // long that took, in milliseconds.
        "stop" => {
            let started = Instant::now();
            return ps::stop().map(|()| vec![json!(started.elapsed().as_millis() as u64)]);
        }
        "slow_start" => {
            ps::ci_slow_start(Duration::from_millis(
                request["ms"].as_u64().unwrap_or_default(),
            ));
            return Ok(Vec::new());
        }
        "choose" => {
            let form = crate::windows::token::host_token()?;
            return ps::choose(form, request["crashed"] == true)
                .map(|shell| vec![json!(shell.to_string())])
                .map_err(WinError::invalid);
        }
        _ => {}
    }
    let kind =
        ps::Kind::named(&need("shell")?).ok_or_else(|| WinError::invalid("no such shell"))?;
    if op == "session_form" {
        return Ok(vec![json!(ps::ci_session_form(kind))]);
    }
    let shell = Arc::new(ps::ci_shell(kind, &request["options"]).map_err(WinError::invalid)?);
    enum Work {
        Rows(Option<String>, Option<String>),
        Delete(Credential),
        Other(Value),
    }
    let work = match op.as_str() {
        "firewall" => Work::Rows(text("name"), text("recorded")),
        "delete_firewall" => {
            let program = match text("program") {
                Some(program) => Some((program, need("direction")?)),
                None => None,
            };
            Work::Delete(Credential {
                id: need("id")?,
                name: need("name")?,
                group: request["group"].as_str().map(str::to_owned),
                program,
            })
        }
        _ => Work::Other(request.clone()),
    };
    let until = Instant::now() + ps::OPERATION;
    worker().run(ps::OPERATION + ps::SETTLE, move || {
        let backend = Timed {
            backend: Backend::Shell(shell.clone()),
            until,
        };
        match work {
            Work::Rows(name, recorded) => rows_with(
                backend,
                name.as_deref(),
                recorded.as_deref(),
                &Hklm::open()?,
            ),
            Work::Delete(credential) => {
                delete_with(backend, &credential, &Hklm::open()?).map(|done| vec![json!(done)])
            }
            Work::Other(request) => ps::ci_request(&shell, &request, ps::Budget::until(until)),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// One rule of the fake store.
    #[derive(Clone)]
    struct Fake {
        id: Option<String>,
        name: Option<String>,
        group: Option<String>,
        status: u32,
        direction: i32,
        package: bool,
        /// The name is not UTF-16.
        bad_name: bool,
    }
    fn rule(id: &str, name: &str, status: u32) -> Fake {
        Fake {
            id: Some(id.into()),
            name: Some(name.into()),
            group: None,
            status,
            direction: 1,
            package: false,
            bad_name: false,
        }
    }

    thread_local! {
        static FREED: Cell<u32> = const { Cell::new(0) };
        static CLOSED: Cell<u32> = const { Cell::new(0) };
        static DELETED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static RULES: RefCell<Vec<Fake>> = const { RefCell::new(Vec::new()) };
        /// What the fake enumeration reports as the count, relative to the
        /// list it builds.
        static SKEW: Cell<i64> = const { Cell::new(0) };
        static HEADS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static ACCESS: RefCell<Vec<i32>> = const { RefCell::new(Vec::new()) };
        /// The status the fake open returns.
        static OPEN: Cell<u32> = const { Cell::new(0) };
        /// Whether the fake deletion removes the rule.
        static DELETES: Cell<bool> = const { Cell::new(true) };
    }

    fn wide(s: &str) -> *const u16 {
        Box::leak(
            s.encode_utf16()
                .chain([0])
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
        .as_ptr()
    }
    fn blank() -> Rule {
        // SAFETY: an all-zero Rule is valid (null pointers, zero numbers).
        unsafe { std::mem::zeroed() }
    }
    unsafe extern "system" fn open(
        version: u16,
        machine: *const u16,
        store: i32,
        access: i32,
        _: u32,
        out: *mut *mut c_void,
    ) -> u32 {
        assert_eq!(version, BINARY_VERSION);
        assert!(machine.is_null());
        assert_eq!(store, 2);
        ACCESS.with_borrow_mut(|a| a.push(access));
        if OPEN.get() != 0 {
            return OPEN.get();
        }
        // SAFETY: the caller's out pointer.
        unsafe { *out = std::ptr::dangling_mut::<c_void>() };
        0
    }
    unsafe extern "system" fn close(_: *mut c_void) -> u32 {
        CLOSED.set(CLOSED.get() + 1);
        0
    }
    unsafe extern "system" fn enumerate(
        _: *mut c_void,
        status: u32,
        profiles: u32,
        flags: u16,
        count: *mut u32,
        head: *mut *mut Rule,
    ) -> u32 {
        assert_eq!((status, profiles, flags), (0xFFFF_0000, 0x7FFF_FFFF, 0));
        let rules = RULES.with_borrow(Clone::clone);
        let mut next: *mut Rule = std::ptr::null_mut();
        for fake in rules.iter().rev() {
            let mut r = blank();
            r.next = next;
            if let Some(id) = &fake.id {
                r.rule_id = wide(id);
            }
            if fake.bad_name {
                // An unpaired surrogate.
                r.name = Box::leak(Box::new([0xD800u16, 0])).as_ptr();
            } else if let Some(name) = &fake.name {
                r.name = wide(name);
            }
            if let Some(group) = &fake.group {
                r.embedded_context = wide(group);
            }
            if fake.package {
                r.package_id = wide("S-1-15-2-1");
            }
            r.direction = fake.direction;
            r.status = fake.status;
            r.local_application = wide(r"C:\x\core.exe");
            next = Box::into_raw(Box::new(r));
        }
        // SAFETY: the caller's out pointers.
        unsafe {
            *count = (rules.len() as i64 + SKEW.get()) as u32;
            *head = next;
        }
        HEADS.with_borrow_mut(|h| h.push(next as usize));
        0
    }
    unsafe extern "system" fn delete(_: *mut c_void, id: *const u16) -> u32 {
        // SAFETY: the caller's NUL-terminated id.
        let id = unsafe { text(id) }.text().unwrap().to_owned();
        if DELETES.get() {
            RULES.with_borrow_mut(|r| r.retain(|f| !f.id.as_deref().is_some_and(|i| same(i, &id))));
        }
        DELETED.with_borrow_mut(|d| d.push(id));
        0
    }
    unsafe extern "system" fn free(_: *mut c_void, head: *mut Rule) -> u32 {
        assert!(HEADS.with_borrow(|h| h.contains(&(head as usize))));
        FREED.set(FREED.get() + 1);
        0
    }
    fn store(rules: Vec<Fake>, skew: i64) -> Api {
        FREED.set(0);
        CLOSED.set(0);
        SKEW.set(skew);
        OPEN.set(0);
        DELETES.set(true);
        DELETED.with_borrow_mut(Vec::clear);
        HEADS.with_borrow_mut(Vec::clear);
        ACCESS.with_borrow_mut(Vec::clear);
        RULES.set(rules);
        Api {
            open,
            close,
            enumerate,
            delete,
            free,
        }
    }
    fn fake(rules: &[(&str, &str, u32)], skew: i64) -> Api {
        store(rules.iter().map(|(i, n, s)| rule(i, n, *s)).collect(), skew)
    }
    fn credential(id: &str) -> Credential {
        Credential {
            id: id.into(),
            name: "EasyTier rule".into(),
            group: None,
            program: Some((r"c:\x\core.exe".into(), "inbound".into())),
        }
    }

    /// The registry: what is in the fake store (as a real store keeps it),
    /// plus `extra` values, minus `hidden` ids.
    #[derive(Default)]
    struct Reg {
        extra: Vec<(String, StoredValue)>,
        /// Present whatever the store says.
        sticky: Vec<String>,
    }
    impl Reg {
        fn values(&self) -> Vec<(String, StoredValue)> {
            let mut out: Vec<(String, StoredValue)> = RULES.with_borrow(|rules| {
                rules
                    .iter()
                    .filter_map(|f| {
                        Some((
                            f.id.clone()?,
                            StoredValue::Text(format!(
                                "v2.30|Action=Allow|Dir=In|Name={}|{}",
                                f.name.clone().unwrap_or_default(),
                                if f.package {
                                    "AppPkgId=S-1-15-2-1|"
                                } else {
                                    ""
                                }
                            )),
                        ))
                    })
                    .collect()
            });
            out.extend(self.extra.iter().cloned());
            out.extend(
                self.sticky
                    .iter()
                    .map(|id| (id.clone(), StoredValue::Text("v2.30|Dir=In|".into()))),
            );
            out
        }
    }
    impl Stored for Reg {
        fn get(&self, id: &str) -> Result<StoredValue, WinError> {
            Ok(self
                .values()
                .into_iter()
                .find(|(name, _)| same(name, id))
                .map_or(StoredValue::Absent, |(_, value)| value))
        }
        fn all(&self) -> Result<Vec<(String, StoredValue)>, WinError> {
            Ok(self.values())
        }
    }
    fn reg() -> Reg {
        Reg::default()
    }
    fn token(e: &WinError) -> &str {
        e.message
            .split_whitespace()
            .next()
            .unwrap()
            .trim_end_matches(':')
    }
    const IGNORED: u32 = 0x0004_0000;

    #[test]
    fn a_rule_is_deleted_by_id_and_verified() {
        let api = fake(
            &[
                ("a'q\\b\"c", "EasyTier rule", FW_RULE_STATUS_OK),
                ("b", "EasyTier rule", FW_RULE_STATUS_OK),
            ],
            0,
        );
        assert_eq!(
            delete_with(api, &credential("a'q\\b\"c"), &reg()).unwrap(),
            "removed"
        );
        assert_eq!(DELETED.with_borrow(Clone::clone), ["a'q\\b\"c"]);
        // Deletion opens the store for writing.
        assert_eq!(ACCESS.with_borrow(Clone::clone), [2]);
        // Two enumerations, each freed once; the store closed once.
        assert_eq!((FREED.get(), CLOSED.get()), (2, 1));
    }

    /// U-14: the id passed to the deletion is the recorded one, not the
    /// string read from the rule.
    #[test]
    fn the_deletion_names_the_recorded_id() {
        let api = fake(&[("AbC", "EasyTier rule", FW_RULE_STATUS_OK)], 0);
        assert_eq!(
            delete_with(api, &credential("abc"), &reg()).unwrap(),
            "removed"
        );
        assert_eq!(DELETED.with_borrow(Clone::clone), ["abc"]);
    }

    #[test]
    fn errors_after_enumeration_free_the_list_exactly_once() {
        for skew in [1, -1] {
            let api = fake(&[("a", "EasyTier rule", FW_RULE_STATUS_OK)], skew);
            let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
            assert_eq!(token(&e), reason::LIST_INCOMPLETE);
            assert_eq!((FREED.get(), CLOSED.get()), (1, 1), "skew {skew}");
            assert!(DELETED.with_borrow(Vec::is_empty));
        }
        let api = fake(&[("a", "EasyTier rule", IGNORED)], 0);
        let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_DAMAGED);
        assert_eq!((FREED.get(), CLOSED.get()), (1, 1));
        let api = fake(&[("a", "EasyTier other", FW_RULE_STATUS_OK)], 0);
        let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_CHANGED);
        assert_eq!((FREED.get(), CLOSED.get()), (1, 1));
        assert!(DELETED.with_borrow(Vec::is_empty));
    }

    #[test]
    fn a_rule_left_behind_is_not_removed() {
        // Gone from the list, still in the registry.
        let api = fake(&[("a", "EasyTier rule", FW_RULE_STATUS_OK)], 0);
        let left = Reg {
            sticky: vec!["a".into()],
            ..reg()
        };
        let e = delete_with(api, &credential("a"), &left).unwrap_err();
        assert_eq!(token(&e), reason::STILL_PRESENT);
        // The second enumeration is empty: a null list, nothing to free.
        assert_eq!((FREED.get(), CLOSED.get()), (1, 1));
        // Still in the list.
        let api = fake(&[("a", "EasyTier rule", FW_RULE_STATUS_OK)], 0);
        DELETES.set(false);
        let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
        assert_eq!(token(&e), reason::STILL_PRESENT);
        assert!(
            e.message.contains("rule=\"EasyTier rule\""),
            "{}",
            e.message
        );
    }

    #[test]
    fn a_changed_program_is_never_deleted() {
        let api = fake(&[("a", "EasyTier rule", FW_RULE_STATUS_OK)], 0);
        let mut c = credential("a");
        c.program = Some((r"c:\y\core.exe".into(), "inbound".into()));
        let e = delete_with(api, &c, &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_CHANGED);
        assert!(DELETED.with_borrow(Vec::is_empty));
    }

    #[test]
    fn listed_builds_skip_the_self_check() {
        for build in [20348, 26100, 26200] {
            assert_eq!(check_build((10, 0, build)), Some(true));
        }
        // 26300 is not listed: it is self-checked like any other.
        for build in [22631, 19045, 26300] {
            assert_eq!(check_build((10, 0, build)), Some(false));
        }
        assert_eq!(check_build((6, 3, 26100)), None);
    }

    /// U-7 and opus msg#2113 minor-1: a foreign rule that cannot be read
    /// does not stop an operation; one that could be ours does.
    #[test]
    fn only_an_unread_rule_that_could_be_ours_stops_an_operation() {
        let api = fake(
            &[
                ("a", "EasyTier rule", FW_RULE_STATUS_OK),
                ("f", "Foreign app", IGNORED),
            ],
            0,
        );
        assert_eq!(
            delete_with(api, &credential("a"), &reg()).unwrap(),
            "removed"
        );
        for (id, name) in [("b", "EasyTier other"), ("a", "Renamed")] {
            let api = fake(
                &[
                    ("a", "EasyTier rule", FW_RULE_STATUS_OK),
                    (id, name, IGNORED),
                ],
                0,
            );
            let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
            assert_eq!(token(&e), reason::RULE_DAMAGED);
            assert!(DELETED.with_borrow(Vec::is_empty));
        }
    }

    /// A partially ignored rule is read like any other: ours is deleted,
    /// a foreign one is listed.
    #[test]
    fn a_partially_ignored_rule_is_usable() {
        let api = fake(
            &[
                ("a", "EasyTier rule", STATUS_PARTIALLY_IGNORED),
                ("f", "Foreign app", STATUS_PARTIALLY_IGNORED),
            ],
            0,
        );
        assert_eq!(rows_with(api, None, None, &reg()).unwrap().len(), 2);
        assert_eq!(
            delete_with(api, &credential("a"), &reg()).unwrap(),
            "removed"
        );
        assert_eq!(DELETED.with_borrow(Clone::clone), ["a"]);
    }

    /// U-11 (opus M2): a damaged rule of ours fails the listing a sweep
    /// reads, by name; it is never a row a sweep could drop.
    #[test]
    fn a_damaged_rule_of_ours_fails_the_listing() {
        let damaged = |edit: fn(&mut Fake)| {
            let mut ours = rule("x", "EasyTier et_1a2b3c4d - in", FW_RULE_STATUS_OK);
            edit(&mut ours);
            store(vec![rule("f", "Foreign", FW_RULE_STATUS_OK), ours], 0)
        };
        for edit in [
            (|f| f.status = IGNORED) as fn(&mut Fake),
            |f| f.status = 0x0008_0001,
            |f| f.status = 0x4242_0000,
            |f| f.direction = 9,
        ] {
            let e = rows_with(damaged(edit), None, None, &reg()).unwrap_err();
            assert_eq!(token(&e), reason::RULE_DAMAGED);
            assert!(
                e.message.contains("rule=\"EasyTier et_1a2b3c4d - in\""),
                "{}",
                e.message
            );
        }
        // The name itself does not read: the registry says whose it is.
        let e = rows_with(damaged(|f| f.bad_name = true), None, None, &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_DAMAGED);
        // By group, and by a recorded id.
        let mut grouped = rule("g", "Anything", IGNORED);
        grouped.group = Some("easytier".into());
        let e = rows_with(store(vec![grouped], 0), None, None, &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_DAMAGED);
        let api = fake(&[("r", "Renamed", IGNORED)], 0);
        assert!(rows_with(api, None, None, &reg()).unwrap().is_empty());
        let e = rows_with(api, None, Some("R"), &reg()).unwrap_err();
        assert_eq!(token(&e), reason::RULE_DAMAGED);
        // Several: the first is named, the rest are in the details.
        let api = fake(
            &[
                ("a", "EasyTier one", IGNORED),
                ("b", "EasyTier \"two\"", IGNORED),
            ],
            0,
        );
        let e = rows_with(api, None, None, &reg()).unwrap_err();
        assert!(
            e.message
                .starts_with("fw_rule_damaged rule=\"EasyTier one\": ")
        );
        assert!(e.message.contains("EasyTier \"two\" (status 0x40000)"));
    }

    /// U-8: package and user-owned rules are ours only by a recorded id.
    #[test]
    fn package_rules_named_like_ours_block_nothing() {
        let package = |id: &str, name: &str, status: u32| Fake {
            package: true,
            ..rule(id, name, status)
        };
        let mut rules = vec![rule("a", "EasyTier rule", FW_RULE_STATUS_OK)];
        for i in 0..200 {
            let mut p = package(&format!("p{i}"), "EasyTier x", IGNORED);
            p.group = Some("EasyTier".into());
            p.bad_name = i % 3 == 0;
            rules.push(p);
        }
        let api = store(rules.clone(), 0);
        // The registry values of package rules carry the package id.
        let packages = Reg {
            extra: (0..200)
                .map(|i| {
                    (
                        format!("q{i}"),
                        StoredValue::Text(
                            "v2.30|Dir=In|Name=EasyTier x|AppPkgId=S-1-15-2-1|".into(),
                        ),
                    )
                })
                .collect(),
            ..reg()
        };
        assert_eq!(rows_with(api, None, None, &packages).unwrap().len(), 1);
        assert_eq!(
            delete_with(api, &credential("a"), &packages).unwrap(),
            "removed"
        );
        // One whose id is on record is still checked as ours.
        let api = store(rules, 0);
        let e = rows_with(api, None, Some("p7"), &packages).unwrap_err();
        assert_eq!(token(&e), reason::RULE_DAMAGED);
    }

    /// U-12 (sol): a rule the list does not hold is absent only when the
    /// registry does not hold it either.
    #[test]
    fn absence_needs_the_registry_to_agree() {
        let api = fake(&[("f", "Foreign", FW_RULE_STATUS_OK)], 0);
        assert!(
            rows_with(api, Some("EasyTier rule"), Some("gone"), &reg())
                .unwrap()
                .is_empty()
        );
        let held = Reg {
            sticky: vec!["GONE".into()],
            ..reg()
        };
        let e = rows_with(api, Some("EasyTier rule"), Some("gone"), &held).unwrap_err();
        assert_eq!(token(&e), reason::LIST_INCOMPLETE);
        assert!(e.message.contains("rule=\"gone\""), "{}", e.message);
        // The same before a deletion.
        let e = delete_with(api, &credential("gone"), &held).unwrap_err();
        assert_eq!(token(&e), reason::LIST_INCOMPLETE);
        assert!(DELETED.with_borrow(Vec::is_empty));
    }

    /// U-13: a rule without a readable id could hide one of ours; the
    /// registry must account for every rule that could be ours.
    #[test]
    fn a_rule_without_an_id_needs_the_registry_accounted_for() {
        let nameless = Fake {
            id: None,
            ..rule("", "Foreign", FW_RULE_STATUS_OK)
        };
        let rules = vec![rule("a", "EasyTier rule", FW_RULE_STATUS_OK), nameless];
        // Every registry rule that could be ours is in the list.
        assert_eq!(
            rows_with(store(rules.clone(), 0), None, None, &reg())
                .unwrap()
                .len(),
            1
        );
        let ours = |text: &str| Reg {
            extra: vec![("hidden".into(), StoredValue::Text(text.into()))],
            ..reg()
        };
        let api = store(rules.clone(), 0);
        let e = rows_with(
            api,
            None,
            None,
            &ours("v2.30|Dir=In|Name=EASYTIER et_x - in|"),
        )
        .unwrap_err();
        assert_eq!(token(&e), reason::LIST_INCOMPLETE);
        assert!(e.message.contains("rule=\"hidden\""), "{}", e.message);
        // A foreign one, or a package's, is not asked for.
        for text in [
            "v2.30|Dir=In|Name=Other|",
            "v2.30|Dir=In|Name=EasyTier x|LUOwn=S-1-5-21-1|",
        ] {
            assert!(rows_with(api, None, None, &ours(text)).is_ok(), "{text}");
        }
        // Without such a rule the registry is not consulted as a whole.
        let api = fake(&[("a", "EasyTier rule", FW_RULE_STATUS_OK)], 0);
        assert!(rows_with(api, None, None, &ours("v2.30|Name=EasyTier y|")).is_ok());
    }

    #[test]
    fn a_stopped_service_is_named() {
        let api = fake(&[], 0);
        for code in [1722, 1753, 1062, 1058] {
            OPEN.set(code);
            let e = rows_with(api, None, None, &reg()).unwrap_err();
            assert_eq!(token(&e), reason::SERVICE_STOPPED);
            let e = delete_with(api, &credential("a"), &reg()).unwrap_err();
            assert_eq!(token(&e), reason::SERVICE_STOPPED);
        }
        OPEN.set(5);
        let e = rows_with(api, None, None, &reg()).unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (5, "FWOpenPolicyStore failed")
        );
    }

    #[test]
    fn errors_name_their_cause_first() {
        BUILD.store(26300, Ordering::Relaxed);
        assert_eq!(
            fault(reason::UNAVAILABLE, None, "why").message,
            "fw_unavailable build=26300: why"
        );
        assert_eq!(
            fault(reason::CHECK_INTERRUPTED, None, "why").message,
            "fw_check_interrupted build=26300: why"
        );
        assert_eq!(
            fault(reason::RULE_CHANGED, Some("a \"b\""), "why").message,
            "fw_rule_changed rule=\"a 'b'\": why"
        );
        assert_eq!(
            fault(reason::TIMEOUT, None, "why").message,
            "fw_timeout: why"
        );
    }

    // ---- Deciding ----

    struct Plat {
        build: u32,
        unlisted: bool,
        dll: &'static str,
        missing: bool,
        outcome: check::Outcome,
        checks: Cell<u32>,
        /// The PowerShell to fall back to, if this machine has one.
        shell: Option<ps::Shell>,
        /// How often it was asked for, and whether after a crash.
        asked: RefCell<Vec<bool>>,
    }
    impl Platform for Plat {
        fn build(&self) -> Result<(u32, u32, u32), WinError> {
            Ok((10, 0, self.build))
        }
        fn unlisted(&self) -> bool {
            self.unlisted
        }
        fn load(&self) -> Result<(Api, String), LoadError> {
            if self.missing {
                return Err(LoadError::MissingExport("FWEnumFirewallRules".into()));
            }
            Ok((fake(&[], 0), self.dll.to_owned()))
        }
        fn check(&self) -> check::Outcome {
            self.checks.set(self.checks.get() + 1);
            self.outcome.clone()
        }
        fn fallback(&self, crashed: bool) -> Result<ps::Shell, String> {
            self.asked.borrow_mut().push(crashed);
            self.shell
                .clone()
                .ok_or_else(|| "PowerShell was not found".into())
        }
    }
    fn report(kind: check::Kind, reason: &str) -> check::Outcome {
        check::Outcome::Reported(check::Report {
            kind,
            reason: reason.into(),
            counts: Counts {
                total: 400,
                unknown: 0,
                usable: 399,
                readable: 399,
                comparable: 390,
                agreeing: 390,
            },
            dll: "10.0.26300.7".into(),
        })
    }
    fn plat(build: u32, outcome: check::Outcome) -> Plat {
        Plat {
            build,
            unlisted: false,
            dll: "10.0.26300.7",
            missing: false,
            outcome,
            checks: Cell::new(0),
            shell: None,
            asked: RefCell::new(Vec::new()),
        }
    }
    fn refused(d: &Decision) -> (&str, bool) {
        (token(d.result.as_ref().err().unwrap()), d.lasting)
    }

    /// U-10: a listed build is accepted without a child.
    #[test]
    fn a_listed_build_runs_no_check() {
        let p = plat(26100, check::Outcome::Crashed(0xC000_0005));
        let d = decide(&p);
        assert_eq!(d.result.unwrap().1, Acceptance::Listed);
        assert!(d.lasting);
        assert_eq!(p.checks.get(), 0);
        // CI's knob: the same build, checked.
        let p = Plat {
            unlisted: true,
            ..plat(26100, report(check::Kind::Accepted, ""))
        };
        assert!(matches!(
            decide(&p).result.unwrap().1,
            Acceptance::SelfChecked(_)
        ));
        assert_eq!(p.checks.get(), 1);
    }

    /// U-9: what each end of the child leads to, and what is remembered.
    #[test]
    fn only_a_verdict_is_remembered() {
        let p = plat(26300, report(check::Kind::Accepted, ""));
        let d = decide(&p);
        assert!(d.lasting);
        assert_eq!(
            d.result.unwrap().1.to_string(),
            "self-checked: T=400 X=0 U=399 R=399 C=390 A=390"
        );
        let d = decide(&plat(26300, report(check::Kind::Unreadable, "too few")));
        assert_eq!(refused(&d), (reason::UNAVAILABLE, true));
        let message = &d.result.as_ref().err().unwrap().message;
        assert!(
            message.starts_with("fw_unavailable build=26300: "),
            "{message}"
        );
        assert!(message.contains("too few (T=400"), "{message}");
        let d = decide(&plat(26300, check::Outcome::Crashed(0xC000_0374)));
        assert_eq!(refused(&d), (reason::UNAVAILABLE, true));
        assert!(
            d.result
                .as_ref()
                .err()
                .unwrap()
                .message
                .contains("0xc0000374")
        );
        // Nothing learned: asked again next time.
        let d = decide(&plat(26300, report(check::Kind::ServiceStopped, "x")));
        assert_eq!(refused(&d), (reason::SERVICE_STOPPED, false));
        let d = decide(&plat(26300, report(check::Kind::CouldNotCheck, "x")));
        assert_eq!(refused(&d), (reason::CHECK_INTERRUPTED, false));
        let d = decide(&plat(26300, check::Outcome::Interrupted("killed".into())));
        assert_eq!(refused(&d), (reason::CHECK_INTERRUPTED, false));
        assert_eq!(
            d.result.as_ref().err().unwrap().message,
            "fw_check_interrupted build=26300: killed"
        );
    }

    /// A verdict about another FirewallAPI.dll than the one loaded here is
    /// discarded, whichever way it went.
    #[test]
    fn a_verdict_is_bound_to_the_dll() {
        for kind in [check::Kind::Accepted, check::Kind::Unreadable] {
            let p = Plat {
                dll: "10.0.26300.8",
                ..plat(26300, report(kind, ""))
            };
            assert_eq!(refused(&decide(&p)), (reason::CHECK_INTERRUPTED, false));
        }
    }

    #[test]
    fn a_build_with_another_api_is_unavailable_for_good() {
        let p = Plat {
            missing: true,
            ..plat(26100, report(check::Kind::Accepted, ""))
        };
        assert_eq!(refused(&decide(&p)), (reason::UNAVAILABLE, true));
        let old = Plat {
            build: 9600,
            ..plat(0, report(check::Kind::Accepted, ""))
        };
        struct Old(Plat);
        impl Platform for Old {
            fn build(&self) -> Result<(u32, u32, u32), WinError> {
                Ok((6, 3, self.0.build))
            }
            fn unlisted(&self) -> bool {
                false
            }
            fn load(&self) -> Result<(Api, String), LoadError> {
                self.0.load()
            }
            fn check(&self) -> check::Outcome {
                self.0.check()
            }
            fn fallback(&self, crashed: bool) -> Result<ps::Shell, String> {
                self.0.fallback(crashed)
            }
        }
        let old = Old(old);
        assert_eq!(refused(&decide(&old)), (reason::UNAVAILABLE, true));
        assert_eq!(old.0.checks.get(), 0);
        assert!(old.0.asked.borrow().is_empty());
    }

    fn pwsh() -> ps::Shell {
        ps::Shell {
            kind: ps::Kind::Pwsh,
            exe: r"C:\Program Files\PowerShell\7\pwsh.exe".into(),
            version: Some("7.5.2.500".into()),
            options: ps::Options::of(ps::Kind::Pwsh),
        }
    }

    /// doc#27 section 4.1: only a verdict the child returned leads to the
    /// fallback (and a crash, which the platform lets through only in the
    /// service form); it is then the lasting answer.
    #[test]
    fn an_unreadable_layout_falls_back_to_powershell() {
        let with_shell = |outcome| Plat {
            shell: Some(pwsh()),
            ..plat(26300, outcome)
        };
        let p = with_shell(report(check::Kind::Unreadable, "too few"));
        let d = decide(&p);
        assert!(d.lasting);
        let (backend, acceptance) = d.result.unwrap();
        assert!(matches!(backend, Backend::Shell(shell) if *shell == pwsh()));
        assert_eq!(
            acceptance.to_string(),
            "PowerShell fallback (pwsh 7.5.2, C:\\Program Files\\PowerShell\\7\\pwsh.exe): the firewall rules of this Windows build cannot be read reliably: too few (T=400 X=0 U=399 R=399 C=390 A=390; FirewallAPI.dll 10.0.26300.7)"
        );
        assert_eq!(*p.asked.borrow(), [false]);

        let p = with_shell(check::Outcome::Crashed(0xC000_0005));
        assert!(matches!(
            decide(&p).result.unwrap().1,
            Acceptance::Fallback { .. }
        ));
        assert_eq!(*p.asked.borrow(), [true]);
    }

    /// Nothing but a verdict asks for PowerShell: not a listed build, not an
    /// accepted one, not missing evidence, not another API.
    #[test]
    fn nothing_else_asks_for_powershell() {
        let with_shell = |build, outcome| Plat {
            shell: Some(pwsh()),
            ..plat(build, outcome)
        };
        let mut never = vec![
            with_shell(26100, report(check::Kind::Unreadable, "x")),
            with_shell(26300, report(check::Kind::Accepted, "")),
            with_shell(26300, report(check::Kind::ServiceStopped, "x")),
            with_shell(26300, report(check::Kind::CouldNotCheck, "x")),
            with_shell(26300, check::Outcome::Interrupted("killed".into())),
            with_shell(
                26300,
                check::Outcome::Interrupted("the check did not finish".into()),
            ),
        ];
        never.push(Plat {
            missing: true,
            ..with_shell(26300, report(check::Kind::Unreadable, "x"))
        });
        never.push(Plat {
            dll: "10.0.26300.8",
            ..with_shell(26300, report(check::Kind::Unreadable, "x"))
        });
        for p in &never {
            let d = decide(p);
            assert!(
                !matches!(d.result, Ok((Backend::Shell(_), _))),
                "build {}",
                p.build
            );
            assert!(p.asked.borrow().is_empty(), "build {}", p.build);
        }
    }

    /// Without a usable PowerShell the build stays without cleanup, and the
    /// error says why PowerShell was not used.
    #[test]
    fn no_usable_powershell_leaves_cleanup_unavailable() {
        let d = decide(&plat(26300, report(check::Kind::Unreadable, "too few")));
        assert_eq!(refused(&d), (reason::UNAVAILABLE, true));
        let message = &d.result.as_ref().err().unwrap().message;
        assert!(
            message.ends_with("; PowerShell is not used instead: PowerShell was not found"),
            "{message}"
        );
    }

    /// A failure that may pass answers the calls that were waiting for it
    /// and no later one.
    #[test]
    fn a_passing_failure_answers_only_the_calls_already_waiting() {
        let reached = Instant::now();
        assert!(answers(reached, reached - Duration::from_secs(3)));
        assert!(answers(reached, reached));
        assert!(!answers(reached, reached + Duration::from_millis(1)));
    }

    #[test]
    fn program_rule_names() {
        assert!(program_rule_name(r"EasyTier C:\a\b.exe (Inbound)"));
        assert!(program_rule_name(r"EasyTier \\srv\b.exe (Outbound)"));
        assert!(!program_rule_name(r"EasyTier relative.exe (Inbound)"));
        assert!(!program_rule_name(r"EasyTier C:\a\b.exe (Both)"));
    }

    // ---- The firewall thread and rule 4 ----

    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    const SHORT: Duration = Duration::from_millis(30);
    const LONG: Duration = Duration::from_secs(5);

    /// A call taking `ms`, which sets `done` when it finishes.
    fn slow(
        ms: u64,
        done: &Arc<AtomicBool>,
    ) -> impl FnOnce() -> Result<(), WinError> + Send + use<> {
        let done = Arc::clone(done);
        move || {
            std::thread::sleep(Duration::from_millis(ms));
            done.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A maintenance command whose call timed out (it errors and drops its
    /// lock): settling waits for that call, so it finishes before the lock goes.
    #[test]
    fn settling_waits_for_a_call_its_caller_gave_up_on() {
        let w = Worker::start();
        let done = Arc::new(AtomicBool::new(false));
        assert!(w.run(SHORT, slow(300, &done)).is_err());
        assert!(!done.load(Ordering::SeqCst));
        w.settle(LONG, false).unwrap();
        assert!(done.load(Ordering::SeqCst));
        // Admission stays open for the next lock holder in this process.
        let again = Arc::new(AtomicBool::new(false));
        w.run(LONG, slow(0, &again)).unwrap();
        assert!(again.load(Ordering::SeqCst));
    }

    /// Still in flight after the wait: `Err`, so the lock is kept, and
    /// nothing is admitted afterwards.
    #[test]
    fn a_call_still_in_flight_fails_the_settle_and_closes_admission() {
        let w = Worker::start();
        let done = Arc::new(AtomicBool::new(false));
        assert!(w.run(SHORT, slow(500, &done)).is_err());
        assert!(w.settle(SHORT, false).is_err());
        assert!(!done.load(Ordering::SeqCst));
        let later = Arc::new(AtomicBool::new(false));
        assert!(w.run(LONG, slow(0, &later)).is_err());
        std::thread::sleep(Duration::from_millis(700));
        assert!(!later.load(Ordering::SeqCst));
    }

    /// A call queued behind the one in flight never runs once the lock it
    /// was queued under has been released.
    #[test]
    fn calls_queued_before_a_settle_never_run_after_it() {
        let w = Worker::start();
        let first = Arc::new(AtomicBool::new(false));
        let queued = Arc::new(AtomicBool::new(false));
        assert!(w.run(SHORT, slow(200, &first)).is_err());
        assert!(w.run(SHORT, slow(0, &queued)).is_err());
        w.settle(LONG, false).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(first.load(Ordering::SeqCst));
        assert!(!queued.load(Ordering::SeqCst));
    }

    #[test]
    fn shutdown_admits_nothing_afterwards() {
        let w = Worker::start();
        w.settle(LONG, true).unwrap();
        let later = Arc::new(AtomicBool::new(false));
        assert!(w.run(LONG, slow(0, &later)).is_err());
    }
}
