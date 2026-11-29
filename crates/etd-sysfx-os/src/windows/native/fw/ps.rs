//! The PowerShell fallback (doc#27 sections 4 and 5, human ruling msg#2390):
//! on a Windows build whose rules the 2.27 layout does not read, the two
//! firewall operations go through the firewall cmdlets of a PowerShell this
//! host starts. Never on a listed or self-checked build.
//!
//! Which executable ([`choose`]): `<ProgramFiles>\PowerShell\<N>\pwsh.exe`,
//! highest `N` first, then Windows PowerShell in System32. Both roots are
//! machine-wide facts; no search path, alias, per-user copy or environment
//! variable takes part. A candidate is used only when the file and every
//! directory above it belong to SYSTEM, Administrators or TrustedInstaller,
//! nobody else may change them, and no link is on the way ([`vet`]).
//!
//! How it is started ([`start`]): by absolute path with a fixed command
//! line and a constant script, a fixed environment, in System32, without a
//! window, in a job of this host that ends with it, with the process
//! mitigations of [`MITIGATIONS`], inheriting three pipes and nothing else.
//! Requests are JSON lines on its standard input; no request data is ever
//! script text.
//!
//! What it is trusted with: listing and one deletion. Whether a rule is
//! ours, usable or absent is decided by the host with the rules of the
//! native path, and the registry is read by the host itself (section 4.4).
//!
//! Where it is used ([`Kind::session_form`], written up in
//! docs/platforms.md): in the system service only. Under a user's elevated
//! token both shells read and write locations that user's other programs
//! choose, which the rule of section 5.2 does not allow; the CI workflow
//! `windows-fw-fallback.yml` measures that on every run.
use super::check::{Child, Job, wide};
use super::verdict::{Field, Seen};
use super::{Credential, ListError, MAX_TEXT, Stored, StoredValue, WinError, fault, reason};
use crate::windows::token::HostToken;
use ::windows::Win32::Foundation::HANDLE;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    ffi::OsString,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Component, Path, PathBuf, Prefix},
    sync::{Arc, Mutex, PoisonError, mpsc},
    time::{Duration, Instant},
};

/// How long one whole operation through the fallback may take, from the
/// moment its caller asked: a listing, or a deletion with the listings
/// before and after it, including starting the shell and loading the
/// firewall module. One budget for all of it: a step that would start after
/// it is not started, and one that reaches it is ended there.
pub(super) const OPERATION: Duration = Duration::from_secs(15);
/// What ending a shell and confirming it gone may take on top; the caller
/// waits this much longer than the operation has, and so always hears the
/// operation's own answer. Together with the self-check's limit this stays
/// under the 30 s a client waits for the host.
pub(super) const SETTLE: Duration = Duration::from_secs(3);
/// An idle shell is ended after this long.
const IDLE: Duration = Duration::from_secs(3);
/// At host shutdown and before a host lock is released, a request in flight
/// gets this long; then the shell is ended (the deletion it was cut off in
/// is settled by the next observation, msg#1957).
pub(super) const DRAIN: Duration = Duration::from_secs(2);
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
/// How much of the shell's error stream is kept for a failure's message.
const MAX_ERROR_TEXT: usize = 4096;
const REPARSE_POINT: u32 = 0x400;
/// NT SERVICE\TrustedInstaller, the owner of Windows' own files.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// PROCESS_CREATION_MITIGATION_POLICY_* (winnt.h), all `ALWAYS_ON`: no
/// legacy extension points (AppInit DLLs, window hooks), no image mapped
/// from a remote device or from a file with a Low label, System32 before
/// the application directory.
const MITIGATIONS: u64 = (1 << 32) | (1 << 52) | (1 << 56) | (1 << 60);
/// PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON:
/// only images signed by Microsoft are loaded. This is what stops a COM
/// class registered in HKCU that points at somebody's own DLL.
const MICROSOFT_ONLY: u64 = 1 << 44;

/// The two shells, in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Pwsh,
    WindowsPowerShell,
}
impl Kind {
    /// Whether this shell is started under a user's elevated token (the
    /// session form). The rule of doc#27 section 5.2: a shell that writes or
    /// loads anything under known folders the user has redirected, with no
    /// tested switch that stops it, is not.
    ///
    /// Measured on Windows Server 2022 and 2025 (`windows_fw_fallback.rs`,
    /// `known_folders_the_user_redirected` and `what_each_shell_runs_with`),
    /// with Documents, AppData and Local AppData redirected in HKCU:
    ///
    /// - pwsh 7.6 reads `Documents\PowerShell\powershell.config.json`. An
    ///   execution policy there outranks the `-ExecutionPolicy` argument,
    ///   and a transcription policy there makes it write a transcript into
    ///   a directory the file names. It creates
    ///   `Local AppData\Microsoft\PowerShell`. No argument turns either off.
    /// - Windows PowerShell 5.1 creates
    ///   `Local AppData\Microsoft\Windows\PowerShell` (through a junction
    ///   too) and opens `StartupProfileData-NonInteractive` there; signature
    ///   checks create a `LocalLow` directory beside it. The runtime's
    ///   `MultiCoreJitMinNumCpus` setting does not stop that.
    ///
    /// Neither process environment nor arguments change where Windows says
    /// those folders are. So neither shell is used in the session form.
    const fn session_form(self) -> bool {
        match self {
            Self::Pwsh | Self::WindowsPowerShell => false,
        }
    }
    #[cfg(feature = "ci-test-fixtures")]
    pub(super) fn named(name: &str) -> Option<Self> {
        match name {
            "pwsh" => Some(Self::Pwsh),
            "powershell" => Some(Self::WindowsPowerShell),
            _ => None,
        }
    }
}

/// How a shell is started, beyond what is the same for every start. One
/// set per shell in the product ([`Options::of`]); the CI fixtures start a
/// shell with others to measure what each is worth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Run with [`MICROSOFT_ONLY`] (T-17).
    pub microsoft_only: bool,
    /// The `-ExecutionPolicy` argument (T-12).
    pub policy: String,
}
impl Options {
    /// As measured on Windows Server 2022 and 2025
    /// (`what_each_shell_runs_with`):
    ///
    /// - Windows PowerShell runs with `AllSigned` (the modules it imports
    ///   are signed by Windows, and it refuses an unsigned one whatever the
    ///   user's own policy says) and loads Microsoft-signed images only.
    /// - pwsh 7 cannot: under `AllSigned` it does not import its own
    ///   modules without a prompt (their publisher is not among the trusted
    ///   ones), and with the signature policy it does not start on Windows
    ///   Server 2022. It runs with `RemoteSigned`, which lets local files
    ///   run. What it imports is named by absolute paths that [`vet`]
    ///   covers or that are in System32.
    pub(super) fn of(kind: Kind) -> Self {
        match kind {
            Kind::Pwsh => Self {
                microsoft_only: false,
                policy: "RemoteSigned".into(),
            },
            Kind::WindowsPowerShell => Self {
                microsoft_only: true,
                policy: "AllSigned".into(),
            },
        }
    }
}

/// A PowerShell that passed [`vet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    pub kind: Kind,
    pub exe: PathBuf,
    /// The file version of `exe`, when it has one.
    pub version: Option<String>,
    pub options: Options,
}
impl std::fmt::Display for Shell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.kind, &self.version) {
            (Kind::Pwsh, Some(version)) => {
                let short: Vec<&str> = version.split('.').take(3).collect();
                write!(f, "pwsh {}", short.join("."))?;
            }
            (Kind::Pwsh, None) => f.write_str("pwsh")?,
            (Kind::WindowsPowerShell, _) => f.write_str("Windows PowerShell")?,
        }
        write!(f, ", {}", self.exe.display())
    }
}
impl Shell {
    /// The directory the shell is installed in (`$PSHOME`).
    fn home(&self) -> &Path {
        self.exe.parent().unwrap_or(&self.exe)
    }
}

// ---- Which executable (section 4.2) ----

fn system32() -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = [0u16; 32768];
    // SAFETY: the buffer is writable for its length.
    let n = unsafe {
        ::windows::Win32::System::SystemInformation::GetSystemDirectoryW(Some(&mut buffer))
    } as usize;
    if n == 0 || n >= buffer.len() {
        return Err("the system directory could not be read".into());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..n])))
}

/// `ProgramFilesDir` of the 64-bit view of HKLM: where Windows itself says
/// 64-bit programs are installed. Not the environment variable.
fn program_files() -> Result<PathBuf, String> {
    use crate::windows::registry::{Key, utf16};
    use ::windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ};
    let read = || -> Result<Option<String>, WinError> {
        let Some(key) = Key::open(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            KEY_READ,
        )?
        else {
            return Ok(None);
        };
        let Some(value) = key.read("ProgramFilesDir")? else {
            return Ok(None);
        };
        if value.ty != REG_SZ {
            return Ok(None);
        }
        let mut units = utf16(&value)?;
        while units.last() == Some(&0) {
            units.pop();
        }
        Ok(String::from_utf16(&units).ok().filter(|s| !s.is_empty()))
    };
    match read() {
        Ok(Some(dir)) => Ok(PathBuf::from(dir)),
        Ok(None) => Err("HKLM has no ProgramFilesDir".into()),
        Err(e) => Err(format!("ProgramFilesDir could not be read: {}", e.message)),
    }
}

/// The version folders of `<ProgramFiles>\PowerShell`, highest first: names
/// that are a number and nothing else (`7`, not `7-preview`).
fn ordered(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut numbered: Vec<(u32, String)> = names
        .into_iter()
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|name| name.parse().ok().map(|n: u32| (n, name)))
        .collect();
    numbered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    numbered.into_iter().map(|(_, name)| name).collect()
}

fn candidates() -> Vec<Result<(Kind, PathBuf), String>> {
    let mut out = Vec::new();
    if !super::check::ci("nopwsh") {
        match program_files() {
            Ok(root) => {
                let dir = root.join("PowerShell");
                let names = std::fs::read_dir(&dir)
                    .map(|entries| {
                        entries
                            .filter_map(Result::ok)
                            .filter_map(|e| e.file_name().into_string().ok())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let versions = ordered(names);
                if versions.is_empty() {
                    out.push(Err(format!(
                        "no PowerShell 7 is installed in {}",
                        dir.display()
                    )));
                }
                for version in versions {
                    out.push(Ok((Kind::Pwsh, dir.join(version).join("pwsh.exe"))));
                }
            }
            Err(why) => out.push(Err(why)),
        }
    }
    if !super::check::ci("nopowershell") {
        out.push(system32().map(|dir| {
            (
                Kind::WindowsPowerShell,
                dir.join(r"WindowsPowerShell\v1.0\powershell.exe"),
            )
        }));
    }
    out
}

/// The shell this host falls back to, or why there is none. `crashed`: the
/// native path was given up because the self-check child crashed, not
/// because it returned a verdict.
///
/// A crash leads to the fallback only in the service form: under a user's
/// token the same user can attach a compatibility shim to the host image
/// through HKCU and so might make the child crash (opus, msg#2348).
pub(super) fn choose(form: HostToken, crashed: bool) -> Result<Shell, String> {
    if crashed && form != HostToken::System {
        return Err(
            "a crashed check leads to PowerShell only in the system service, and this host is not it"
                .into(),
        );
    }
    let mut refused = Vec::new();
    for candidate in candidates() {
        let (kind, exe) = match candidate {
            Ok(candidate) => candidate,
            Err(why) => {
                refused.push(why);
                continue;
            }
        };
        if form != HostToken::System && !kind.session_form() {
            refused.push(format!(
                "{} is used by the system service only (under a user's token it reads and writes folders the user chooses)",
                exe.display()
            ));
            continue;
        }
        match vet(&exe) {
            Ok(()) => {
                let version = super::check::file_version(&exe).ok();
                return Ok(Shell {
                    kind,
                    exe,
                    version,
                    options: Options::of(kind),
                });
            }
            Err(why) => refused.push(format!("{}: {why}", exe.display())),
        }
    }
    if refused.is_empty() {
        refused.push("PowerShell was not found".into());
    }
    Err(refused.join("; "))
}

/// Which of a file's or directory's access rights matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// The executable and the directory it is in: any right to change them,
    /// their security or their entries.
    Own,
    /// A directory further up: everything but adding an entry. Windows
    /// lets every user add folders at a drive's root, and a new entry
    /// beside the ones on the path replaces none of them: that takes the
    /// right to delete an entry, which refuses here as everywhere.
    Above,
}

/// FILE_WRITE_DATA (add file), FILE_APPEND_DATA (add subdirectory),
/// FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE,
/// WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const WRITE_RIGHTS: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;
/// FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY.
const ADDING: u32 = 0x0002 | 0x0004;

/// Whether an allow entry with `mask` lets its principal change the object.
fn writes(mask: u32, level: Level) -> bool {
    let rights = match level {
        Level::Own => WRITE_RIGHTS,
        Level::Above => WRITE_RIGHTS & !ADDING,
    };
    mask & rights != 0
}

/// Why `path` is not protected: its owner is not SYSTEM, Administrators or
/// TrustedInstaller, or its access list lets somebody else change it. An
/// entry that only applies to objects created below (inherit-only) says
/// nothing about `path` itself; an entry of a kind not known here refuses.
fn unprotected(path: &Path, level: Level) -> Result<Option<String>, WinError> {
    use crate::windows::token::sid_string;
    use ::windows::{
        Win32::{
            Foundation::{HLOCAL, LocalFree},
            Security::{
                ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
                Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT},
                DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE, IsValidSid, IsWellKnownSid,
                OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
                WinBuiltinAdministratorsSid, WinLocalSystemSid,
            },
        },
        core::HSTRING,
    };
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the out pointers are valid; the owner SID and the DACL point
    // into the descriptor the call allocates, which is freed after their
    // last use. Each entry is read inside the list's bounds as GetAce
    // returned it, unaligned.
    unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(path.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        )
        .ok()
        .map_err(WinError::windows)?;
        let privileged = |sid: PSID| {
            IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
                || sid_string(sid).is_ok_and(|s| s == TRUSTED_INSTALLER)
        };
        let name = |sid: PSID| sid_string(sid).unwrap_or_else(|_| "an unreadable SID".into());
        let mut violation = None;
        if owner.0.is_null() || !privileged(owner) {
            violation = Some(if owner.0.is_null() {
                "it has no owner".to_owned()
            } else {
                format!("it is owned by {}", name(owner))
            });
        } else if dacl.is_null() {
            violation = Some("it has no access list".to_owned());
        } else {
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ace = std::ptr::null_mut();
                if GetAce(dacl, index, &mut ace).is_err() {
                    violation = Some(format!("entry {index} of its access list is unreadable"));
                    break;
                }
                let header = ace.cast::<ACE_HEADER>().read_unaligned();
                if u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0 {
                    continue;
                }
                match header.AceType {
                    // ACCESS_DENIED: never grants anything.
                    1 => {}
                    0 if usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>() => {
                        let allowed = ace.cast::<ACCESS_ALLOWED_ACE>().read_unaligned();
                        let sid = PSID(
                            ace.cast::<u8>()
                                .add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                                .cast(),
                        );
                        if !IsValidSid(sid).as_bool() {
                            violation = Some(format!("entry {index} names an invalid SID"));
                            break;
                        }
                        if writes(allowed.Mask, level) && !privileged(sid) {
                            violation = Some(format!(
                                "{} may change it (rights {:#x})",
                                name(sid),
                                allowed.Mask
                            ));
                            break;
                        }
                    }
                    other => {
                        violation = Some(format!("entry {index} has type {other}"));
                        break;
                    }
                }
            }
        }
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(violation)
    }
}

fn plain(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

/// `path` with every short (8.3) component expanded; links are not
/// followed.
fn long_path(path: &Path) -> io::Result<PathBuf> {
    use ::windows::{Win32::Storage::FileSystem::GetLongPathNameW, core::HSTRING};
    use std::os::windows::ffi::OsStringExt;
    let wide = HSTRING::from(path.as_os_str());
    let mut buffer = vec![0u16; 512];
    loop {
        // SAFETY: `wide` is NUL-terminated; the buffer is writable for its
        // length.
        let n = unsafe { GetLongPathNameW(&wide, Some(&mut buffer)) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buffer.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..n])));
        }
        buffer.resize(n, 0);
    }
}

/// `path` and every directory above it, from the drive's root down; `Err`
/// unless it is `X:\a\b`, with nothing to resolve in it.
fn chain(path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut components = path.components();
    let mut at = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) => PathBuf::from(format!("{}:\\", char::from(letter))),
            _ => return Err("it is not on a local drive".into()),
        },
        _ => return Err("it is not an absolute path".into()),
    };
    if components.next() != Some(Component::RootDir) {
        return Err("it is not an absolute path".into());
    }
    let mut out = vec![at.clone()];
    for component in components {
        match component {
            Component::Normal(name) => {
                at.push(name);
                out.push(at.clone());
            }
            _ => return Err("it is not a plain path".into()),
        }
    }
    if out.len() < 2 {
        return Err("it is a drive's root".into());
    }
    Ok(out)
}

/// Whether the file at `path` may be started as this host: `Err` says why
/// not. With `file: false`, whether the directory at `path` may be given to
/// a shell: one it loads from ([`trusted`]) or writes temporary files to
/// ([`temp`]).
fn vet_path(path: &Path, file: bool) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    let chain = chain(path)?;
    let last = chain.len() - 1;
    for (index, part) in chain.iter().enumerate() {
        let metadata = std::fs::symlink_metadata(part)
            .map_err(|e| format!("{} cannot be read: {e}", part.display()))?;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(format!("{} is a link", part.display()));
        }
        let is_file = index == last && file;
        if is_file != metadata.is_file() || (!is_file && !metadata.is_dir()) {
            return Err(format!(
                "{} is not a plain {}",
                part.display(),
                if is_file { "file" } else { "directory" }
            ));
        }
        // The file and the directory it is in; for a directory, itself.
        let own = index == last || (file && index + 1 == last);
        let level = if own { Level::Own } else { Level::Above };
        match unprotected(part, level) {
            Ok(None) => {}
            Ok(Some(why)) => {
                return Err(format!(
                    "{} is not protected from non-administrators: {why}",
                    part.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "the security of {} cannot be read: {}",
                    part.display(),
                    e.message
                ));
            }
        }
    }
    let resolved = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    // Short (8.3) names are aliases, not links: compare long forms.
    let long = long_path(path).map_err(|e| e.to_string())?;
    if !plain(&resolved).eq_ignore_ascii_case(&plain(&long)) {
        return Err(format!("it resolves to {}", resolved.display()));
    }
    Ok(())
}

pub(super) fn vet(exe: &Path) -> Result<(), String> {
    vet_path(exe, true)
}

/// `dir` passes [`vet_path`], and so does everything in it, to any depth:
/// no link, and nothing a non-administrator may change. Given up at
/// `until`.
fn vet_tree(dir: &Path, until: Instant) -> Result<(), String> {
    vet_path(dir, false)?;
    vet_entries(dir, true, until)
}

/// What a check that ran out of time says; [`start`] then answers with the
/// operation's timeout instead.
const OUT_OF_TIME: &str = "the time for this firewall operation was used up while checking";

/// The entries of `dir`, which has been vetted itself; `deep`: those of its
/// directories too. Given up at `until`.
fn vet_entries(dir: &Path, deep: bool, until: Instant) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    let cannot =
        |path: &Path, e: &dyn std::fmt::Display| format!("{} cannot be read: {e}", path.display());
    for entry in std::fs::read_dir(dir).map_err(|e| cannot(dir, &e))? {
        if Instant::now() >= until {
            return Err(format!("{OUT_OF_TIME} {}", dir.display()));
        }
        let path = entry.map_err(|e| cannot(dir, &e))?.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| cannot(&path, &e))?;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(format!("{} is a link", path.display()));
        }
        match unprotected(&path, Level::Own) {
            Ok(None) => {}
            Ok(Some(why)) => {
                return Err(format!(
                    "{} is not protected from non-administrators: {why}",
                    path.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "the security of {} cannot be read: {}",
                    path.display(),
                    e.message
                ));
            }
        }
        if deep && metadata.is_dir() {
            vet_entries(&path, true, until)?;
        }
    }
    Ok(())
}

/// What a shell is made of, checked again each time one is started: the
/// executable as in [`vet`], and everything it loads that this host names or
/// that lies beside it. For pwsh that is its whole installation (runtime,
/// modules and its machine-wide `powershell.config.json`); for Windows
/// PowerShell the entries of its folder. For both, every module of the
/// in-box module folder in System32, which is on the module path of both
/// and has the firewall module. A failure starts nothing.
///
/// Whoever cannot change any of it now cannot change it between this check
/// and the start either, which is what makes checking first enough.
///
/// Not checked: what Windows itself protects and this host trusts like
/// System32 (the .NET Framework, the system's own DLLs, HKLM), and the
/// profile of the SYSTEM account.
fn trusted(shell: &Shell, system32: &Path, until: Instant) -> Result<(), String> {
    vet(&shell.exe)?;
    match shell.kind {
        Kind::Pwsh => vet_tree(shell.home(), until)?,
        Kind::WindowsPowerShell => vet_entries(shell.home(), false, until)?,
    }
    vet_tree(&system32.join(r"WindowsPowerShell\v1.0\Modules"), until)
}

/// Where a shell keeps its temporary files: `SystemTemp`, which Windows
/// keeps for the SYSTEM account, or else the temporary folder of that
/// account's profile; either only if nobody but an administrator may change
/// it. Never `Windows\Temp`, where every user may create files.
fn temp(system32: &Path) -> Result<PathBuf, String> {
    let root = system32
        .parent()
        .ok_or_else(|| "the system directory has no parent".to_owned())?;
    let mut refused = Vec::new();
    for dir in [
        root.join("SystemTemp"),
        system32.join(r"config\systemprofile\AppData\Local\Temp"),
    ] {
        match vet_path(&dir, false) {
            Ok(()) => return Ok(dir),
            Err(why) => refused.push(why),
        }
    }
    Err(format!(
        "there is no protected folder for temporary files: {}",
        refused.join("; ")
    ))
}

// ---- The environment (section 4.3) ----

/// The whole environment of the shell: nothing of the host's own is passed
/// on, and no variable says where a profile is.
fn environment(
    shell: &Shell,
    system32: &Path,
    temp: &Path,
) -> Result<Vec<(String, OsString)>, String> {
    let root = system32
        .parent()
        .ok_or_else(|| "the system directory has no parent".to_owned())?;
    let inbox = system32.join(r"WindowsPowerShell\v1.0\Modules");
    let modules = match shell.kind {
        Kind::WindowsPowerShell => vec![inbox],
        Kind::Pwsh => vec![shell.home().join("Modules"), inbox],
    };
    let join = |paths: &[&Path]| {
        std::env::join_paths(paths).map_err(|e| format!("a path cannot be listed: {e}"))
    };
    let mut variables: Vec<(String, OsString)> = vec![
        ("ComSpec".into(), system32.join("cmd.exe").into_os_string()),
        // Nothing in the runtime's own tracing or profiling is switched on
        // from outside.
        ("COR_ENABLE_PROFILING".into(), "0".into()),
        ("CORECLR_ENABLE_PROFILING".into(), "0".into()),
        ("Path".into(), join(&[system32, shell.home()])?),
        ("POWERSHELL_TELEMETRY_OPTOUT".into(), "1".into()),
        ("POWERSHELL_UPDATECHECK".into(), "Off".into()),
        // Not redirected: turned off (about_Environment_Variables).
        ("PSModuleAnalysisCachePath".into(), "NUL".into()),
        (
            "PSModulePath".into(),
            join(&modules.iter().map(PathBuf::as_path).collect::<Vec<_>>())?,
        ),
        ("SystemRoot".into(), root.as_os_str().to_owned()),
        ("TEMP".into(), temp.as_os_str().to_owned()),
        ("TMP".into(), temp.as_os_str().to_owned()),
        ("windir".into(), root.as_os_str().to_owned()),
    ];
    // CreateProcessW wants the block sorted without regard to case.
    variables.sort_by_key(|(name, _)| name.to_ascii_uppercase());
    Ok(variables)
}

fn block(variables: &[(String, OsString)]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut out = Vec::new();
    for (name, value) in variables {
        out.extend(name.encode_utf16());
        out.push(u16::from(b'='));
        out.extend(value.encode_wide());
        out.push(0);
    }
    out.push(0);
    out
}

// ---- The script and its command line ----

/// The script as it is sent: without whole-line comments, indentation and
/// blank lines (it has no here-strings and no line continuations). The CI
/// operations exist only with the `ci-test-fixtures` feature.
fn script() -> String {
    #[cfg(feature = "ci-test-fixtures")]
    const CI: &str = include_str!("firewall_ci.ps1");
    #[cfg(not(feature = "ci-test-fixtures"))]
    const CI: &str = "";
    include_str!("firewall.ps1")
        .replace("#@ci", CI)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `-EncodedCommand`'s argument: the script as UTF-16LE, in base64.
fn encoded(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// The whole command line. Every argument is fixed; the path holds no quote
/// (a file name cannot).
fn command_line(shell: &Shell) -> String {
    format!(
        "\"{}\" -NoLogo -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy {} -EncodedCommand {}",
        shell.exe.display(),
        shell.options.policy,
        encoded(&script())
    )
}

/// A request as one line of pure ASCII JSON (anything else as `\uXXXX`), so
/// the shell's input encoding cannot alter it.
fn ascii_json(request: &Value) -> String {
    let text = request.to_string();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

// ---- The process ----

/// The attribute list of the shell's creation: the three handles it
/// inherits, and its mitigation policy.
struct Attributes {
    /// The list's storage; `u64` for its alignment.
    list: Vec<u64>,
    /// What the list points at, which must outlive it.
    _handles: Box<[HANDLE; 3]>,
    _policy: Box<u64>,
}
impl Attributes {
    fn new(handles: [HANDLE; 3], policy: u64) -> io::Result<Self> {
        use ::windows::Win32::System::Threading::{
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            UpdateProcThreadAttribute,
        };
        let mut size = 0usize;
        // SAFETY: the sizing call, which fails by design and sets `size`.
        let _ = unsafe { InitializeProcThreadAttributeList(None, 2, None, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = vec![0u64; size.div_ceil(8)];
        let handles = Box::new(handles);
        let policy = Box::new(policy);
        let pointer = LPPROC_THREAD_ATTRIBUTE_LIST(list.as_mut_ptr().cast());
        // SAFETY: the buffer has the size the sizing call asked for; the
        // handle array and the policy are boxed and kept beside the list,
        // so the pointers stored in the list stay valid while it is used.
        unsafe {
            InitializeProcThreadAttributeList(Some(pointer), 2, None, &mut size)?;
            UpdateProcThreadAttribute(
                pointer,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                size_of::<[HANDLE; 3]>(),
                None,
                None,
            )?;
            UpdateProcThreadAttribute(
                pointer,
                0,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                Some(std::ptr::from_ref::<u64>(&policy).cast()),
                size_of::<u64>(),
                None,
                None,
            )?;
        }
        Ok(Self {
            list,
            _handles: handles,
            _policy: policy,
        })
    }
    fn pointer(&mut self) -> ::windows::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
        ::windows::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST(
            self.list.as_mut_ptr().cast(),
        )
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        let pointer = self.pointer();
        // SAFETY: initialized in `new`, deleted once.
        unsafe { ::windows::Win32::System::Threading::DeleteProcThreadAttributeList(pointer) };
    }
}

/// A copy of `handle` the child can inherit; the handle itself is closed.
fn inheritable(handle: impl Into<OwnedHandle>) -> io::Result<OwnedHandle> {
    use ::windows::Win32::{
        Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
        System::Threading::GetCurrentProcess,
    };
    let handle: OwnedHandle = handle.into();
    let mut copy = HANDLE::default();
    // SAFETY: an open handle of this process, copied within it; the copy is
    // owned by the returned value.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            HANDLE(handle.as_raw_handle()),
            GetCurrentProcess(),
            &mut copy,
            0,
            true,
            DUPLICATE_SAME_ACCESS,
        )?;
        Ok(OwnedHandle::from_raw_handle(copy.0))
    }
}

/// What the shell's reader and writer threads report.
enum Event {
    Line(Vec<u8>),
    /// The request could not be written: it never reached the script.
    WriteFailed(io::Error),
    ReadFailed(String),
    /// The output ended: the shell is gone.
    Eof,
}

/// A running shell with the script in it.
struct Process {
    child: Child,
    /// The job the shell was started in.
    job: Arc<Job>,
    shell: Shell,
    /// To the writer thread, which owns the shell's input; dropping it
    /// closes the input, which ends the script.
    requests: Option<mpsc::Sender<String>>,
    events: mpsc::Receiver<Event>,
    /// The end of what the shell wrote to its error stream.
    errors: Arc<Mutex<Vec<u8>>>,
    idle_since: Instant,
    /// Served a request before.
    reused: bool,
}

/// Why a request failed.
struct Failure {
    error: WinError,
    /// The shell may serve again (the script refused the request).
    healthy: bool,
    /// The request reached the script, or may have.
    delivered: bool,
}

fn failed(what: impl std::fmt::Display) -> WinError {
    fault(reason::POWERSHELL_FAILED, None, what)
}

/// The answer of an operation whose time is up before anything was asked.
fn used_up() -> WinError {
    fault(
        reason::TIMEOUT,
        None,
        "the time for this firewall operation was used up; nothing more was asked of PowerShell",
    )
}

/// What an operation the host ended is told.
fn ended_by_host() -> WinError {
    failed(
        "the host ended PowerShell while this firewall operation ran; nothing more was asked of it",
    )
}

/// Set when a shell that must not run could not be confirmed ended; no
/// [`stop`] succeeds afterwards.
static UNCONFIRMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// CI only: how long a start takes before it creates the process.
#[cfg(feature = "ci-test-fixtures")]
static SLOW_START_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// CI only: make every later start take `time` longer.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_slow_start(time: Duration) {
    SLOW_START_MS.store(
        time.as_millis() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Start `shell` with the script, in `job`, for the operation of `budget`.
/// The checks before it take from the operation's time and end with it.
/// The process is created suspended and put in the job; it runs only if,
/// after that, the operation still has time and no [`stop`] has run since
/// it began. Otherwise it is ended before it executed anything.
fn start(shell: &Shell, job: &Arc<Job>, budget: Budget) -> Result<Process, WinError> {
    use ::windows::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
        STARTUPINFOEXW,
    };
    use ::windows::core::{PCWSTR, PWSTR};
    let system32 = system32().map_err(failed)?;
    // Chosen once, verified at every start: nothing is started on what was
    // true earlier.
    trusted(shell, &system32, budget.until).map_err(|why| {
        if why.starts_with(OUT_OF_TIME) {
            return used_up();
        }
        failed(format_args!(
            "{} is not started: {why}",
            shell.exe.display()
        ))
    })?;
    #[cfg(feature = "ci-test-fixtures")]
    std::thread::sleep(Duration::from_millis(
        SLOW_START_MS.load(std::sync::atomic::Ordering::Relaxed),
    ));
    if Instant::now() >= budget.until {
        return Err(used_up());
    }
    let temp = temp(&system32).map_err(failed)?;
    let variables = environment(shell, &system32, &temp).map_err(failed)?;
    let io = |e: io::Error| failed(format_args!("PowerShell could not be started: {e}"));

    let (input_read, input_write) = io::pipe().map_err(io)?;
    let (output_read, output_write) = io::pipe().map_err(io)?;
    let (error_read, error_write) = io::pipe().map_err(io)?;
    // The child's ends, as copies made for it; ours stay as they were made.
    let input_read = inheritable(input_read).map_err(io)?;
    let output_write = inheritable(output_write).map_err(io)?;
    let error_write = inheritable(error_write).map_err(io)?;
    let handles = [
        HANDLE(input_read.as_raw_handle()),
        HANDLE(output_write.as_raw_handle()),
        HANDLE(error_write.as_raw_handle()),
    ];
    let mut policy = MITIGATIONS;
    if shell.options.microsoft_only {
        policy |= MICROSOFT_ONLY;
    }
    let mut attributes = Attributes::new(handles, policy).map_err(io)?;

    let application = wide(shell.exe.as_os_str());
    let mut command_line = wide(std::ffi::OsStr::new(&command_line(shell)));
    let environment = block(&variables);
    let directory = wide(system32.as_os_str());
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.pointer();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer outlives the call and the command line is
    // mutable, as the call requires; `startup` is the extended structure
    // the flag announces, and its attribute list lives to the end of this
    // function; the returned handles are taken over below.
    unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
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
    }
    .map_err(|e| {
        failed(format_args!(
            "{} could not be started: {}",
            shell.exe.display(),
            e.message()
        ))
    })?;
    // SAFETY: the call returned both handles to us.
    let (child, thread) = unsafe {
        (
            Child::new(OwnedHandle::from_raw_handle(info.hProcess.0)),
            OwnedHandle::from_raw_handle(info.hThread.0),
        )
    };
    // The shell holds its own copies; with ours closed, each pipe ends when
    // the shell does.
    drop((input_read, output_write, error_write));
    // Suspended until it is in the job: it never runs outside it.
    job.assign(child.handle()).map_err(|e| {
        failed(format_args!(
            "PowerShell could not be placed in the host's job: {e}"
        ))
    })?;
    #[cfg(feature = "ci-test-fixtures")]
    LAST_PID.store(info.dwProcessId, std::sync::atomic::Ordering::Relaxed);
    // It is in the job now, so a stop from here on ends it with the job.
    // One that ran before, or time used up meanwhile: it never runs.
    let refused = if state().stops != budget.stops {
        Some(ended_by_host())
    } else if Instant::now() >= budget.until {
        Some(used_up())
    } else {
        None
    };
    if let Some(refused) = refused {
        child.end();
        if child
            .wait(Instant::now() + Duration::from_secs(2))
            .is_none()
        {
            UNCONFIRMED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        return Err(refused);
    }
    // SAFETY: the suspended main thread of the child.
    if unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) } == u32::MAX {
        let error = io(io::Error::last_os_error());
        child.end();
        if child
            .wait(Instant::now() + Duration::from_secs(2))
            .is_none()
        {
            UNCONFIRMED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        return Err(error);
    }
    drop(thread);

    let (events_tx, events) = mpsc::channel();
    let (requests, requests_rx) = mpsc::channel::<String>();
    let write_failed = events_tx.clone();
    let mut input = input_write;
    // A write that blocks (the script not reading) holds only this thread;
    // the caller's deadline still runs.
    let writer = std::thread::Builder::new()
        .name("etd-fw-ps-in".into())
        .spawn(move || {
            for line in requests_rx {
                let written = input
                    .write_all(line.as_bytes())
                    .and_then(|()| input.write_all(b"\n"))
                    .and_then(|()| input.flush());
                if let Err(e) = written {
                    let _ = write_failed.send(Event::WriteFailed(e));
                    return;
                }
            }
        });
    // Ends with the pipe: when the shell exits or is ended.
    let reader = std::thread::Builder::new()
        .name("etd-fw-ps-out".into())
        .spawn(move || {
            use std::io::BufRead;
            let mut reader = io::BufReader::new(output_read);
            loop {
                let mut line = Vec::new();
                let read = (&mut reader)
                    .take(MAX_OUTPUT + 1)
                    .read_until(b'\n', &mut line);
                let event = match read {
                    Ok(0) => Event::Eof,
                    Ok(_) if line.len() as u64 > MAX_OUTPUT => {
                        Event::ReadFailed("its answer is too large".into())
                    }
                    Ok(_) => Event::Line(line),
                    Err(e) => Event::ReadFailed(e.to_string()),
                };
                let last = !matches!(event, Event::Line(_));
                if events_tx.send(event).is_err() || last {
                    break;
                }
            }
        });
    let errors = Arc::new(Mutex::new(Vec::new()));
    let kept = errors.clone();
    let mut error_read = error_read;
    let collector = std::thread::Builder::new()
        .name("etd-fw-ps-err".into())
        .spawn(move || {
            let mut buffer = [0u8; 1024];
            while let Ok(n) = error_read.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
                kept.extend_from_slice(&buffer[..n]);
                let extra = kept.len().saturating_sub(MAX_ERROR_TEXT);
                kept.drain(..extra);
            }
        });
    if let Err(e) = writer.and(reader).and(collector) {
        // Dropping `child` ends the shell.
        return Err(io(e));
    }
    Ok(Process {
        child,
        job: job.clone(),
        shell: shell.clone(),
        requests: Some(requests),
        events,
        errors,
        idle_since: Instant::now(),
        reused: false,
    })
}

impl Process {
    /// `until`: when the answer must be there. The caller has checked that
    /// it is not reached yet, right before.
    fn call(&mut self, request: &Value, until: Instant) -> Result<Vec<Value>, Failure> {
        let broken = |error, delivered| Failure {
            error,
            healthy: false,
            delivered,
        };
        // A shell that ended while idle never sees the request.
        if self.child.wait(Instant::now()).is_some() {
            return Err(broken(failed("PowerShell ended while idle"), false));
        }
        let sent = self
            .requests
            .as_ref()
            .is_some_and(|requests| requests.send(ascii_json(request)).is_ok());
        if !sent {
            return Err(broken(failed("PowerShell's input is closed"), false));
        }
        let line = match self
            .events
            .recv_timeout(until.saturating_duration_since(Instant::now()))
        {
            Ok(Event::Line(line)) => line,
            Ok(Event::WriteFailed(e)) => {
                return Err(broken(
                    failed(format_args!("the request could not be written: {e}")),
                    false,
                ));
            }
            Ok(Event::ReadFailed(why)) => {
                return Err(broken(
                    failed(format_args!("PowerShell's answer could not be read: {why}")),
                    true,
                ));
            }
            Ok(Event::Eof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(broken(failed("PowerShell ended without an answer"), true));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(broken(
                    fault(
                        reason::TIMEOUT,
                        None,
                        "PowerShell did not answer in the time this firewall operation had and was ended; the outcome is indeterminate",
                    ),
                    true,
                ));
            }
        };
        let answer = String::from_utf8(line)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .filter(Value::is_object);
        let Some(mut answer) = answer else {
            return Err(broken(
                failed("PowerShell printed something that is not an answer"),
                true,
            ));
        };
        if let Some(message) = answer["error"].as_str() {
            return Err(Failure {
                error: WinError::new(1, message.trim()),
                healthy: true,
                delivered: true,
            });
        }
        answer["result"]
            .as_array_mut()
            .map(std::mem::take)
            .ok_or_else(|| broken(failed("PowerShell's answer has no result"), true))
    }

    /// End a shell that cannot serve any more; the error is completed with
    /// what the shell wrote to its error stream.
    fn discard(mut self, error: WinError) -> WinError {
        self.requests = None;
        let exit = {
            self.child.end();
            self.child.wait(Instant::now() + Duration::from_secs(2))
        };
        // The collector ends with the shell; give it a moment to finish.
        std::thread::sleep(Duration::from_millis(50));
        let text =
            String::from_utf8_lossy(&self.errors.lock().unwrap_or_else(PoisonError::into_inner))
                .trim()
                .to_owned();
        // Not the marker of a serialized error stream.
        let first = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with("#< CLIXML"))
            .unwrap_or("");
        match (exit, first) {
            (None, _) => failed(format_args!(
                "{}; and PowerShell could not be confirmed ended",
                error.message
            )),
            (_, "") => error,
            (_, first) => WinError::new(error.code, format!("{} ({first})", error.message)),
        }
    }
}

/// The idle shell, and the job every shell of this host runs in.
#[derive(Default)]
struct State {
    idle: Option<Process>,
    job: Option<Arc<Job>>,
    reaper: bool,
    /// How often [`stop`] ran.
    stops: u64,
}
static STATE: Mutex<State> = Mutex::new(State {
    idle: None,
    job: None,
    reaper: false,
    stops: 0,
});

/// What one operation may still ask of a shell: until when, and only while
/// no [`stop`] has run since the operation began. An operation the host
/// ended, or whose time is up, starts no shell and sends no request.
#[derive(Debug, Clone, Copy)]
pub(super) struct Budget {
    until: Instant,
    stops: u64,
}
impl Budget {
    /// For an operation beginning now that must be over by `until`.
    pub(super) fn until(until: Instant) -> Self {
        Self {
            until,
            stops: state().stops,
        }
    }
}

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(feature = "ci-test-fixtures")]
static LAST_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// CI only: the process id of the shell started last.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn last_pid() -> u32 {
    LAST_PID.load(std::sync::atomic::Ordering::Relaxed)
}

/// Ends the idle shell once it has been idle for [`IDLE`].
fn start_reaper(shared: &mut State) {
    if shared.reaper {
        return;
    }
    shared.reaper = std::thread::Builder::new()
        .name("etd-fw-ps-idle".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let expired = {
                    let mut state = state();
                    if state
                        .idle
                        .as_ref()
                        .is_some_and(|p| p.idle_since.elapsed() >= IDLE)
                    {
                        state.idle.take()
                    } else {
                        None
                    }
                };
                // Dropped outside the lock: closing its input ends the
                // script, and the shell is ended if it has not.
                drop(expired);
            }
        })
        .is_ok();
}

/// The idle shell if it is `shell`'s, or a new one; neither after a
/// [`stop`] since the operation of `budget` began. The state's lock is held
/// only to look: a start, with its checks, runs outside it, so a `stop`
/// never waits for one ([`start`] says how the two meet).
fn checkout(shell: &Shell, budget: Budget) -> Result<Process, WinError> {
    let job = {
        let mut state = state();
        if state.stops != budget.stops {
            return Err(ended_by_host());
        }
        // The idle shell of another kind or with other options (CI only)
        // is ended by this drop.
        if let Some(mut process) = state.idle.take()
            && process.shell == *shell
        {
            process.reused = true;
            return Ok(process);
        }
        let job = match &state.job {
            Some(job) => job.clone(),
            None => {
                let job = Arc::new(Job::new().map_err(|e| {
                    failed(format_args!(
                        "the job for PowerShell could not be made: {e}"
                    ))
                })?);
                state.job = Some(job.clone());
                job
            }
        };
        start_reaper(&mut state);
        job
    };
    start(shell, &job, budget)
}

/// Keep `process` for the next request, unless [`stop`] ended its job
/// meanwhile.
fn checkin(mut process: Process) {
    process.idle_since = Instant::now();
    let mut state = state();
    if state
        .job
        .as_ref()
        .is_some_and(|job| Arc::ptr_eq(job, &process.job))
    {
        state.idle = Some(process);
    }
}

/// What the script said no to, or what went wrong around it.
pub(super) enum Refusal {
    /// The script's own message.
    Script(String),
    Failed(WinError),
}

/// One request to `shell`, started if there is none, within `budget`: to
/// be answered by the end of the operation it belongs to, after which
/// nothing is asked of a shell any more, and not at all once the host has
/// ended its shells. A request that never reached a reused
/// shell (it had ended while idle) is given once to a new one, within the
/// same time; nothing else is repeated.
pub(super) fn request(
    shell: &Shell,
    request: &Value,
    budget: Budget,
) -> Result<Vec<Value>, Refusal> {
    let mut retried = false;
    loop {
        if Instant::now() >= budget.until {
            return Err(Refusal::Failed(used_up()));
        }
        let mut process = checkout(shell, budget).map_err(Refusal::Failed)?;
        // Checking and starting a shell took from the same time: the
        // request goes out only if some is left, and has only that.
        if Instant::now() >= budget.until {
            checkin(process);
            return Err(Refusal::Failed(used_up()));
        }
        match process.call(request, budget.until) {
            Ok(rows) => {
                checkin(process);
                return Ok(rows);
            }
            Err(Failure {
                error,
                healthy: true,
                ..
            }) => {
                checkin(process);
                return Err(Refusal::Script(error.message));
            }
            Err(Failure {
                error, delivered, ..
            }) => {
                let reused = process.reused;
                let error = process.discard(error);
                if delivered || !reused || retried {
                    return Err(Refusal::Failed(error));
                }
                retried = true;
            }
        }
    }
}

/// End every shell of this host now: the idle one, and one in the middle of
/// a request (whose caller then hears that it ended). An operation that was
/// under way asks nothing more of a shell; the next operation starts a new
/// one in a new job. `Ok`: the job is known to have no process left. `Err`:
/// that could not be confirmed; a host must then not pass on a lock it
/// holds.
///
/// It waits for no start: the state's lock is never held across one. A
/// shell being started meanwhile is not in this count if it joins the job
/// later; it is then ended by its own start before it runs, and the call
/// that started it is still in flight for the host until that is done.
pub(super) fn stop() -> Result<(), WinError> {
    let (idle, job) = {
        let mut state = state();
        state.stops += 1;
        (state.idle.take(), state.job.take())
    };
    let unconfirmed = |why: &dyn std::fmt::Display| {
        failed(format_args!(
            "PowerShell could not be confirmed ended: {why}"
        ))
    };
    if UNCONFIRMED.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(unconfirmed(&"a shell that was refused did not end"));
    }
    let Some(job) = job else {
        return Ok(());
    };
    let ended = job.terminate();
    drop(idle);
    ended.map_err(|e| unconfirmed(&e))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match job.active() {
            Ok(0) => return Ok(()),
            Ok(n) if Instant::now() >= deadline => {
                return Err(unconfirmed(&format_args!("{n} of its processes still run")));
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(unconfirmed(&e)),
        }
    }
}

// ---- The two operations (section 4.4) ----

fn field(value: &Value) -> Field {
    match value {
        Value::Null => Field::Null,
        Value::String(text) if text.encode_utf16().count() <= MAX_TEXT => Field::Text(text.clone()),
        _ => Field::Bad,
    }
}

/// One row of the script's `rules` answer as the native path's [`Seen`].
/// `scoped`: the ids (lower case) the registry says belong to a package or
/// a user.
fn seen_of(row: &Value, scoped: &HashSet<String>) -> Seen {
    let id = field(&row["id"]);
    let owned = row["owner"].as_str().is_some_and(|o| !o.is_empty());
    let listed = id
        .text()
        .is_some_and(|id| scoped.contains(&id.to_lowercase()));
    let group = match field(&row["group"]) {
        Field::Text(text) if text.is_empty() => Field::Null,
        other => other,
    };
    let application = if row["bad"] == true {
        Field::Bad
    } else {
        match field(&row["program"]) {
            // The cmdlet's word for no application condition.
            Field::Text(text) if text == "Any" => Field::Null,
            other => other,
        }
    };
    let number = |key: &str| row[key].as_u64();
    Seen {
        // A status that is not a number reads as 0: outside the
        // enumeration, never usable.
        status: number("status")
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0),
        id,
        name: field(&row["name"]),
        group,
        application,
        direction: number("direction")
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(0),
        scoped: owned || listed,
    }
}

/// Every rule of the persistent store, through the cmdlets. `recorded`: the
/// rule the caller has on record, whose application condition is read too.
pub(super) fn seen(
    shell: &Shell,
    recorded: &[&str],
    stored: &dyn Stored,
    budget: Budget,
) -> Result<Vec<Seen>, ListError> {
    let scoped: HashSet<String> = stored
        .all()
        .map_err(ListError::Fault)?
        .into_iter()
        .filter(|(_, value)| match value {
            StoredValue::Text(text) => {
                let text = text.to_lowercase();
                text.contains("|apppkgid=") || text.contains("|luown=")
            }
            _ => false,
        })
        .map(|(id, _)| id.to_lowercase())
        .collect();
    let rows = match request(
        shell,
        &json!({"op": "rules", "id": recorded.first()}),
        budget,
    ) {
        Ok(rows) => rows,
        Err(Refusal::Script(message)) => {
            return Err(ListError::Fault(failed(format_args!(
                "the firewall rules could not be listed: {}",
                message.lines().next().unwrap_or("")
            ))));
        }
        Err(Refusal::Failed(e)) => return Err(ListError::Fault(e)),
    };
    Ok(rows.iter().map(|row| seen_of(row, &scoped)).collect())
}

/// Delete the rule of `c`, which the script checks once more.
pub(super) fn delete(shell: &Shell, c: &Credential, budget: Budget) -> Result<(), WinError> {
    let (program, direction) = match &c.program {
        Some((program, direction)) => (Some(program.as_str()), Some(direction.as_str())),
        None => (None, None),
    };
    let request_ = json!({
        "op": "delete", "id": c.id, "name": c.name, "group": c.group,
        "program": program, "direction": direction,
    });
    match request(shell, &request_, budget) {
        Ok(_) => Ok(()),
        Err(Refusal::Script(message)) => {
            let first = message.lines().next().unwrap_or("").trim();
            Err(match first.strip_prefix("changed:") {
                Some(why) => fault(
                    reason::RULE_CHANGED,
                    Some(&c.name),
                    format_args!("{}; not deleted", why.trim()),
                ),
                None => fault(
                    reason::POWERSHELL_FAILED,
                    Some(&c.name),
                    format_args!("the rule could not be removed: {first}"),
                ),
            })
        }
        Err(Refusal::Failed(e)) => Err(e),
    }
}

/// CI only: a request of the fixtures' own (`diagnostics`, `hold`).
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_request(
    shell: &Shell,
    request_: &Value,
    budget: Budget,
) -> Result<Vec<Value>, WinError> {
    request(shell, request_, budget).map_err(|refusal| match refusal {
        Refusal::Script(message) => failed(message),
        Refusal::Failed(e) => e,
    })
}

/// CI only: the candidate of `kind`, vetted like any, whatever the order,
/// with the product's options unless `spec` names others
/// (`microsoft_only`, `policy`).
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_shell(kind: Kind, spec: &Value) -> Result<Shell, String> {
    let mut options = Options::of(kind);
    if let Some(on) = spec["microsoft_only"].as_bool() {
        options.microsoft_only = on;
    }
    if let Some(policy) = spec["policy"].as_str() {
        options.policy = policy.to_owned();
    }
    for candidate in candidates().into_iter().flatten() {
        let (found, exe) = candidate;
        if found == kind {
            vet(&exe)?;
            let version = super::check::file_version(&exe).ok();
            return Ok(Shell {
                kind,
                exe,
                version,
                options,
            });
        }
    }
    Err("no such shell on this machine".into())
}

/// CI only: which shells the product starts under a user's elevated token.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_session_form(kind: Kind) -> bool {
    kind.session_form()
}

/// CI only: [`vet`] of any path.
#[cfg(feature = "ci-test-fixtures")]
pub(super) fn ci_vet(exe: &Path) -> Result<(), String> {
    vet(exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_folders_are_numbers_highest_first() {
        let names = ["7", "7-preview", "10", "6", "x", "", "8.1", "+9", "07"];
        assert_eq!(
            ordered(names.iter().map(|s| (*s).to_owned())),
            ["10", "07", "7", "6"]
        );
    }

    #[test]
    fn only_adding_is_let_through_and_only_above() {
        // Modify, as Users have it on a folder they may write.
        assert!(writes(0x0013_01BF, Level::Own));
        assert!(writes(0x0013_01BF, Level::Above));
        // Read and execute.
        assert!(!writes(0x0012_00A9, Level::Own));
        assert!(!writes(0x0012_00A9, Level::Above));
        // "Create folders", as every user has it at a drive's root.
        assert!(writes(0x0004, Level::Own));
        assert!(!writes(0x0004, Level::Above));
        // Create files and folders: adding, and nothing else.
        assert!(writes(0x0006, Level::Own));
        assert!(!writes(0x0006, Level::Above));
        // What Users have on ProgramData: those, and write attributes and
        // extended attributes, which are not adding.
        assert!(writes(0x0116, Level::Above));
        assert!(writes(0x0010, Level::Above) && writes(0x0100, Level::Above));
        // Taking an entry away or changing the security never is.
        for right in [0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000, 0x4000_0000] {
            assert!(writes(right, Level::Above), "{right:#x}");
        }
    }

    #[test]
    fn a_path_is_a_drive_path_with_nothing_to_resolve() {
        assert_eq!(
            chain(Path::new(r"C:\a\b.exe")).unwrap(),
            [
                PathBuf::from(r"C:\"),
                PathBuf::from(r"C:\a"),
                PathBuf::from(r"C:\a\b.exe")
            ]
        );
        for bad in [
            r"a\b.exe",
            r"\a\b.exe",
            r"C:a\b.exe",
            r"\\server\share\b.exe",
            r"\\?\C:\a\b.exe",
            r"C:\a\..\b.exe",
            r"C:\",
        ] {
            assert!(chain(Path::new(bad)).is_err(), "{bad}");
        }
    }

    fn shell(kind: Kind, exe: &str) -> Shell {
        Shell {
            kind,
            exe: PathBuf::from(exe),
            version: Some("7.5.2.500".into()),
            options: Options::of(kind),
        }
    }

    fn value<'a>(variables: &'a [(String, OsString)], name: &str) -> Option<&'a OsString> {
        variables.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    #[test]
    fn the_environment_is_fixed_and_sorted() {
        let system32 = Path::new(r"C:\Windows\System32");
        let old = shell(
            Kind::WindowsPowerShell,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );
        let temp = Path::new(r"C:\Windows\SystemTemp");
        let variables = environment(&old, system32, temp).unwrap();
        let mut names: Vec<&str> = variables.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "CORECLR_ENABLE_PROFILING",
                "COR_ENABLE_PROFILING",
                "ComSpec",
                "POWERSHELL_TELEMETRY_OPTOUT",
                "POWERSHELL_UPDATECHECK",
                "PSModuleAnalysisCachePath",
                "PSModulePath",
                "Path",
                "SystemRoot",
                "TEMP",
                "TMP",
                "windir",
            ]
        );
        assert_eq!(
            value(&variables, "PSModulePath").unwrap(),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"
        );
        assert_eq!(
            value(&variables, "Path").unwrap(),
            r"C:\Windows\System32;C:\Windows\System32\WindowsPowerShell\v1.0"
        );
        assert_eq!(value(&variables, "TEMP").unwrap(), r"C:\Windows\SystemTemp");
        assert_eq!(value(&variables, "TMP").unwrap(), r"C:\Windows\SystemTemp");

        let new = shell(Kind::Pwsh, r"C:\Program Files\PowerShell\7\pwsh.exe");
        let variables = environment(&new, system32, temp).unwrap();
        assert_eq!(
            value(&variables, "PSModulePath").unwrap(),
            r"C:\Program Files\PowerShell\7\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules"
        );
        // Nothing says where a profile is.
        for name in ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEPATH"] {
            assert!(value(&variables, name).is_none(), "{name}");
        }
        let sorted: Vec<String> = variables
            .iter()
            .map(|(n, _)| n.to_ascii_uppercase())
            .collect();
        assert!(sorted.is_sorted());
        // The block: name=value, each ended by a NUL, and one more.
        let block = block(&variables);
        assert_eq!(&block[block.len() - 2..], [0, 0]);
        assert_eq!(
            block.iter().filter(|u| **u == 0).count(),
            variables.len() + 1
        );
    }

    #[test]
    fn the_command_line_is_fixed_and_fits() {
        let new = shell(Kind::Pwsh, r"C:\Program Files\PowerShell\7\pwsh.exe");
        let line = command_line(&new);
        assert!(line.starts_with(
            "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy RemoteSigned -EncodedCommand "
        ));
        let old = shell(
            Kind::WindowsPowerShell,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );
        assert!(command_line(&old).contains(" -ExecutionPolicy AllSigned -EncodedCommand "));
        assert!(Options::of(Kind::WindowsPowerShell).microsoft_only);
        assert!(!Options::of(Kind::Pwsh).microsoft_only);
        // CreateProcessW takes 32767 characters; a long path fits too.
        assert!(line.len() + 260 < 32767, "{}", line.len());
        let script = script();
        assert!(!script.contains("#@ci"));
        assert!(script.contains("'rules'") && script.contains("'delete'"));
        assert_eq!(
            script.contains("'diagnostics'"),
            cfg!(feature = "ci-test-fixtures")
        );
        assert!(!script.lines().any(|line| line.starts_with('#')));
    }

    /// Past the end of its operation nothing is asked of a shell, and none
    /// is started.
    #[test]
    fn nothing_is_asked_after_the_operation_s_time() {
        let shell = shell(Kind::Pwsh, r"C:\Program Files\PowerShell\7\pwsh.exe");
        let over = Budget::until(Instant::now());
        let Err(Refusal::Failed(e)) = request(&shell, &json!({"op": "delete"}), over) else {
            panic!("a request was made")
        };
        assert!(e.message.starts_with("fw_timeout"), "{}", e.message);
        assert!(state().job.is_none() && state().idle.is_none());
    }

    /// An operation under way when the host ends its shells asks nothing
    /// more, and starts none; the next operation may.
    #[test]
    fn nothing_is_asked_once_the_host_ended_its_shells() {
        let shell = shell(Kind::Pwsh, r"C:\Program Files\PowerShell\7\pwsh.exe");
        let budget = Budget::until(Instant::now() + Duration::from_secs(60));
        // Nothing runs: there is nothing to end, and that is known.
        stop().unwrap();
        let Err(Refusal::Failed(e)) = request(&shell, &json!({"op": "delete"}), budget) else {
            panic!("a request was made")
        };
        assert!(
            e.message.starts_with("fw_powershell_failed") && e.message.contains("the host ended"),
            "{}",
            e.message
        );
        assert!(state().job.is_none() && state().idle.is_none());
        assert_eq!(
            Budget::until(Instant::now()).stops,
            budget.stops + 1,
            "the next operation begins after the stop"
        );
    }

    #[test]
    fn base64_is_the_standard_one() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
        assert_eq!(encoded("a"), "YQA=");
    }

    #[test]
    fn requests_are_ascii_lines() {
        let line = ascii_json(&json!({"name": "防火墙 \u{1F525}\n", "id": "a'q\\b\"c"}));
        assert!(line.is_ascii() && !line.contains('\n'), "{line}");
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["name"],
            "防火墙 \u{1F525}\n"
        );
    }

    #[test]
    fn a_row_is_read_like_a_rule_of_the_native_path() {
        let scoped: HashSet<String> = ["{pkg}".to_owned()].into();
        let row = json!({"id":"{A}","name":"EasyTier x","group":"","direction":1,
            "status":65536,"owner":null,"program":"Any","bad":false});
        let seen = seen_of(&row, &scoped);
        assert!(seen.usable() && seen.readable() && !seen.scoped);
        assert_eq!(seen.group, Field::Null);
        assert_eq!(seen.application, Field::Null);

        let program = json!({"id":"{B}","name":"n","group":"g","direction":2,
            "status":131072,"owner":"","program":"C:\\x\\core.exe","bad":false});
        let seen = seen_of(&program, &scoped);
        assert!(seen.usable() && seen.readable());
        assert_eq!(seen.application.text(), Some(r"C:\x\core.exe"));
        assert_eq!(seen.group.text(), Some("g"));

        // A package's or a user's rule, by the cmdlet or by the registry.
        let owned = json!({"id":"{C}","name":"EasyTier x","direction":1,"status":65536,
            "owner":"S-1-5-21-1-2-3-1001"});
        assert!(seen_of(&owned, &scoped).scoped);
        let listed = json!({"id":"{PKG}","name":"EasyTier x","direction":1,"status":65536});
        assert!(seen_of(&listed, &scoped).scoped);

        // What cannot be relied on is never usable or readable.
        let failed = json!({"id":"{D}","name":"n","direction":1,"status":65536,"bad":true});
        assert!(!seen_of(&failed, &scoped).readable());
        let no_status = json!({"id":"{E}","name":"n","direction":1,"status":null});
        assert!(!seen_of(&no_status, &scoped).usable());
        let odd = json!({"id":7,"name":"n","direction":"Inbound","status":65536});
        assert!(!seen_of(&odd, &scoped).readable());
        let error = json!({"id":"{F}","name":"n","direction":1,"status":0x0008_0001});
        assert!(!seen_of(&error, &scoped).usable());
    }

    #[test]
    fn a_crashed_check_leads_to_powershell_only_in_the_service() {
        for form in [HostToken::Elevated, HostToken::Standard] {
            let refused = choose(form, true).unwrap_err();
            assert!(refused.contains("only in the system service"), "{refused}");
        }
    }

    #[test]
    fn the_shell_is_named_for_the_user() {
        assert_eq!(
            shell(Kind::Pwsh, r"C:\Program Files\PowerShell\7\pwsh.exe").to_string(),
            r"pwsh 7.5.2, C:\Program Files\PowerShell\7\pwsh.exe"
        );
        assert_eq!(
            shell(
                Kind::WindowsPowerShell,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            )
            .to_string(),
            r"Windows PowerShell, C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
    }
}
