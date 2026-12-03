//! The elevated clean-up's result for the unelevated UI (topic#51 msg#2333,
//! msg#2337, msg#2338): `%ProgramData%\EasyTierDesk.results\<SID>.json`.
//!
//! The directory is created like a session root (owner Administrators,
//! protected DACL granting only SYSTEM and Administrators), so the
//! unelevated user can neither create, rename, link nor replace anything in
//! it. Each file is created in place with `CREATE_NEW` and its full
//! descriptor (owner Administrators; SYSTEM and Administrators full, the
//! file's own SID read-only), so even a write cut short leaves a conforming
//! file the UI then fails to parse. The UI reaches the file through the
//! default traverse privilege; it never needs to list the directory.
//!
//! An existing directory that does not conform (another user may create
//! folders under `%ProgramData%`) is never repaired or written into: the
//! writer refuses, and the UI falls back to its exit-code text.
use super::*;
use ::windows::Win32::{
    Foundation::GENERIC_WRITE,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetSecurityDescriptorControl, SE_DACL_PROTECTED,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle,
    },
};
use std::{
    io::{Read as _, Write as _},
    os::windows::{
        fs::{MetadataExt as _, OpenOptionsExt as _},
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
};

const RESULTS_DIR: &str = "EasyTierDesk.results";
/// The longest result accepted, written or read.
pub const RESULT_LIMIT: usize = 64 * 1024;
const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// FILE_ALL_ACCESS.
const FILE_ALL: u32 = 0x001F_01FF;
/// FILE_GENERIC_READ.
const FILE_READ: u32 = 0x0012_0089;
/// FILE_ATTRIBUTE_REPARSE_POINT.
const REPARSE: u32 = 0x400;

fn results_dir() -> io::Result<PathBuf> {
    Ok(program_data()?.join(RESULTS_DIR))
}

fn result_name(sid: &str) -> io::Result<String> {
    if !super::session::valid_sid(sid) || sid == SYSTEM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a clean-up result is kept only for a user's SID",
        ));
    }
    Ok(format!("{sid}.json"))
}

/// One access-allowed entry of a DACL, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ace {
    kind: u8,
    mask: u32,
    sid: String,
}

/// What a result file's descriptor must be, exactly: owner SYSTEM or
/// Administrators (never the user, who would hold WRITE_DAC through
/// ownership), a protected DACL, and exactly SYSTEM full, Administrators
/// full and `sid` read, nothing else.
fn result_file_conforms(owner: &str, protected: bool, aces: &[Ace], sid: &str) -> bool {
    let allowed =
        |ace: &Ace, who: &str, mask: u32| ace.kind == 0 && ace.sid == who && ace.mask == mask;
    matches!(owner, SYSTEM | ADMINISTRATORS)
        && protected
        && aces.len() == 3
        && aces.iter().any(|ace| allowed(ace, SYSTEM, FILE_ALL))
        && aces
            .iter()
            .any(|ace| allowed(ace, ADMINISTRATORS, FILE_ALL))
        && aces.iter().any(|ace| allowed(ace, sid, FILE_READ))
}

/// What the reader accepts (opus msg#2353 m3): the written descriptor for
/// this SID exactly, and a single link (not a hard link to another file).
fn readable_result(owner: &str, protected: bool, aces: &[Ace], sid: &str, links: u32) -> bool {
    links == 1 && result_file_conforms(owner, protected, aces, sid)
}

/// The number of links of an open file.
pub(in crate::service) fn links(file: &File) -> io::Result<u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: a live file handle and an owned output structure.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(other)?;
    Ok(info.nNumberOfLinks)
}

/// Owner, DACL-protected flag and entries of an open file.
fn descriptor(file: &File) -> io::Result<(String, bool, Vec<Ace>)> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a live file handle and owned out pointers; the descriptor the
    // call allocates is released by `Allocation`, and `owner` and `dacl`
    // point into it and are only read while it lives.
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
        .ok()
        .map_err(other)?;
        let _allocation = Allocation(HLOCAL(sd.0));
        let mut control = 0u16;
        let mut revision = 0u32;
        GetSecurityDescriptorControl(sd, &mut control, &mut revision).map_err(other)?;
        let owner = sid_text(owner)?;
        let mut aces = Vec::new();
        if !dacl.is_null() {
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ptr = std::ptr::null_mut();
                GetAce(dacl, index, &mut ptr).map_err(other)?;
                let header = &*ptr.cast::<::windows::Win32::Security::ACE_HEADER>();
                if header.AceType != 0
                    || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
                {
                    aces.push(Ace {
                        kind: header.AceType,
                        mask: 0,
                        sid: String::new(),
                    });
                    continue;
                }
                let ace = &*ptr.cast::<ACCESS_ALLOWED_ACE>();
                aces.push(Ace {
                    kind: 0,
                    mask: ace.Mask,
                    sid: sid_text(PSID((&raw const ace.SidStart).cast_mut().cast()))?,
                });
            }
        }
        Ok((owner, control & SE_DACL_PROTECTED.0 != 0, aces))
    }
}

/// Open a new file with its final security descriptor in the create operation.
fn create_new_with_descriptor(path: &Path, sddl: &str) -> io::Result<File> {
    use std::os::windows::ffi::OsStrExt as _;
    if path.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a NUL-terminated SDDL string and an owned out pointer; the
    // descriptor is released by `Allocation` after CreateFileW copied it.
    // The returned handle is owned here and closed by `OwnedHandle`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(other)?;
        let _allocation = Allocation(HLOCAL(sd.0));
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let handle = CreateFileW(
            &HSTRING::from(path.as_os_str()),
            GENERIC_WRITE.0 | READ_CONTROL,
            ::windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(0),
            Some(&attrs),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        .map_err(|error| io::Error::from_raw_os_error(error.code().0 & 0xffff))?;
        Ok(File::from(OwnedHandle::from_raw_handle(handle.0)))
    }
}

/// Create a new WireGuard export as the interactive user. The caller receives a
/// writable handle only after this file system confirms the user-only DACL.
pub fn create_private_export(path: &Path) -> io::Result<File> {
    let user = current_sid()?;
    let file = create_new_with_descriptor(path, &format!("O:{user}D:P(A;;FA;;;{user})"))?;
    let (owner, protected, aces) = descriptor(&file)?;
    if owner != user
        || !protected
        || !matches!(aces.as_slice(), [ace]
        if ace.kind == 0 && ace.mask == FILE_ALL && ace.sid == user)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file system did not apply owner-only permissions",
        ));
    }
    Ok(file)
}

/// The results directory, created protected if missing; an existing one is
/// used only if it conforms (a real directory, owner SYSTEM or
/// Administrators, a protected DACL granting only them).
fn ensure_results_dir(dir: &Path) -> io::Result<()> {
    super::session::ensure_protected(dir)
}

/// Write the current (elevated, not SYSTEM) user's clean-up result,
/// replacing the previous one. Delete, then create in place with the full
/// descriptor; the descriptor is read back and checked before the content
/// is written.
pub(in crate::service) fn write_cleanup_result(content: &[u8]) -> io::Result<()> {
    if content.len() > RESULT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "clean-up result too long",
        ));
    }
    if !elevated()? {
        return Err(denied());
    }
    let sid = current_sid()?;
    let name = result_name(&sid)?;
    let dir = results_dir()?;
    ensure_results_dir(&dir)?;
    let path = dir.join(name);
    match fs::remove_file(&path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let sddl = format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})");
    let file = create_new_with_descriptor(&path, &sddl)?;
    let (owner, protected, aces) = descriptor(&file)?;
    if !result_file_conforms(&owner, protected, &aces, &sid) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(denied());
    }
    let mut file = file;
    file.write_all(content)?;
    file.flush()
}

/// READ_CONTROL: the right to read the owner and DACL.
const READ_CONTROL: u32 = 0x0002_0000;

/// The current user's clean-up result, as the unelevated UI reads it: the
/// path from HKLM, the file opened without following a reparse point and
/// read-only, then required, on the handle, to be a regular file with one
/// link and exactly the descriptor the writer gives it for this SID, and
/// at most [`RESULT_LIMIT`] bytes (checked while reading).
pub fn read_cleanup_result() -> io::Result<Vec<u8>> {
    let sid = current_sid()?;
    let path = results_dir()?.join(result_name(&sid)?);
    let file = OpenOptions::new()
        .read(true)
        .share_mode(0x1) // FILE_SHARE_READ
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & REPARSE != 0 {
        return Err(denied());
    }
    let (owner, protected, aces) = descriptor(&file)?;
    if !readable_result(&owner, protected, &aces, &sid, links(&file)?) {
        return Err(denied());
    }
    let mut content = Vec::new();
    file.take(RESULT_LIMIT as u64 + 1)
        .read_to_end(&mut content)?;
    if content.len() > RESULT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clean-up result too long",
        ));
    }
    Ok(content)
}

/// Remove the results directory (uninstall and purge). One that is not ours
/// (a reparse point, another owner, an unprotected DACL) is left untouched:
/// it holds nothing we wrote. Ours is removed whole; `remove_dir_all` does
/// not follow links inside it.
pub(in crate::service) fn remove_cleanup_results() -> io::Result<()> {
    let dir = results_dir()?;
    let metadata = match fs::symlink_metadata(&dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() || metadata.file_attributes() & REPARSE != 0 {
        tracing::warn!(path = %dir.display(), "not a results directory of ours; left in place");
        return Ok(());
    }
    if let Err(error) = super::session::validate_protected(&dir) {
        tracing::warn!(path = %dir.display(), %error, "results directory does not conform; left in place");
        return Ok(());
    }
    fs::remove_dir_all(&dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1-2-3-1001";

    fn ace(sid: &str, mask: u32) -> Ace {
        Ace {
            kind: 0,
            mask,
            sid: sid.into(),
        }
    }

    fn exact() -> Vec<Ace> {
        vec![
            ace(SYSTEM, FILE_ALL),
            ace(ADMINISTRATORS, FILE_ALL),
            ace(USER, FILE_READ),
        ]
    }

    #[test]
    fn new_private_export_grants_only_the_current_user_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.conf");
        let file = create_private_export(&path).unwrap();
        let user = current_sid().unwrap();
        assert_eq!(
            descriptor(&file).unwrap(),
            (user.clone(), true, vec![ace(&user, FILE_ALL)])
        );
        drop(file);
        assert_eq!(
            create_private_export(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn the_written_descriptor_conforms() {
        assert!(result_file_conforms(ADMINISTRATORS, true, &exact(), USER));
        assert!(result_file_conforms(SYSTEM, true, &exact(), USER));
    }

    #[test]
    fn anything_else_does_not() {
        // The user as owner: WRITE_DAC through ownership.
        assert!(!result_file_conforms(USER, true, &exact(), USER));
        // Inherited, not protected.
        assert!(!result_file_conforms(ADMINISTRATORS, false, &exact(), USER));
        // Read for another SID.
        assert!(!result_file_conforms(
            ADMINISTRATORS,
            true,
            &exact(),
            "S-1-5-21-1-2-3-1002"
        ));
        // More than read for the user.
        let mut wider = exact();
        wider[2].mask = FILE_READ | 0x2;
        assert!(!result_file_conforms(ADMINISTRATORS, true, &wider, USER));
        // An extra entry: Users, Owner Rights, Everyone.
        for extra in ["S-1-5-32-545", "S-1-3-4", "S-1-1-0"] {
            let mut more = exact();
            more.push(ace(extra, FILE_READ));
            assert!(
                !result_file_conforms(ADMINISTRATORS, true, &more, USER),
                "{extra}"
            );
        }
        // A deny entry in place of one of them.
        let mut deny = exact();
        deny[0].kind = 1;
        assert!(!result_file_conforms(ADMINISTRATORS, true, &deny, USER));
        // One missing.
        assert!(!result_file_conforms(
            ADMINISTRATORS,
            true,
            &exact()[..2],
            USER
        ));
    }

    #[test]
    fn the_reader_wants_the_written_descriptor_and_one_link() {
        assert!(readable_result(ADMINISTRATORS, true, &exact(), USER, 1));
        // A hard link to another file.
        assert!(!readable_result(ADMINISTRATORS, true, &exact(), USER, 2));
        // A file owned by SYSTEM with another DACL (any system file).
        let system_file = vec![
            ace(SYSTEM, FILE_ALL),
            ace(ADMINISTRATORS, FILE_ALL),
            ace("S-1-5-32-545", FILE_READ),
        ];
        assert!(!readable_result(SYSTEM, true, &system_file, USER, 1));
        // Another user's result.
        assert!(!readable_result(
            ADMINISTRATORS,
            true,
            &exact(),
            "S-1-5-21-1-2-3-1002",
            1
        ));
    }

    #[test]
    fn only_a_users_sid_names_a_result() {
        assert_eq!(result_name(USER).unwrap(), format!("{USER}.json"));
        for bad in [SYSTEM, "..\\x", "S-1-5-21-1\\..\\x", "", "S-1"] {
            assert!(result_name(bad).is_err(), "{bad}");
        }
    }
}
