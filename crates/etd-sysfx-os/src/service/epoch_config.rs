//! Remove just the generated config while leaving quarantined diagnostics available.
use etd_sysfx::engine::ConfigCleanup;
use etd_sysfx::{Credential, Effect, EffectKind, EffectState, ObjectKey};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Read},
    path::{Component, Path},
};

#[cfg(any(windows, test))]
use std::fs;

fn denied(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
            & ::windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn regular_config(parent: &File, path: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    let regular = {
        let _ = parent;
        fs::symlink_metadata(path).map(|meta| meta.is_file() && !linked(&meta))
    };
    #[cfg(unix)]
    let regular = {
        use nix::{
            fcntl::AtFlags,
            sys::stat::{SFlag, fstatat},
        };
        let name = path
            .file_name()
            .ok_or_else(|| denied("missing file name"))?;
        fstatat(parent, Path::new(name), AtFlags::AT_SYMLINK_NOFOLLOW)
            .map(|stat| {
                SFlag::from_bits_truncate(stat.st_mode).intersection(SFlag::S_IFMT)
                    == SFlag::S_IFREG
            })
            .map_err(io::Error::from)
    };
    match regular {
        Ok(true) => Ok(true),
        Ok(false) => Err(denied("config is not an ordinary file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Native identity of an ordinary epoch directory. The supervisor persists
/// this immediately after exclusive mkdir, before writing any generated file.
pub fn epoch_directory_identity(path: &Path) -> io::Result<Credential> {
    pinned_identity(&pin_directory(path)?)
}

fn pin_directory(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        use ::windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        use std::os::windows::fs::OpenOptionsExt;
        options
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || linked(&meta) {
        return Err(denied("invalid epoch directory"));
    }
    Ok(file)
}

#[cfg(windows)]
fn pinned_identity(dir: &File) -> io::Result<Credential> {
    use ::windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx},
    };
    use std::os::windows::io::AsRawHandle;
    let mut info = FILE_ID_INFO::default();
    // SAFETY: dir owns the live handle. The output matches FileIdInfo and its supplied size.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(dir.as_raw_handle()),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }?;
    let file_id = u128::from_le_bytes(info.FileId.Identifier);
    if file_id == 0 {
        return Err(denied("filesystem did not supply a directory identity"));
    }
    // ReFS IDs can use all 128 bits; Credential::File has a 64-bit file ID.
    Ok(Credential::Opaque {
        value: format!(
            "epoch-dir-v1/{:016x}/{file_id:032x}",
            info.VolumeSerialNumber
        ),
    })
}

#[cfg(unix)]
fn pinned_identity(dir: &File) -> io::Result<Credential> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir.metadata()?;
    if meta.ino() == 0 {
        return Err(denied("filesystem did not supply a directory identity"));
    }
    Ok(Credential::File {
        device: meta.dev(),
        file_id: meta.ino(),
    })
}

/// Called after the reclaim engine verifies the kernel exit. The host owns
/// the run root exclusively. Bind the file to the ledger's exact epoch and
/// reject links at every component below (and including) that root.
pub fn clean_epoch_config(root: &Path, dir: &Effect, mode: ConfigCleanup) -> io::Result<()> {
    let Some((instance, epoch)) = dir.scope.generation() else {
        return Err(denied("missing epoch scope"));
    };
    let id = Path::new(instance.as_str());
    if !matches!(id.components().next(), Some(Component::Normal(name)) if name == id.as_os_str()) {
        return Err(denied("invalid instance directory"));
    }
    let parent = root.join(id);
    let path = parent.join(epoch.0.to_string());
    if dir.kind != EffectKind::RuntimeDir
        || !matches!(&dir.key, ObjectKey::Path { path: key } if key == &path)
        || matches!(dir.state, EffectState::Conflict | EffectState::Candidate)
    {
        return Err(denied("no matching runtime directory record"));
    }
    // Keep the checked path pinned on Windows. Unix file operations below
    // are relative to the opened epoch directory.
    let mut pins = Vec::with_capacity(3);
    for component in [root, &parent, &path] {
        match pin_directory(component) {
            Ok(pin) => pins.push(pin),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    let epoch_dir = &pins[2];
    let config = path.join("config.toml");
    if !regular_config(epoch_dir, &config)? {
        return Ok(());
    }
    let Some(observed) = dir
        .observation
        .as_ref()
        .filter(|o| o.key.as_ref() == Some(&dir.key))
    else {
        return Err(denied("no recorded epoch directory identity"));
    };
    let Some(expected @ (Credential::File { .. } | Credential::Opaque { .. })) =
        observed.credential.as_ref()
    else {
        return Err(denied("legacy observation has no epoch directory identity"));
    };
    if pinned_identity(epoch_dir)? != *expected {
        return Err(denied("epoch directory identity changed"));
    }
    // Wiping is best effort (including on read-only or copy-on-write media).
    // Always try the unlink. Never write or change permissions through a hard link.
    let _ = overwrite(epoch_dir, &config);
    if mode == ConfigCleanup::RetainedDirectory {
        #[cfg(windows)]
        fs::remove_file(config)?;
        #[cfg(unix)]
        nix::unistd::unlinkat(
            epoch_dir,
            "config.toml",
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        )?;
    }
    Ok(())
}

fn open_config(parent: &File, path: &Path, write: bool) -> io::Result<File> {
    #[cfg(unix)]
    {
        use nix::{
            fcntl::{OFlag, openat},
            sys::stat::Mode,
        };
        let access = if write {
            OFlag::O_WRONLY
        } else {
            OFlag::O_RDONLY
        };
        let name = path
            .file_name()
            .ok_or_else(|| denied("missing file name"))?;
        Ok(openat(
            parent,
            Path::new(name),
            access | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::empty(),
        )?
        .into())
    }
    #[cfg(windows)]
    {
        use ::windows::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_WRITE_ATTRIBUTES,
        };
        use std::os::windows::fs::OpenOptionsExt;
        let _ = parent; // The pinned directory prevents path replacement.
        let mut options = OpenOptions::new();
        if write {
            options.write(true);
        } else {
            options.access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0);
        }
        options
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
    }
}

fn overwrite(parent: &File, path: &Path) -> io::Result<()> {
    let file = open_config(parent, path, false)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    let links = u64::from(super::windows::links(&file)?);
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&meta);
    if links != 1 || linked(&meta) || !meta.is_file() {
        return Ok(());
    }
    let original = meta.permissions();
    if original.readonly() {
        let mut writable = original.clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            writable.set_mode(original.mode() | 0o200);
        }
        #[cfg(windows)]
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "Windows read-only attribute; Unix only adds owner write"
        )]
        writable.set_readonly(false);
        file.set_permissions(writable)?;
    }
    let result = (|| {
        let mut writer = open_config(parent, path, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = writer.metadata()?;
            if opened.dev() != meta.dev() || opened.ino() != meta.ino() || opened.nlink() != 1 {
                return Err(denied("config identity changed"));
            }
        }
        io::copy(&mut io::repeat(0).take(meta.len()), &mut writer)?;
        writer.sync_data()
    })();
    if original.readonly() {
        file.set_permissions(original)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_sysfx::{BootId, EffectId, EffectScope, Epoch, Observation, Persistence, Undo};

    fn fixture(root: &Path) -> (Effect, std::path::PathBuf) {
        let path = root.join("a").join("1");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("config.toml"), [7u8; 9000]).unwrap();
        fs::write(path.join("diagnostic.log"), b"diagnostic").unwrap();
        let key = ObjectKey::Path { path: path.clone() };
        let record = Effect {
            id: EffectId("dir".into()),
            kind: EffectKind::RuntimeDir,
            key: key.clone(),
            scope: EffectScope::Instance {
                instance: "a".into(),
                epoch: Epoch(1),
            },
            state: EffectState::Applied,
            observation: Some(Observation {
                key: Some(key),
                credential: Some(epoch_directory_identity(&path).unwrap()),
                observed_at: jiff::Timestamp::UNIX_EPOCH,
                detail: None,
            }),
            undo: Undo::EnsureAbsent,
            persistence: Persistence::Persistent,
            boot: BootId("boot".into()),
            recorded_at: jiff::Timestamp::UNIX_EPOCH,
            last_error: None,
            failures: 0,
        };
        (record, path)
    }

    #[test]
    fn readonly_config_is_zeroed_then_unlinked_and_diagnostics_survive() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        let path = dir.join("config.toml");
        let mut reader = File::open(&path).unwrap();
        let mut permissions = reader.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).unwrap();
        clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0; 9000]);
        drop(reader);
        assert!(!path.exists());
        assert_eq!(fs::read(dir.join("diagnostic.log")).unwrap(), b"diagnostic");
        clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).unwrap();
    }

    #[test]
    fn directory_name_alone_does_not_authorize_config_removal() {
        let root = tempfile::tempdir().unwrap();
        let (mut record, dir) = fixture(root.path());
        record.observation = None;
        assert!(
            clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).is_err()
        );
        assert_eq!(fs::read(dir.join("config.toml")).unwrap(), [7; 9000]);
    }

    #[test]
    fn legacy_applied_observation_does_not_authorize_standalone_unlink() {
        let root = tempfile::tempdir().unwrap();
        let (mut record, dir) = fixture(root.path());
        record.observation.as_mut().unwrap().credential = Some(Credential::ExclusiveContainer {
            container: root.path().display().to_string(),
        });
        let error =
            clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).unwrap_err();
        assert!(error.to_string().contains("legacy observation"));
        assert_eq!(fs::read(dir.join("config.toml")).unwrap(), [7; 9000]);
    }

    #[test]
    fn another_directory_at_the_recorded_path_keeps_its_config() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        fs::rename(&dir, root.path().join("original")).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("config.toml"), b"different").unwrap();
        assert!(
            clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).is_err()
        );
        assert_eq!(fs::read(dir.join("config.toml")).unwrap(), b"different");
    }

    #[cfg(unix)]
    #[test]
    fn redirected_epoch_keeps_the_target_intact() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        let other = root.path().join("other");
        fs::rename(&dir, &other).unwrap();
        std::os::unix::fs::symlink(&other, &dir).unwrap();
        assert!(
            clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).is_err()
        );
        assert_eq!(fs::read(other.join("config.toml")).unwrap(), [7; 9000]);
    }

    #[test]
    fn unlinking_config_does_not_overwrite_a_second_link() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        let other = root.path().join("other");
        fs::hard_link(dir.join("config.toml"), &other).unwrap();
        clean_epoch_config(root.path(), &record, ConfigCleanup::RetainedDirectory).unwrap();
        assert_eq!(fs::read(other).unwrap(), [7; 9000]);
        assert!(!dir.join("config.toml").exists());
    }
}
