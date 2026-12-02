//! Remove just the generated config while leaving quarantined diagnostics available.
use etd_sysfx::{Credential, Effect, EffectKind, EffectState, ObjectKey};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    path::{Component, Path},
};

fn denied(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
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

fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Called after the reclaim engine verifies the kernel exit. The host owns
/// the run root exclusively. Bind the file to the ledger's exact epoch and
/// reject links at every component below (and including) that root.
pub fn remove_epoch_config(root: &Path, dir: &Effect) -> io::Result<()> {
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
    for component in [root, &parent, &path] {
        let Some(meta) = metadata(component)? else {
            return Ok(());
        };
        if linked(&meta) || !meta.is_dir() {
            return Err(denied(
                "runtime directory component is not an ordinary directory",
            ));
        }
    }
    let expected = Credential::ExclusiveContainer {
        container: root.display().to_string(),
    };
    let owned = dir.observation.as_ref().is_some_and(|observed| {
        observed.key.as_ref() == Some(&dir.key) && observed.credential.as_ref() == Some(&expected)
    });
    if !owned {
        // A crash between mkdir and recording the observation can leave an
        // empty epoch. Nothing in an unobserved directory may be removed.
        if fs::read_dir(&path)?.next().transpose()?.is_none() {
            return Ok(());
        }
        return Err(denied(
            "missing exclusive-container observation for runtime directory",
        ));
    }
    let config = path.join("config.toml");
    let Some(meta) = metadata(&config)? else {
        return Ok(());
    };
    if linked(&meta) || !meta.is_file() {
        return Err(denied("config is not an ordinary file"));
    }
    // Wiping is best effort (including on read-only or copy-on-write media).
    // Always try the unlink. Never write or change permissions through a hard link.
    let _ = overwrite(&config);
    fs::remove_file(config)
}

fn overwrite(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use ::windows::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_WRITE_ATTRIBUTES,
        };
        use std::os::windows::fs::OpenOptionsExt;
        options
            .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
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
        let mut write = File::options();
        write.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            write.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut writer = write.open(path)?;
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
                credential: Some(Credential::ExclusiveContainer {
                    container: root.display().to_string(),
                }),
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
        remove_epoch_config(root.path(), &record).unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0; 9000]);
        drop(reader);
        assert!(!path.exists());
        assert_eq!(fs::read(dir.join("diagnostic.log")).unwrap(), b"diagnostic");
        remove_epoch_config(root.path(), &record).unwrap();
    }

    #[test]
    fn directory_name_alone_does_not_authorize_config_removal() {
        let root = tempfile::tempdir().unwrap();
        let (mut record, dir) = fixture(root.path());
        record.observation = None;
        assert!(remove_epoch_config(root.path(), &record).is_err());
        assert_eq!(fs::read(dir.join("config.toml")).unwrap(), [7; 9000]);
    }

    #[cfg(unix)]
    #[test]
    fn redirected_epoch_keeps_the_target_intact() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        let other = root.path().join("other");
        fs::rename(&dir, &other).unwrap();
        std::os::unix::fs::symlink(&other, &dir).unwrap();
        assert!(remove_epoch_config(root.path(), &record).is_err());
        assert_eq!(fs::read(other.join("config.toml")).unwrap(), [7; 9000]);
    }

    #[test]
    fn unlinking_config_does_not_overwrite_a_second_link() {
        let root = tempfile::tempdir().unwrap();
        let (record, dir) = fixture(root.path());
        let other = root.path().join("other");
        fs::hard_link(dir.join("config.toml"), &other).unwrap();
        remove_epoch_config(root.path(), &record).unwrap();
        assert_eq!(fs::read(other).unwrap(), [7; 9000]);
        assert!(!dir.join("config.toml").exists());
    }
}
