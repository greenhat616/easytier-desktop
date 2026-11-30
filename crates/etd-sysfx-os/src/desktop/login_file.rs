//! Per-user XDG autostart entry or LaunchAgent. A foreign entry at the same
//! path is a conflict, including an entry for a different copy of the UI.
use super::{DesktopError, UnavailableReason};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub(super) struct LoginFile {
    pub path: PathBuf,
    pub contents: String,
}

impl LoginFile {
    pub fn enabled(&self) -> Result<bool, DesktopError> {
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let mut actual = Vec::new();
        if file.metadata()?.is_file() {
            file.take(self.contents.len() as u64 + 1)
                .read_to_end(&mut actual)?;
        }
        if actual != self.contents.as_bytes() {
            return Err(DesktopError::Unavailable(UnavailableReason::LoginConflict));
        }
        Ok(true)
    }

    pub fn set(&self, enabled: bool) -> Result<(), DesktopError> {
        if self.enabled()? == enabled {
            return Ok(());
        }
        if enabled {
            let directory = self.path.parent().expect("login item has a parent");
            fs::create_dir_all(directory)?;
            let mut temp = tempfile::NamedTempFile::new_in(directory)?;
            temp.write_all(self.contents.as_bytes())?;
            if let Err(error) = temp.persist_noclobber(&self.path) {
                if error.error.kind() == io::ErrorKind::AlreadyExists && self.enabled()? {
                    return Ok(());
                }
                return Err(error.error.into());
            }
        } else {
            match fs::remove_file(&self.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        Ok(())
    }
}

pub(super) fn home() -> Result<PathBuf, DesktopError> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or(DesktopError::Unavailable(UnavailableReason::MissingHome))
}

pub(super) fn executable(path: &Path) -> Result<&str, DesktopError> {
    path.to_str()
        .filter(|s| !s.contains(char::is_control))
        .ok_or(DesktopError::Unavailable(
            UnavailableReason::InvalidLoginPath,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_item_is_idempotent_and_preserves_a_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let entry = LoginFile {
            path: dir.path().join("entry"),
            contents: "ours".into(),
        };
        for enabled in [false, true, true, false, false] {
            entry.set(enabled).unwrap();
            assert_eq!(entry.enabled().unwrap(), enabled);
        }
        fs::write(&entry.path, "foreign").unwrap();
        for enabled in [true, false] {
            assert!(matches!(
                entry.set(enabled),
                Err(DesktopError::Unavailable(_))
            ));
        }
        assert_eq!(fs::read(&entry.path).unwrap(), b"foreign");
    }
}
