//! macOS Magic DNS resolver files (`/etc/resolver/<name>`), written by the
//! pinned kernel's election winner (`dns_server/system_config/darwin.rs`).
//! Upstream's marker line is the ownership policy (topic#120 msg#4346): a
//! recorded file is removed only while it still starts with the marker,
//! is a regular file, and no Magic DNS server listens on 127.0.0.1:49813
//! (a live server owns the directory and cleans it itself).
use super::observation;
use async_trait::async_trait;
use etd_sysfx::*;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};

/// The upstream marker line (`MAC_RESOLVER_FILE_HEADER`).
pub(super) const MARKER: &[u8] = b"# Added by easytier\n";
const RESOLVER_DIR: &str = "/etc/resolver";
const ELECTION: ([u8; 4], u16) = ([127, 0, 0, 1], 49813);
/// Opaque credential of a file that carries the marker.
const MARKED: &str = "easytier-marker";
/// Opaque credential of anything else at the path.
const UNMARKED: &str = "not-easytier";

/// What sits at a resolver path, read without following a symlink.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Found {
    Absent,
    Marked,
    /// A symlink, a directory, or a file without the marker.
    Other,
}

pub(super) fn inspect(path: &Path) -> io::Result<Found> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Absent),
        // O_NOFOLLOW on a symlink.
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => return Ok(Found::Other),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Ok(Found::Other);
    }
    let mut head = Vec::with_capacity(MARKER.len());
    file.take(MARKER.len() as u64).read_to_end(&mut head)?;
    Ok(if head == MARKER {
        Found::Marked
    } else {
        Found::Other
    })
}

/// Only a direct child of `/etc/resolver` with a plain name.
pub(super) fn resolver_path(key: &ObjectKey) -> Option<&Path> {
    let ObjectKey::Path { path } = key else {
        return None;
    };
    let name = path.file_name()?.to_str()?;
    (path.parent() == Some(Path::new(RESOLVER_DIR))
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    .then_some(path.as_path())
}

pub(super) fn read(key: &ObjectKey) -> Result<Option<Observation>, ObserveError> {
    let path = resolver_path(key).ok_or(ObserveError::Unsupported(EffectKind::MacResolverFile))?;
    let found = inspect(path).map_err(super::observe_error)?;
    Ok(match found {
        Found::Absent => None,
        Found::Marked => Some(observation(
            key,
            Credential::Opaque {
                value: MARKED.into(),
            },
        )),
        Found::Other => Some(observation(
            key,
            Credential::Opaque {
                value: UNMARKED.into(),
            },
        )),
    })
}

/// Whether a Magic DNS server holds the election.
fn election_held() -> Result<bool, ReclaimError> {
    match TcpStream::connect_timeout(&SocketAddr::from(ELECTION), Duration::from_millis(500)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(false),
        Err(e) => Err(ReclaimError::Indeterminate(format!(
            "Magic DNS election port not readable: {e}"
        ))),
    }
}

pub(super) struct ResolverReclaimer;

#[async_trait]
impl Reclaimer for ResolverReclaimer {
    fn kind(&self) -> EffectKind {
        EffectKind::MacResolverFile
    }
    fn rank(&self) -> u8 {
        EffectKind::MacResolverFile.default_rank()
    }
    async fn probe(&self, e: &Effect) -> Probe {
        if e.kind != EffectKind::MacResolverFile {
            return Probe::Indeterminate("wrong effect kind".into());
        }
        let key = e.key.clone();
        match tokio::task::spawn_blocking(move || read(&key)).await {
            Ok(Ok(Some(o))) => Probe::Present(o),
            Ok(Ok(None)) => Probe::Absent,
            Ok(Err(err)) => Probe::Indeterminate(err.to_string()),
            Err(err) => Probe::Indeterminate(err.to_string()),
        }
    }
    async fn reclaim(&self, e: &Effect) -> Result<Reclaimed, ReclaimError> {
        if e.kind != EffectKind::MacResolverFile || e.undo != Undo::ReplayUpstreamRecovery {
            return Err(ReclaimError::Unsupported(e.kind));
        }
        let path = resolver_path(&e.key)
            .ok_or(ReclaimError::Unsupported(e.kind))?
            .to_owned();
        tokio::task::spawn_blocking(move || {
            // The live winner manages the directory: it rewrites the files
            // for the clients it still serves and deletes every other marked
            // file. Touching it here could remove a file it relies on, and
            // holding the record open would block this instance's restart.
            if election_held()? {
                return Ok(Reclaimed::HandedOver(
                    "the Magic DNS server on 127.0.0.1:49813".into(),
                ));
            }
            match inspect(&path).map_err(|e| ReclaimError::Indeterminate(e.to_string()))? {
                Found::Absent => Ok(Reclaimed::AlreadyAbsent),
                Found::Other => Err(ReclaimError::CredentialMismatch),
                Found::Marked => match std::fs::remove_file(&path) {
                    Ok(()) => Ok(Reclaimed::Removed),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Reclaimed::AlreadyAbsent),
                    Err(e) => Err(ReclaimError::Indeterminate(e.to_string())),
                },
            }
        })
        .await
        .map_err(|e| ReclaimError::Indeterminate(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_reads_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let marked = dir.path().join("marked");
        std::fs::write(
            &marked,
            b"# Added by easytier\nnameserver 100.100.100.101\n",
        )
        .unwrap();
        assert_eq!(inspect(&marked).unwrap(), Found::Marked);
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"nameserver 1.1.1.1\n").unwrap();
        assert_eq!(inspect(&plain).unwrap(), Found::Other);
        let short = dir.path().join("short");
        std::fs::write(&short, b"# Added by").unwrap();
        assert_eq!(inspect(&short).unwrap(), Found::Other);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&marked, &link).unwrap();
        assert_eq!(inspect(&link).unwrap(), Found::Other);
        assert_eq!(inspect(dir.path()).unwrap(), Found::Other);
        assert_eq!(inspect(&dir.path().join("missing")).unwrap(), Found::Absent);
    }

    #[test]
    fn only_plain_names_under_the_resolver_dir() {
        let key = |path: &str| ObjectKey::Path { path: path.into() };
        assert!(resolver_path(&key("/etc/resolver/et.net")).is_some());
        assert!(resolver_path(&key("/etc/resolver/search.easytier")).is_some());
        for bad in [
            "/etc/resolver",
            "/etc/resolver/../hosts",
            "/etc/resolver/.hidden",
            "/etc/resolver/a/b",
            "/tmp/et.net",
            "/etc/resolver/a b",
        ] {
            assert!(resolver_path(&key(bad)).is_none(), "{bad}");
        }
    }
}
