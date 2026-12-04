//! Unix side of the single-instance guard: a socket in the user's private
//! runtime directory. A lock file next to it makes probing a stale socket,
//! removing it and binding one step, so two launches at once cannot both
//! become the instance.
use crate::platform::{denied, user_runtime_dir};
use nix::{
    fcntl::{Flock, FlockArg},
    unistd::Uid,
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
};
use tokio::net::{UnixListener, UnixStream};

pub(super) struct Listener(UnixListener);

struct Paths {
    socket: PathBuf,
    lock: PathBuf,
}

fn paths(app: &str) -> io::Result<Paths> {
    #[cfg(target_os = "linux")]
    let dir = user_runtime_dir();
    #[cfg(target_os = "macos")]
    let dir = user_runtime_dir()?;
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != Uid::effective().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(denied("the runtime directory is not private to this user"));
    }
    Ok(Paths {
        socket: dir.join(format!("{app}.sock")),
        lock: dir.join(format!("{app}.lock")),
    })
}

/// Binds the socket, or `None` when an instance answers on it.
pub(super) fn bind(app: &str) -> io::Result<Option<Listener>> {
    let paths = paths(app)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&paths.lock)?;
    let _held =
        Flock::lock(lock, FlockArg::LockExclusive).map_err(|(_, errno)| io::Error::from(errno))?;
    match std::os::unix::net::UnixStream::connect(&paths.socket) {
        Ok(_) => return Ok(None),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) => {}
        Err(error) => return Err(error),
    }
    // A socket nobody listens on: left by an instance that ended. It is not
    // removed when an instance ends, since by then a successor may own it.
    match fs::remove_file(&paths.socket) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = std::os::unix::net::UnixListener::bind(&paths.socket)?;
    listener.set_nonblocking(true)?;
    Ok(Some(Listener(UnixListener::from_std(listener)?)))
}

impl Listener {
    /// The next client, which must run as this user.
    pub(super) async fn accept(&mut self) -> io::Result<UnixStream> {
        let (stream, _) = self.0.accept().await?;
        same_user(&stream)?;
        Ok(stream)
    }
}

fn same_user(stream: &UnixStream) -> io::Result<()> {
    if stream.peer_cred()?.uid() != Uid::effective().as_raw() {
        return Err(denied("the peer runs as another user"));
    }
    Ok(())
}

/// Connects to the running instance, checks it runs as this user, and
/// exchanges the message.
pub(super) async fn forward(
    app: &str,
    message: &[u8],
    allow_foreground: &dyn Fn(u32),
) -> io::Result<u8> {
    let paths = paths(app)?;
    let mut stream = UnixStream::connect(&paths.socket).await?;
    same_user(&stream)?;
    if let Some(pid) = stream
        .peer_cred()?
        .pid()
        .and_then(|pid| u32::try_from(pid).ok())
    {
        allow_foreground(pid);
    }
    super::exchange(&mut stream, message).await
}
