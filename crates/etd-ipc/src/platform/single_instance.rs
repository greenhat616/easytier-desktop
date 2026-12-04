//! One desktop window per user and logon session (topic#131 T2).
//!
//! The first `etd-ui` of a user in a logon session binds a private local
//! endpoint (a named pipe owned by the user on Windows, a socket in the
//! user's private runtime directory elsewhere). A later launch verifies that
//! the endpoint belongs to the same user, session and program, hands its
//! command-line arguments over and exits; the running instance brings its
//! window up and reads the arguments.
//!
//! The forwarded arguments are untrusted text from another process of the
//! same user. The receiver must only ever read them as share links or share
//! codes; it never interprets them as command-line switches, file paths or
//! configuration.
use std::{
    io,
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::Runtime,
    sync::oneshot,
};

#[cfg(unix)]
#[path = "unix/single_instance.rs"]
mod native;
#[cfg(windows)]
#[path = "windows/single_instance.rs"]
mod native;

/// Largest message, header included. Arguments beyond it are dropped and the
/// window is still brought up.
const MAX_MESSAGE: usize = 64 * 1024;
const VERSION: u8 = 1;
/// The running instance read the arguments.
const ACK: u8 = 1;
/// The running instance is exiting and did not read them.
const EXITING: u8 = 2;
/// How long one connection may take to deliver its message or its reply.
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a launch keeps retrying while the running instance exits.
const HANDOFF_WAIT: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_millis(100);

/// What [`acquire`] decided for this process.
pub enum Acquired {
    /// This process is the instance: keep [`Primary`] and call
    /// [`Primary::serve`] once the window can be brought up.
    Primary(Primary),
    /// The running instance took the arguments, or it was exiting and no
    /// instance took over in time. Exit without opening a window.
    Secondary,
    /// The guard cannot be used: the name is held by something that is not
    /// this program of this user in this session, or the platform refused.
    /// Run without the guard; nothing was sent.
    Unguarded(io::Error),
}

/// The bound endpoint of the running instance.
pub struct Primary {
    runtime: Runtime,
    listener: native::Listener,
}

/// Serves later launches until dropped. Keep it until the exit gate is
/// done: while it lives no second instance starts.
pub struct Guard {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

/// Becomes the instance, or hands `args` to the running one. Blocking; call
/// it before anything else starts. `allow_foreground` is called with the
/// running instance's process id before the arguments are sent, so the
/// platform lets that process take the foreground (Windows
/// `AllowSetForegroundWindow`).
pub fn acquire(app: &str, args: &[String], allow_foreground: &dyn Fn(u32)) -> Acquired {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return Acquired::Unguarded(error),
    };
    let message = encode(args);
    let deadline = Instant::now() + HANDOFF_WAIT;
    let outcome = runtime.block_on(async {
        loop {
            match native::bind(app) {
                Ok(Some(listener)) => return Ok(Some(listener)),
                Ok(None) => {}
                Err(error) => return Err(error),
            }
            let reply = native::forward(app, &message, allow_foreground).await;
            match reply {
                Ok(ACK) => return Ok(None),
                // Exiting, or gone between the bind and the open: try to
                // take over.
                Ok(_) => {}
                Err(error) if gone(&error) => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                tracing::warn!("the running window did not take the launch over in time");
                return Ok(None);
            }
            tokio::time::sleep(RETRY).await;
        }
    });
    match outcome {
        Ok(Some(listener)) => Acquired::Primary(Primary { runtime, listener }),
        Ok(None) => Acquired::Secondary,
        Err(error) => Acquired::Unguarded(error),
    }
}

/// The endpoint vanished or offers no instance: the instance is exiting.
fn gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    ) || error.raw_os_error() == Some(231) // ERROR_PIPE_BUSY after the wait
}

impl Primary {
    /// Accepts later launches on a named thread. `deliver` gets each
    /// launch's arguments (possibly none) on that thread and returns whether
    /// it took them: `false` once this instance is exiting, which tells the
    /// launch to wait and take over instead.
    pub fn serve(self, deliver: impl Fn(Vec<String>) -> bool + Send + Sync + 'static) -> Guard {
        let (stop, stopped) = oneshot::channel();
        let Primary {
            runtime,
            mut listener,
        } = self;
        let deliver = Arc::new(deliver);
        let thread = std::thread::Builder::new()
            .name("etd-single-instance".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let accept = async {
                        loop {
                            match listener.accept().await {
                                Ok(conn) => {
                                    let deliver = deliver.clone();
                                    tokio::spawn(async move {
                                        if let Err(error) = answer(conn, &*deliver).await {
                                            tracing::debug!(%error, "a launch handoff failed");
                                        }
                                    });
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "single-instance accept failed");
                                    tokio::time::sleep(RETRY).await;
                                }
                            }
                        }
                    };
                    tokio::select! {
                        _ = stopped => {}
                        () = accept => {}
                    }
                    drop(listener);
                });
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                tracing::warn!(%error, "the single-instance thread did not start");
                None
            }
        };
        Guard {
            stop: Some(stop),
            thread,
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn answer<C: AsyncRead + AsyncWrite + Unpin>(
    mut conn: C,
    deliver: &(dyn Fn(Vec<String>) -> bool + Send + Sync),
) -> io::Result<()> {
    let args = tokio::time::timeout(IO_TIMEOUT, read_message(&mut conn))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let byte = if deliver(args) { ACK } else { EXITING };
    reply(&mut conn, byte).await
}

async fn reply<C: AsyncWrite + Unpin>(conn: &mut C, byte: u8) -> io::Result<()> {
    tokio::time::timeout(IO_TIMEOUT, async {
        conn.write_u8(byte).await?;
        conn.flush().await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// Sends a message and returns the reply byte.
async fn exchange<C: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut C,
    message: &[u8],
) -> io::Result<u8> {
    tokio::time::timeout(IO_TIMEOUT, async {
        conn.write_all(message).await?;
        conn.flush().await?;
        conn.read_u8().await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// `u32` LE body length, then the body: version, `u32` LE count, and each
/// argument as `u32` LE length plus UTF-8. Arguments that do not fit are
/// dropped.
fn encode(args: &[String]) -> Vec<u8> {
    let mut body = vec![VERSION];
    let mut kept = Vec::new();
    let mut size = 1 + 4 + 4;
    for arg in args {
        size += 4 + arg.len();
        if size > MAX_MESSAGE {
            tracing::warn!("launch arguments too long to forward; bringing the window up only");
            kept.clear();
            break;
        }
        kept.push(arg);
    }
    body.extend_from_slice(&(kept.len() as u32).to_le_bytes());
    for arg in kept {
        body.extend_from_slice(&(arg.len() as u32).to_le_bytes());
        body.extend_from_slice(arg.as_bytes());
    }
    let mut message = (body.len() as u32).to_le_bytes().to_vec();
    message.extend(body);
    message
}

async fn read_message<C: AsyncRead + Unpin>(conn: &mut C) -> io::Result<Vec<String>> {
    let len = conn.read_u32_le().await? as usize;
    if len + 4 > MAX_MESSAGE {
        return Err(invalid("message too long"));
    }
    let mut body = vec![0; len];
    conn.read_exact(&mut body).await?;
    decode(&body)
}

fn decode(body: &[u8]) -> io::Result<Vec<String>> {
    let (&version, mut rest) = body.split_first().ok_or_else(|| invalid("empty message"))?;
    if version != VERSION {
        return Err(invalid("unknown message version"));
    }
    let mut take = |n: usize| -> io::Result<&[u8]> {
        if rest.len() < n {
            return Err(invalid("truncated message"));
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        Ok(head)
    };
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("four bytes")) as usize;
    let count = word(take(4)?);
    let mut args = Vec::new();
    for _ in 0..count {
        let len = word(take(4)?);
        let text = std::str::from_utf8(take(len)?).map_err(|_| invalid("argument is not UTF-8"))?;
        args.push(text.to_owned());
    }
    if !take(0)?.is_empty() || !rest.is_empty() {
        return Err(invalid("trailing bytes"));
    }
    Ok(args)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn messages_round_trip() {
        for list in [
            args(&[]),
            args(&["https://easytier.cn/comp_cfg?cfg=x", "", "中文"]),
        ] {
            let message = encode(&list);
            assert_eq!(read_message(&mut message.as_slice()).await.unwrap(), list);
        }
    }

    #[tokio::test]
    async fn oversized_arguments_are_dropped_not_sent() {
        let message = encode(&[String::from("a"), "x".repeat(MAX_MESSAGE)]);
        assert!(message.len() <= MAX_MESSAGE);
        assert!(
            read_message(&mut message.as_slice())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn malformed_messages_are_refused() {
        let too_long = ((MAX_MESSAGE as u32).to_le_bytes()).to_vec();
        assert!(read_message(&mut too_long.as_slice()).await.is_err());
        for body in [
            vec![],
            vec![2, 0, 0, 0, 0],
            vec![VERSION, 1, 0, 0, 0],
            vec![VERSION, 1, 0, 0, 0, 2, 0, 0, 0, b'a'],
            vec![VERSION, 1, 0, 0, 0, 1, 0, 0, 0, 0xff],
            vec![VERSION, 0, 0, 0, 0, 9],
        ] {
            assert!(decode(&body).is_err(), "{body:?}");
        }
    }

    #[tokio::test]
    async fn an_exiting_instance_reads_nothing_and_says_so() {
        for (taken, expected) in [(true, ACK), (false, EXITING)] {
            let delivered = std::sync::Mutex::new(Vec::new());
            let deliver = |args: Vec<String>| {
                delivered.lock().unwrap().push(args);
                taken
            };
            let (mut client, server) = tokio::io::duplex(1024);
            let message = encode(&args(&["code"]));
            let (served, byte) =
                tokio::join!(answer(server, &deliver), exchange(&mut client, &message));
            served.unwrap();
            assert_eq!(byte.unwrap(), expected);
            assert_eq!(*delivered.lock().unwrap(), [args(&["code"])]);
        }
    }

    /// Two guards in this one test process, on a name of its own; no second
    /// process is started.
    #[test]
    fn a_second_launch_hands_its_arguments_over() {
        let app = format!("etd-ipc-single-test-{}", std::process::id());
        let Acquired::Primary(primary) = acquire(&app, &[], &|_| {}) else {
            panic!("the first acquire must become the instance");
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let exiting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = primary.serve({
            let exiting = exiting.clone();
            move |args| {
                if exiting.load(std::sync::atomic::Ordering::SeqCst) {
                    return false;
                }
                tx.send(args).unwrap();
                true
            }
        });
        let allowed = std::sync::Mutex::new(None);
        let second = acquire(&app, &args(&["invite"]), &|pid| {
            *allowed.lock().unwrap() = Some(pid)
        });
        assert!(matches!(second, Acquired::Secondary));
        assert_eq!(rx.recv_timeout(IO_TIMEOUT).unwrap(), args(&["invite"]));
        // The Unix peer credentials may not carry a process id.
        if cfg!(windows) || allowed.lock().unwrap().is_some() {
            assert_eq!(*allowed.lock().unwrap(), Some(std::process::id()));
        }

        // Exiting: the next launch takes over once the guard is gone.
        exiting.store(true, std::sync::atomic::Ordering::SeqCst);
        let taker = std::thread::spawn({
            let app = app.clone();
            move || matches!(acquire(&app, &[], &|_| {}), Acquired::Primary(_))
        });
        drop(guard);
        assert!(taker.join().unwrap(), "the launch did not take over");
    }
}
