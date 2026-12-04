//! Windows side of the single-instance guard: a pipe named after the user's
//! SID and logon session, owned by that SID, open only to it.
use crate::{
    OsUserId,
    platform::{
        denied,
        native::{identity, image_matches, open_client, win_error},
    },
};
use std::{
    ffi::OsString,
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    },
    path::PathBuf,
};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{
                OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
    },
    core::{HSTRING, PWSTR},
};

/// What `FILE_FLAG_FIRST_PIPE_INSTANCE` reports when the name exists.
const ERROR_ACCESS_DENIED: i32 = 5;
/// FILE_GENERIC_READ | FILE_GENERIC_WRITE: client access plus
/// FILE_CREATE_PIPE_INSTANCE for the instance's next listening instance.
const USER_ACCESS: u32 = 0x0012019f;

pub(super) struct Listener {
    name: String,
    pipe: NamedPipeServer,
}

struct Name {
    pipe: String,
    sid: String,
    session: u32,
}

fn name(app: &str) -> io::Result<Name> {
    let owner = identity::session_owner()?;
    let OsUserId::WindowsSid(sid) = owner.user() else {
        return Err(io::Error::other("the current user has no SID"));
    };
    Ok(Name {
        pipe: format!(r"\\.\pipe\{app}-{sid}-{}", owner.session()),
        sid: sid.clone(),
        session: owner.session(),
    })
}

/// Creates the first instance of the pipe, or `None` when the name exists.
pub(super) fn bind(app: &str) -> io::Result<Option<Listener>> {
    let name = name(app)?;
    // Owned by the user SID, also from an elevated token whose default owner
    // is Administrators, so a later launch can recognise it. Only that SID
    // may open it. A Medium no-write-up/no-read-up label lets a non-elevated
    // launch reach an elevated instance and keeps Low processes out.
    let sid = &name.sid;
    let sddl = format!("O:{sid}D:P(A;;0x{USER_ACCESS:x};;;{sid})S:(ML;;NWNR;;;ME)");
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the SDDL string outlives the call; on success `sd` receives a
    // LocalAlloc'd descriptor that the Allocation below frees.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(win_error)?;
    }
    let sd = identity::Allocation(HLOCAL(sd.0));
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `attrs` and the descriptor it points to live until the call
    // returns; the pipe keeps its own copy of the security.
    let created = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(&name.pipe, (&raw mut attrs).cast())
    };
    match created {
        Ok(pipe) => Ok(Some(Listener {
            name: name.pipe,
            pipe,
        })),
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Listener {
    /// The next connected client. A new listening instance (which takes the
    /// pipe object's security) is in place before the client is returned.
    pub(super) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.pipe.connect().await?;
        let next = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&self.name)?;
        Ok(std::mem::replace(&mut self.pipe, next))
    }
}

/// Opens the running instance's pipe, checks that it is this program of this
/// user in this logon session, and exchanges the message.
pub(super) async fn forward(
    app: &str,
    message: &[u8],
    allow_foreground: &dyn Fn(u32),
) -> io::Result<u8> {
    let name = name(app)?;
    let file = open_client(&name.pipe).await?;
    // SAFETY: `file` is an overlapped pipe handle whose ownership moves here.
    let mut pipe = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle())? };
    let handle = HANDLE(pipe.as_raw_handle());
    // The owner, not the server's token: a non-elevated launch may not open
    // an elevated instance's token, but it can read the pipe's owner.
    if !identity::pipe_owner(handle)?.eq_ignore_ascii_case(&name.sid) {
        return Err(denied("another account holds the window pipe"));
    }
    if identity::pipe_server_session(handle)? != name.session {
        return Err(denied("the window pipe belongs to another logon session"));
    }
    let mut pid = 0;
    // SAFETY: the pipe handle is open and `pid` is a live u32.
    unsafe { GetNamedPipeServerProcessId(handle, &mut pid) }.map_err(win_error)?;
    let ours = std::env::current_exe()?.canonicalize()?;
    if !image_matches(&process_image(pid)?, &ours)? {
        return Err(denied("another program holds the window pipe"));
    }
    allow_foreground(pid);
    super::exchange(&mut pipe, message).await
}

/// The image path of a process, also across integrity levels.
fn process_image(pid: u32) -> io::Result<PathBuf> {
    // SAFETY: OpenProcess returns a new handle that OwnedHandle closes.
    let process = unsafe {
        OwnedHandle::from_raw_handle(
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                .map_err(win_error)?
                .0,
        )
    };
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    // SAFETY: the process handle is open; `path` holds `len` u16 values.
    unsafe {
        QueryFullProcessImageNameW(
            HANDLE(process.as_raw_handle()),
            PROCESS_NAME_WIN32,
            PWSTR(path.as_mut_ptr()),
            &mut len,
        )
        .map_err(win_error)?;
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..len as usize])))
}
