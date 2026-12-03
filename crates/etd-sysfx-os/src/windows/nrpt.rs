//! Read the effective local and Group Policy NRPT through the Windows DNS
//! Client provider. Only a verdict crosses back into the service.
use std::{io, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

pub enum DnsPreflight {
    Clear,
    NrptConflict,
    PortReserved,
}

/// Check both the pinned kernel's election port and effective NRPT. An
/// unreadable policy or an unrecognized port table fails the preflight.
pub async fn preflight(names: &[String]) -> io::Result<DnsPreflight> {
    let unavailable = || io::Error::other("effective Windows DNS policy unavailable");
    if names.is_empty() {
        return Err(unavailable());
    }
    let input = serde_json::to_vec(names)?;
    let system = super::elevation::system_directory()?;
    let home = system.join(r"WindowsPowerShell\v1.0");
    let mut child = Command::new(home.join("powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            concat!(
                include_str!("excluded_ports.ps1"),
                "\n",
                include_str!("nrpt.ps1")
            ),
        ])
        .env("PSModulePath", home.join("Modules"))
        .current_dir(system)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .kill_on_drop(true)
        .spawn()?;
    let result = timeout(Duration::from_secs(15), async {
        let mut stdin = child.stdin.take().ok_or_else(unavailable)?;
        stdin.write_all(&input).await?;
        drop(stdin);
        child.wait().await
    })
    .await;
    match result {
        Ok(Ok(status)) => match status.code() {
            Some(20) => Ok(DnsPreflight::Clear),
            Some(21) => Ok(DnsPreflight::NrptConflict),
            Some(22) => Ok(DnsPreflight::PortReserved),
            _ => Err(unavailable()),
        },
        _ => {
            let _ = child.kill().await;
            Err(unavailable())
        }
    }
}
