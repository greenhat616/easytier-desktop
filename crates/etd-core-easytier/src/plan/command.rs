//! Command line of `easytier-core` (c97f36b, `easytier/src/core.rs`).
//!
//! Only process-level options go on the command line: the configuration
//! file, the management portal and logging. Any `NetworkOptions` flag would
//! make upstream merge CLI values into the file (`can_merge`), so none is
//! passed; the environment is left empty for the same reason (every option
//! also reads an `ET_*` variable).
use etd_contract::v1::KernelLogLevel;
use etd_core_api::{CoreError, ManagementGuard};
use etd_proc::Command;
use std::{ffi::OsString, net::SocketAddr, path::Path};

/// Name of the generated configuration inside the epoch directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Whitelist entry no TCP client can come from: the limited-broadcast
/// address is never a connection source, so the management hook
/// (`easytier-core/src/management/rpc_server_hook.rs`) rejects every
/// client. An empty list cannot be expressed on the command line.
pub const DENY_ALL_WHITELIST: &str = "255.255.255.255/32";

/// Resolve the persisted choice for this launch only.
pub(super) fn console_level(value: Option<i32>) -> Result<&'static str, CoreError> {
    let Some(value) = value else {
        return Ok("info");
    };
    match KernelLogLevel::try_from(value) {
        Ok(KernelLogLevel::Off) => Ok("off"),
        Ok(KernelLogLevel::Error) => Ok("error"),
        Ok(KernelLogLevel::Warn) => Ok("warn"),
        Ok(KernelLogLevel::Info) => Ok("info"),
        Ok(KernelLogLevel::Debug) => Ok("debug"),
        Ok(KernelLogLevel::Trace) => Ok("trace"),
        _ => Err(CoreError::InvalidSpec("invalid console log level".into())),
    }
}

/// The management whitelist for a guard: the exact loopback address the
/// portal listens on (tighter than upstream's default 127.0.0.0/8 + ::1),
/// or nothing at all for deny-all.
pub fn whitelist(guard: ManagementGuard, management: SocketAddr) -> String {
    match guard {
        ManagementGuard::DenyAll => DENY_ALL_WHITELIST.to_owned(),
        _ => match management.ip() {
            std::net::IpAddr::V4(ip) => format!("{ip}/32"),
            std::net::IpAddr::V6(ip) => format!("{ip}/128"),
        },
    }
}

pub fn command(
    binary: &Path,
    runtime_dir: &Path,
    management: SocketAddr,
    guard: ManagementGuard,
    key_material: bool,
) -> Command {
    with_console_level(binary, runtime_dir, management, guard, key_material, "info")
}

pub(super) fn with_console_level(
    binary: &Path,
    runtime_dir: &Path,
    management: SocketAddr,
    guard: ManagementGuard,
    key_material: bool,
    level: &str,
) -> Command {
    let config = runtime_dir.join(CONFIG_FILE);
    let mut args: Vec<OsString> = vec![
        "-c".into(),
        config.into_os_string(),
        // Full address: a bare port would bind 0.0.0.0 (`parse_rpc_portal`).
        "--rpc-portal".into(),
        management.to_string().into(),
        "--rpc-portal-whitelist".into(),
        whitelist(guard, management).into(),
        // `${VAR}` in the file must stay literal.
        "--disable-env-parsing".into(),
        "--console-log-level".into(),
        level.into(),
        // The file logger is reloadable and is created even when off; keep
        // `easytier.log` inside the epoch directory.
        "--file-log-dir".into(),
        runtime_dir.as_os_str().to_owned(),
    ];
    if key_material {
        // Only the host may retain redacted output. Do not let the kernel
        // write an unredacted copy to an epoch log file.
        args.extend(["--file-log-level".into(), "off".into()]);
    }
    Command {
        executable: binary.to_owned(),
        args,
        env: Vec::new(),
        cwd: Some(runtime_dir.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_material_disables_the_raw_file_logger() {
        let plan = with_console_level(
            Path::new("kernel"),
            Path::new("epoch"),
            "127.0.0.1:15999".parse().unwrap(),
            ManagementGuard::Unguarded,
            true,
            console_level(Some(KernelLogLevel::Warn as i32)).unwrap(),
        );
        assert!(
            plan.args
                .windows(2)
                .any(|a| a[0] == "--console-log-level" && a[1] == "warn")
        );
        assert!(console_level(Some(0)).is_err());
        assert!(console_level(Some(i32::MAX)).is_err());
        assert!(
            plan.args
                .windows(2)
                .any(|args| args[0] == "--file-log-level" && args[1] == "off")
        );
    }
}
