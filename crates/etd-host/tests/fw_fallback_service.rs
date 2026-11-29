//! The PowerShell fallback in the installed system service, end to end
//! (doc#27 Phase 2; sol's audit, topic#51 msg#2403, and msg#2405): the
//! service installed from this test build is told its Windows build cannot
//! be read (`ETD_CI_FW=unlisted,unreadable`, a `ci-test-fixtures` knob, in
//! the service's own environment), and reclaims a firewall rule of ours
//! that a crashed generation left, as LocalSystem, through PowerShell. Then
//! `etd-host reclaim` does the same with the service stopped.
//!
//! Only the dedicated, elevated CI job may install a machine-wide service.
#![cfg(windows)]

use etd_client::stub::host_service_client::HostServiceClient;
use etd_contract::{
    Desired, VERSION_MAJOR, VERSION_METADATA_KEY, VERSION_MINOR,
    v1::{Hello, HostPhase, SnapshotRequest},
    version_metadata_value,
};
use etd_ipc::{
    Endpoint, ServerExpectation, ServerRequirement, platform::LocalConnector, tonic_io::ClientIo,
};
use etd_sysfx::{
    BootId, EffectIntent, EffectKind, EffectScope, EffectState, Epoch, Ledger, ObjectKey,
    Observation, Persistence, ScopeFilter, Undo, sqlite::SqliteLedger,
};
use etd_sysfx_os::service::{
    HostFilesystem, HostLayout, LifecycleJournal, NativeHostFilesystem, NativeServiceManager,
    SERVICE_NAME, ServiceManager,
};
use etd_testkit::{
    conformance::ledger::{changes, plan_at, put},
    no_window::NoWindow,
};
use std::{
    path::Path,
    process::{Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const SYSTEM32: &str = r"C:\Windows\System32";
const GROUP: &str = "ETD fw2 service test";

fn tool(name: &str) -> Command {
    let mut command = Command::new(Path::new(SYSTEM32).join(name));
    command.no_window().stdin(Stdio::null());
    command
}

fn host(image: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(image);
    command.no_window().stdin(Stdio::null());
    command
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

/// Fixture set-up and independent observation through Windows PowerShell,
/// not the code under test.
fn ps(script: &str) -> String {
    let output = tool(r"WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    assert!(output.status.success(), "{script}: {}", text(&output));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn sc(args: &[&str]) -> String {
    text(&tool("sc.exe").args(args).output().unwrap())
}

/// The service's state as `sc queryex` names it, and its process id.
fn service() -> (String, u32) {
    let listing = sc(&["queryex", SERVICE_NAME]);
    let field = |name: &str| {
        listing
            .lines()
            .find_map(|line| line.trim().strip_prefix(name))
            .and_then(|rest| rest.split(':').nth(1))
            .map(|v| v.trim().to_owned())
            .unwrap_or_default()
    };
    let state = field("STATE")
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    (state, field("PID").parse().unwrap_or(0))
}

fn wait_for(state: &str) {
    let until = Instant::now() + Duration::from_secs(60);
    while service().0 != state {
        assert!(
            Instant::now() < until,
            "the service did not reach {state}: {}",
            sc(&["queryex", SERVICE_NAME])
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The names of the processes `pid` started that still run.
fn children(pid: u32) -> String {
    ps(&format!(
        "(@(Get-CimInstance Win32_Process -Filter 'ParentProcessId={pid}') | ForEach-Object {{ $_.Name + ':' + $_.ProcessId }}) -join ' '"
    ))
}

fn rules(id: &str) -> usize {
    ps(&format!(
        "@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq '{id}').Count"
    ))
    .parse()
    .unwrap()
}

struct Rules(Vec<String>);
impl Drop for Rules {
    fn drop(&mut self) {
        for id in &self.0 {
            let _ = tool(r"WindowsPowerShell\v1.0\powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("Remove-NetFirewallRule -Name '{id}' -ErrorAction SilentlyContinue"),
                ])
                .output();
        }
    }
}

/// With the service stopped: a firewall rule of ours and, in the service's
/// ledger, the open generation of an instance, stopped since, that recorded
/// it as applied, as a crash leaves it. Returns the rule's id.
async fn plant(layout: &HostLayout, instance: &str) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let name = format!("ETD fw2 service {id}");
    ps(&format!(
        "$ErrorActionPreference='Stop'; New-NetFirewallRule -Name '{id}' -DisplayName '{name}' -Group '{GROUP}' -Direction Outbound -Action Block -Protocol TCP -RemotePort 65534 | Out-Null"
    ));
    let ledger = SqliteLedger::open(
        layout.state.join("ledger.sqlite3"),
        BootId("fw2-planted".into()),
    )
    .await
    .unwrap();
    let (revision, _) = ledger.desired().await.unwrap();
    // A generation plan names the revision its configuration is put at.
    let mut generation = plan_at(instance, 1, &[], revision + 1);
    generation.effects.push(EffectIntent {
        scope: EffectScope::Instance {
            instance: etd_contract::InstanceId::from(instance),
            epoch: Epoch(1),
        },
        kind: EffectKind::WinFirewallRule,
        key: ObjectKey::Rule {
            name,
            group: Some(GROUP.into()),
        },
        undo: Undo::EnsureAbsent,
        persistence: Persistence::Persistent,
    });
    ledger
        .commit(
            revision,
            changes(
                instance,
                1,
                vec![put(instance, Desired::Running, &[])],
                vec![generation],
            ),
        )
        .await
        .unwrap();
    // Stopped since: the service reclaims the generation and starts nothing.
    ledger
        .commit(
            revision + 1,
            changes(
                &format!("{instance}-stopped"),
                2,
                vec![put(instance, Desired::Stopped, &[])],
                vec![],
            ),
        )
        .await
        .unwrap();
    let records = ledger.open_effects(&ScopeFilter::all()).await.unwrap();
    for record in records.iter().filter(
        |r| matches!(&r.scope, EffectScope::Instance { instance: i, .. } if i.as_str() == instance),
    ) {
        match record.kind {
            // No process was launched: close its record.
            EffectKind::Process => {
                for state in [EffectState::Reclaiming, EffectState::Reclaimed] {
                    ledger.transition(&record.id, state, None).await.unwrap();
                }
            }
            EffectKind::WinFirewallRule => {
                let observation: Observation = serde_json::from_value(serde_json::json!({
                    "credential": {"type": "opaque", "value": id},
                    "key": null,
                    "observed_at": "2026-01-01T00:00:00Z",
                    "detail": null,
                }))
                .unwrap();
                ledger
                    .transition(&record.id, EffectState::Applied, Some(observation))
                    .await
                    .unwrap();
            }
            _ => {}
        }
    }
    ledger.close().await.unwrap();
    assert_eq!(rules(&id), 1);
    id
}

/// Wait until the installed service serves.
async fn serving(layout: &HostLayout) {
    let endpoint = Endpoint::NamedPipe(etd_ipc::SERVICE_PIPE_NAME.into());
    let connector = Arc::new(LocalConnector {
        expectation: ServerExpectation {
            exe_dir: layout.executable.parent().unwrap().to_owned(),
            requirement: ServerRequirement::Service,
        },
    });
    fn request<T>(body: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        request.metadata_mut().insert(
            VERSION_METADATA_KEY,
            version_metadata_value().parse().unwrap(),
        );
        request
    }
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let attempt = async {
                let channel = tonic::transport::Endpoint::from_static("http://localhost")
                    .connect_with_connector(ClientIo::new(connector.clone(), endpoint.clone()))
                    .await?;
                let mut client = HostServiceClient::new(channel);
                client
                    .handshake(request(Hello {
                        major: VERSION_MAJOR,
                        minor: VERSION_MINOR,
                        ..Default::default()
                    }))
                    .await?;
                let snapshot = client
                    .snapshot(request(SnapshotRequest {}))
                    .await?
                    .into_inner();
                Ok::<_, Box<dyn std::error::Error>>(snapshot.phase() == HostPhase::Serving)
            };
            if matches!(attempt.await, Ok(true)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the service never served:\n{}", log(layout)));
}

/// Everything the service logged.
fn log(layout: &HostLayout) -> String {
    let mut logs: Vec<_> = std::fs::read_dir(&layout.state)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("host.log"))
        })
        .collect();
    logs.sort();
    logs.iter()
        .map(|path| std::fs::read_to_string(path).unwrap_or_default())
        .collect()
}

/// Run `line` as LocalSystem through a one-off scheduled task, with the
/// `ETD_CI_FW` knobs; its output.
fn as_system(knobs: &str, line: &str) -> String {
    let dir = tempfile::Builder::new()
        .prefix("etd-fw2-service-")
        .tempdir_in(r"C:\Windows\Temp")
        .unwrap();
    let out = dir.path().join("out.txt");
    let script = dir.path().join("run.cmd");
    std::fs::write(
        &script,
        format!(
            "@set ETD_CI_FW={knobs}\r\n@{line} > \"{}\" 2>&1\r\n@echo exit %errorlevel% >> \"{}\"\r\n",
            out.display(),
            out.display()
        ),
    )
    .unwrap();
    let schtasks = |args: &[&str]| {
        let output = tool("schtasks.exe").args(args).output().unwrap();
        (output.status.success(), text(&output))
    };
    const TASK: &str = "etd-fw2-ci-service";
    let run = format!("\"{}\"", script.display());
    let (created, detail) = schtasks(&[
        "/create", "/f", "/tn", TASK, "/ru", "SYSTEM", "/rl", "HIGHEST", "/sc", "once", "/st",
        "00:00", "/tr", &run,
    ]);
    assert!(created, "{detail}");
    let (ran, detail) = schtasks(&["/run", "/tn", TASK]);
    assert!(ran, "{detail}");
    let until = Instant::now() + Duration::from_secs(180);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let (_, listing) = schtasks(&["/query", "/tn", TASK, "/fo", "list", "/v"]);
        let field = |name: &str| {
            listing
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|v| v.trim().to_owned())
        };
        let status = field("Status:").unwrap_or_default();
        let result = field("Last Result:").and_then(|v| v.parse::<i64>().ok());
        match result {
            // 267009: running; 267011: not yet run.
            Some(code) if status != "Running" && code != 267009 && code != 267011 => break,
            _ => assert!(
                Instant::now() < until,
                "the SYSTEM task did not finish: {listing}"
            ),
        }
    }
    let _ = schtasks(&["/delete", "/f", "/tn", TASK]);
    std::fs::read_to_string(&out).unwrap_or_default()
}

#[tokio::test]
#[ignore = "requires a disposable elevated CI runner and ETD_HOST_CI_INSTALL=1"]
async fn the_installed_service_reclaims_a_rule_through_powershell() {
    if std::env::var("ETD_HOST_CI_INSTALL").as_deref() != Ok("1")
        || std::env::var("CI").as_deref() != Ok("true")
    {
        eprintln!("skipped: privileged service installation is CI-only");
        return;
    }
    assert!(NativeServiceManager.entry_is_elevated().unwrap());
    let binary = env!("CARGO_BIN_EXE_etd-host");
    let layout = NativeHostFilesystem.service_layout().unwrap();
    assert!(!layout.state.exists() && !layout.executable.exists());
    let installed = host(binary).arg("install").output().unwrap();
    assert!(installed.status.success(), "{}", text(&installed));
    let image = layout.executable.canonicalize().unwrap();
    let mut planted = Rules(Vec::new());

    // Everything that can fail runs here, so the uninstall below always
    // happens.
    let outcome = tokio::spawn({
        let layout = layout.clone();
        async move {
            serving(&layout).await;
            println!("installed and serving: {:?}", service());

            // ---- The service itself, at its start ----
            sc(&["stop", SERVICE_NAME]);
            wait_for("STOPPED");
            let first = plant(&layout, "fw2-service-a").await;
            let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}");
            let set = tool("reg.exe")
                .args([
                    "add",
                    &key,
                    "/v",
                    "Environment",
                    "/t",
                    "REG_MULTI_SZ",
                    "/d",
                    "ETD_CI_FW=unlisted,unreadable",
                    "/f",
                ])
                .output()
                .unwrap();
            assert!(set.status.success(), "{}", text(&set));
            let started = Instant::now();
            println!("start: {}", sc(&["start", SERVICE_NAME]).trim());
            serving(&layout).await;
            let (_, pid) = service();
            let until = Instant::now() + Duration::from_secs(60);
            while rules(&first) != 0 {
                assert!(
                    Instant::now() < until,
                    "the service left the rule:\n{}",
                    log(&layout)
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            println!(
                "the service (pid {pid}) removed rule {first} within {:?} of its start; its children now: [{}]",
                started.elapsed(),
                children(pid)
            );
            // The shell ends by itself once idle; the service goes on.
            tokio::time::sleep(Duration::from_secs(6)).await;
            let left = children(pid);
            println!("six seconds later its children: [{left}]");
            assert!(
                !left.to_ascii_lowercase().contains("pwsh")
                    && !left.to_ascii_lowercase().contains("powershell"),
                "{left}"
            );
            assert_eq!(service().0, "RUNNING");
            let stopping = Instant::now();
            sc(&["stop", SERVICE_NAME]);
            wait_for("STOPPED");
            println!("stopped in {:?}", stopping.elapsed());
            assert_eq!(children(pid), "", "a stopped service leaves no process");
            let logged = log(&layout);
            let accepted: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains("firewall.accepted"))
                .collect();
            println!("the service's log:\n{}", accepted.join("\n"));
            assert!(
                accepted
                    .iter()
                    .any(|line| line.contains("PowerShell fallback (pwsh 7.")),
                "the service did not say it used the fallback:\n{logged}"
            );

            // ---- `etd-host reclaim`, the service stopped ----
            let second = plant(&layout, "fw2-service-b").await;
            let output = as_system(
                "unlisted,unreadable,nopwsh",
                // Not the canonical form: cmd.exe takes no long-path prefix.
                &format!(
                    "\"{}\" reclaim --mode service",
                    layout.executable.display()
                ),
            );
            println!("reclaim as LocalSystem:\n{output}");
            assert!(output.contains("exit 0"), "{output}");
            assert!(
                output.contains("Firewall rules were handled through PowerShell")
                    && output.contains("PowerShell fallback (Windows PowerShell, "),
                "{output}"
            );
            assert_eq!(rules(&second), 0, "reclaim left the rule");
            vec![first, second]
        }
    })
    .await;
    if let Ok(ids) = &outcome {
        planted.0.clone_from(ids);
    } else {
        eprintln!("the service's log:\n{}", log(&layout));
        // Whatever was planted is in our group.
        let _ = tool(r"WindowsPowerShell\v1.0\powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("Remove-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue"),
            ])
            .output();
    }

    let cleanup = host(&image).arg("uninstall").output().unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while layout.state.exists()
            || layout.executable.parent().unwrap().exists()
            || LifecycleJournal::open(&layout).unwrap().is_some()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("uninstall did not finish");
    assert!(cleanup.status.success(), "{}", text(&cleanup));
    outcome.unwrap();
}
