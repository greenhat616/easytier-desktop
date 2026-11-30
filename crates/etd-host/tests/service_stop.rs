//! Stopping the installed system service while no instance runs
//! (topic#64): the stop is short and ends with the ledger closed and the
//! host lock given back, whatever a client is doing at that moment: gone,
//! connected and idle, reading its subscription, or holding its connection
//! without ever reading it again.
//!
//! Only the dedicated, elevated CI job may install a machine-wide service.
#![cfg(windows)]

use etd_client::stub::host_service_client::HostServiceClient;
use etd_contract::{
    VERSION_MAJOR, VERSION_METADATA_KEY, VERSION_MINOR,
    v1::{Hello, HostPhase, SnapshotRequest, SubscribeRequest},
    version_metadata_value,
};
use etd_ipc::{
    Endpoint, ServerExpectation, ServerRequirement, platform::LocalConnector, tonic_io::ClientIo,
};
use etd_sysfx_os::service::{
    HostFilesystem, HostLayout, LifecycleJournal, NativeHostFilesystem, NativeServiceManager,
    SERVICE_NAME, ServiceManager,
};
use etd_testkit::no_window::NoWindow;
use std::{
    path::Path,
    process::{Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Runtime;
use tonic::transport::Channel;

const SYSTEM32: &str = r"C:\Windows\System32";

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

fn sc(args: &[&str]) -> String {
    text(&tool("sc.exe").args(args).output().unwrap())
}

/// The service's state as `sc queryex` names it.
fn state() -> String {
    let listing = sc(&["queryex", SERVICE_NAME]);
    listing
        .lines()
        .find_map(|line| line.trim().strip_prefix("STATE"))
        .and_then(|rest| rest.split(':').nth(1))
        .and_then(|value| value.split_whitespace().nth(1))
        .unwrap_or_default()
        .to_owned()
}

fn wait_for(wanted: &str, within: Duration) {
    let until = Instant::now() + within;
    while state() != wanted {
        assert!(
            Instant::now() < until,
            "the service did not reach {wanted}: {}",
            sc(&["queryex", SERVICE_NAME])
        );
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn request<T>(body: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(body);
    request.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().unwrap(),
    );
    request
}

/// A client of the service that saw it serving, on `runtime`.
fn client(runtime: &Runtime, layout: &HostLayout) -> HostServiceClient<Channel> {
    let endpoint = Endpoint::NamedPipe(etd_ipc::SERVICE_PIPE_NAME.into());
    let connector = Arc::new(LocalConnector {
        expectation: ServerExpectation {
            exe_dir: layout.executable.parent().unwrap().to_owned(),
            requirement: ServerRequirement::Service,
        },
    });
    let connected = runtime.block_on(async {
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
                    Ok::<_, Box<dyn std::error::Error>>(
                        (snapshot.phase() == HostPhase::Serving).then_some(client),
                    )
                };
                if let Ok(Some(client)) = attempt.await {
                    break client;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
    });
    connected.unwrap_or_else(|_| panic!("the service never served:\n{}", log(layout)))
}

fn threads() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

/// What a client is doing when the service is stopped.
#[derive(Clone, Copy, Debug)]
enum Stance {
    /// It connected, asked and has left: its connection is closed.
    Left,
    /// Connected, nothing asked at the moment, answering the server.
    Idle,
    /// Reading its event subscription, as the desktop UI does.
    Subscribed,
    /// Connected and never read again: a suspended or hung program.
    Silent,
}

impl Stance {
    /// The longest the stop may take: under a second, but for the client
    /// that answers nothing, whom the host gives the time it gives final
    /// replies (3 s) before it closes the connection itself.
    fn bound(self) -> Duration {
        match self {
            Self::Silent => Duration::from_secs(5),
            _ => Duration::from_secs(1),
        }
    }
}

/// Stop the serving service with a client in `stance`. How long the stop
/// took and what the service logged about it.
fn stop_with(stance: Stance, layout: &HostLayout) -> (Duration, String) {
    // Whatever holds the client's connection during the stop.
    let mut held: Option<(Runtime, HostServiceClient<Channel>)> = None;
    match stance {
        Stance::Left => {
            let runtime = threads();
            drop(client(&runtime, layout));
            // Every task of the client is gone, and its pipe with them.
            runtime.shutdown_timeout(Duration::from_secs(5));
        }
        Stance::Idle => {
            let runtime = threads();
            let client = client(&runtime, layout);
            held = Some((runtime, client));
        }
        Stance::Subscribed => {
            let runtime = threads();
            let mut client = client(&runtime, layout);
            let mut events = runtime
                .block_on(client.subscribe(request(SubscribeRequest { after: None })))
                .expect("subscribe")
                .into_inner();
            runtime.spawn(async move { while let Ok(Some(_)) = events.message().await {} });
            held = Some((runtime, client));
        }
        Stance::Silent => {
            // Driven only inside `block_on`: afterwards nothing reads the
            // connection, and it stays open.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = client(&runtime, layout);
            held = Some((runtime, client));
        }
    }
    let before = log(layout).len();
    let asked = Instant::now();
    sc(&["stop", SERVICE_NAME]);
    wait_for("STOPPED", Duration::from_secs(70));
    let took = asked.elapsed();
    drop(held);
    // The last lines are written as the process ends.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let logged = log(layout).split_off(before);
        if logged.contains("shutdown.ledger_closed") || Instant::now() > until {
            // `lock_kept`, if any, follows at once.
            std::thread::sleep(Duration::from_millis(300));
            return (took, log(layout).split_off(before));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "requires a disposable elevated CI runner and ETD_HOST_CI_INSTALL=1"]
fn a_stop_without_instances_is_short_and_closes_the_ledger() {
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

    // Everything that can fail runs here, so the uninstall below always
    // happens.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut failures = Vec::new();
        for (round, stance) in [
            Stance::Left,
            Stance::Idle,
            Stance::Subscribed,
            Stance::Silent,
            Stance::Left,
        ]
        .into_iter()
        .enumerate()
        {
            if round > 0 {
                sc(&["start", SERVICE_NAME]);
            }
            let (took, logged) = stop_with(stance, &layout);
            let closed = logged.contains("host shutdown: ledger closed");
            let kept = logged.contains("shutdown.lock_kept");
            println!(
                "{stance:?}: stopped in {took:?}; ledger closed: {closed}; lock kept: {kept}\n{}",
                logged
                    .lines()
                    .filter(|line| line.contains("shutdown."))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            if took > stance.bound() || !closed || kept {
                failures.push(format!(
                    "{stance:?}: {took:?} (at most {:?}), ledger closed: {closed}, lock kept: {kept}",
                    stance.bound()
                ));
            }
        }
        failures
    }));
    if outcome.is_err() {
        eprintln!("the service's log:\n{}", log(&layout));
    }

    let cleanup = host(&image).arg("uninstall").output().unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while layout.state.exists()
        || layout.executable.parent().unwrap().exists()
        || LifecycleJournal::open(&layout).unwrap().is_some()
    {
        assert!(Instant::now() < until, "uninstall did not finish");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(cleanup.status.success(), "{}", text(&cleanup));
    let failures = outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
