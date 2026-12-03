//! Key-free qualification of two disposable local native release peers.
//! No installed product, system policy changes, or external endpoints.
use etd_contract::{QueryKind, v1::query_response::Result as QueryResult};
use etd_core_api::{CoreDescriptor, CoreDriver, CoreEndpoint, CoreSession};
use etd_core_easytier::EasyTierDriver;
use sha2::{Digest, Sha256};
use std::{
    env,
    fmt::Write as _,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::process::{Child, Command};

// Reuse the production loopback framing without changing any adapter API.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "../src/session/transport.rs"]
mod fixture_transport;

fn runner_temp() -> PathBuf {
    for (name, expected) in [
        ("ETD_G2_CI", "1"),
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
    ] {
        assert_eq!(env::var(name).as_deref(), Ok(expected), "{name}");
    }
    let temp = PathBuf::from(env::var_os("RUNNER_TEMP").unwrap())
        .canonicalize()
        .unwrap();
    let workspace = PathBuf::from(env::var_os("GITHUB_WORKSPACE").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(temp.file_name().and_then(|v| v.to_str()), Some("_temp"));
    assert!(workspace.starts_with(temp.parent().unwrap()));
    temp
}

fn reserve() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).unwrap()
}

struct Fixture {
    child: Child,
    management: CoreEndpoint,
}

impl Fixture {
    fn start(
        binary: &Path,
        dir: &Path,
        config: &str,
        management: TcpListener,
        namespace: Option<&str>,
    ) -> Self {
        fs::create_dir(dir).unwrap();
        let config_path = dir.join("config.toml");
        fs::write(&config_path, config).unwrap();
        let endpoint = CoreEndpoint(management.local_addr().unwrap());
        let mut command = if let Some(namespace) = namespace {
            // Only the disposable, two-endpoint test namespace from the runner.
            let mut command = Command::new("/usr/sbin/ip");
            command.args(["netns", "exec", namespace]).arg(binary);
            command
        } else {
            Command::new(binary)
        };
        command
            .arg("-c")
            .arg(config_path)
            .arg("--disable-env-parsing")
            .arg("--console-log-level")
            .arg("info")
            .arg("--file-log-level")
            .arg("off")
            .arg("--file-log-dir")
            .arg(dir)
            .arg("--rpc-portal")
            .arg(endpoint.0.to_string())
            .arg("--rpc-portal-whitelist")
            .arg("127.0.0.1/32")
            .env_clear()
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            if let Some(root) = env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
            command.creation_flags(0x0800_0000);
        }
        drop(management);
        Self {
            child: command.spawn().expect("start disposable fixture"),
            management: endpoint,
        }
    }

    async fn ready(
        &mut self,
        driver: &EasyTierDriver,
        descriptor: &CoreDescriptor,
    ) -> Box<dyn CoreSession> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(self.child.try_wait().unwrap().is_none(), "fixture exited");
            if let Ok(session) = driver.attach(&self.management, descriptor).await {
                session
                    .wait_ready(deadline)
                    .await
                    .expect("fixture readiness");
                return session;
            }
            assert!(Instant::now() < deadline, "fixture attach timed out");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

async fn sample(session: &dyn CoreSession, expected: &str) -> Option<(usize, usize, bool)> {
    let response = session.query(QueryKind::Nodes).await.ok()?;
    let QueryResult::Nodes(nodes) = response.result? else {
        return None;
    };
    let remote = nodes.nodes.iter().filter(|node| !node.is_self);
    Some((
        nodes.nodes.len(),
        remote.clone().count(),
        remote
            .clone()
            .any(|node| node.ipv4_cidr.split('/').next() == Some(expected)),
    ))
}

fn is_fixture_host_prefix(value: &str) -> bool {
    // A host address and its explicit /32 spelling denote the same prefix.
    let (address, length) = value.split_once('/').unwrap_or((value, "32"));
    address.parse::<std::net::Ipv4Addr>().ok() == Some(std::net::Ipv4Addr::new(203, 0, 113, 73))
        && length.parse::<u8>().ok() == Some(32)
}

#[test]
fn fixture_host_prefix_has_canonical_equivalence() {
    assert!(is_fixture_host_prefix("203.0.113.73"));
    assert!(is_fixture_host_prefix("203.0.113.73/32"));
    assert!(!is_fixture_host_prefix("203.0.113.73/24"));
    assert!(!is_fixture_host_prefix("203.0.113.74/32"));
    assert!(!is_fixture_host_prefix("203.0.113.73/32/32"));
}

async fn sample_routes(session: &dyn CoreSession) -> Option<(usize, usize, usize, bool)> {
    let response = session.query(QueryKind::Routes).await.ok()?;
    let QueryResult::Routes(routes) = response.result? else {
        return None;
    };
    let matching_peer =
        |route: &etd_contract::v1::Route| route.ipv4_cidr.split('/').next() == Some("192.0.2.42");
    let matching_prefix = |route: &etd_contract::v1::Route| {
        route
            .proxy_cidrs
            .iter()
            .any(|prefix| is_fixture_host_prefix(prefix))
    };
    Some((
        routes.routes.len(),
        routes
            .routes
            .iter()
            .filter(|route| matching_peer(route))
            .count(),
        routes
            .routes
            .iter()
            .filter(|route| matching_prefix(route))
            .count(),
        routes
            .routes
            .iter()
            .any(|route| matching_peer(route) && matching_prefix(route)),
    ))
}

fn staged_binary() -> PathBuf {
    let workspace = PathBuf::from(env::var_os("GITHUB_WORKSPACE").unwrap())
        .canonicalize()
        .unwrap();
    let binary = PathBuf::from(env::var_os("ETD_G2_BIN").unwrap())
        .join("cores/2.7.1")
        .join(if cfg!(windows) {
            "easytier-core.exe"
        } else {
            "easytier-core"
        })
        .canonicalize()
        .unwrap();
    assert!(binary.starts_with(workspace), "expected staged release");
    let digest = Sha256::digest(fs::read(&binary).unwrap());
    let mut hex = String::with_capacity(64);
    for byte in digest.iter() {
        write!(&mut hex, "{byte:02x}").unwrap();
    }
    assert!(
        hex == env::var("ETD_G2_SHA").unwrap(),
        "staged release digest differs"
    );
    binary
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn local_proxy_count(endpoint: &CoreEndpoint) -> Option<(usize, bool)> {
    use easytier_core::rpc::standalone::StandAloneClient;
    use easytier_proto::{
        api::instance::{
            InstanceIdentifier, PeerManageRpc, PeerManageRpcClientFactory, ShowNodeInfoRequest,
            instance_identifier,
        },
        rpc_types::controller::BaseController,
    };
    assert!(endpoint.0.ip().is_loopback());
    // This is called only after the observer has verified the exact owned,
    // key-free fixture process/config and its namespace-local endpoint.
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut client = StandAloneClient::new(fixture_transport::LoopbackDialer(endpoint.0));
        let rpc = client
            .scoped_client::<PeerManageRpcClientFactory<BaseController>>(String::new())
            .await
            .ok()?;
        let id = uuid::Uuid::parse_str("3f9a1c2e-5b7d-4e21-9c4a-7d2f8e1b6a90").ok()?;
        let response = rpc
            .show_node_info(
                BaseController::default(),
                ShowNodeInfoRequest {
                    instance: Some(InstanceIdentifier {
                        selector: Some(instance_identifier::Selector::Id(id.into())),
                    }),
                },
            )
            .await
            .ok()?;
        let node = response.node_info?;
        // The upstream message also carries opaque config text. It is never
        // inspected, formatted or published by the fixture.
        if node.proxy_cidrs.len() > 16 {
            return None;
        }
        Some((
            node.proxy_cidrs.len(),
            node.proxy_cidrs
                .iter()
                .any(|prefix| is_fixture_host_prefix(prefix)),
        ))
    })
    .await
    .ok()
    .flatten()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn local_proxy_summary(text: &str, endpoint: &CoreEndpoint) -> serde_json::Value {
    use easytier_core::config::toml::{ConfigLoader, TomlConfigLoader};
    let parsed = TomlConfigLoader::new_from_str(text).ok().map(|loaded| {
        let proxies = loaded.get_proxy_cidrs();
        (
            proxies.len(),
            proxies.len() == 1
                && proxies[0].cidr.network_length() == 32
                && proxies[0].cidr.first_address() == std::net::Ipv4Addr::new(203, 0, 113, 73),
        )
    });
    let local = local_proxy_count(endpoint).await;
    serde_json::json!({
        "parser_count": parsed.map(|v| v.0),
        "parser_expected": parsed.map(|v| v.1),
        "native_local_count": local.map(|v| v.0),
        "native_local_expected": local.map(|v| v.1),
    })
}

// The listener's management stays on its own namespace loopback. This
// helper verifies the exact disposable process/config before observing it.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "internal child of the disposable namespace fixture"]
async fn observe_private_namespace_listener() {
    let temp = runner_temp();
    let root = PathBuf::from(env::var_os("ETD_G2_NS_FIXTURE_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    assert!(root.starts_with(&temp));
    let config = root.join("listener/config.toml");
    assert!(config.is_file());
    let pid: u32 = env::var("ETD_G2_NS_LISTENER_PID").unwrap().parse().unwrap();
    let port: u16 = env::var("ETD_G2_NS_LISTENER_PORT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(port != 0);
    let binary = staged_binary();
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if fs::read_link(proc_dir.join("exe")).is_ok_and(|p| p == binary) {
            let cmdline = fs::read(proc_dir.join("cmdline")).unwrap();
            assert!(
                cmdline
                    .split(|b| *b == 0)
                    .any(|arg| arg == config.as_os_str().as_encoded_bytes()),
                "not the private fixture process"
            );
            break;
        }
        assert!(Instant::now() < deadline, "fixture process not identified");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let driver = EasyTierDriver;
    let descriptor = driver.identify(&binary).await.unwrap();
    let endpoint = CoreEndpoint(([127, 0, 0, 1], port).into());
    let session = loop {
        if let Ok(session) = driver.attach(&endpoint, &descriptor).await {
            assert!(
                session.wait_ready(deadline).await.is_ok(),
                "fixture readiness failed"
            );
            break session;
        }
        assert!(Instant::now() < deadline, "fixture attach timed out");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    if env::var("ETD_G2_ROUTE_QUALIFICATION").as_deref() == Ok("1") {
        let text = fs::read_to_string(&config).expect("private fixture config");
        fs::write(
            root.join("listener-proxy-summary"),
            serde_json::to_vec(&local_proxy_summary(&text, &endpoint).await).unwrap(),
        )
        .unwrap();
    }
    fs::write(root.join("listener-ready"), b"ready").unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    while !root.join("listener-done").exists() && Instant::now() < deadline {
        let summary = sample(session.as_ref(), "192.0.2.41").await;
        let temp_summary = root.join("listener-summary.tmp");
        fs::write(&temp_summary, serde_json::to_vec(&summary).unwrap()).unwrap();
        fs::rename(temp_summary, root.join("listener-summary")).unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

#[tokio::test]
#[ignore = "runs two plain no-TUN peers only on isolated GitHub-hosted runners"]
async fn qualify_plain_native_peer_fixture() {
    let temp = runner_temp();
    let binary = staged_binary();
    let driver = EasyTierDriver;
    let descriptor = driver
        .identify(&binary)
        .await
        .expect("identify staged release");
    assert_eq!(driver.profile(&descriptor).unwrap().id, "2.7.1-0d9c52b");
    let root = tempfile::tempdir_in(temp).unwrap();
    let network = format!(
        "plain-{}",
        root.path().file_name().unwrap().to_string_lossy()
    );
    let namespace = env::var("ETD_G2_NETNS").ok();
    if let Some(name) = &namespace {
        if !cfg!(target_os = "linux") {
            panic!("namespace control is Linux only");
        }
        assert!(
            name.starts_with("etdqa-")
                && name.len() == 14
                && name[6..].bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid fixture namespace"
        );
    }
    let route_required = env::var("ETD_G2_ROUTE_QUALIFICATION").as_deref() == Ok("1");
    assert!(
        !route_required || namespace.is_some() || cfg!(target_os = "macos"),
        "route control requires local isolated link"
    );
    let listener_port = reserve();
    let dial = format!(
        "tcp://{}:{}",
        if namespace.is_some() {
            "198.51.100.2"
        } else {
            "127.0.0.1"
        },
        listener_port.local_addr().unwrap().port()
    );
    let management_a = reserve();
    let listener_management_port = management_a.local_addr().unwrap().port();
    let management_b = reserve();
    // Same plain local topology as the installed-host fixture; both peers
    // deliberately use no-TUN so this standalone control owns no OS adapter.
    let flags = "[flags]\nno_tun = true\nuse_smoltcp = true\nenable_ipv6 = false\ndisable_udp_hole_punching = true\ndisable_upnp = true\n";
    let mut listener_config = format!(
        "instance_name = \"fixture-a\"\ninstance_id = \"3f9a1c2e-5b7d-4e21-9c4a-7d2f8e1b6a90\"\nipv4 = \"192.0.2.42/28\"\nlisteners = [\"{dial}\"]\nstun_servers = []\nstun_servers_v6 = []\ntcp_stun_servers = []\n[network_identity]\nnetwork_name = \"{network}\"\n{flags}"
    );
    if route_required {
        listener_config.push_str("[[proxy_network]]\ncidr = \"203.0.113.73/32\"\n");
    }
    let dialer_config = format!(
        "instance_name = \"fixture-b\"\ninstance_id = \"3f9a1c2e-5b7d-4e21-9c4a-7d2f8e1b6a91\"\nipv4 = \"192.0.2.41/28\"\nlisteners = []\nstun_servers = []\nstun_servers_v6 = []\ntcp_stun_servers = []\n[network_identity]\nnetwork_name = \"{network}\"\n[[peer]]\nuri = \"{dial}\"\n{flags}"
    );
    drop(listener_port);
    let mut listener = Fixture::start(
        &binary,
        &root.path().join("listener"),
        &listener_config,
        management_a,
        namespace.as_deref(),
    );
    let mut observer = if let Some(namespace) = namespace.as_deref() {
        let mut command = Command::new("/usr/sbin/ip");
        command
            .args(["netns", "exec", namespace])
            .arg(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "observe_private_namespace_listener"])
            .env("ETD_G2_NS_FIXTURE_ROOT", root.path())
            .env(
                "ETD_G2_NS_LISTENER_PID",
                listener.child.id().unwrap().to_string(),
            )
            .env(
                "ETD_G2_NS_LISTENER_PORT",
                listener_management_port.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000);
        let mut child = command
            .spawn()
            .expect("start namespace-local listener observer");
        let deadline = Instant::now() + Duration::from_secs(45);
        while !root.path().join("listener-ready").is_file() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "fixture listener observer exited"
            );
            assert!(
                Instant::now() < deadline,
                "fixture listener observer timed out"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Some(child)
    } else {
        None
    };
    let listener_session = if observer.is_none() {
        Some(listener.ready(&driver, &descriptor).await)
    } else {
        None
    };
    let local_proxy_ok = if route_required {
        let value: serde_json::Value = if namespace.is_some() {
            serde_json::from_slice(
                &fs::read(root.path().join("listener-proxy-summary")).expect("local proxy summary"),
            )
            .expect("typed local proxy summary")
        } else {
            #[cfg(target_os = "macos")]
            {
                local_proxy_summary(&listener_config, &listener.management).await
            }
            #[cfg(not(target_os = "macos"))]
            unreachable!("route qualifier requires an isolated link")
        };
        println!("native local proxy aggregate: {value}");
        value["parser_count"] == 1
            && value["parser_expected"] == true
            && value["native_local_expected"] == true
            && value["native_local_count"] == 1
    } else {
        true
    };
    let mut dialer = Fixture::start(
        &binary,
        &root.path().join("dialer"),
        &dialer_config,
        management_b,
        None,
    );
    let dialer_session = dialer.ready(&driver, &descriptor).await;
    let deadline = Instant::now() + Duration::from_secs(75);
    let (a, b, routes) = loop {
        assert!(
            listener.child.try_wait().unwrap().is_none()
                && dialer.child.try_wait().unwrap().is_none(),
            "fixture exited"
        );
        let a = if let Some(session) = &listener_session {
            sample(session.as_ref(), "192.0.2.41").await
        } else {
            fs::read(root.path().join("listener-summary"))
                .ok()
                .and_then(|bytes| {
                    serde_json::from_slice::<Option<(usize, usize, bool)>>(&bytes).ok()
                })
                .flatten()
        };
        let b = sample(dialer_session.as_ref(), "192.0.2.42").await;
        let routes = if route_required {
            sample_routes(dialer_session.as_ref()).await
        } else {
            None
        };
        let qualified = a.is_some_and(|v| v.2)
            && b.is_some_and(|v| v.2)
            && (!route_required || routes.is_some_and(|v| v.3))
            && local_proxy_ok;
        if qualified || Instant::now() >= deadline {
            break (a, b, routes);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    };
    println!(
        "native plain fixture aggregate: {}",
        serde_json::json!({
            "listener_nodes_remote_seen": a,
            "dialer_nodes_remote_seen": b
        })
    );
    if route_required {
        let value = routes.map(|(total, peer, prefix, published)| {
            serde_json::json!({
                "remote_route_count": total, "matching_peer_count": peer,
                "matching_prefix_count": prefix, "published": published
            })
        });
        println!(
            "native plain fixture route aggregate: {}",
            serde_json::json!(value)
        );
    }
    drop(listener_session);
    drop(dialer_session);
    if let Some(child) = &mut observer {
        fs::write(root.path().join("listener-done"), b"done").unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("listener observer exit timed out")
            .unwrap();
        assert!(status.success(), "listener observer failed");
    }
    listener
        .child
        .kill()
        .await
        .expect("stop disposable listener");
    dialer.child.kill().await.expect("stop disposable dialer");
    assert!(
        a.is_some_and(|v| v.2) && b.is_some_and(|v| v.2),
        "mutual plain peer not observed"
    );
    assert!(
        local_proxy_ok,
        "fixture local proxy readback did not qualify"
    );
    assert!(
        !route_required || routes.is_some_and(|v| v.3),
        "test-only proxy advertisement not observed"
    );
}
