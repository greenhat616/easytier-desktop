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
    fn start(binary: &Path, dir: &Path, config: &str, management: TcpListener) -> Self {
        fs::create_dir(dir).unwrap();
        let config_path = dir.join("config.toml");
        fs::write(&config_path, config).unwrap();
        let endpoint = CoreEndpoint(management.local_addr().unwrap());
        let mut command = Command::new(binary);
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

#[tokio::test]
#[ignore = "runs two plain no-TUN peers only on isolated GitHub-hosted runners"]
async fn qualify_plain_native_peer_fixture() {
    let temp = runner_temp();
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
    let listener_port = reserve();
    let dial = format!("tcp://{}", listener_port.local_addr().unwrap());
    let management_a = reserve();
    let management_b = reserve();
    // Same plain local topology as the installed-host fixture; both peers
    // deliberately use no-TUN so this standalone control owns no OS adapter.
    let flags = "[flags]\nno_tun = true\nuse_smoltcp = true\nenable_ipv6 = false\ndisable_udp_hole_punching = true\ndisable_upnp = true\n";
    let listener_config = format!(
        "instance_name = \"fixture-a\"\ninstance_id = \"3f9a1c2e-5b7d-4e21-9c4a-7d2f8e1b6a90\"\nipv4 = \"192.0.2.42/28\"\nlisteners = [\"{dial}\"]\nstun_servers = []\nstun_servers_v6 = []\ntcp_stun_servers = []\n[network_identity]\nnetwork_name = \"{network}\"\n{flags}"
    );
    let dialer_config = format!(
        "instance_name = \"fixture-b\"\ninstance_id = \"3f9a1c2e-5b7d-4e21-9c4a-7d2f8e1b6a91\"\nipv4 = \"192.0.2.41/28\"\nlisteners = []\nstun_servers = []\nstun_servers_v6 = []\ntcp_stun_servers = []\n[network_identity]\nnetwork_name = \"{network}\"\n[[peer]]\nuri = \"{dial}\"\n{flags}"
    );
    drop(listener_port);
    let mut listener = Fixture::start(
        &binary,
        &root.path().join("listener"),
        &listener_config,
        management_a,
    );
    let listener_session = listener.ready(&driver, &descriptor).await;
    let mut dialer = Fixture::start(
        &binary,
        &root.path().join("dialer"),
        &dialer_config,
        management_b,
    );
    let dialer_session = dialer.ready(&driver, &descriptor).await;
    let deadline = Instant::now() + Duration::from_secs(75);
    let (a, b) = loop {
        assert!(
            listener.child.try_wait().unwrap().is_none()
                && dialer.child.try_wait().unwrap().is_none(),
            "fixture exited"
        );
        let a = sample(listener_session.as_ref(), "192.0.2.41").await;
        let b = sample(dialer_session.as_ref(), "192.0.2.42").await;
        if a.is_some_and(|v| v.2) && b.is_some_and(|v| v.2) || Instant::now() >= deadline {
            break (a, b);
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
    drop(listener_session);
    drop(dialer_session);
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
}
