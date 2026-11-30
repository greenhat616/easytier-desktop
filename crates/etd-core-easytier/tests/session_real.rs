//! Opt-in check against the pinned native binary (not the portable library).
//! Set ETD_EASYTIER_CORE to the absolute path of the bundled release kernel
//! (`cargo xtask fetch-cores --target host`); CI runs this on all three OSes.
#[path = "plan_fixtures.rs"]
mod fixtures;

use etd_contract::{QueryKind, v1::query_response::Result as QueryResult};
use etd_core_api::CoreDriver;
use etd_core_easytier::EasyTierDriver;
use std::{
    net::TcpListener,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::process::Command;

#[tokio::test]
#[ignore = "requires ETD_EASYTIER_CORE pointing to the pinned native kernel"]
async fn real_kernel_identify_launch_ready_query() {
    launch_ready_query(false).await;
}

#[tokio::test]
#[ignore = "requires ETD_EASYTIER_CORE pointing to the pinned native kernel"]
async fn real_kernel_secure_mode_and_static_credential() {
    launch_ready_query(true).await;
}

async fn launch_ready_query(secure: bool) {
    let binary = PathBuf::from(
        std::env::var_os("ETD_EASYTIER_CORE")
            .expect("set ETD_EASYTIER_CORE to the pinned native binary"),
    );
    assert!(binary.is_absolute() && binary.is_file());
    let driver = EasyTierDriver;
    let descriptor = driver.identify(&binary).await.unwrap();
    let profile = driver
        .profile(&descriptor)
        .expect("kernel revision must match the adapter");
    let temp = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    let management = port.local_addr().unwrap();
    let mut spec = fixtures::basic();
    spec.peers.clear();
    spec.no_listener = true;
    spec.no_tun = true;
    if secure {
        use easytier_core::config::normalize_secure_mode_config;
        use easytier_proto::common::SecureModeConfig;
        use etd_contract::v1::{
            ManagedCredential, ManagedCredentials, OwnKeys, SecureMode, secure_mode::KeySource,
        };
        // Fresh ephemeral test-only material; never print it or the generated TOML.
        let keys = || {
            normalize_secure_mode_config(SecureModeConfig {
                enabled: true,
                local_private_key: None,
                local_public_key: None,
            })
            .unwrap()
        };
        let node = keys();
        let managed = keys();
        spec.secure_mode = Some(SecureMode {
            key_source: Some(KeySource::OwnKeys(OwnKeys {
                private_key: node.local_private_key,
                public_key: node.local_public_key,
                ..Default::default()
            })),
        });
        spec.managed_credentials = Some(ManagedCredentials {
            values: vec![ManagedCredential {
                credential_id: "runner-test".into(),
                credential_secret: managed.local_private_key,
                expiry_unix: 4_102_444_800,
                reusable: Some(true),
                ..Default::default()
            }],
        });
    }
    let mut ctx = fixtures::user_ctx(spec);
    ctx.inputs.runtime_dir = temp.path().to_owned();
    ctx.inputs.management = management;
    ctx.inputs.core.binary = binary;
    ctx.inputs.core.version = descriptor.version.clone();
    ctx.inputs.core.proto_revision = descriptor.proto_revision.clone();
    ctx.inputs.core.profile = Some(profile.id);
    let plan = if secure {
        // Test the native parser/runtime without advertising a key-bearing
        // capability in the actual production planner. This is a test-only
        // fixture, not proof of the real host publication path.
        assert!(matches!(
            driver.plan_launch(&ctx),
            Err(etd_core_api::CoreError::FeatureRejected { .. })
        ));
        let settings =
            etd_core_easytier::plan::spec::Settings::from_spec(&ctx.inputs.spec).unwrap();
        let text = etd_core_easytier::plan::spec::render_toml(
            &settings,
            &ctx.instance,
            etd_core_easytier::plan::Platform::current(),
            &ctx.inputs.interface_name,
        )
        .unwrap();
        ctx.inputs.spec.secure_mode = None;
        ctx.inputs.spec.managed_credentials = None;
        let mut plan = driver.plan_launch(&ctx).unwrap();
        plan.files[0].contents = text.into_bytes();
        plan.command
            .args
            .extend(["--file-log-level".into(), "off".into()]);
        plan
    } else {
        driver.plan_launch(&ctx).unwrap()
    };
    for file in plan.files {
        std::fs::write(file.path, file.contents).unwrap();
    }
    let mut args = plan.command.args;
    if secure {
        let level = args
            .iter()
            .position(|arg| arg == "--console-log-level")
            .unwrap();
        args[level + 1] = "debug".into();
    }
    let mut command = Command::new(plan.command.executable);
    command
        .args(args)
        .current_dir(temp.path())
        .env_clear()
        .envs(plan.command.env)
        .stdin(Stdio::null())
        .stdout(if secure {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(if secure {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    drop(port);
    let mut child = command.spawn().unwrap();
    // Capture output in memory on the disposable runner, never in CI logs.
    let captured = if secure {
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        Some(tokio::spawn(async move {
            let mut out_sink = tokio::io::sink();
            let mut err_sink = tokio::io::sink();
            let (out, err) = tokio::join!(
                tokio::io::copy(&mut stdout, &mut out_sink),
                tokio::io::copy(&mut stderr, &mut err_sink)
            );
            out.unwrap() + err.unwrap()
        }))
    } else {
        None
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let session = loop {
        assert!(
            child.try_wait().unwrap().is_none(),
            "kernel exited before management was ready"
        );
        if let Ok(session) = driver.attach(&plan.endpoint, &descriptor).await {
            break session;
        }
        assert!(Instant::now() < deadline, "management attachment timed out");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let info = session.wait_ready(deadline).await.unwrap();
    assert_eq!(info.hostname.as_deref(), Some("laptop"));
    let QueryResult::Nodes(nodes) = session
        .query(QueryKind::Nodes)
        .await
        .unwrap()
        .result
        .unwrap()
    else {
        panic!("expected nodes");
    };
    assert!(
        nodes
            .nodes
            .iter()
            .any(|n| n.is_self && Some(n.peer_id) == info.peer_id)
    );
    assert!(matches!(
        session.query(QueryKind::Routes).await.unwrap().result,
        Some(QueryResult::Routes(_))
    ));
    assert!(matches!(
        session.query(QueryKind::Traffic).await.unwrap().result,
        Some(QueryResult::Traffic(_))
    ));
    session.poll_events(None).await.unwrap();
    drop(session);
    child.kill().await.unwrap();
    if let Some(captured) = captured {
        assert!(captured.await.unwrap() > 0, "debug stream was empty");
        for entry in std::fs::read_dir(temp.path()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().contains("easytier.log") {
                assert_eq!(
                    entry.metadata().unwrap().len(),
                    0,
                    "raw file logging must remain off"
                );
            }
        }
    }
}
