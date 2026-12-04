//! Native desktop peer used by the crash test. No product dependencies are replaced.
use etd_client::stub::host_service_client::HostServiceClient;
use etd_contract::{
    VERSION_MAJOR, VERSION_METADATA_KEY, VERSION_MINOR,
    v1::{
        ApplyRequest, ClientKind, Desired, EventCursor, GetReceiptRequest, GetReclaimReportRequest,
        Hello, HostMode, MutationHeader, NetworkFlags, NetworkSpec, QueryKind, QueryRequest,
        SnapshotRequest, StreamLogsRequest, SubscribeRequest, network_spec::Ipv4, query_response,
    },
    version_metadata_value,
};
use etd_ipc::{
    Endpoint, ServerExpectation, ServerRequirement, platform::LocalConnector, tonic_io::ClientIo,
};
use prost::Message;
use serde_json::json;
use std::{env, fs, path::PathBuf, sync::Arc};

pub(super) fn request<T>(body: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(body);
    request.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().unwrap(),
    );
    request
}

/// Occurrences of any private marker in `data`.
fn key_hits(data: &[u8], patterns: &[Vec<u8>]) -> usize {
    assert!(
        patterns.iter().all(|pattern| !pattern.is_empty()),
        "empty secret marker"
    );
    patterns
        .iter()
        .map(|pattern| {
            data.windows(pattern.len())
                .filter(|part| *part == pattern.as_slice())
                .count()
        })
        .sum()
}

/// The only leak report: a fixed output category and a count, never the
/// matched bytes. `batch_a_keys.py` parses exactly this form.
fn leak_report(sink: &'static str, hits: usize) -> String {
    format!("KEY_LEAK sink={sink} hits={hits}")
}

fn fail_on_hits(sink: &'static str, hits: usize) {
    if hits > 0 {
        eprintln!("{}", leak_report(sink, hits));
        panic!("KEY_PUBLICATION_LEAK");
    }
}

pub(super) fn check_key_bytes(sink: &'static str, data: &[u8], patterns: &[Vec<u8>]) {
    fail_on_hits(sink, key_hits(data, patterns));
}

pub(super) fn check_key_message<T: Message + std::fmt::Debug>(
    sink: &'static str,
    value: &T,
    patterns: &[Vec<u8>],
) {
    fail_on_hits(
        sink,
        key_hits(&value.encode_to_vec(), patterns)
            + key_hits(format!("{value:?}").as_bytes(), patterns),
    );
}

fn is_fixture_host_prefix(value: &str) -> bool {
    let (address, length) = value.split_once('/').unwrap_or((value, "32"));
    address.parse::<std::net::Ipv4Addr>().ok() == Some(std::net::Ipv4Addr::new(203, 0, 113, 73))
        && length.parse::<u8>().ok() == Some(32)
}

// Return only counts and the expected test-owned peer verdict.
fn node_summary(nodes: &etd_contract::v1::NodeList, peer: &str) -> serde_json::Value {
    let remote = nodes.nodes.iter().filter(|node| !node.is_self);
    json!({
        "peer_seen": remote.clone().any(|node| node.ipv4_cidr.split('/').next() == Some(peer)),
        "nodes": nodes.nodes.len(),
        "remote_nodes": remote.clone().count(),
        "remote_ipv4": remote.clone().filter(|node| !node.ipv4_cidr.is_empty()).count(),
        "remote_tunnel_indicators": remote.map(|node| node.tunnels.len()).sum::<usize>(),
    })
}

// Invoked directly by the test binary. Ordinary nextest discovery does no IO.
#[tokio::test]
async fn peer() -> anyhow::Result<()> {
    let Ok(action) = env::var("ETD_G2_DESKTOP") else {
        return Ok(());
    };
    super::require_runner();
    // ETD_G2_SESSION_DIR: talk to the elevated session host run from that
    // directory (this image copied there as etd-ui.exe holds its lease).
    let session = env::var_os("ETD_G2_SESSION_DIR").map(PathBuf::from);
    let (expectation, endpoint, mode) = match session {
        #[cfg(windows)]
        Some(dir) => {
            let etd_ipc::OsUserId::WindowsSid(sid) = etd_ipc::platform::current_user()? else {
                anyhow::bail!("unexpected kind of user id");
            };
            (
                ServerExpectation {
                    exe_dir: dir,
                    requirement: ServerRequirement::CurrentUserElevated,
                },
                Endpoint::NamedPipe(format!(r"\\.\pipe\easytier-desk-session-{sid}")),
                HostMode::ElevatedSession,
            )
        }
        #[cfg(unix)]
        Some(_) => anyhow::bail!("the elevated session host is Windows-only"),
        None => (
            ServerExpectation {
                exe_dir: etd_sysfx_os::service::installed_host_dir()?,
                requirement: ServerRequirement::Service,
            },
            #[cfg(windows)]
            Endpoint::NamedPipe(etd_ipc::SERVICE_PIPE_NAME.into()),
            #[cfg(unix)]
            Endpoint::UnixSocket(etd_ipc::SERVICE_SOCKET_PATH.into()),
            HostMode::Service,
        ),
    };
    let key_proof = matches!(
        action.as_str(),
        "proof_key_admission" | "proof_key_publication" | "proof_key_stopped"
    );
    if key_proof {
        eprintln!("KEY_PROOF_STAGE=transport");
    }
    let connector = Arc::new(LocalConnector { expectation });
    // A session host started just before this peer publishes its pipe only
    // after its start-up checks: keep trying for a minute, like the UI.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let channel = loop {
        let attempt = tonic::transport::Endpoint::from_static("http://localhost")
            .connect_with_connector(ClientIo::new(connector.clone(), endpoint.clone()))
            .await;
        match attempt {
            Ok(channel) => break channel,
            Err(error)
                if mode != HostMode::ElevatedSession || std::time::Instant::now() >= deadline =>
            {
                return Err(error.into());
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    };
    let mut client = HostServiceClient::new(channel);
    if key_proof {
        eprintln!("KEY_PROOF_STAGE=handshake");
    }
    let hello = client
        .handshake(request(Hello {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR,
            client_kind: ClientKind::Desktop as i32,
            ..Default::default()
        }))
        .await?
        .into_inner();
    assert_eq!(hello.host_mode(), mode);
    let instance = env::var("ETD_G2_INSTANCE")?;
    let tag = env::var("ETD_G2_REQUEST")?;
    let reply = PathBuf::from(env::var_os("ETD_G2_REPLY").unwrap());
    let receipt = match action.as_str() {
        "apply" | "replay" => {
            let apply = ApplyRequest {
                header: Some(MutationHeader {
                    request_id: tag,
                    expected_revision: env::var("ETD_G2_REVISION")?.parse()?,
                }),
                instance_id: instance.clone(),
                spec: Some(NetworkSpec {
                    display_name: "G2".into(),
                    network_name: "g2-ci".into(),
                    network_secret: Some(format!("g2-log-probe-{instance}")),
                    ipv4: Some(Ipv4::Ipv4Cidr("192.0.2.41/28".into())),
                    no_listener: true,
                    flags: Some(NetworkFlags {
                        disable_ipv6: true,
                        disable_udp_hole_punching: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                desired: Desired::Running as i32,
                understood_config_capabilities: Vec::new(),
            };
            let result = client.apply(request(apply)).await?.into_inner();
            if action == "apply" {
                // The parent sees the durable commit independently and kills
                // this client. It never receives a receipt from this process.
                std::future::pending::<()>().await;
            }
            result.receipt
        }
        "receipt" => {
            client
                .get_receipt(request(GetReceiptRequest { request_id: tag }))
                .await?
                .into_inner()
                .receipt
        }
        "proof_manual_route" => {
            let response = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance,
                    kind: QueryKind::Routes as i32,
                }))
                .await?
                .into_inner();
            let Some(query_response::Result::Routes(routes)) = response.result else {
                anyhow::bail!("expected routes");
            };
            // Only the known test peer and documentation prefix, no raw routes.
            let peer = |route: &etd_contract::v1::Route| {
                route.ipv4_cidr.split('/').next() == Some("192.0.2.42")
            };
            let prefix = |route: &etd_contract::v1::Route| {
                route.proxy_cidrs.iter().any(|prefix| is_fixture_host_prefix(prefix))
            };
            let published = routes.routes.iter().any(|route| peer(route) && prefix(route));
            fs::write(reply, serde_json::to_vec(&json!({
                "published": published,
                "route_count": routes.routes.len(),
                "matching_peer_count": routes.routes.iter().filter(|route| peer(route)).count(),
                "matching_prefix_count": routes.routes.iter().filter(|route| prefix(route)).count(),
            }))?)?;
            return Ok(());
        }
        "proof_nat_peer" => {
            // topic#128: how the host reaches one test-owned peer. Fixed
            // protocol names and numbers only.
            let input = std::io::read_to_string(std::io::stdin().lock())?;
            let peer: String = serde_json::from_str(&input)?;
            let nodes = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance,
                    kind: QueryKind::Nodes as i32,
                }))
                .await?
                .into_inner();
            let Some(query_response::Result::Nodes(nodes)) = nodes.result else {
                anyhow::bail!("expected node query response");
            };
            let node = nodes
                .nodes
                .iter()
                .find(|node| !node.is_self && node.ipv4_cidr.split('/').next() == Some(&peer));
            const KNOWN: [&str; 4] = ["tcp", "udp", "quic", "wg"];
            let mut tunnels: Vec<&str> = node
                .map(|node| {
                    node.tunnels
                        .iter()
                        .map(|t| KNOWN.into_iter().find(|k| t == k).unwrap_or("other"))
                        .collect()
                })
                .unwrap_or_default();
            tunnels.sort_unstable();
            fs::write(reply, serde_json::to_vec(&json!({
                "seen": node.is_some(),
                "tunnels": tunnels,
                "cost": node.map(|node| node.cost),
                "self_nat": nodes.nodes.iter().find(|node| node.is_self).map(|node| node.nat_type.clone()),
            }))?)?;
            return Ok(());
        }
        "proof_baseline_nodes" => {
            let input = std::io::read_to_string(std::io::stdin().lock())?;
            let peer: String = serde_json::from_str(&input)?;
            let nodes = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance,
                    kind: QueryKind::Nodes as i32,
                }))
                .await?
                .into_inner();
            let Some(query_response::Result::Nodes(nodes)) = nodes.result else {
                anyhow::bail!("expected node query response");
            };
            fs::write(reply, serde_json::to_vec(&node_summary(&nodes, &peer))?)?;
            return Ok(());
        }
        "proof_key_admission" | "proof_key_publication" | "proof_key_stopped" => {
            // Secret markers are stdin-only, never command-line or environment values.
            eprintln!("KEY_PROOF_STAGE=markers");
            let input = std::io::read_to_string(std::io::stdin().lock())?;
            // A null peer: no plain test peer is expected (the portal proof).
            let (patterns, peer, expected_active): (Vec<Vec<u8>>, Option<String>, bool) =
                serde_json::from_str(&input)
                    .map_err(|_| anyhow::anyhow!("invalid private fixture"))?;
            assert!(!patterns.is_empty(), "empty secret markers");
            check_key_message("hello", &hello, &patterns);
            eprintln!("KEY_PROOF_STAGE=snapshot");
            let snapshot = client
                .snapshot(request(SnapshotRequest {}))
                .await?
                .into_inner();
            check_key_message("snapshot", &snapshot, &patterns);
            let stopped = action == "proof_key_stopped";
            if !stopped {
            eprintln!("KEY_PROOF_STAGE=nodes");
            let nodes = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance.clone(),
                    kind: QueryKind::Nodes as i32,
                }))
                .await?
                .into_inner();
            check_key_message("query-nodes", &nodes, &patterns);
            let Some(query_response::Result::Nodes(nodes)) = nodes.result else {
                anyhow::bail!("expected node query response");
            };
            let admitted = peer.as_deref().is_some_and(|peer| {
                nodes
                    .nodes
                    .iter()
                    .any(|node| !node.is_self && node.ipv4_cidr.split('/').next() == Some(peer))
            });
            if action == "proof_key_admission" {
                let peer = peer.ok_or_else(|| anyhow::anyhow!("admission needs a peer"))?;
                fs::write(reply, serde_json::to_vec(&node_summary(&nodes, &peer))?)?;
                return Ok(());
            }
            if expected_active && peer.is_some() {
                assert!(admitted, "admission not observed");
            }
            }
            eprintln!("KEY_PROOF_STAGE=redacted-spec");
            let view = snapshot
                .instances
                .iter()
                .find(|view| {
                    view.desired
                        .as_ref()
                        .is_some_and(|desired| desired.instance_id == instance)
                })
                .expect("test instance view");
            let epoch = view.status.as_ref().expect("test instance status").epoch;
            let spec = view
                .desired
                .as_ref()
                .and_then(|desired| desired.spec.as_ref())
                .expect("test instance spec");
            // Secret-bearing fields published in the redacted spec.
            fail_on_hits(
                "redacted-spec",
                etd_contract::configuration_secrets(spec).len()
                    + usize::from(spec.network_secret.is_some()),
            );
            assert_eq!(etd_contract::has_sensitive_config(spec), expected_active);
            if !stopped {
            for (kind, stage, sink) in [
                (QueryKind::Routes, "routes", "query-routes"),
                (QueryKind::Traffic, "traffic", "query-traffic"),
            ] {
                eprintln!("KEY_PROOF_STAGE={stage}");
                let response = client
                    .query(request(QueryRequest {
                        expected_epoch: None,
                        instance_id: instance.clone(),
                        kind: kind as i32,
                    }))
                    .await?
                    .into_inner();
                check_key_message(sink, &response, &patterns);
            }
            }
            eprintln!("KEY_PROOF_STAGE=receipt");
            let receipt = client
                .get_receipt(request(GetReceiptRequest { request_id: tag }))
                .await?
                .into_inner();
            assert!(receipt.receipt.is_some(), "expected durable receipt");
            check_key_message("receipt", &receipt, &patterns);
            eprintln!("KEY_PROOF_STAGE=reclaim");
            let report = client
                .get_reclaim_report(request(GetReclaimReportRequest {}))
                .await?
                .into_inner();
            check_key_message("reclaim-report", &report, &patterns);
            eprintln!("KEY_PROOF_STAGE=typed-error");
            let error = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance.clone(),
                    kind: QueryKind::Unspecified as i32,
                }))
                .await;
            let Err(error) = error else {
                anyhow::bail!("expected typed invalid query");
            };
            check_key_bytes("typed-error-message", error.message().as_bytes(), &patterns);
            check_key_bytes("typed-error-details", error.details(), &patterns);
            eprintln!("KEY_PROOF_STAGE=log-stream-open");
            let mut host_logs = client.stream_logs(request(StreamLogsRequest {
                instance_id: String::new(), tail_lines: 1000, follow: false,
            })).await?.into_inner();
            let mut host_count = 0;
            while let Some(line) = host_logs.message().await? {
                check_key_message("host-stream-logs", &line, &patterns);
                host_count += 1;
            }
            let mut logs = client
                .stream_logs(request(StreamLogsRequest {
                    instance_id: instance.clone(),
                    tail_lines: 1000,
                    follow: false,
                }))
                .await?
                .into_inner();
            eprintln!("KEY_PROOF_STAGE=log-stream-read");
            let mut log_count = 0;
            let mut non_key_sample = false;
            while let Some(line) = logs.message().await? {
                check_key_message("stream-logs", &line, &patterns);
                if expected_active {
                    // Key-bearing publication contains host records only;
                    // a successfully empty finite stream is valid.
                    assert_eq!(
                        line.source(),
                        etd_contract::v1::LogSource::Host,
                        "raw kernel output published for key-bearing configuration"
                    );
                } else if line.epoch == epoch
                    && matches!(
                        line.source(),
                        etd_contract::v1::LogSource::CoreStdout
                            | etd_contract::v1::LogSource::CoreStderr
                    )
                {
                    non_key_sample = true;
                }
                log_count += 1;
            }
            if !stopped && !expected_active && !non_key_sample {
                eprintln!("KEY_PROOF_STAGE=log-stream-empty");
            }
            assert!(
                stopped || expected_active || non_key_sample,
                "empty non-key publication log sample"
            );
            eprintln!("KEY_PROOF_STAGE=event-stream");
            let cursor = snapshot.cursor.expect("snapshot cursor");
            let mut events = client
                .subscribe(request(SubscribeRequest {
                    after: Some(EventCursor {
                        stream_id: cursor.stream_id.clone(),
                        seq: 0,
                    }),
                }))
                .await?
                .into_inner();
            eprintln!("KEY_PROOF_STAGE=event-stream-open");
            let mut event_count = 0;
            let mut resyncs = 0;
            let mut events_ended = false;
            let mut observed = 0;
            while observed < cursor.seq {
                // A ResyncRequired event ends the stream: published when a
                // durable change (an allow-list commit, a portal claim) moves
                // the revision without an instance event, or when a cursor is
                // no longer retained. Continue after it to the snapshot cursor.
                if events_ended {
                    events = client
                        .subscribe(request(SubscribeRequest {
                            after: Some(EventCursor {
                                stream_id: cursor.stream_id.clone(),
                                seq: observed,
                            }),
                        }))
                        .await?
                        .into_inner();
                    events_ended = false;
                }
                let next =
                    tokio::time::timeout(std::time::Duration::from_secs(15), events.message())
                        .await;
                let event = match next {
                    Err(_) => {
                        eprintln!("KEY_PROOF_STAGE=event-stream-timeout");
                        anyhow::bail!("event stream stalled");
                    }
                    Ok(Err(_)) => {
                        eprintln!("KEY_PROOF_STAGE=event-stream-error");
                        anyhow::bail!("event stream refused");
                    }
                    Ok(Ok(None)) => {
                        eprintln!("KEY_PROOF_STAGE=event-stream-ended");
                        anyhow::bail!("event stream ended");
                    }
                    Ok(Ok(Some(event))) => event,
                };
                check_key_message("events", &event, &patterns);
                let event_cursor = event.cursor.as_ref().expect("event cursor");
                if event_cursor.stream_id != cursor.stream_id {
                    eprintln!("KEY_PROOF_STAGE=event-stream-gap");
                    anyhow::bail!("event stream changed");
                }
                let seq = event_cursor.seq;
                // Every event up to the cursor, in order: a jump means events
                // were no longer retained and went unscanned (opus msg#4301).
                if seq != observed + 1 {
                    eprintln!("KEY_PROOF_STAGE=event-stream-gap");
                    anyhow::bail!("event sequence gap");
                }
                observed = seq;
                if matches!(
                    event.payload,
                    Some(etd_contract::v1::event::Payload::ResyncRequired(_))
                ) {
                    resyncs += 1;
                    if resyncs > 64 {
                        eprintln!("KEY_PROOF_STAGE=event-stream-resync");
                        anyhow::bail!("event stream resyncs without progress");
                    }
                    events_ended = true;
                    continue;
                }
                event_count += 1;
            }
            if event_count == 0 {
                eprintln!("KEY_PROOF_STAGE=event-stream-empty");
            }
            assert!(event_count > 0, "empty publication event sample");
            fs::write(
                reply,
                serde_json::to_vec(&json!({"logs": log_count, "host_logs": host_count, "events": event_count, "resyncs": resyncs}))?,
            )?;
            return Ok(());
        }
        "proof_cb_apply" | "proof_cb_claim" | "proof_cb_rotate" | "proof_cb_allow" => {
            // Specs and markers are stdin-only, never command-line or environment values.
            let input = std::io::read_to_string(std::io::stdin().lock())?;
            let input: serde_json::Value =
                serde_json::from_str(&input).map_err(|_| anyhow::anyhow!("invalid proof input"))?;
            let body = super::batch_b::operate(&mut client, &action, &instance, tag, &input).await?;
            fs::write(reply, serde_json::to_vec(&body)?)?;
            return Ok(());
        }
        "proof_self_ipv6" => {
            let result = client
                .query(request(QueryRequest {
                    expected_epoch: None,
                    instance_id: instance.clone(),
                    kind: QueryKind::Nodes as i32,
                }))
                .await?
                .into_inner();
            let Some(query_response::Result::Nodes(nodes)) = result.result else {
                anyhow::bail!("expected node query response");
            };
            let own: Vec<_> = nodes.nodes.iter().filter(|node| node.is_self).collect();
            let [node] = own.as_slice() else {
                anyhow::bail!("expected one self node");
            };
            fs::write(reply, serde_json::to_vec(&node.ipv6_cidr)?)?;
            return Ok(());
        }
        "logs" => {
            let mut lines = client
                .stream_logs(request(StreamLogsRequest {
                    instance_id: instance.clone(),
                    tail_lines: 1000,
                    follow: false,
                }))
                .await?
                .into_inner();
            let mut core_lines = 0;
            while let Some(line) = lines.message().await? {
                assert!(
                    !line.text.contains(&format!("g2-log-probe-{instance}")),
                    "unredacted native log line"
                );
                if matches!(
                    line.source(),
                    etd_contract::v1::LogSource::CoreStdout
                        | etd_contract::v1::LogSource::CoreStderr
                ) {
                    core_lines += 1;
                }
            }
            assert!(core_lines > 0, "no real kernel logs received");
            fs::write(reply, core_lines.to_string())?;
            return Ok(());
        }
        "hold" => {
            fs::write(reply, "connected")?;
            std::future::pending::<()>().await;
            return Ok(());
        }
        _ => anyhow::bail!("unknown desktop test operation"),
    }
    .expect("durable receipt");
    fs::write(
        reply,
        serde_json::to_vec(&json!({
            "request_id":receipt.request_id, "ticket":receipt.ticket,
            "revision":receipt.revision, "accepted_unix_ms":receipt.accepted_unix_ms
        }))?,
    )?;
    Ok(())
}

/// Inert sentinels only: a hit is counted per fixed output category and
/// fails with that category and the count, never the matched bytes.
#[test]
fn key_leak_reports_category_and_count_only() {
    let patterns = vec![b"etd-inert-sentinel".to_vec(), b"696e657274".to_vec()];
    let data: &[u8] = b"a etd-inert-sentinel b etd-inert-sentinel c 696e657274";
    assert_eq!(key_hits(data, &patterns), 3);
    assert_eq!(key_hits(b"nothing private", &patterns), 0);
    assert_eq!(
        leak_report("query-routes", 3),
        "KEY_LEAK sink=query-routes hits=3"
    );
    check_key_bytes("query-traffic", b"nothing private", &patterns);
    let failure = std::panic::catch_unwind(|| check_key_bytes("query-traffic", data, &patterns))
        .expect_err("a hit must fail");
    assert_eq!(
        failure.downcast_ref::<&str>(),
        Some(&"KEY_PUBLICATION_LEAK")
    );
}
