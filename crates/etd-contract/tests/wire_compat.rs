//! Old and new peers read each other's messages: every message decodes from
//! empty input (a newer reader of an older writer that sent nothing new) and
//! skips fields it does not know (an older reader of a newer writer).
use etd_contract::FILE_DESCRIPTOR_SET;
use etd_contract::v1::*;
use prost::Message;
use std::collections::BTreeSet;

/// Bytes a future minor version could append: an unknown varint field and an
/// unknown length-delimited field.
fn future_fields() -> Vec<u8> {
    let mut bytes = Vec::new();
    prost::encoding::uint64::encode(19_999, &7, &mut bytes);
    prost::encoding::string::encode(19_998, &"from-the-future".to_owned(), &mut bytes);
    bytes
}

fn check<T: Message + Default + PartialEq + std::fmt::Debug>(sample: T) {
    // Newer reader, older writer: absent fields take their defaults.
    assert_eq!(T::decode(&[][..]).unwrap(), T::default());
    // Round trip of a populated message.
    let bytes = sample.encode_to_vec();
    assert_eq!(T::decode(bytes.as_slice()).unwrap(), sample);
    // Older reader, newer writer: unknown fields are skipped.
    let mut newer = bytes.clone();
    newer.extend(future_fields());
    assert_eq!(T::decode(newer.as_slice()).unwrap(), sample);
}

macro_rules! all_messages {
    ($($name:ident => $sample:expr),* $(,)?) => {
        const MESSAGES: &[&str] = &[$(stringify!($name)),*];
        #[test]
        fn every_message_reads_old_and_new() {
            $(check::<$name>($sample);)*
        }
    };
}

fn header() -> Option<MutationHeader> {
    Some(MutationHeader {
        request_id: "req-1".into(),
        expected_revision: 12,
    })
}
fn receipt() -> Option<Receipt> {
    Some(Receipt {
        request_id: "req-1".into(),
        revision: 13,
        ticket: "t-1".into(),
        accepted_unix_ms: 1_764_000_000_000,
    })
}
fn spec() -> NetworkSpec {
    NetworkSpec {
        display_name: "home".into(),
        network_name: "net".into(),
        network_secret: Some("secret".into()),
        network_secret_set: true,
        hostname: "pc".into(),
        ipv4: Some(network_spec::Ipv4::Ipv4Cidr("10.0.0.2/24".into())),
        peers: vec!["tcp://203.0.113.1:11010".into()],
        listeners: vec!["udp://0.0.0.0:11010".into()],
        no_listener: false,
        proxy_cidrs: vec!["192.168.1.0/24".into()],
        exit_nodes: vec!["10.0.0.1".into()],
        enable_exit_node: true,
        mtu: 1380,
        no_tun: false,
        socks5_port: 1080,
        port_forwards: vec![PortForward {
            protocol: TransportProtocol::Tcp as i32,
            bind: "127.0.0.1:8080".into(),
            destination: "10.0.0.3:80".into(),
        }],
        magic_dns: true,
        public_ipv6_provider: false,
        flags: Some(NetworkFlags {
            latency_first: true,
            multi_thread: Some(false),
            bind_device: Some(true),
            compression: "zstd".into(),
            default_protocol: Some("tcp".into()),
            p2p_only: true,
            lazy_p2p: true,
            need_p2p: true,
            disable_tcp_hole_punching: true,
            disable_sym_hole_punching: true,
            disable_upnp: true,
            disable_relay_data: true,
            prefer_peer_relay: true,
            disable_relay_kcp: true,
            disable_relay_quic: true,
            enable_relay_foreign_network_kcp: true,
            enable_relay_foreign_network_quic: true,
            foreign_relay_bps_limit: Some(0),
            instance_recv_bps_limit: Some(u64::MAX - 1),
            multi_thread_count: Some(4),
            encryption_algorithm: Some("aes-gcm".into()),
            disable_kcp_input: true,
            disable_quic_input: true,
            enable_udp_fec: true,
            enable_udp_fec_kcp: true,
            enable_udp_fec_quic: true,
            ..Default::default()
        }),
        secure_mode: Some(SecureMode {
            key_source: Some(secure_mode::KeySource::OwnKeys(own_keys())),
        }),
        dhcp_ipv4_cidr: Some("10.0.0.0/24".into()),
        ipv6_cidr: Some("fd00::2/64".into()),
        mapped_listeners: vec!["tcp://203.0.113.1:11010".into()],
        stun_servers: Some(StringList {
            values: vec!["stun.example.com:3478".into()],
        }),
        stun_servers_v6: Some(StringList::default()),
        tcp_stun_servers: Some(StringList::default()),
        relay_network_whitelist: Some(StringList::default()),
        proxy_networks: Some(ProxyNetworks {
            values: vec![proxy_network()],
        }),
        manual_routes: Some(StringList::default()),
        tcp_whitelist: vec!["80".into()],
        udp_whitelist: vec!["2000-2010".into()],
        acl: Some(AclPolicy::default()),
        vpn_portal: Some(PortalSpec::default()),
        dns: Some(DnsSpec::default()),
        console_log_level: Some(KernelLogLevel::Off as i32),
        managed_credentials: Some(ManagedCredentials {
            values: vec![managed_credential()],
        }),
    }
}
fn own_keys() -> OwnKeys {
    OwnKeys {
        private_key: Some(String::new()),
        public_key: Some(String::new()),
        private_key_set: true,
        public_key_set: true,
    }
}
fn credential_join() -> CredentialJoin {
    CredentialJoin {
        secret: Some(String::new()),
        secret_set: true,
    }
}
fn proxy_network() -> ProxyNetwork {
    ProxyNetwork {
        cidr: "192.168.1.0/24".into(),
        mapped_cidr: Some("192.168.2.0/24".into()),
    }
}
fn managed_credential() -> ManagedCredential {
    ManagedCredential {
        credential_id: "credential-1".into(),
        credential_secret: Some(String::new()),
        groups: vec!["group-1".into()],
        allow_relay: true,
        allowed_proxy_cidrs: vec!["192.168.1.0/24".into()],
        expiry_unix: 1_764_000_000,
        reusable: Some(false),
        secret_set: true,
    }
}
fn desired_instance() -> DesiredInstance {
    DesiredInstance {
        instance_id: "3f9a1c2e".into(),
        spec: Some(spec()),
        desired: Desired::Running as i32,
    }
}
fn exit() -> ExitInfo {
    ExitInfo {
        code: Some(1),
        signal: None,
        abnormal: true,
        at_unix_ms: 5,
    }
}
fn status() -> InstanceStatus {
    InstanceStatus {
        instance_id: "3f9a1c2e".into(),
        state: InstanceState::Backoff as i32,
        epoch: 7,
        management: ManagementAccess::Available as i32,
        restart_attempt: 1,
        next_restart_unix_ms: 9,
        last_exit: Some(exit()),
        message: "crashed, restarting in 1s".into(),
        interface_name: "etd-3f9a1c2e".into(),
        addresses: vec!["10.0.0.2/24".into()],
        core_version: "2.7.1".into(),
        state_since_unix_ms: 3,
        open_residues: 2,
        effective_console_log_level: Some(KernelLogLevel::Info as i32),
    }
}
fn cursor() -> EventCursor {
    EventCursor {
        stream_id: "run-1".into(),
        seq: 42,
    }
}
fn report() -> ReclaimReport {
    ReclaimReport {
        generated_unix_ms: 1,
        instances: vec![InstanceReclaim {
            instance_id: "3f9a1c2e".into(),
            epoch: 7,
            status: ReclaimStatus::Quarantined as i32,
            residues: vec![Residue {
                effect_id: "e-1".into(),
                kind: "win.firewall_rule".into(),
                identity: "EasyTier etd-3f9a1c2e - TCP Protocol (Inbound)".into(),
                failures: 5,
                last_error: "access denied".into(),
                state: ResidueState::Failing as i32,
            }],
            reason: "reclaim failed 5 times".into(),
        }],
        candidates: vec![Candidate {
            candidate_id: "c-1".into(),
            kind: "win.tun".into(),
            identity: "etd-3f9a1c2e".into(),
            origin: CandidateOrigin::NoCredential as i32,
            instance_id: "3f9a1c2e".into(),
            epoch: 7,
            detail: "planned record without read-back".into(),
        }],
        conflicts: vec![Conflict {
            kind: "win.tun".into(),
            identity: "etd-3f9a1c2e".into(),
            expected: "luid=1".into(),
            found: "luid=2".into(),
            effect_id: "e-2".into(),
            conflict_id: "k-1".into(),
        }],
        notes: vec![notice()],
    }
}
fn notice() -> Notice {
    Notice {
        level: NoticeLevel::Warning as i32,
        code: "magic_dns.shared".into(),
        message: "left in place".into(),
        instance_id: String::new(),
    }
}
fn principal() -> Option<OsPrincipal> {
    Some(OsPrincipal {
        id: Some(os_principal::Id::WindowsUserSid(
            "S-1-5-21-1-2-3-1001".into(),
        )),
    })
}

all_messages! {
    Hello => Hello { major: 1, minor: 0, build: "0.4.2".into(), client_kind: ClientKind::Desktop as i32 },
    Welcome => Welcome {
        major: 1, minor: 5, capabilities: vec!["instances".into()], role: Role::Control as i32,
        host_build: "0.4.2".into(), host_mode: HostMode::Service as i32,
        phase: HostPhase::Serving as i32, stream_id: "run-1".into(),
    },
    MutationHeader => header().unwrap(),
    Receipt => receipt().unwrap(),
    PortForward => spec().port_forwards[0].clone(),
    NetworkFlags => spec().flags.unwrap(),
    StringList => StringList { values: vec!["example".into()] },
    OwnKeys => own_keys(),
    CredentialJoin => credential_join(),
    SecureMode => SecureMode { key_source: Some(secure_mode::KeySource::OwnKeys(own_keys())) },
    ProxyNetwork => proxy_network(),
    ProxyNetworks => ProxyNetworks { values: vec![proxy_network()] },
    ManagedCredential => managed_credential(),
    ManagedCredentials => ManagedCredentials { values: vec![managed_credential()] },
    NetworkSpec => spec(),
    DesiredInstance => desired_instance(),
    ExitInfo => exit(),
    InstanceStatus => status(),
    InstanceView => InstanceView { desired: Some(desired_instance()), status: Some(status()) },
    EventCursor => cursor(),
    SnapshotRequest => SnapshotRequest {},
    HostSnapshot => HostSnapshot {
        revision: 13,
        instances: vec![InstanceView { desired: Some(desired_instance()), status: Some(status()) }],
        cursor: Some(cursor()), phase: HostPhase::Serving as i32, reclaim: Some(report()),
        default_core_version: "2.7.1".into(),
    },
    SubscribeRequest => SubscribeRequest { after: Some(cursor()) },
    DesiredChanged => DesiredChanged {
        revision: 13, instance: Some(desired_instance()), request_id: "req-1".into(), ticket: "t-1".into(),
    },
    InstanceRemoved => InstanceRemoved { instance_id: "3f9a1c2e".into(), revision: 14 },
    InstanceExited => InstanceExited {
        instance_id: "3f9a1c2e".into(), epoch: 7, exit: Some(exit()), attempt: 1,
        restart_at_unix_ms: 10, gave_up: false,
    },
    HostPhaseChanged => HostPhaseChanged { phase: HostPhase::ShuttingDown as i32 },
    ResyncRequired => ResyncRequired { reason: "cursor expired".into() },
    Notice => notice(),
    Event => Event {
        cursor: Some(cursor()), at_unix_ms: 11,
        payload: Some(event::Payload::InstanceStatus(status())),
    },
    ApplyRequest => ApplyRequest {
        header: header(), instance_id: "3f9a1c2e".into(), spec: Some(spec()),
        desired: Desired::Running as i32,
        understood_config_capabilities: vec!["config.secure_mode".into()],
    },
    ApplyResponse => ApplyResponse { receipt: receipt() },
    SetDesiredRequest => SetDesiredRequest {
        header: header(), instance_id: "3f9a1c2e".into(), desired: Desired::Stopped as i32,
    },
    SetDesiredResponse => SetDesiredResponse { receipt: receipt() },
    RemoveInstanceRequest => RemoveInstanceRequest { header: header(), instance_id: "3f9a1c2e".into() },
    RemoveInstanceResponse => RemoveInstanceResponse { receipt: receipt() },
    GetReceiptRequest => GetReceiptRequest { request_id: "req-1".into() },
    GetReceiptResponse => GetReceiptResponse { receipt: receipt() },
    QueryRequest => QueryRequest { instance_id: "3f9a1c2e".into(), kind: QueryKind::Nodes as i32, expected_epoch: Some(4) },
    Node => Node {
        peer_id: 1, hostname: "pc".into(), ipv4_cidr: "10.0.0.2/24".into(), version: "2.7.1".into(),
        latency_us: 900, loss_rate: 0.01, nat_type: "full-cone".into(), tunnels: vec!["udp".into()],
        cost: 1, is_self: true, rx_bytes: 2, tx_bytes: 3, ipv6_cidr: String::new(),
    },
    NodeList => NodeList { nodes: vec![Node { peer_id: 2, ..Default::default() }] },
    Route => Route {
        peer_id: 2, hostname: "peer".into(), ipv4_cidr: "10.0.0.3/24".into(),
        proxy_cidrs: vec!["192.168.2.0/24".into()], next_hop_peer_id: 2, cost: 1, path_latency_us: 5,
    },
    RouteList => RouteList { routes: vec![Route { peer_id: 3, ..Default::default() }] },
    PeerTraffic => PeerTraffic { peer_id: 2, rx_bytes: 1, tx_bytes: 2 },
    TrafficStats => TrafficStats {
        rx_bytes: 1, tx_bytes: 2, rx_packets: 3, tx_packets: 4,
        peers: vec![PeerTraffic { peer_id: 2, rx_bytes: 1, tx_bytes: 2 }],
    },
    QueryResponse => QueryResponse {
        epoch: 0,
        truncated: false,
        result: Some(query_response::Result::Traffic(TrafficStats { rx_bytes: 1, ..Default::default() })),
        at_unix_ms: 12,
    },
    StreamLogsRequest => StreamLogsRequest { instance_id: "3f9a1c2e".into(), tail_lines: 100, follow: true },
    LogLine => LogLine {
        at_unix_ms: 1, source: LogSource::CoreStderr as i32, text: "hello".into(),
        instance_id: "3f9a1c2e".into(), epoch: 7,
    },
    Residue => report().instances[0].residues[0].clone(),
    InstanceReclaim => report().instances[0].clone(),
    Candidate => report().candidates[0].clone(),
    Conflict => report().conflicts[0].clone(),
    GetReclaimReportRequest => GetReclaimReportRequest {},
    ReclaimReport => report(),
    RetryReclaimRequest => RetryReclaimRequest { header: header(), instance_id: "3f9a1c2e".into() },
    RetryReclaimResponse => RetryReclaimResponse { receipt: receipt() },
    RetryStartRequest => RetryStartRequest {
        header: header(),
        instance_id: "3f9a1c2e".into(),
    },
    RetryStartResponse => RetryStartResponse { receipt: receipt() },
    CandidateDecision => CandidateDecision { candidate_id: "c-1".into(), action: CandidateAction::Delete as i32 },
    ResolveCandidatesRequest => ResolveCandidatesRequest {
        header: header(),
        decisions: vec![CandidateDecision { candidate_id: "c-1".into(), action: CandidateAction::Keep as i32 }],
    },
    ResolveCandidatesResponse => ResolveCandidatesResponse { receipt: receipt() },
    ReleaseLeaseRequest => ReleaseLeaseRequest { instances: LeaseRelease::StopInstances as i32 },
    ReleaseLeaseResponse => ReleaseLeaseResponse { host_exiting: true },
    OsPrincipal => principal().unwrap(),
    AllowEntry => AllowEntry { principal: principal(), role: Role::Admin as i32, display_name: "me".into() },
    GetAllowListRequest => GetAllowListRequest {},
    GetAllowListResponse => GetAllowListResponse {
        entries: vec![AllowEntry { principal: principal(), role: Role::Viewer as i32, display_name: String::new() }],
        revision: 3,
    },
    SetAllowListRequest => SetAllowListRequest {
        header: header(),
        entries: vec![AllowEntry { principal: principal(), role: Role::Control as i32, display_name: String::new() }],
    },
    SetAllowListResponse => SetAllowListResponse { receipt: receipt() },
    CoreEntry => CoreEntry {
        version: "2.7.1".into(), proto_revision: "c97f36b".into(), sha256: "ab".repeat(32),
        support: CoreSupport::Profiled as i32,
        config_capabilities: vec!["config.secure_mode".into()],
        operation_capabilities: Vec::new(),
    },
    ListCoresRequest => ListCoresRequest {},
    ListCoresResponse => ListCoresResponse {
        cores: vec![CoreEntry { version: "2.7.1".into(), ..Default::default() }],
        default_version: "2.7.1".into(),
    },
    SelectCoreRequest => SelectCoreRequest { header: header(), version: "2.7.1".into() },
    SelectCoreResponse => SelectCoreResponse { receipt: receipt() },
    PurgeAllDataRequest => PurgeAllDataRequest { header: header(), confirm: true },
    PurgeAllDataResponse => PurgeAllDataResponse { receipt: receipt() },
    RegeneratePortalServerKeyRequest => RegeneratePortalServerKeyRequest { header: header(), instance_id: "net".into(), expected_key_generation: 2 },
    PortRange => PortRange { first: 80, last: 443 },
    AclRule => AclRule { priority: Some(0), action: AclVerdict::Allow as i32, ..Default::default() },
    AclChain => AclChain { direction: AclDirection::Forward as i32, default_action: AclVerdict::Drop as i32, ..Default::default() },
    AclDeclaration => AclDeclaration { name: "staff".into(), secret: None, secret_set: true },
    AclPolicy => AclPolicy { members: vec!["staff".into()], ..Default::default() },
    PortalDevice => PortalDevice { name: "laptop".into(), virtual_ipv4_cidr: "10.0.0.3/32".into(), groups: Vec::new() },
    PortalSpec => PortalSpec { key_generation: 2, ..Default::default() },
    ZoneRecord => ZoneRecord { owner: "desktop".into(), r#type: ZoneRecordType::A as i32, ttl_seconds: None, value: "192.0.2.1".into() },
    DnsZone => DnsZone { origin: "example.test".into(), ttl_seconds: Some(60), records: Vec::new() },
    DnsSpec => DnsSpec { domain: Some("example.test".into()), zones: Vec::new() },
    ClaimPortalClientRequest => ClaimPortalClientRequest { header: header(), instance_id: "net".into(), expected_epoch: 2, device_name: "laptop".into() },
    ClaimPortalClientResponse => ClaimPortalClientResponse { receipt: receipt(), client_config_utf8: Vec::new() },
    EndpointQueryRequest => EndpointQueryRequest { instance_id: "net".into(), kind: EndpointQueryKind::Connections as i32, peer_id: Some(3), expected_epoch: 4 },
    LocalNode => LocalNode { peer_id: 3, udp_nat: NatClass::Restricted as i32, ..Default::default() },
    SocketEndpoint => SocketEndpoint { ip: "192.0.2.1".into(), port: 443 },
    ConnectionDetail => ConnectionDetail { peer_id: 3, latency_us: Some(0), loss_ratio: None, ..Default::default() },
    ConnectionList => ConnectionList { items: vec![ConnectionDetail::default()] },
    ProxySource => ProxySource { transport: ProxyTransport::Kcp as i32, side: ProxySide::Client as i32 },
    ProxySession => ProxySession { state: ProxyState::Connected as i32, side: ProxySide::Server as i32, ..Default::default() },
    ProxySessionList => ProxySessionList { unavailable: vec![ProxySource::default()], ..Default::default() },
    AclHit => AclHit { rule_name: "office".into(), priority: 7, packets: 42, bytes: 1000 },
    AclHitList => AclHitList { items: vec![AclHit::default()] },
    PortalStatus => PortalStatus { state: PortalState::Offline as i32, peer_id: None, ..Default::default() },
    PortalStatusList => PortalStatusList { devices: vec![PortalStatus::default()] },
    ValidateApplyRequest => ValidateApplyRequest { instance_id: "net".into(), spec: Some(spec()), expected_revision: 3, understood_config_capabilities: Vec::new() },
    ValidateApplyResponse => ValidateApplyResponse { revision: 3, epoch: 4, mode: ChangeMode::DeferredNextEpoch as i32, changed_paths: vec!["console_log_level".into()] },
    ApplyRuntimeRequest => ApplyRuntimeRequest { proposed: Some(ApplyRequest::default()), expected_epoch: 4 },
    ChangeStatusRequest => ChangeStatusRequest { ticket: "t-1".into() },
    ChangeStatusResponse => ChangeStatusResponse { state: Realization::Pending as i32, instance_id: "net".into(), revision: 3, epoch: 4, error: ErrorCode::Unspecified as i32 },
    ImportTomlRequest => ImportTomlRequest { instance_id: "net".into(), toml: "mtu = 1380".into(), expected_revision: 3 },
    TomlForwardList => TomlForwardList { rules: vec![PortForward::default()] },
    TomlPatch => TomlPatch { ipv4_mode: Some(toml_patch::Ipv4Mode::Dhcp(false)), peers: Some(StringList::default()), disable_relay_data: Some(false), ..Default::default() },
    ImportTomlResponse => ImportTomlResponse { patch: Some(TomlPatch::default()), revision: 3, changed_paths: vec!["mtu".into()] },
    CommitTomlImportRequest => CommitTomlImportRequest { header: header(), instance_id: "net".into(), patch: Some(TomlPatch::default()) },
    ExportTomlRequest => ExportTomlRequest { instance_id: "net".into(), expected_revision: 3 },
    ExportTomlResponse => ExportTomlResponse { toml: "mtu = 1380".into(), omitted_paths: vec!["network_secret".into()], revision: 3 },
    KernelCursor => KernelCursor { stream_id: "stream".into(), instance_id: "net".into(), epoch: 4, seq: 12 },
    StreamKernelEventsRequest => StreamKernelEventsRequest { instance_id: "net".into(), expected_epoch: 4, after: Some(KernelCursor::default()) },
    KernelTimelineEvent => KernelTimelineEvent { kind: TimelineKind::PeerUp as i32, peer_id: Some(3), at_unix_ms: 1000 },
    TimelineGap => TimelineGap { reason: GapReason::NewEpoch as i32 },
    KernelTimelineItem => KernelTimelineItem { cursor: Some(KernelCursor::default()), payload: Some(kernel_timeline_item::Payload::Gap(TimelineGap { reason: GapReason::Retention as i32 })) },
    ErrorDetail => ErrorDetail {
        code: ErrorCode::RevisionConflict as i32, message: "stale".into(), current_revision: 14,
        features: vec!["magic_dns".into()], instance_id: "3f9a1c2e".into(), host_major: 1, host_minor: 0,
    },
}

#[test]
fn every_contract_message_is_covered() {
    let set = prost_types::FileDescriptorSet::decode(FILE_DESCRIPTOR_SET).unwrap();
    let declared: BTreeSet<String> = set
        .file
        .iter()
        .filter(|file| file.package() == "etd.v1")
        .flat_map(|file| file.message_type.iter())
        .map(|message| message.name().to_owned())
        .collect();
    let covered: BTreeSet<String> = MESSAGES.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(declared, covered, "add new messages to all_messages!");
}

#[test]
fn unknown_enum_values_survive() {
    // An older reader keeps an enum value it does not know as a raw number
    // and reports it as UNSPECIFIED through the typed accessor.
    let mut bytes = Vec::new();
    prost::encoding::int32::encode(2, &999, &mut bytes);
    let status = InstanceStatus::decode(bytes.as_slice()).unwrap();
    assert_eq!(status.state, 999);
    assert_eq!(status.state(), InstanceState::Unspecified);
}

#[test]
fn secure_mode_credential_branch_round_trips() {
    check(SecureMode {
        key_source: Some(secure_mode::KeySource::Credential(credential_join())),
    });
}

#[test]
fn configuration_presence_survives_the_wire() {
    let legacy = NetworkSpec {
        network_name: "net".into(),
        ..Default::default()
    };
    // A v1.0 encoder knows only tag 2 in this specimen.
    let bytes = [0x12, 0x03, b'n', b'e', b't'];
    assert_eq!(legacy.encode_to_vec(), bytes);
    assert_eq!(NetworkSpec::decode(bytes.as_slice()).unwrap(), legacy);
    let extended = NetworkSpec {
        flags: Some(NetworkFlags {
            foreign_relay_bps_limit: Some(0),
            ..Default::default()
        }),
        manual_routes: Some(StringList::default()),
        relay_network_whitelist: Some(StringList::default()),
        managed_credentials: Some(ManagedCredentials::default()),
        ..legacy
    };
    check(extended.clone());
    let absent = NetworkSpec {
        manual_routes: None,
        ..extended.clone()
    };
    assert_ne!(extended.encode_to_vec(), absent.encode_to_vec());
}

#[test]
fn toml_patch_distinguishes_omission_from_explicit_defaults() {
    for patch in [
        TomlPatch {
            hostname: Some(String::new()),
            ..Default::default()
        },
        TomlPatch {
            peers: Some(StringList::default()),
            ..Default::default()
        },
        TomlPatch {
            mtu: Some(0),
            ..Default::default()
        },
        TomlPatch {
            disable_relay_data: Some(false),
            ..Default::default()
        },
        TomlPatch {
            ipv4_mode: Some(toml_patch::Ipv4Mode::Dhcp(false)),
            ..Default::default()
        },
    ] {
        assert!(!patch.encode_to_vec().is_empty());
        check(patch);
    }
}

#[test]
fn toml_debug_omits_raw_input_and_projected_text() {
    let marker = format!("fixture-{}", 42);
    let input = ImportTomlRequest {
        toml: marker.clone(),
        ..Default::default()
    };
    let exported = ExportTomlResponse {
        toml: marker.clone(),
        ..Default::default()
    };
    let committed = CommitTomlImportRequest {
        patch: Some(TomlPatch {
            hostname: Some(marker.clone()),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(!format!("{input:?}{exported:?}{committed:?}").contains(&marker));
}
