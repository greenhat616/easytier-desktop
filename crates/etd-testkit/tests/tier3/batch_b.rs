//! Batch B operations for the contract probe (`desktop::peer`): Apply a
//! spec `etd-ctl` cannot express (ACL, Magic DNS zones, the WireGuard
//! portal), and the ADMIN portal claim and key rotation.
//!
//! Inputs, including secret markers, arrive on stdin only. Replies carry
//! receipt metadata, fixed error-code names and counts. The one exception is
//! the device file a successful claim releases once: the proof needs it to
//! bring up its WireGuard peer, and it never leaves the proof's memory.
use super::desktop::{check_key_bytes, check_key_message, request};
use anyhow::{Context, Result, anyhow, bail};
use etd_client::stub::host_service_client::HostServiceClient;
use etd_contract::{
    capability,
    v1::{
        AclChain, AclDeclaration, AclDirection, AclPolicy, AclProtocol, AclRule, AclVerdict,
        AllowEntry, ApplyRequest, ClaimPortalClientRequest, Desired, DnsSpec, DnsZone, ErrorDetail,
        GetAllowListRequest, MutationHeader, NetworkFlags, NetworkSpec, OsPrincipal, PortRange,
        PortalDevice, PortalSpec, RegeneratePortalServerKeyRequest, Role, SetAllowListRequest,
        SnapshotRequest, StringList, ZoneRecord, ZoneRecordType, network_spec::Ipv4, os_principal,
    },
};
use prost::Message;
use serde_json::{Value, json};
use tonic::transport::Channel;

type Client = HostServiceClient<Channel>;

/// The allow-list entry the proof adds for its CONTROL-role caller.
const PROOF_CONTROL: &str = "batch B control";

/// Raw contract bytes for the proof to rescan once every key is known.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn texts(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or_default()
}

fn number(value: &Value, key: &str) -> Option<u32> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

fn items<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn verdict(name: Option<&str>) -> Result<i32> {
    Ok(match name {
        Some("allow") => AclVerdict::Allow,
        Some("drop") => AclVerdict::Drop,
        _ => bail!("invalid proof ACL verdict"),
    } as i32)
}

fn acl_rule(rule: &Value) -> Result<AclRule> {
    let protocol = match rule.get("protocol").and_then(Value::as_str) {
        Some("any") => AclProtocol::Any,
        Some("tcp") => AclProtocol::Tcp,
        Some("udp") => AclProtocol::Udp,
        Some("icmp") => AclProtocol::Icmp,
        _ => bail!("invalid proof ACL protocol"),
    };
    let ports = items(rule, "ports")
        .map(|port| {
            let port = port
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| anyhow!("invalid proof ACL port"))?;
            Ok(PortRange {
                first: port,
                last: port,
            })
        })
        .collect::<Result<_>>()?;
    Ok(AclRule {
        name: text(rule, "name").context("proof ACL rule name")?,
        priority: number(rule, "priority"),
        enabled: flag(rule, "enabled"),
        protocol: protocol as i32,
        action: verdict(rule.get("action").and_then(Value::as_str))?,
        destination_ports: ports,
        source_cidrs: texts(rule, "source_cidrs"),
        destination_cidrs: texts(rule, "destination_cidrs"),
        source_groups: texts(rule, "source_groups"),
        destination_groups: texts(rule, "destination_groups"),
        packets_per_second: number(rule, "packets_per_second").unwrap_or_default(),
        burst: number(rule, "burst").unwrap_or_default(),
        ..Default::default()
    })
}

fn acl(value: &Value) -> Result<AclPolicy> {
    let chains = items(value, "chains")
        .map(|chain| {
            let direction = match chain.get("direction").and_then(Value::as_str) {
                Some("in") => AclDirection::In,
                Some("out") => AclDirection::Out,
                Some("forward") => AclDirection::Forward,
                _ => bail!("invalid proof ACL direction"),
            };
            Ok(AclChain {
                name: text(chain, "name").context("proof ACL chain name")?,
                direction: direction as i32,
                enabled: flag(chain, "enabled"),
                default_action: verdict(chain.get("default_action").and_then(Value::as_str))?,
                rules: items(chain, "rules").map(acl_rule).collect::<Result<_>>()?,
                description: String::new(),
            })
        })
        .collect::<Result<_>>()?;
    let declares = items(value, "declares")
        .map(|group| AclDeclaration {
            name: text(group, "name").unwrap_or_default(),
            secret: text(group, "secret"),
            secret_set: false,
        })
        .collect();
    Ok(AclPolicy {
        chains,
        declares,
        members: texts(value, "members"),
    })
}

fn dns(value: &Value) -> Result<DnsSpec> {
    let zones = items(value, "zones")
        .map(|zone| {
            let records = items(zone, "records")
                .map(|record| {
                    let kind = match record.get("type").and_then(Value::as_str) {
                        Some("A") => ZoneRecordType::A,
                        Some("AAAA") => ZoneRecordType::Aaaa,
                        Some("CNAME") => ZoneRecordType::Cname,
                        _ => bail!("invalid proof record type"),
                    };
                    Ok(ZoneRecord {
                        owner: text(record, "owner").context("proof record owner")?,
                        r#type: kind as i32,
                        ttl_seconds: number(record, "ttl_seconds"),
                        value: text(record, "value").context("proof record value")?,
                    })
                })
                .collect::<Result<_>>()?;
            Ok(DnsZone {
                origin: text(zone, "origin").context("proof zone origin")?,
                ttl_seconds: number(zone, "ttl_seconds"),
                records,
            })
        })
        .collect::<Result<_>>()?;
    Ok(DnsSpec {
        domain: text(value, "domain"),
        zones,
    })
}

fn portal(value: &Value) -> PortalSpec {
    PortalSpec {
        enabled: flag(value, "enabled"),
        listen_socket: text(value, "listen_socket").unwrap_or_default(),
        devices: items(value, "devices")
            .map(|device| PortalDevice {
                name: text(device, "name").unwrap_or_default(),
                virtual_ipv4_cidr: text(device, "virtual_ipv4_cidr").unwrap_or_default(),
                groups: texts(device, "groups"),
            })
            .collect(),
        // Output-only: the host assigns the private generation.
        key_generation: 0,
    }
}

fn string_list(value: &Value, key: &str) -> Option<StringList> {
    value.get(key).map(|_| StringList {
        values: texts(value, key),
    })
}

/// The spec and the configuration rows it claims, as an editor that
/// understands exactly these rows would send them.
pub(super) fn spec(value: &Value) -> Result<(NetworkSpec, Vec<String>)> {
    let flags = value.get("flags").map(|flags| NetworkFlags {
        disable_ipv6: flag(flags, "disable_ipv6"),
        disable_udp_hole_punching: flag(flags, "disable_udp_hole_punching"),
        disable_tcp_hole_punching: flag(flags, "disable_tcp_hole_punching"),
        disable_sym_hole_punching: flag(flags, "disable_sym_hole_punching"),
        disable_upnp: flag(flags, "disable_upnp"),
        ..Default::default()
    });
    let spec = NetworkSpec {
        display_name: text(value, "display_name").unwrap_or_default(),
        network_name: text(value, "network_name").context("proof network name")?,
        network_secret: text(value, "network_secret"),
        hostname: text(value, "hostname").unwrap_or_default(),
        ipv4: text(value, "ipv4_cidr").map(Ipv4::Ipv4Cidr),
        peers: texts(value, "peers"),
        proxy_cidrs: texts(value, "proxy_cidrs"),
        listeners: texts(value, "listeners"),
        no_listener: flag(value, "no_listener"),
        magic_dns: flag(value, "magic_dns"),
        flags,
        stun_servers: string_list(value, "stun_servers"),
        stun_servers_v6: string_list(value, "stun_servers_v6"),
        tcp_stun_servers: string_list(value, "tcp_stun_servers"),
        mapped_listeners: texts(value, "mapped_listeners"),
        tcp_whitelist: texts(value, "tcp_whitelist"),
        udp_whitelist: texts(value, "udp_whitelist"),
        acl: value.get("acl").map(acl).transpose()?,
        dns: value.get("dns").map(dns).transpose()?,
        vpn_portal: value.get("vpn_portal").map(portal),
        ..Default::default()
    };
    let mut understood = Vec::new();
    for (row, present) in [
        (
            capability::CONFIG_STUN_SERVERS,
            spec.stun_servers.is_some()
                || spec.stun_servers_v6.is_some()
                || spec.tcp_stun_servers.is_some(),
        ),
        (capability::CONFIG_ACL, spec.acl.is_some()),
        (capability::CONFIG_DNS, spec.dns.is_some()),
        (
            capability::CONFIG_MAPPED_LISTENERS,
            !spec.mapped_listeners.is_empty(),
        ),
        (
            capability::CONFIG_HOLE_PUNCHING_CONTROLS,
            spec.flags.as_ref().is_some_and(|flags| {
                flags.disable_tcp_hole_punching || flags.disable_sym_hole_punching
            }),
        ),
        (
            capability::CONFIG_DISABLE_UPNP,
            spec.flags.as_ref().is_some_and(|flags| flags.disable_upnp),
        ),
        (
            capability::CONFIG_PORT_WHITELIST,
            !spec.tcp_whitelist.is_empty() || !spec.udp_whitelist.is_empty(),
        ),
        (capability::CONFIG_VPN_PORTAL, spec.vpn_portal.is_some()),
    ] {
        if present {
            understood.push(row.to_owned());
        }
    }
    Ok((spec, understood))
}

fn patterns(input: &Value) -> Result<Vec<Vec<u8>>> {
    let patterns: Vec<Vec<u8>> = serde_json::from_value(input["patterns"].clone())
        .map_err(|_| anyhow!("invalid proof markers"))?;
    if patterns.is_empty() || patterns.iter().any(Vec::is_empty) {
        bail!("empty proof marker");
    }
    Ok(patterns)
}

/// A refusal as fixed names only: the typed code, the rejected rows and the
/// transport code. The status text is checked for markers, never returned.
fn refusal(
    status: &tonic::Status,
    patterns: &[Vec<u8>],
    sinks: (&'static str, &'static str),
) -> Value {
    check_key_bytes(sinks.0, status.message().as_bytes(), patterns);
    check_key_bytes(sinks.1, status.details(), patterns);
    let detail = ErrorDetail::decode(status.details()).ok();
    json!({
        // Raw, for the proof's final rescan once every key is known.
        "message_hex": hex(status.message().as_bytes()),
        "details_hex": hex(status.details()),
        "error_code": detail.as_ref().map_or("UNDECODED", |d| d.code().as_str_name()),
        "features": detail.map(|d| d.features).unwrap_or_default(),
        "grpc": format!("{:?}", status.code()),
    })
}

struct Current {
    revision: u64,
    epoch: u64,
    key_generation: u64,
}

async fn current(client: &mut Client, instance: &str) -> Result<Current> {
    let snapshot = client
        .snapshot(request(SnapshotRequest {}))
        .await?
        .into_inner();
    let view = snapshot
        .instances
        .iter()
        .find(|view| {
            view.desired
                .as_ref()
                .is_some_and(|desired| desired.instance_id == instance)
        })
        .ok_or_else(|| anyhow!("proof instance absent"))?;
    Ok(Current {
        revision: snapshot.revision,
        epoch: view.status.as_ref().map_or(0, |status| status.epoch),
        key_generation: view
            .desired
            .as_ref()
            .and_then(|desired| desired.spec.as_ref())
            .and_then(|spec| spec.vpn_portal.as_ref())
            .map_or(0, |portal| portal.key_generation),
    })
}

pub(super) async fn operate(
    client: &mut Client,
    action: &str,
    instance: &str,
    tag: String,
    input: &Value,
) -> Result<Value> {
    let patterns = patterns(input)?;
    match action {
        "proof_cb_apply" => {
            let (spec, mut understood) = spec(&input["spec"])?;
            // Rows the editor understands but the spec clears (absent).
            understood.extend(texts(input, "understood_extra"));
            let desired = match input["desired"].as_str() {
                Some("running") => Desired::Running,
                Some("stopped") => Desired::Stopped,
                _ => bail!("invalid proof desired state"),
            };
            let apply = ApplyRequest {
                header: Some(MutationHeader {
                    request_id: tag,
                    expected_revision: input["revision"]
                        .as_u64()
                        .ok_or_else(|| anyhow!("proof revision"))?,
                }),
                instance_id: instance.to_owned(),
                spec: Some(spec),
                desired: desired as i32,
                understood_config_capabilities: understood,
            };
            match client.apply(request(apply)).await {
                Ok(response) => {
                    let response = response.into_inner();
                    check_key_message("apply-receipt", &response, &patterns);
                    let raw = hex(&response.encode_to_vec());
                    let receipt = response
                        .receipt
                        .ok_or_else(|| anyhow!("apply without receipt"))?;
                    Ok(json!({
                        "response_hex": raw,
                        "instance_id": instance,
                        "request_id": receipt.request_id,
                        "revision": receipt.revision,
                        "ticket": receipt.ticket,
                        "accepted_unix_ms": receipt.accepted_unix_ms,
                    }))
                }
                Err(status) => Ok(refusal(
                    &status,
                    &patterns,
                    ("apply-error-message", "apply-error-details"),
                )),
            }
        }
        "proof_cb_claim" => {
            let now = current(client, instance).await?;
            // A replay resends the original request exactly: its revision
            // and epoch are part of the request digest.
            let revision = input
                .get("revision")
                .and_then(Value::as_u64)
                .unwrap_or(now.revision);
            let epoch = input
                .get("epoch")
                .and_then(Value::as_u64)
                .unwrap_or(now.epoch);
            let claim = ClaimPortalClientRequest {
                header: Some(MutationHeader {
                    request_id: tag,
                    expected_revision: revision,
                }),
                instance_id: instance.to_owned(),
                expected_epoch: epoch,
                device_name: text(input, "device").context("proof device name")?,
            };
            match client.claim_portal_client(request(claim)).await {
                Ok(response) => {
                    let response = response.into_inner();
                    // The device file carries the device key and the server's
                    // public key only: never a marker the proof passed in.
                    if let Some(receipt) = &response.receipt {
                        check_key_message("claim-receipt", receipt, &patterns);
                    }
                    check_key_bytes("claim-file", &response.client_config_utf8, &patterns);
                    Ok(json!({
                        "receipt": response.receipt.is_some(),
                        "receipt_hex": response.receipt.as_ref().map(|r| hex(&r.encode_to_vec())),
                        "revision": revision,
                        "epoch": epoch,
                        "key_generation": now.key_generation,
                        "config": String::from_utf8(response.client_config_utf8)
                            .map_err(|_| anyhow!("device file is not UTF-8"))?,
                    }))
                }
                Err(status) => Ok(refusal(
                    &status,
                    &patterns,
                    ("claim-error-message", "claim-error-details"),
                )),
            }
        }
        "proof_cb_rotate" => {
            let now = current(client, instance).await?;
            let rotate = RegeneratePortalServerKeyRequest {
                header: Some(MutationHeader {
                    request_id: tag,
                    expected_revision: now.revision,
                }),
                instance_id: instance.to_owned(),
                expected_key_generation: now.key_generation,
            };
            match client.regenerate_portal_server_key(request(rotate)).await {
                Ok(response) => {
                    let response = response.into_inner();
                    check_key_message("rotate-receipt", &response, &patterns);
                    Ok(json!({
                        "response_hex": hex(&response.encode_to_vec()),
                        "rotated": response.receipt.is_some(),
                        "from_generation": now.key_generation,
                    }))
                }
                Err(status) => Ok(refusal(
                    &status,
                    &patterns,
                    ("rotate-error-message", "rotate-error-details"),
                )),
            }
        }
        "proof_cb_allow" => {
            // Grant (uid) or withdraw (null) the proof's CONTROL entry; every
            // other entry stays as it was.
            let current = match client.get_allow_list(request(GetAllowListRequest {})).await {
                Ok(response) => response.into_inner(),
                Err(status) => {
                    return Ok(refusal(
                        &status,
                        &patterns,
                        ("allow-error-message", "allow-error-details"),
                    ));
                }
            };
            let mut entries: Vec<AllowEntry> = current
                .entries
                .into_iter()
                .filter(|entry| entry.display_name != PROOF_CONTROL)
                .collect();
            if let Some(uid) = input.get("uid").and_then(Value::as_u64) {
                entries.push(AllowEntry {
                    principal: Some(OsPrincipal {
                        id: Some(os_principal::Id::UnixUid(
                            u32::try_from(uid).context("proof uid")?,
                        )),
                    }),
                    role: Role::Control as i32,
                    display_name: PROOF_CONTROL.to_owned(),
                });
            }
            let count = entries.len();
            let set = SetAllowListRequest {
                header: Some(MutationHeader {
                    request_id: tag,
                    expected_revision: current.revision,
                }),
                entries,
            };
            match client.set_allow_list(request(set)).await {
                Ok(response) => {
                    let receipt = response.into_inner().receipt;
                    Ok(json!({
                        "entries": count,
                        "receipt": receipt.is_some(),
                        // The ledger revision after this change: Snapshot does
                        // not advance for an allow-list commit.
                        "revision": receipt.map(|r| r.revision),
                    }))
                }
                Err(status) => Ok(refusal(
                    &status,
                    &patterns,
                    ("allow-error-message", "allow-error-details"),
                )),
            }
        }
        _ => bail!("unknown batch B operation"),
    }
}

/// The builder maps every proof field, and the rows it claims match the
/// rows present. Inert values only.
#[test]
fn proof_spec_builder_maps_rows_and_claims_markers() {
    let value = json!({
        "network_name": "n", "network_secret": "inert", "ipv4_cidr": "192.0.2.41/28",
        "stun_servers": [], "magic_dns": true, "hostname": "h",
        "proxy_cidrs": ["198.51.100.4/30"],
        "flags": {"disable_ipv6": true},
        "acl": {"chains": [{"name": "in", "direction": "in", "enabled": true,
                            "default_action": "drop",
                            "rules": [{"name": "r", "priority": 0, "enabled": true,
                                       "protocol": "udp", "action": "allow", "ports": [7],
                                       "packets_per_second": 2, "burst": 3,
                                       "source_cidrs": ["192.0.2.42/32"],
                                       "destination_cidrs": ["192.0.2.43/32"],
                                       "source_groups": ["g"],
                                       "destination_groups": ["h"]}]},
                           {"name": "out", "direction": "out", "enabled": true,
                            "default_action": "allow", "rules": []},
                           {"name": "fwd", "direction": "forward", "enabled": true,
                            "default_action": "allow", "rules": []}],
                "declares": [{"name": "g", "secret": "inert"}], "members": ["g"]},
        "dns": {"domain": "proof.test.", "zones": [{"origin": "zone.proof.test.",
                "records": [{"owner": "api", "type": "A", "value": "192.0.2.42"}]}]},
        "vpn_portal": {"enabled": true, "listen_socket": "10.254.73.1:51820",
                       "devices": [{"name": "d", "virtual_ipv4_cidr": "192.0.2.50/28"}]},
    });
    let (built, understood) = spec(&value).unwrap();
    assert_eq!(
        understood,
        [
            capability::CONFIG_STUN_SERVERS,
            capability::CONFIG_ACL,
            capability::CONFIG_DNS,
            capability::CONFIG_VPN_PORTAL,
        ]
    );
    assert_eq!(built.proxy_cidrs, ["198.51.100.4/30"]);
    let acl = built.acl.unwrap();
    let rule = &acl.chains[0].rules[0];
    assert_eq!(rule.priority, Some(0));
    assert_eq!((rule.packets_per_second, rule.burst), (2, 3));
    assert_eq!(rule.destination_ports, [PortRange { first: 7, last: 7 }]);
    assert_eq!(
        (
            &rule.source_cidrs[..],
            &rule.destination_cidrs[..],
            &rule.source_groups[..],
            &rule.destination_groups[..]
        ),
        (
            &["192.0.2.42/32".to_owned()][..],
            &["192.0.2.43/32".to_owned()][..],
            &["g".to_owned()][..],
            &["h".to_owned()][..]
        )
    );
    let directions: Vec<_> = acl.chains.iter().map(|c| c.direction()).collect();
    assert_eq!(
        directions,
        [AclDirection::In, AclDirection::Out, AclDirection::Forward]
    );
    assert_eq!(acl.chains[0].default_action, AclVerdict::Drop as i32);
    assert_eq!(acl.members, ["g"]);
    assert_eq!(
        built.dns.unwrap().zones[0].records[0].r#type,
        ZoneRecordType::A as i32
    );
    let portal = built.vpn_portal.unwrap();
    assert_eq!(portal.devices[0].virtual_ipv4_cidr, "192.0.2.50/28");
    assert_eq!(portal.key_generation, 0);
    assert!(built.magic_dns && built.flags.unwrap().disable_ipv6);
    // The NAT rows (topic#128).
    let (built, understood) = spec(&json!({
        "network_name": "n", "mapped_listeners": ["tcp://11.22.33.1:5001"],
        "tcp_whitelist": ["7", "9-10"], "udp_whitelist": ["8"],
        "flags": {"disable_tcp_hole_punching": true, "disable_sym_hole_punching": true,
                  "disable_upnp": true},
    }))
    .unwrap();
    assert_eq!(
        understood,
        [
            capability::CONFIG_MAPPED_LISTENERS,
            capability::CONFIG_HOLE_PUNCHING_CONTROLS,
            capability::CONFIG_DISABLE_UPNP,
            capability::CONFIG_PORT_WHITELIST,
        ]
    );
    assert_eq!(built.mapped_listeners, ["tcp://11.22.33.1:5001"]);
    assert_eq!(
        (&built.tcp_whitelist[..], &built.udp_whitelist[..]),
        (
            &["7".to_owned(), "9-10".to_owned()][..],
            &["8".to_owned()][..]
        )
    );
    let flags = built.flags.unwrap();
    assert!(
        flags.disable_tcp_hole_punching && flags.disable_sym_hole_punching && flags.disable_upnp
    );
    let (plain, rows) = spec(&json!({"network_name": "n"})).unwrap();
    assert!(rows.is_empty() && plain.acl.is_none() && plain.stun_servers.is_none());
    assert!(spec(&json!({})).is_err());
}
