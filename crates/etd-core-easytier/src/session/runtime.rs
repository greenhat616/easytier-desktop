//! Scoped writes and allowlisted readback for one runtime row.
use super::{BaseController, State, TunnelDialer, Uuid, diagnostics::rpc::read};
use easytier_proto::{
    api::{config::*, instance as kernel, manage::VpnPortalClientConfig},
    common::{PortForwardConfigPb, SocketType},
};
use etd_contract::v1::{PortForward, PortalDevice, TransportProtocol};
use etd_core_api::{CoreError, RuntimeEdit};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::sync::Mutex;

pub(super) fn unavailable() -> CoreError {
    CoreError::Rpc("runtime evidence unavailable".into())
}

fn forward(rule: &PortForward) -> Result<PortForwardConfigPb, CoreError> {
    let bind: SocketAddr = rule.bind.parse().map_err(|_| unavailable())?;
    let destination: SocketAddr = rule.destination.parse().map_err(|_| unavailable())?;
    if rule.protocol != TransportProtocol::Tcp as i32
        || !etd_sysfx::sqlite::forward_claims::supports_runtime_bind(bind)
        || destination.port() == 0
    {
        return Err(unavailable());
    }
    Ok(PortForwardConfigPb {
        bind_addr: Some(bind.into()),
        dst_addr: Some(destination.into()),
        socket_type: SocketType::Tcp as i32,
    })
}
fn action(present: bool) -> i32 {
    if present {
        ConfigPatchAction::Add as i32
    } else {
        ConfigPatchAction::Remove as i32
    }
}
fn patch_for(edit: &RuntimeEdit) -> Result<InstanceConfigPatch, CoreError> {
    let mut patch = InstanceConfigPatch::default();
    match edit {
        RuntimeEdit::Hostname(name) if !name.is_empty() => patch.hostname = Some(name.clone()),
        RuntimeEdit::Acl(policy) => {
            patch.acl = Some(AclPatch {
                acl: Some(crate::plan::spec::acl::runtime_policy(policy)?),
                ..Default::default()
            })
        }
        RuntimeEdit::PortForward { rule, present } => patch.port_forwards.push(PortForwardPatch {
            action: action(*present),
            cfg: Some(forward(rule)?),
        }),
        RuntimeEdit::PortalDevice { device, present } => {
            patch.vpn_portal_clients.push(VpnPortalClientPatch {
                action: action(*present),
                client: Some(VpnPortalClientConfig {
                    name: device.name.clone(),
                    virtual_ip: device.virtual_ipv4_cidr.clone(),
                    groups: device.groups.clone(),
                }),
            })
        }
        _ => return Err(unavailable()),
    }
    Ok(patch)
}

pub(super) async fn patch<D: TunnelDialer>(
    state: &Mutex<State<D>>,
    id: Uuid,
    edit: &RuntimeEdit,
) -> Result<(), CoreError> {
    let request = PatchConfigRequest {
        instance: Some(kernel::InstanceIdentifier {
            selector: Some(kernel::instance_identifier::Selector::Id(id.into())),
        }),
        patch: Some(patch_for(edit)?),
    };
    let client = state
        .lock()
        .await
        .client
        .scoped_client::<ConfigRpcClientFactory<BaseController>>(String::new())
        .await
        .map_err(|_| unavailable())?;
    client
        .patch_config(BaseController::default(), request)
        .await
        .map(|_| ())
        .map_err(|_| unavailable())
}

// Decode only target fields. ShowNodeInfo and GetVpnPortalInfo also carry
// configurations and private templates that this path must never materialize.
#[derive(Clone, PartialEq, prost::Message)]
struct NodeReply {
    #[prost(message, optional, tag = "1")]
    node: Option<Node>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct Node {
    #[prost(string, tag = "4")]
    hostname: String,
}
#[derive(Clone, PartialEq, prost::Message)]
struct PortalReply {
    #[prost(message, optional, tag = "1")]
    portal: Option<Portal>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct Portal {
    #[prost(string, tag = "1")]
    kind: String,
    #[prost(message, repeated, tag = "4")]
    clients: Vec<Device>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct Device {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    address: String,
    #[prost(string, repeated, tag = "3")]
    groups: Vec<String>,
    #[prost(enumeration = "kernel::VpnPortalClientState", tag = "4")]
    state: i32,
}

fn device_present(portal: Portal, wanted: &PortalDevice) -> Result<bool, CoreError> {
    if portal.kind != "wireguard" {
        return Err(unavailable());
    }
    let mut matching = portal.clients.iter().filter(|d| d.name == wanted.name);
    let Some(client) = matching.next() else {
        return Ok(false);
    };
    let ip = wanted
        .virtual_ipv4_cidr
        .split_once('/')
        .and_then(|(ip, _)| ip.parse::<Ipv4Addr>().ok())
        .ok_or_else(unavailable)?;
    if matching.next().is_some()
        || client.address.parse::<Ipv4Addr>().ok() != Some(ip)
        || client.groups != wanted.groups
        || !matches!(
            kernel::VpnPortalClientState::try_from(client.state),
            Ok(kernel::VpnPortalClientState::Offline
                | kernel::VpnPortalClientState::Connecting
                | kernel::VpnPortalClientState::Online)
        )
    {
        return Err(unavailable());
    }
    Ok(true)
}

pub(super) async fn observe<D: TunnelDialer>(
    state: &Mutex<State<D>>,
    id: Uuid,
    edit: &RuntimeEdit,
) -> Result<bool, CoreError> {
    match edit {
        RuntimeEdit::Hostname(name) => {
            let response: NodeReply = read::<kernel::PeerManageRpcDescriptor, _, _>(
                state,
                id,
                "",
                kernel::PeerManageRpcMethodDescriptor::ShowNodeInfo,
            )
            .await?;
            Ok(response.node.ok_or_else(unavailable)?.hostname == *name)
        }
        RuntimeEdit::PortForward { rule, present } => {
            let expected = forward(rule)?;
            let response: kernel::ListPortForwardResponse =
                read::<kernel::PortForwardManageRpcDescriptor, _, _>(
                    state,
                    id,
                    "",
                    kernel::PortForwardManageRpcMethodDescriptor::ListPortForward,
                )
                .await?;
            let mut matching = response.cfgs.iter().filter(|cfg| {
                cfg.bind_addr == expected.bind_addr && cfg.socket_type == expected.socket_type
            });
            let row = matching.next();
            if matching.next().is_some() || row.is_some_and(|row| row != &expected) {
                return Err(unavailable());
            }
            Ok(row.is_some() == *present)
        }
        RuntimeEdit::PortalDevice {
            device,
            present: true,
        } => {
            let response: PortalReply = read::<kernel::VpnPortalRpcDescriptor, _, _>(
                state,
                id,
                "",
                kernel::VpnPortalRpcMethodDescriptor::GetVpnPortalInfo,
            )
            .await?;
            device_present(response.portal.ok_or_else(unavailable)?, device)
        }
        // Rule counters omit chain defaults and memberships. A missing device
        // row cannot prove that a retired identity no longer authenticates.
        _ => Err(unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    #[test]
    fn device_evidence_ignores_templates_and_requires_the_unique_healthy_device() {
        let wanted = PortalDevice {
            name: "device".into(),
            virtual_ipv4_cidr: "10.1.0.2/32".into(),
            groups: vec!["office".into()],
        };
        let client = kernel::VpnPortalClientInfo {
            name: "device".into(),
            virtual_ip: "10.1.0.2".into(),
            groups: wanted.groups.clone(),
            state: kernel::VpnPortalClientState::Offline as i32,
            client_config: "synthetic omitted field".into(),
            ..Default::default()
        };
        let read = |clients| {
            Portal::decode(
                kernel::VpnPortalInfo {
                    vpn_type: "wireguard".into(),
                    clients,
                    ..Default::default()
                }
                .encode_to_vec()
                .as_slice(),
            )
            .unwrap()
        };
        let projected = read(vec![client.clone()]);
        assert!(
            !projected
                .encode_to_vec()
                .windows(9)
                .any(|part| part == b"synthetic")
        );
        assert!(device_present(projected, &wanted).unwrap());
        assert!(!device_present(read(vec![]), &wanted).unwrap());
        assert!(device_present(read(vec![client.clone(), client.clone()]), &wanted).is_err());
        let mut broken = client;
        broken.state = kernel::VpnPortalClientState::Error as i32;
        assert!(device_present(read(vec![broken]), &wanted).is_err());
    }
    #[test]
    fn runtime_hostname_patch_and_readback_materialize_only_the_hostname() {
        let edit = RuntimeEdit::Hostname("node".into());
        assert_eq!(
            patch_for(&edit).unwrap(),
            InstanceConfigPatch {
                hostname: Some("node".into()),
                ..Default::default()
            }
        );
        let wire = kernel::NodeInfo {
            hostname: "node".into(),
            config: "synthetic omitted field".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let observed = Node::decode(wire.as_slice()).unwrap();
        assert_eq!(observed.hostname, "node");
        assert!(
            !observed
                .encode_to_vec()
                .windows(9)
                .any(|part| part == b"synthetic")
        );
    }
}
