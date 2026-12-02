//! Private adapter for the pinned, instance-scoped portal RPC. The upstream
//! transport owns temporary packet copies that it does not erase. Host
//! logging suppresses whole-packet TRACE before any production fetch.
use super::{BaseController, StandAloneClient, TunnelDialer, Uuid};
use base64::{Engine, engine::general_purpose::STANDARD};
use easytier_proto::api::instance::{
    GetVpnPortalInfoRequest, InstanceIdentifier, VpnPortalClientState, VpnPortalInfo, VpnPortalRpc,
    VpnPortalRpcClientFactory, instance_identifier::Selector,
};
use etd_contract::v1::PortalDevice;
use etd_core_api::{CoreError, PortalClientFile};
use etd_sysfx::PortalServerKey;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub(super) fn unavailable() -> CoreError {
    CoreError::Rpc("named portal configuration unavailable".into())
}

pub(super) async fn claim<D: TunnelDialer>(
    client: &mut StandAloneClient<D>,
    instance: Uuid,
    device: &PortalDevice,
    key: &PortalServerKey,
) -> Result<PortalClientFile, CoreError> {
    let rpc = client
        .scoped_client::<VpnPortalRpcClientFactory<BaseController>>(String::new())
        .await
        .map_err(|_| unavailable())?;
    let response = rpc
        .get_vpn_portal_info(
            BaseController::default(),
            GetVpnPortalInfoRequest {
                instance: Some(InstanceIdentifier {
                    selector: Some(Selector::Id(instance.into())),
                }),
            },
        )
        .await
        .map_err(|_| unavailable())?;
    select(
        response.vpn_portal_info.ok_or_else(unavailable)?,
        device,
        key,
    )
}

// Always erase every decoded string, including the deprecated first-client
// duplicate. This guard covers malformed replies and duplicate names too.
struct PrivateReply(VpnPortalInfo);
impl Drop for PrivateReply {
    #[allow(deprecated)]
    fn drop(&mut self) {
        let info = &mut self.0;
        info.vpn_type.zeroize();
        info.listener.zeroize();
        info.client_config.zeroize();
        info.connected_clients.zeroize();
        for peer in &mut info.clients {
            peer.client_config.zeroize();
            peer.name.zeroize();
            peer.virtual_ip.zeroize();
            peer.groups.zeroize();
            peer.endpoint.zeroize();
            peer.tunnel_ip.zeroize();
            peer.error.zeroize();
        }
    }
}

fn invalid_endpoint() -> CoreError {
    CoreError::InvalidSpec("vpn_portal.listen_socket must be reachable by the device".into())
}

fn select(
    info: VpnPortalInfo,
    wanted: &PortalDevice,
    key: &PortalServerKey,
) -> Result<PortalClientFile, CoreError> {
    let mut reply = PrivateReply(info);
    if reply.0.vpn_type != "wireguard" || reply.0.clients.len() > 1024 || key.generation == 0 {
        return Err(unavailable());
    }
    let listener: SocketAddr = reply
        .0
        .listener
        .as_deref()
        .and_then(|url| url.strip_prefix("wg://"))
        .and_then(|addr| addr.trim_end_matches('/').parse().ok())
        .filter(|a| crate::plan::spec::portal::usable_endpoint(*a))
        .ok_or_else(invalid_endpoint)?;
    let (expected_ip, _) = wanted
        .virtual_ipv4_cidr
        .split_once('/')
        .ok_or_else(unavailable)?;
    let expected_ip: Ipv4Addr = expected_ip.parse().map_err(|_| unavailable())?;
    let mut matches = reply.0.clients.iter_mut().filter(|p| p.name == wanted.name);
    let peer = matches.next().ok_or_else(unavailable)?;
    if matches.next().is_some()
        || !matches!(
            VpnPortalClientState::try_from(peer.state),
            Ok(VpnPortalClientState::Offline
                | VpnPortalClientState::Connecting
                | VpnPortalClientState::Online)
        )
        || peer.error.as_deref().is_some_and(|s| !s.is_empty())
        || peer.virtual_ip.parse::<Ipv4Addr>().ok() != Some(expected_ip)
        || peer.groups != wanted.groups
    {
        return Err(unavailable());
    }
    validate(&peer.client_config, expected_ip, listener, key)?;
    // Move the existing allocation once; no growing secret-bearing buffer.
    Ok(PortalClientFile::new(
        std::mem::take(&mut peer.client_config).into_bytes(),
    ))
}

fn decode_key(text: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut bytes = Zeroizing::new([0; 32]);
    if text.len() != 44
        || STANDARD.decode_slice(text, bytes.as_mut_slice()).ok() != Some(32)
        || bytes.iter().all(|b| *b == 0)
    {
        return Err(unavailable());
    }
    Ok(bytes)
}

fn validate_key_identities(
    device: &Zeroizing<[u8; 32]>,
    server: &PublicKey,
    key: &PortalServerKey,
) -> Result<(), CoreError> {
    let master = Zeroizing::new(*key.expose());
    let expected = PublicKey::from(&StaticSecret::from(*master));
    let device_public = PublicKey::from(&StaticSecret::from(**device));
    if *server != expected || device_public == expected {
        return Err(unavailable());
    }
    Ok(())
}

fn valid_prefix(text: &str) -> bool {
    let Some((ip, n)) = text.split_once('/') else {
        return false;
    };
    matches!(
        (ip.parse::<IpAddr>(), n.parse::<u8>()),
        (Ok(IpAddr::V4(_)), Ok(0..=32)) | (Ok(IpAddr::V6(_)), Ok(0..=128))
    )
}

fn validate(
    template: &str,
    ip: Ipv4Addr,
    endpoint: SocketAddr,
    key: &PortalServerKey,
) -> Result<(), CoreError> {
    if template.len() > 16384
        || !template.is_ascii()
        || template.bytes().any(|b| b.is_ascii_control() && b != b'\n')
    {
        return Err(unavailable());
    }
    let mut lines = template.lines();
    let mut next = || lines.next().ok_or_else(unavailable);
    if next()? != "[Interface]" {
        return Err(unavailable());
    }
    let private = decode_key(
        next()?
            .strip_prefix("PrivateKey = ")
            .ok_or_else(unavailable)?,
    )?;
    if next()? != format!("Address = {ip}/32") || !next()?.is_empty() || next()? != "[Peer]" {
        return Err(unavailable());
    }
    let server = decode_key(
        next()?
            .strip_prefix("PublicKey = ")
            .ok_or_else(unavailable)?,
    )?;
    validate_key_identities(&private, &PublicKey::from(*server), key)?;
    let routes = next()?
        .strip_prefix("AllowedIPs = ")
        .ok_or_else(unavailable)?;
    if !routes.split(", ").all(valid_prefix) {
        return Err(unavailable());
    }
    let address = next()?
        .strip_prefix("Endpoint = ")
        .and_then(|s| s.strip_suffix(" # replace wildcard with the public address"))
        .and_then(|s| s.parse::<SocketAddr>().ok());
    if address != Some(endpoint) {
        return Err(invalid_endpoint());
    }
    if next()? != "PersistentKeepalive = 25" || lines.next().is_some() {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use easytier_proto::api::instance::VpnPortalClientInfo;

    fn reply() -> (VpnPortalInfo, PortalDevice, PortalServerKey) {
        let key = PortalServerKey::from_bytes(8, [7; 32]);
        let public = PublicKey::from(&StaticSecret::from(*key.expose()));
        let template = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.0.0.0/24\nEndpoint = 192.168.1.2:51820 # replace wildcard with the public address\nPersistentKeepalive = 25\n",
            STANDARD.encode([3; 32]),
            STANDARD.encode(public.as_bytes())
        );
        let wanted = PortalDevice {
            name: "Phone".into(),
            virtual_ipv4_cidr: "10.0.0.2/24".into(),
            groups: vec![],
        };
        let peer = VpnPortalClientInfo {
            name: wanted.name.clone(),
            virtual_ip: "10.0.0.2".into(),
            state: VpnPortalClientState::Offline as i32,
            client_config: template,
            ..Default::default()
        };
        let other = VpnPortalClientInfo {
            name: "phone".into(),
            client_config: "synthetic-other-device".into(),
            ..Default::default()
        };
        let info = VpnPortalInfo {
            vpn_type: "wireguard".into(),
            listener: Some("wg://192.168.1.2:51820".into()),
            clients: vec![other, peer],
            ..Default::default()
        };
        (info, wanted, key)
    }

    #[test]
    fn rejects_equivalent_device_and_server_key_encodings() {
        let master = PortalServerKey::from_bytes(1, [7; 32]);
        let server = PublicKey::from(&StaticSecret::from(*master.expose()));
        let mut device = Zeroizing::new(*master.expose());
        // X25519 clears the low three scalar bits during public key derivation.
        device[0] ^= 1;
        assert!(validate_key_identities(&device, &server, &master).is_err());
    }

    #[test]
    fn selects_one_exact_name_and_authenticates_the_private_generation() {
        let (info, wanted, key) = reply();
        let file = select(info.clone(), &wanted, &key).unwrap();
        assert!(!format!("{file:?}").contains("PrivateKey"));
        let contents = Zeroizing::new(file.into_bytes());
        assert!(contents.as_slice() == info.clients[1].client_config.as_bytes());
        assert!(
            select(
                info.clone(),
                &wanted,
                &PortalServerKey::from_bytes(8, [6; 32])
            )
            .is_err()
        );
        let mut duplicate = info;
        duplicate.clients[0].name.clone_from(&wanted.name);
        assert_eq!(
            select(duplicate, &wanted, &key).unwrap_err().to_string(),
            unavailable().to_string()
        );
    }

    #[test]
    fn rejects_ambiguous_or_unusable_templates_before_consumption() {
        for (from, to) in [
            ("10.0.0.2/32", "10.0.0.3/32"),
            ("AllowedIPs = 10.0.0.0/24", "AllowedIPs = bad"),
            ("192.168.1.2:51820", "0.0.0.0:51820"),
            ("PersistentKeepalive = 25", "PostUp = bad"),
            ("[Peer]", "[Peer]\n[Peer]"),
            ("25\n", "25\r\n"),
        ] {
            let (mut info, wanted, key) = reply();
            info.clients[1].client_config = info.clients[1].client_config.replace(from, to);
            let expected = if from == "192.168.1.2:51820" {
                invalid_endpoint()
            } else {
                unavailable()
            };
            assert_eq!(
                select(info, &wanted, &key).unwrap_err().to_string(),
                expected.to_string()
            );
        }
        let (mut info, wanted, key) = reply();
        info.listener = Some("wg://0.0.0.0:51820".into());
        assert_eq!(
            select(info, &wanted, &key).unwrap_err().to_string(),
            invalid_endpoint().to_string()
        );
    }
}
