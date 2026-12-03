#[path = "plan_fixtures.rs"]
mod fixture;

use etd_contract::v1::{PortalDevice, PortalSpec};
use etd_core_easytier::plan::{plan_launch, plan_launch_with_portal};
use etd_sysfx::PortalServerKey;

#[test]
fn portal_render_requires_matching_private_generation_and_fenced_privilege() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut spec = fixture::basic();
    spec.vpn_portal = Some(PortalSpec {
        enabled: true,
        listen_socket: "192.168.1.5:51820".into(),
        key_generation: 7,
        devices: vec![PortalDevice {
            name: "Mobile".into(),
            // Inside the fixture network 10.144.144.0/24 (devices outside are refused).
            virtual_ipv4_cidr: "10.144.144.4/24".into(),
            // A device group must be declared in the ACL (upstream
            // validate_clients); this fixture has no ACL.
            groups: vec![],
        }],
    });
    let key = PortalServerKey::from_bytes(7, [9; 32]);
    assert!(plan_launch_with_portal(&fixture::user_ctx(spec.clone()), &key).is_err());
    let ctx = fixture::ctx(spec);
    assert!(plan_launch(&ctx).is_err());
    assert!(plan_launch_with_portal(&ctx, &PortalServerKey::from_bytes(6, [1; 32])).is_err());
    let draft = plan_launch_with_portal(&ctx, &PortalServerKey::from_bytes(0, [0; 32])).unwrap();
    assert!(draft.files.is_empty());
    let real = plan_launch_with_portal(&ctx, &key).unwrap();
    let doc: toml::Table =
        toml::from_str(std::str::from_utf8(&real.files[0].contents).unwrap()).unwrap();
    let portal: easytier_core::config::toml::VpnPortalConfig =
        doc["vpn_portal_config"].clone().try_into().unwrap();
    assert!(
        portal.wireguard_private_key.as_deref() == Some(STANDARD.encode(key.expose()).as_str())
    );
    assert_eq!(portal.clients[0].name, "Mobile");
    assert!(portal.clients[0].groups.is_empty());
    assert!(!format!("{real:?}").contains(&STANDARD.encode(key.expose())));
    assert_eq!(real.effects, draft.effects);
}
