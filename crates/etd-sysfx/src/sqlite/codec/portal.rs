use etd_contract::v1::{PortalDevice, PortalSpec};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredPortal {
    enabled: bool,
    listen_socket: String,
    devices: Vec<Device>,
    key_generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    name: String,
    virtual_ipv4_cidr: String,
    groups: Vec<String>,
}

impl From<PortalSpec> for StoredPortal {
    fn from(portal: PortalSpec) -> Self {
        let PortalSpec {
            enabled,
            listen_socket,
            devices,
            key_generation,
        } = portal;
        Self {
            enabled,
            listen_socket,
            key_generation,
            devices: devices
                .into_iter()
                .map(
                    |PortalDevice {
                         name,
                         virtual_ipv4_cidr,
                         groups,
                     }| Device {
                        name,
                        virtual_ipv4_cidr,
                        groups,
                    },
                )
                .collect(),
        }
    }
}

impl From<StoredPortal> for PortalSpec {
    fn from(portal: StoredPortal) -> Self {
        Self {
            enabled: portal.enabled,
            listen_socket: portal.listen_socket,
            key_generation: portal.key_generation,
            devices: portal
                .devices
                .into_iter()
                .map(
                    |Device {
                         name,
                         virtual_ipv4_cidr,
                         groups,
                     }| PortalDevice {
                        name,
                        virtual_ipv4_cidr,
                        groups,
                    },
                )
                .collect(),
        }
    }
}
