//! Private ledger representation shared by desired and generation records.
use etd_contract::v1;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredAcl {
    chains: Vec<StoredChain>,
    declares: Vec<StoredDeclaration>,
    members: Vec<String>,
}
convert_record!(AclPolicy, StoredAcl, [members], [chains, declares]);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDeclaration {
    name: String,
    secret: Option<String>,
    secret_set: bool,
}
convert_record!(
    AclDeclaration,
    StoredDeclaration,
    [name, secret, secret_set],
    []
);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredChain {
    name: String,
    direction: i32,
    enabled: bool,
    default_action: i32,
    description: String,
    rules: Vec<StoredRule>,
}
convert_record!(
    AclChain,
    StoredChain,
    [name, direction, enabled, default_action, description],
    [rules]
);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPortRange {
    first: u32,
    last: u32,
}
convert_record!(PortRange, StoredPortRange, [first, last], []);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRule {
    name: String,
    description: String,
    priority: Option<u32>,
    enabled: bool,
    protocol: i32,
    action: i32,
    source_cidrs: Vec<String>,
    destination_cidrs: Vec<String>,
    source_groups: Vec<String>,
    destination_groups: Vec<String>,
    packets_per_second: u32,
    burst: u32,
    stateful: bool,
    source_ports: Vec<StoredPortRange>,
    destination_ports: Vec<StoredPortRange>,
}
convert_record!(
    AclRule,
    StoredRule,
    [
        name,
        description,
        priority,
        enabled,
        protocol,
        action,
        source_cidrs,
        destination_cidrs,
        source_groups,
        destination_groups,
        packets_per_second,
        burst,
        stateful
    ],
    [source_ports, destination_ports]
);
