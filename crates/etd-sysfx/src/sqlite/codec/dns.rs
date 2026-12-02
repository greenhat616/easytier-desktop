//! Preserve launch-time DNS input in both desired state and generation replay.
use etd_contract::v1;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredDns {
    domain: Option<String>,
    zones: Vec<StoredZone>,
}
convert_record!(DnsSpec, StoredDns, [domain], [zones]);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredZone {
    origin: String,
    ttl_seconds: Option<u32>,
    records: Vec<StoredRecord>,
}
convert_record!(DnsZone, StoredZone, [origin, ttl_seconds], [records]);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    owner: String,
    r#type: i32,
    ttl_seconds: Option<u32>,
    value: String,
}
convert_record!(
    ZoneRecord,
    StoredRecord,
    [owner, r#type, ttl_seconds, value],
    []
);
