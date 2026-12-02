//! DNS is a launch-file setting. System integration remains controlled by
//! `magic_dns`, whose platform intents and claims are committed before spawn.
use easytier_core::config::dns::compile_dns;
use easytier_proto::core_config::{DnsConfigRaw, DnsRecordRaw, DnsRecordType, DnsZoneConfigRaw};
use etd_contract::v1::{DnsSpec, ZoneRecordType};
use etd_core_api::CoreError;
use serde::Serialize;

#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct KernelDns(DnsConfigRaw);
// The raw schema contains only strings, enum integers, TTLs and lists.
impl Eq for KernelDns {}

// RFC 2181 section 8 reserves the high bit of the wire TTL.
fn check_ttl(ttl: Option<u32>, field: impl FnOnce() -> String) -> Result<(), CoreError> {
    if ttl.is_some_and(|seconds| seconds > i32::MAX as u32) {
        return Err(CoreError::InvalidSpec(format!(
            "{} exceeds 2147483647",
            field()
        )));
    }
    Ok(())
}

pub(super) fn compile(spec: &DnsSpec) -> Result<KernelDns, CoreError> {
    let mut zones = Vec::with_capacity(spec.zones.len());
    for (i, zone) in spec.zones.iter().enumerate() {
        check_ttl(zone.ttl_seconds, || format!("dns.zones[{i}].ttl_seconds"))?;
        let mut records = Vec::with_capacity(zone.records.len());
        for (j, record) in zone.records.iter().enumerate() {
            check_ttl(record.ttl_seconds, || {
                format!("dns.zones[{i}].records[{j}].ttl_seconds")
            })?;
            let kind = match ZoneRecordType::try_from(record.r#type) {
                Ok(ZoneRecordType::A) => DnsRecordType::A,
                Ok(ZoneRecordType::Aaaa) => DnsRecordType::Aaaa,
                Ok(ZoneRecordType::Cname) => DnsRecordType::Cname,
                _ => {
                    return Err(CoreError::InvalidSpec(format!(
                        "dns.zones[{i}].records[{j}].type must be A, AAAA or CNAME"
                    )));
                }
            };
            records.push(DnsRecordRaw {
                name: record.owner.clone(),
                r#type: kind as i32,
                ttl: record.ttl_seconds,
                value: Some(record.value.clone()),
            });
        }
        zones.push(DnsZoneConfigRaw {
            origin: zone.origin.clone(),
            ttl: zone.ttl_seconds,
            records: Some(records.into()),
        });
    }
    let raw = DnsConfigRaw {
        domain: spec.domain.clone(),
        zone: Some(zones.into()),
    };
    compile_dns(&raw).map_err(|error| {
        // The pinned compiler prefixes errors with a schema path. Its detail
        // can quote user input and must stay out of host errors and events.
        let message = error.to_string();
        let (field, detail) = message.split_once(": ").unwrap_or(("dns", ""));
        let reason = match detail {
            "duplicate RDATA" => "duplicate record",
            "RRset TTLs must match" => {
                "records with the same owner and type must have the same TTL"
            }
            detail if detail.starts_with("duplicate zone origin ") => "duplicate zone origin",
            detail if detail.starts_with("CNAME cannot coexist ") => {
                "a CNAME must be the only record at its owner"
            }
            _ => "invalid DNS configuration",
        };
        let field = contract_field(field).unwrap_or_else(|| "dns".into());
        CoreError::InvalidSpec(format!("{field}: {reason}"))
    })?;
    Ok(KernelDns(raw))
}

// Only indices and known schema labels can reach an RPC rejection.
fn contract_field(path: &str) -> Option<String> {
    fn index(path: &str) -> Option<(u32, &str)> {
        let (digits, rest) = path.split_once("].")?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((digits.parse().ok()?, rest))
    }

    if path == "dns.domain" {
        return Some("dns.domain".into());
    }
    let (zone, field) = index(path.strip_prefix("dns.zone[")?)?;
    if field == "origin" {
        return Some(format!("dns.zones[{zone}].origin"));
    }
    let (record, field) = index(field.strip_prefix("records[")?)?;
    let field = match field {
        "name" => "owner",
        "type" => "type",
        "value" => "value",
        "ttl" => "ttl_seconds",
        _ => return None,
    };
    Some(format!("dns.zones[{zone}].records[{record}].{field}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unknown_diagnostic_paths_are_discarded() {
        for path in [
            "user-input",
            "dns.zone[name].origin",
            "dns.zone[0].records[1].value.extra",
            "dns.zone[0].records[+1].value",
            "dns.zone[0].records[1].unknown",
        ] {
            assert!(super::contract_field(path).is_none());
        }
    }
}
