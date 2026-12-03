//! Public WireGuard device validation shared by the professional editor and its field messages.
use etd_contract::{ErrorCode, ErrorDetail, v1::PortalDevice};
use std::{collections::BTreeSet, net::Ipv4Addr};

pub const MAX_DEVICES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    NetworkSecret,
    Devices,
    Listen,
    Name(usize),
    Address(usize),
    Groups(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NetworkSecret,
    DeviceLimit,
    Listen,
    ListenReachable,
    Name,
    DraftName,
    DuplicateName,
    Address,
    DuplicateAddress,
    NetworkRequired,
    DhcpRangeRequired,
    OutsideNetwork,
    HostAddress,
    ReservedAddress,
    OwnPrefix,
    FreeAddress,
    Groups,
    UndeclaredGroup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issue(pub Field, pub Reason);

impl Issue {
    pub fn device(self) -> Option<usize> {
        match self.0 {
            Field::Name(i) | Field::Address(i) | Field::Groups(i) => Some(i),
            _ => None,
        }
    }

    /// Only recognize fixed adapter messages and canonical numeric positions.
    pub fn host(detail: &ErrorDetail) -> Option<Self> {
        (detail.code() == ErrorCode::InvalidSpec)
            .then(|| Self::message(&detail.message))
            .flatten()
    }

    pub fn message(message: &str) -> Option<Self> {
        let message = message
            .strip_prefix("invalid network spec: ")
            .unwrap_or(message);
        match message {
            "vpn_portal requires a nonempty network secret" => {
                return Some(Self(Field::NetworkSecret, Reason::NetworkSecret));
            }
            "vpn_portal.devices supports at most 64 devices" => {
                return Some(Self(Field::Devices, Reason::DeviceLimit));
            }
            "vpn_portal.devices requires the network's ipv4_cidr, or dhcp_ipv4_cidr with DHCP" => {
                return Some(Self(Field::Devices, Reason::NetworkRequired));
            }
            "vpn_portal.listen_socket requires a UDP socket address with a nonzero port" => {
                return Some(Self(Field::Listen, Reason::Listen));
            }
            "vpn_portal.listen_socket requires a concrete local address reachable by devices and a nonzero UDP port" =>
            {
                return Some(Self(Field::Listen, Reason::ListenReachable));
            }
            _ => {}
        }
        let (index, tail) = message
            .strip_prefix("vpn_portal.devices[")?
            .split_once("].")?;
        let i = position(index)?;
        Some(match tail {
            "name must be 1–63 ASCII letters, digits or hyphens, starting and ending with a letter or digit" => {
                Self(Field::Name(i), Reason::Name)
            }
            "name must contain 1–64 ASCII letters, digits, dots, underscores or hyphens" => {
                Self(Field::Name(i), Reason::DraftName)
            }
            "name duplicates another device" => Self(Field::Name(i), Reason::DuplicateName),
            "virtual_ipv4_cidr requires a unique unicast device address" => {
                Self(Field::Address(i), Reason::DuplicateAddress)
            }
            "virtual_ipv4_cidr requires IPv4 address/prefix" => {
                Self(Field::Address(i), Reason::Address)
            }
            "virtual_ipv4_cidr must be a free host address inside the network's IPv4 range" => {
                Self(Field::Address(i), Reason::FreeAddress)
            }
            _ => {
                let (j, reason) = tail.strip_prefix("groups[")?.split_once("] ")?;
                position(j)?;
                Self(
                    Field::Groups(i),
                    match reason {
                        "must name a group declared in acl.declares" => Reason::UndeclaredGroup,
                        "requires a distinct nonempty group name" => Reason::Groups,
                        _ => return None,
                    },
                )
            }
        })
    }
}

fn position(raw: &str) -> Option<usize> {
    let n = raw.parse::<usize>().ok()?;
    (n < usize::MAX && n.to_string() == raw).then_some(n)
}

fn cidr(raw: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip, prefix) = raw.split_once('/')?;
    Some((ip.parse().ok()?, prefix.parse().ok().filter(|p| *p <= 32)?))
}

fn mask(prefix: u32) -> u32 {
    u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
}

fn address(
    raw: &str,
    range: &str,
    dhcp: bool,
    enabled: bool,
    seen: &mut BTreeSet<Ipv4Addr>,
) -> Option<Reason> {
    let Some((ip, own_prefix)) = cidr(raw) else {
        return Some(Reason::Address);
    };
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Some(Reason::Address);
    }
    if !seen.insert(ip) {
        return Some(Reason::DuplicateAddress);
    }
    let Some((base, prefix)) = cidr(range) else {
        return Some(if dhcp {
            Reason::DhcpRangeRequired
        } else {
            Reason::NetworkRequired
        });
    };
    let bits = ip.to_bits();
    let network = base.to_bits() & mask(prefix);
    if bits & mask(prefix) != network {
        Some(Reason::OutsideNetwork)
    } else if !dhcp && ip == base {
        Some(Reason::HostAddress)
    } else if prefix < 31 && (bits == network || bits == network | !mask(prefix)) {
        Some(Reason::ReservedAddress)
    } else if enabled && (bits == bits & mask(own_prefix) || bits == bits | !mask(own_prefix)) {
        Some(Reason::OwnPrefix)
    } else {
        None
    }
}

/// Validate public draft fields. Caller supplies only whether the selected network
/// secret will be nonempty after Apply.
pub fn issues(
    devices: &[PortalDevice],
    enabled: bool,
    has_secret: bool,
    declared: &[String],
    range: &str,
    dhcp: bool,
) -> Vec<Issue> {
    let mut out = Vec::new();
    if enabled && !has_secret {
        out.push(Issue(Field::NetworkSecret, Reason::NetworkSecret));
    }
    if enabled && devices.len() > MAX_DEVICES {
        out.push(Issue(Field::Devices, Reason::DeviceLimit));
    }
    let mut names = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for (i, device) in devices.iter().enumerate() {
        let name = device.name.as_bytes();
        if enabled
            && (name.len() > 63
                || !name.first().is_some_and(u8::is_ascii_alphanumeric)
                || !name.last().is_some_and(u8::is_ascii_alphanumeric)
                || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
        {
            out.push(Issue(Field::Name(i), Reason::Name));
        } else if name.is_empty()
            || name.len() > 64
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            out.push(Issue(Field::Name(i), Reason::DraftName));
        } else if !names.insert(name) {
            out.push(Issue(Field::Name(i), Reason::DuplicateName));
        }
        if let Some(reason) = address(
            &device.virtual_ipv4_cidr,
            range,
            dhcp,
            enabled,
            &mut addresses,
        ) {
            out.push(Issue(Field::Address(i), reason));
        }
        let mut seen = BTreeSet::new();
        for group in &device.groups {
            let reason = if group.is_empty()
                || group.trim() != group
                || group.len() > 256
                || group.chars().any(char::is_control)
                || !seen.insert(group)
            {
                Reason::Groups
            } else if enabled && !declared.contains(group) {
                Reason::UndeclaredGroup
            } else {
                continue;
            };
            out.push(Issue(Field::Groups(i), reason));
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, address: &str) -> PortalDevice {
        PortalDevice {
            name: name.into(),
            virtual_ipv4_cidr: address.into(),
            groups: Vec::new(),
        }
    }

    #[test]
    fn enabled_portal_requires_a_secret_and_declared_groups() {
        let mut d = device("A-9", "10.0.0.2/24");
        d.groups.push("staff".into());
        let devices = [d];
        assert_eq!(
            issues(&devices, true, false, &[], "10.0.0.1/24", false),
            [
                Issue(Field::NetworkSecret, Reason::NetworkSecret),
                Issue(Field::Groups(0), Reason::UndeclaredGroup),
            ]
        );
        assert!(issues(&devices, true, true, &["staff".into()], "10.0.0.0/24", true).is_empty());
        assert!(issues(&devices, false, false, &[], "10.0.0.1/24", false).is_empty());
    }

    #[test]
    fn name_and_count_boundaries_preserve_disabled_drafts() {
        let check = |name: &str, enabled| {
            issues(
                &[device(name, "10.0.0.2/24")],
                enabled,
                true,
                &[],
                "10.0.0.1/24",
                false,
            )
        };
        for name in ["A", "4-A", &"x".repeat(63)] {
            assert!(check(name, true).is_empty());
        }
        for name in ["x_y", "a.b", "-a", "a-", &"x".repeat(64)] {
            assert_eq!(check(name, true), [Issue(Field::Name(0), Reason::Name)]);
            assert!(check(name, false).is_empty());
        }
        for name in ["", " bad", "é", &"x".repeat(65)] {
            assert!(!check(name, false).is_empty());
        }
        let all: Vec<_> = (0..65)
            .map(|i| device(&format!("d{i}"), &format!("10.0.0.{}/24", i + 2)))
            .collect();
        assert!(issues(&all[..64], true, true, &[], "10.0.0.1/24", false).is_empty());
        assert_eq!(
            issues(&all, true, true, &[], "10.0.0.1/24", false),
            [Issue(Field::Devices, Reason::DeviceLimit)]
        );
        assert!(issues(&all, false, false, &[], "10.0.0.1/24", false).is_empty());
    }

    #[test]
    fn devices_obey_both_ipv4_prefixes() {
        let check = |addr, range, dhcp, enabled| {
            issues(&[device("pc", addr)], enabled, true, &[], range, dhcp)
        };
        for addr in [
            "10.0.0.45/31",
            "10.0.0.45/32",
            "10.0.0.44/30",
            "10.0.0.43/30",
        ] {
            assert_eq!(
                check(addr, "10.0.0.41/28", false, true),
                [Issue(Field::Address(0), Reason::OwnPrefix)]
            );
            assert!(check(addr, "10.0.0.41/28", false, false).is_empty());
        }
        for addr in [
            "10.0.0.50/28",
            "10.0.0.32/28",
            "10.0.0.47/28",
            "10.0.0.41/28",
        ] {
            assert!(!check(addr, "10.0.0.41/28", false, false).is_empty());
        }
        assert!(check("10.0.0.45/29", "10.0.0.41/28", false, true).is_empty());
        assert!(check("10.0.0.41/28", "10.0.0.41/28", true, true).is_empty());
        assert_eq!(
            check("10.0.0.41/28", "", true, true),
            [Issue(Field::Address(0), Reason::DhcpRangeRequired)]
        );
    }

    #[test]
    fn host_mapping_accepts_only_fixed_messages_and_canonical_indices() {
        let message = "vpn_portal.devices[2].groups[1] must name a group declared in acl.declares";
        assert_eq!(
            Issue::message(message),
            Some(Issue(Field::Groups(2), Reason::UndeclaredGroup))
        );
        for invalid in [
            format!("{message} arbitrary"),
            message.replace("[2]", "[+2]"),
            message.replace("[1]", "[bad]"),
            message.replace("[2]", "[01]"),
        ] {
            assert!(Issue::message(&invalid).is_none());
        }
        assert!(
            Issue::host(&ErrorDetail {
                code: ErrorCode::FeatureRejected as i32,
                message: message.into(),
                ..Default::default()
            })
            .is_none()
        );
    }
}
