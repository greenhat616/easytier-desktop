use etd_contract::{
    NetworkSpec, capability,
    v1::{ChangeMode, PortForward, TransportProtocol},
};
use etd_core_api::RuntimeEdit;
use etd_sysfx::RuntimeTarget;
use std::{collections::BTreeMap, net::SocketAddr};

pub(super) struct Difference {
    pub mode: ChangeMode,
    pub paths: Vec<String>,
    pub action: Option<(RuntimeTarget, Option<std::sync::Arc<RuntimeEdit>>)>,
}

fn delta<'a, T: PartialEq, K: Ord>(
    old: &'a [T],
    new: &'a [T],
    key: impl Fn(&T) -> Option<K>,
) -> Option<(&'a T, bool)> {
    if old.len().abs_diff(new.len()) != 1 {
        return None;
    }
    let adding = new.len() > old.len();
    let (small, large) = if adding { (old, new) } else { (new, old) };
    let mut indexed = BTreeMap::new();
    for element in large {
        if indexed.insert(key(element)?, element).is_some() {
            return None;
        }
    }
    for element in small {
        if indexed.remove(&key(element)?) != Some(element) {
            return None;
        }
    }
    Some((*indexed.first_key_value()?.1, adding))
}

fn bind(rule: &PortForward) -> Option<SocketAddr> {
    let bind: SocketAddr = rule.bind.parse().ok()?;
    (rule.protocol == TransportProtocol::Tcp as i32
        && rule
            .destination
            .parse::<SocketAddr>()
            .is_ok_and(|dst| dst.port() != 0)
        && etd_sysfx::sqlite::forward_claims::supports_runtime_bind(bind))
    .then_some(bind)
}

pub(super) fn compare(
    old: &NetworkSpec,
    new: &NetworkSpec,
    running: bool,
    supports: impl Fn(&str) -> bool,
) -> Difference {
    let mut paths = Vec::new();
    macro_rules! compare_fields { ($($field:ident),+) => {$(
        if old.$field != new.$field {paths.push(stringify!($field).to_owned());}
    )+}; }
    compare_fields!(
        display_name,
        network_name,
        network_secret,
        hostname,
        ipv4,
        peers,
        listeners,
        no_listener,
        proxy_cidrs,
        exit_nodes,
        enable_exit_node,
        mtu,
        no_tun,
        socks5_port,
        port_forwards,
        magic_dns,
        public_ipv6_provider,
        flags,
        secure_mode,
        dhcp_ipv4_cidr,
        ipv6_cidr,
        mapped_listeners,
        stun_servers,
        stun_servers_v6,
        tcp_stun_servers,
        relay_network_whitelist,
        proxy_networks,
        manual_routes,
        tcp_whitelist,
        udp_whitelist,
        managed_credentials,
        dns,
        console_log_level
    );
    if old.acl != new.acl {
        paths.push("acl".into());
    }
    if old.vpn_portal != new.vpn_portal {
        let devices_only = old
            .vpn_portal
            .as_ref()
            .zip(new.vpn_portal.as_ref())
            .is_some_and(|(a, b)| {
                let mut retained = a.clone();
                retained.devices.clone_from(&b.devices);
                a.enabled && retained == *b
            });
        paths.push(
            if devices_only {
                "vpn_portal.devices"
            } else {
                "vpn_portal"
            }
            .into(),
        );
    }
    // Any future field missing from the path list must still reject strict
    // online submission. Normalize only fields we explicitly understand.
    let mut remainder = old.clone();
    remainder.display_name.clone_from(&new.display_name);
    remainder.hostname.clone_from(&new.hostname);
    remainder.port_forwards.clone_from(&new.port_forwards);
    remainder.acl.clone_from(&new.acl);
    remainder.vpn_portal.clone_from(&new.vpn_portal);
    remainder.console_log_level = new.console_log_level;
    let conservative = &remainder != new;
    if conservative
        && paths.iter().all(|p| {
            matches!(
                p.as_str(),
                "display_name"
                    | "hostname"
                    | "acl"
                    | "port_forwards"
                    | "vpn_portal.devices"
                    | "console_log_level"
            )
        })
    {
        paths.push("spec".into());
    }
    let kernel: Vec<_> = paths
        .iter()
        .map(String::as_str)
        .filter(|p| *p != "display_name")
        .collect();
    let action = if conservative {
        None
    } else {
        match kernel.as_slice() {
            [] if paths.is_empty() => Some((RuntimeTarget::NoChange, None)),
            [] => Some((RuntimeTarget::DisplayName, None)),
            ["hostname"] if !new.hostname.is_empty() && supports(capability::RUNTIME_HOSTNAME) => {
                Some((
                    RuntimeTarget::Hostname,
                    Some(RuntimeEdit::Hostname(new.hostname.clone())),
                ))
            }
            ["port_forwards"] if supports(capability::RUNTIME_PORT_FORWARDS) => {
                delta(&old.port_forwards, &new.port_forwards, |rule| {
                    Some((
                        rule.protocol,
                        etd_sysfx::sqlite::forward_claims::canonical_bind(
                            rule.bind.parse::<SocketAddr>().ok()?,
                        ),
                    ))
                })
                .and_then(|(rule, present)| {
                    Some((
                        RuntimeTarget::PortForward {
                            bind: bind(rule)?,
                            present,
                        },
                        Some(RuntimeEdit::PortForward {
                            rule: rule.clone(),
                            present,
                        }),
                    ))
                })
            }
            ["acl"] if supports(capability::RUNTIME_ACL) => old
                .acl
                .as_ref()
                .zip(new.acl.as_ref())
                .filter(|(a, b)| a.declares == b.declares)
                .map(|(_, b)| (RuntimeTarget::Acl, Some(RuntimeEdit::Acl(b.clone())))),
            ["vpn_portal.devices"] if supports(capability::RUNTIME_PORTAL_DEVICES) => old
                .vpn_portal
                .as_ref()
                .zip(new.vpn_portal.as_ref())
                .and_then(|(a, b)| {
                    delta(&a.devices, &b.devices, |d| {
                        (!d.name.is_empty()).then(|| d.name.clone())
                    })
                })
                .map(|(device, present)| {
                    (
                        RuntimeTarget::PortalDevice {
                            name: device.name.clone(),
                            present,
                        },
                        Some(RuntimeEdit::PortalDevice {
                            device: device.clone(),
                            present,
                        }),
                    )
                }),
            _ => None,
        }
    };
    let mode = if paths.is_empty() {
        ChangeMode::NoChange
    } else if !running {
        ChangeMode::Stopped
    } else if !conservative && kernel == ["console_log_level"] {
        ChangeMode::DeferredNextEpoch
    } else if action.is_some() {
        ChangeMode::Live
    } else {
        ChangeMode::Restart
    };
    Difference {
        mode,
        paths,
        action: action.map(|(target, edit)| (target, edit.map(std::sync::Arc::new))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etd_contract::v1::{DnsSpec, KernelLogLevel, PortalDevice, PortalSpec};
    fn spec() -> NetworkSpec {
        NetworkSpec {
            network_name: "net".into(),
            ..Default::default()
        }
    }
    fn rule(port: u16) -> PortForward {
        PortForward {
            bind: format!("127.0.0.1:{port}"),
            destination: "10.0.0.2:80".into(),
            protocol: TransportProtocol::Tcp as i32,
        }
    }
    #[test]
    fn mapped_tcp_adds_removals_and_ambiguous_aliases_require_restart() {
        let native = rule(9842);
        let mapped = PortForward {
            bind: "[::ffff:127.0.0.1]:9842".into(),
            ..native.clone()
        };
        let empty = spec();
        let alias = NetworkSpec {
            port_forwards: vec![mapped.clone()],
            ..spec()
        };
        let duplicates = NetworkSpec {
            port_forwards: vec![mapped, native],
            ..spec()
        };
        for (old, new) in [
            (&empty, &alias),
            (&alias, &empty),
            (&alias, &duplicates),
            (&duplicates, &alias),
        ] {
            assert_eq!(compare(old, new, true, |_| true).mode, ChangeMode::Restart);
        }
    }

    fn device(name: &str) -> PortalDevice {
        PortalDevice {
            name: name.into(),
            virtual_ipv4_cidr: "10.0.0.2/32".into(),
            groups: vec![],
        }
    }
    #[test]
    fn deferral_is_only_for_the_saved_console_setting() {
        let old = spec();
        let mut new = old.clone();
        assert_eq!(
            compare(&old, &new, true, |_| true).mode,
            ChangeMode::NoChange
        );
        new.console_log_level = Some(KernelLogLevel::Info as i32);
        assert_eq!(
            compare(&old, &new, true, |_| true).mode,
            ChangeMode::DeferredNextEpoch
        );
        assert_eq!(
            compare(&old, &new, false, |_| true).mode,
            ChangeMode::Stopped
        );
        new.dns = Some(DnsSpec::default());
        assert_eq!(
            compare(&old, &new, true, |_| true).mode,
            ChangeMode::Restart
        );
        new.console_log_level = None;
        assert_eq!(
            compare(&old, &new, true, |_| true).mode,
            ChangeMode::Restart
        );
    }
    #[test]
    fn live_lists_require_one_add_or_remove_and_all_retained_items_unchanged() {
        let (a, b, c) = (rule(4000), rule(4001), rule(4002));
        let old = NetworkSpec {
            port_forwards: vec![a.clone(), b.clone()],
            ..spec()
        };
        let changed = PortForward {
            destination: "10.0.0.8:81".into(),
            ..a.clone()
        };
        for (rules, live) in [
            (vec![b.clone()], true),
            (vec![c.clone(), b.clone(), a.clone()], true),
            (vec![changed.clone(), b.clone(), c.clone()], false),
            (vec![a.clone(), a.clone(), b.clone()], false),
            (vec![a.clone(), c.clone()], false),
            (vec![b.clone(), a.clone()], false),
            (vec![changed], false),
        ] {
            let new = NetworkSpec {
                port_forwards: rules,
                ..old.clone()
            };
            assert_eq!(
                compare(&old, &new, true, |_| true).mode == ChangeMode::Live,
                live
            );
        }
        let old = NetworkSpec {
            vpn_portal: Some(PortalSpec {
                enabled: true,
                devices: vec![device("phone")],
                ..Default::default()
            }),
            ..spec()
        };
        let mut new = old.clone();
        let portal = new.vpn_portal.as_mut().unwrap();
        portal.devices.push(device("tablet"));
        assert_eq!(compare(&old, &new, true, |_| true).mode, ChangeMode::Live);
        assert_eq!(
            compare(&old, &new, true, |_| false).mode,
            ChangeMode::Restart
        );
        new.vpn_portal.as_mut().unwrap().devices[0]
            .groups
            .push("changed".into());
        assert_eq!(
            compare(&old, &new, true, |_| true).mode,
            ChangeMode::Restart
        );
    }
}
