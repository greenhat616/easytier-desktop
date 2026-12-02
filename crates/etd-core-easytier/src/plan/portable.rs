//! String-only portable configuration. No loader, file resolution or network IO.
use super::Platform;
use etd_contract::{
    HostMode, NetworkSpec,
    v1::{toml_patch::Ipv4Mode, *},
};
use etd_core_api::{CoreDescriptor, PortableProblem, PortableToml};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use url::Url;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_ITEMS: usize = 1024;

pub struct PortableCodec;
fn problem(field: Option<&'static str>, row: Option<usize>) -> PortableProblem {
    PortableProblem {
        field,
        row: row.filter(|r| (1..=4096).contains(r)).map(|r| r as u32),
    }
}
fn dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn cidr(value: &str, ipv6: Option<bool>) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    ipv6.is_none_or(|v6| v6 == addr.is_ipv6()) && prefix <= if addr.is_ipv6() { 128 } else { 32 }
}

fn safe_uri(value: &str, listener: bool) -> bool {
    if value.len() > 2048
        || value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || value.contains(['@', '%', '\\', '?', '#'])
    {
        return false;
    }
    // Validate the original path, not a URL-normalized path that may
    // silently remove dot segments containing unsupported characters.
    let Some((_, address)) = value.split_once("://") else {
        return false;
    };
    let authority = address.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return false;
    }
    if address.split_once('/').is_some_and(|(_, path)| {
        !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-'))
    }) {
        return false;
    }
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let safe_host = match host {
        url::Host::Domain(name) => dns_name(name),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => true,
    };
    matches!(
        uri.scheme(),
        "tcp" | "udp" | "quic" | "ws" | "wss" | "wg" | "kcp"
    ) && safe_host
        && uri.port_or_known_default().is_some_and(|port| port != 0)
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.query().is_none()
        && uri.fragment().is_none()
        && super::spec::Endpoint::parse("endpoint", value, listener).is_ok()
}

fn socket(value: &str) -> bool {
    value
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.port() != 0)
}

fn forward(rule: &PortForward) -> bool {
    matches!(
        rule.protocol(),
        TransportProtocol::Tcp | TransportProtocol::Udp
    ) && socket(&rule.bind)
        && socket(&rule.destination)
}

// Keep the same zero/default or 576..=65535 range as the kernel adapter.
fn valid_mtu(mtu: u32) -> bool {
    mtu == 0 || (576..=65535).contains(&mtu)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableDocument {
    hostname: Option<String>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    dhcp: Option<bool>,
    peer: Option<Vec<Peer>>,
    listeners: Option<Vec<String>>,
    proxy_network: Option<Vec<Proxy>>,
    port_forward: Option<Vec<Forward>>,
    flags: Option<Flags>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    uri: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proxy {
    cidr: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Forward {
    bind_addr: String,
    dst_addr: String,
    proto: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    mtu: Option<u32>,
    disable_relay_data: Option<bool>,
    prefer_peer_relay: Option<bool>,
}

fn list<T>(
    field: &'static str,
    values: &[T],
    ok: impl Fn(&T) -> bool,
) -> Result<(), PortableProblem> {
    if values.len() > MAX_ITEMS {
        return Err(problem(Some(field), None));
    }
    if let Some(i) = values.iter().position(|v| !ok(v)) {
        return Err(problem(Some(field), Some(i + 1)));
    }
    Ok(())
}
fn valid_patch(p: &TomlPatch) -> Result<(), PortableProblem> {
    for (field, valid) in [
        (
            "hostname",
            p.hostname
                .as_deref()
                .is_none_or(|s| s.is_empty() || dns_name(s)),
        ),
        (
            "ipv4",
            !matches!(&p.ipv4_mode,Some(Ipv4Mode::Ipv4Cidr(ip)) if !cidr(ip,Some(false))),
        ),
        ("dhcp", !matches!(p.ipv4_mode, Some(Ipv4Mode::Dhcp(false)))),
        (
            "ipv6",
            p.ipv6_cidr
                .as_deref()
                .is_none_or(|s| s.is_empty() || cidr(s, Some(true))),
        ),
        ("flags.mtu", p.mtu.is_none_or(valid_mtu)),
    ] {
        if !valid {
            return Err(problem(Some(field), None));
        }
    }
    if let Some(x) = &p.peers {
        list("peers", &x.values, |v| safe_uri(v, false))?;
    }
    if let Some(x) = &p.listeners {
        list("listeners", &x.values, |v| safe_uri(v, true))?;
    }
    if let Some(x) = &p.proxy_cidrs {
        list("proxy_cidrs", &x.values, |v| cidr(v, None))?;
    }
    if let Some(x) = &p.port_forwards {
        list("port_forwards", &x.rules, forward)?;
    }
    Ok(())
}
fn bounded(v: &toml::Value, depth: usize) -> bool {
    depth <= 16
        && match v {
            toml::Value::Array(a) => {
                a.len() <= MAX_ITEMS && a.iter().all(|v| bounded(v, depth + 1))
            }
            toml::Value::Table(t) => {
                t.len() <= MAX_ITEMS && t.values().all(|v| bounded(v, depth + 1))
            }
            _ => true,
        }
}
fn inet(value: String, v6: bool) -> String {
    if value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6() == v6) {
        format!("{value}/{}", if v6 { 128 } else { 32 })
    } else {
        value
    }
}
impl PortableToml for PortableCodec {
    fn parse(&self, source: &str) -> Result<TomlPatch, PortableProblem> {
        if source.len() > MAX_BYTES {
            return Err(problem(None, None));
        }
        let fail = |e: toml::de::Error| {
            problem(
                None,
                e.span().map(|s| {
                    source.as_bytes()[..s.start.min(source.len())]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count()
                        + 1
                }),
            )
        };
        let ast: toml::Table = toml::from_str(source).map_err(fail)?;
        if !bounded(&toml::Value::Table(ast), 1) {
            return Err(problem(None, None));
        }
        let doc: PortableDocument = toml::from_str(source).map_err(fail)?;
        if doc.ipv4.is_some() && doc.dhcp.is_some() || doc.dhcp == Some(false) {
            return Err(problem(Some("dhcp"), None));
        }
        let flags = doc.flags.unwrap_or(Flags {
            mtu: None,
            disable_relay_data: None,
            prefer_peer_relay: None,
        });
        let mut p = TomlPatch {
            hostname: doc.hostname,
            ipv4_mode: doc
                .ipv4
                .map(|s| Ipv4Mode::Ipv4Cidr(inet(s, false)))
                .or_else(|| doc.dhcp.map(Ipv4Mode::Dhcp)),
            ipv6_cidr: doc.ipv6.map(|s| inet(s, true)),
            peers: doc.peer.map(|v| StringList {
                values: v.into_iter().map(|x| x.uri).collect(),
            }),
            listeners: doc.listeners.map(|values| StringList { values }),
            proxy_cidrs: doc.proxy_network.map(|v| StringList {
                values: v.into_iter().map(|x| x.cidr).collect(),
            }),
            mtu: flags.mtu,
            disable_relay_data: flags.disable_relay_data,
            prefer_peer_relay: flags.prefer_peer_relay,
            ..Default::default()
        };
        if let Some(rows) = doc.port_forward {
            let mut rules = Vec::new();
            for (i, r) in rows.into_iter().enumerate() {
                let proto = match r.proto.as_str() {
                    "tcp" => TransportProtocol::Tcp,
                    "udp" => TransportProtocol::Udp,
                    _ => return Err(problem(Some("port_forwards"), Some(i + 1))),
                };
                rules.push(PortForward {
                    bind: r.bind_addr,
                    destination: r.dst_addr,
                    protocol: proto as i32,
                });
            }
            p.port_forwards = Some(TomlForwardList { rules });
        }
        valid_patch(&p)?;
        Ok(p)
    }
    fn validate(&self, p: &TomlPatch) -> Result<(), PortableProblem> {
        valid_patch(p)
    }
    fn render(&self, p: &TomlPatch) -> Result<String, PortableProblem> {
        valid_patch(p)?;
        let flags =
            (p.mtu.is_some() || p.disable_relay_data.is_some() || p.prefer_peer_relay.is_some())
                .then_some(Flags {
                    mtu: p.mtu,
                    disable_relay_data: p.disable_relay_data,
                    prefer_peer_relay: p.prefer_peer_relay,
                });
        let doc = PortableDocument {
            hostname: p.hostname.clone(),
            ipv4: match &p.ipv4_mode {
                Some(Ipv4Mode::Ipv4Cidr(s)) => Some(s.clone()),
                _ => None,
            },
            dhcp: matches!(p.ipv4_mode, Some(Ipv4Mode::Dhcp(true))).then_some(true),
            ipv6: p.ipv6_cidr.clone(),
            peer: p
                .peers
                .as_ref()
                .map(|v| v.values.iter().map(|s| Peer { uri: s.clone() }).collect()),
            listeners: p.listeners.as_ref().map(|v| v.values.clone()),
            proxy_network: p
                .proxy_cidrs
                .as_ref()
                .map(|v| v.values.iter().map(|s| Proxy { cidr: s.clone() }).collect()),
            port_forward: p.port_forwards.as_ref().map(|v| {
                v.rules
                    .iter()
                    .map(|r| Forward {
                        bind_addr: r.bind.clone(),
                        dst_addr: r.destination.clone(),
                        proto: if r.protocol() == TransportProtocol::Tcp {
                            "tcp".into()
                        } else {
                            "udp".into()
                        },
                    })
                    .collect()
            }),
            flags,
        };
        let text = toml::to_string(&doc).map_err(|_| problem(None, None))?;
        if text.len() > MAX_BYTES {
            return Err(problem(None, None));
        }
        Ok(text)
    }
    fn validate_target(
        &self,
        entry: &CoreEntry,
        s: &NetworkSpec,
        mode: HostMode,
    ) -> Result<(), PortableProblem> {
        let descriptor = CoreDescriptor {
            version: entry.version.clone(),
            proto_revision: entry.proto_revision.clone(),
        };
        let profile = crate::profiles::find(&descriptor).ok_or_else(|| problem(None, None))?;
        let privilege = if mode == HostMode::User {
            etd_sysfx::Privilege::User
        } else {
            etd_sysfx::Privilege::System
        };
        let settings = super::spec::Settings::from_spec_for_plan(s, s.vpn_portal.is_some())
            .map_err(|_| problem(None, None))?;
        let mut features =
            super::classify::configuration_for_privilege(s, Some(profile), privilege);
        features.extend(super::classify::classify(
            &settings,
            Platform::current(),
            privilege,
        ));
        super::classify::enforce(&features).map_err(|_| problem(None, None))?;
        if !settings.no_tun && settings.ipv4 == super::spec::Ipv4Mode::None
            || s.manual_routes.is_some() && mode != HostMode::Service
        {
            return Err(problem(None, None));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_presence_and_allowed_paths() {
        let p = PortableCodec
            .parse(
                r#"
hostname="desk"
ipv4="192.0.2.1"
ipv6="2001:db8::1"
listeners=[]
peer=[{uri="wss://example.test/team/sub-room_~.1"}]
proxy_network=[{cidr="198.51.100.0/24"}]
port_forward=[{bind_addr="127.0.0.1:9432",dst_addr="192.0.2.2:80",proto="tcp"}]
[flags]
mtu=0
disable_relay_data=false
prefer_peer_relay=true
"#,
            )
            .map_err(|e| (e.field, e.row))
            .unwrap();
        assert!(matches!(&p.ipv4_mode,Some(Ipv4Mode::Ipv4Cidr(ip)) if ip=="192.0.2.1/32"));
        assert_eq!(p.ipv6_cidr.as_deref(), Some("2001:db8::1/128"));
        assert_eq!(p.listeners, Some(StringList::default()));
        assert_eq!(p.disable_relay_data, Some(false));
        assert_eq!(
            p,
            PortableCodec
                .parse(
                    &PortableCodec
                        .render(&p)
                        .map_err(|e| (e.field, e.row))
                        .unwrap()
                )
                .map_err(|e| (e.field, e.row))
                .unwrap()
        );
        assert_eq!(
            PortableCodec
                .parse("")
                .map_err(|e| (e.field, e.row))
                .unwrap(),
            TomlPatch::default()
        );
        assert!(matches!(
            PortableCodec
                .parse("dhcp=true")
                .map_err(|e| (e.field, e.row))
                .unwrap()
                .ipv4_mode,
            Some(Ipv4Mode::Dhcp(true))
        ));
    }
    #[test]
    fn bounded_parse_fails_without_reflecting_untrusted_values() {
        for text in [
            "mtu=1280",
            "hostname=23",
            "hostname='a'\nhostname='b'",
            "network_secret='fixture'",
            "peer=[{uri='tcp://host:9',file='example'}]",
            "ipv4='192.0.2.1'\ndhcp=true",
            "dhcp=false",
            "port_forward=[{bind_addr='file',dst_addr='127.0.0.1:1',proto='tcp'}]",
        ] {
            assert!(PortableCodec.parse(text).is_err());
        }
        for uri in [
            "tcp://user@host:1",
            "tcp://host:1/path?x",
            "tcp://host:1/#x",
            "udp://[fe80::1%25zone]:1",
            "other://host:2",
            "tcp://host:2/%20",
            "tcp://host:2/&",
            "tcp://host:2/é",
        ] {
            let failure = PortableCodec
                .parse(&format!("peer=[{{uri='tcp://host:9'}},{{uri='{uri}'}}]"))
                .unwrap_err();
            assert_eq!((failure.field, failure.row), (Some("peers"), Some(2)));
        }
        assert!(PortableCodec.parse(&" ".repeat(MAX_BYTES + 1)).is_err());
        assert!(
            PortableCodec
                .parse(&format!(
                    "listeners=[{}]",
                    vec!["'tcp://host:9'"; 1025].join(",")
                ))
                .is_err()
        );
        assert!(
            PortableCodec
                .parse(&format!("x={}0{}", "[".repeat(17), "]".repeat(17)))
                .is_err()
        );
    }
}
