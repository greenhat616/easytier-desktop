//! The `apply` configuration file: a JSON object whose keys are the field
//! names of the contract's `NetworkSpec`.
//!
//! Unknown keys are refused so that a typo cannot silently drop a setting.
//! Error messages name keys only and never quote a value, so that the network
//! secret cannot leak through them.
use etd_contract::{
    NetworkSpec, capability,
    v1::{
        CredentialJoin, ManagedCredential, ManagedCredentials, NetworkFlags, OwnKeys, PortForward,
        ProxyNetwork, ProxyNetworks, SecureMode, StringList, TransportProtocol, network_spec::Ipv4,
        secure_mode::KeySource,
    },
};
use serde_json::{Map, Value};

type Parsed<T> = Result<T, String>;

/// A JSON object whose keys are consumed one by one.
struct Object {
    path: &'static str,
    entries: Map<String, Value>,
}

impl Object {
    fn new(path: &'static str, value: Value) -> Parsed<Self> {
        match value {
            Value::Object(entries) => Ok(Self { path, entries }),
            _ => Err(format!("{path} must be a JSON object")),
        }
    }

    fn take<T>(
        &mut self,
        key: &str,
        expected: &str,
        read: impl FnOnce(Value) -> Option<T>,
    ) -> Parsed<Option<T>> {
        match self.entries.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => read(value)
                .map(Some)
                .ok_or_else(|| format!("{}.{key} must be {expected}", self.path)),
        }
    }

    fn flag(&mut self, key: &str) -> Parsed<Option<bool>> {
        self.take(key, "true or false", |value| value.as_bool())
    }

    fn text(&mut self, key: &str) -> Parsed<Option<String>> {
        self.take(key, "a string", |value| match value {
            Value::String(text) => Some(text),
            _ => None,
        })
    }

    fn number(&mut self, key: &str, max: u32) -> Parsed<u32> {
        let expected = format!("an integer from 0 to {max}");
        let value = self.take(key, &expected, |value| {
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n <= max)
        })?;
        Ok(value.unwrap_or_default())
    }

    fn texts(&mut self, key: &str) -> Parsed<Vec<String>> {
        Ok(self
            .string_list(key)?
            .map(|list| list.values)
            .unwrap_or_default())
    }

    fn string_list(&mut self, key: &str) -> Parsed<Option<StringList>> {
        self.take(key, "an array of strings", |value| match value {
            Value::Array(items) => items
                .into_iter()
                .map(|item| match item {
                    Value::String(text) => Some(text),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .map(|values| StringList { values }),
            _ => None,
        })
    }

    fn list<T>(&mut self, key: &str, parse: impl Fn(Value) -> Parsed<T>) -> Parsed<Option<Vec<T>>> {
        self.take(key, "an array", |value| match value {
            Value::Array(items) => Some(items),
            _ => None,
        })?
        .map(|items| items.into_iter().map(parse).collect())
        .transpose()
    }

    fn rate(&mut self, key: &str) -> Parsed<Option<u64>> {
        self.take(
            key,
            "a decimal string or an exact nonnegative JSON integer",
            |value| {
                match value {
                    Value::String(text)
                        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        text.parse().ok()
                    }
                    Value::Number(number) => number.as_u64().filter(|n| *n < (1u64 << 53)),
                    _ => None,
                }
                .filter(|n| *n != u64::MAX)
            },
        )
    }

    fn claims(&self, marker: &mut Vec<String>, rows: &[(&str, &[&str])]) {
        for (name, keys) in rows {
            if keys.iter().any(|key| self.entries.contains_key(*key)) {
                marker.push((*name).to_owned());
            }
        }
    }

    fn finish(self) -> Parsed<()> {
        match self.entries.keys().next() {
            None => Ok(()),
            Some(key) => Err(format!("{} has an unknown key {key:?}", self.path)),
        }
    }
}

pub struct ParsedSpec {
    pub spec: NetworkSpec,
    pub understood: Vec<String>,
}

/// Only explicitly present fields claim a configuration row, including null
/// or empty values intended to clear it. Grouped rows replace all their fields.
pub fn parse_with_capabilities(text: &str) -> Parsed<ParsedSpec> {
    // A serde_json syntax error reports a position, not the content.
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut object = Object::new("spec", value)?;
    let mut understood = Vec::new();
    object.claims(
        &mut understood,
        &[
            (capability::CONFIG_SECURE_MODE, &["secure_mode"]),
            (capability::CONFIG_CREDENTIAL, &["secure_mode"]),
            (capability::CONFIG_DHCP_IPV4_CIDR, &["dhcp_ipv4_cidr"]),
            (capability::CONFIG_IPV6_CIDR, &["ipv6_cidr"]),
            (capability::CONFIG_MAPPED_LISTENERS, &["mapped_listeners"]),
            (
                capability::CONFIG_STUN_SERVERS,
                &["stun_servers", "stun_servers_v6", "tcp_stun_servers"],
            ),
            (
                capability::CONFIG_RELAY_NETWORK_WHITELIST,
                &["relay_network_whitelist"],
            ),
            (
                capability::CONFIG_PROXY_NETWORK_MAPPING,
                &["proxy_networks"],
            ),
            (capability::CONFIG_MANUAL_ROUTES, &["manual_routes"]),
            (
                capability::CONFIG_PORT_WHITELIST,
                &["tcp_whitelist", "udp_whitelist"],
            ),
            (
                capability::CONFIG_MANAGED_CREDENTIALS,
                &["managed_credentials"],
            ),
        ],
    );
    if object.entries.contains_key("network_secret_set") {
        return Err("spec.network_secret_set is output only; remove it".to_owned());
    }
    let ipv4_cidr = object.text("ipv4_cidr")?;
    let dhcp = object.flag("dhcp")?;
    let ipv4 = match (ipv4_cidr, dhcp) {
        (Some(_), Some(_)) => return Err("give spec.ipv4_cidr or spec.dhcp, not both".to_owned()),
        (Some(cidr), None) => Some(Ipv4::Ipv4Cidr(cidr)),
        (None, Some(dhcp)) => Some(Ipv4::Dhcp(dhcp)),
        (None, None) => None,
    };
    let port_forwards = object
        .take("port_forwards", "an array", |value| match value {
            Value::Array(items) => Some(items),
            _ => None,
        })?
        .unwrap_or_default()
        .into_iter()
        .map(port_forward)
        .collect::<Parsed<Vec<_>>>()?;
    let flags = object.take("flags", "a JSON object", Some)?;
    let spec = NetworkSpec {
        display_name: object.text("display_name")?.unwrap_or_default(),
        network_name: object.text("network_name")?.unwrap_or_default(),
        // Absent keeps the stored secret, "" clears it.
        network_secret: object.text("network_secret")?,
        network_secret_set: false,
        hostname: object.text("hostname")?.unwrap_or_default(),
        ipv4,
        peers: object.texts("peers")?,
        listeners: object.texts("listeners")?,
        no_listener: object.flag("no_listener")?.unwrap_or_default(),
        proxy_cidrs: object.texts("proxy_cidrs")?,
        exit_nodes: object.texts("exit_nodes")?,
        enable_exit_node: object.flag("enable_exit_node")?.unwrap_or_default(),
        mtu: object.number("mtu", u32::MAX)?,
        no_tun: object.flag("no_tun")?.unwrap_or_default(),
        socks5_port: object.number("socks5_port", u16::MAX.into())?,
        port_forwards,
        magic_dns: object.flag("magic_dns")?.unwrap_or_default(),
        public_ipv6_provider: object.flag("public_ipv6_provider")?.unwrap_or_default(),
        flags: flags
            .map(|value| network_flags(value, &mut understood))
            .transpose()?,
        secure_mode: object
            .take("secure_mode", "a JSON object", Some)?
            .map(secure_mode)
            .transpose()?,
        dhcp_ipv4_cidr: object.text("dhcp_ipv4_cidr")?,
        ipv6_cidr: object.text("ipv6_cidr")?,
        mapped_listeners: object.texts("mapped_listeners")?,
        stun_servers: object.string_list("stun_servers")?,
        stun_servers_v6: object.string_list("stun_servers_v6")?,
        tcp_stun_servers: object.string_list("tcp_stun_servers")?,
        relay_network_whitelist: object.string_list("relay_network_whitelist")?,
        proxy_networks: object
            .list("proxy_networks", proxy_network)?
            .map(|values| ProxyNetworks { values }),
        manual_routes: object.string_list("manual_routes")?,
        tcp_whitelist: object.texts("tcp_whitelist")?,
        udp_whitelist: object.texts("udp_whitelist")?,
        acl: None,
        vpn_portal: None,
        dns: None,
        console_log_level: None,
        managed_credentials: object
            .list("managed_credentials", managed_credential)?
            .map(|values| ManagedCredentials { values }),
    };
    object.finish()?;
    Ok(ParsedSpec { spec, understood })
}

#[cfg(test)]
fn parse(text: &str) -> Parsed<NetworkSpec> {
    parse_with_capabilities(text).map(|parsed| parsed.spec)
}

fn secure_mode(value: Value) -> Parsed<SecureMode> {
    let mut object = Object::new("spec.secure_mode", value)?;
    let own = object.take("own_keys", "a JSON object", Some)?;
    let credential = object.take("credential", "a JSON object", Some)?;
    object.finish()?;
    let key_source = match (own, credential) {
        (Some(value), None) => {
            let mut keys = Object::new("spec.secure_mode.own_keys", value)?;
            let own = OwnKeys {
                private_key: keys.text("private_key")?,
                public_key: keys.text("public_key")?,
                private_key_set: false,
                public_key_set: false,
            };
            keys.finish()?;
            KeySource::OwnKeys(own)
        }
        (None, Some(value)) => {
            let mut credential = Object::new("spec.secure_mode.credential", value)?;
            let join = CredentialJoin {
                secret: credential.text("secret")?,
                secret_set: false,
            };
            credential.finish()?;
            KeySource::Credential(join)
        }
        _ => return Err("spec.secure_mode must select own_keys or credential".into()),
    };
    Ok(SecureMode {
        key_source: Some(key_source),
    })
}

fn proxy_network(value: Value) -> Parsed<ProxyNetwork> {
    let mut object = Object::new("spec.proxy_networks[]", value)?;
    let proxy = ProxyNetwork {
        cidr: object.text("cidr")?.unwrap_or_default(),
        mapped_cidr: object.text("mapped_cidr")?,
    };
    object.finish()?;
    Ok(proxy)
}

fn managed_credential(value: Value) -> Parsed<ManagedCredential> {
    let mut object = Object::new("spec.managed_credentials[]", value)?;
    let credential = ManagedCredential {
        credential_id: object.text("credential_id")?.unwrap_or_default(),
        credential_secret: object.text("credential_secret")?,
        groups: object.texts("groups")?,
        allow_relay: object.flag("allow_relay")?.unwrap_or_default(),
        allowed_proxy_cidrs: object.texts("allowed_proxy_cidrs")?,
        expiry_unix: object
            .take("expiry_unix", "an exact JSON integer", |value| {
                value.as_i64().filter(|n| n.unsigned_abs() < (1u64 << 53))
            })?
            .unwrap_or_default(),
        reusable: object.flag("reusable")?,
        secret_set: false,
    };
    object.finish()?;
    Ok(credential)
}

fn port_forward(value: Value) -> Parsed<PortForward> {
    let mut object = Object::new("spec.port_forwards[]", value)?;
    let protocol = match object.text("protocol")?.as_deref() {
        Some("tcp") => TransportProtocol::Tcp,
        Some("udp") => TransportProtocol::Udp,
        _ => return Err("spec.port_forwards[].protocol must be \"tcp\" or \"udp\"".to_owned()),
    };
    let forward = PortForward {
        protocol: protocol as i32,
        bind: object.text("bind")?.unwrap_or_default(),
        destination: object.text("destination")?.unwrap_or_default(),
    };
    object.finish()?;
    Ok(forward)
}

fn network_flags(value: Value, marker: &mut Vec<String>) -> Parsed<NetworkFlags> {
    let mut object = Object::new("spec.flags", value)?;
    object.claims(
        marker,
        &[
            (capability::CONFIG_DEFAULT_PROTOCOL, &["default_protocol"]),
            (
                capability::CONFIG_P2P_POLICY,
                &["p2p_only", "lazy_p2p", "need_p2p"],
            ),
            (
                capability::CONFIG_HOLE_PUNCHING_CONTROLS,
                &["disable_tcp_hole_punching", "disable_sym_hole_punching"],
            ),
            (capability::CONFIG_DISABLE_UPNP, &["disable_upnp"]),
            (
                capability::CONFIG_DISABLE_RELAY_DATA,
                &["disable_relay_data"],
            ),
            (capability::CONFIG_PREFER_PEER_RELAY, &["prefer_peer_relay"]),
            (
                capability::CONFIG_FOREIGN_RELAY_CONTROLS,
                &[
                    "disable_relay_kcp",
                    "disable_relay_quic",
                    "enable_relay_foreign_network_kcp",
                    "enable_relay_foreign_network_quic",
                    "foreign_relay_bps_limit",
                ],
            ),
            (
                capability::CONFIG_INSTANCE_RECV_BPS_LIMIT,
                &["instance_recv_bps_limit"],
            ),
            (
                capability::CONFIG_MULTI_THREAD_COUNT,
                &["multi_thread_count"],
            ),
            (
                capability::CONFIG_ENCRYPTION_ALGORITHM,
                &["encryption_algorithm"],
            ),
            (capability::CONFIG_DISABLE_KCP_INPUT, &["disable_kcp_input"]),
            (
                capability::CONFIG_DISABLE_QUIC_INPUT,
                &["disable_quic_input"],
            ),
            (
                capability::CONFIG_UDP_FEC,
                &[
                    "enable_udp_fec",
                    "enable_udp_fec_kcp",
                    "enable_udp_fec_quic",
                ],
            ),
        ],
    );
    let mut off = |key: &str| object.flag(key).map(Option::unwrap_or_default);
    let flags = NetworkFlags {
        latency_first: off("latency_first")?,
        disable_encryption: off("disable_encryption")?,
        enable_kcp_proxy: off("enable_kcp_proxy")?,
        enable_quic_proxy: off("enable_quic_proxy")?,
        disable_p2p: off("disable_p2p")?,
        disable_udp_hole_punching: off("disable_udp_hole_punching")?,
        relay_all_peer_rpc: off("relay_all_peer_rpc")?,
        private_mode: off("private_mode")?,
        disable_ipv6: off("disable_ipv6")?,
        use_smoltcp: off("use_smoltcp")?,
        p2p_only: off("p2p_only")?,
        lazy_p2p: off("lazy_p2p")?,
        need_p2p: off("need_p2p")?,
        disable_tcp_hole_punching: off("disable_tcp_hole_punching")?,
        disable_sym_hole_punching: off("disable_sym_hole_punching")?,
        disable_upnp: off("disable_upnp")?,
        disable_relay_data: off("disable_relay_data")?,
        prefer_peer_relay: off("prefer_peer_relay")?,
        disable_relay_kcp: off("disable_relay_kcp")?,
        disable_relay_quic: off("disable_relay_quic")?,
        enable_relay_foreign_network_kcp: off("enable_relay_foreign_network_kcp")?,
        enable_relay_foreign_network_quic: off("enable_relay_foreign_network_quic")?,
        disable_kcp_input: off("disable_kcp_input")?,
        disable_quic_input: off("disable_quic_input")?,
        enable_udp_fec: off("enable_udp_fec")?,
        enable_udp_fec_kcp: off("enable_udp_fec_kcp")?,
        enable_udp_fec_quic: off("enable_udp_fec_quic")?,
        // Absent preserves the upstream default.
        multi_thread: object.flag("multi_thread")?,
        bind_device: object.flag("bind_device")?,
        compression: object.text("compression")?.unwrap_or_default(),
        default_protocol: object.text("default_protocol")?,
        foreign_relay_bps_limit: object.rate("foreign_relay_bps_limit")?,
        instance_recv_bps_limit: object.rate("instance_recv_bps_limit")?,
        multi_thread_count: object.take(
            "multi_thread_count",
            "a nonnegative 32-bit integer",
            |value| value.as_u64().and_then(|n| u32::try_from(n).ok()),
        )?,
        encryption_algorithm: object.text("encryption_algorithm")?,
    };
    object.finish()?;
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_is_read() {
        let spec = parse(
            r#"{"display_name":"d","network_name":"n","network_secret":"","hostname":"h",
                "ipv4_cidr":"10.0.0.1/24","peers":["tcp://p:1"],"listeners":["udp://0.0.0.0:2"],
                "no_listener":true,"proxy_cidrs":["10.1.0.0/16"],"exit_nodes":["10.0.0.2"],
                "enable_exit_node":true,"mtu":1380,"no_tun":true,"socks5_port":1080,
                "port_forwards":[{"protocol":"udp","bind":"a:1","destination":"b:2"}],
                "magic_dns":true,"public_ipv6_provider":true,
                "flags":{"latency_first":true,"disable_encryption":true,"enable_kcp_proxy":true,
                  "enable_quic_proxy":true,"disable_p2p":true,"disable_udp_hole_punching":true,
                  "relay_all_peer_rpc":true,"multi_thread":false,"private_mode":true,
                  "disable_ipv6":true,"use_smoltcp":true,"bind_device":false,
                  "compression":"zstd"}}"#,
        )
        .unwrap();
        let flags = NetworkFlags {
            latency_first: true,
            disable_encryption: true,
            enable_kcp_proxy: true,
            enable_quic_proxy: true,
            disable_p2p: true,
            disable_udp_hole_punching: true,
            relay_all_peer_rpc: true,
            multi_thread: Some(false),
            private_mode: true,
            disable_ipv6: true,
            use_smoltcp: true,
            bind_device: Some(false),
            compression: "zstd".into(),
            ..Default::default()
        };
        let expected = NetworkSpec {
            display_name: "d".into(),
            network_name: "n".into(),
            network_secret: Some(String::new()),
            network_secret_set: false,
            hostname: "h".into(),
            ipv4: Some(Ipv4::Ipv4Cidr("10.0.0.1/24".into())),
            peers: vec!["tcp://p:1".into()],
            listeners: vec!["udp://0.0.0.0:2".into()],
            no_listener: true,
            proxy_cidrs: vec!["10.1.0.0/16".into()],
            exit_nodes: vec!["10.0.0.2".into()],
            enable_exit_node: true,
            mtu: 1380,
            no_tun: true,
            socks5_port: 1080,
            port_forwards: vec![PortForward {
                protocol: TransportProtocol::Udp as i32,
                bind: "a:1".into(),
                destination: "b:2".into(),
            }],
            magic_dns: true,
            public_ipv6_provider: true,
            flags: Some(flags),
            ..Default::default()
        };
        assert_eq!(spec, expected);
    }

    #[test]
    fn an_absent_secret_stays_absent() {
        assert_eq!(parse("{}").unwrap().network_secret, None);
    }

    #[test]
    fn marker_only_claims_explicit_rows_and_keeps_presence() {
        assert!(
            parse_with_capabilities(r#"{"flags":{"latency_first":true}}"#)
                .unwrap()
                .understood
                .is_empty()
        );
        let parsed = parse_with_capabilities(
            r#"{
            "secure_mode":null, "manual_routes":[], "managed_credentials":[],
            "stun_servers_v6":[], "flags":{"p2p_only":false,
            "instance_recv_bps_limit":"9007199254740993"}}"#,
        )
        .unwrap();
        let mut marker = parsed.understood;
        marker.sort();
        let mut expected = vec![
            capability::CONFIG_SECURE_MODE,
            capability::CONFIG_CREDENTIAL,
            capability::CONFIG_MANUAL_ROUTES,
            capability::CONFIG_MANAGED_CREDENTIALS,
            capability::CONFIG_STUN_SERVERS,
            capability::CONFIG_P2P_POLICY,
            capability::CONFIG_INSTANCE_RECV_BPS_LIMIT,
        ];
        expected.sort();
        assert_eq!(marker, expected);
        assert!(parsed.spec.secure_mode.is_none());
        assert_eq!(parsed.spec.manual_routes, Some(StringList::default()));
        assert_eq!(
            parsed.spec.managed_credentials,
            Some(ManagedCredentials::default())
        );
        assert_eq!(parsed.spec.stun_servers_v6, Some(StringList::default()));
        assert_eq!(
            parsed.spec.flags.unwrap().instance_recv_bps_limit,
            Some(9_007_199_254_740_993)
        );
    }

    #[test]
    fn rejects_imprecise_rates_and_output_only_markers() {
        for text in [
            r#"{"flags":{"foreign_relay_bps_limit":9007199254740993}}"#,
            r#"{"flags":{"instance_recv_bps_limit":"18446744073709551615"}}"#,
            r#"{"secure_mode":{"own_keys":{"private_key_set":true}}}"#,
            r#"{"secure_mode":{"credential":{"secret_set":true}}}"#,
            r#"{"managed_credentials":[{"secret_set":true}]}"#,
        ] {
            assert!(parse(text).is_err());
        }
    }

    #[test]
    fn mistakes_are_refused_without_quoting_values() {
        for text in [
            r#"{"network_secret":["hunter2"]}"#,
            r#"{"network_secret":"hunter2","netwrok_name":"x"}"#,
            r#"{"network_secret":"hunter2","flags":{"latency_frist":true}}"#,
            r#"{"network_secret":"hunter2","dhcp":true,"ipv4_cidr":"x"}"#,
            r#"{"network_secret":"hunter2","socks5_port":70000}"#,
            r#"{"network_secret":"hunter2","port_forwards":[{"protocol":"hunter2"}]}"#,
            r#"{"network_secret":"hunter2","network_secret_set":true}"#,
            r#"{"network_secret":"hunter2" "#,
            r#"["hunter2"]"#,
            r#""hunter2""#,
        ] {
            let error = parse(text).unwrap_err();
            assert!(!error.contains("hunter2"), "{error}");
        }
    }
}
