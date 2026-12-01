//! Bounded, untrusted community server-list projection. No room information
//! leaves the application, and selecting a row never connects to its node.
use serde::{Deserialize, de::IgnoredAny};
use std::{collections::BTreeSet, time::Duration};
use url::Host;

/// Fixed public list endpoint. The schema is documented in the upstream
/// easytier-uptime README and api/models.rs at the pinned EasyTier revision.
const SOURCE: &str = "https://uptime.easytier.cn/api/nodes?page=1&per_page=50";
const MAX_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 50;
const MAX_URI_BYTES: usize = 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNode {
    pub name: String,
    pub uri: String,
    pub region: Option<String>,
    /// Measurement reported by the directory, not a client-side probe.
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicNodesError {
    Unavailable,
    Timeout,
    TooLarge,
    InvalidResponse,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PublicNodesState {
    #[default]
    Idle,
    Loading,
    Ready(Vec<PublicNode>),
    Failed(PublicNodesError),
}

#[derive(Deserialize)]
struct Envelope {
    success: bool,
    data: Option<Page>,
}

#[derive(Deserialize)]
struct Page {
    items: Vec<WireRow>,
    total: u64,
    page: u32,
    per_page: u32,
    total_pages: u32,
}

// A malformed row does not hide the usable entries. Unknown directory
// metadata (including contact and room details) is never projected.
#[derive(Deserialize)]
#[serde(untagged)]
enum WireRow {
    Node(WireNode),
    Invalid(IgnoredAny),
}

#[derive(Deserialize)]
struct WireNode {
    name: String,
    host: String,
    port: u16,
    protocol: String,
    address: String,
    is_active: bool,
    is_approved: bool,
    current_health_status: Option<String>,
    region: Option<String>,
    last_response_time: Option<i32>,
}

fn plain(value: &str, max_chars: usize) -> Option<String> {
    if value.len() > max_chars * 4
        || value.chars().count() > max_chars
        || value.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '<' | '>' | '\u{061c}' | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
    {
        return None;
    }
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn canonical_host(host: &str) -> Option<String> {
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '\\' | '?' | '#' | '%')
        })
    {
        return None;
    }
    match Host::parse(host).ok()? {
        Host::Ipv4(ip) if host == ip.to_string() => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(format!("[{ip}]")),
        Host::Domain(domain)
            if domain.len() <= 253
                && domain
                    .strip_suffix('.')
                    .unwrap_or(&domain)
                    .split('.')
                    .all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }) =>
        {
            Some(domain)
        }
        _ => None,
    }
}

fn project(node: WireNode) -> Option<PublicNode> {
    if !node.is_active
        || !node.is_approved
        || node.current_health_status.as_deref() != Some("healthy")
        || !matches!(node.protocol.as_str(), "tcp" | "udp" | "quic" | "ws" | "wss")
        || node.port == 0
        || node.address.len() > MAX_URI_BYTES
        // The upstream schema constructs address from these three fields.
        // Never trust or follow a second, contradictory address.
        || node.address != format!("{}://{}:{}", node.protocol, node.host, node.port)
    {
        return None;
    }
    let host = canonical_host(&node.host)?;
    let uri = format!("{}://{host}:{}", node.protocol, node.port);
    Some(PublicNode {
        name: plain(&node.name, 100)?,
        uri,
        region: node.region.as_deref().and_then(|value| plain(value, 80)),
        // easytier-uptime reports microseconds; its dashboard divides by 1000.
        latency_ms: node
            .last_response_time
            .filter(|value| (0..=60_000_000).contains(value))
            .map(|value| (value as u32 + 500) / 1000),
    })
}

fn parse_public_nodes(body: &[u8]) -> Result<Vec<PublicNode>, PublicNodesError> {
    if body.len() > MAX_BYTES {
        return Err(PublicNodesError::TooLarge);
    }
    let envelope: Envelope =
        serde_json::from_slice(body).map_err(|_| PublicNodesError::InvalidResponse)?;
    let page = envelope
        .data
        .filter(|_| envelope.success)
        .ok_or(PublicNodesError::InvalidResponse)?;
    if page.page != 1
        || page.per_page == 0
        || page.per_page as usize > MAX_ENTRIES
        || page.items.len() > page.per_page as usize
        || page.items.len() as u64 > page.total
        || u64::from(page.total_pages) != page.total.div_ceil(u64::from(page.per_page))
    {
        return Err(PublicNodesError::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    Ok(page
        .items
        .into_iter()
        .filter_map(|row| match row {
            WireRow::Node(node) => project(node),
            WireRow::Invalid(_) => None,
        })
        .filter(|node| seen.insert(node.uri.clone()))
        .collect())
}

fn append_bounded(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), PublicNodesError> {
    if chunk.len() > MAX_BYTES.saturating_sub(body.len()) {
        return Err(PublicNodesError::TooLarge);
    }
    body.extend_from_slice(chunk);
    Ok(())
}

fn fetch_error(error: reqwest::Error) -> PublicNodesError {
    if error.is_timeout() {
        PublicNodesError::Timeout
    } else {
        PublicNodesError::Unavailable
    }
}

/// Called only by the background actor on an explicit load. Do not include
/// the underlying HTTP error or response body in logs or UI state.
pub(crate) async fn fetch_public_nodes() -> Result<Vec<PublicNode>, PublicNodesError> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .build()
        .map_err(fetch_error)?;
    let mut response = client
        .get(SOURCE)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(fetch_error)?;
    if !response.status().is_success() {
        return Err(PublicNodesError::Unavailable);
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BYTES as u64)
    {
        return Err(PublicNodesError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(fetch_error)? {
        append_bounded(&mut body, &chunk)?;
    }
    parse_public_nodes(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn row(name: &str, host: &str, port: u16, scheme: &str) -> Value {
        json!({
            "name": name, "host": host, "port": port, "protocol": scheme,
            "address": format!("{scheme}://{host}:{port}"),
            "is_approved": true, "is_active": true, "current_health_status": "healthy",
        })
    }
    fn page(items: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "success": true,
            "data": {"total": items.len(), "page": 1, "per_page": 50,
                "total_pages": usize::from(!items.is_empty()), "items": items}
        }))
        .unwrap()
    }

    #[test]
    fn valid_nodes_preserve_source_order_and_only_display_safe_projection() {
        let mut first = row("Community relay", "relay.example.invalid", 11010, "tcp");
        first["region"] = json!("East");
        first["last_response_time"] = json!(18500);
        let second = row("IPv6 relay", "[2001:db8::1]", 443, "wss");
        let result = parse_public_nodes(&page(vec![first.clone(), second, first])).unwrap();
        assert_eq!(
            result,
            [
                PublicNode {
                    name: "Community relay".into(),
                    uri: "tcp://relay.example.invalid:11010".into(),
                    region: Some("East".into()),
                    latency_ms: Some(19),
                },
                PublicNode {
                    name: "IPv6 relay".into(),
                    uri: "wss://[2001:db8::1]:443".into(),
                    region: None,
                    latency_ms: None,
                },
            ]
        );
    }

    #[test]
    fn disallowed_addresses_and_hostile_rows_are_dropped_not_executed() {
        let mut invalid = vec![
            row("bad protocol", "relay.example.invalid", 80, "http"),
            row("bad host", "user@relay.example.invalid", 80, "tcp"),
            row("bad port", "relay.example.invalid", 0, "tcp"),
            row("bad path", "relay.example.invalid/path", 80, "wss"),
            row("bad name <tag>", "relay.example.invalid", 80, "udp"),
            row("hidden \u{202e} text", "relay.example.invalid", 80, "quic"),
            row(&"x".repeat(101), "relay.example.invalid", 80, "tcp"),
            row("bad host", "bad_host.invalid", 80, "tcp"),
            row("bad query", "relay.example.invalid?x=1", 80, "ws"),
            row("ambiguous numeric host", "127.1", 80, "tcp"),
            json!({"name": "incomplete"}),
            json!(null),
        ];
        let mut mismatch = row("contradiction", "relay.example.invalid", 80, "ws");
        mismatch["address"] = json!("ws://another.example.invalid:80");
        invalid.push(mismatch);
        let mut inactive = row("inactive", "relay.example.invalid", 80, "ws");
        inactive["is_active"] = json!(false);
        invalid.push(inactive);
        let mut unapproved = row("unapproved", "relay.example.invalid", 80, "ws");
        unapproved["is_approved"] = json!(false);
        invalid.push(unapproved);
        for health in [json!("unhealthy"), json!(null)] {
            let mut not_healthy = row("not healthy", "relay.example.invalid", 80, "ws");
            not_healthy["current_health_status"] = health;
            invalid.push(not_healthy);
        }
        invalid.push(row("good", "relay.example.invalid", 80, "ws"));
        let nodes = parse_public_nodes(&page(invalid)).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].uri, "ws://relay.example.invalid:80");
    }

    #[test]
    fn all_supported_schemes_require_a_usable_explicit_port() {
        for scheme in ["tcp", "udp", "quic", "ws", "wss"] {
            let response = page(vec![row("Node", "relay.example.invalid", 443, scheme)]);
            let nodes = parse_public_nodes(&response).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(
                nodes[0].uri,
                format!("{scheme}://relay.example.invalid:443")
            );
        }
        let mut optional = row("Node", "relay.example.invalid", 11010, "tcp");
        optional["region"] = json!("unexpected <markup>");
        optional["last_response_time"] = json!(-1);
        let nodes = parse_public_nodes(&page(vec![optional])).unwrap();
        assert_eq!(nodes[0].region, None);
        assert_eq!(nodes[0].latency_ms, None);
    }

    #[test]
    fn strict_envelope_and_size_limits() {
        assert_eq!(
            parse_public_nodes(b"not json"),
            Err(PublicNodesError::InvalidResponse)
        );
        assert_eq!(
            parse_public_nodes(br#"{"success":false,"data":null}"#),
            Err(PublicNodesError::InvalidResponse)
        );
        assert_eq!(parse_public_nodes(&page(vec![])), Ok(vec![]));
        assert_eq!(
            parse_public_nodes(&page(vec![json!(null); MAX_ENTRIES + 1])),
            Err(PublicNodesError::InvalidResponse)
        );
        assert_eq!(
            parse_public_nodes(&vec![0; MAX_BYTES + 1]),
            Err(PublicNodesError::TooLarge)
        );
        let mut bytes = vec![0; MAX_BYTES - 1];
        append_bounded(&mut bytes, &[1]).unwrap();
        assert_eq!(
            append_bounded(&mut bytes, &[1]),
            Err(PublicNodesError::TooLarge)
        );
        assert_eq!(bytes.len(), MAX_BYTES);
    }
}
