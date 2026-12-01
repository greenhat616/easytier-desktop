//! Bounded, untrusted community server-list projection. No room information
//! leaves the application, and selecting a row never connects to its node.
use serde::{Deserialize, de::IgnoredAny};
use std::{
    collections::BTreeSet,
    future::Future,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use url::{Host, Url};

/// Fixed public list endpoint. The schema is documented in the upstream
/// easytier-uptime README and api/models.rs at the pinned EasyTier revision.
// Historical candidate (NXDOMAIN): https://uptime.easytier.cn/api/nodes?per_page=50&is_active=true
const SOURCE: Option<&str> = None;
const PAGE_SIZE: usize = 50;
const MAX_PAGES: u32 = 4;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 50;
const MAX_URI_BYTES: usize = 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// A build with no documented directory has no picker or request path.
pub const fn public_nodes_available() -> bool {
    SOURCE.is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNode {
    pub name: String,
    pub uri: String,
    pub region: Option<String>,
    pub allow_relay: bool,
    pub load_percent: Option<u32>,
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
    allow_relay: bool,
    current_connections: i32,
    max_connections: i32,
    // Not present in the pinned upstream schema; display if a compatible
    // directory provides this optional field.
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

// The directory is for public servers. Reject special-use literals rather
// than probing DNS or claiming a domain resolves to a public address.
fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && matches!(b, 18 | 19)))
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Global unicast prefix, excluding special-purpose, 6to4 and
    // documentation ranges. Local, mapped and multicast literals fall
    // outside the accepted prefix.
    (0x2000..=0x3fff).contains(&a)
        && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        && a != 0x2002
        && !(a == 0x3fff && b <= 0x0fff)
}

fn local_name(domain: &str) -> bool {
    let name = domain.trim_end_matches('.');
    name == "localhost"
        || name == "localhost.localdomain"
        || name.ends_with(".localhost")
        || name.ends_with(".local")
        || name.ends_with(".localdomain")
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
        Host::Ipv4(ip) if host == ip.to_string() && public_ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) if public_ipv6(ip) => Some(format!("[{ip}]")),
        Host::Domain(domain)
            if domain.len() <= 253
                && !local_name(&domain)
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
        allow_relay: node.allow_relay,
        // Upstream normalizes connection counts to percentages for public
        // responses; retain unknown capacity separately.
        load_percent: (node.current_connections >= 0 && node.max_connections > 0).then(|| {
            ((node.current_connections as u64 * 100) / node.max_connections as u64)
                .min(u32::MAX as u64) as u32
        }),
        // easytier-uptime reports microseconds; its dashboard divides by 1000.
        latency_ms: node
            .last_response_time
            .filter(|value| (0..=60_000_000).contains(value))
            .map(|value| (value as u32 + 500) / 1000),
    })
}

struct ParsedPage {
    nodes: Vec<PublicNode>,
    total_pages: u32,
}

fn parse_page(body: &[u8], expected_page: u32) -> Result<ParsedPage, PublicNodesError> {
    if body.len() > MAX_BYTES {
        return Err(PublicNodesError::TooLarge);
    }
    let envelope: Envelope =
        serde_json::from_slice(body).map_err(|_| PublicNodesError::InvalidResponse)?;
    let page = envelope
        .data
        .filter(|_| envelope.success)
        .ok_or(PublicNodesError::InvalidResponse)?;
    if page.page != expected_page
        || page.per_page == 0
        || page.per_page as usize > PAGE_SIZE
        || page.items.len() > page.per_page as usize
        || page.items.len() as u64 > page.total
        || u64::from(page.total_pages) != page.total.div_ceil(u64::from(page.per_page))
    {
        return Err(PublicNodesError::InvalidResponse);
    }
    Ok(ParsedPage {
        nodes: page
            .items
            .into_iter()
            .filter_map(|row| match row {
                WireRow::Node(node) => project(node),
                WireRow::Invalid(_) => None,
            })
            .collect(),
        total_pages: page.total_pages,
    })
}

fn retain_best(nodes: &mut Vec<PublicNode>, seen: &mut BTreeSet<String>, page: Vec<PublicNode>) {
    nodes.extend(
        page.into_iter()
            .filter(|node| seen.insert(node.uri.clone())),
    );
    // Stable sort keeps source order for equally loaded choices.
    nodes.sort_by_key(|node| (!node.allow_relay, node.load_percent.unwrap_or(u32::MAX)));
    nodes.truncate(MAX_ENTRIES);
}

/// At most four fixed-source pages, one aggregate response-byte budget,
/// and no more than MAX_ENTRIES retained nodes. The injected page reader
/// lets fixtures exercise paging and disabled sources without a network.
async fn collect_pages<F, Fut>(
    source: Option<&str>,
    mut fetch: F,
) -> Result<Vec<PublicNode>, PublicNodesError>
where
    F: FnMut(Url, usize) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, PublicNodesError>>,
{
    let base = Url::parse(source.ok_or(PublicNodesError::Unavailable)?)
        .map_err(|_| PublicNodesError::InvalidResponse)?;
    if base.scheme() != "https"
        || !base.username().is_empty()
        || base.password().is_some()
        || base.fragment().is_some()
    {
        return Err(PublicNodesError::InvalidResponse);
    }
    let mut remaining = MAX_BYTES;
    let mut seen = BTreeSet::new();
    let mut nodes = Vec::new();
    for page_number in 1..=MAX_PAGES {
        if remaining == 0 {
            return Err(PublicNodesError::TooLarge);
        }
        let mut url = base.clone();
        url.query_pairs_mut()
            .append_pair("page", &page_number.to_string());
        let body = fetch(url, remaining).await?;
        if body.len() > remaining {
            return Err(PublicNodesError::TooLarge);
        }
        remaining -= body.len();
        let page = parse_page(&body, page_number)?;
        retain_best(&mut nodes, &mut seen, page.nodes);
        if page_number >= page.total_pages {
            break;
        }
    }
    Ok(nodes)
}

fn append_bounded(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), PublicNodesError> {
    if chunk.len() > limit.saturating_sub(body.len()) {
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
    let source = SOURCE.ok_or(PublicNodesError::Unavailable)?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .build()
        .map_err(fetch_error)?;
    // The total deadline also covers all pages together.
    tokio::time::timeout(
        TOTAL_TIMEOUT,
        collect_pages(Some(source), |url, limit| {
            let client = client.clone();
            async move { fetch_page(&client, url, limit).await }
        }),
    )
    .await
    .map_err(|_| PublicNodesError::Timeout)?
}

async fn fetch_page(
    client: &reqwest::Client,
    url: Url,
    limit: usize,
) -> Result<Vec<u8>, PublicNodesError> {
    let mut response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(fetch_error)?;
    if !response.status().is_success() {
        return Err(PublicNodesError::Unavailable);
    }
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(PublicNodesError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(fetch_error)? {
        append_bounded(&mut body, &chunk, limit)?;
    }
    Ok(body)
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
            "allow_relay": true, "current_connections": 0, "max_connections": 100,
        })
    }
    fn page_at(page: u32, total: usize, items: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "success": true,
            "data": {"total": total, "page": page, "per_page": PAGE_SIZE,
                "total_pages": total.div_ceil(PAGE_SIZE), "items": items}
        }))
        .unwrap()
    }
    fn page(items: Vec<Value>) -> Vec<u8> {
        page_at(1, items.len(), items)
    }
    fn parse_public_nodes(body: &[u8]) -> Result<Vec<PublicNode>, PublicNodesError> {
        let page = parse_page(body, 1)?;
        let mut nodes = Vec::new();
        retain_best(&mut nodes, &mut BTreeSet::new(), page.nodes);
        Ok(nodes)
    }

    #[test]
    fn valid_nodes_preserve_source_order_and_only_display_safe_projection() {
        let mut first = row("Community relay", "relay.example.invalid", 11010, "tcp");
        first["region"] = json!("East");
        first["last_response_time"] = json!(18500);
        let second = row("IPv6 relay", "[2001:db9::1]", 443, "wss");
        let result = parse_public_nodes(&page(vec![first.clone(), second, first])).unwrap();
        assert_eq!(
            result,
            [
                PublicNode {
                    name: "Community relay".into(),
                    uri: "tcp://relay.example.invalid:11010".into(),
                    region: Some("East".into()),
                    allow_relay: true,
                    load_percent: Some(0),
                    latency_ms: Some(19),
                },
                PublicNode {
                    name: "IPv6 relay".into(),
                    uri: "wss://[2001:db9::1]:443".into(),
                    region: None,
                    allow_relay: true,
                    load_percent: Some(0),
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
    fn public_directory_excludes_local_and_special_use_literals() {
        let hosts = [
            "localhost",
            "localhost.",
            "app.localhost",
            "host.local",
            "127.0.0.1",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.1.2",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[fe80::1]",
            "[fc00::1]",
            "[2001:db8::1]",
            "[3fff::1]",
        ];
        let rows = hosts
            .into_iter()
            .map(|host| row("local", host, 11010, "tcp"))
            .collect();
        assert_eq!(parse_public_nodes(&page(rows)), Ok(vec![]));
    }

    #[tokio::test]
    async fn disabled_source_never_calls_reader() {
        let result = collect_pages(
            None,
            |_, _| -> std::future::Ready<Result<Vec<u8>, PublicNodesError>> {
                panic!("disabled directory must not fetch")
            },
        )
        .await;
        assert_eq!(result, Err(PublicNodesError::Unavailable));
    }

    #[tokio::test]
    async fn paging_skips_unusable_first_page_and_ranks_relay_then_load() {
        let mut inactive = row("inactive", "inactive.example.invalid", 11010, "tcp");
        inactive["is_active"] = json!(false);
        let mut unhealthy = row("unhealthy", "unhealthy.example.invalid", 11010, "tcp");
        unhealthy["current_health_status"] = json!("unhealthy");
        let first = page_at(1, 53, vec![inactive, unhealthy]);
        let mut loaded = row("loaded", "loaded.example.invalid", 11010, "tcp");
        loaded["current_connections"] = json!(75);
        let mut light = row("light", "light.example.invalid", 11010, "tcp");
        light["current_connections"] = json!(10);
        let mut no_relay = row("no relay", "direct.example.invalid", 11010, "udp");
        no_relay["allow_relay"] = json!(false);
        let second = page_at(2, 53, vec![loaded, no_relay, light]);
        let mut bodies = std::collections::VecDeque::from([first, second]);
        let mut calls = Vec::new();
        let nodes = collect_pages(
            Some("https://directory.example.invalid/api/nodes?per_page=50&is_active=true"),
            |url, budget| {
                assert!(
                    url.query_pairs()
                        .any(|(key, value)| key == "is_active" && value == "true")
                );
                calls.push((url, budget));
                std::future::ready(Ok(bodies.pop_front().unwrap()))
            },
        )
        .await
        .unwrap();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[0]
                .0
                .query_pairs()
                .any(|(key, value)| key == "page" && value == "1")
        );
        assert!(
            calls[1]
                .0
                .query_pairs()
                .any(|(key, value)| key == "page" && value == "2")
        );
        assert!(calls[1].1 < calls[0].1);
        assert_eq!(
            nodes
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["light", "loaded", "no relay"]
        );
    }

    #[tokio::test]
    async fn paging_has_hard_limits_on_page_count_result_count_and_total_bytes() {
        let source = Some("https://directory.example.invalid/api/nodes?per_page=50&is_active=true");
        let mut calls = 0;
        let nodes = collect_pages(source, |_, _| {
            calls += 1;
            let rows = (0..PAGE_SIZE)
                .map(|index| {
                    let host = format!("node-{calls}-{index}.example.invalid");
                    row("Node", &host, 11010, "tcp")
                })
                .collect();
            std::future::ready(Ok(page_at(calls, 250, rows)))
        })
        .await
        .unwrap();
        assert_eq!(calls, MAX_PAGES);
        assert_eq!(nodes.len(), MAX_ENTRIES);
        let first = page_at(1, 51, vec![]);
        let mut next = false;
        let result = collect_pages(source, |_, budget| {
            let body = if next {
                vec![0; budget + 1]
            } else {
                first.clone()
            };
            next = true;
            std::future::ready(Ok(body))
        })
        .await;
        assert_eq!(result, Err(PublicNodesError::TooLarge));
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
        append_bounded(&mut bytes, &[1], MAX_BYTES).unwrap();
        assert_eq!(
            append_bounded(&mut bytes, &[1], MAX_BYTES),
            Err(PublicNodesError::TooLarge)
        );
        assert_eq!(bytes.len(), MAX_BYTES);
    }
}
