//! Bounded log buffers (kernel stdout / stderr per instance, host notices)
//! with live following for `StreamLogs`.
use crate::api::LogStream;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use etd_contract::LogLine;
use futures_util::StreamExt;
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use x25519_dalek::{PublicKey, StaticSecret};

/// Values and their known kernel representations. It deliberately has no Debug.
/// Keep patterns grouped by the generation, not by the number of secrets.
#[derive(Clone, Default)]
pub(crate) struct Secrets {
    current: Vec<Vec<u8>>,
    previous: Vec<Vec<u8>>,
    pub(crate) key_material: bool,
}

impl Secrets {
    pub(crate) fn remember(&mut self, spec: &etd_contract::NetworkSpec) {
        let mut next = Vec::new();
        if let Some(secret) = &spec.network_secret {
            next.push(secret.as_bytes().to_vec());
        }
        let keys = etd_contract::configuration_secrets(spec);
        self.key_material = etd_contract::has_sensitive_config(spec);
        for key in keys {
            next.push(key.as_bytes().to_vec());
            next.push(key.trim().as_bytes().to_vec());
            for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
                if let Ok(bytes) = engine.decode(key.trim())
                    && let Ok(raw) = <[u8; 32]>::try_from(bytes)
                {
                    private_key_patterns(&mut next, raw);
                    // Applying this to a supplied public key as well is conservative:
                    // the private/credential sources are all 32-byte X25519 material.
                    key_patterns(
                        &mut next,
                        PublicKey::from(&StaticSecret::from(raw)).to_bytes(),
                    );
                    break;
                }
            }
        }
        for uri in spec
            .peers
            .iter()
            .chain(&spec.listeners)
            .chain(&spec.mapped_listeners)
        {
            if let Some((_, rest)) = uri.split_once("://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                if let Some((userinfo, _)) = authority.rsplit_once('@') {
                    next.push(userinfo.as_bytes().to_vec());
                    next.extend(userinfo.split(':').map(|part| part.as_bytes().to_vec()));
                }
            }
        }
        next.retain(|p| !p.is_empty());
        next.sort();
        next.dedup();
        if next != self.current {
            self.previous = std::mem::replace(&mut self.current, next);
        }
    }

    pub(crate) fn include_portal_key(&mut self, key: &[u8; 32]) {
        private_key_patterns(&mut self.current, *key);
        key_patterns(
            &mut self.current,
            PublicKey::from(&StaticSecret::from(*key)).to_bytes(),
        );
    }
    // Portable rows can contain plain URI paths and DNS labels. Cover text
    // credentials hidden in either, including common alternate encodings.
    pub(crate) fn include_portable_encodings(&mut self) {
        // Userinfo read from a saved URI may itself be percent-encoded.
        // Its decoded username or password can appear as ordinary text elsewhere.
        let decoded: Vec<_> = self
            .current
            .iter()
            .filter_map(|value| decode_percent(value))
            .flat_map(|value| {
                value
                    .split(|b| *b == b':')
                    .filter(|part| !part.is_empty())
                    .map(<[u8]>::to_vec)
                    .chain(std::iter::once(value.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        self.current.extend(decoded);
        self.current.sort_unstable();
        self.current.dedup();
        let mut extra = Vec::new();
        for value in &self.current {
            for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
                extra.push(engine.encode(value).into_bytes());
            }
            extra.push(
                value
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    .into_bytes(),
            );
            extra.push(
                value
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>()
                    .into_bytes(),
            );
        }
        self.current.extend(extra);
        self.current.sort_unstable();
        self.current.dedup();
    }
    pub(crate) fn patterns(&self) -> Vec<&[u8]> {
        let mut all: Vec<_> = self
            .current
            .iter()
            .chain(&self.previous)
            .map(Vec::as_slice)
            .collect();
        // Match the longest representation before a shorter substring.
        all.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
        all
    }

    /// Opaque diagnostics cannot be proven free of every possible key
    /// encoding. For key-bearing configurations, retain only their typed
    /// envelope (state, notice code, source, etc.), not the message.
    pub(crate) fn redact(&self, text: &str) -> String {
        if self.key_material && !text.is_empty() {
            return "diagnostic withheld for key-bearing configuration".into();
        }
        String::from_utf8_lossy(&redact_bytes(text.as_bytes(), &self.patterns())).into_owned()
    }

    pub(crate) fn interface_name(&self, text: &str) -> String {
        if self.key_material {
            String::new()
        } else {
            self.redact(text)
        }
    }

    pub(crate) fn address(&self, text: &str) -> Option<String> {
        if !self.key_material {
            return Some(self.redact(text));
        }
        let (address, prefix) = text.split_once('/')?;
        let address: std::net::IpAddr = address.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        (prefix <= if address.is_ipv4() { 32 } else { 128 }).then(|| format!("{address}/{prefix}"))
    }

    pub(crate) fn redact_query(&self, query: &mut etd_contract::v1::QueryResponse) {
        use etd_contract::v1::query_response::Result;
        // Only the three legacy projections can pass through the VIEWER query path.
        if self.key_material {
            // Numeric fields and validated addresses are the only values
            // that need not carry untrusted arbitrary kernel strings.
            match &mut query.result {
                Some(Result::Nodes(nodes)) => {
                    for node in &mut nodes.nodes {
                        node.hostname.clear();
                        node.version.clear();
                        node.nat_type.clear();
                        node.tunnels.clear();
                        node.ipv4_cidr = self.address(&node.ipv4_cidr).unwrap_or_default();
                        node.ipv6_cidr = self.address(&node.ipv6_cidr).unwrap_or_default();
                    }
                }
                Some(Result::Routes(routes)) => {
                    for route in &mut routes.routes {
                        route.hostname.clear();
                        route.ipv4_cidr = self.address(&route.ipv4_cidr).unwrap_or_default();
                        route.proxy_cidrs = route
                            .proxy_cidrs
                            .iter()
                            .filter_map(|cidr| self.address(cidr))
                            .collect();
                    }
                }
                Some(Result::Traffic(_)) | None => {}
                Some(_) => query.result = None,
            }
            return;
        }
        let redact = |value: &mut String| *value = self.redact(value);
        match &mut query.result {
            Some(Result::Nodes(nodes)) => {
                for node in &mut nodes.nodes {
                    redact(&mut node.hostname);
                    redact(&mut node.ipv4_cidr);
                    redact(&mut node.ipv6_cidr);
                    redact(&mut node.version);
                    redact(&mut node.nat_type);
                    node.tunnels.iter_mut().for_each(redact);
                }
            }
            Some(Result::Routes(routes)) => {
                for route in &mut routes.routes {
                    redact(&mut route.hostname);
                    redact(&mut route.ipv4_cidr);
                    route.proxy_cidrs.iter_mut().for_each(redact);
                }
            }
            Some(Result::Traffic(_)) | None => {}
            Some(_) => query.result = None,
        }
    }
}

fn decode_percent(value: &[u8]) -> Option<Vec<u8>> {
    if !value.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.iter().copied();
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        });
    }
    Some(out)
}
fn private_key_patterns(patterns: &mut Vec<Vec<u8>>, mut raw: [u8; 32]) {
    key_patterns(patterns, raw);
    // X25519 decodes a scalar by clearing three low bits and setting bit 254.
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    key_patterns(patterns, raw);
}
fn key_patterns(patterns: &mut Vec<Vec<u8>>, raw: [u8; 32]) {
    patterns.push(raw.to_vec());
    patterns.push(String::from_utf8_lossy(&raw).into_owned().into_bytes());
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        patterns.push(engine.encode(raw).into_bytes());
    }
    patterns.push(
        raw.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes(),
    );
    patterns.push(
        raw.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
            .into_bytes(),
    );
    patterns.push(format!("{raw:?}").into_bytes());
    patterns.push(format!("{raw:x?}").into_bytes());
    patterns.push(format!("{raw:X?}").into_bytes());
}

pub(crate) struct LogBook {
    capacity: usize,
    lines: Mutex<VecDeque<LogLine>>,
    live: broadcast::Sender<LogLine>,
}

impl LogBook {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            lines: Mutex::new(VecDeque::new()),
            live: broadcast::channel(capacity.clamp(16, 4096)).0,
        }
    }

    pub(crate) fn push(&self, line: LogLine) {
        let mut lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        if lines.len() == self.capacity {
            lines.pop_front();
        }
        lines.push_back(line.clone());
        // Sent under the lock so `stream` can split tail and live exactly.
        let _ = self.live.send(line);
    }

    /// The last `tail` lines, then (with `follow`) every new line, with no
    /// gap or duplicate between the two (subscribed under the buffer lock).
    pub(crate) fn stream(&self, tail: usize, follow: bool) -> LogStream {
        let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        let rx = follow.then(|| self.live.subscribe());
        let skip = lines.len().saturating_sub(tail);
        let past: Vec<LogLine> = lines.iter().skip(skip).cloned().collect();
        drop(lines);
        let head = futures_util::stream::iter(past);
        match rx {
            None => head.boxed(),
            Some(rx) => {
                let live = BroadcastStream::new(rx).filter_map(|r| async move { r.ok() });
                head.chain(live).boxed()
            }
        }
    }
}

/// Longest partial line kept while waiting for its end.
const MAX_PARTIAL: usize = 64 * 1024;

/// Splits kernel output into lines across chunk boundaries, so a secret
/// that arrives in two chunks is still seen (and redacted) as a whole.
///
/// A line longer than [`MAX_PARTIAL`] without a newline is emitted in
/// pieces. Before a piece is cut the whole pending text is redacted, and
/// the last `longest secret - 1` bytes stay behind: any secret not yet
/// replaced is incomplete, so it starts inside that tail and is matched
/// once the rest arrives. No secret survives a cut.
///
/// Matching is per line, so a secret must not contain a line break: Plan
/// refuses such a network secret (INVALID_SPEC, msg#650). Only exact
/// occurrences are replaced; escaped forms are not (accepted, msg#631).
#[derive(Default)]
pub(crate) struct LineBuffer {
    partial: Vec<u8>,
}

impl LineBuffer {
    /// Complete lines of `bytes` together with what came before, redacted.
    pub(crate) fn push(&mut self, bytes: &[u8], secrets: &[impl AsRef<[u8]>]) -> Vec<String> {
        self.partial.extend_from_slice(bytes);
        let mut lines = Vec::new();
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            lines.extend(text(&line[..end], secrets));
        }
        if self.partial.len() > MAX_PARTIAL {
            self.partial = redact_bytes(&self.partial, secrets);
            let keep = secrets
                .iter()
                .map(|s| s.as_ref().len())
                .max()
                .unwrap_or(0)
                .saturating_sub(1);
            let mut cut = self.partial.len().saturating_sub(keep);
            // Never split a UTF-8 character.
            while cut > 0 && cut < self.partial.len() && self.partial[cut] & 0xC0 == 0x80 {
                cut -= 1;
            }
            let piece: Vec<u8> = self.partial.drain(..cut).collect();
            lines.extend(text(&piece, secrets));
        }
        lines
    }

    /// What is left once the stream ended, redacted.
    pub(crate) fn finish(&mut self, secrets: &[impl AsRef<[u8]>]) -> Option<String> {
        text(&std::mem::take(&mut self.partial), secrets)
    }
}

fn text(bytes: &[u8], secrets: &[impl AsRef<[u8]>]) -> Option<String> {
    let s = String::from_utf8_lossy(&redact_bytes(bytes, secrets)).into_owned();
    let s = s.trim_end_matches('\r');
    (!s.is_empty()).then(|| s.to_string())
}

const REDACTED: &str = "<redacted>";

/// Every exact occurrence of a secret replaced.
fn redact_bytes(bytes: &[u8], secrets: &[impl AsRef<[u8]>]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for s in secrets.iter().map(AsRef::as_ref).filter(|s| !s.is_empty()) {
        if !out.windows(s.len()).any(|w| w == s) {
            continue;
        }
        let mut next = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i..].starts_with(s) {
                next.extend_from_slice(REDACTED.as_bytes());
                i += s.len();
            } else {
                next.push(out[i]);
                i += 1;
            }
        }
        out = next;
    }
    out
}

/// Every exact occurrence of a secret replaced.
#[cfg(test)]
fn redact(text: &str, secrets: &[String]) -> String {
    String::from_utf8_lossy(&redact_bytes(text.as_bytes(), secrets)).into_owned()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_key_representations_and_derived_public_are_redacted() {
        use etd_contract::v1::{OwnKeys, SecureMode, secure_mode::KeySource};
        // In-memory synthetic input, not a configured network key or fixture.
        let raw = std::array::from_fn(|i| (i + 37) as u8);
        let spec = etd_contract::NetworkSpec {
            secure_mode: Some(SecureMode {
                key_source: Some(KeySource::OwnKeys(OwnKeys {
                    private_key: Some(STANDARD.encode(raw)),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };
        let mut secrets = Secrets::default();
        secrets.remember(&spec);
        assert!(secrets.key_material);
        let mut representations = Vec::new();
        key_patterns(&mut representations, raw);
        key_patterns(
            &mut representations,
            PublicKey::from(&StaticSecret::from(raw)).to_bytes(),
        );
        for repr in representations {
            let mut line = Vec::from(b"prefix ");
            line.extend(repr);
            line.extend(b" suffix");
            assert!(redact_bytes(&line, &secrets.patterns()) == b"prefix <redacted> suffix");
        }
    }

    #[test]
    fn lines_span_chunks_and_secrets_are_redacted() {
        let secrets = vec!["s3cret".to_string()];
        let mut b = LineBuffer::default();
        assert!(b.push(b"peer key=s3c", &secrets).is_empty());
        let lines = b.push(b"ret ok\r\nnext s3cr", &secrets);
        assert_eq!(lines, vec!["peer key=<redacted> ok".to_string()]);
        assert_eq!(b.finish(&secrets), Some("next s3cr".into()));
        assert_eq!(redact("a s3cret b", &secrets), "a <redacted> b");
        assert_eq!(redact("nothing", &[String::new()]), "nothing");
    }

    /// An endless line, cut at the buffer limit at every possible offset
    /// of the secret: the secret never appears in any emitted piece.
    #[test]
    fn a_secret_straddling_the_buffer_limit_is_redacted() {
        let secrets = vec!["a-much-longer-secret".to_string(), "s3cret".to_string()];
        for offset in 0..secrets[0].len() + 2 {
            for secret in &secrets {
                let mut b = LineBuffer::default();
                let filler = vec![b'x'; MAX_PARTIAL - offset];
                let mut out = b.push(&filler, &secrets);
                for chunk in secret.as_bytes().chunks(3) {
                    out.extend(b.push(chunk, &secrets));
                }
                out.extend(b.push(&vec![b'y'; MAX_PARTIAL + 7], &secrets));
                out.extend(b.push(b" tail\nsecond line ", &secrets));
                out.extend(b.push(secret.as_bytes(), &secrets));
                out.extend(b.finish(&secrets));
                let all: String = out.concat();
                assert!(
                    secrets.iter().all(|s| !all.contains(s.as_str())),
                    "offset {offset}: leaked"
                );
                assert_eq!(all.matches(REDACTED).count(), 2, "offset {offset}");
                assert!(out.iter().any(|l| l == "second line <redacted>"));
            }
        }
    }

    #[test]
    fn utf8_is_never_split_at_a_cut() {
        let mut b = LineBuffer::default();
        let secrets = vec!["kéy-secret".to_string()];
        let mut out = b.push(&"é".repeat(MAX_PARTIAL / 2 + 3).into_bytes(), &secrets);
        out.extend(b.finish(&secrets));
        assert!(out.iter().all(|l| !l.contains('\u{FFFD}')));
    }
}
