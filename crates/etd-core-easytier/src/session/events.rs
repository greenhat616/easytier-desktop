//! The upstream management journal is a newest-first rolling list of 20
//! JSON strings, not a cursor API. Preserve multiplicity and reconcile its
//! overlap with the previous snapshot; never turn raw config events into logs.
use etd_core_api::{CoreError, CoreEvent, CoreEventCursor, CoreEventKind};
use serde_json::Value;
use std::{
    collections::VecDeque,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const HISTORY_LIMIT: usize = 1024;
const UPSTREAM_LIMIT: usize = 20;

#[derive(Default)]
pub(super) struct Journal {
    previous: Vec<[u8; 32]>,
    history: VecDeque<CoreEvent>,
    cursor: u64,
    polled: bool,
}

impl Journal {
    pub(super) fn ingest(&mut self, newest_first: Vec<String>) {
        self.ingest_snapshot(newest_first, false);
    }
    pub(super) fn poll_epoch(
        &mut self,
        events: Vec<String>,
        since: Option<CoreEventCursor>,
        window: &mut Vec<[u8; 32]>,
    ) -> Result<Vec<CoreEvent>, CoreError> {
        // Only delivered windows cross a session boundary. Internal cursors
        // and decoded events belong to this management connection alone.
        let resumed = !self.polled && !window.is_empty();
        if resumed {
            self.previous.clone_from(window);
        }
        self.ingest_snapshot(events, resumed);
        let outgoing = self.after(since)?;
        window.clone_from(&self.previous);
        Ok(outgoing)
    }
    fn ingest_snapshot(&mut self, mut newest_first: Vec<String>, resumed: bool) {
        self.polled = true;
        let clipped = newest_first.len() > UPSTREAM_LIMIT;
        newest_first.truncate(UPSTREAM_LIMIT);
        newest_first.reverse();
        use sha2::{Digest, Sha256};
        let marks: Vec<[u8; 32]> = newest_first
            .iter()
            .map(|s| Sha256::digest(s.as_bytes()).into())
            .collect();
        let overlap = (0..=self.previous.len().min(newest_first.len()))
            .rev()
            .find(|&len| self.previous[self.previous.len() - len..] == marks[..len])
            .unwrap_or(0);
        if !resumed
            && overlap == 0
            && (clipped || !self.previous.is_empty())
            && !newest_first.is_empty()
        {
            self.push(
                SystemTime::now(),
                CoreEventKind::Other {
                    name: "EventHistoryGap".into(),
                    detail: "upstream journal rolled over between polls".into(),
                },
            );
        }
        for raw in &newest_first[overlap..] {
            let (at, kind) = decode(raw);
            self.push(at, kind);
        }
        self.previous = marks;
    }

    fn push(&mut self, at: SystemTime, kind: CoreEventKind) {
        self.cursor += 1;
        self.history.push_back(CoreEvent {
            cursor: CoreEventCursor(self.cursor),
            at,
            kind,
        });
        if self.history.len() > HISTORY_LIMIT {
            self.history.pop_front();
        }
    }

    pub(super) fn after(
        &self,
        since: Option<CoreEventCursor>,
    ) -> Result<Vec<CoreEvent>, CoreError> {
        let since = since.unwrap_or(CoreEventCursor(0));
        if since.0 > self.cursor
            || self
                .history
                .front()
                .is_some_and(|first| since.0 < first.cursor.0 - 1)
        {
            return Err(CoreError::Rpc(
                "kernel event cursor is outside retained history".into(),
            ));
        }
        Ok(self
            .history
            .iter()
            .filter(|event| event.cursor > since)
            .cloned()
            .collect())
    }
}

fn other(name: &str) -> CoreEventKind {
    CoreEventKind::Other {
        name: name.to_owned(),
        detail: String::new(),
    }
}

fn peer_id(v: &Value) -> Option<u32> {
    u32::try_from(v.as_u64()?).ok()
}

pub(super) fn latest_interface(events: &[String]) -> Option<String> {
    for raw in events {
        let Ok(v) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        let event = &v["event"];
        if let Some(name) = event["TunDeviceReady"].as_str() {
            return Some(name.to_owned());
        }
        if event.get("TunDeviceError").is_some() {
            return None;
        }
    }
    None
}

fn decode(raw: &str) -> (SystemTime, CoreEventKind) {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return (SystemTime::now(), other("UnrecognizedEvent"));
    };
    let at = value
        .get("time")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .and_then(|timestamp| {
            let ms = timestamp.as_millisecond();
            let duration = Duration::from_millis(ms.unsigned_abs());
            if ms < 0 {
                UNIX_EPOCH.checked_sub(duration)
            } else {
                UNIX_EPOCH.checked_add(duration)
            }
        })
        .unwrap_or_else(SystemTime::now);
    let event = &value["event"];
    let kind = if let Some(name) = event.as_str() {
        other(match name {
            "ConfigPatched" | "CredentialChanged" => name,
            _ => "UnrecognizedEvent",
        })
    } else if let Some((name, data)) = event.as_object().and_then(|object| object.iter().next()) {
        match name.as_str() {
            "PeerAdded" => peer_id(data).map(|peer_id| CoreEventKind::PeerAdded { peer_id }),
            "PeerRemoved" => peer_id(data).map(|peer_id| CoreEventKind::PeerRemoved { peer_id }),
            "PeerConnAdded" | "PeerConnRemoved" => peer_id(&data["peer_id"]).map(|peer_id| {
                let tunnel = data["tunnel"]["tunnel_type"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if name == "PeerConnAdded" {
                    CoreEventKind::ConnectionAdded { peer_id, tunnel }
                } else {
                    CoreEventKind::ConnectionRemoved { peer_id, tunnel }
                }
            }),
            "TunDeviceReady" => data.as_str().map(|name| CoreEventKind::InterfaceReady {
                name: name.to_owned(),
            }),
            "DhcpIpv4Changed" => data.as_array().and_then(|pair| pair.get(1)).map(|new| {
                CoreEventKind::AddressChanged {
                    ipv4_cidr: new.as_str().map(str::to_owned),
                }
            }),
            "ListenerAddFailed" | "ListenerAcceptFailed" => data
                .as_array()
                .and_then(|pair| pair.first())
                .and_then(Value::as_str)
                .map(|url| {
                    let url = url::Url::parse(url)
                        .ok()
                        .map(|mut u| {
                            let _ = u.set_username("");
                            let _ = u.set_password(None);
                            u.set_query(None);
                            u.set_fragment(None);
                            u.to_string()
                        })
                        .unwrap_or_default();
                    CoreEventKind::ListenerFailed {
                        url,
                        message: "kernel listener failed".into(),
                    }
                }),
            "ConfigPatched" | "CredentialChanged" => Some(other(name)),
            _ => Some(other("UnmappedEvent")),
        }
        .unwrap_or_else(|| other("UnrecognizedEvent"))
    } else {
        other("UnrecognizedEvent")
    };
    (at, kind)
}

#[cfg(test)]
mod epoch_tests {
    use super::*;
    #[test]
    fn reattach_deduplicates_raw_ordered_windows_and_preserves_identical_occurrences() {
        let a = r#"{"event":{"PeerAdded":1}}"#.to_owned();
        let b = r#"{"event":{"PeerAdded":2}}"#.to_owned();
        let c = r#"{"event":{"PeerAdded":3}}"#.to_owned();
        let mut window = vec![];
        let mut first = Journal::default();
        assert_eq!(
            first
                .poll_epoch(vec![b.clone(), a.clone()], None, &mut window)
                .unwrap()
                .len(),
            2
        );
        let mut second = Journal::default();
        let next = second
            .poll_epoch(vec![c.clone(), b.clone(), a], None, &mut window)
            .unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].kind, CoreEventKind::PeerAdded { peer_id: 3 });
        let after = Some(next[0].cursor);
        let repeated = second
            .poll_epoch(vec![c.clone(), c.clone(), b.clone()], after, &mut window)
            .unwrap();
        assert_eq!(repeated.len(), 1);
        assert_eq!(repeated[0].kind, next[0].kind);
        let mut new_epoch = Journal::default();
        assert_eq!(
            new_epoch
                .poll_epoch(vec![c.clone(), c, b], None, &mut Vec::new())
                .unwrap()
                .len(),
            3
        );
    }
}
