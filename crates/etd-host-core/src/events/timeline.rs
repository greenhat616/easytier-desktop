//! The supervisor feeds one bounded ring per active instance and epoch.
use etd_contract::{
    InstanceId,
    v1::{
        GapReason, KernelCursor, KernelTimelineEvent, KernelTimelineItem, TimelineGap,
        TimelineKind, kernel_timeline_item::Payload,
    },
};
use etd_core_api::{CoreEvent, CoreEventKind};
use etd_sysfx::Epoch;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::UNIX_EPOCH,
};
use tokio::sync::watch;

const CAPACITY: usize = 1024;
#[derive(Default)]
struct History {
    last: u64,
    entries: VecDeque<Payload>,
}
pub(crate) struct Ring {
    history: Mutex<History>,
    updates: watch::Sender<()>,
}
impl Default for Ring {
    fn default() -> Self {
        Self {
            history: Mutex::default(),
            updates: watch::channel(()).0,
        }
    }
}
impl Ring {
    fn push(&self, p: Payload) {
        let mut h = self.history.lock().unwrap();
        let Some(next) = h.last.checked_add(1) else {
            return;
        };
        if h.entries.len() == CAPACITY {
            h.entries.pop_front();
        }
        h.entries.push_back(p);
        h.last = next;
        self.updates.send_replace(());
    }
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.updates.subscribe()
    }
    pub fn bounds(&self) -> (u64, u64) {
        let h = self.history.lock().unwrap();
        (h.last - h.entries.len() as u64, h.last)
    }
    pub fn next(&self, base: &KernelCursor, seq: u64) -> Option<KernelTimelineItem> {
        let h = self.history.lock().unwrap();
        let predecessor = h.last - h.entries.len() as u64;
        if seq < predecessor {
            return Some(gap(base, predecessor, GapReason::Retention));
        }
        let payload = *h.entries.get(usize::try_from(seq - predecessor).ok()?)?;
        Some(item(base, seq + 1, payload))
    }
}
fn item(base: &KernelCursor, seq: u64, payload: Payload) -> KernelTimelineItem {
    let mut cursor = base.clone();
    cursor.seq = seq;
    KernelTimelineItem {
        cursor: Some(cursor),
        payload: Some(payload),
    }
}
pub(crate) fn gap(base: &KernelCursor, seq: u64, reason: GapReason) -> KernelTimelineItem {
    item(
        base,
        seq,
        Payload::Gap(TimelineGap {
            reason: reason as i32,
        }),
    )
}
#[derive(Default)]
pub(crate) struct KernelTimeline {
    enabled: AtomicBool,
    rings: Mutex<BTreeMap<InstanceId, (Epoch, Arc<Ring>)>>,
}
impl KernelTimeline {
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }
    pub async fn ensure_active(
        &self,
        id: &InstanceId,
        epoch: Epoch,
        supported: &mut Option<bool>,
        proof: impl Future<Output = Option<bool>>,
    ) {
        if !self.enabled() || *supported == Some(false) || self.ring(id, epoch).is_some() {
            return;
        }
        if supported.is_none() {
            *supported = proof.await;
        }
        if *supported == Some(true) {
            self.activate(id, epoch);
        }
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
    pub fn ring(&self, id: &InstanceId, epoch: Epoch) -> Option<Arc<Ring>> {
        let all = self.rings.lock().unwrap();
        all.get(id)
            .filter(|(e, _)| *e == epoch)
            .map(|(_, r)| r.clone())
    }
    // Only the epoch's supervisor opens its history. Readers never recreate
    // a retired epoch, even if its last published view still says Ready.
    pub fn activate(&self, id: &InstanceId, epoch: Epoch) -> Option<Arc<Ring>> {
        if !self.enabled.load(Ordering::Acquire) {
            return None;
        }
        let mut all = self.rings.lock().unwrap();
        if let Some((old, ring)) = all.get(id) {
            if *old == epoch {
                return Some(ring.clone());
            }
            if old.0 > epoch.0 {
                return None;
            }
        } else if all.len() >= 4096 {
            return None;
        }
        let ring = Arc::new(Ring::default());
        all.insert(id.clone(), (epoch, ring.clone()));
        Some(ring)
    }
    pub fn retire(&self, id: &InstanceId, epoch: Epoch) {
        let mut all = self.rings.lock().unwrap();
        if all.get(id).is_some_and(|(e, _)| *e == epoch) {
            all.remove(id);
        }
    }
    pub fn session_gap(&self, id: &InstanceId, epoch: Epoch) {
        if let Some(ring) = self.ring(id, epoch) {
            ring.push(Payload::Gap(TimelineGap {
                reason: GapReason::UpstreamRollover as i32,
            }));
        }
    }
    pub fn observe(&self, id: &InstanceId, epoch: Epoch, e: &CoreEvent) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        if let Some(p) = project(e)
            && let Some(ring) = self.ring(id, epoch)
        {
            ring.push(p);
        }
    }
}
fn project(e: &CoreEvent) -> Option<Payload> {
    let (kind, peer) = match &e.kind {
        CoreEventKind::PeerAdded { peer_id } if *peer_id != 0 => {
            (TimelineKind::PeerUp, Some(*peer_id))
        }
        CoreEventKind::PeerRemoved { peer_id } if *peer_id != 0 => {
            (TimelineKind::PeerDown, Some(*peer_id))
        }
        CoreEventKind::ConnectionAdded { peer_id, .. } if *peer_id != 0 => {
            (TimelineKind::ConnectionUp, Some(*peer_id))
        }
        CoreEventKind::ConnectionRemoved { peer_id, .. } if *peer_id != 0 => {
            (TimelineKind::ConnectionDown, Some(*peer_id))
        }
        CoreEventKind::InterfaceReady { .. } => (TimelineKind::InterfaceReady, None),
        CoreEventKind::AddressChanged { .. } => (TimelineKind::AddressChanged, None),
        CoreEventKind::ListenerFailed { .. } => (TimelineKind::ListenerFailed, None),
        CoreEventKind::Other { name, .. } if name == "ConfigPatched" => {
            (TimelineKind::ConfigChanged, None)
        }
        CoreEventKind::Other { name, .. } if name == "CredentialChanged" => {
            (TimelineKind::CredentialChanged, None)
        }
        CoreEventKind::Other { name, .. } if name == "EventHistoryGap" => {
            return Some(Payload::Gap(TimelineGap {
                reason: GapReason::UpstreamRollover as i32,
            }));
        }
        _ => return None,
    };
    let ms = match e.at.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).ok()?,
        Err(err) => -i64::try_from(err.duration().as_millis()).ok()?,
    };
    Some(Payload::Event(KernelTimelineEvent {
        kind: kind as i32,
        peer_id: peer,
        at_unix_ms: ms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    fn event(kind: CoreEventKind) -> CoreEvent {
        CoreEvent {
            cursor: etd_core_api::CoreEventCursor(1),
            at: UNIX_EPOCH,
            kind,
        }
    }
    #[tokio::test]
    async fn activation_retries_transient_proof_and_full_table_without_readers_creating_rings() {
        let timeline = KernelTimeline::default();
        timeline.enable();
        let id = InstanceId("pending".into());
        let epoch = Epoch(9);
        let mut proof = None;
        timeline
            .ensure_active(&id, epoch, &mut proof, std::future::ready(None))
            .await;
        assert!(proof.is_none() && timeline.ring(&id, epoch).is_none());
        for n in 0..4096 {
            assert!(
                timeline
                    .activate(&InstanceId(n.to_string()), Epoch(1))
                    .is_some()
            );
        }
        timeline
            .ensure_active(&id, epoch, &mut proof, std::future::ready(Some(true)))
            .await;
        assert_eq!(proof, Some(true));
        assert!(timeline.ring(&id, epoch).is_none());
        timeline.retire(&InstanceId("0".into()), Epoch(1));
        timeline
            .ensure_active(&id, epoch, &mut proof, async {
                panic!("valid epoch proof reused")
            })
            .await;
        assert!(timeline.ring(&id, epoch).is_some());
        timeline.retire(&id, epoch);
        assert!(timeline.ring(&id, epoch).is_none());
    }
    #[test]
    fn retention_and_rollover_resume_strictly_after_issued_cursor() {
        let timeline = KernelTimeline::default();
        let id = InstanceId(uuid::Uuid::new_v4().to_string());
        let epoch = Epoch(1);
        assert!(timeline.ring(&id, epoch).is_none());
        timeline.enable();
        let ring = timeline.activate(&id, epoch).unwrap();
        let base = KernelCursor {
            instance_id: id.to_string(),
            stream_id: uuid::Uuid::new_v4().to_string(),
            epoch: 1,
            seq: 0,
        };
        assert!(ring.next(&base, 0).is_none());
        timeline.observe(
            &id,
            epoch,
            &event(CoreEventKind::Other {
                name: "private".into(),
                detail: "fixture".into(),
            }),
        );
        timeline.observe(&id, epoch, &event(CoreEventKind::PeerAdded { peer_id: 0 }));
        assert_eq!(ring.bounds(), (0, 0));
        for _ in 0..CAPACITY {
            timeline.observe(
                &id,
                epoch,
                &event(CoreEventKind::ConnectionAdded {
                    peer_id: 33,
                    tunnel: "private".into(),
                }),
            );
        }
        timeline.observe(
            &id,
            epoch,
            &event(CoreEventKind::Other {
                name: "EventHistoryGap".into(),
                detail: String::new(),
            }),
        );
        assert_eq!(ring.bounds(), (1, 1025));
        let gap = ring.next(&base, 0).unwrap();
        assert!(matches!(gap.payload,Some(Payload::Gap(g)) if g.reason()==GapReason::Retention));
        let first = ring.next(&base, gap.cursor.unwrap().seq).unwrap();
        assert_eq!(first.cursor.as_ref().unwrap().seq, 2);
        assert!(
            first.encoded_len() <= 256
                && !first.encode_to_vec().windows(7).any(|w| w == b"private")
        );
        assert!(
            matches!(ring.next(&base,1024).unwrap().payload,Some(Payload::Gap(g)) if g.reason()==GapReason::UpstreamRollover)
        );
        assert!(ring.next(&base, 1025).is_none() && ring.next(&base, 1026).is_none());
        timeline.retire(&id, epoch);
        assert!(timeline.ring(&id, epoch).is_none());
        assert_eq!(timeline.activate(&id, Epoch(2)).unwrap().bounds(), (0, 0));
    }
}
