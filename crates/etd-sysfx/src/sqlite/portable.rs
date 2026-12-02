//! Presence-preserving portable edits and issued kernel event namespaces.
use super::state::LedgerState;
use crate::*;
use etd_contract::{
    Desired, InstanceId, NetworkSpec, Receipt, Revision,
    v1::{GapReason, KernelCursor, TomlPatch, network_spec, toml_patch},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Namespace {
    pub(super) instance: String,
    stream: String,
    epoch: u64,
}
fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|u| !u.is_nil() && u.to_string() == value)
}
pub(super) fn validate_index(entries: &[Namespace]) -> Result<(), LedgerError> {
    let mut counts = BTreeMap::new();
    let mut unique = BTreeSet::new();
    if entries.len() > 4096
        || entries.iter().any(|n| {
            let count = counts.entry(&n.instance).or_insert(0);
            *count += 1;
            *count > 8
                || !canonical_uuid(&n.instance)
                || n.epoch == 0
                || !canonical_uuid(&n.stream)
                || !unique.insert((&n.instance, &n.stream, n.epoch))
        })
    {
        return Err(LedgerError::Unreadable("kernel namespace index".into()));
    }
    Ok(())
}

/// Own the submitted buffer throughout preflight, including early returns and cancellation.
pub struct ImportSource(zeroize::Zeroizing<String>);
impl ImportSource {
    pub fn new(source: String) -> Self {
        Self(zeroize::Zeroizing::new(source))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Parsed text is still private until the host checks it against stored credentials.
#[derive(Default)]
pub struct ImportDraft(pub TomlPatch);
impl ImportDraft {
    pub fn take(mut self) -> TomlPatch {
        std::mem::take(&mut self.0)
    }
}
impl Drop for ImportDraft {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        let p = &mut self.0;
        p.hostname.zeroize();
        p.ipv6_cidr.zeroize();
        if let Some(toml_patch::Ipv4Mode::Ipv4Cidr(ip)) = &mut p.ipv4_mode {
            ip.zeroize();
        }
        for l in [&mut p.peers, &mut p.listeners, &mut p.proxy_cidrs]
            .into_iter()
            .flatten()
        {
            l.values.zeroize();
        }
        if let Some(l) = &mut p.port_forwards {
            for r in &mut l.rules {
                r.bind.zeroize();
                r.destination.zeroize();
            }
        }
    }
}
/// Apply only fields explicitly present. The patch has already passed the
/// portable type checker. Unexposed host-owned fields are copied verbatim.
pub fn apply_patch(
    saved: &NetworkSpec,
    p: &TomlPatch,
) -> Result<(NetworkSpec, Vec<String>), PortableLedgerError> {
    let mut s = saved.clone();
    let mut paths = Vec::new();
    macro_rules! apply {
        ($dst:expr,$value:expr,$path:literal) => {
            if let Some(value) = $value
                && $dst != value
            {
                $dst = value;
                paths.push($path.to_string());
            }
        };
    }
    apply!(s.hostname, p.hostname.clone(), "hostname");
    if let Some(mode) = &p.ipv4_mode {
        let (value, path) = match mode {
            toml_patch::Ipv4Mode::Ipv4Cidr(ip) => {
                (network_spec::Ipv4::Ipv4Cidr(ip.clone()), "ipv4")
            }
            toml_patch::Ipv4Mode::Dhcp(true) => (network_spec::Ipv4::Dhcp(true), "dhcp"),
            _ => return Err(PortableLedgerError::Invalid),
        };
        if s.ipv4.as_ref() != Some(&value) {
            s.ipv4 = Some(value);
            paths.push(path.into());
        }
    }
    apply!(
        s.ipv6_cidr,
        p.ipv6_cidr
            .as_ref()
            .map(|s| (!s.is_empty()).then(|| s.clone())),
        "ipv6"
    );
    apply!(s.peers, p.peers.as_ref().map(|x| x.values.clone()), "peers");
    if let Some(list) = &p.listeners {
        let disabled = list.values.is_empty();
        if s.listeners != list.values || s.no_listener != disabled {
            s.listeners.clone_from(&list.values);
            s.no_listener = disabled;
            paths.push("listeners".into());
        }
    }
    if p.proxy_cidrs.is_some() && s.proxy_networks.is_some() {
        return Err(PortableLedgerError::Invalid);
    }
    apply!(
        s.proxy_cidrs,
        p.proxy_cidrs.as_ref().map(|x| x.values.clone()),
        "proxy_cidrs"
    );
    apply!(
        s.port_forwards,
        p.port_forwards.as_ref().map(|x| x.rules.clone()),
        "port_forwards"
    );
    apply!(s.mtu, p.mtu, "flags.mtu");
    if p.prefer_peer_relay.is_some() || p.disable_relay_data.is_some() {
        let mut flags = s.flags.clone().unwrap_or_default();
        let before = paths.len();
        apply!(
            flags.prefer_peer_relay,
            p.prefer_peer_relay,
            "flags.prefer_peer_relay"
        );
        apply!(
            flags.disable_relay_data,
            p.disable_relay_data,
            "flags.disable_relay_data"
        );
        if paths.len() != before {
            s.flags = Some(flags);
        }
    }
    etd_contract::clear_secret_hints(&mut s);
    Ok((s, paths))
}
impl LedgerState {
    pub fn commit_toml(
        &mut self,
        expected: Revision,
        request: RequestRecord,
        id: &InstanceId,
        p: TomlPatch,
        boot: &BootId,
    ) -> Result<Receipt, PortableLedgerError> {
        match self.request_status(&request) {
            RequestStatus::Done(receipt) => return Ok(receipt),
            RequestStatus::Reused => {
                return Err(LedgerError::RequestReused(request.request_id).into());
            }
            RequestStatus::New => {}
        }
        if self.revision != expected {
            return Err(LedgerError::Conflict {
                current: self.revision,
            }
            .into());
        }
        let (stored, claims) = self
            .instances
            .get(id)
            .ok_or_else(|| LedgerError::UnknownInstance(id.clone()))?;
        if stored.desired() != Desired::Stopped
            || self.has_pending_purge()
            || self.removal_pending.contains(id)
            || self.ensure_closed(id).is_err()
        {
            return Err(PortableLedgerError::Busy);
        }
        let (merged, _) = apply_patch(
            stored.spec.as_ref().ok_or(PortableLedgerError::Invalid)?,
            &p,
        )?;
        let mut next = stored.clone();
        next.spec = Some(merged);
        Ok(self.commit(
            expected,
            ChangeSet {
                request,
                changes: vec![Change::PutInstance {
                    instance: Box::new(next),
                    claims: claims.clone(),
                }],
                generations: vec![],
            },
            boot,
            jiff::Timestamp::now(),
        )?)
    }
    pub fn issue_kernel_cursor(
        &mut self,
        id: &InstanceId,
        stream: &str,
        epoch: Epoch,
        after: Option<&KernelCursor>,
    ) -> Result<Option<GapReason>, PortableLedgerError> {
        if !canonical_uuid(id.as_str()) || !canonical_uuid(stream) {
            return Err(PortableLedgerError::Invalid);
        }
        if epoch.0 == 0
            || self.high_water.get(id) != Some(&epoch)
            || !self.open_generation(id, epoch)
            || self.has_pending_purge()
            || self.removal_pending.contains(id)
        {
            return Err(PortableLedgerError::Busy);
        }
        let current = Namespace {
            instance: id.to_string(),
            stream: stream.into(),
            epoch: epoch.0,
        };
        let gap = if let Some(c) = after {
            if !canonical_uuid(&c.stream_id)
                || c.instance_id != id.as_str()
                || c.epoch == 0
                || c.stream_id == stream && c.epoch > epoch.0
            {
                return Err(PortableLedgerError::Invalid);
            }
            if !self.namespaces.iter().any(|n| {
                n.instance == c.instance_id && n.stream == c.stream_id && n.epoch == c.epoch
            }) {
                return Err(PortableLedgerError::Reset);
            }
            if c.stream_id != stream {
                Some(GapReason::HostRestart)
            } else if c.epoch != epoch.0 {
                Some(GapReason::NewEpoch)
            } else {
                None
            }
        } else {
            None
        };
        if !self.namespaces.contains(&current) {
            if self
                .namespaces
                .iter()
                .filter(|n| n.instance == current.instance)
                .count()
                >= 8
            {
                let oldest = self
                    .namespaces
                    .iter()
                    .position(|n| n.instance == current.instance)
                    .expect("instance has namespaces");
                self.namespaces.remove(oldest);
            }
            if self.namespaces.len() >= 4096 {
                let oldest = self
                    .namespaces
                    .iter()
                    .position(|n| {
                        n.stream != stream
                            || !self
                                .open_generation(&InstanceId(n.instance.clone()), Epoch(n.epoch))
                    })
                    .ok_or(PortableLedgerError::Busy)?;
                self.namespaces.remove(oldest);
            }
            self.namespaces.push(current);
        }
        Ok(gap)
    }
}
