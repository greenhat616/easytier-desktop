//! Node presence changes between successful polls of the same instance.
use crate::{HostLink, StateStore, SyncState, simple::vm::is_ready};
use etd_contract::{InstanceId, QueryKind, v1::Node};
use std::collections::BTreeMap;

/// Member arrivals and departures, ordered by peer id and excluding ourselves.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NodeDiff {
    pub joined: Vec<Node>,
    pub left: Vec<Node>,
}

/// The lobby, peer count and presence notifications count the same room peers.
pub fn other_member_ipv4(node: &Node) -> Option<std::net::Ipv4Addr> {
    if node.is_self {
        return None;
    }
    node.ipv4_cidr.split('/').next()?.parse().ok()
}

/// Presence in successive host snapshots. A reconnect, room switch, failed
/// poll or new kernel epoch starts a fresh baseline.
pub fn member_changes(previous: &StateStore, current: &StateStore, room: &InstanceId) -> NodeDiff {
    fn sample<'a>(store: &'a StateStore, room: &InstanceId) -> Option<(u64, u64, &'a [Node])> {
        let watch = store.watched.as_ref()?;
        let entry = store.instance(room)?;
        if store.link != HostLink::Connected
            || store.sync != SyncState::Synced
            || &watch.id != room
            || !entry.management_available()
            || !is_ready(entry.condition())
            || watch
                .errors
                .iter()
                .any(|(kind, _)| *kind == QueryKind::Nodes)
        {
            return None;
        }
        Some((
            store.connection_generation?,
            entry.status.as_ref()?.epoch,
            watch.nodes.as_deref()?,
        ))
    }
    match (sample(previous, room), sample(current, room)) {
        (Some((a, epoch_a, before)), Some((b, epoch_b, after))) if a == b && epoch_a == epoch_b => {
            node_list_diff(Some(before), Some(after))
        }
        _ => NodeDiff::default(),
    }
}

/// Compare two successful node lists of the same instance and generation.
/// Missing samples (initial load, unavailable management or a reset) are not
/// empty rooms and never produce notifications. Changes to a present node's
/// name, address, latency or other statistics are not presence changes.
pub fn node_list_diff(previous: Option<&[Node]>, current: Option<&[Node]>) -> NodeDiff {
    let (Some(previous), Some(current)) = (previous, current) else {
        return NodeDiff::default();
    };
    fn by_id(nodes: &[Node]) -> BTreeMap<u32, &Node> {
        nodes
            .iter()
            .filter(|n| other_member_ipv4(n).is_some())
            .map(|n| (n.peer_id, n))
            .collect()
    }
    let previous = by_id(previous);
    let current = by_id(current);
    NodeDiff {
        joined: current
            .iter()
            .filter(|(id, _)| !previous.contains_key(id))
            .map(|(_, node)| (*node).clone())
            .collect(),
        left: previous
            .iter()
            .filter(|(id, _)| !current.contains_key(id))
            .map(|(_, node)| (*node).clone())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(peer_id: u32, is_self: bool) -> Node {
        Node {
            peer_id,
            ipv4_cidr: format!("10.0.0.{peer_id}/24"),
            is_self,
            ..Default::default()
        }
    }

    #[test]
    fn address_assignment_joins_but_unaddressed_relay_changes_are_silent() {
        let member = node(2, false);
        let mut relay = member.clone();
        relay.ipv4_cidr.clear();
        let empty = Some(&[][..]);
        let pending = Some(std::slice::from_ref(&relay));
        let assigned = Some(std::slice::from_ref(&member));
        assert_eq!(node_list_diff(empty, pending), NodeDiff::default());
        assert_eq!(node_list_diff(pending, empty), NodeDiff::default());
        assert_eq!(node_list_diff(pending, assigned).joined, [member]);
    }

    #[test]
    fn compares_identity_not_order_or_statistics() {
        let previous = [node(1, true), node(2, false), node(3, false)];
        let mut changed = node(3, false);
        changed.hostname = "new name".into();
        changed.latency_us = 42;
        let current = [node(5, false), changed, node(4, false), node(6, true)];
        assert_eq!(
            node_list_diff(Some(&previous), Some(&current)),
            NodeDiff {
                joined: vec![node(4, false), node(5, false)],
                left: vec![node(2, false)],
            }
        );
    }

    #[test]
    fn unavailable_samples_are_not_empty_rooms() {
        let nodes = [node(1, false)];
        assert_eq!(node_list_diff(None, Some(&nodes)), NodeDiff::default());
        assert_eq!(node_list_diff(Some(&nodes), None), NodeDiff::default());
        assert_eq!(node_list_diff(Some(&[]), Some(&nodes)).joined, nodes);
        assert_eq!(node_list_diff(Some(&nodes), Some(&[])).left, nodes);
    }

    #[test]
    fn reconnect_epoch_change_and_unavailable_watch_reset_the_baseline() {
        use crate::{InstanceEntry, WatchedInstance};
        use etd_contract::{
            InstanceState,
            v1::{InstanceStatus, ManagementAccess},
        };
        let room = InstanceId("room".into());
        let mut entry = InstanceEntry::new(room.clone());
        entry.status = Some(InstanceStatus {
            state: InstanceState::ReadyFull as i32,
            management: ManagementAccess::Available as i32,
            epoch: 1,
            ..Default::default()
        });
        let mut watch = WatchedInstance::new(room.clone());
        watch.nodes = Some(vec![node(1, false)]);
        let previous = StateStore {
            link: HostLink::Connected,
            sync: SyncState::Synced,
            connection_generation: Some(1),
            instances: [(room.clone(), entry)].into(),
            watched: Some(watch),
            ..Default::default()
        };
        let mut current = previous.clone();
        current.watched.as_mut().unwrap().nodes = Some(vec![]);
        assert_eq!(
            member_changes(&previous, &current, &room).left,
            [node(1, false)]
        );
        current.connection_generation = Some(2);
        assert_eq!(
            member_changes(&previous, &current, &room),
            NodeDiff::default()
        );
        current.connection_generation = Some(1);
        current
            .instances
            .get_mut(&room)
            .unwrap()
            .status
            .as_mut()
            .unwrap()
            .epoch += 1;
        assert_eq!(
            member_changes(&previous, &current, &room),
            NodeDiff::default()
        );
        current.instances = previous.instances.clone();
        current.watched = None;
        assert_eq!(
            member_changes(&previous, &current, &room),
            NodeDiff::default()
        );
    }
}
