//! Node presence changes between successful polls of the same instance.
use etd_contract::v1::Node;
use std::collections::BTreeMap;

/// Member arrivals and departures, ordered by peer id and excluding ourselves.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NodeDiff {
    pub joined: Vec<Node>,
    pub left: Vec<Node>,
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
            .filter(|n| !n.is_self)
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
            is_self,
            ..Default::default()
        }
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
}
