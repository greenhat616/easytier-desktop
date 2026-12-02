//! Read-only projections of the pinned kernel messages. Prost skips unknown fields,
//! including node configuration, portal client files, ACL declarations and raw errors.
use easytier_proto::{api::instance, common, peer_rpc::GetIpListResponse};

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct NodeReply {
    #[prost(message, optional, tag = "1")]
    pub node: Option<Node>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Node {
    #[prost(uint32, tag = "1")]
    pub peer_id: u32,
    #[prost(message, optional, tag = "5")]
    pub stun: Option<common::StunInfo>,
    #[prost(string, repeated, tag = "7")]
    pub listeners: Vec<String>,
    #[prost(message, optional, tag = "11")]
    pub ips: Option<GetIpListResponse>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Peers {
    #[prost(message, repeated, tag = "1")]
    pub peers: Vec<Peer>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Peer {
    #[prost(uint32, tag = "1")]
    pub peer_id: u32,
    #[prost(message, repeated, tag = "2")]
    pub connections: Vec<Connection>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Connection {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(uint32, tag = "3")]
    pub peer_id: u32,
    #[prost(message, optional, tag = "5")]
    pub tunnel: Option<common::TunnelInfo>,
    #[prost(message, optional, tag = "6")]
    pub stats: Option<instance::PeerConnStats>,
    #[prost(float, optional, tag = "7")]
    pub loss: Option<f32>,
    #[prost(bool, tag = "8")]
    pub client: bool,
    #[prost(bool, tag = "10")]
    pub closed: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct AclReply {
    #[prost(message, optional, tag = "1")]
    pub stats: Option<AclStats>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct AclStats {
    #[prost(message, repeated, tag = "1")]
    pub rules: Vec<RuleStats>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct RuleStats {
    #[prost(message, optional, tag = "1")]
    pub rule: Option<Rule>,
    #[prost(message, optional, tag = "2")]
    pub counts: Option<easytier_proto::acl::StatItem>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Rule {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "3")]
    pub priority: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct PortalReply {
    #[prost(message, optional, tag = "1")]
    pub portal: Option<Portal>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Portal {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(message, repeated, tag = "4")]
    pub devices: Vec<Device>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Device {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub ip: String,
    #[prost(int32, tag = "4")]
    pub state: i32,
    #[prost(uint32, optional, tag = "5")]
    pub peer_id: Option<u32>,
}
