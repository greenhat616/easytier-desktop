//! Professional network editor and its eleven settings groups.
pub(crate) mod acl;
pub(crate) mod address;
pub(crate) mod dns;
pub(crate) mod identity;
pub(crate) mod p2p;
pub(crate) mod peers;
pub(crate) mod performance;
pub(crate) mod relay;
pub(crate) mod routes;
pub(crate) mod services;
pub(crate) mod wireguard;

const _: &[crate::pages::PageRenderer] = &[
    identity::render,
    address::render,
    peers::render,
    routes::render,
    services::render,
    dns::render,
    wireguard::render,
    acl::render,
    relay::render,
    p2p::render,
    performance::render,
];

use crate::shell::MainView;
use gpui_kit::{AnyElement, Context, IntoElement as _, div};

pub(crate) fn render(_view: &MainView, _cx: &mut Context<MainView>) -> AnyElement {
    div().into_any_element()
}
