//! Professional-mode page entry points.
pub(crate) mod access;
pub(crate) mod admin;
pub(crate) mod cores;
pub mod editor;
pub(crate) mod host_logs;
pub(crate) mod logs;
pub(crate) mod network;
pub(crate) mod nodes;
pub(crate) mod overview;
pub(crate) mod routes;
pub(crate) mod sessions;
pub(crate) mod settings;
pub(crate) mod timeline;
pub(crate) mod traffic;
pub(crate) mod wireguard;

const _: &[crate::pages::PageRenderer] = &[
    access::render,
    cores::render,
    editor::render,
    host_logs::render,
    logs::render,
    nodes::render,
    overview::render,
    routes::render,
    settings::render,
    traffic::render,
];
