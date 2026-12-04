//! GPUI view-binding tests running the real desktop views with fake host, tray and installer ports.

#[path = "view_binding/cb_acl.rs"]
mod cb_acl;

#[path = "view_binding/cb_dns.rs"]
mod cb_dns;
#[path = "view_binding/cb_wg.rs"]
mod cb_wg;

#[path = "view_binding/ce_ui.rs"]
mod ce_ui;

#[path = "view_binding/cc_diagnostics.rs"]
mod cc_diagnostics;

#[path = "view_binding/cd_runtime.rs"]
mod cd_runtime;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "view_binding/detail_gallery.rs"]
mod detail_gallery;
#[path = "view_binding/harness.rs"]
mod harness;
#[path = "view_binding/k1.rs"]
mod k1;
#[path = "view_binding/k2.rs"]
mod k2;
#[path = "view_binding/k3.rs"]
mod k3;
#[path = "view_binding/simple.rs"]
mod simple;
#[path = "view_binding/simple_gallery.rs"]
mod simple_gallery;
#[path = "view_binding/ui2_diag.rs"]
mod ui2_diag;
#[path = "view_binding/ui2_lobby.rs"]
mod ui2_lobby;
#[path = "view_binding/ui2_nodes.rs"]
mod ui2_nodes;
#[path = "view_binding/ui2_os.rs"]
mod ui2_os;
#[path = "view_binding/ui2_servers.rs"]
mod ui2_servers;
#[path = "view_binding/ui2_settings.rs"]
mod ui2_settings;
#[path = "view_binding/ui3_admin.rs"]
mod ui3_admin;
#[path = "view_binding/ui3_admin_access.rs"]
mod ui3_admin_access;
#[path = "view_binding/ui3_admin_gallery.rs"]
mod ui3_admin_gallery;
#[path = "view_binding/ui3_admin_settings.rs"]
mod ui3_admin_settings;
#[path = "view_binding/ui3_detail.rs"]
mod ui3_detail;
#[path = "view_binding/ui3_detail_data.rs"]
mod ui3_detail_data;
#[path = "view_binding/ui3_editor.rs"]
mod ui3_editor;
#[path = "view_binding/ui3_logs.rs"]
mod ui3_logs;
#[path = "view_binding/ui3_reclaim.rs"]
mod ui3_reclaim;
#[path = "view_binding/ui3_shell.rs"]
mod ui3_shell;
#[path = "view_binding/ui3_tray.rs"]
mod ui3_tray;

#[path = "view_binding/ui3_feedback.rs"]
mod ui3_feedback;
#[path = "view_binding/ui3_routing.rs"]
mod ui3_routing;

#[path = "view_binding/ui3_nodes.rs"]
mod ui3_nodes;
