//! Desktop detection and member presence notifications for the selected room.
use super::UiController;
use crate::{
    i18n::t,
    shell::platform::{DesktopFeature, NativeDesktop, UnavailableDesktop},
};
use etd_app::{StateStore, cleanup_report::clean, notify::member_changes, ui_prefs::UiMode};
use etd_contract::v1::Node;
use gpui_kit::App;
use std::sync::Arc;

impl UiController {
    /// Called only by the desktop binary. Previews and test harnesses retain
    /// their injected platform and never probe the real desktop.
    pub fn enable_native_desktop(&self, cx: &mut App) {
        if self.model.read(cx).is_elevated {
            self.set_desktop_platform(Arc::new(UnavailableDesktop::Elevated), cx);
            return;
        }
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let adapter = cx
                .background_executor()
                .spawn(async { NativeDesktop::detect() })
                .await;
            cx.update(|cx| {
                ctrl.set_desktop_platform(Arc::new(adapter), cx);
                ctrl.sync_members(cx);
            });
        })
        .detach();
    }

    pub(super) fn notifications_enabled(&self, cx: &App) -> bool {
        self.model.read(cx).member_notifications
            && self.desktop_supports(DesktopFeature::MemberNotifications)
    }

    pub(crate) fn refresh_desktop(&self, cx: &mut App) {
        let adapter = self.desktop_platform.borrow().clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let worker = adapter.clone();
            let refreshed = cx
                .background_executor()
                .spawn(async move { worker.refreshed() })
                .await;
            if let Some(refreshed) = refreshed {
                cx.update(|cx| {
                    if Arc::ptr_eq(&adapter, &ctrl.desktop_platform.borrow())
                        && !ctrl.model.read(cx).settings_platform_busy
                    {
                        ctrl.set_desktop_platform(refreshed, cx);
                        ctrl.sync_members(cx);
                    }
                });
            }
        })
        .detach();
    }

    pub(super) fn notify_member_changes(&self, next: &StateStore, cx: &mut App) {
        let model = self.model.read(cx);
        if model.mode != Some(UiMode::Simple)
            || !self.notifications_enabled(cx)
            || self.window_tray.borrow().is_exiting()
        {
            return;
        }
        let Some(room) = model.simple_instance.as_ref() else {
            return;
        };
        let changes = member_changes(&model.store, next, room);
        if changes.joined.is_empty() && changes.left.is_empty() {
            return;
        }
        let main = self.active_window.borrow().map(|(_, handle)| handle);
        if main.is_some_and(|handle| {
            handle
                .update(cx, |_, window, _| {
                    window.is_window_active() && window.visibility().is_visible()
                })
                .unwrap_or(false)
        }) {
            return;
        }
        let body = [
            member_message(&changes.joined, true),
            member_message(&changes.left, false),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n");
        let adapter = self.desktop_platform.borrow().clone();
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            let worker = adapter.clone();
            let result = cx
                .background_executor()
                .spawn(async move { worker.show_toast("EasyTier Desktop", &body) })
                .await;
            if let Err(error) = result {
                cx.update(|cx| {
                    if !Arc::ptr_eq(&adapter, &ctrl.desktop_platform.borrow()) {
                        return;
                    }
                    if !adapter.supports(DesktopFeature::MemberNotifications) {
                        ctrl.sync_members(cx);
                        ctrl.model.update(cx, |_, cx| cx.notify());
                        return;
                    }
                    ctrl.model.update(cx, |m, cx| {
                        m.settings_platform_error = Some(error);
                        cx.notify();
                    })
                });
            }
        })
        .detach();
    }
}

fn member_message(nodes: &[Node], joined: bool) -> Option<String> {
    match nodes {
        [] => None,
        [node] => {
            let name = clean(&node.hostname);
            let name = if name.is_empty() {
                t!("UI3-detail.members.peer", id = node.peer_id)
            } else {
                name
            };
            Some(if joined {
                t!("UI2-os.joined", name = name)
            } else {
                t!("UI2-os.left", name = name)
            })
        }
        nodes => Some(if joined {
            t!("UI2-os.joined_many", count = nodes.len())
        } else {
            t!("UI2-os.left_many", count = nodes.len())
        }),
    }
}
