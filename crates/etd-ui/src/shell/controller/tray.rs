//! Project the active mode into the native tray and route professional actions.
use super::UiController;
use crate::{
    i18n::t,
    model::{Section, UiModel},
    tray::{PRO_NETWORK_PREFIX, localized_summary},
};
use etd_app::{
    InstanceCondition, TrayBackend as _, TrayEvent, TrayMenu, TrayMenuItem,
    pro::tray_model::{ProTrayModel, ProTrayRow},
    simple::tray_model,
    ui_prefs::UiMode,
    window_tray::{TraySummary, WindowInput, tray_counts, tray_menu},
};
use etd_contract::capability;
use gpui_kit::App;

const CLEANUP_ID: &str = "pro.cleanup";

/// Native events may outlive the menu that generated them. Bind each id to
/// the observed handshake and desired state so it cannot reverse a newer choice.
fn network_id(generation: Option<u64>, row: &ProTrayRow) -> String {
    let action = if row.checked { "stop" } else { "start" };
    format!(
        "{PRO_NETWORK_PREFIX}{}:{action}:{}",
        generation.unwrap_or_default(),
        row.id.0
    )
}

fn pro_tray(m: &UiModel, base: TrayMenu) -> (TrayMenu, Option<TraySummary>) {
    let tray = ProTrayModel::derive(&m.store);
    let status = tray.counts.map_or_else(
        || t!("UI3-tray.status_unavailable").to_owned(),
        |counts| t!("UI3-tray.running", count = counts.running),
    );
    let mut items = vec![TrayMenuItem {
        id: "pro.status".into(),
        label: status,
        enabled: false,
        checked: false,
    }];
    items.extend(tray.networks.iter().map(|row| {
        let label = if matches!(
            row.condition,
            InstanceCondition::GaveUp
                | InstanceCondition::Quarantined
                | InstanceCondition::CutUnconfirmed
        ) {
            t!(
                "UI3-tray.network_condition",
                name = &row.name,
                condition = UiModel::condition_label(row.condition)
            )
        } else {
            row.name.clone()
        };
        TrayMenuItem {
            id: network_id(m.store.connection_generation, row),
            label,
            checked: row.checked,
            enabled: row.enabled,
        }
    }));
    if tray.pending_cleanup > 0 && m.store.has_capability(capability::RECLAIM) {
        items.push(TrayMenuItem {
            id: CLEANUP_ID.into(),
            label: t!("UI3-tray.cleanup", count = tray.pending_cleanup),
            checked: false,
            enabled: true,
        });
    }
    items.extend(base.items);
    // During resynchronization keep the last indicator and tooltip, while
    // still publishing the read-only menu derived from the current store.
    let summary = tray.counts.map(|counts| TraySummary {
        tooltip: localized_summary(counts, Some(tray.pending_cleanup)).tooltip,
        indicator: tray.indicator,
    });
    (TrayMenu { items }, summary)
}

impl UiController {
    pub(super) fn sync_tray(&self, cx: &mut App) {
        let m = self.model.read(cx);
        let base = || tray_menu(t!("shell.open_easytier_desktop"), t!("host.exit"));
        let (menu, summary) = match m.mode {
            Some(UiMode::Simple) => {
                let tray =
                    tray_model::SimpleTrayModel::derive(&m.store, m.simple_instance.as_ref());
                let status = crate::pages::simple::tray_status(&tray);
                let ip = tray.ip.as_ref().map(|ip| t!("UI1-ui.tray_ip", ip = ip));
                let menu = tray.menu(
                    &status,
                    ip.as_deref(),
                    t!("UI2-lobby.disconnect"),
                    t!("shell.open_easytier_desktop"),
                    t!("host.exit"),
                );
                let summary = TraySummary {
                    indicator: tray.indicator,
                    tooltip: status,
                };
                (menu, Some(summary))
            }
            Some(UiMode::Pro) if !m.choosing_privilege => pro_tray(m, base()),
            _ => (
                base(),
                tray_counts(&m.store).map(|counts| localized_summary(counts, None)),
            ),
        };
        if let Some(summary) = summary {
            let lost = self.tray_driver.borrow_mut().show(&summary);
            if let Some(input) = lost {
                self.handle_window_input(input, cx);
            }
        }
        if self.model.read(cx).tray_available && self.shown_menu.borrow().as_ref() != Some(&menu) {
            let result = self.tray_driver.borrow_mut().backend_mut().set_menu(&menu);
            match result {
                Ok(()) => *self.shown_menu.borrow_mut() = Some(menu),
                Err(etd_app::TrayError::Unavailable(_)) => {
                    self.shown_menu.borrow_mut().take();
                    self.handle_window_input(WindowInput::TrayAvailability(false), cx);
                }
                Err(error) => tracing::debug!(%error, "could not update the tray menu"),
            }
        }
    }

    pub(super) fn handle_pro_tray(&self, id: &str, cx: &mut App) -> bool {
        let m = self.model.read(cx);
        if m.mode != Some(UiMode::Pro)
            || m.choosing_privilege
            || self.window_tray.borrow().is_exiting()
        {
            return false;
        }
        if id == CLEANUP_ID {
            if m.store.has_capability(capability::RECLAIM)
                && etd_app::pro::vm::cleanup_count(&m.store) > 0
            {
                self.select_section(Section::Reclaim, cx);
                self.handle_window_input(WindowInput::Tray(TrayEvent::Activated), cx);
                self.model
                    .update(cx, |_, cx| cx.emit(crate::shell::ShowProDetail));
            }
        } else if id.starts_with(PRO_NETWORK_PREFIX) {
            let tray = ProTrayModel::derive(&m.store);
            if let Some(row) = tray
                .networks
                .iter()
                .find(|row| network_id(m.store.connection_generation, row) == id)
                && let Some(command) = ProTrayModel::toggle(&m.store, &row.id)
            {
                self.send_command(command);
            }
            // Native check items toggle on click, even when dispatch fails.
            // Restore host state until the actor publishes the next snapshot.
            self.shown_menu.borrow_mut().take();
            self.sync_tray(cx);
        } else {
            return false;
        }
        true
    }
}
