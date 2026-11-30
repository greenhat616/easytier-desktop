//! Snapshot overview for the selected network.

use super::network::{empty_selection, selected_entry};
use crate::{
    i18n::t,
    kit::ui::{FluentInfoBar, InfoSeverity},
    model::UiModel,
    shell::MainView,
};
use etd_contract::{Desired, v1::ManagementAccess};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::ActiveTheme as _, div, px,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let Some(entry) = selected_entry(model) else {
        return empty_selection(cx);
    };
    let condition = UiModel::condition_label(entry.condition());
    let desired = match entry.desired_state() {
        Desired::Stopped => t!("state.stopped"),
        Desired::Running => t!("state.running"),
        Desired::Unspecified => t!("UI3-detail.network.unspecified"),
    };
    let epoch = entry.status.as_ref().map_or(0, |s| s.epoch);
    let iface = entry
        .status
        .as_ref()
        .map(|s| s.interface_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("—");
    let addrs = entry
        .status
        .as_ref()
        .filter(|s| !s.addresses.is_empty())
        .map(|s| s.addresses.join(t!("host.list_separator")))
        .unwrap_or_else(|| "—".to_owned());
    let core_ver = entry
        .status
        .as_ref()
        .map(|s| s.core_version.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("—");
    let mgmt = entry
        .status
        .as_ref()
        .map(|s| match s.management() {
            ManagementAccess::Available => t!("UI3-detail.network.available"),
            ManagementAccess::Pending => t!("UI3-detail.network.pending"),
            ManagementAccess::DenyAll => t!("UI3-detail.network.deny_all"),
            ManagementAccess::LifecycleOnly => t!("UI3-detail.network.lifecycle_only"),
            _ => t!("UI3-detail.network.unspecified"),
        })
        .unwrap_or("—");

    let mut rows = vec![
        kv_row(t!("UI3-detail.network.state"), condition, cx),
        kv_row(t!("UI3-detail.network.desired"), desired, cx),
        kv_row(t!("UI3-detail.network.epoch"), &epoch.to_string(), cx),
        kv_row(t!("UI3-detail.network.interface"), iface, cx),
        kv_row(t!("UI3-detail.network.addresses"), &addrs, cx),
        kv_row(t!("UI3-detail.network.core_version"), core_ver, cx),
        kv_row(t!("UI3-detail.network.management_access"), mgmt, cx),
    ];

    if let Some(spec) = entry.desired.as_ref().and_then(|d| d.spec.as_ref()) {
        rows.extend(config_rows(spec, true, cx));
    }

    if let Some(notice) = &entry.notice {
        let diagnostic = crate::i18n::host::notice(notice);
        rows.push(
            FluentInfoBar::new(
                "overview-notice",
                InfoSeverity::Informational,
                diagnostic.summary,
            )
            .title(t!("UI3-detail.network.latest_notice"))
            .details(diagnostic.details)
            .status()
            .render(cx),
        );
    }

    div()
        .id("page-overview")
        .test_support()
        .aria_label(SharedString::from(t!(
            "UI3-detail.network.overview_summary",
            condition = condition,
            desired = desired
        )))
        .flex()
        .flex_col()
        .gap_2()
        .p_4()
        .rounded_md()
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .bg(crate::theme::card_fill(cx))
        .children(rows)
        .into_any_element()
}

pub(super) fn config_rows(
    spec: &etd_contract::NetworkSpec,
    live: bool,
    cx: &Context<MainView>,
) -> Vec<AnyElement> {
    let mut rows = vec![kv_row(
        t!("UI3-editor.network_name_label"),
        &spec.network_name,
        cx,
    )];
    if live {
        rows.push(kv_row(
            t!("UI3-editor.network_secret"),
            if spec.network_secret_set {
                t!("UI3-detail.network.secret_configured")
            } else {
                t!("UI3-detail.network.none")
            },
            cx,
        ));
    }
    rows.push(kv_row(
        t!("UI3-editor.peers"),
        &if spec.peers.is_empty() {
            "—".to_owned()
        } else {
            spec.peers.join(t!("host.list_separator"))
        },
        cx,
    ));
    rows.push(kv_row(
        t!("UI3-editor.listeners"),
        &if spec.no_listener {
            t!("UI3-detail.network.disabled").to_owned()
        } else if spec.listeners.is_empty() {
            t!("UI3-detail.network.dial_out_only").to_owned()
        } else {
            spec.listeners.join(t!("host.list_separator"))
        },
        cx,
    ));
    rows
}

#[inline(never)]
fn kv_row(key: &str, value: &str, cx: &Context<MainView>) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    div()
        .flex()
        .flex_row()
        .gap_3()
        .text_sm()
        .child(div().w(px(160.)).text_color(muted).child(key.to_owned()))
        .child(div().flex_1().child(value.to_owned()))
        .into_any_element()
}
