//! Management data for the selected network.

use super::network::{
    empty_selection, query_error_for, render_management_unavailable, selected_entry,
};
use crate::{
    i18n::t,
    kit::{
        chart::measured_peer_traffic,
        progress::{empty_state, loading_state},
        ui::{FluentInfoBar, InfoSeverity},
    },
    shell::MainView,
};
use etd_contract::{QueryKind, v1::TrafficStats};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, StyledExt as _},
    div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let store = &model.store;
    let Some(entry) = selected_entry(model) else {
        return empty_selection(cx);
    };
    if !entry.management_available() {
        return render_management_unavailable("page-traffic", entry, cx);
    }
    let theme = cx.theme();
    let traffic: Option<&TrafficStats> = store
        .watched
        .as_ref()
        .filter(|w| w.id == entry.id)
        .and_then(|w| w.traffic.as_ref());

    let mut box_el = div()
        .id("page-traffic")
        .test_support()
        .aria_label(t!("UI3-detail.network.traffic_page"))
        .flex()
        .flex_col()
        .gap_2();

    let error = query_error_for(store, &entry.id, QueryKind::Traffic);
    let failed = error.is_some();
    if let Some(err) = error {
        box_el = box_el.child(
            FluentInfoBar::new(
                "traffic-query-error",
                InfoSeverity::Error,
                t!(
                    "UI3-detail.network.traffic_query_error_err",
                    err = err.summary
                ),
            )
            .details(err.details)
            .render(cx),
        );
    }
    if traffic.is_some() && (!super::overview::current(store) || failed) {
        box_el = box_el.child(
            FluentInfoBar::new(
                "traffic-last-snapshot",
                InfoSeverity::Informational,
                t!("UI3-detail.data.last_snapshot"),
            )
            .status()
            .render(cx),
        );
    }

    match traffic {
        None if failed => {}
        None => {
            box_el = box_el.child(loading_state(
                "traffic-loading",
                t!("UI3-detail.network.waiting_for_traffic_statistics"),
                cx,
            ));
        }
        Some(stats) => {
            let totals = t!(
                "UI3-detail.network.traffic_totals",
                rx = format_bytes(stats.rx_bytes),
                rx_packets = stats.rx_packets,
                tx = format_bytes(stats.tx_bytes),
                tx_packets = stats.tx_packets
            );
            box_el = box_el.child(
                div()
                    .id("traffic-totals")
                    .test_support()
                    .aria_label(SharedString::from(totals.clone()))
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(crate::theme::card_stroke(cx))
                    .bg(crate::theme::card_fill(cx))
                    .text_sm()
                    .font_medium()
                    .child(totals),
            );
            if stats.peers.is_empty() {
                box_el = box_el.child(empty_state(
                    "traffic-empty",
                    "fluent/arrow-sync.svg",
                    t!("UI3-detail.data.no_peer_traffic"),
                    "",
                    None,
                    cx,
                ));
            } else {
                box_el = box_el.child(measured_peer_traffic("traffic-by-peer", &stats.peers, cx));
            }
            for peer in &stats.peers {
                let row = t!(
                    "UI3-detail.network.peer_traffic",
                    peer = peer.peer_id,
                    rx = format_bytes(peer.rx_bytes),
                    tx = format_bytes(peer.tx_bytes)
                );
                box_el = box_el.child(
                    div()
                        .id(SharedString::from(format!("traffic-peer-{}", peer.peer_id)))
                        .test_support()
                        .aria_label(SharedString::from(row.clone()))
                        .p_2()
                        .rounded_sm()
                        .border_1()
                        .border_color(theme.border)
                        .text_xs()
                        .child(row),
                );
            }
        }
    }

    box_el.into_any_element()
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        t!("UI3-detail.network.gib", value = format!("{:.2}", b / GIB))
    } else if b >= MIB {
        t!("UI3-detail.network.mib", value = format!("{:.2}", b / MIB))
    } else if b >= KIB {
        t!("UI3-detail.network.kib", value = format!("{:.1}", b / KIB))
    } else {
        t!("UI3-detail.network.bytes", bytes = bytes)
    }
}
