//! Management data for the selected network.

use super::network::{
    empty_selection, query_error_for, render_management_unavailable, selected_entry,
};
use crate::{
    i18n::t,
    kit::ui::{FluentInfoBar, InfoSeverity},
    shell::MainView,
};
use etd_contract::{QueryKind, v1::Node};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::ActiveTheme as _, div,
};

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let store = &model.store;
    let Some(entry) = selected_entry(model) else {
        return empty_selection(cx);
    };
    if !entry.management_available() {
        return render_management_unavailable("page-nodes", entry, cx);
    }
    let theme = cx.theme();
    let nodes: Option<&[Node]> = store
        .watched
        .as_ref()
        .filter(|w| w.id == entry.id)
        .and_then(|w| w.nodes.as_deref());

    let mut box_el = div()
        .id("page-nodes")
        .test_support()
        .aria_label(t!("UI3-detail.network.nodes_page"))
        .flex()
        .flex_col()
        .gap_2();

    if let Some(err) = query_error_for(store, &entry.id, QueryKind::Nodes) {
        box_el = box_el.child(
            FluentInfoBar::new(
                "nodes-query-error",
                InfoSeverity::Error,
                t!(
                    "UI3-detail.network.nodes_query_error_err",
                    err = err.summary
                ),
            )
            .details(err.details)
            .render(cx),
        );
    }

    match nodes {
        None => {
            box_el = box_el.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(t!("UI3-detail.network.waiting_for_node_data")),
            );
        }
        Some([]) => {
            box_el = box_el.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(t!("UI3-detail.network.no_peer_nodes_reported")),
            );
        }
        Some(list) => {
            for node in list {
                let latency_ms = node.latency_us as f64 / 1000.0;
                let loss_pct = node.loss_rate * 100.0;
                let summary = t!(
                    "UI3-detail.network.node_summary",
                    name = node.hostname,
                    local = if node.is_self {
                        t!("UI3-detail.network.self")
                    } else {
                        ""
                    },
                    address = node.ipv4_cidr,
                    latency = format!("{latency_ms:.1}"),
                    loss = format!("{loss_pct:.1}"),
                    nat = node.nat_type,
                    tunnels = node.tunnels.join(t!("host.list_separator"))
                );
                box_el = box_el.child(
                    div()
                        .id(SharedString::from(format!("node-row-{}", node.peer_id)))
                        .test_support()
                        .aria_label(SharedString::from(summary.clone()))
                        .p_3()
                        .rounded_md()
                        .border_1()
                        .border_color(crate::theme::card_stroke(cx))
                        .bg(crate::theme::card_fill(cx))
                        .text_sm()
                        .child(summary),
                );
            }
        }
    }

    box_el.into_any_element()
}
