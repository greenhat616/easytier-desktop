//! Management data for the selected network.

use super::network::{
    empty_selection, query_error_for, render_management_unavailable, selected_entry,
};
use crate::{
    i18n::t,
    kit::ui::{FluentInfoBar, InfoSeverity},
    shell::MainView,
};
use etd_contract::{QueryKind, v1::Route};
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
        return render_management_unavailable("page-routes", entry, cx);
    }
    let theme = cx.theme();
    let routes: Option<&[Route]> = store
        .watched
        .as_ref()
        .filter(|w| w.id == entry.id)
        .and_then(|w| w.routes.as_deref());

    let mut box_el = div()
        .id("page-routes")
        .test_support()
        .aria_label(t!("UI3-detail.network.routes_page"))
        .flex()
        .flex_col()
        .gap_2();

    if let Some(err) = query_error_for(store, &entry.id, QueryKind::Routes) {
        box_el = box_el.child(
            FluentInfoBar::new(
                "routes-query-error",
                InfoSeverity::Error,
                t!(
                    "UI3-detail.network.routes_query_error_err",
                    err = err.summary
                ),
            )
            .details(err.details)
            .render(cx),
        );
    }

    match routes {
        None => {
            box_el = box_el.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(t!("UI3-detail.network.waiting_for_route_table")),
            );
        }
        Some([]) => {
            box_el = box_el.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(t!("UI3-detail.network.no_routes_reported")),
            );
        }
        Some(list) => {
            for route in list {
                let latency_ms = route.path_latency_us as f64 / 1000.0;
                let summary = t!(
                    "UI3-detail.network.route_summary",
                    name = route.hostname,
                    address = route.ipv4_cidr,
                    hop = route.next_hop_peer_id,
                    cost = route.cost,
                    latency = format!("{latency_ms:.1}"),
                    proxy = if route.proxy_cidrs.is_empty() {
                        "—".to_owned()
                    } else {
                        route.proxy_cidrs.join(t!("host.list_separator"))
                    }
                );
                box_el = box_el.child(
                    div()
                        .id(SharedString::from(format!("route-row-{}", route.peer_id)))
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
