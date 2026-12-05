//! The selected host's route table. A failed refresh can retain the last routes.
use super::network::{
    empty_selection, query_error_for, render_management_unavailable, selected_entry,
};
use crate::{
    i18n::t,
    kit::{
        progress::{empty_state, loading_state},
        table::{Column, LiveTable, Presentation, Row, RowStyle},
        theme_transition::Move,
        ui::{FluentInfoBar, InfoSeverity},
    },
    shell::MainView,
};
use etd_contract::QueryKind;
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, div, px,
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
    let routes = store
        .watched
        .as_ref()
        .filter(|w| w.id == entry.id)
        .and_then(|w| w.routes.as_deref());
    let error = query_error_for(store, &entry.id, QueryKind::Routes);
    let mut body = div()
        .id("page-routes")
        .test_support()
        .aria_label(t!("UI3-detail.network.routes_page"))
        .flex()
        .flex_col()
        .gap_2();
    if routes.is_some() && (error.is_some() || !super::overview::current(store)) {
        body = body.child(
            FluentInfoBar::new(
                "routes-last-snapshot",
                InfoSeverity::Informational,
                t!("UI3-detail.data.last_snapshot"),
            )
            .status()
            .render(cx),
        );
    }
    let failed = error.is_some();
    if let Some(err) = error {
        body = body.child(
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
    let Some(routes) = routes.filter(|r| !r.is_empty()) else {
        let hint = if routes.is_some() {
            Some(empty_state(
                "routes-empty",
                "fluent/arrow-right.svg",
                t!("UI3-detail.network.no_routes_reported"),
                "",
                None,
                cx,
            ))
        } else if !failed {
            Some(loading_state(
                "routes-loading",
                t!("UI3-detail.network.waiting_for_route_table"),
                cx,
            ))
        } else {
            None
        };
        return body.children(hint).into_any_element();
    };
    let columns = [
        (t!("UI3-detail.data.destination"), 160.),
        (t!("UI3-detail.data.ipv4"), 140.),
        (t!("UI3-detail.data.proxy"), 150.),
        (t!("UI3-detail.data.next_hop"), 110.),
        (t!("UI3-detail.data.cost"), 76.),
        (t!("UI3-detail.data.path_latency"), 130.),
    ]
    .into_iter()
    .map(|(label, width)| Column {
        label: label.into(),
        width: px(width),
    })
    .collect();
    let mut styles = Vec::with_capacity(routes.len());
    let rows = routes
        .iter()
        .map(|r| {
            styles.push(RowStyle {
                accent: false,
                leaving: None,
                numeric: vec![
                    None,
                    None,
                    None,
                    Some(r.next_hop_peer_id.into()),
                    Some(r.cost.into()),
                    Some(r.path_latency_us.into()),
                ],
            });
            let destination = if r.hostname.is_empty() {
                format!("#{}", r.peer_id)
            } else {
                format!("{} (#{})", r.hostname, r.peer_id)
            };
            let latency = if r.path_latency_us == 0 {
                "—".into()
            } else {
                t!(
                    "UI3-detail.members.latency",
                    ms = format!("{:.2}", f64::from(r.path_latency_us) / 1000.)
                )
            };
            (
                format!("route-row-{}", r.peer_id).into(),
                Row {
                    cells: vec![
                        destination.into(),
                        if r.ipv4_cidr.is_empty() {
                            "—".into()
                        } else {
                            r.ipv4_cidr.clone().into()
                        },
                        if r.proxy_cidrs.is_empty() {
                            "—".into()
                        } else {
                            r.proxy_cidrs.join(t!("host.list_separator")).into()
                        },
                        format!("#{}", r.next_hop_peer_id).into(),
                        r.cost.to_string().into(),
                        latency.into(),
                    ],
                    details: None,
                },
            )
        })
        .collect();
    body.child(LiveTable {
        id: "routes-table",
        scope: entry.id.0.clone().into(),
        columns,
        rows,
        height: px(routes.len().clamp(1, 10) as f32 * 42.),
        presentation: Presentation {
            columns: vec![
                "destination",
                "ipv4",
                "proxy",
                "next-hop",
                "cost",
                "latency",
            ],
            rows: styles,
            movement: Move::reposition(0),
        },
    })
    .into_any_element()
}
