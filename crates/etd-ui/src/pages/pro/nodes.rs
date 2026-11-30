//! Full node projection shared by the Professional tab and floating window.

use super::network::{query_error_for, render_management_unavailable, selected_entry};
use crate::kit::theme_transition::Move;
use crate::{
    UiModel,
    i18n::t,
    kit::{
        controls::fluent_checkbox,
        motion,
        table::{self, LiveTable, Presentation, RowStyle},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    pages::simple::members,
    shell::MainView,
    theme,
};
use etd_contract::{QueryKind, capability, v1::Node};
use gpui_kit::{
    AnyElement, App, Bounds, Context, ElementId, Entity, InteractiveElement as _, IntoElement as _,
    ParentElement as _, Pixels, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    base::CheckboxState,
    canvas,
    component::{Size, button::ButtonVariant},
    div, px,
};
use std::collections::BTreeSet;

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    panel(view.controller.model.read(cx), cx)
}

#[inline(never)]
pub(crate) fn panel(model: &UiModel, cx: &App) -> AnyElement {
    let page = div()
        .id("page-nodes")
        .test_support()
        .aria_label(t!("UI3-detail.network.nodes_page"))
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_2();
    let store = &model.store;
    let Some(entry) = selected_entry(model) else {
        return page
            .child(t!("UI3-detail.network.select_hint"))
            .into_any_element();
    };
    if store.session_host_exited || store.unverified_host.is_some() {
        return page
            .child(t!("UI3-detail.members.unavailable"))
            .into_any_element();
    }
    if !store.has_capability(capability::QUERY_NODES) {
        return page
            .child(t!("UI3-detail.members.unsupported"))
            .into_any_element();
    }
    if !entry.management_available() {
        return render_management_unavailable("page-nodes", entry, cx);
    }
    let mut page = page;
    if store.is_reconnecting() {
        page = page.child(
            FluentInfoBar::new(
                "pro-members-stale",
                InfoSeverity::Warning,
                t!("UI3-detail.members.stale"),
            )
            .status()
            .render(cx),
        );
    }
    if let Some(err) = query_error_for(store, &entry.id, QueryKind::Nodes) {
        page = page.child(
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
    match store
        .watched
        .as_ref()
        .filter(|w| w.id == entry.id)
        .and_then(|w| w.nodes.as_deref())
    {
        Some(nodes) => page
            .child(members::full_rows(entry.id.as_str(), nodes))
            .into_any_element(),
        None => page
            .child(
                div()
                    .text_sm()
                    .text_color(theme::text_secondary(cx))
                    .child(t!("UI3-detail.network.waiting_for_node_data")),
            )
            .into_any_element(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Column {
    Name,
    Ipv4,
    Ipv6,
    Latency,
    Loss,
    Path,
    Tunnels,
    Nat,
    Traffic,
    Version,
    Id,
}
use Column::*;

const COLUMNS: [Column; 11] = [
    Name, Ipv4, Ipv6, Latency, Loss, Path, Tunnels, Nat, Traffic, Version, Id,
];

impl Column {
    fn metadata(self) -> (&'static str, &'static str, f32) {
        match self {
            Name => ("name", t!("UI3-detail.nodes.name"), 134.),
            Ipv4 => ("ipv4", t!("UI3-detail.nodes.ipv4"), 110.),
            Ipv6 => ("ipv6", t!("UI3-detail.nodes.ipv6"), 92.),
            Latency => ("latency", t!("UI3-detail.nodes.latency"), 64.),
            Loss => ("loss", t!("UI3-detail.nodes.loss"), 54.),
            Path => ("path", t!("UI3-detail.nodes.path"), 83.),
            Tunnels => ("tunnels", t!("UI3-detail.nodes.tunnels"), 68.),
            Nat => ("nat", t!("UI3-detail.nodes.nat"), 88.),
            Traffic => ("traffic", t!("UI3-detail.nodes.traffic"), 128.),
            Version => ("version", t!("UI3-detail.nodes.version"), 64.),
            Id => ("id", t!("UI3-detail.nodes.id"), 80.),
        }
    }

    fn auto_hide(self, narrow: bool) -> bool {
        narrow && matches!(self, Ipv6 | Version | Id)
    }

    fn numeric(self, n: &Node) -> Option<u64> {
        Some(match self {
            Latency => n.latency_us.into(),
            Loss => n.loss_rate.clamp(0., 1.).to_bits(),
            Path => n.cost.into(),
            Traffic => n.rx_bytes,
            Id => n.peer_id.into(),
            _ => return None,
        })
    }

    fn value(self, n: &Node) -> String {
        match self {
            Name => {
                let mut name = if n.hostname.is_empty() {
                    t!("UI3-detail.members.peer", id = n.peer_id)
                } else {
                    n.hostname.clone()
                };
                if n.is_self {
                    name.push_str(t!("UI3-detail.network.self"));
                }
                return name;
            }
            Ipv4 if !n.ipv4_cidr.is_empty() => return n.ipv4_cidr.clone(),
            Ipv6 if !n.ipv6_cidr.is_empty() => return n.ipv6_cidr.clone(),
            Latency if n.latency_us > 0 => {
                return t!(
                    "UI3-detail.members.latency",
                    ms = format!("{:.1}", f64::from(n.latency_us) / 1000.)
                );
            }
            Loss if (!n.tunnels.is_empty() || n.loss_rate != 0.)
                && (0.0..=1.).contains(&n.loss_rate) =>
            {
                return t!(
                    "UI3-detail.nodes.percent",
                    value = format!("{:.1}", n.loss_rate * 100.)
                );
            }
            Path if n.cost == 1 => return t!("UI3-detail.members.direct").to_owned(),
            Path if n.cost > 1 => return t!("UI3-detail.nodes.relay_cost", cost = n.cost),
            Tunnels if !n.tunnels.is_empty() => return n.tunnels.join(t!("host.list_separator")),
            Nat if !n.nat_type.is_empty() => return n.nat_type.clone(),
            Traffic if n.rx_bytes != 0 || n.tx_bytes != 0 || !n.tunnels.is_empty() => {
                return t!(
                    "UI3-detail.nodes.byte_pair",
                    rx = super::traffic::format_bytes(n.rx_bytes),
                    tx = super::traffic::format_bytes(n.tx_bytes)
                );
            }
            Version if !n.version.is_empty() => return n.version.clone(),
            Id => return n.peer_id.to_string(),
            _ => {}
        }
        t!("UI3-detail.nodes.missing").to_owned()
    }
}

#[derive(Default)]
struct TableState {
    columns_open: bool,
    narrow: bool,
    hidden: BTreeSet<Column>,
}

/// The room scopes expansion and transient row state. Each surface owns its
/// viewport and column preferences, even if both are displaying the same poll.
pub(crate) struct NodeTable {
    room: SharedString,
    state: Entity<TableState>,
    visible: Vec<Column>,
}

impl NodeTable {
    pub(crate) fn new(room: &SharedString, window: &mut Window, cx: &mut App) -> Self {
        let narrow = window.viewport_size().width < px(850.);
        let state = window.use_keyed_state(
            (ElementId::Name(room.clone()), "node-table"),
            cx,
            move |_, _| TableState {
                narrow,
                ..Default::default()
            },
        );
        let prefs = state.read(cx);
        let visible = COLUMNS
            .into_iter()
            .filter(|col| !col.auto_hide(narrow || prefs.narrow) && !prefs.hidden.contains(col))
            .collect();
        Self {
            room: room.clone(),
            state,
            visible,
        }
    }

    #[inline(never)]
    pub(crate) fn render(
        &self,
        snapshots: &[members::MemberRow],
        movement: Move,
        window: &mut Window,
        cx: &mut App,
    ) -> AnyElement {
        let mut rows = Vec::with_capacity(snapshots.len());
        let mut styles = Vec::with_capacity(snapshots.len());
        for row in snapshots {
            let node = &row.node;
            let cells = self
                .visible
                .iter()
                .map(|c| SharedString::from(c.value(node)))
                .collect();
            let mut fields = COLUMNS
                .iter()
                .map(|c| {
                    t!(
                        "UI3-detail.nodes.field",
                        label = c.metadata().1,
                        value = c.value(node)
                    )
                })
                .collect::<Vec<_>>();
            fields.push(t!("UI3-detail.nodes.connection_detail_unavailable").to_owned());
            rows.push((
                format!("node-row-{}", node.peer_id).into(),
                table::Row {
                    cells,
                    details: Some(fields.join(" · ").into()),
                },
            ));
            styles.push(RowStyle {
                accent: node.is_self,
                leaving: row.left_at,
                numeric: self.visible.iter().map(|c| c.numeric(node)).collect(),
            });
        }
        let columns = self
            .visible
            .iter()
            .map(|c| {
                let (_, label, width) = c.metadata();
                table::Column {
                    label: label.into(),
                    width: px(width),
                }
            })
            .collect();
        let height = (window.viewport_size().height - px(120.))
            .clamp(px(90.), px(430.))
            .min(px(58. + snapshots.len().min(12) as f32 * 44.))
            .max(px(60.));
        let table = LiveTable {
            id: "nodes-table",
            scope: self.room.clone(),
            columns,
            rows,
            height,
            presentation: Presentation {
                columns: self.visible.iter().map(|c| c.metadata().0).collect(),
                rows: styles,
                movement,
            },
        };
        self.layout(table.into_any_element(), snapshots.is_empty(), cx)
    }

    #[inline(never)]
    fn layout(&self, table: AnyElement, empty: bool, cx: &App) -> AnyElement {
        let state = self.state.clone();
        let prefs = state.read(cx);
        let show_cols = prefs.columns_open;
        let mut chooser = div().flex().flex_row().flex_wrap().gap_3();
        for col in COLUMNS
            .into_iter()
            .filter(|c| *c != Name && !c.auto_hide(prefs.narrow))
        {
            let (id, label, _) = col.metadata();
            let checked = if prefs.hidden.contains(&col) {
                CheckboxState::Unchecked
            } else {
                CheckboxState::Checked
            };
            let state = self.state.clone();
            chooser = chooser.child(fluent_checkbox(
                SharedString::from(format!("nodes-toggle-{id}")),
                label,
                checked,
                false,
                move |check, window, cx| {
                    state.update(cx, |s, _| {
                        if *check == CheckboxState::Checked {
                            s.hidden.remove(&col);
                        } else {
                            s.hidden.insert(col);
                        }
                    });
                    window.refresh();
                },
                cx,
            ));
        }
        let toolbar = div().flex().flex_row().child(action_button(
            "nodes-columns",
            t!("UI3-detail.nodes.columns"),
            BtnStyle::new(ButtonVariant::Secondary, Size::Small),
            move |_, window, cx| {
                state.update(cx, |s, _| s.columns_open = !s.columns_open);
                window.refresh();
            },
        ));
        let state = self.state.clone();
        // Measure the content slot. A sidebar or scroll gutter can leave much
        // less room than the outer window's viewport.
        let probe = canvas(
            move |bounds: Bounds<Pixels>, window, cx| {
                let narrow = bounds.size.width < px(850.);
                if state.read(cx).narrow != narrow {
                    state.update(cx, |s, _| s.narrow = narrow);
                    window.request_animation_frame();
                }
            },
            |_, _, _, _| {},
        )
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h(px(1.));
        div()
            .relative()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(toolbar)
            .child(motion::expander_content(
                "node-column-options",
                show_cols,
                chooser.into_any_element(),
            ))
            .child(table)
            .children(empty.then(|| {
                div()
                    .text_sm()
                    .text_color(theme::text_secondary(cx))
                    .child(t!("UI3-detail.network.no_peer_nodes_reported"))
            }))
            .child(probe)
            .into_any_element()
    }
}
