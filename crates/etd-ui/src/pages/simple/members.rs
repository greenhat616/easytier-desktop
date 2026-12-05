//! The room's member list, shared by the lobby and its optional floating window.
use std::{collections::BTreeSet, rc::Rc, time::Instant};

use etd_app::simple::vm::MembersState;
use etd_contract::v1::{ManagementAccess, Node};
use gpui_kit::{
    AnyElement, AnyWindowHandle, App, AppContext as _, Context, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, SharedString, StatefulInteractiveElement as _,
    Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, StyledExt as _},
    div, px, size,
};

use crate::{
    UiController, UiModel,
    i18n::t,
    kit::{
        feedback::copy_button_with,
        layout::card,
        popout,
        progress::{empty_state, loading_state},
        theme_transition::{self, Arrival, DELETE_FADE, Move, leaving_opacity},
        ui::{FluentInfoBar, InfoSeverity},
    },
    vm::simple::other_member_ipv4,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Columns {
    Simple,
    Full,
}

pub(crate) fn open(
    controller: UiController,
    columns: Columns,
    cx: &mut App,
) -> anyhow::Result<AnyWindowHandle> {
    let initial_title = title(controller.model.read(cx), columns);
    let options = popout::window_options(
        &initial_title,
        if columns == Columns::Full {
            px(1020.)
        } else {
            px(420.)
        },
        px(520.),
        size(px(320.), px(240.)),
        cx,
    );
    let (handle, _) = gpui_kit::open_window(options, cx, |window, cx| {
        crate::theme::bind_window(window, cx);
        popout::pin(window);
        cx.new(|cx| {
            cx.observe(&controller.model, |_, _, cx| cx.notify())
                .detach();
            MembersWindow {
                controller,
                columns,
                title: initial_title,
            }
        })
    })?;
    Ok(handle)
}

struct MembersWindow {
    controller: UiController,
    columns: Columns,
    title: String,
}

fn title(model: &UiModel, columns: Columns) -> String {
    match columns {
        Columns::Full => model
            .selected_instance
            .as_ref()
            .and_then(|id| model.store.instance(id))
            .map(|entry| t!("UI3-detail.nodes.room_title", room = entry.display_name()))
            .unwrap_or_else(|| t!("UI3-detail.network.nodes").to_owned()),
        Columns::Simple => model
            .simple_instance
            .as_ref()
            .and_then(|id| model.store.instance(id))
            .and_then(|entry| entry.desired.as_ref()?.spec.as_ref())
            .map(|spec| spec.network_name.as_str())
            .filter(|name| !name.is_empty())
            .map(|room| t!("UI3-detail.members.room_title", room = room))
            .unwrap_or_else(|| t!("UI3-detail.members.title").to_owned()),
    }
}

impl Render for MembersWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let model = self.controller.model.read(cx);
        let pro = self.columns == Columns::Full;
        let current_title = title(model, self.columns);
        if self.title != current_title {
            window.set_window_title(&current_title);
            self.title = current_title;
        }
        let content = if pro {
            crate::pages::pro::nodes::panel(model, cx)
        } else {
            list(&self.controller.model, cx)
        };
        crate::i18n::root()
            .id(if pro {
                "pro-members-window"
            } else {
                "simple-members-window"
            })
            .test_support()
            .aria_label(self.title.clone())
            .size_full()
            .flex()
            .flex_col()
            .bg(popout::surface(cx))
            .text_color(cx.theme().foreground)
            .child(popout::title_bar(
                if pro {
                    "pro-members-title"
                } else {
                    "simple-members-title"
                },
                "fluent/people-community.svg",
                self.title.clone(),
                t!("control.close"),
                Rc::new(|_, window, _| window.remove_window()),
                window,
                cx,
            ))
            .child(crate::kit::layout::scroll_viewer_fill(
                if pro {
                    "pro-members-scroll"
                } else {
                    "simple-members-scroll"
                },
                div().p_3().child(content).into_any_element(),
                window,
                cx,
            ))
    }
}

fn copyable_ip(model: &UiModel, room: &etd_contract::InstanceId) -> Option<String> {
    if model.mode != Some(etd_app::ui_prefs::UiMode::Simple)
        || model.simple_instance.as_ref() != Some(room)
    {
        return None;
    }
    etd_app::simple::tray_model::SimpleTrayModel::derive(&model.store, Some(room)).ip
}

/// The caller owns visibility and tells the bridge when either view needs nodes.
#[inline(never)]
pub(crate) fn list(entity: &gpui_kit::Entity<UiModel>, cx: &App) -> AnyElement {
    let model = entity.read(cx);
    let vm = model.simple_vm();
    let state = vm.members;
    let panel = div()
        .id("simple-members-list")
        .test_support()
        .aria_label(t!("UI3-detail.members.title"))
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_2();
    let panel = if model.store.is_reconnecting() {
        panel.child(
            FluentInfoBar::new(
                "simple-members-stale",
                InfoSeverity::Warning,
                t!("UI3-detail.members.stale"),
            )
            .status()
            .render(cx),
        )
    } else {
        panel
    };
    let own_ip = model
        .simple_instance
        .as_ref()
        .and_then(|id| copyable_ip(model, id).map(|ip| (id.clone(), ip)));
    let panel = panel.children(own_ip.map(|(selected, ip)| {
        let entity = entity.clone();
        card("simple-members-own-ip", cx)
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .min_w_0()
                    .text_base()
                    .font_semibold()
                    .child(t!("UI3-detail.members.my_ip", ip = ip)),
            )
            .child(copy_button_with(
                "simple-members-copy-ip",
                t!("UI3-detail.members.copy_ip"),
                t!("UI3-detail.members.copied"),
                move |cx| {
                    copyable_ip(entity.read(cx), &selected)
                        .filter(|current| *current == ip)
                        .map(Into::into)
                },
            ))
    }));
    let message = match state {
        MembersState::Ready(nodes) => {
            let room = model
                .simple_instance
                .as_ref()
                .map_or("", |id| id.as_str())
                .to_owned()
                .into();
            let show_join_hint = model
                .empty_members_since
                .as_ref()
                .is_some_and(|(id, since)| {
                    Some(id) == model.simple_instance.as_ref()
                        && cx
                            .background_executor()
                            .now()
                            .saturating_duration_since(*since)
                            >= std::time::Duration::from_secs(15)
                });
            return panel
                .child(MemberRows {
                    columns: Columns::Simple,
                    room,
                    nodes,
                    show_join_hint,
                })
                .into_any_element();
        }
        MembersState::Failed(error) => {
            let diagnostic = crate::i18n::host::failure(&error);
            return panel
                .child(
                    FluentInfoBar::new(
                        "simple-members-error",
                        InfoSeverity::Error,
                        diagnostic.summary,
                    )
                    .title(t!("UI3-detail.members.failed"))
                    .details(diagnostic.details)
                    .render(cx),
                )
                .into_any_element();
        }
        MembersState::Disconnected => t!("UI3-detail.members.disconnected"),
        MembersState::Unsupported => t!("UI3-detail.members.unsupported"),
        MembersState::Pending => t!("UI3-detail.members.pending"),
        MembersState::Unavailable => management_reason(
            model
                .simple_instance
                .as_ref()
                .and_then(|id| model.store.instances.get(id))
                .and_then(|entry| entry.status.as_ref())
                .map(|status| status.management()),
        ),
        MembersState::Loading => {
            return panel
                .child(loading_state(
                    "simple-members-loading",
                    t!("UI3-detail.members.loading"),
                    cx,
                ))
                .into_any_element();
        }
    };
    panel
        .child(
            FluentInfoBar::new("simple-members-empty", InfoSeverity::Informational, message)
                .title(t!("UI3-detail.members.title"))
                .status()
                .render(cx),
        )
        .into_any_element()
}

pub(crate) fn management_reason(access: Option<ManagementAccess>) -> &'static str {
    match access {
        Some(ManagementAccess::DenyAll) => t!("UI3-detail.members.denied"),
        Some(ManagementAccess::LifecycleOnly) => t!("UI3-detail.members.lifecycle_only"),
        Some(ManagementAccess::Pending) => t!("UI3-detail.members.pending"),
        _ => t!("UI3-detail.members.unavailable"),
    }
}

pub(crate) fn full_rows(room: &str, nodes: &[Node]) -> AnyElement {
    MemberRows {
        room: room.to_owned().into(),
        columns: Columns::Full,
        nodes: nodes.to_vec(),
        show_join_hint: false,
    }
    .into_any_element()
}

#[derive(IntoElement)]
struct MemberRows {
    columns: Columns,
    room: SharedString,
    nodes: Vec<Node>,
    show_join_hint: bool,
}

#[derive(Clone)]
pub(crate) struct MemberRow {
    pub(crate) node: Node,
    pub(crate) left_at: Option<Instant>,
}

struct MemberMotion {
    initial_members: Option<BTreeSet<u32>>,
    rows: Rc<Vec<MemberRow>>,
    movement: Move,
}

impl MemberMotion {
    fn new() -> Self {
        Self {
            initial_members: None,
            rows: Rc::default(),
            movement: Move::make_room(),
        }
    }

    /// Hold departing rows at their last index until they finish fading.
    /// A node that reappears during the fade immediately becomes live again.
    fn update(&mut self, nodes: Vec<Node>, now: Instant, reduced: bool) {
        if self.initial_members.is_none() {
            self.initial_members = Some(nodes.iter().map(|node| node.peer_id).collect());
        }
        if self.rows.len() == nodes.len()
            && self
                .rows
                .iter()
                .zip(&nodes)
                .all(|(old, new)| old.left_at.is_none() && old.node == *new)
        {
            return;
        }
        let live_ids: BTreeSet<_> = nodes.iter().map(|n| n.peer_id).collect();
        if let Some(initial) = &mut self.initial_members {
            initial.retain(|id| live_ids.contains(id));
        }
        let previous_ids: BTreeSet<_> = self.rows.iter().map(|r| r.node.peer_id).collect();
        let mut leaving = Vec::new();
        let mut closed_gap = false;
        let rows = Rc::make_mut(&mut self.rows);
        for (index, mut row) in rows.drain(..).enumerate() {
            if live_ids.contains(&row.node.peer_id) {
                continue;
            }
            let since = *row.left_at.get_or_insert(now);
            if !reduced && now.saturating_duration_since(since) < DELETE_FADE {
                leaving.push((index, row));
            } else {
                closed_gap = true;
            }
        }
        if closed_gap {
            self.movement = Move::close_gap();
        } else if !live_ids.is_subset(&previous_ids) {
            self.movement = Move::make_room();
        }
        let mut live = nodes.into_iter().map(|node| MemberRow {
            node,
            left_at: None,
        });
        for (index, row) in leaving {
            let before = index.saturating_sub(rows.len());
            rows.extend(live.by_ref().take(before));
            rows.push(row);
        }
        rows.extend(live);
    }
}

impl gpui_kit::RenderOnce for MemberRows {
    fn render(mut self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let motion = window.use_keyed_state(
            (
                gpui_kit::ElementId::Name(self.room.clone()),
                "members-motion",
            ),
            cx,
            |_, _| MemberMotion::new(),
        );
        let full = self.columns == Columns::Full;
        let table = full.then(|| crate::pages::pro::nodes::NodeTable::new(&self.room, window, cx));
        if !full {
            self.nodes.retain(|node| !node.is_self);
        }
        let count = self.nodes.iter().filter_map(other_member_ipv4).count();
        let now = cx.background_executor().now();
        let reduced = cx.reduce_motion();
        motion.update(cx, |motion, _| motion.update(self.nodes, now, reduced));
        if let Some(table) = table {
            let (snapshots, movement) = {
                let state = motion.read(cx);
                if !reduced && state.rows.iter().any(|row| row.left_at.is_some()) {
                    window.request_animation_frame();
                }
                (state.rows.clone(), state.movement)
            };
            return table.render(&snapshots, movement, window, cx);
        }
        let motion = motion.read(cx);
        let heading = t!("UI3-detail.members.online", count = count);
        let mut rows = div().w_full().min_w_0().flex().flex_col();
        rows = rows.gap_2().child(
            div()
                .id("simple-members-count")
                .test_support()
                .aria_label(heading.clone())
                .text_base()
                .font_semibold()
                .child(heading),
        );
        if count == 0 {
            let (id, message) = if self.show_join_hint {
                (
                    "simple-members-join-hint",
                    t!("UI3-detail.members.check_room"),
                )
            } else {
                ("simple-members-waiting", t!("UI3-detail.members.no_peers"))
            };
            rows = rows.child(empty_state(
                id,
                "fluent/people-community.svg",
                message,
                "",
                None,
                cx,
            ));
        }
        for row in motion.rows.iter() {
            let item = member_row(&row.node, cx);
            let key = SharedString::from(format!("members-{}-{}", self.room, row.node.peer_id));
            let item = if reduced {
                item
            } else if let Some(since) = row.left_at {
                window.request_animation_frame();
                let opacity = leaving_opacity(now.saturating_duration_since(since), DELETE_FADE)
                    .unwrap_or(0.);
                div().opacity(opacity).child(item).into_any_element()
            } else if motion
                .initial_members
                .as_ref()
                .is_some_and(|initial| initial.contains(&row.node.peer_id))
            {
                item
            } else {
                theme_transition::arrive(key.clone(), Arrival::Added, item)
            };
            rows = rows.child(if reduced {
                item
            } else {
                theme_transition::reposition(key, motion.movement, item)
            });
        }
        rows.into_any_element()
    }
}

#[inline(never)]
fn member_row(node: &Node, cx: &App) -> AnyElement {
    let name = if node.hostname.trim().is_empty() {
        t!("UI3-detail.members.peer", id = node.peer_id)
    } else {
        node.hostname.clone()
    };
    let address = other_member_ipv4(node).map_or_else(
        || t!("UI3-detail.members.no_address").to_owned(),
        |ip| ip.to_string(),
    );
    let mut metrics = Vec::new();
    if node.latency_us != 0 {
        metrics.push(t!(
            "UI3-detail.members.latency",
            ms = format!("{:.1}", f64::from(node.latency_us) / 1000.)
        ));
    }
    match node.cost {
        1 => metrics.push(t!("UI3-detail.members.direct").to_owned()),
        2.. => metrics.push(t!("UI3-detail.members.relay").to_owned()),
        _ => {}
    }
    // Route-only peers carry no per-link statistics. A default zero on those
    // rows gives no evidence of a loss-free path.
    if (node.loss_rate != 0.0 || !node.tunnels.is_empty()) && (0.0..=1.0).contains(&node.loss_rate)
    {
        metrics.push(t!(
            "UI3-detail.members.loss",
            percent = format!("{:.1}", node.loss_rate * 100.)
        ));
    }
    let metrics = metrics.join(" · ");
    let secondary = crate::theme::text_secondary(cx);
    let content = div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_sm()
                        .font_semibold()
                        .child(name.clone()),
                )
                .child(div().text_xs().text_color(secondary).child(address.clone())),
        )
        .children(
            (!metrics.is_empty())
                .then(|| div().text_xs().text_color(secondary).child(metrics.clone())),
        )
        .into_any_element();
    let id = SharedString::from(format!("simple-member-{}", node.peer_id));
    let label = [name, address, metrics]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(t!("host.list_separator"));
    popout::list_view_item(id, label, content, cx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{TestAppContext, WindowOptions, test::TestWindowExt as _};
    use std::time::Duration;

    struct Room(Vec<u32>);
    impl Render for Room {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let nodes = self
                .0
                .iter()
                .map(|id| Node {
                    peer_id: *id,
                    ..Default::default()
                })
                .collect();
            MemberRows {
                room: "test-room".into(),
                columns: Columns::Simple,
                nodes,
                show_join_hint: false,
            }
        }
    }

    #[test]
    fn only_peers_present_on_first_mount_skip_arrival() {
        let mut motion = MemberMotion::new();
        let now = Instant::now();
        let peers = |ids: &[u32]| {
            ids.iter()
                .map(|id| Node {
                    peer_id: *id,
                    ..Default::default()
                })
                .collect()
        };
        motion.update(peers(&[1, 2]), now, false);
        assert_eq!(motion.initial_members, Some(BTreeSet::from([1, 2])));
        motion.update(peers(&[2, 3]), now, false);
        assert_eq!(motion.initial_members, Some(BTreeSet::from([2])));
        motion.update(peers(&[1, 2, 3]), now, false);
        assert_eq!(motion.initial_members, Some(BTreeSet::from([2])));
    }

    #[gpui_kit::test]
    fn departed_peer_fades_before_neighbors_close_the_gap(cx: &mut TestAppContext) {
        let (handle, room) = cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            cx.set_reduce_motion(false);
            gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| {
                cx.new(|_| Room(vec![1, 2]))
            })
            .unwrap()
        });
        let step = |cx: &mut TestAppContext, millis: u64| {
            for _ in 0..millis / 50 {
                cx.executor().advance_clock(Duration::from_millis(50));
                cx.run_until_parked();
                cx.update_window(handle, |_, w, cx| w.render_frame(cx))
                    .unwrap();
            }
        };
        let top = |cx: &mut TestAppContext, id: &'static str| {
            cx.update_window(handle, |_, w, cx| {
                w.render_frame(cx);
                w.find(id).bounds().top()
            })
            .unwrap()
        };
        let replace = |cx: &mut TestAppContext, peers: Vec<u32>| {
            cx.update(|cx| {
                room.update(cx, |room, cx| {
                    room.0 = peers;
                    cx.notify();
                })
            });
            cx.update_window(handle, |_, w, cx| w.render_frame(cx))
                .unwrap();
        };
        let first = top(cx, "simple-member-1");
        let second = top(cx, "simple-member-2");
        assert!(second > first);
        step(cx, 850);
        replace(cx, vec![2]);
        step(cx, 50);
        cx.update_window(handle, |_, w, _| {
            assert!(w.try_find("simple-member-1").is_some())
        })
        .unwrap();
        step(cx, 100);
        cx.update_window(handle, |_, w, _| {
            assert!(w.try_find("simple-member-1").is_none())
        })
        .unwrap();
        assert_eq!(top(cx, "simple-member-2"), second);
        step(cx, 650);
        assert_eq!(top(cx, "simple-member-2"), first);

        replace(cx, vec![1, 2]);
        step(cx, 150);
        let moving = top(cx, "simple-member-2");
        assert!(first < moving && moving < second);
        step(cx, 450);
        assert_eq!(top(cx, "simple-member-2"), second);

        cx.update(|cx| cx.set_reduce_motion(true));
        replace(cx, vec![2]);
        cx.update_window(handle, |_, w, _| {
            assert!(w.try_find("simple-member-1").is_none())
        })
        .unwrap();
        assert_eq!(top(cx, "simple-member-2"), first);
    }
}
