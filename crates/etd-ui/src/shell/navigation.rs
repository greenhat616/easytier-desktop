//! Professional-mode destinations from the current host snapshot and local profiles.
use super::MainView;
use crate::{
    i18n::t,
    kit::{
        connected::{self, ConnectedConfig},
        feedback::{Status, fluent_tooltip, status_badge},
        navigation::{InfoBadge, PaneItem, group_header, nav_selection_indicator, navigation_pane},
        ui::{BtnStyle, action_button, keyboard_focus},
    },
    model::{Section, UiModel},
    theme,
};
use etd_app::pro::vm::{NetworkRow, StatusDot, SystemPage};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    base::LogicalStyledExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div, px,
};

pub(super) struct Indicator {
    id: etd_contract::InstanceId,
    from: usize,
    to: usize,
}

impl Indicator {
    fn selected(previous: Option<&Self>, networks: &[NetworkRow], to: usize) -> Self {
        let id = networks[to].id.clone();
        let from = match previous {
            // Reordering the same selection moves its marker with the row.
            Some(prev) if prev.id == id && prev.to != to => to,
            Some(prev) if prev.id == id => prev.from,
            Some(prev) => networks
                .iter()
                .position(|row| row.id == prev.id)
                .unwrap_or(to),
            None => to,
        };
        Self { id, from, to }
    }
}

fn dot(meaning: StatusDot) -> Status {
    match meaning {
        StatusDot::Idle | StatusDot::Stale => Status::Neutral,
        StatusDot::Running => Status::Success,
        StatusDot::Busy => Status::Informational,
        StatusDot::Attention => Status::Caution,
        StatusDot::Error => Status::Critical,
    }
}

fn network_item(
    network: NetworkRow,
    selected: bool,
    compact: bool,
    narrow: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let name = &network.name;
    let source = !compact && (!selected || narrow);
    let title_key = crate::pages::pro::network::title_key(&network.id);
    let origin = title_key.clone();
    let state = if network.saved_only {
        t!("UI3-shell.local_only")
    } else if network.dot == StatusDot::Stale {
        t!("UI3-shell.last_known")
    } else {
        UiModel::condition_label(network.condition)
    };
    let mut accessible = t!(
        "UI3-detail.network.row_summary",
        display_name = name,
        cond_label = state
    );
    if network.simple {
        accessible.push_str(&format!(" · {}", t!("UI3-shell.simple_badge")));
    }
    let count = network
        .peer_count
        .map(|n| t!("UI3-shell.online_count", count = n));
    if let Some(count) = &count {
        accessible.push_str(&format!(" · {count}"));
    }
    let row_id = SharedString::from(format!("instance-row-{}", network.id.0));
    let key = network.id.0.clone();
    let button_id = SharedString::from(format!("btn-select-instance-{}", network.id.0));
    let badge = InfoBadge::Dot(dot(network.dot)).render(
        SharedString::from(format!("network-dot-{}", network.id.0)),
        state.into(),
        cx,
    );
    let hover = theme::subtle_fill_secondary(cx);
    let muted = theme::text_secondary(cx);
    let entity = cx.entity().downgrade();
    let tip: SharedString = accessible.into();
    let mut button = div()
        .id(button_id.clone())
        .test_support()
        .role(Role::Button)
        .aria_label(tip.clone())
        .aria_selected(selected)
        .w_full()
        .h(px(36.))
        .rounded(px(4.))
        .flex_row_dir(cx)
        .items_center()
        .px_3()
        .gap_2()
        .hover(move |el| el.bg(hover))
        .tooltip(fluent_tooltip(tip))
        .on_click(move |_, _, cx| {
            let _ = entity.update(cx, |view, cx| {
                if source {
                    connected::prepare(origin.clone(), ConnectedConfig::Direct, cx);
                }
                view.narrow_detail = true;
                view.controller
                    .select_instance(Some(network.id.clone()), cx);
            });
        })
        .child(badge);
    if network.saved_only {
        button = button.text_color(muted);
    }
    if selected {
        button = button.bg(hover);
    }
    if compact {
        button = button.justify_center();
    } else {
        let name = SharedString::from(network.name);
        let label = if source {
            connected::connected(title_key, move |_, _| {
                div()
                    .truncate()
                    .text_sm()
                    .child(name.clone())
                    .into_any_element()
            })
        } else {
            div().truncate().text_sm().child(name).into_any_element()
        };
        button = button.child(div().flex_1().min_w_0().h(px(20.)).child(label));
        if network.simple {
            button = button.child(status_badge(
                SharedString::from(format!("network-simple-{key}")),
                Status::Neutral,
                t!("UI3-shell.simple_badge"),
                cx,
            ));
        }
        if network.saved_only {
            button = button.child(status_badge(
                SharedString::from(format!("network-local-only-{key}")),
                Status::Neutral,
                state,
                cx,
            ));
        }
        if let Some(count) = count {
            button = button.child(status_badge(
                SharedString::from(format!("network-online-{key}")),
                Status::Neutral,
                count,
                cx,
            ));
        }
    }
    div()
        .id(row_id)
        .test_support()
        .h(px(40.))
        .px_1()
        .py(px(2.))
        .child(keyboard_focus(button_id, move |focus| {
            button.track_focus(focus).into_any_element()
        }))
        .into_any_element()
}

/// The 4 px start/end and 2 px top/bottom item margin (NavigationViewItemButtonMargin
/// 4,2) that network rows apply themselves; the pane has no padding of its own.
fn inset(item: AnyElement) -> AnyElement {
    div().px_1().py(px(2.)).child(item).into_any_element()
}

fn system_item(
    page: SystemPage,
    active: Section,
    cleanup: usize,
    compact: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let (id, label, icon) = match page {
        SystemPage::Logs => (
            "nav-host-logs",
            t!("UI3-shell.host_logs"),
            "fluent/document-text.svg",
        ),
        SystemPage::Cleanup => (
            "nav-reclaim",
            t!("shell.reclaim_report"),
            "fluent/shield.svg",
        ),
        SystemPage::Cores => ("nav-cores", t!("UI3-shell.cores"), "fluent/server.svg"),
        SystemPage::Access => (
            "nav-access",
            t!("UI3-shell.access"),
            "fluent/person-lock.svg",
        ),
        SystemPage::Settings => (
            "pro-settings",
            t!("UI2-settings.settings"),
            "fluent/settings.svg",
        ),
    };
    let section = Section::from(page);
    let entity = cx.entity().downgrade();
    inset(
        PaneItem {
            label: label.into(),
            icon,
            selected: active == section,
            badge: (page == SystemPage::Cleanup && cleanup > 0).then(|| {
                (
                    InfoBadge::Count(cleanup),
                    t!("shell.reclaim_count", reclaim_count = cleanup).into(),
                )
            }),
        }
        .render(
            id,
            compact,
            move |_, cx| {
                let _ = entity.update(cx, |view, cx| {
                    view.narrow_detail = true;
                    view.controller.select_section(section, cx);
                });
            },
            cx,
        ),
    )
}

pub(super) fn pane(
    view: &mut MainView,
    active: Section,
    narrow: bool,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let compact = !narrow && view.sidebar_collapsed;
    let model = view.controller.model.read(cx);
    let vm = model.pro_vm();
    let selected = model.selected_instance.clone();
    let selected_index = vm
        .networks
        .iter()
        .position(|row| active == Section::Instances && Some(&row.id) == selected.as_ref());
    view.nav_indicator = selected_index
        .map(|index| Indicator::selected(view.nav_indicator.as_ref(), &vm.networks, index));
    let mut list = div().relative().flex().flex_col();
    for (index, row) in vm.networks.into_iter().enumerate() {
        list = list.child(network_item(
            row,
            selected_index == Some(index),
            compact,
            narrow,
            cx,
        ));
    }
    if let Some(indicator) = &view.nav_indicator {
        list = list.child(nav_selection_indicator(
            "pro-network-indicator",
            0.,
            if cx.reduce_motion() {
                indicator.to
            } else {
                indicator.from
            },
            indicator.to,
            cx,
        ));
    }
    let mut new_style = BtnStyle::new(ButtonVariant::Ghost, Size::Small)
        .icon("fluent/add.svg")
        .disabled(!view.can_open_editor(cx));
    if compact {
        new_style = new_style.icon_only();
    }
    // A row container keeps the command at its own width, starting where
    // the item labels start, instead of stretching it across the pane.
    let mut new_network = div().px_1().py(px(2.)).flex();
    if compact {
        new_network = new_network.justify_center();
    }
    let new_network = new_network
        .child(action_button(
            "btn-new-network",
            t!("shell.new_network"),
            new_style,
            cx.listener(|view, _, w, cx| view.open_new_editor(w, cx)),
        ))
        .into_any_element();
    let mut body = vec![
        inset(group_header(
            "nav-instances",
            t!("UI3-shell.networks"),
            compact,
            cx,
        )),
        list.into_any_element(),
        new_network,
    ];
    if vm.system_pages.iter().any(|p| *p != SystemPage::Settings) {
        body.push(inset(group_header(
            "nav-system",
            t!("UI3-shell.system"),
            compact,
            cx,
        )));
    }
    for page in vm
        .system_pages
        .into_iter()
        .filter(|p| *p != SystemPage::Settings)
    {
        body.push(system_item(page, active, vm.cleanup_count, compact, cx));
    }
    let footer = div()
        .pb_1()
        .child(system_item(SystemPage::Settings, active, 0, compact, cx))
        .into_any_element();
    let header = div()
        .id("pane-title")
        .test_support()
        .flex_row_dir(cx)
        .h(px(40.))
        .items_center()
        // PaneToggleButton: a 40 px slot inside the 4 px item margin, so the
        // glyph lines up with the item icons in both pane widths.
        .ps(px(4.), cx)
        .children((!narrow).then(|| {
            div()
                .w(px(40.))
                .flex()
                .justify_center()
                .child(action_button(
                    "collapse",
                    if compact {
                        t!("shell.expand_navigation")
                    } else {
                        t!("shell.collapse_navigation")
                    },
                    BtnStyle::new(ButtonVariant::Ghost, Size::Medium)
                        .icon("fluent/navigation.svg")
                        .icon_only(),
                    cx.listener(|view, _, _, cx| {
                        view.sidebar_collapsed = !view.sidebar_collapsed;
                        cx.notify();
                    }),
                ))
        }))
        .children((!compact).then(|| div().px_2().font_semibold().child(t!("shell.title"))));
    let mut pane = div()
        .h_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(theme::chrome_fill(cx, cx.theme().sidebar))
        .child(header)
        .child(div().flex_1().min_h_0().child(navigation_pane(
            "sidebar-nav",
            body,
            footer,
            window,
            cx,
        )));
    if narrow {
        pane = pane.w_full();
    } else {
        pane = pane.flex_shrink_0().w(px(if compact { 48. } else { 248. }));
    }
    pane.into_any_element()
}
