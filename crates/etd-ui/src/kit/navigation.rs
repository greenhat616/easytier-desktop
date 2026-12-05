//! WinUI NavigationView items with expandable groups, BreadcrumbBar,
//! SelectorBar and TabView, shown in the Fluent gallery. Values come from
//! the NavigationView, BreadcrumbBar, SelectorBar and TabView theme
//! resources and templates in microsoft-ui-xaml, cited where used.

use crate::i18n::t;

use std::rc::Rc;

use gpui_kit::{
    AnyElement, App, ElementId, Hsla, InteractiveElement as _, IntoElement, ParentElement as _,
    Role, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    base::LogicalStyledExt as _,
    component::{ActiveTheme as _, Icon, Sizable as _, Size},
    div, px,
};

use crate::kit::layout::{ScrollSize, scroll_handle, scroll_viewer_area};
use crate::kit::ui::keyboard_focus;
use crate::theme::{self, ControlState};

pub type IndexHandler = Rc<dyn Fn(usize, &mut Window, &mut App)>;

pub(super) fn glyph(path: &'static str, size: f32, color: Hsla) -> Icon {
    Icon::default()
        .path(path)
        .with_size(Size::Size(px(size)))
        .text_color(color)
}

/// `TextFillColorTertiary` (#72000000 / #87FFFFFF): pressed text in
/// BreadcrumbBar and SelectorBar.
fn text_tertiary(cx: &App) -> Hsla {
    theme::winui_brush(cx, 0x00000072, 0xFFFFFF87)
}

/// `DividerStrokeColorDefault` (#0F000000 / #15FFFFFF).
fn divider(cx: &App) -> Hsla {
    theme::winui_brush(cx, 0x0000000F, 0xFFFFFF15)
}

/// One NavigationView item in the left pane (NavigationView_themeresources):
/// at least 36 px tall (NavigationViewItemOnLeftMinHeight) with a 4,2 margin
/// (NavigationViewItemButtonMargin) and 4 px corners; the 16 px icon is
/// centred in the 40 px compact column and the label starts 4 px after it
/// (NavigationViewItemContentPresenterMargin 4,-1,8,-1). Each nesting level
/// indents 31 px (NavigationView.h c_itemIndentation). A group shows the
/// E70D chevron at 8 px (NavigationViewItemExpandedGlyph,
/// NavigationViewItemExpandedGlyphFontSize). Hover and pressed take
/// `SubtleFillColorSecondary` / `Tertiary`; the selected item keeps the
/// secondary fill with a 3×16 accent pill, 2 px corners
/// (NavigationViewSelectionIndicatorWidth/Height/Radius).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn nav_view_item(
    id: impl Into<ElementId>,
    icon: Option<&'static str>,
    label: &'static str,
    depth: usize,
    selected: bool,
    expanded: Option<bool>,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let key = id.clone();
    let fg = cx.theme().foreground;
    let mut item = nav_item_frame(id, SharedString::from(label), depth, selected, cx)
        .on_click(move |_, window, cx| on_click(window, cx))
        .child(
            div()
                .flex_shrink_0()
                .w(px(40.))
                .flex()
                .justify_center()
                .children(icon.map(|i| glyph(i, 16., fg))),
        )
        .child(div().flex_1().min_w_0().ms(px(4.), cx).child(label));
    if let Some(open) = expanded {
        item = item
            .aria_expanded(open)
            .child(div().w(px(32.)).flex().justify_center().child(glyph(
                if open {
                    "fluent/chevron-up.svg"
                } else {
                    "fluent/chevron-down.svg"
                },
                8.,
                fg,
            )));
    }
    keyboard_focus(key, move |focus| item.track_focus(focus).into_any_element())
}

/// The NavigationViewItem surface shared by [`nav_view_item`] and
/// [`nav_view_item_content`]: margin, height, corners, text and the
/// hover, pressed and selected fills.
fn nav_item_frame(
    id: ElementId,
    label: SharedString,
    depth: usize,
    selected: bool,
    cx: &App,
) -> gpui_kit::base::ObservedElement<gpui_kit::Stateful<gpui_kit::Div>> {
    let subtle = theme::subtle_fill_secondary(cx);
    let pressed = theme::subtle_fill_tertiary(cx);
    let item = div()
        .id(id)
        .test_support()
        .role(Role::TreeItem)
        .aria_label(label)
        .aria_selected(selected)
        .relative()
        .mx(px(4.))
        .my(px(2.))
        .min_h(px(36.))
        .rounded(px(4.))
        .flex()
        .flex_row()
        .items_center()
        .ps(px(31. * depth as f32), cx)
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(cx.theme().foreground)
        .hover(move |s| s.bg(subtle))
        .active(move |s| s.bg(pressed));
    if selected { item.bg(subtle) } else { item }
}

/// A [`nav_view_item`] whose parts the caller builds, for an item with live
/// content such as a network: `icon` sits in the 40 px compact column (an
/// [`InfoBadge`] dot, say), `label` after it with the 4 px start margin
/// (`None` in a compact pane, where only the icon shows), and `trailing`
/// after the label with 8 px gaps, as NavigationViewItem's InfoBadge sits at
/// the end of the row. `name` is the accessible name and the tooltip
/// (ToolTipService.ToolTip on the item). The selection pill is the pane's
/// [`nav_selection_indicator`].
#[allow(
    clippy::too_many_arguments,
    reason = "an item's parts; a struct would add a render level"
)]
#[inline(never)]
pub fn nav_view_item_content(
    id: impl Into<ElementId>,
    name: impl Into<SharedString>,
    icon: AnyElement,
    label: Option<AnyElement>,
    trailing: Vec<AnyElement>,
    selected: bool,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let key = id.clone();
    let name = name.into();
    let item = nav_item_frame(id, name.clone(), 0, selected, cx)
        .tooltip(crate::kit::feedback::fluent_tooltip(name))
        .on_click(move |_, window, cx| on_click(window, cx))
        .child(
            div()
                .flex_shrink_0()
                .w(px(40.))
                .flex()
                .justify_center()
                .child(icon),
        )
        .children(label.map(|label| {
            div()
                .flex_1()
                .min_w_0()
                .ms(px(4.), cx)
                .me(px(8.), cx)
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(div().flex_1().min_w_0().child(label))
                .children(trailing)
        }));
    keyboard_focus(key, move |focus| item.track_focus(focus).into_any_element())
}

/// Non-interactive NavigationView section label. Compact panes retain the group semantics.
pub fn group_header(id: &'static str, label: &'static str, compact: bool, cx: &App) -> AnyElement {
    div()
        .id(id)
        .test_support()
        .role(Role::Heading)
        .aria_label(label)
        .px_3()
        .py_1()
        .text_sm()
        .text_color(theme::text_secondary(cx))
        .children((!compact).then_some(label))
        .into_any_element()
}

#[derive(Clone, Copy)]
pub enum InfoBadge {
    Count(usize),
    Dot(crate::kit::feedback::Status),
    Icon(&'static str),
}

impl InfoBadge {
    pub fn render(self, id: impl Into<ElementId>, label: SharedString, cx: &App) -> AnyElement {
        let fg = theme::text_on_accent(cx);
        let pill = div()
            .id(id)
            .test_support()
            .role(Role::Status)
            .aria_label(label)
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded_full()
            .bg(theme::accent_fill(ControlState::Rest, cx))
            .text_color(fg);
        match self {
            Self::Dot(status) => pill
                .size(px(8.))
                .bg(crate::kit::feedback::status_colors(status, cx).0),
            Self::Count(n) => pill
                .min_w(px(18.))
                .min_h(px(18.))
                .px(px(4.))
                .text_size(px(12.))
                .child(n.to_string()),
            Self::Icon(path) => pill.size(px(18.)).child(glyph(path, 12., fg)),
        }
        .into_any_element()
    }
}

/// Navigation command usable in either the scrolling body or the fixed footer.
pub struct PaneItem {
    pub label: SharedString,
    pub icon: &'static str,
    pub selected: bool,
    pub badge: Option<(InfoBadge, SharedString)>,
}

impl PaneItem {
    pub fn render(
        self,
        id: &'static str,
        compact: bool,
        on_click: impl Fn(&mut Window, &mut App) + 'static,
        cx: &App,
    ) -> AnyElement {
        let hover = theme::subtle_fill_secondary(cx);
        let mut item = div()
            .id(id)
            .test_support()
            .role(Role::Button)
            .aria_label(self.label.clone())
            .aria_selected(self.selected)
            .relative()
            .min_h(px(36.))
            .rounded(px(4.))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .py_1()
            .hover(move |s| s.bg(hover))
            .on_click(move |_, window, cx| on_click(window, cx))
            .child(glyph(self.icon, 16., cx.theme().foreground));
        if self.selected {
            item = item.bg(hover).child(
                div()
                    .absolute()
                    .inset_s(px(2.), cx)
                    .w(px(3.))
                    .h(px(16.))
                    .rounded_full()
                    .bg(theme::accent_fill(ControlState::Rest, cx)),
            );
        }
        if !compact {
            item = item.child(div().flex_1().min_w_0().child(self.label));
        }
        if let Some((badge, label)) = self.badge {
            let badge = badge.render((ElementId::from(id), "badge"), label, cx);
            item = if compact {
                item.child(div().absolute().top_0().right_0().child(badge))
            } else {
                item.child(badge)
            };
        }
        keyboard_focus(id, move |f| item.track_focus(f).into_any_element())
    }
}

/// Fill the available height, keeping the footer reachable when groups
/// overflow; the groups scroll in a Fluent [`scroll_viewer_area`].
pub fn navigation_pane(
    id: &'static str,
    body: impl IntoIterator<Item = AnyElement>,
    footer: AnyElement,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    div()
        .id((ElementId::from(id), "pane"))
        .role(Role::Navigation)
        .h_full()
        .flex()
        .flex_col()
        .child(scroll_viewer_area(
            id,
            ScrollSize::Fill,
            &scroll_handle(id, window, cx),
            div().children(body),
            cx,
        ))
        .child(div().flex_shrink_0().child(footer))
        .into_any_element()
}

/// Distance between the tops of two [`nav_view_item`]s: 36 px tall with a
/// 2 px margin above and below (NavigationViewItemOnLeftMinHeight,
/// NavigationViewItemButtonMargin 4,2).
pub const NAV_ITEM_STRIDE: f32 = 40.;

/// The pane's selection indicator, a 3x16 accent pill with 2 px corners
/// (NavigationViewSelectionIndicatorWidth/Height/Radius), 10 px into the
/// item at visible position `to`. Placed absolutely in a pane whose items
/// start `top` px down, 4 px in from its start edge.
///
/// Moving from item `from`, it plays WinUI's indicator animation
/// (NavigationView.cpp PlayIndicatorAnimations, 600 ms): for the first
/// third it stretches from the old item towards the new one on
/// cubic-bezier 0.9,0.1,1,0.2 (c_frame1point1/2), anchored at the old end;
/// for the rest it shrinks into the new item on 0.1,0.9,0.2,1
/// (c_frame2point1/2), anchored at the new end.
pub fn nav_selection_indicator(
    id: &'static str,
    top: f32,
    from: usize,
    to: usize,
    cx: &App,
) -> AnyElement {
    NavIndicator {
        id,
        top,
        from,
        to,
        color: theme::accent_fill(ControlState::Rest, cx),
    }
    .into_any_element()
}

#[derive(IntoElement)]
struct NavIndicator {
    id: &'static str,
    top: f32,
    from: usize,
    to: usize,
    color: Hsla,
}

impl gpui_kit::RenderOnce for NavIndicator {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        use gpui_kit::{Animation, AnimationExt as _, base::animation::cubic_bezier};
        const SIZE: f32 = 16.;
        let Self {
            id,
            top,
            from,
            to,
            color,
        } = self;
        // The pane can remount with the shell still reporting the previous
        // selection. Only start a transition observed by this mounted marker.
        let slide = window.use_keyed_state((ElementId::from(id), "selection"), cx, |_, _| (to, to));
        let (from, to) = slide.update(cx, |slide, cx| {
            if cx.reduce_motion() || from == to {
                *slide = (to, to);
            } else if slide.1 != to {
                *slide = (from, to);
            }
            *slide
        });
        let y = |ix: usize| top + ix as f32 * NAV_ITEM_STRIDE + 2. + 10.;
        let (from_y, to_y) = (y(from), y(to));
        let pill = |top: f32, height: f32| {
            div()
                .id(id)
                .test_support()
                .absolute()
                .inset_s(px(4.), cx)
                .top(px(top))
                .w(px(3.))
                .h(px(height))
                .rounded(px(2.))
                .bg(color)
        };
        if from == to {
            return pill(to_y, SIZE).into_any_element();
        }
        let distance = (to_y - from_y).abs();
        let down = from_y < to_y;
        pill(to_y, SIZE)
            .with_animation(
                SharedString::from(format!("{id}-{from}-{to}")),
                Animation::new(std::time::Duration::from_millis(600)),
                move |el, t| {
                    let (top, height) = if t < 1. / 3. {
                        let grow = cubic_bezier(0.9, 0.1, 1., 0.2)(t * 3.) * distance;
                        if down {
                            (from_y, SIZE + grow)
                        } else {
                            (from_y - grow, SIZE + grow)
                        }
                    } else {
                        let left =
                            (1. - cubic_bezier(0.1, 0.9, 0.2, 1.)((t - 1. / 3.) * 1.5)) * distance;
                        if down {
                            (to_y - left, SIZE + left)
                        } else {
                            (to_y, SIZE + left)
                        }
                    };
                    el.top(px(top)).h(px(height))
                },
            )
            .into_any_element()
    }
}

/// WinUI BreadcrumbBar (BreadcrumbBar.xaml, BreadcrumbBar_themeresources):
/// 14 px items, line height 20, 1,3 padding, `TextFillColorPrimary` that
/// turns `TextFillColorSecondary` on hover and `TextFillColorTertiary`
/// pressed; each is followed by the E974 chevron at 12 px with 2,0 padding
/// (BreadcrumbBarChevronFontSize, BreadcrumbBarChevronPadding). The last
/// item is the current location and is not a button.
#[inline(never)]
pub fn breadcrumb_bar(
    id: &'static str,
    items: &[&'static str],
    on_click: IndexHandler,
    cx: &App,
) -> AnyElement {
    let fg = cx.theme().foreground;
    let hover = theme::text_secondary(cx);
    let pressed = text_tertiary(cx);
    let last = items.len().saturating_sub(1);
    let mut bar = div()
        .id(id)
        .test_support()
        .role(Role::Navigation)
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(fg);
    for (ix, label) in items.iter().enumerate() {
        let item_id = SharedString::from(format!("{id}-{ix}"));
        if ix == last {
            bar = bar.child(
                div()
                    .id(item_id)
                    .test_support()
                    .aria_label(SharedString::from(*label))
                    .px(px(1.))
                    .py(px(3.))
                    .child(*label),
            );
            continue;
        }
        let on_click = on_click.clone();
        let crumb = div()
            .id(item_id.clone())
            .test_support()
            .role(Role::Link)
            .aria_label(SharedString::from(*label))
            .px(px(1.))
            .py(px(3.))
            .rounded(px(4.))
            .hover(move |s| s.text_color(hover))
            .active(move |s| s.text_color(pressed))
            .on_click(move |_, window, cx| on_click(ix, window, cx))
            .child(*label);
        bar = bar
            .child(keyboard_focus(item_id, move |focus| {
                crumb.track_focus(focus).into_any_element()
            }))
            .child(div().px(px(2.)).flex().items_center().child(glyph(
                "fluent/chevron-right.svg",
                12.,
                fg,
            )));
    }
    bar.into_any_element()
}

/// WinUI SelectorBar (SelectorBar.xaml, SelectorBar_themeresources): 0,4
/// padding, items with 12,10,12,7 padding (SelectorBarItemPadding) and 4 px
/// corners, 14 px text that turns `TextFillColorSecondary` on hover and
/// `TextFillColorTertiary` pressed. The selected item shows the accent
/// pill at its bottom centre: 4×3 scaled ×4 to 16×3
/// (SelectorBarItemPillWidth/Height, PillTransform ScaleX 4).
#[inline(never)]
pub fn selector_bar(
    id: &'static str,
    items: &[&'static str],
    selected: usize,
    on_select: IndexHandler,
    cx: &App,
) -> AnyElement {
    keyed_selector_bar(
        id,
        items
            .iter()
            .enumerate()
            .map(|(index, label)| {
                (
                    SharedString::from(format!("{id}-{index}")),
                    SharedString::from(*label),
                )
            })
            .collect(),
        selected,
        on_select,
        cx,
    )
}

/// A SelectorBar whose item identities remain stable when capabilities change.
pub(crate) fn keyed_selector_bar(
    id: &'static str,
    items: Vec<(SharedString, SharedString)>,
    selected: usize,
    on_select: IndexHandler,
    cx: &App,
) -> AnyElement {
    let fg = cx.theme().foreground;
    let hover = theme::text_secondary(cx);
    let pressed = text_tertiary(cx);
    let accent = theme::accent_fill(ControlState::Rest, cx);
    let mut bar = div()
        .id(id)
        .test_support()
        .role(Role::TabList)
        .py(px(4.))
        .flex()
        .flex_row()
        .flex_wrap()
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(fg);
    let count = items.len();
    for (ix, (item_id, label)) in items.into_iter().enumerate() {
        let on_select = on_select.clone();
        let key_select = on_select.clone();
        let is_selected = ix == selected;
        let item = div()
            .id(item_id.clone())
            .test_support()
            .role(Role::Tab)
            .aria_label(label.clone())
            .aria_selected(is_selected)
            .relative()
            .pt(px(10.))
            .pb(px(7.))
            .px(px(12.))
            .rounded(px(4.))
            .hover(move |s| s.text_color(hover))
            .active(move |s| s.text_color(pressed))
            .on_key_down(move |event, window, cx| {
                let target = match event.keystroke.key.as_str() {
                    "left" if ix > 0 => {
                        window.focus_prev(cx);
                        ix - 1
                    }
                    "right" if ix + 1 < count => {
                        window.focus_next(cx);
                        ix + 1
                    }
                    _ => return,
                };
                cx.stop_propagation();
                key_select(target, window, cx);
            })
            .child(label)
            .children(is_selected.then(|| {
                div()
                    .absolute()
                    .bottom_0()
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(div().w(px(16.)).h(px(3.)).rounded(px(1.)).bg(accent))
            }));
        bar = bar.child(keyboard_focus(item_id, move |focus| {
            let target = focus.clone();
            item.track_focus(focus)
                .on_click(move |_, window, cx| {
                    target.focus(window, cx);
                    on_select(ix, window, cx);
                })
                .into_any_element()
        }));
    }
    bar.into_any_element()
}

/// One tab of a [`tab_view`].
pub struct Tab {
    pub label: &'static str,
    pub icon: &'static str,
}

/// WinUI TabView (TabView.xaml, TabView_themeresources): the strip has 8 px
/// top padding (TabViewHeaderPadding); tabs are 100–240 px wide and at least
/// 32 tall (TabViewItemMinWidth/MaxWidth/MinHeight) with 8,3,4,3 padding, a
/// 16 px icon 10 px before 12 px text (TabViewItemHeaderIconSize,
/// HeaderIconMargin, HeaderFontSize) and a 32×24 close button with a 12 px
/// glyph (TabViewItemHeaderCloseButtonWidth/Height, CloseFontSize).
/// Unselected tabs are transparent, `LayerOnMicaBaseAltFillColorSecondary`
/// on hover and `…Default` pressed, divided by 1 px `DividerStrokeColorDefault`
/// lines with 8 px vertical margin (TabViewItemSeparatorMargin). The
/// selected tab is `SolidBackgroundFillColorTertiary` with
/// `CardStrokeColorDefault` on its top and sides, 8 px top corners
/// (OverlayCornerRadius), and joins the content below. The add button is
/// 32×24 with a 12 px glyph (TabViewItemAddButtonWidth/Height/FontSize).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn tab_view(
    id: &'static str,
    tabs: &[Tab],
    selected: usize,
    on_select: IndexHandler,
    on_close: IndexHandler,
    on_add: impl Fn(&mut Window, &mut App) + 'static,
    content: AnyElement,
    cx: &App,
) -> AnyElement {
    let fg = cx.theme().foreground;
    let hover = theme::winui_brush(cx, 0x0000000A, 0xFFFFFF0F);
    let pressed = theme::winui_brush(cx, 0xFFFFFFB3, 0x3A3A3A73);
    let tertiary = crate::kit::dialogs::solid_tertiary(cx);
    let stroke = theme::card_stroke(cx);
    let subtle = theme::subtle_fill_secondary(cx);
    let subtle_pressed = theme::subtle_fill_tertiary(cx);
    let small_button = |bid: SharedString, label: &'static str, glyph_path: &'static str| {
        div()
            .id(bid)
            .test_support()
            .role(Role::Button)
            .aria_label(SharedString::from(label))
            .flex_shrink_0()
            .w(px(32.))
            .h(px(24.))
            .rounded(px(4.))
            .flex()
            .items_center()
            .justify_center()
            .hover(move |s| s.bg(subtle))
            .active(move |s| s.bg(subtle_pressed))
            .child(glyph(glyph_path, 12., fg))
    };
    let mut strip = div()
        .id(SharedString::from(format!("{id}-strip")))
        .test_support()
        .role(Role::TabList)
        .pt(px(8.))
        .flex()
        .flex_row()
        .items_end();
    for (ix, tab) in tabs.iter().enumerate() {
        let is_selected = ix == selected;
        // The divider sits between two unselected tabs.
        if ix > 0 && !is_selected && ix - 1 != selected {
            strip = strip.child(
                div()
                    .border_b_1()
                    .border_color(stroke)
                    .child(div().my(px(8.)).w(px(1.)).h(px(16.)).bg(divider(cx))),
            );
        } else if ix > 0 {
            strip = strip.child(
                div()
                    .self_stretch()
                    .w(px(1.))
                    .border_b_1()
                    .border_color(stroke),
            );
        }
        let tab_id = SharedString::from(format!("{id}-{ix}"));
        let close_id = SharedString::from(format!("{id}-{ix}-close"));
        let on_select = on_select.clone();
        let on_close = on_close.clone();
        let close = small_button(
            close_id.clone(),
            t!("control.close_tab"),
            "fluent/dismiss.svg",
        )
        .on_click(move |_, window, cx| {
            cx.stop_propagation();
            on_close(ix, window, cx)
        });
        let mut header = div()
            .id(tab_id.clone())
            .test_support()
            .role(Role::Tab)
            .aria_label(SharedString::from(tab.label))
            .aria_selected(is_selected)
            .min_w(px(100.))
            .max_w(px(240.))
            .min_h(px(32.))
            .ps(px(8.), cx)
            .pe(px(4.), cx)
            .py(px(3.))
            .rounded_t(px(8.))
            .flex()
            .flex_row()
            .items_center()
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(fg)
            .on_click(move |_, window, cx| on_select(ix, window, cx))
            .child(div().me(px(10.), cx).child(glyph(tab.icon, 16., fg)))
            .child(div().flex_1().min_w_0().truncate().child(tab.label))
            .child(div().ms(px(4.), cx).child(close));
        header = if is_selected {
            header
                .bg(tertiary)
                .border_1()
                .border_b_0()
                .border_color(stroke)
        } else {
            header
                .border_b_1()
                .border_color(stroke)
                .hover(move |s| s.bg(hover))
                .active(move |s| s.bg(pressed))
        };
        strip = strip.child(keyboard_focus(tab_id, move |focus| {
            header.track_focus(focus).into_any_element()
        }));
    }
    let add_id = SharedString::from(format!("{id}-add"));
    let add = small_button(add_id.clone(), t!("control.add_tab"), "fluent/add.svg")
        .on_click(move |_, window, cx| on_add(window, cx));
    strip = strip
        .child(
            div()
                .ps(px(3.), cx)
                .pb(px(3.))
                .border_b_1()
                .border_color(stroke)
                .child(keyboard_focus(add_id, move |focus| {
                    add.track_focus(focus).into_any_element()
                })),
        )
        // The strip's bottom line runs on to the right edge; only the selected
        // tab has none, so it joins the content.
        .child(
            div()
                .flex_1()
                .self_stretch()
                .border_b_1()
                .border_color(stroke),
        );
    div()
        .id(id)
        .test_support()
        .flex()
        .flex_col()
        .child(strip)
        .child(
            div()
                .id(SharedString::from(format!("{id}-content")))
                .test_support()
                .role(Role::TabPanel)
                .p(px(16.))
                .min_h(px(120.))
                .bg(tertiary)
                .border_1()
                .border_t_0()
                .border_color(stroke)
                .rounded_b(px(8.))
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(fg)
                .child(content),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use gpui_kit::{Hsla, TestAppContext, component::ActiveTheme as _};

    use crate::kit::dialogs;
    use crate::kit::feedback::{Status, status_colors};
    use crate::kit::progress::{ProgressState, indicator_color};
    use crate::theme::{self, ControlState, contrast};

    #[gpui_kit::test]
    fn nav_marker_skips_stale_slide_on_mount_and_under_reduced_motion(cx: &mut TestAppContext) {
        use gpui_kit::{
            AppContext as _, Context, IntoElement, ParentElement as _, Render, Styled as _, Window,
            WindowOptions, div, px, test::TestWindowExt as _,
        };
        struct Pane {
            shown: bool,
            from: usize,
            to: usize,
        }
        impl Render for Pane {
            fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
                div().relative().size_full().children(
                    self.shown.then(|| {
                        super::nav_selection_indicator("marker", 0., self.from, self.to, cx)
                    }),
                )
            }
        }
        let (handle, pane) = cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            cx.set_reduce_motion(false);
            gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| {
                cx.new(|_| Pane {
                    shown: true,
                    from: 0,
                    to: 3,
                })
            })
            .unwrap()
        });
        let mut render = |shown, from, to, reduced| {
            cx.update_window(handle, |_, w, cx| {
                cx.set_reduce_motion(reduced);
                pane.update(cx, |pane, cx| {
                    pane.shown = shown;
                    pane.from = from;
                    pane.to = to;
                    cx.notify();
                });
                w.render_frame(cx);
                w.try_find("marker").map(|marker| marker.bounds())
            })
            .unwrap()
        };
        let initial = render(true, 0, 3, false).unwrap();
        assert_eq!(initial.top(), px(12. + 3. * super::NAV_ITEM_STRIDE));
        let reduced = render(true, 3, 1, true).unwrap();
        assert_eq!(reduced.top(), px(12. + super::NAV_ITEM_STRIDE));
        assert_eq!(reduced.size.height, px(16.));
        assert_eq!(render(true, 3, 1, false), Some(reduced));
        assert_eq!(render(false, 3, 1, false), None);
        assert_eq!(render(true, 3, 1, false), Some(reduced));
    }

    /// `top` composited over the opaque `bottom`, as 0xRRGGBB.
    fn over(top: Hsla, bottom: Hsla) -> u32 {
        let (t, b) = (top.to_rgb(), bottom.to_rgb());
        let mix = |a: f32, z: f32| ((a * t.a + z * (1. - t.a)).clamp(0., 1.) * 255.).round() as u32;
        mix(t.r, b.r) << 16 | mix(t.g, b.g) << 8 | mix(t.b, b.b)
    }

    /// Text in the FL5 gallery controls meets WCAG AA (4.5:1) on the fills
    /// it sits on, and the accent selection pills and the scroll bar thumb
    /// reach 3:1 against theirs.
    /// Pressed text (TextFillColorTertiary) is a momentary WinUI state and
    /// disabled text is exempt, so neither is checked.
    #[gpui_kit::test]
    fn fl5_text_and_fills_are_readable_in_both_themes(cx: &mut TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            theme::install_palette(cx);
            for mode in [
                gpui_kit::component::ThemeMode::Light,
                gpui_kit::component::ThemeMode::Dark,
            ] {
                gpui_kit::component::Theme::change(mode, None, cx);
                let fg = cx.theme().foreground;
                let page = cx.theme().background;
                let card = cx.theme().popover;
                let base = dialogs::solid_base(cx);
                let tertiary = dialogs::solid_tertiary(cx);
                let layer = over(dialogs::layer_alt(cx), base);
                let accent = theme::accent_fill(ControlState::Rest, cx);
                for surface in [page, card] {
                    let selected = over(theme::subtle_fill_secondary(cx), surface);
                    let pairs = [
                        ("text on surface", over(fg, surface), over(surface, surface)),
                        (
                            "secondary text",
                            over(theme::text_secondary(cx), surface),
                            over(surface, surface),
                        ),
                        ("selected nav item", over(fg, surface), selected),
                        (
                            "Expander content",
                            over(fg, surface),
                            over(theme::card_fill_secondary(cx), surface),
                        ),
                        (
                            "Expander header",
                            over(fg, surface),
                            over(theme::card_fill(cx), surface),
                        ),
                    ];
                    for (what, text, fill) in pairs {
                        assert!(contrast(text, fill) >= 4.5, "{what} {mode:?}");
                    }
                    assert!(
                        contrast(over(accent, surface), selected) >= 3.,
                        "nav pill {mode:?}"
                    );
                    assert!(
                        contrast(over(accent, surface), over(surface, surface)) >= 3.,
                        "SelectorBar pill {mode:?}"
                    );
                    assert!(
                        contrast(
                            over(crate::kit::layout::scroll_thumb(cx), surface),
                            over(surface, surface)
                        ) >= 3.,
                        "scroll bar thumb {mode:?}"
                    );
                    for state in [
                        ProgressState::Running,
                        ProgressState::Paused,
                        ProgressState::Error,
                    ] {
                        assert!(
                            contrast(
                                over(indicator_color(state, cx), surface),
                                over(surface, surface)
                            ) >= 3.,
                            "{state:?} progress indicator {mode:?}"
                        );
                    }
                    for status in [
                        Status::Success,
                        Status::Caution,
                        Status::Critical,
                        Status::Informational,
                        Status::Neutral,
                    ] {
                        let (dot, fill) = status_colors(status, cx);
                        let fill = over(fill, surface);
                        assert!(
                            contrast(over(fg, surface), fill) >= 4.5,
                            "{status:?} badge text {mode:?}"
                        );
                        // The text carries the status; the coloured dots
                        // still reach 3:1. Neutral's SystemFillColorSolidNeutral
                        // dot is grey on grey by design and is left out.
                        assert!(
                            status == Status::Neutral || contrast(over(dot, surface), fill) >= 3.,
                            "{status:?} badge dot {mode:?}"
                        );
                    }
                }
                for (what, fill) in [
                    ("dialog body", layer),
                    ("dialog buttons", over(base, base)),
                    ("TabView / TeachingTip", over(tertiary, tertiary)),
                ] {
                    assert!(
                        contrast(over(fg, fill_hsla(fill)), fill) >= 4.5,
                        "{what} {mode:?}"
                    );
                }
            }
        });
    }

    fn fill_hsla(rgb: u32) -> Hsla {
        gpui_kit::rgb(rgb).into()
    }
}
