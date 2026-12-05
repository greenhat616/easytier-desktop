//! WinUI layout pieces shown in the Fluent gallery: Expander, vertical and
//! horizontal ScrollViewers with the Fluent scroll bar and the card
//! container. Values come from `Expander_themeresources.xaml`,
//! `Expander.xaml` and `ScrollBar_themeresources.xaml` in microsoft-ui-xaml,
//! cited where used.
//! StackPanel and Grid need no control of their own: the gallery lays them
//! out with flex and grid styles, the way WinUI Gallery demonstrates them.

use gpui_kit::{
    AnyElement, App, Div, ElementId, Hsla, InteractiveElement as _, IntoElement,
    ParentElement as _, Role, ScrollHandle, SharedString, Stateful,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    base::{LogicalStyledExt as _, ObservedElement},
    component::{ActiveTheme as _, Icon, Sizable as _, Size, scroll::Scrollbar},
    div, px,
};

use crate::kit::controls::Handler;
use crate::kit::ui::keyboard_focus;
use crate::theme;

/// `ControlStrongFillColorDefault` (#72000000 / #8BFFFFFF): the scroll bar
/// thumb (ScrollBarThumbFill, ScrollBarPanningThumbBackground).
pub(crate) fn scroll_thumb(cx: &App) -> Hsla {
    theme::winui_brush(cx, 0x00000072, 0xFFFFFF8B)
}

/// The fallback of `AcrylicInAppFillColorDefault` (#F9F9F9 / #2C2C2C,
/// Acrylic.xaml): the scroll bar track while it is expanded.
fn acrylic_in_app_fallback(cx: &App) -> Hsla {
    theme::winui_brush(cx, 0xF9F9F9FF, 0x2C2C2CFF)
}

/// WinUI Expander (Expander.xaml, Expander_themeresources.xaml). The header
/// is one toggle button at least 48 tall (ExpanderMinHeight) with 16 px
/// start padding (ExpanderHeaderPadding 16,0,0,0) on
/// `CardBackgroundFillColorDefault` with a 1 px `CardStrokeColorDefault`
/// border and 4 px corners (ControlCornerRadius). At its end sits a 32×32
/// chevron button (ExpanderChevronButtonSize) with 20,0,8,0 margin
/// (ExpanderChevronMargin) and a 12 px E70D/E70E glyph
/// (ExpanderChevronGlyphSize); pointing at the header fills it with
/// `SubtleFillColorSecondary`, pressing with `…Tertiary`. Open, the header
/// keeps its top corners and the content hangs below on
/// `CardBackgroundFillColorSecondary` with a 1,0,1,1 border
/// (ExpanderContentDownBorderThickness), 16 px padding
/// (ExpanderContentPadding) and the bottom corners.
#[inline(never)]
pub fn expander(
    id: &'static str,
    header: impl Into<SharedString>,
    content: AnyElement,
    expanded: bool,
    on_toggle: Handler,
    cx: &App,
) -> AnyElement {
    expander_items(id, header, vec![content], 0., expanded, on_toggle, cx)
}

/// Stack fields directly inside the expander card rather than nesting another
/// flex column. This matters on the Windows main-thread stack.
#[inline]
pub fn expander_items(
    id: &'static str,
    header: impl Into<SharedString>,
    content: Vec<AnyElement>,
    gap: f32,
    expanded: bool,
    on_toggle: Handler,
    cx: &App,
) -> AnyElement {
    expander_items_described(id, header, None, content, gap, expanded, on_toggle, cx)
}

/// An [`expander_items`] whose header shows `description` as a secondary
/// line under the title (SettingsExpander's Description).
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors expander_items plus one line"
)]
#[inline(never)]
pub fn expander_items_described(
    id: &'static str,
    header: impl Into<SharedString>,
    description: Option<SharedString>,
    content: Vec<AnyElement>,
    gap: f32,
    expanded: bool,
    on_toggle: Handler,
    cx: &App,
) -> AnyElement {
    let header = header.into();
    let stroke = theme::card_stroke(cx);
    let subtle = theme::subtle_fill_secondary(cx);
    let subtle_pressed = theme::subtle_fill_tertiary(cx);
    let fg = cx.theme().foreground;
    let group = SharedString::from(format!("fluent-expander:{id}"));
    let chevron = div()
        .id(SharedString::from(format!("{id}-chevron")))
        .flex_shrink_0()
        .ms(px(20.), cx)
        .me(px(8.), cx)
        .size(px(32.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .justify_center()
        .group_hover(group.clone(), move |s| s.bg(subtle))
        .group_active(group.clone(), move |s| s.bg(subtle_pressed))
        .child(
            Icon::default()
                .path(if expanded {
                    "fluent/chevron-up.svg"
                } else {
                    "fluent/chevron-down.svg"
                })
                .with_size(Size::Size(px(12.)))
                .text_color(fg),
        );
    let head_id = SharedString::from(format!("{id}-header"));
    let mut head = div()
        .id(head_id.clone())
        .test_support()
        .role(Role::Button)
        .aria_label(header.clone())
        .aria_expanded(expanded)
        .group(group)
        .on_click(move |event, window, cx| on_toggle(event, window, cx))
        .w_full()
        .min_h(px(48.))
        .ps(px(16.), cx)
        .border_1()
        .border_color(stroke)
        .bg(theme::card_fill(cx))
        .flex()
        .flex_row()
        .items_center()
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(fg)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .py(px(if description.is_some() { 6. } else { 0. }))
                .child(header)
                .children(description.map(|text| {
                    div()
                        .id(SharedString::from(format!("{id}-summary")))
                        .test_support()
                        .text_size(px(12.))
                        .line_height(px(16.))
                        .text_color(theme::text_secondary(cx))
                        .child(text)
                })),
        )
        .child(chevron);
    head = if expanded {
        head.rounded_t(px(4.))
    } else {
        head.rounded(px(4.))
    };
    let head = keyboard_focus(head_id, move |focus| {
        head.track_focus(focus).into_any_element()
    });
    div()
        .id(id)
        .test_support()
        .w_full()
        .min_w(px(96.))
        .flex()
        .flex_col()
        .child(head)
        .child(crate::kit::motion::expander_content(
            format!("{id}-content-motion"),
            expanded,
            div()
                .id(SharedString::from(format!("{id}-content")))
                .test_support()
                .w_full()
                .p(px(16.))
                .rounded_b(px(4.))
                .border_1()
                .border_t_0()
                .border_color(stroke)
                .bg(theme::card_fill_secondary(cx))
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(fg)
                .flex()
                .flex_col()
                .gap(px(gap))
                .children(content)
                .into_any_element(),
        ))
        .into_any_element()
}

/// A vertical WinUI ScrollViewer with the Fluent scroll bar
/// (ScrollBar_themeresources.xaml). At rest the thumb is a 2 px line
/// (ScrollBarVerticalThumbMinWidth 8 less the 6 px
/// ScrollBarThumbStrokeThickness), 2 px in from the edge
/// (ScrollBarThumbOffset); pointing at the bar widens the track to 12 px
/// (ScrollBarSize) on `AcrylicInAppFillColorDefault` and the thumb to 6 px.
/// The thumb is `ControlStrongFillColorDefault`, 3 px corners
/// (ScrollBarCornerRadius) and at least 30 long
/// (ScrollBarVerticalThumbMinHeight).
#[inline(never)]
pub fn scroll_viewer(
    id: &'static str,
    height: f32,
    content: AnyElement,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    let handle = scroll_handle(id, window, cx);
    scroll_viewer_area(
        id,
        ScrollSize::Height(height),
        &handle,
        div().child(content),
        cx,
    )
    .into_any_element()
}

/// A [`scroll_viewer`] that fills the rest of a flex column instead of
/// taking a fixed height, for content in a resizable window.
pub fn scroll_viewer_fill(
    id: &'static str,
    content: AnyElement,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    let handle = scroll_handle(id, window, cx);
    scroll_viewer_area(id, ScrollSize::Fill, &handle, div().child(content), cx).into_any_element()
}

/// How a [`scroll_viewer_area`] takes its height.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScrollSize {
    /// A fixed height.
    Height(f32),
    /// The rest of a flex column (`flex: 1`, no minimum height).
    Fill,
    /// The whole parent, for a page that is the only child of its frame.
    Full,
    /// As tall as the content, up to the given height (or up to what a
    /// flex column with a maximum height leaves it), then scrolling.
    Fit(Option<f32>),
}

/// The scroll position a [`scroll_viewer_area`] named `id` keeps between
/// frames, for a viewer whose owner holds no [`ScrollHandle`] of its own.
pub fn scroll_handle(
    id: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) -> ScrollHandle {
    let id: SharedString = id.into();
    window
        .use_keyed_state(
            SharedString::from(format!("{id}-fluent-scroll")),
            cx,
            |_, _| ScrollHandle::default(),
        )
        .read(cx)
        .clone()
}

/// The [`scroll_viewer`] behind every variant. `area` is the scrolling
/// element itself: the caller lays it out and fills it, so the viewer adds
/// only its outer frame and the scroll bar, not another level around the
/// content. The outer frame carries `id`; the area is `{id}-area` and the
/// bar `{id}-bar`. The area tracks `handle`: the owner's own (to scroll to
/// a row from elsewhere) or one from [`scroll_handle`]. The frame is
/// returned so the caller can name or size it (`aria_label`, `w`).
#[inline(never)]
pub fn scroll_viewer_area(
    id: impl Into<SharedString>,
    size: ScrollSize,
    handle: &ScrollHandle,
    area: Div,
    cx: &App,
) -> ObservedElement<Stateful<Div>> {
    let id: SharedString = id.into();
    let outer = div().id(id.clone());
    let (outer, area) = match size {
        ScrollSize::Height(height) => (outer.h(px(height)), area.size_full()),
        ScrollSize::Fill => (outer.flex_1().min_h_0(), area.size_full()),
        ScrollSize::Full => (outer.size_full().min_h_0(), area.size_full()),
        ScrollSize::Fit(max) => {
            let outer = outer.flex_auto().min_h_0().flex().flex_col();
            (
                match max {
                    Some(max) => outer.max_h(px(max)),
                    None => outer,
                },
                area.w_full().flex_auto().min_h_0(),
            )
        }
    };
    outer
        .test_support()
        .relative()
        .w_full()
        .child(
            // Only the frame is observed: one level less on deep pages.
            area.id(SharedString::from(format!("{id}-area")))
                .overflow_y_scroll()
                .track_scroll(handle),
        )
        .child(
            div()
                .absolute()
                .inset_0()
                .child(fluent_bar(Scrollbar::vertical(handle), &id, cx)),
        )
}

/// The Fluent scroll bar styling shared by every ScrollViewer here, either
/// axis (ScrollBar_themeresources.xaml: the 2 px rest thumb, the 12 px
/// track and 6 px thumb on hover, 3 px corners, 30 px minimum length).
pub(crate) fn fluent_bar(bar: Scrollbar, id: &SharedString, cx: &App) -> Scrollbar {
    let thumb = scroll_thumb(cx);
    let track = acrylic_in_app_fallback(cx);
    let transparent = gpui_kit::transparent_black();
    bar.id(SharedString::from(format!("{id}-bar")))
        .viewport_from_layout()
        .styles(|s| {
            s.track(|t| t.bg(transparent).width(px(12.)))
                .track_hover(|t| t.bg(track).width(px(12.)))
                .track_active(|t| t.bg(track).width(px(12.)))
                .thumb(|t| {
                    t.bg(thumb)
                        .width(px(2.))
                        .inset(px(2.))
                        .radius(px(3.))
                        .min_length(px(30.))
                })
                .thumb_hover(|t| t.bg(thumb).width(px(6.)).inset(px(3.)))
                .thumb_active(|t| t.bg(thumb).width(px(6.)).inset(px(3.)))
        })
}

/// A horizontal WinUI ScrollViewer (`HorizontalScrollBarVisibility="Auto"`,
/// `VerticalScrollMode="Disabled"`) for content wider than its column, such
/// as a table. The bar is the [`scroll_viewer_area`] bar turned on its side
/// (ScrollBarHorizontalThumbMinHeight / MinWidth match the vertical
/// metrics) and overlays the bottom edge of the content, as WinUI's
/// auto-hiding bars do; it is absent while the content fits. As with
/// [`scroll_viewer_area`], `area` is the scrolling element itself, named
/// `{id}-area`, and the frame `id` is returned for the caller to size.
#[inline(never)]
pub fn scroll_viewer_horizontal(
    id: impl Into<SharedString>,
    handle: &ScrollHandle,
    area: Div,
    cx: &App,
) -> ObservedElement<Stateful<Div>> {
    let id: SharedString = id.into();
    div()
        .id(id.clone())
        .test_support()
        .relative()
        .w_full()
        .min_w_0()
        .child(
            area.id(SharedString::from(format!("{id}-area")))
                .w_full()
                .overflow_x_scroll()
                .track_scroll(handle),
        )
        .child(
            div()
                .absolute()
                .inset_0()
                .child(fluent_bar(Scrollbar::horizontal(handle), &id, cx)),
        )
}

/// A card container as WinUI Gallery draws its sample and content cards:
/// `CardBackgroundFillColorDefault` with a 1 px `CardStrokeColorDefault`
/// border, 8 px corners (OverlayCornerRadius) and 16 px padding (the
/// SettingsCard and ExpanderContentPadding inset). It returns the styled
/// element itself, so the caller lays it out and adds children without a
/// wrapper level.
pub fn card(id: impl Into<ElementId>, cx: &App) -> ObservedElement<Stateful<Div>> {
    div()
        .id(id)
        .test_support()
        .min_w_0()
        .p(px(16.))
        .rounded(px(8.))
        .border_1()
        .border_color(theme::card_stroke(cx))
        .bg(theme::card_fill(cx))
}
