//! WinUI-style controls shown in the Fluent gallery: SettingsCard,
//! SettingsExpander, CheckBox, RadioButtons, ToggleButton, DropDownButton,
//! SplitButton, ComboBox, Slider and NumberBox.
//!
//! Every colour, size and spacing comes from the WinUI theme resources
//! (microsoft-ui-xaml `controls/dev/**/*_themeresources.xaml`) or from the
//! Windows Community Toolkit SettingsControls, cited where it is used. Like
//! [`super::ui`], each builder is `#[inline(never)]` and returns an
//! [`AnyElement`] so debug stack frames stay small.

use crate::i18n::t;

use std::{cell::Cell, rc::Rc};

use gpui_kit::{
    AnyElement, App, BoxShadow, ClickEvent, ElementId, Entity, FocusHandle, Hsla,
    InteractiveElement, IntoElement, KeyDownEvent, ParentElement as _, RenderOnce, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Toggled,
    Window, anchored,
    base::{
        Checkbox as BaseCheckbox, CheckboxState, LogicalStyledExt as _, Radio as BaseRadio,
        RadioGroup, Slider as BaseSlider, SliderIndicator, SliderThumb, SliderTrack,
    },
    component::{
        ActiveTheme as _, Icon, Sizable as _, Size, button::ButtonVariant, input::InputState,
        slider::SliderState,
    },
    deferred, div, point, px, relative,
};

use crate::kit::motion::{PopupKind, PopupMotion};
use crate::kit::ui::{BtnStyle, action_button, keyboard_focus};
use crate::theme::{self, ControlState};

pub type Handler = Rc<dyn Fn(&ClickEvent, &mut Window, &mut App)>;
pub(crate) type DismissHandler = Rc<dyn Fn(&mut Window, &mut App)>;

fn icon(path: &'static str, size: f32, color: Hsla) -> Icon {
    Icon::default()
        .path(path)
        .with_size(Size::Size(px(size)))
        .text_color(color)
}

/// BodyTextBlockStyle 14/20.
fn body(text: impl Into<SharedString>) -> gpui_kit::Div {
    div()
        .text_size(px(14.))
        .line_height(px(20.))
        .child(text.into())
}

/// CaptionTextBlockStyle 12/16 in `TextFillColorSecondary`.
fn caption(text: impl Into<SharedString>, cx: &App) -> gpui_kit::Div {
    div()
        .text_size(px(12.))
        .line_height(px(16.))
        .text_color(theme::text_secondary(cx))
        .child(text.into())
}

/// Header icon, title and description shared by SettingsCard and the
/// SettingsExpander header (SettingsCard.xaml: SettingsCardHeaderIconMaxSize
/// 20, SettingsCardHeaderIconMargin 2,0,20,0, header panel margin 0,0,24,0).
fn settings_header(
    icon_path: Option<&'static str>,
    header: SharedString,
    description: Option<SharedString>,
    cx: &App,
) -> gpui_kit::Div {
    let fg = cx.theme().foreground;
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_row()
        .items_center()
        .children(icon_path.map(|path| {
            div()
                .flex_shrink_0()
                .ms(px(2.), cx)
                .me(px(20.), cx)
                .child(icon(path, 20., fg))
        }))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .me(px(24.), cx)
                .flex()
                .flex_col()
                .child(body(header).text_color(fg))
                .children(description.map(|d| caption(d, cx))),
        )
}

/// Community Toolkit SettingsCard: MinHeight 68, padding 16, corner 4,
/// `CardBackgroundFillColorDefault` with `CardStrokeColorDefault`. A clickable
/// card turns `ControlFillColorSecondary` on hover and `ControlFillColorTertiary`
/// when pressed, and shows a 13 px chevron 14 px after the content
/// (SettingsCardActionIconMaxSize, SettingsCardActionIconMargin).
#[inline(never)]
pub fn settings_card(
    id: impl Into<ElementId>,
    icon_path: Option<&'static str>,
    header: impl Into<SharedString>,
    description: Option<&'static str>,
    content: Option<AnyElement>,
    on_click: Option<Handler>,
    cx: &App,
) -> AnyElement {
    let header = header.into();
    let id = id.into();
    let key = id.clone();
    let hover = theme::control_fill(ControlState::Hover, cx);
    let pressed = theme::control_fill(ControlState::Pressed, cx);
    let mut card = div()
        .id(id)
        .test_support()
        .aria_label(header.clone())
        .w_full()
        .min_h(px(68.))
        .p(px(16.))
        .rounded(px(4.))
        .border_1()
        .border_color(theme::card_stroke(cx))
        .bg(theme::card_fill(cx))
        .flex()
        .flex_row()
        .items_center()
        .child(settings_header(
            icon_path,
            header,
            description.map(SharedString::from),
            cx,
        ))
        .children(content.map(|c| div().flex_shrink_0().child(c)));
    let Some(handler) = on_click else {
        return card.into_any_element();
    };
    card = card
        .role(Role::Button)
        .hover(move |s| s.bg(hover))
        .active(move |s| s.bg(pressed))
        .on_click(move |event, window, cx| handler(event, window, cx))
        .child(div().flex_shrink_0().ms(px(14.), cx).child(icon(
            "fluent/chevron-right.svg",
            13.,
            cx.theme().foreground,
        )));
    keyboard_focus(key, move |focus| card.track_focus(focus).into_any_element())
}

/// One row inside an open SettingsExpander (SettingsExpander.xaml item
/// style): MinHeight 52, padding 58,8,44,8, a 1 px top divider in
/// `CardStrokeColorDefault`, no corner radius.
#[inline(never)]
pub fn settings_expander_item(
    id: impl Into<ElementId>,
    header: impl Into<SharedString>,
    description: Option<&'static str>,
    content: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
    let header = header.into();
    div()
        .id(id)
        .test_support()
        .aria_label(header.clone())
        .w_full()
        .min_h(px(52.))
        .ps(px(58.), cx)
        .pe(px(44.), cx)
        .py(px(8.))
        .border_t_1()
        .border_color(theme::card_stroke(cx))
        .flex()
        .flex_row()
        .items_center()
        .child(settings_header(
            None,
            header,
            description.map(SharedString::from),
            cx,
        ))
        .children(content.map(|c| div().flex_shrink_0().child(c)))
        .into_any_element()
}

/// Community Toolkit SettingsExpander: the header is a SettingsCard with
/// padding 16,16,4,16 and a 32×32 chevron button (SettingsExpanderHeaderPadding,
/// SettingsExpanderChevronButtonWidth/Height) with an 8 px end margin
/// (SettingsExpander.xaml ExpandCollapseChevronBorder Margin 0,0,8,0). The
/// whole header is the toggle button; pointing at it fills the chevron with
/// `ExpanderChevron*Background` (SubtleFill transparent / secondary /
/// tertiary). Controls in the header keep their own presses. Open, the
/// header keeps only its top corners and the items sit on
/// `ExpanderContentBackground` = `CardBackgroundFillColorSecondary`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn settings_expander(
    id: &'static str,
    icon_path: Option<&'static str>,
    header: impl Into<SharedString>,
    description: Option<&'static str>,
    content: Option<AnyElement>,
    expanded: bool,
    on_toggle: Handler,
    items: Vec<AnyElement>,
    cx: &App,
) -> AnyElement {
    let header = header.into();
    let stroke = theme::card_stroke(cx);
    let subtle = theme::subtle_fill_secondary(cx);
    let subtle_pressed = theme::subtle_fill_tertiary(cx);
    let group = SharedString::from(format!("settings-expander:{id}"));
    let chevron = div()
        .id(SharedString::from(format!("{id}-chevron")))
        .test_support()
        .flex_shrink_0()
        .ms(px(8.), cx)
        .me(px(8.), cx)
        .size(px(32.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .justify_center()
        .group_hover(group.clone(), move |s| s.bg(subtle))
        .group_active(group.clone(), move |s| s.bg(subtle_pressed))
        .child(icon(
            if expanded {
                "fluent/chevron-up.svg"
            } else {
                "fluent/chevron-down.svg"
            },
            12.,
            cx.theme().foreground,
        ));
    let head_id = SharedString::from(format!("{id}-header"));
    let mut head = div()
        .id(head_id.clone())
        .test_support()
        .role(Role::Button)
        .aria_label(SharedString::from(if expanded {
            t!("control.collapse_header", header = header)
        } else {
            t!("control.expand_header", header = header)
        }))
        .aria_expanded(expanded)
        .group(group)
        .on_click(move |event, window, cx| on_toggle(event, window, cx))
        .w_full()
        .min_h(px(68.))
        .pt(px(16.))
        .pb(px(16.))
        .ps(px(16.), cx)
        .pe(px(4.), cx)
        .border_1()
        .border_color(stroke)
        .bg(theme::card_fill(cx))
        .flex()
        .flex_row()
        .items_center()
        .child(settings_header(
            icon_path,
            header.clone(),
            description.map(SharedString::from),
            cx,
        ))
        .children(content.map(|c| {
            div()
                .flex_shrink_0()
                .on_mouse_down(gpui_kit::MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation()
                })
                .child(c)
        }))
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
        .aria_label(header)
        .w_full()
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
                .rounded_b(px(4.))
                .border_1()
                .border_t_0()
                .border_color(stroke)
                .bg(theme::card_fill_secondary(cx))
                .flex()
                .flex_col()
                .children(items)
                .into_any_element(),
        ))
        .into_any_element()
}

/// WinUI CheckBox (CheckBox_themeresources.xaml): a 20 px box (CheckBoxSize)
/// with 4 px corners and a 1 px border, 12 px glyph (CheckBoxGlyphSize),
/// 32 px tall (CheckBoxHeight), label 8 px after the box (CheckBoxPadding
/// 8,5,0,0). Unchecked: `ControlAltFillColor*` fill and
/// `ControlStrongStrokeColorDefault` stroke; checked or indeterminate:
/// `AccentFillColor*` with a `TextOnAccentFillColorPrimary` glyph.
#[inline(never)]
pub fn fluent_checkbox(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    state: CheckboxState,
    disabled: bool,
    on_change: impl Fn(&CheckboxState, &mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let label = label.into();
    let on = state != CheckboxState::Unchecked;
    let group = SharedString::from(format!("fluent-checkbox:{id:?}"));
    let (rest, hover, pressed) = if disabled {
        let d = ControlState::Disabled;
        if on {
            (
                theme::accent_fill(d, cx),
                theme::accent_fill(d, cx),
                theme::accent_fill(d, cx),
            )
        } else {
            (
                theme::control_alt_fill(d, cx),
                theme::control_alt_fill(d, cx),
                theme::control_alt_fill(d, cx),
            )
        }
    } else if on {
        (
            theme::accent_fill(ControlState::Rest, cx),
            theme::accent_fill(ControlState::Hover, cx),
            theme::accent_fill(ControlState::Pressed, cx),
        )
    } else {
        (
            theme::control_alt_fill(ControlState::Rest, cx),
            theme::control_alt_fill(ControlState::Hover, cx),
            theme::control_alt_fill(ControlState::Pressed, cx),
        )
    };
    let stroke = if disabled {
        theme::control_strong_stroke_disabled(cx)
    } else if on {
        rest
    } else {
        theme::control_strong_stroke(cx)
    };
    let glyph = match state {
        CheckboxState::Checked => Some("fluent/checkmark.svg"),
        CheckboxState::Indeterminate => Some("fluent/subtract.svg"),
        CheckboxState::Unchecked => None,
    };
    // CheckBoxCheckGlyphForeground{Checked,Indeterminate}Disabled is
    // TextOnAccentFillColorDisabled.
    let glyph_color = if disabled {
        theme::text_on_accent_disabled(cx)
    } else {
        theme::text_on_accent(cx)
    };
    let mut boxed = div()
        .id("fluent-checkbox-box")
        .test_support()
        .flex_shrink_0()
        .size(px(20.))
        .rounded(px(4.))
        .border_1()
        .border_color(stroke)
        .bg(rest)
        .flex()
        .items_center()
        .justify_center()
        .children(glyph.map(|g| icon(g, 12., glyph_color)));
    if !disabled {
        let hover_stroke = if on { hover } else { stroke };
        let pressed_stroke = if on {
            pressed
        } else {
            theme::control_strong_stroke_disabled(cx)
        };
        boxed = boxed
            .group_hover(group.clone(), move |s| {
                s.bg(hover).border_color(hover_stroke)
            })
            .group_active(group.clone(), move |s| {
                s.bg(pressed).border_color(pressed_stroke)
            });
    }
    let key = id.clone();
    let checkbox = BaseCheckbox::new(id)
        .state(state)
        .disabled(disabled)
        .accessibility_label(label.clone())
        .on_change(move |next, _, window, cx| on_change(&next, window, cx))
        .group(group)
        .min_h(px(32.))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .child(boxed)
        .child(body(label).text_color(if disabled {
            theme::text_disabled(cx)
        } else {
            cx.theme().foreground
        }));
    keyboard_focus(key, move |focus| {
        checkbox.track_focus(focus).into_any_element()
    })
}

/// WinUI RadioButton (RadioButton_themeresources.xaml): a 20 px ring with a
/// 1 px border. Unselected: `ControlAltFillColor*` fill with
/// `ControlStrongStrokeColorDefault`; selected: `AccentFillColor*` with a
/// `TextOnAccentFillColorPrimary` dot of 12 px, 14 px on hover and 10 px when
/// pressed (RadioButtonCheckGlyph{,PointerOver,PressedOver}Size).
#[inline(never)]
pub fn fluent_radio_group(
    id: &'static str,
    header: &'static str,
    options: &[&'static str],
    selected: usize,
    disabled: bool,
    on_select: impl Fn(&usize, &mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let on_select = Rc::new(on_select);
    let mut group = RadioGroup::new(id).flex().flex_col();
    for (ix, option) in options.iter().enumerate() {
        let checked = ix == selected;
        let hover_group = SharedString::from(format!("fluent-radio:{id}:{ix}"));
        let ring = radio_ring(checked, disabled, hover_group.clone(), cx);
        let on_select = on_select.clone();
        let radio_id = SharedString::from(format!("{id}-{ix}"));
        let radio = BaseRadio::new(radio_id.clone())
            .checked(checked)
            .disabled(disabled)
            .accessibility_label(*option)
            .set_position(ix + 1, options.len())
            .on_change(move |_, _, window, cx| on_select(&ix, window, cx))
            .group(hover_group)
            .min_h(px(32.))
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(ring)
            .child(body(*option).text_color(if disabled {
                theme::text_disabled(cx)
            } else {
                cx.theme().foreground
            }));
        group = group.child(keyboard_focus(radio_id, move |focus| {
            radio.track_focus(focus).into_any_element()
        }));
    }
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(body(header).text_color(cx.theme().foreground))
        .child(group)
        .into_any_element()
}

/// The 20 px RadioButton ring and dot described on [`fluent_radio_group`],
/// reacting to pointer states of the `hover_group` around it.
fn radio_ring(
    checked: bool,
    disabled: bool,
    hover_group: SharedString,
    cx: &App,
) -> gpui_kit::Stateful<gpui_kit::Div> {
    let state = |s| {
        if disabled { ControlState::Disabled } else { s }
    };
    let (fill, fill_hover, fill_pressed) = if checked {
        (
            theme::accent_fill(state(ControlState::Rest), cx),
            theme::accent_fill(state(ControlState::Hover), cx),
            theme::accent_fill(state(ControlState::Pressed), cx),
        )
    } else {
        (
            theme::control_alt_fill(state(ControlState::Rest), cx),
            theme::control_alt_fill(state(ControlState::Hover), cx),
            theme::control_alt_fill(state(ControlState::Pressed), cx),
        )
    };
    let stroke = if checked {
        fill
    } else if disabled {
        theme::control_strong_stroke_disabled(cx)
    } else {
        theme::control_strong_stroke(cx)
    };
    let dot = div()
        .id("fluent-radio-dot")
        .test_support()
        .size(px(12.))
        .rounded_full()
        .bg(theme::text_on_accent(cx));
    let dot = if disabled {
        dot
    } else {
        dot.group_hover(hover_group.clone(), |s| s.size(px(14.)))
            .group_active(hover_group.clone(), |s| s.size(px(10.)))
    };
    let mut ring = div()
        .id("fluent-radio-ring")
        .flex_shrink_0()
        .size(px(20.))
        .rounded_full()
        .border_1()
        .border_color(stroke)
        .bg(fill)
        .flex()
        .items_center()
        .justify_center()
        .children(checked.then_some(dot));
    if !disabled {
        let pressed_stroke = if checked {
            fill_pressed
        } else {
            theme::control_strong_stroke_disabled(cx)
        };
        ring = ring
            .group_hover(hover_group.clone(), move |s| s.bg(fill_hover))
            .group_active(hover_group, move |s| {
                s.bg(fill_pressed).border_color(pressed_stroke)
            });
    }
    ring
}

/// One option of a [`segmented_control`].
pub struct Segment {
    pub id: ElementId,
    pub label: SharedString,
    pub disabled: bool,
}

impl Segment {
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            disabled: false,
        }
    }
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// A pick-one choice in one row: WinUI RadioButtons with MaxColumns set to
/// the item count (RadioButtons.xaml, RadioButtons_themeresources.xaml).
/// Each option is a RadioButton as in [`fluent_radio_group`]: the 20 px ring,
/// at least 32 tall and 120 wide (RadioButton MinWidth) with the label 8 px
/// after the ring (Padding 8,6,0,0); options sit 7 px apart
/// (RadioButtonsColumnSpacing) and wrap with 8 px between rows
/// (RadioButtonsRowSpacing). The group is a `RadioGroup` named `label`;
/// Left/Up and Right/Down move the selection and focus to the previous or
/// next enabled option, as RadioButtons does. `selected` may be `None`
/// when no option applies yet. Each option keeps the caller's element id.
#[inline(never)]
pub fn segmented_control(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    segments: Vec<Segment>,
    selected: Option<usize>,
    on_select: crate::kit::navigation::IndexHandler,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let count = segments.len();
    let enabled: Rc<[bool]> = segments.iter().map(|s| !s.disabled).collect();
    let mut group = div()
        .id(id.clone())
        .test_support()
        .role(Role::RadioGroup)
        .aria_label(label.into())
        .aria_orientation(gpui_kit::accesskit::Orientation::Horizontal)
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_x(px(7.))
        .gap_y(px(8.));
    for (ix, segment) in segments.into_iter().enumerate() {
        let checked = selected == Some(ix);
        let disabled = segment.disabled;
        let hover_group = SharedString::from(format!("fluent-segment:{id:?}:{ix}"));
        let ring = radio_ring(checked, disabled, hover_group.clone(), cx);
        let select = on_select.clone();
        let keys = on_select.clone();
        let enabled = enabled.clone();
        let radio = BaseRadio::new(segment.id.clone())
            .checked(checked)
            .disabled(disabled)
            .accessibility_label(segment.label.clone())
            .set_position(ix + 1, count)
            .on_change(move |_, _, window, cx| select(ix, window, cx))
            .on_key_down(move |event: &KeyDownEvent, window, cx| {
                let target = match event.keystroke.key.as_str() {
                    "left" | "up" => (0..ix).rev().find(|i| enabled[*i]),
                    "right" | "down" => (ix + 1..count).find(|i| enabled[*i]),
                    _ => return,
                };
                let Some(target) = target else { return };
                if target < ix {
                    window.focus_prev(cx);
                } else {
                    window.focus_next(cx);
                }
                cx.stop_propagation();
                keys(target, window, cx);
            })
            .group(hover_group)
            .min_w(px(120.))
            .min_h(px(32.))
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(ring)
            .child(body(segment.label).text_color(if disabled {
                theme::text_disabled(cx)
            } else {
                cx.theme().foreground
            }));
        group = group.child(keyboard_focus(segment.id, move |focus| {
            radio.track_focus(focus).into_any_element()
        }));
    }
    group.into_any_element()
}

/// A [`segmented_control`] under its visible header, as RadioButtons.Header:
/// body text 4 px above the options, like [`fluent_radio_group`].
pub fn segmented_header(
    header: impl Into<SharedString>,
    control: AnyElement,
    cx: &App,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(body(header).text_color(cx.theme().foreground))
        .child(control)
        .into_any_element()
}

/// WinUI ToggleButton (ToggleButton_themeresources.xaml): off it is a
/// standard button (`ControlFillColor*`), on it takes the accent fill
/// (`ToggleButtonBackgroundChecked` = `AccentFillColorDefault`), exactly the
/// two button styles the gallery already has.
#[inline(never)]
pub fn toggle_button(
    id: &'static str,
    label: &'static str,
    checked: bool,
    disabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let variant = if checked {
        ButtonVariant::Primary
    } else {
        ButtonVariant::Default
    };
    let mut style = BtnStyle::new(variant, Size::Medium);
    style.disabled = disabled;
    div()
        .id(SharedString::from(format!("{id}-toggle")))
        .test_support()
        .aria_toggled(if checked {
            Toggled::True
        } else {
            Toggled::False
        })
        .child(action_button(id, label, style, on_click))
        .into_any_element()
}

/// Drop-down chevron used by DropDownButton, SplitButton and ComboBox:
/// DropDownButton.xaml draws glyph E96E at 8 px in a 12 px box, 8 px after
/// the label.
fn chevron(cx: &App) -> AnyElement {
    div()
        .size(px(12.))
        .flex()
        .items_center()
        .justify_center()
        .child(icon("fluent/chevron-down.svg", 12., cx.theme().foreground))
        .into_any_element()
}

/// Flyout surface: `AcrylicInAppFillColorDefaultBrush` (its fallback colour),
/// `SurfaceStrokeColorFlyout` 1 px, OverlayCornerRadius 8, and Fluent 2's
/// shadow16 (0 0 2 and 0 8 16, 14 % / 28 % black).
pub(crate) fn flyout_surface(cx: &App) -> gpui_kit::Div {
    let dark = cx.theme().is_dark();
    let ambient = Hsla::from(gpui_kit::rgb(0)).opacity(if dark { 0.24 } else { 0.12 });
    let key = Hsla::from(gpui_kit::rgb(0)).opacity(if dark { 0.28 } else { 0.14 });
    div()
        .rounded(px(8.))
        .border_1()
        .border_color(theme::flyout_stroke(cx))
        .bg(theme::flyout_fill(cx))
        .shadow(vec![
            BoxShadow {
                color: ambient,
                offset: point(px(0.), px(0.)),
                blur_radius: px(2.),
                spread_radius: px(0.),
                inset: false,
            },
            BoxShadow {
                color: key,
                offset: point(px(0.), px(8.)),
                blur_radius: px(16.),
                spread_radius: px(0.),
                inset: false,
            },
        ])
}

/// A list item inside a flyout or ComboBox drop-down
/// (ComboBox_themeresources.xaml): ComboBoxItemThemePadding 11,5,11,7,
/// ComboBoxItemCornerRadius 3, `SubtleFillColorSecondary` on hover and when
/// selected, `SubtleFillColorTertiary` pressed, and a 3×16 accent pill with
/// 1.5 px corners (ComboBoxItemPillWidth/Height, ComboBoxItemPillCornerRadius)
/// on the selected item. Items sit 4 px inside the surface (MenuFlyoutItemMargin 4,2,4,2).
#[inline(never)]
pub fn flyout_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let subtle = theme::subtle_fill_secondary(cx);
    let pressed = theme::subtle_fill_tertiary(cx);
    let label = label.into();
    let id = id.into();
    let key = id.clone();
    let mut item = div()
        .id(id)
        .test_support()
        .role(Role::MenuItem)
        .aria_label(label.clone())
        .aria_selected(selected)
        .relative()
        .mx(px(4.))
        .my(px(2.))
        .ps(px(11.), cx)
        .pe(px(11.), cx)
        .pt(px(5.))
        .pb(px(7.))
        .rounded(px(3.))
        .hover(move |s| s.bg(subtle))
        .active(move |s| s.bg(pressed))
        .on_click(on_click)
        .child(body(label).text_color(cx.theme().foreground));
    if selected {
        item = item.bg(subtle).child(
            div()
                .absolute()
                .top(px(8.))
                .left_0()
                .w(px(3.))
                .h(px(16.))
                .rounded(px(1.5))
                .bg(theme::accent_fill(ControlState::Rest, cx)),
        );
    }
    keyboard_focus(key, move |focus| item.track_focus(focus).into_any_element())
}

/// Keyboard handling inside an open flyout or menu, as WinUI's
/// MenuFlyoutPresenter and ComboBox drop-down do: Up and Down move focus
/// between the items, Escape closes the flyout.
pub(crate) fn flyout_keys<E: InteractiveElement>(element: E, on_dismiss: DismissHandler) -> E {
    element.on_key_down(move |event: &KeyDownEvent, window, cx| {
        match event.keystroke.key.as_str() {
            "down" => window.focus_next(cx),
            "up" => window.focus_prev(cx),
            "escape" => on_dismiss(window, cx),
            _ => return,
        }
        cx.stop_propagation();
    })
}

/// Focus for an open popup, as WinUI's flyouts and dialogs handle it: the
/// popup takes focus when it opens, so Up, Down, Escape and Enter reach it
/// and Down moves to its first item. When it closes with focus still
/// inside, focus goes back to the control that opened it, so Tab carries
/// on from there. `build` attaches the handle to the popup's container
/// (`track_focus`, or `focus_trap` for a dialog).
pub(crate) fn popup_focus(
    key: impl Into<ElementId>,
    build: impl FnOnce(&FocusHandle) -> AnyElement + 'static,
) -> AnyElement {
    PopupFocus {
        key: key.into(),
        build: Box::new(build),
    }
    .into_any_element()
}

type PopupBuilder = Box<dyn FnOnce(&FocusHandle) -> AnyElement>;

#[derive(IntoElement)]
struct PopupFocus {
    key: ElementId,
    build: PopupBuilder,
}

/// Counts popups opened in this app, so a closing popup can tell whether
/// a newer one now owns focus.
#[derive(Default)]
struct PopupEpoch(u64);

impl gpui_kit::Global for PopupEpoch {}

/// Lives exactly as long as the popup renders; its release is the popup
/// closing.
struct PopupFocusState {
    inside: Rc<Cell<bool>>,
}

impl RenderOnce for PopupFocus {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let focus = window
            .use_keyed_state((self.key.clone(), "fluent-popup-focus"), cx, |_, cx| {
                cx.focus_handle()
            })
            .read(cx)
            .clone();
        let take = focus.clone();
        let state = window.use_keyed_state((self.key, "fluent-focus-return"), cx, |window, cx| {
            let opener = window.focused(cx);
            let handle = window.window_handle();
            let open = cx.entity().downgrade();
            let epoch = {
                let latest = cx.default_global::<PopupEpoch>();
                latest.0 += 1;
                latest.0
            };
            window.defer(cx, move |window, cx| {
                // Skip if the popup closed again before this ran.
                if open.upgrade().is_some() {
                    window.focus(&take, cx);
                }
            });
            cx.on_release(move |this: &mut PopupFocusState, app| {
                // A press elsewhere that moved focus keeps it there, and a
                // popup opened since then keeps the focus it took.
                if let (true, Some(opener)) = (this.inside.get(), opener) {
                    app.defer(move |app| {
                        if app.default_global::<PopupEpoch>().0 != epoch {
                            return;
                        }
                        handle
                            .update(app, |_, window, cx| window.focus(&opener, cx))
                            .ok();
                    });
                }
            })
            .detach();
            PopupFocusState {
                inside: Rc::new(Cell::new(true)),
            }
        });
        let inside = focus.contains_focused(window, cx);
        state.read(cx).inside.set(inside);
        (self.build)(&focus)
    }
}

/// Paint priorities of the kit's deferred layers. GPUI paints every
/// deferred layer of a frame in priority order, nested ones included, while
/// a nested layer's hit areas land above its parent's. A popup opened inside
/// a ContentDialog must therefore outrank the dialog, or it takes clicks
/// while drawn under the dialog's smoke layer, invisible.
pub(crate) mod layer {
    /// A TeachingTip on the page: a dialog opened later covers it.
    pub(crate) const TEACHING_TIP: usize = 1;
    /// A connected animation's flying copy: above the page, under a dialog.
    pub(crate) const PAGE_FLIGHT: usize = 2;
    /// The ContentDialog and its smoke layer.
    pub(crate) const DIALOG: usize = 4;
    /// The light-dismiss layer, just under the open popups.
    pub(crate) const LIGHT_DISMISS: usize = 5;
    /// Flyouts, menus, ComboBox drop-downs and the date picker.
    pub(crate) const POPUP: usize = 6;
    /// A sub-menu over its menu, and the copy confirmation tip.
    pub(crate) const SUBMENU: usize = 7;

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn popups_paint_above_a_dialog_and_their_dismiss_layer_above_it() {
            let order = [
                TEACHING_TIP,
                PAGE_FLIGHT,
                DIALOG,
                LIGHT_DISMISS,
                POPUP,
                SUBMENU,
            ];
            assert!(order.windows(2).all(|w| w[0] < w[1]));
        }

        /// Every deferred layer names its priority here, so a new popup
        /// cannot slip under a dialog with a bare number.
        #[test]
        fn no_deferred_layer_uses_a_literal_priority() {
            fn visit(dir: &std::path::Path, bad: &mut Vec<String>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        visit(&path, bad);
                    } else if path.extension().is_some_and(|e| e == "rs") {
                        let text = std::fs::read_to_string(&path).unwrap();
                        // Whitespace may follow the parenthesis, line breaks included.
                        let needle = concat!("with_priority", "(");
                        for (at, _) in text.match_indices(needle) {
                            if text[at + needle.len()..]
                                .trim_start()
                                .starts_with(|c: char| c.is_ascii_digit())
                            {
                                let line = text[..at].lines().count();
                                bad.push(format!("{}:{line}", path.display()));
                            }
                        }
                    }
                }
            }
            let mut bad = Vec::new();
            visit(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
                &mut bad,
            );
            assert!(bad.is_empty(), "use kit::controls::layer: {bad:?}");
        }
    }
}

/// WinUI's light-dismiss layer: while a flyout is open, a press anywhere
/// outside it closes the flyout and goes no further. It is a window-sized
/// occluding layer drawn just under the open popups.
pub fn light_dismiss_layer(on_dismiss: impl Fn(&mut Window, &mut App) + 'static) -> AnyElement {
    let on_dismiss = Rc::new(on_dismiss);
    let right = on_dismiss.clone();
    deferred(
        div()
            .id("light-dismiss-layer")
            .absolute()
            .top(px(-8000.))
            .left(px(-8000.))
            .w(px(16000.))
            .h(px(16000.))
            .occlude()
            .on_mouse_down(gpui_kit::MouseButton::Left, move |_, window, cx| {
                on_dismiss(window, cx)
            })
            .on_mouse_down(gpui_kit::MouseButton::Right, move |_, window, cx| {
                right(window, cx)
            }),
    )
    .with_priority(layer::LIGHT_DISMISS)
    .into_any_element()
}

/// Opens `items` in a flyout under the element that precedes it in a
/// column. `on_dismiss` runs for a press outside the flyout.
#[inline(never)]
pub fn flyout(
    id: impl Into<ElementId>,
    open: bool,
    min_width: f32,
    items: Vec<AnyElement>,
    on_dismiss: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let on_dismiss: DismissHandler = Rc::new(on_dismiss);
    let layer_dismiss = on_dismiss.clone();
    let id = id.into();
    let key = id.clone();
    let motion = PopupMotion::new(format!("{id:?}"), open, PopupKind::Menu);
    let animate = motion.clone();
    let surface = flyout_surface(cx)
        .id(id)
        .test_support()
        .role(Role::Menu)
        .occlude()
        .mt(px(4.))
        .min_w(px(min_width))
        .py(px(2.))
        .flex()
        .flex_col()
        .children(items);
    motion.gate(
        div()
            .child(motion.interactive(light_dismiss_layer(move |window, cx| {
                layer_dismiss(window, cx)
            })))
            .child(
                deferred(
                    anchored()
                        .snap_to_window_with_margin(px(8.))
                        .child(popup_focus(key.clone(), move |focus| {
                            animate.animate(
                                SharedString::from(format!("{key:?}-motion")),
                                flyout_keys(surface.track_focus(focus), on_dismiss)
                                    .into_any_element(),
                            )
                        })),
                )
                .with_priority(layer::POPUP),
            )
            .into_any_element(),
    )
}

/// WinUI DropDownButton: a standard button with the chevron 8 px after its
/// label (DropDownButton.xaml ChevronIcon margin 8,0,0,0), opening a flyout.
#[inline(never)]
pub fn dropdown_button(
    id: &'static str,
    label: &'static str,
    open: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    menu: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
    let fill = theme::control_fill(ControlState::Rest, cx);
    let hover = theme::control_fill(ControlState::Hover, cx);
    let pressed = theme::control_fill(ControlState::Pressed, cx);
    let button = div()
        .id(id)
        .test_support()
        .role(Role::Button)
        .aria_label(SharedString::from(label))
        .aria_expanded(open)
        .h(px(32.))
        .ps(px(11.), cx)
        .pe(px(11.), cx)
        .rounded(px(4.))
        .border_1()
        .border_color(theme::control_stroke(cx))
        .bg(fill)
        .hover(move |s| s.bg(hover))
        .active(move |s| s.bg(pressed))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .on_click(on_click)
        .child(body(label).text_color(cx.theme().foreground))
        .child(chevron(cx));
    div()
        .flex()
        .flex_col()
        .items_start()
        .child(keyboard_focus(id, move |focus| {
            button.track_focus(focus).into_any_element()
        }))
        .children(menu)
        .into_any_element()
}

/// WinUI SplitButton (SplitButton_themeresources.xaml): a primary part and
/// a chevron part, each with the standard `ControlFillColor*` ramp, divided
/// by 1 px `ControlStrokeColorDefault` (SplitButtonBorderBrushDivider); the
/// secondary part is 35 px wide (SplitButtonSecondaryButtonSize).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn split_button(
    id: &'static str,
    label: &'static str,
    open: bool,
    on_primary: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_secondary: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    menu: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
    let fill = theme::control_fill(ControlState::Rest, cx);
    let hover = theme::control_fill(ControlState::Hover, cx);
    let pressed = theme::control_fill(ControlState::Pressed, cx);
    let part = |part_id: SharedString| {
        div()
            .id(part_id)
            .test_support()
            .role(Role::Button)
            .h_full()
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .hover(move |s| s.bg(hover))
            .active(move |s| s.bg(pressed))
    };
    div()
        .flex()
        .flex_col()
        .items_start()
        .child(
            div()
                .h(px(32.))
                .rounded(px(4.))
                .border_1()
                .border_color(theme::control_stroke(cx))
                .bg(fill)
                .overflow_hidden()
                .flex()
                .flex_row()
                .child({
                    let primary = part(SharedString::from(id))
                        .aria_label(SharedString::from(label))
                        .ps(px(11.), cx)
                        .pe(px(11.), cx)
                        .on_click(on_primary)
                        .child(body(label).text_color(cx.theme().foreground));
                    keyboard_focus(id, move |focus| {
                        primary.track_focus(focus).into_any_element()
                    })
                })
                .child(div().w(px(1.)).h_full().bg(theme::control_stroke(cx)))
                .child({
                    let more_id = SharedString::from(format!("{id}-more"));
                    let more = part(more_id.clone())
                        .aria_label(SharedString::from(t!(
                            "control.more_label_options",
                            label = label
                        )))
                        .aria_expanded(open)
                        .w(px(35.))
                        .on_click(on_secondary)
                        .child(chevron(cx));
                    keyboard_focus(more_id, move |focus| {
                        more.track_focus(focus).into_any_element()
                    })
                }),
        )
        .children(menu)
        .into_any_element()
}

/// WinUI ComboBox (ComboBox_themeresources.xaml): MinHeight 32, padding
/// 12,5,0,7 (the chevron sits in a 38 px column, ComboBoxEditableTextPadding
/// right 38), `ControlFillColor*` fill, corner 4. The drop-down is a flyout
/// of [`flyout_item`]s with 4 px content margin (ComboBoxDropdownContentMargin 0,4).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn combo_box<O: Clone + Into<SharedString>>(
    id: impl Into<SharedString>,
    header: Option<&'static str>,
    options: &[O],
    selected: usize,
    open: bool,
    width: f32,
    on_toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_select: impl Fn(usize, &mut Window, &mut App) + 'static,
    on_dismiss: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let current: SharedString = options
        .get(selected)
        .cloned()
        .map(Into::into)
        .unwrap_or_default();
    let fill = theme::control_fill(ControlState::Rest, cx);
    let hover = theme::control_fill(ControlState::Hover, cx);
    let pressed = theme::control_fill(ControlState::Pressed, cx);
    let on_select = Rc::new(on_select);
    let menu = {
        let items = options
            .iter()
            .enumerate()
            .map(|(ix, option)| {
                let on_select = on_select.clone();
                flyout_item(
                    SharedString::from(format!("{id}-item-{ix}")),
                    option.clone(),
                    ix == selected,
                    move |_, window, cx| on_select(ix, window, cx),
                    cx,
                )
            })
            .collect();
        Some(flyout(
            SharedString::from(format!("{id}-popup")),
            open,
            width,
            items,
            on_dismiss,
            cx,
        ))
    };
    div()
        .flex()
        .flex_col()
        .items_start()
        .gap(px(8.))
        .children(header.map(|h| body(h).text_color(cx.theme().foreground)))
        .child(
            div()
                .flex()
                .flex_col()
                .child({
                    let field = div()
                        .id(id.clone())
                        .test_support()
                        .role(Role::ComboBox)
                        .aria_label(header.map(SharedString::from).unwrap_or_else(|| id.clone()))
                        .aria_value(current.clone())
                        .aria_expanded(open)
                        .w(px(width))
                        .h(px(32.))
                        .ps(px(12.), cx)
                        .rounded(px(4.))
                        .border_1()
                        .border_color(theme::control_stroke(cx))
                        .bg(fill)
                        .hover(move |s| s.bg(hover))
                        .active(move |s| s.bg(pressed))
                        .flex()
                        .flex_row()
                        .items_center()
                        .on_click(on_toggle)
                        .child(
                            body(current)
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(cx.theme().foreground),
                        )
                        .child(div().w(px(38.)).flex().justify_center().child(chevron(cx)));
                    keyboard_focus(id, move |focus| field.track_focus(focus).into_any_element())
                })
                .children(menu),
        )
        .into_any_element()
}

/// [`combo_box`] with `IsEnabled=False` (ComboBox_themeresources.xaml):
/// `ControlFillColorDisabled` fill, `ControlStrokeColorDefault` frame and
/// `TextFillColorDisabled` text and chevron. It shows the current value
/// and opens nothing.
#[inline(never)]
pub fn combo_box_disabled(
    id: impl Into<SharedString>,
    header: Option<&'static str>,
    value: impl Into<SharedString>,
    width: f32,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let value = value.into();
    let text = theme::text_disabled(cx);
    div()
        .flex()
        .flex_col()
        .items_start()
        .gap(px(8.))
        .children(header.map(|h| body(h).text_color(text)))
        .child(
            div()
                .id(id.clone())
                .test_support()
                .role(Role::ComboBox)
                .aria_label(header.map(SharedString::from).unwrap_or_else(|| id.clone()))
                .aria_value(value.clone())
                .w(px(width))
                .h(px(32.))
                .ps(px(12.), cx)
                .rounded(px(4.))
                .border_1()
                .border_color(theme::control_stroke(cx))
                .bg(theme::control_fill(ControlState::Disabled, cx))
                .flex()
                .flex_row()
                .items_center()
                .child(body(value).flex_1().min_w_0().truncate().text_color(text))
                .child(div().w(px(38.)).flex().justify_center().child(icon(
                    "fluent/chevron-down.svg",
                    12.,
                    text,
                ))),
        )
        .into_any_element()
}

/// WinUI Slider (Slider_themeresources.xaml): 32 px tall, a 4 px track
/// with 2 px corners in `ControlStrongFillColorDefault`, the value part in
/// `AccentFillColor*`, and an 18 px `ControlSolidFillColorDefault` thumb
/// (SliderHorizontalThumbWidth/Height, SliderThumbCornerRadius 10) holding a
/// 12 px accent dot (SliderInnerThumbWidth) that grows to 14 px on hover and
/// shrinks to 10 px pressed, as WinUI's thumb animation does.
#[inline(never)]
pub fn fluent_slider(
    id: &'static str,
    label: &'static str,
    state: &Entity<SliderState>,
    disabled: bool,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    let _ = window;
    let pct = state.read(cx).percentage();
    let value_state = |s| {
        if disabled { ControlState::Disabled } else { s }
    };
    let accent = theme::accent_fill(value_state(ControlState::Rest), cx);
    let accent_hover = theme::accent_fill(value_state(ControlState::Hover), cx);
    let accent_pressed = theme::accent_fill(value_state(ControlState::Pressed), cx);
    let group = SharedString::from(format!("fluent-slider:{id}"));
    let dot = div()
        .id("fluent-slider-dot")
        .test_support()
        .size(px(12.))
        .rounded_full()
        .bg(accent);
    let dot = if disabled {
        dot
    } else {
        dot.group_hover(group.clone(), move |s| s.size(px(14.)).bg(accent_hover))
            .group_active(group.clone(), move |s| s.size(px(10.)).bg(accent_pressed))
    };
    let thumb = SliderThumb::new(state)
        .disabled(disabled)
        .absolute()
        .top(px(-7.))
        .inset_s(relative(pct.end), cx)
        .ms(px(-9.), cx)
        .size(px(18.))
        .rounded_full()
        .border_1()
        .border_color(theme::control_stroke(cx))
        .bg(theme::control_solid_fill(cx))
        .flex()
        .items_center()
        .justify_center()
        .child(dot);
    let slider = BaseSlider::new(state)
        .disabled(disabled)
        .accessibility_label(label)
        .w(px(240.))
        .h(px(32.))
        .flex()
        .items_center()
        .child(
            SliderTrack::new(state)
                .disabled(disabled)
                .w_full()
                .h(px(32.))
                .flex()
                .items_center()
                .child(
                    SliderIndicator::new(state)
                        .relative()
                        .w_full()
                        .h(px(4.))
                        .rounded(px(2.))
                        .bg(theme::control_strong_fill(disabled, cx))
                        .child(
                            div()
                                .absolute()
                                .h_full()
                                .inset_s(relative(pct.start), cx)
                                .inset_e(relative(1. - pct.end), cx)
                                .rounded(px(2.))
                                .bg(accent),
                        )
                        .child(thumb),
                ),
        );
    let frame = div()
        .id(SharedString::from(format!("{id}-frame")))
        .group(group);
    keyboard_focus(SharedString::from(id), move |focus| {
        frame.child(slider.track_focus(focus)).into_any_element()
    })
}

/// WinUI NumberBox with inline spin buttons (NumberBox.xaml,
/// SpinButtonPlacementMode="Inline"): a TextBox (see [`super::ui::text_field`])
/// whose text stops before two standard RepeatButtons (NumberBoxSpinButtonStyle:
/// MinWidth 32, glyph 12 px, IsTabStop False) holding ChevronUp E70E and
/// ChevronDown E70D, with margins 4 and 0,4,4,4. Up and Down in the box step
/// the value, as NumberBox does.
#[inline(never)]
pub fn number_box(
    id: impl Into<SharedString>,
    header: &'static str,
    state: &Entity<InputState>,
    on_step: impl Fn(f64, &mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let id = id.into();
    let on_step: StepHandler = Rc::new(on_step);
    let spins = spin_buttons(&id, on_step.clone(), cx);
    // The header and box sit directly in the sized column: one level fewer
    // than wrapping a text_field, which the editor's composer needs.
    div()
        .w(px(200.))
        .capture_key_down(step_keys(on_step))
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(body(header).text_color(cx.theme().foreground))
        .child(
            super::ui::FluentInput::new(id, header, state)
                .suffix(spins)
                .into_any_element(),
        )
        .into_any_element()
}

/// Called with +1 or -1 when a NumberBox steps.
pub(crate) type StepHandler = Rc<dyn Fn(f64, &mut Window, &mut App)>;

/// NumberBox's inline spin buttons, `{id}-Increase` and `{id}-Decrease`,
/// placed inside the text box as its suffix.
#[inline(never)]
pub(crate) fn spin_buttons(id: &SharedString, on_step: StepHandler, cx: &App) -> AnyElement {
    let fill = theme::control_fill(ControlState::Rest, cx);
    let hover = theme::control_fill(ControlState::Hover, cx);
    let pressed = theme::control_fill(ControlState::Pressed, cx);
    let spin = |dir: f64, suffix: &str, glyph: &'static str, label: &'static str| {
        let on_step = on_step.clone();
        div()
            .id(SharedString::from(format!("{id}-{suffix}")))
            .test_support()
            .role(Role::Button)
            .aria_label(SharedString::from(label))
            .w(px(32.))
            .h(px(24.))
            .rounded(px(4.))
            .border_1()
            .border_color(theme::control_stroke(cx))
            .bg(fill)
            .flex()
            .items_center()
            .justify_center()
            .hover(move |s| s.bg(hover))
            .active(move |s| s.bg(pressed))
            .on_click(move |_, window, cx| on_step(dir, window, cx))
            .child(icon(glyph, 12., cx.theme().foreground))
    };
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .child(spin(
            1.,
            "Increase",
            "fluent/chevron-up.svg",
            t!("control.increase"),
        ))
        .child(spin(
            -1.,
            "Decrease",
            "fluent/chevron-down.svg",
            t!("control.decrease"),
        ))
        .into_any_element()
}

/// Up and Down step the value while focus is in the box, as NumberBox does.
pub(crate) fn step_keys(
    on_step: StepHandler,
) -> impl Fn(&KeyDownEvent, &mut Window, &mut App) + 'static {
    move |event: &KeyDownEvent, window, cx| {
        let dir = match event.keystroke.key.as_str() {
            "up" => 1.,
            "down" => -1.,
            _ => return,
        };
        on_step(dir, window, cx);
        cx.stop_propagation();
    }
}
