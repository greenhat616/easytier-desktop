//! Gallery pages for WinUI Gallery's Motion group: page, theme and
//! implicit transitions, ParallaxView and easing functions. Each page follows its WinUI Gallery sample.

use crate::i18n::t;

use std::time::Duration;

use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    base::{Transition, transition},
    component::{ActiveTheme as _, Sizable as _, Size, button::ButtonVariant},
    div, px,
};

use super::{Gallery, section};
use gpui_kit::{
    AppContext as _,
    component::slider::{SliderState, SliderValue},
};

use crate::kit::{
    connected::{ConnectedConfig, connected, prepare},
    controls::{fluent_radio_group, fluent_slider},
    easing::{Easing, EasingMode},
    motion::{PopupKind, PopupMotion},
    page_transition::{PageTransition, page_frame},
    theme_transition::{
        Arrival, CONTENT_FADE, DELETE_FADE, Move, arrive, leaving_opacity, reposition,
    },
    ui::{BtnStyle, action_button},
};

/// Motion pages' demo state.
pub(super) struct MotionDemo {
    /// Whether each easing example sits at its far end (200 px).
    pub(super) easing_far: [bool; 4],
    pub(super) easing_choice: usize,
    pub(super) easing_mode: usize,
    pub(super) page_kind: usize,
    pub(super) page: usize,
    pub(super) page_back: bool,
    /// Entrance demo: (id, order within the batch it arrived in).
    pub(super) entrance_items: Vec<(u32, usize)>,
    pub(super) next_id: u32,
    pub(super) green_hidden: bool,
    /// Content demo: the data generation, and the previous one while it
    /// fades out.
    pub(super) content_gen: u32,
    pub(super) content_old: Option<(u32, std::time::Instant)>,
    /// Add/Delete demo: live items, items fading out (id, index, since),
    /// and whether the last change was an add.
    pub(super) list: Vec<u32>,
    pub(super) deleted: Vec<(u32, usize, std::time::Instant)>,
    pub(super) last_added: bool,
    pub(super) popup_open: bool,
    /// Implicit transitions: opacity, translation, brush, rotation, scale.
    pub(super) implicit: [bool; 5],
    pub(super) connected_config: usize,
    pub(super) connected_detail: bool,
    pub(super) comp_x: gpui_kit::Entity<SliderState>,
    pub(super) comp_y: gpui_kit::Entity<SliderState>,
    pub(super) clip_left: gpui_kit::Entity<SliderState>,
    pub(super) clip_right: gpui_kit::Entity<SliderState>,
    pub(super) clip_top: gpui_kit::Entity<SliderState>,
    pub(super) clip_bottom: gpui_kit::Entity<SliderState>,
    pub(super) spring_hover: bool,
}

impl MotionDemo {
    pub(super) fn new(cx: &mut Context<Gallery>) -> Self {
        Self {
            easing_far: [false; 4],
            easing_choice: 2,
            easing_mode: 0,
            page_kind: 0,
            page: 0,
            page_back: false,
            entrance_items: Vec::new(),
            next_id: 100,
            green_hidden: false,
            content_gen: 0,
            content_old: None,
            list: (0..10).collect(),
            deleted: Vec::new(),
            last_added: true,
            popup_open: false,
            implicit: [false; 5],
            connected_config: 0,
            connected_detail: false,
            comp_x: ranged_slider(-80., 80., cx),
            comp_y: ranged_slider(-50., 50., cx),
            clip_left: ranged_slider(0., 70., cx),
            clip_right: ranged_slider(0., 70., cx),
            clip_top: ranged_slider(0., 40., cx),
            clip_bottom: ranged_slider(0., 40., cx),
            spring_hover: false,
        }
    }
}

/// The square's travel in the easing examples (EasingFunctionPage.xaml.cs).
const TRAVEL: f32 = 200.;

/// A 50×50 accent square that moves 0↔200 px with `easing`.
fn easing_example(
    view: &Gallery,
    ix: usize,
    easing: Easing,
    mode: EasingMode,
    duration: Duration,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> AnyElement {
    let far = view.motion.easing_far[ix];
    let x = transition(
        SharedString::from(format!("easing-square-{ix}")),
        if far { TRAVEL } else { 0. },
        Transition::new(duration).ease(move |t| easing.ease(mode, t)),
        window,
        cx,
    );
    let accent = crate::theme::accent_fill(crate::theme::ControlState::Rest, cx);
    let track = div().relative().w(px(TRAVEL + 50.)).h(px(50.)).child(
        div()
            .id(SharedString::from(format!("easing-square-{ix}")))
            .test_support()
            .absolute()
            .top_0()
            .left(px(x))
            .size(px(50.))
            .rounded(px(4.))
            .bg(accent),
    );
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(24.))
        .child(action_button(
            SharedString::from(format!("easing-animate-{ix}")),
            t!("motion.animate"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            cx.listener(move |this, _: &gpui_kit::ClickEvent, _, cx| {
                this.motion.easing_far[ix] = !this.motion.easing_far[ix];
                cx.notify();
            }),
        ))
        .child(track)
        .into_any_element()
}

/// The eased curve over 0..=1, drawn as dots in a 160×160 box, with room
/// above and below for overshoot.
fn easing_plot(easing: Easing, mode: EasingMode, cx: &Context<Gallery>) -> AnyElement {
    const SIZE: f32 = 160.;
    const PAD: f32 = 40.;
    let fg = crate::theme::accent_fill(crate::theme::ControlState::Rest, cx);
    let axis = crate::theme::control_strong_stroke(cx);
    let mut plot = div()
        .id("easing-plot")
        .test_support()
        .relative()
        .w(px(SIZE))
        .h(px(SIZE + 2. * PAD))
        .child(
            div()
                .absolute()
                .left_0()
                .top(px(PAD))
                .w(px(SIZE))
                .h(px(SIZE))
                .border_l_1()
                .border_b_1()
                .border_color(axis),
        );
    for i in 0..=80 {
        let t = i as f32 / 80.;
        let v = easing.ease(mode, t);
        plot = plot.child(
            div()
                .absolute()
                .left(px(t * SIZE - 1.5))
                .top(px(PAD + (1. - v) * SIZE - 1.5))
                .size(px(3.))
                .rounded_full()
                .bg(fg),
        );
    }
    plot.into_any_element()
}

pub(super) fn easing_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let caption = |text: &'static str, cx: &Context<Gallery>| {
        div()
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(crate::theme::text_secondary(cx))
            .child(text)
            .into_any_element()
    };
    let standard = easing_example(
        view,
        0,
        Easing::Circle,
        EasingMode::InOut,
        Duration::from_millis(500),
        window,
        cx,
    );
    let accelerate = easing_example(
        view,
        1,
        Easing::Exponential { exponent: 4.5 },
        EasingMode::In,
        Duration::from_millis(150),
        window,
        cx,
    );
    let decelerate = easing_example(
        view,
        2,
        Easing::Exponential { exponent: 7. },
        EasingMode::Out,
        Duration::from_millis(300),
        window,
        cx,
    );
    let (_, chosen) = Easing::ALL[view.motion.easing_choice];
    let mode = [EasingMode::Out, EasingMode::In, EasingMode::InOut][view.motion.easing_mode];
    let any = easing_example(
        view,
        3,
        chosen,
        mode,
        Duration::from_millis(500),
        window,
        cx,
    );
    let names = [
        t!("motion.curve_back"),
        t!("motion.curve_bounce"),
        t!("motion.curve_circle"),
        t!("motion.curve_cubic"),
        t!("motion.curve_elastic"),
        t!("motion.curve_exponential"),
        t!("motion.curve_power"),
        t!("motion.curve_quadratic"),
        t!("motion.curve_quartic"),
        t!("motion.curve_quintic"),
        t!("motion.curve_sine"),
    ];
    let picker = div()
        .flex()
        .flex_row()
        .gap(px(32.))
        .items_start()
        .child(fluent_radio_group(
            "easing-function",
            t!("motion.easing_function"),
            &names,
            view.motion.easing_choice,
            false,
            cx.listener(|this, ix: &usize, _, cx| {
                this.motion.easing_choice = *ix;
                cx.notify();
            }),
            cx,
        ))
        .child(fluent_radio_group(
            "easing-mode",
            t!("motion.easing_mode"),
            &[
                t!("motion.easeout"),
                t!("motion.easein"),
                t!("motion.easeinout"),
            ],
            view.motion.easing_mode,
            false,
            cx.listener(|this, ix: &usize, _, cx| {
                this.motion.easing_mode = *ix;
                cx.notify();
            }),
            cx,
        ))
        .child(easing_plot(chosen, mode, cx))
        .into_any_element();
    vec![
        section(
            t!("motion.standard_curve"),
            [caption(t!("motion.standard_hint"), cx), standard],
            cx,
        ),
        section(
            t!("motion.accelerate_curve"),
            [caption(t!("motion.leaves_the_screen"), cx), accelerate],
            cx,
        ),
        section(
            t!("motion.decelerate_curve"),
            [caption(t!("motion.comes_on_screen"), cx), decelerate],
            cx,
        ),
        section(t!("motion.easing_functions_500_ms"), [picker, any], cx),
    ]
}

/// The kinds in the Gallery sample's order.
fn page_kinds() -> [(&'static str, PageTransition); 5] {
    [
        (t!("motion.entrance"), PageTransition::Entrance),
        (t!("motion.drill_in"), PageTransition::DrillIn),
        (t!("motion.suppress"), PageTransition::Suppress),
        (
            t!("motion.slide_from_right"),
            PageTransition::SlideFromRight,
        ),
        (t!("motion.slide_from_left"), PageTransition::SlideFromLeft),
    ]
}

/// One of the two sample pages the frame alternates between.
fn sample_page(page: usize, cx: &gpui_kit::App) -> AnyElement {
    let (title, fill) = if page.is_multiple_of(2) {
        (
            t!("motion.sample_page_1"),
            crate::theme::accent_fill(crate::theme::ControlState::Rest, cx),
        )
    } else {
        (t!("motion.sample_page_2"), gpui_kit::rgb(0x8764B8).into())
    };
    div()
        .id(SharedString::from(format!("sample-page-{}", page % 2)))
        .test_support()
        .size_full()
        .p(px(24.))
        .flex()
        .flex_col()
        .gap(px(12.))
        .child(
            div()
                .text_size(px(28.))
                .line_height(px(36.))
                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                .text_color(cx.theme().foreground)
                .child(title),
        )
        .child(div().w(px(240.)).h(px(140.)).rounded(px(8.)).bg(fill))
        .into_any_element()
}

pub(super) fn page_transitions_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let kinds = page_kinds();
    let names = kinds.map(|(name, _)| name);
    let kind = kinds[view.motion.page_kind].1;
    let controls = div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(32.))
        .child(fluent_radio_group(
            "page-transition-kind",
            t!("motion.transition"),
            &names,
            view.motion.page_kind,
            false,
            cx.listener(|this, ix: &usize, _, cx| {
                this.motion.page_kind = *ix;
                cx.notify();
            }),
            cx,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(action_button(
                    "page-forward",
                    t!("motion.navigate_forward"),
                    BtnStyle::new(ButtonVariant::Primary, Size::Medium),
                    cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                        this.motion.page += 1;
                        this.motion.page_back = false;
                        cx.notify();
                    }),
                ))
                .child(action_button(
                    "page-back",
                    t!("motion.navigate_backward"),
                    BtnStyle::new(ButtonVariant::Default, Size::Medium),
                    cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                        if this.motion.page > 0 {
                            this.motion.page -= 1;
                            this.motion.page_back = true;
                            cx.notify();
                        }
                    }),
                )),
        )
        .into_any_element();
    let frame = div()
        .id("page-frame-box")
        .test_support()
        .w_full()
        .h(px(260.))
        .rounded(px(8.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .bg(crate::theme::card_fill(cx))
        .child(page_frame(
            "page-frame",
            view.motion.page,
            kind,
            view.motion.page_back,
            |page, _, cx| sample_page(page, cx),
        ))
        .into_any_element();
    vec![section(
        t!("gallery.page_transitions"),
        [controls, frame],
        cx,
    )]
}

fn button(
    id: &'static str,
    label: &'static str,
    cx: &mut Context<Gallery>,
    f: impl Fn(&mut Gallery, &mut Context<Gallery>) + 'static,
) -> AnyElement {
    // In a row of its own, so a lone button keeps its natural width.
    row()
        .child(action_button(
            id,
            label,
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            cx.listener(move |this, _: &gpui_kit::ClickEvent, _, cx| {
                f(this, cx);
                cx.notify();
            }),
        ))
        .into_any_element()
}

fn row() -> gpui_kit::Div {
    div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(8.))
}

fn square(id: SharedString, size: f32, fill: gpui_kit::Hsla) -> AnyElement {
    div()
        .id(id)
        .test_support()
        .size(px(size))
        .bg(fill)
        .into_any_element()
}

pub(super) fn theme_transitions_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let m = &view.motion;
    let now = cx.background_executor().now();
    let blue: gpui_kit::Hsla = gpui_kit::rgb(0xADD8E6).into();
    // EntranceThemeTransition: 50x50 light-blue squares, staggered.
    let mut entrance = row().min_h(px(60.));
    for (id, order) in &m.entrance_items {
        entrance = entrance.child(arrive(
            SharedString::from(format!("entrance-{id}")),
            Arrival::Entrance {
                order: *order,
                stagger: true,
            },
            square(SharedString::from(format!("entrance-item-{id}")), 50., blue),
        ));
    }
    let entrance_buttons = row()
        .child(button(
            "entrance-add-one",
            t!("motion.add_one"),
            cx,
            |this, _| {
                let id = this.motion.next_id;
                this.motion.next_id += 1;
                this.motion.entrance_items.push((id, 0));
            },
        ))
        .child(button(
            "entrance-add-five",
            t!("motion.add_five"),
            cx,
            |this, _| {
                for order in 0..5 {
                    let id = this.motion.next_id;
                    this.motion.next_id += 1;
                    this.motion.entrance_items.push((id, order));
                }
            },
        ))
        .child(button(
            "entrance-clear",
            t!("motion.clear_all"),
            cx,
            |this, _| {
                this.motion.entrance_items.clear();
            },
        ));

    // RepositionThemeTransition: only the blue square has it.
    let reposition_row = div()
        .flex()
        .flex_row()
        .gap(px(10.))
        .child(square(
            "reposition-red".into(),
            75.,
            gpui_kit::rgb(0xE81123).into(),
        ))
        .children((!m.green_hidden).then(|| {
            square(
                "reposition-green".into(),
                75.,
                gpui_kit::rgb(0x107C10).into(),
            )
        }))
        .child(reposition(
            "reposition-blue-move",
            Move::reposition(0),
            square(
                "reposition-blue".into(),
                75.,
                gpui_kit::rgb(0x0078D4).into(),
            ),
        ));
    let reposition_button = button(
        "reposition-toggle",
        t!("motion.reposition"),
        cx,
        |this, _| {
            this.motion.green_hidden = !this.motion.green_hidden;
        },
    );

    // ContentThemeTransition on a five-line list whose data is refreshed.
    let content_list = |generation: u32, incoming: bool| {
        let mut list = div().flex().flex_col();
        for i in 0..5 {
            let text = div()
                .id(SharedString::from(format!("content-item-{generation}-{i}")))
                .test_support()
                .h(px(32.))
                .flex()
                .items_center()
                .text_size(px(14.))
                .child(t!(
                    "motion.dataset_item",
                    item = i + 1,
                    dataset = generation + 1
                ))
                .into_any_element();
            list = list.child(if incoming {
                arrive(
                    SharedString::from(format!("content-{generation}-{i}")),
                    Arrival::Content,
                    text,
                )
            } else {
                text
            });
        }
        list
    };
    let mut content = div()
        .id("content-list")
        .test_support()
        .relative()
        .child(content_list(m.content_gen, true));
    if let Some((old, since)) = m.content_old
        && let Some(opacity) = leaving_opacity(now.saturating_duration_since(since), CONTENT_FADE)
    {
        window.request_animation_frame();
        content = content.child(
            content_list(old, false)
                .absolute()
                .top_0()
                .left_0()
                .opacity(opacity),
        );
    }
    let content_button = button(
        "content-refresh",
        t!("motion.refresh_data"),
        cx,
        |this, cx| {
            let now = cx.background_executor().now();
            this.motion.content_old = Some((this.motion.content_gen, now));
            this.motion.content_gen += 1;
        },
    );

    // AddDeleteThemeTransition on a list of items.
    let mut shown: Vec<(u32, Option<f32>)> = m.list.iter().map(|id| (*id, None)).collect();
    for (id, index, since) in &m.deleted {
        if let Some(opacity) = leaving_opacity(now.saturating_duration_since(*since), DELETE_FADE) {
            window.request_animation_frame();
            shown.insert((*index).min(shown.len()), (*id, Some(opacity)));
        }
    }
    let moving = if m.last_added {
        Move::make_room()
    } else {
        Move::close_gap()
    };
    let mut list = div().id("add-delete-list").test_support().flex().flex_col();
    for (id, leaving) in shown {
        let text = div()
            .id(SharedString::from(format!("add-delete-item-{id}")))
            .test_support()
            .h(px(32.))
            .flex()
            .items_center()
            .text_size(px(14.))
            .opacity(leaving.unwrap_or(1.))
            .child(t!("motion.numbered_item", id = id))
            .into_any_element();
        let item = if leaving.is_some() {
            text
        } else {
            arrive(
                SharedString::from(format!("add-delete-{id}")),
                Arrival::Added,
                text,
            )
        };
        list = list.child(reposition(
            SharedString::from(format!("add-delete-move-{id}")),
            moving,
            item,
        ));
    }
    let add_delete_buttons = row()
        .child(button("add-delete-add", t!("motion.add"), cx, |this, _| {
            let id = this.motion.next_id;
            this.motion.next_id += 1;
            this.motion.list.push(id);
            this.motion.last_added = true;
        }))
        .child(button(
            "add-delete-delete",
            t!("network.delete"),
            cx,
            |this, cx| {
                if !this.motion.list.is_empty() {
                    let id = this.motion.list.remove(0);
                    let now = cx.background_executor().now();
                    this.motion.deleted.retain(|(_, _, since)| {
                        now.saturating_duration_since(*since) < DELETE_FADE
                    });
                    this.motion.deleted.push((id, 0, now));
                    this.motion.last_added = false;
                }
            },
        ));

    // PopupThemeTransition: a popup with a circle and a close button.
    let motion = PopupMotion::new("theme-popup", m.popup_open, PopupKind::Popup);
    let popup = motion.gate(
        motion.animate(
            "theme-popup-surface",
            div()
                .id("theme-popup")
                .test_support()
                .w(px(200.))
                .p(px(16.))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(8.))
                .rounded(px(8.))
                .border_1()
                .border_color(crate::theme::flyout_stroke(cx))
                .bg(crate::kit::popout::surface(cx))
                .child(
                    div()
                        .size(px(120.))
                        .rounded_full()
                        .bg(crate::theme::accent_fill(
                            crate::theme::ControlState::Rest,
                            cx,
                        )),
                )
                .child(div().text_size(px(14.)).child(t!("motion.a_popup")))
                .child(button(
                    "theme-popup-close",
                    t!("motion.close_popup"),
                    cx,
                    |this, _| {
                        this.motion.popup_open = false;
                    },
                ))
                .into_any_element(),
        ),
    );
    let popup_row = div()
        .relative()
        .min_h(px(280.))
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(button(
            "theme-popup-show",
            t!("motion.show_popup"),
            cx,
            |this, _| {
                this.motion.popup_open = true;
            },
        ))
        .child(popup);

    vec![
        section(
            t!("motion.entrancethemetransition"),
            [
                entrance_buttons.into_any_element(),
                entrance.into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.repositionthemetransition"),
            [reposition_button, reposition_row.into_any_element()],
            cx,
        ),
        section(
            t!("motion.contentthemetransition"),
            [content_button, content.into_any_element()],
            cx,
        ),
        section(
            t!("motion.adddeletethemetransition"),
            [
                add_delete_buttons.into_any_element(),
                list.into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.popupthemetransition"),
            [popup_row.into_any_element()],
            cx,
        ),
    ]
}

/// ScalarTransition and Vector3Transition: 300 ms on (0.8,0,0.2,1)
/// (Microsoft.UI.Xaml.Motion.cs:47, 72; SharedTransitionAnimations.cpp:8-25).
fn implicit_curve(t: f32) -> f32 {
    gpui_kit::base::animation::cubic_bezier(0.8, 0., 0.2, 1.)(t)
}

pub(super) fn implicit_transitions_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let on = view.motion.implicit;
    let scalar = || Transition::new(Duration::from_millis(300)).ease(implicit_curve);
    let accent = crate::theme::accent_fill(crate::theme::ControlState::Rest, cx);
    let opacity = transition(
        "implicit-opacity",
        if on[0] { 0.2 } else { 1. },
        scalar(),
        window,
        cx,
    );
    let x = transition(
        "implicit-translate",
        if on[1] { 200. } else { 0. },
        scalar(),
        window,
        cx,
    );
    // BrushTransition: 150 ms, linear (Microsoft.UI.Xaml.Motion.cs:20).
    let mix = transition(
        "implicit-brush",
        if on[2] { 1. } else { 0. },
        Transition::new(Duration::from_millis(150)).ease(|t| t),
        window,
        cx,
    );
    let angle = transition(
        "implicit-rotate",
        if on[3] { 90. } else { 0. },
        scalar(),
        window,
        cx,
    );
    let scale = transition(
        "implicit-scale",
        if on[4] { 2. } else { 1. },
        scalar(),
        window,
        cx,
    );
    let brush = {
        let b = gpui_kit::Hsla::from(gpui_kit::rgb(0x0000FF)).to_rgb();
        let y = gpui_kit::Hsla::from(gpui_kit::rgb(0xFFFF00)).to_rgb();
        let lerp = |a: f32, b: f32| a + (b - a) * mix;
        gpui_kit::Hsla::from(gpui_kit::Rgba {
            r: lerp(b.r, y.r),
            g: lerp(b.g, y.g),
            b: lerp(b.b, y.b),
            a: 1.,
        })
    };
    let toggle = |ix: usize, id: &'static str, label: &'static str, cx: &mut Context<Gallery>| {
        button(id, label, cx, move |this, _| {
            this.motion.implicit[ix] = !this.motion.implicit[ix];
        })
    };
    let icon = |id: &'static str, transform: gpui_kit::Transformation| {
        div()
            .id(id)
            .test_support()
            .size(px(100.))
            .flex()
            .items_center()
            .justify_center()
            .child(
                gpui_kit::component::Icon::default()
                    .path("fluent/settings.svg")
                    .with_size(Size::Size(px(50.)))
                    .text_color(accent)
                    .transform(transform),
            )
            .into_any_element()
    };
    vec![
        section(
            t!("motion.opacity_scalartransition_300_ms"),
            [
                toggle(0, "implicit-opacity-toggle", t!("motion.set_opacity"), cx),
                div()
                    .id("implicit-opacity")
                    .test_support()
                    .size(px(50.))
                    .bg(accent)
                    .opacity(opacity)
                    .into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.vector_transition"),
            [
                toggle(
                    1,
                    "implicit-translate-toggle",
                    t!("motion.set_translation"),
                    cx,
                ),
                div()
                    .relative()
                    .w(px(250.))
                    .h(px(50.))
                    .child(
                        div()
                            .id("implicit-translate")
                            .test_support()
                            .absolute()
                            .left(px(x))
                            .size(px(50.))
                            .bg(accent),
                    )
                    .into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.brush_transition"),
            [
                toggle(
                    2,
                    "implicit-brush-toggle",
                    t!("motion.change_background"),
                    cx,
                ),
                div()
                    .id("implicit-brush")
                    .test_support()
                    .size(px(50.))
                    .bg(brush)
                    .into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.rotation_and_scale_icons_only"),
            [
                div()
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(crate::theme::text_secondary(cx))
                    .child(t!("motion.svg_transform_hint"))
                    .into_any_element(),
                row()
                    .child(toggle(3, "implicit-rotate-toggle", t!("motion.rotate"), cx))
                    .child(toggle(4, "implicit-scale-toggle", t!("motion.scale"), cx))
                    .into_any_element(),
                row()
                    .child(icon(
                        "implicit-rotate",
                        gpui_kit::Transformation::rotate(gpui_kit::radians(angle.to_radians())),
                    ))
                    .child(icon(
                        "implicit-scale",
                        gpui_kit::Transformation::scale(gpui_kit::size(scale, scale)),
                    ))
                    .into_any_element(),
            ],
            cx,
        ),
    ]
}

/// ParallaxView: the background moves VerticalShift px over the whole
/// scroll range, clamped (ParallaxView.cpp:548-690; IsVerticalShiftClamped
/// and MaxVerticalShiftRatio 1 by default).
pub(super) fn parallax_page(window: &mut Window, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    const SHIFT: f32 = 500.;
    const HEIGHT: f32 = 400.;
    let handle = window
        .use_keyed_state("parallax-scroll", cx, |_, _| gpui_kit::ScrollHandle::new())
        .read(cx)
        .clone();
    let scrolled = -handle.offset().y;
    let range = handle.max_offset().y;
    let ratio = if range > px(0.) {
        (scrolled / range).clamp(0., 1.)
    } else {
        0.
    };
    let bands = [
        0x1B4F72, 0x21618C, 0x2874A6, 0x2E86C1, 0x3498DB, 0x5DADE2, 0x85C1E9,
    ];
    let mut background = div()
        .id("parallax-background")
        .test_support()
        .absolute()
        .left_0()
        .right_0()
        .top(px(-SHIFT * ratio))
        .h(px(HEIGHT + SHIFT))
        .flex()
        .flex_col();
    for band in bands {
        background = background.child(div().flex_1().bg(gpui_kit::rgb(band)));
    }
    let mut items = div().flex().flex_col().gap(px(4.)).p(px(16.));
    for i in 0..30 {
        items = items.child(
            div()
                .h(px(40.))
                .px(px(12.))
                .flex()
                .items_center()
                .rounded(px(4.))
                .bg(gpui_kit::hsla(0., 0., 1., 0.85))
                .text_color(gpui_kit::black())
                .child(t!("motion.item", item = i + 1)),
        );
    }
    let view = cx.entity().downgrade();
    let frame = div()
        .id("parallax-view")
        .test_support()
        .relative()
        .w(px(360.))
        .h(px(HEIGHT))
        .overflow_hidden()
        .rounded(px(8.))
        .child(background)
        .child(
            div()
                .id("parallax-list")
                .test_support()
                .absolute()
                .inset_0()
                .overflow_y_scroll()
                .track_scroll(&handle)
                .on_scroll(move |_, _, cx| {
                    view.update(cx, |_, cx| cx.notify()).ok();
                })
                .child(items),
        )
        .into_any_element();
    vec![section(
        t!("motion.parallaxview_vertical_shift_500"),
        [frame],
        cx,
    )]
}

/// Connected animation configurations in the sample's order.
fn connected_configs() -> [(&'static str, ConnectedConfig); 4] {
    [
        (t!("motion.default"), ConnectedConfig::Gravity),
        (t!("motion.gravity"), ConnectedConfig::Gravity),
        (t!("motion.direct"), ConnectedConfig::Direct),
        (t!("motion.basic"), ConnectedConfig::Basic),
    ]
}

/// The flying element: a rounded accent card with an icon.
fn hero(cx: &gpui_kit::App) -> AnyElement {
    div()
        .size_full()
        .rounded(px(8.))
        .bg(gpui_kit::rgb(0x8764B8))
        .flex()
        .items_center()
        .justify_center()
        .child(
            gpui_kit::component::Icon::default()
                .path("fluent/people-community.svg")
                .with_size(Size::Size(px(32.)))
                .text_color(gpui_kit::white()),
        )
        .text_color(cx.theme().foreground)
        .into_any_element()
}

/// ConnectedAnimationPage's third sample: SamplePage1's source element
/// flies to SamplePage2's 150x200 destination; both pages swap with no
/// page transition (SuppressNavigationTransitionInfo), and SamplePage2's
/// text arrives with EntranceThemeTransition.
pub(super) fn connected_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let names = connected_configs().map(|(name, _)| name);
    let controls = div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(32.))
        .child(fluent_radio_group(
            "connected-config",
            t!("motion.configuration"),
            &names,
            view.motion.connected_config,
            false,
            cx.listener(|this, ix: &usize, _, cx| {
                this.motion.connected_config = *ix;
                cx.notify();
            }),
            cx,
        ))
        .child(
            row()
                .child(button(
                    "connected-forward",
                    t!("motion.navigate"),
                    cx,
                    |this, cx| {
                        if !this.motion.connected_detail {
                            let config = connected_configs()[this.motion.connected_config].1;
                            prepare("connected-hero", config, cx);
                            this.motion.connected_detail = true;
                        }
                    },
                ))
                .child(button(
                    "connected-back",
                    t!("motion.back"),
                    cx,
                    |this, cx| {
                        if this.motion.connected_detail {
                            let config = connected_configs()[this.motion.connected_config].1;
                            prepare("connected-hero", config, cx);
                            this.motion.connected_detail = false;
                        }
                    },
                )),
        )
        .into_any_element();
    let detail = view.motion.connected_detail;
    let page = if detail {
        div()
            .id("connected-page-2")
            .test_support()
            .size_full()
            .p(px(24.))
            .flex()
            .flex_row()
            .gap(px(24.))
            .child(
                div()
                    .id("connected-destination")
                    .test_support()
                    .flex_shrink_0()
                    .w(px(150.))
                    .h(px(200.))
                    .child(connected("connected-hero", |_, cx| hero(cx))),
            )
            .child(arrive(
                "connected-text",
                Arrival::Entrance {
                    order: 0,
                    stagger: false,
                },
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(20.))
                            .line_height(px(28.))
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .child(t!("motion.weekend_lan")),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .child(t!("motion.the_card_flew_here_from_the_list")),
                    )
                    .into_any_element(),
            ))
    } else {
        div()
            .id("connected-page-1")
            .test_support()
            .size_full()
            .p(px(24.))
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .child(t!("motion.pick_the_card_then_navigate")),
            )
            .child(
                div()
                    .id("connected-source")
                    .test_support()
                    .w(px(100.))
                    .h(px(100.))
                    .child(connected("connected-hero", |_, cx| hero(cx))),
            )
    };
    let frame = div()
        .w_full()
        .h(px(280.))
        .rounded(px(8.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .bg(crate::theme::card_fill(cx))
        .child(page)
        .into_any_element();
    vec![section(
        t!("gallery.connected_animation"),
        [controls, frame],
        cx,
    )]
}

/// The Composition sample's sliders that GPUI can follow: translation of a
/// 160x100 target (X within 80 px, Y within 50 px) and an inset clip
/// (left/right up to 70 px, top/bottom up to 40 px), plus the animation
/// interop sample's hover spring (damping 0.6, period 50 ms) moving a
/// button instead of scaling it. Rotation, anchor point, skew and scale
/// are GPUI gaps.
pub(super) fn composition_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let m = &view.motion;
    let value =
        |state: &gpui_kit::Entity<SliderState>, cx: &Context<Gallery>| state.read(cx).value().end();
    let (x, y) = (value(&m.comp_x, cx), value(&m.comp_y, cx));
    let (cl, cr, ct, cb) = (
        value(&m.clip_left, cx),
        value(&m.clip_right, cx),
        value(&m.clip_top, cx),
        value(&m.clip_bottom, cx),
    );
    let accent = crate::theme::accent_fill(crate::theme::ControlState::Rest, cx);
    let stage = |child: AnyElement| {
        div()
            .relative()
            .w(px(360.))
            .h(px(220.))
            .rounded(px(8.))
            .border_1()
            .border_color(crate::theme::card_stroke(cx))
            .child(child)
            .into_any_element()
    };
    let translated = stage(
        div()
            .id("composition-target")
            .test_support()
            .absolute()
            .left(px(100. + x))
            .top(px(60. + y))
            .w(px(160.))
            .h(px(100.))
            .rounded(px(4.))
            .bg(accent)
            .into_any_element(),
    );
    // InsetClip: only the part inside the insets shows.
    let clipped = stage(
        div()
            .id("composition-clip")
            .test_support()
            .absolute()
            .left(px(100. + cl))
            .top(px(60. + ct))
            .w(px((160. - cl - cr).max(0.)))
            .h(px((100. - ct - cb).max(0.)))
            .overflow_hidden()
            .child(
                div()
                    .absolute()
                    .left(px(-cl))
                    .top(px(-ct))
                    .w(px(160.))
                    .h(px(100.))
                    .bg(gpui_kit::rgb(0x0078D4))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(gpui_kit::white())
                    .child(t!("motion.clipped")),
            )
            .into_any_element(),
    );
    let lift = gpui_kit::base::spring(
        "composition-spring",
        if m.spring_hover { -20. } else { 0. },
        gpui_kit::base::Spring::new(Duration::from_millis(50)).with_damping(0.6),
        window,
        cx,
    );
    let view_handle = cx.entity().downgrade();
    let spring = div()
        .relative()
        .h(px(80.))
        .child(
            div()
                .id("composition-spring")
                .test_support()
                .absolute()
                .top(px(30. + lift))
                .left_0()
                .w(px(100.))
                .h(px(50.))
                .rounded(px(4.))
                .bg(accent)
                .text_color(gpui_kit::white())
                .flex()
                .items_center()
                .justify_center()
                .on_hover(move |hovered, _, cx| {
                    let hovered = *hovered;
                    view_handle
                        .update(cx, |this, cx| {
                            this.motion.spring_hover = hovered;
                            cx.notify();
                        })
                        .ok();
                })
                .child(t!("motion.hover_me")),
        )
        .into_any_element();
    let sliders = |a: AnyElement, b: AnyElement| {
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .w(px(240.))
            .child(a)
            .child(b)
            .into_any_element()
    };
    let note = div()
        .text_size(px(12.))
        .line_height(px(16.))
        .text_color(crate::theme::text_secondary(cx))
        .child(t!("motion.transform_limit"))
        .into_any_element();
    vec![
        section(
            t!("motion.translation"),
            [
                note,
                row()
                    .child(sliders(
                        labeled(
                            t!("motion.translation_x"),
                            fluent_slider(
                                "composition-x",
                                t!("motion.translation_x"),
                                &m.comp_x,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                        labeled(
                            t!("motion.translation_y"),
                            fluent_slider(
                                "composition-y",
                                t!("motion.translation_y"),
                                &m.comp_y,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                    ))
                    .child(translated)
                    .into_any_element(),
            ],
            cx,
        ),
        section(
            t!("motion.insetclip"),
            [row()
                .child(sliders(
                    sliders(
                        labeled(
                            t!("motion.left"),
                            fluent_slider(
                                "clip-left",
                                t!("motion.left"),
                                &m.clip_left,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                        labeled(
                            t!("motion.right"),
                            fluent_slider(
                                "clip-right",
                                t!("motion.right"),
                                &m.clip_right,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                    ),
                    sliders(
                        labeled(
                            t!("motion.top"),
                            fluent_slider(
                                "clip-top",
                                t!("motion.top"),
                                &m.clip_top,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                        labeled(
                            t!("motion.bottom"),
                            fluent_slider(
                                "clip-bottom",
                                t!("motion.bottom"),
                                &m.clip_bottom,
                                false,
                                window,
                                cx,
                            ),
                            cx,
                        ),
                    ),
                ))
                .child(clipped)
                .into_any_element()],
            cx,
        ),
        section(t!("motion.spring_translation"), [spring], cx),
    ]
}

/// A slider under its label (the sample's slider headers).
fn labeled(label: &'static str, slider: AnyElement, cx: &Context<Gallery>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(cx.theme().foreground)
                .child(label),
        )
        .child(slider)
        .into_any_element()
}

fn ranged_slider(min: f32, max: f32, cx: &mut Context<Gallery>) -> gpui_kit::Entity<SliderState> {
    let state = cx.new(|_| {
        SliderState::new()
            .min(min)
            .max(max)
            .step(1.)
            .default_value(SliderValue::Single(if min < 0. { 0. } else { min }))
    });
    cx.observe(&state, |_, _, cx| cx.notify()).detach();
    state
}
