//! Gallery pages for the WinUI-style controls in [`crate::kit::controls`]:
//! a Settings page laid out like WinUI Gallery's own, and Basic input.
//! All state is in memory; nothing reaches a host or the product's settings.

use crate::i18n::t;

use std::rc::Rc;

use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, SharedString, Styled as _, TestSupportExt as _, Window,
    base::CheckboxState,
    component::{
        ActiveTheme as _, Size, StyledExt as _,
        button::ButtonVariant,
        input::InputState,
        slider::{SliderState, SliderValue},
    },
    div, px,
};

use super::{Gallery, Page, section};
use crate::kit::{
    controls::{
        Segment, combo_box, combo_box_disabled, dropdown_button, fluent_checkbox,
        fluent_radio_group, fluent_slider, flyout, flyout_item, number_box, segmented_control,
        segmented_header, settings_card, settings_expander, settings_expander_item, split_button,
        toggle_button,
    },
    dialogs::{DialogButtons, DialogResult, content_dialog, flyout_panel, teaching_tip},
    feedback::{Status, TOOLTIP_SHOW_DELAY, copy_button, fluent_tooltip, status_badge},
    layout::{card, expander, scroll_viewer, scroll_viewer_horizontal},
    menus::{
        BarCommand, BarOverflow, MenuCheck, MenuEntry, MenuHandler, MenuItem, command_bar,
        menu_flyout,
    },
    navigation::{
        IndexHandler, Tab, breadcrumb_bar, nav_selection_indicator, nav_view_item,
        nav_view_item_content, selector_bar, tab_view,
    },
    progress::{
        CardChoice, ProgressState, empty_state, loading_state, progress_bar, selection_cards,
    },
    ui::{BtnStyle, action_button, settings_switch},
};

/// Which drop-down is open; WinUI keeps at most one light-dismiss popup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Popup {
    AppTheme,
    NavStyle,
    DropDown,
    Split,
    Combo,
    Menu,
    Context,
    Overflow,
    Flyout,
}

pub(super) struct DemoState {
    popup: Option<Popup>,
    app_theme: usize,
    nav_style: usize,
    sound: bool,
    spatial: bool,
    expanded: [bool; 2],
    checks: [CheckboxState; 2],
    radio: usize,
    segment: usize,
    toggled: bool,
    split_color: usize,
    combo: usize,
    slider: Entity<SliderState>,
    slider_disabled: Entity<SliderState>,
    number: Entity<InputState>,
    last: SharedString,
    context_at: Option<gpui_kit::Point<gpui_kit::Pixels>>,
    submenu: bool,
    show_hidden: bool,
    sort: usize,
    preview: bool,
    dialog_open: bool,
    dialog_result: SharedString,
    tip_open: bool,
    nav_selected: usize,
    nav_prev: usize,
    nav_expanded: bool,
    crumbs: usize,
    selector: usize,
    tabs: Vec<usize>,
    tab_selected: usize,
    next_tab: usize,
    layout_open: [bool; 2],
    mode_choice: usize,
    /// The room pop-out, while it is open; one at a time.
    pub(super) popout: Option<gpui_kit::AnyWindowHandle>,
    stack_horizontal: bool,
    stack_spacing: Entity<SliderState>,
    grid_columns: Entity<SliderState>,
    grid_rows: Entity<SliderState>,
}

impl DemoState {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Gallery>) -> Self {
        let slider = cx.new(|_| {
            SliderState::new()
                .min(0.)
                .max(100.)
                .step(1.)
                .default_value(SliderValue::Single(40.))
        });
        cx.observe(&slider, |_, _, cx| cx.notify()).detach();
        let slider_disabled = cx.new(|_| {
            SliderState::new()
                .min(0.)
                .max(100.)
                .default_value(SliderValue::Single(60.))
        });
        let stack_spacing = spacing_slider(8., cx);
        let grid_columns = spacing_slider(8., cx);
        let grid_rows = spacing_slider(8., cx);
        let number = cx.new(|cx| InputState::new(window, cx).placeholder("0"));
        number.update(cx, |input, cx| input.set_value("12", window, cx));
        Self {
            popup: None,
            app_theme: 0,
            nav_style: 0,
            sound: false,
            spatial: true,
            expanded: [true, false],
            checks: [CheckboxState::Checked, CheckboxState::Indeterminate],
            radio: 0,
            segment: 0,
            toggled: false,
            split_color: 0,
            combo: 0,
            slider,
            slider_disabled,
            number,
            last: t!("UI3-detail.network.none").into(),
            context_at: None,
            submenu: false,
            show_hidden: true,
            sort: 0,
            preview: false,
            dialog_open: false,
            dialog_result: t!("UI3-detail.network.none").into(),
            tip_open: false,
            nav_selected: 0,
            nav_prev: 0,
            nav_expanded: true,
            crumbs: breadcrumb_labels().len(),
            selector: 0,
            tabs: vec![0, 1, 2],
            tab_selected: 0,
            next_tab: 3,
            layout_open: [true, false],
            mode_choice: 0,
            popout: None,
            stack_horizontal: false,
            stack_spacing,
            grid_columns,
            grid_rows,
        }
    }
}

#[cfg(test)]
impl Gallery {
    pub(super) fn demo_app_theme(&self) -> usize {
        self.demo.app_theme
    }
    pub(super) fn demo_number(&self, cx: &App) -> SharedString {
        self.demo.number.read(cx).value()
    }
    pub(super) fn demo_last(&self) -> SharedString {
        self.demo.last.clone()
    }
    pub(super) fn demo_dialog_result(&self) -> SharedString {
        self.demo.dialog_result.clone()
    }
    pub(super) fn demo_mode(&self) -> usize {
        self.demo.mode_choice
    }
    pub(super) fn demo_layout(&self) -> [bool; 2] {
        self.demo.layout_open
    }
    pub(super) fn demo_nav(&self) -> (usize, usize, usize, usize) {
        (
            self.demo.nav_selected,
            self.demo.crumbs,
            self.demo.selector,
            self.demo.tabs.len(),
        )
    }
}

fn app_themes() -> [&'static str; 3] {
    [
        t!("sample.use_system_setting"),
        t!("theme.light"),
        t!("theme.dark"),
    ]
}
fn nav_styles() -> [&'static str; 2] {
    [t!("motion.left"), t!("motion.top")]
}
fn colors() -> [&'static str; 4] {
    [
        t!("sample.blue"),
        t!("sample.green"),
        t!("sample.red"),
        t!("sample.yellow"),
    ]
}
fn split_colors() -> [&'static str; 3] {
    [t!("sample.red"), t!("sample.green"), t!("sample.blue")]
}

/// BodyStrongTextBlockStyle (14/20 SemiBold) group header, spaced as WinUI
/// Gallery's settings page (margin 1,30,0,6); cards are 4 px apart.
fn group_header(text: &'static str, cx: &App) -> AnyElement {
    div()
        .mt(px(30.))
        .mb(px(6.))
        .ml(px(1.))
        .text_size(px(14.))
        .line_height(px(20.))
        .font_semibold()
        .text_color(cx.theme().foreground)
        .child(text)
        .into_any_element()
}

fn popup_toggle(
    popup: Popup,
    cx: &mut Context<Gallery>,
) -> impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.demo.popup = if this.demo.popup == Some(popup) {
            None
        } else {
            Some(popup)
        };
        cx.notify();
    })
}

fn dismiss(cx: &mut Context<Gallery>) -> impl Fn(&mut Window, &mut App) + 'static {
    let view = cx.entity().downgrade();
    move |_, cx| {
        view.update(cx, |this, cx| {
            this.demo.popup = None;
            this.demo.submenu = false;
            cx.notify();
        })
        .ok();
    }
}

fn select(
    cx: &mut Context<Gallery>,
    apply: impl Fn(&mut DemoState, usize) + 'static,
) -> impl Fn(usize, &mut Window, &mut App) + 'static {
    let view = cx.entity().downgrade();
    move |ix, _, cx| {
        view.update(cx, |this, cx| {
            apply(&mut this.demo, ix);
            this.demo.popup = None;
            cx.notify();
        })
        .ok();
    }
}

#[inline(never)]
pub(super) fn settings_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.demo;
    let app_theme = combo_box(
        "settings-app-theme",
        None,
        &app_themes(),
        demo.app_theme,
        demo.popup == Some(Popup::AppTheme),
        200.,
        popup_toggle(Popup::AppTheme, cx),
        select(cx, |d, ix| d.app_theme = ix),
        dismiss(cx),
        cx,
    );
    let nav_style = combo_box(
        "settings-nav-style",
        None,
        &nav_styles(),
        demo.nav_style,
        demo.popup == Some(Popup::NavStyle),
        120.,
        popup_toggle(Popup::NavStyle, cx),
        select(cx, |d, ix| d.nav_style = ix),
        dismiss(cx),
        cx,
    );
    let sound_switch = settings_switch(
        "settings-sound-switch",
        if demo.sound {
            t!("sample.on")
        } else {
            t!("sample.off")
        },
        demo.sound,
        false,
        cx.listener(|this, on: &bool, _, cx| {
            this.demo.sound = *on;
            cx.notify();
        }),
    );
    let spatial_switch = settings_switch(
        "settings-spatial-switch",
        if demo.spatial {
            t!("sample.on")
        } else {
            t!("sample.off")
        },
        demo.spatial,
        !demo.sound,
        cx.listener(|this, on: &bool, _, cx| {
            this.demo.spatial = *on;
            cx.notify();
        }),
    );
    let sound = settings_expander(
        "settings-sound",
        Some("fluent/speaker-2.svg"),
        t!("sample.sound"),
        Some(t!("sample.sound_hint")),
        Some(sound_switch),
        demo.expanded[0],
        Rc::new(cx.listener(|this, _, _, cx| {
            this.demo.expanded[0] = !this.demo.expanded[0];
            cx.notify();
        })),
        vec![settings_expander_item(
            "settings-spatial",
            t!("sample.spatial_audio"),
            Some(t!("sample.available_when_sound_is_on")),
            Some(spatial_switch),
            cx,
        )],
        cx,
    );
    let manage = div()
        .flex()
        .flex_row()
        .gap(px(8.))
        .child(action_button(
            "settings-clear-recents",
            t!("sample.clear_recents"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            cx.listener(|this, _, _, cx| {
                this.clicks += 1;
                cx.notify();
            }),
        ))
        .child(action_button(
            "settings-remove-favorites",
            t!("sample.remove_favorites"),
            {
                let mut style = BtnStyle::new(ButtonVariant::Default, Size::Medium);
                style.disabled = true;
                style
            },
            |_, _, _| {},
        ))
        .into_any_element();
    let about = settings_expander(
        "settings-about",
        Some("fluent/info.svg"),
        t!("gallery.fluent_gallery"),
        Some(t!("sample.about_description")),
        Some(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(crate::theme::text_secondary(cx))
                .child(env!("CARGO_PKG_VERSION"))
                .into_any_element(),
        ),
        demo.expanded[1],
        Rc::new(cx.listener(|this, _, _, cx| {
            this.demo.expanded[1] = !this.demo.expanded[1];
            cx.notify();
        })),
        vec![
            settings_expander_item(
                "settings-about-renderer",
                t!("sample.renderer"),
                Some(t!("sample.gpui_with_gpui_kit_0_11")),
                None,
                cx,
            ),
            settings_expander_item(
                "settings-about-data",
                t!("sample.data"),
                Some(t!("sample.session_description")),
                None,
                cx,
            ),
        ],
        cx,
    );
    let open_basic = settings_card(
        "settings-open-basic-input",
        Some("fluent/grid.svg"),
        t!("gallery.basic_input"),
        Some(t!("sample.basic_input_link")),
        None,
        Some(Rc::new(cx.listener(|this, _, _, cx| {
            this.page = Page::BasicInput;
            cx.notify();
        }))),
        cx,
    );
    let cards = |items: Vec<AnyElement>| {
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .children(items)
            .into_any_element()
    };
    vec![
        div()
            .max_w(px(1000.))
            .flex()
            .flex_col()
            .child(group_header(t!("sample.appearance_behavior"), cx))
            .child(cards(vec![
                settings_card(
                    "settings-app-theme-card",
                    Some("fluent/color.svg"),
                    t!("sample.app_theme"),
                    Some(t!("sample.theme_hint")),
                    Some(app_theme),
                    None,
                    cx,
                ),
                settings_card(
                    "settings-nav-style-card",
                    Some("fluent/panel-left.svg"),
                    t!("sample.navigation_style"),
                    None,
                    Some(nav_style),
                    None,
                    cx,
                ),
                sound,
                settings_card(
                    "settings-manage",
                    Some("fluent/grid.svg"),
                    t!("sample.manage_samples"),
                    Some(t!("sample.clear_samples_hint")),
                    Some(manage),
                    None,
                    cx,
                ),
            ]))
            .child(group_header(t!("sample.about"), cx))
            .child(cards(vec![about, open_basic]))
            .into_any_element(),
    ]
}

#[inline(never)]
pub(super) fn basic_input_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let demo = &view.demo;
    let note = |text: SharedString, cx: &App| {
        div()
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(crate::theme::text_secondary(cx))
            .child(text)
            .into_any_element()
    };
    let row = |items: Vec<AnyElement>| {
        div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_start()
            .gap(px(16.))
            .children(items)
            .into_any_element()
    };

    // Buttons with a toggle or a drop-down.
    let toggle = toggle_button(
        "basic-toggle",
        if demo.toggled {
            t!("sample.on")
        } else {
            t!("sample.off")
        },
        demo.toggled,
        false,
        cx.listener(|this, _, _, cx| {
            this.demo.toggled = !this.demo.toggled;
            cx.notify();
        }),
    );
    let toggle_disabled = toggle_button(
        "basic-toggle-disabled",
        t!("UI3-detail.network.disabled"),
        true,
        true,
        |_, _, _| {},
    );
    let mail = [
        t!("sample.send"),
        t!("sample.reply"),
        t!("sample.reply_all"),
    ];
    let dropdown_menu = Some({
        let pick = select(cx, |d, ix| {
            d.last = SharedString::from(
                [
                    t!("sample.send"),
                    t!("sample.reply"),
                    t!("sample.reply_all"),
                ][ix],
            )
        });
        let pick = Rc::new(pick);
        let items = mail
            .iter()
            .enumerate()
            .map(|(ix, label)| {
                let pick = pick.clone();
                flyout_item(
                    SharedString::from(format!("basic-dropdown-item-{ix}")),
                    *label,
                    false,
                    move |_, window, cx| pick(ix, window, cx),
                    cx,
                )
            })
            .collect();
        flyout(
            "basic-dropdown-menu",
            demo.popup == Some(Popup::DropDown),
            120.,
            items,
            dismiss(cx),
            cx,
        )
    });
    let dropdown = dropdown_button(
        "basic-dropdown",
        t!("sample.email"),
        demo.popup == Some(Popup::DropDown),
        popup_toggle(Popup::DropDown, cx),
        dropdown_menu,
        cx,
    );
    let split_menu = Some({
        let pick = Rc::new(select(cx, |d, ix| d.split_color = ix));
        let items = split_colors()
            .iter()
            .enumerate()
            .map(|(ix, label)| {
                let pick = pick.clone();
                flyout_item(
                    SharedString::from(format!("basic-split-item-{ix}")),
                    *label,
                    ix == demo.split_color,
                    move |_, window, cx| pick(ix, window, cx),
                    cx,
                )
            })
            .collect();
        flyout(
            "basic-split-menu",
            demo.popup == Some(Popup::Split),
            120.,
            items,
            dismiss(cx),
            cx,
        )
    });
    let split = split_button(
        "basic-split",
        t!("sample.apply_color"),
        demo.popup == Some(Popup::Split),
        cx.listener(|this, _, _, cx| {
            this.demo.last = SharedString::from(t!(
                "sample.applied",
                color = split_colors()[this.demo.split_color]
            ));
            cx.notify();
        }),
        popup_toggle(Popup::Split, cx),
        split_menu,
        cx,
    );

    // CheckBox, two-state and three-state, plus disabled.
    let two_state = fluent_checkbox(
        "basic-check-two",
        t!("sample.two_state_checkbox"),
        demo.checks[0],
        false,
        cx.listener(|this, next: &CheckboxState, _, cx| {
            this.demo.checks[0] = *next;
            cx.notify();
        }),
        cx,
    );
    let three_state = fluent_checkbox(
        "basic-check-three",
        t!("sample.three_state_checkbox"),
        demo.checks[1],
        false,
        cx.listener(|this, _: &CheckboxState, _, cx| {
            this.demo.checks[1] = match this.demo.checks[1] {
                CheckboxState::Unchecked => CheckboxState::Checked,
                CheckboxState::Checked => CheckboxState::Indeterminate,
                CheckboxState::Indeterminate => CheckboxState::Unchecked,
            };
            cx.notify();
        }),
        cx,
    );
    let checks_disabled: Vec<AnyElement> = [
        (
            "basic-check-d0",
            t!("sample.disabled_unchecked"),
            CheckboxState::Unchecked,
        ),
        (
            "basic-check-d1",
            t!("sample.disabled_checked"),
            CheckboxState::Checked,
        ),
        (
            "basic-check-d2",
            t!("sample.disabled_indeterminate"),
            CheckboxState::Indeterminate,
        ),
    ]
    .into_iter()
    .map(|(id, label, state)| fluent_checkbox(id, label, state, true, |_, _, _| {}, cx))
    .collect();

    let radios = fluent_radio_group(
        "basic-radio",
        t!("sample.background"),
        &[t!("sample.green"), t!("sample.yellow"), t!("sample.white")],
        demo.radio,
        false,
        cx.listener(|this, ix: &usize, _, cx| {
            this.demo.radio = *ix;
            cx.notify();
        }),
        cx,
    );
    let segmented = segmented_control(
        "basic-segmented",
        t!("sample.segmented_header"),
        vec![
            Segment::new("basic-segmented-0", t!("sample.option_1")),
            Segment::new("basic-segmented-1", t!("sample.option_2")),
            Segment::new("basic-segmented-2", t!("sample.option_3")),
        ],
        Some(demo.segment),
        index_handler(cx, |this, ix| this.demo.segment = ix),
        cx,
    );
    let segmented = segmented_header(t!("sample.segmented_header"), segmented, cx);
    let segmented_disabled = segmented_control(
        "basic-segmented-disabled",
        t!("UI3-detail.network.disabled"),
        vec![
            Segment::new("basic-segmented-disabled-0", t!("sample.option_1")),
            Segment::new("basic-segmented-disabled-1", t!("sample.option_2")).disabled(true),
        ],
        Some(0),
        Rc::new(|_, _, _| {}),
        cx,
    );
    let segmented_disabled =
        segmented_header(t!("UI3-detail.network.disabled"), segmented_disabled, cx);
    let radios_disabled = fluent_radio_group(
        "basic-radio-disabled",
        t!("UI3-detail.network.disabled"),
        &[t!("sample.option_1"), t!("sample.option_2")],
        0,
        true,
        |_, _, _| {},
        cx,
    );

    let combo = combo_box(
        "basic-combo",
        Some(t!("sample.colors")),
        &colors(),
        demo.combo,
        demo.popup == Some(Popup::Combo),
        200.,
        popup_toggle(Popup::Combo, cx),
        select(cx, |d, ix| d.combo = ix),
        dismiss(cx),
        cx,
    );

    let combo_disabled = combo_box_disabled(
        "basic-combo-disabled",
        Some(t!("sample.disabled_combo")),
        colors()[0],
        200.,
        cx,
    );

    let slider_value = demo.slider.read(cx).value().end();
    let slider = fluent_slider(
        "basic-slider",
        t!("sample.slider"),
        &demo.slider,
        false,
        window,
        cx,
    );
    let slider_disabled = fluent_slider(
        "basic-slider-disabled",
        t!("sample.disabled_slider"),
        &demo.slider_disabled,
        true,
        window,
        cx,
    );

    let number_state = demo.number.clone();
    let number = number_box(
        "basic-number",
        t!("sample.enter_an_integer"),
        &demo.number,
        move |delta, window, cx| {
            let current = number_state
                .read(cx)
                .value()
                .trim()
                .parse::<f64>()
                .unwrap_or(0.);
            let next = SharedString::from(format!("{}", current + delta));
            number_state.update(cx, |input, cx| input.set_value(next, window, cx));
        },
        cx,
    );

    vec![
        section(
            t!("sample.button_types"),
            [
                row(vec![toggle, toggle_disabled, dropdown, split]),
                note(
                    SharedString::from(t!("sample.last_command", command = demo.last)),
                    cx,
                ),
            ],
            cx,
        ),
        section(
            t!("sample.checkbox"),
            [row(vec![two_state, three_state]), row(checks_disabled)],
            cx,
        ),
        section(
            t!("sample.radiobuttons"),
            [row(vec![radios, radios_disabled])],
            cx,
        ),
        section(
            t!("sample.segmented"),
            [row(vec![segmented, segmented_disabled])],
            cx,
        ),
        section(
            t!("sample.combobox"),
            [row(vec![combo, combo_disabled])],
            cx,
        ),
        section(
            t!("sample.slider"),
            [
                row(vec![
                    slider,
                    // Centred on the 32 px slider row.
                    div()
                        .h(px(32.))
                        .flex()
                        .items_center()
                        .child(note(SharedString::from(format!("{slider_value:.0}")), cx))
                        .into_any_element(),
                ]),
                slider_disabled,
            ],
            cx,
        ),
        section(t!("sample.numberbox"), [number], cx),
    ]
}

/// Records a command from a menu or the command bar and closes any popup.
fn command(label: &'static str, cx: &mut Context<Gallery>) -> MenuHandler {
    Rc::new(cx.listener(move |this, _: &gpui_kit::ClickEvent, _, cx| {
        this.demo.last = SharedString::from(label);
        this.demo.popup = None;
        this.demo.submenu = false;
        cx.notify();
    }))
}

fn sorts() -> [&'static str; 3] {
    [
        t!("sample.name"),
        t!("sample.date_modified"),
        t!("sample.size"),
    ]
}

#[inline(never)]
pub(super) fn menus_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.demo;
    let note = div()
        .text_size(px(12.))
        .line_height(px(16.))
        .text_color(crate::theme::text_secondary(cx))
        .child(SharedString::from(t!(
            "sample.last_command",
            command = demo.last
        )))
        .into_any_element();

    // MenuFlyout from a button: icons, accelerators, a toggle item, a
    // submenu of radio items, separators and a disabled item.
    let menu = Some({
        let sort_items = sorts()
            .iter()
            .enumerate()
            .map(|(ix, label)| {
                MenuEntry::Item(
                    MenuItem::new(SharedString::from(format!("menu-sort-{ix}")), *label)
                        .check(MenuCheck::Radio(ix == demo.sort))
                        .on_click(cx.listener(move |this, _: &gpui_kit::ClickEvent, _, cx| {
                            this.demo.sort = ix;
                            this.demo.last =
                                SharedString::from(t!("sample.sort_by", order = sorts()[ix]));
                            this.demo.popup = None;
                            this.demo.submenu = false;
                            cx.notify();
                        })),
                )
            })
            .collect();
        let open = command(t!("sample.open"), cx);
        let save = command(t!("UI3-editor.save"), cx);
        let entries = vec![
            MenuEntry::Item(
                MenuItem::new("menu-open", t!("sample.open"))
                    .icon("fluent/folder.svg")
                    .accelerator("Ctrl+O")
                    .on_click(move |e, w, cx| open(e, w, cx)),
            ),
            MenuEntry::Item(
                MenuItem::new("menu-save", t!("UI3-editor.save"))
                    .icon("fluent/document.svg")
                    .accelerator("Ctrl+S")
                    .on_click(move |e, w, cx| save(e, w, cx)),
            ),
            MenuEntry::Separator,
            MenuEntry::Item(
                MenuItem::new("menu-hidden", t!("sample.show_hidden_items"))
                    .check(MenuCheck::Toggle(demo.show_hidden))
                    .on_click(cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                        this.demo.show_hidden = !this.demo.show_hidden;
                        this.demo.last = t!("sample.toggle_hidden_items").into();
                        this.demo.popup = None;
                        cx.notify();
                    })),
            ),
            MenuEntry::Item(
                MenuItem::new("menu-sort", t!("sample.sort_by_label"))
                    .submenu(demo.submenu, sort_items)
                    .on_click(cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                        this.demo.submenu = !this.demo.submenu;
                        cx.notify();
                    })),
            ),
            MenuEntry::Separator,
            MenuEntry::Item(
                MenuItem::new("menu-delete", t!("UI3-detail.network.delete"))
                    .icon("fluent/delete.svg")
                    .accelerator("Del")
                    .disabled(true),
            ),
        ];
        menu_flyout(
            "menu-flyout",
            demo.popup == Some(Popup::Menu),
            entries,
            None,
            dismiss(cx),
            cx,
        )
    });
    let menu_button = dropdown_button(
        "menu-button",
        t!("sample.options"),
        demo.popup == Some(Popup::Menu),
        popup_toggle(Popup::Menu, cx),
        menu,
        cx,
    );

    // Context menu: the same MenuFlyout, opened at the pointer.
    let context = demo.context_at.map(|at| {
        let cut = command(t!("sample.cut"), cx);
        let copy = command(t!("sample.copy"), cx);
        let paste = command(t!("sample.paste"), cx);
        menu_flyout(
            "context-menu",
            demo.popup == Some(Popup::Context),
            vec![
                MenuEntry::Item(
                    MenuItem::new("context-cut", t!("sample.cut"))
                        .accelerator("Ctrl+X")
                        .on_click(move |e, w, cx| cut(e, w, cx)),
                ),
                MenuEntry::Item(
                    MenuItem::new("context-copy", t!("sample.copy"))
                        .icon("fluent/copy.svg")
                        .accelerator("Ctrl+C")
                        .on_click(move |e, w, cx| copy(e, w, cx)),
                ),
                MenuEntry::Item(
                    MenuItem::new("context-paste", t!("sample.paste"))
                        .accelerator("Ctrl+V")
                        .on_click(move |e, w, cx| paste(e, w, cx)),
                ),
            ],
            Some(at),
            dismiss(cx),
            cx,
        )
    });
    let target = div()
        .id("context-target")
        .test_support()
        .h(px(96.))
        .w(px(320.))
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::control_stroke(cx))
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(crate::theme::text_secondary(cx))
        .child(t!("sample.right_click_here"))
        .on_mouse_down(
            gpui_kit::MouseButton::Right,
            cx.listener(|this, e: &gpui_kit::MouseDownEvent, _, cx| {
                this.demo.context_at = Some(e.position);
                this.demo.popup = Some(Popup::Context);
                cx.notify();
            }),
        )
        .into_any_element();

    // CommandBar: primary commands, a toggle and the overflow menu.
    let overflow_menu = {
        let settings = command(t!("gallery.settings"), cx);
        let refresh = command(t!("host.refresh"), cx);
        menu_flyout(
            "bar-overflow",
            demo.popup == Some(Popup::Overflow),
            vec![
                MenuEntry::Item(
                    MenuItem::new("bar-settings", t!("gallery.settings"))
                        .icon("fluent/settings.svg")
                        .on_click(move |e, w, cx| settings(e, w, cx)),
                ),
                MenuEntry::Item(
                    MenuItem::new("bar-refresh", t!("host.refresh"))
                        .icon("fluent/arrow-clockwise.svg")
                        .accelerator("F5")
                        .on_click(move |e, w, cx| refresh(e, w, cx)),
                ),
            ],
            None,
            dismiss(cx),
            cx,
        )
    };
    let button = |id: &'static str, label: &'static str, icon, cx: &mut Context<Gallery>| {
        BarCommand::Button {
            id: id.into(),
            label: label.into(),
            icon,
            toggled: None,
            disabled: false,
            on_click: command(label, cx),
        }
    };
    let primary = vec![
        button("bar-add", t!("motion.add"), "fluent/add.svg", cx),
        button(
            "bar-edit",
            t!("UI3-detail.network.edit"),
            "fluent/edit.svg",
            cx,
        ),
        button("bar-copy", t!("sample.copy"), "fluent/copy.svg", cx),
        BarCommand::Separator,
        BarCommand::Button {
            id: "bar-preview".into(),
            label: t!("sample.preview").into(),
            icon: "fluent/eye.svg",
            toggled: Some(demo.preview),
            disabled: false,
            on_click: Rc::new(cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                this.demo.preview = !this.demo.preview;
                this.demo.last = t!("sample.toggle_preview").into();
                cx.notify();
            })),
        },
        BarCommand::Button {
            id: "bar-delete".into(),
            label: t!("sample.remove").into(),
            icon: "fluent/delete.svg",
            toggled: None,
            disabled: true,
            on_click: Rc::new(|_, _, _| {}),
        },
    ];
    let bar = command_bar(
        "command-bar",
        primary,
        Some(BarOverflow {
            open: demo.popup == Some(Popup::Overflow),
            on_more: Rc::new(popup_toggle(Popup::Overflow, cx)),
            menu: overflow_menu,
        }),
        true,
        cx,
    );
    // DefaultLabelPosition="Collapsed": icons only, labels in tooltips.
    let compact_bar = command_bar(
        "command-bar-compact",
        vec![
            button("bar-compact-add", t!("motion.add"), "fluent/add.svg", cx),
            button(
                "bar-compact-edit",
                t!("UI3-detail.network.edit"),
                "fluent/edit.svg",
                cx,
            ),
            button("bar-compact-copy", t!("sample.copy"), "fluent/copy.svg", cx),
        ],
        None,
        false,
        cx,
    );

    vec![
        section(t!("sample.menuflyout"), [menu_button, note], cx),
        section(
            t!("sample.context_menu"),
            std::iter::once(target).chain(context),
            cx,
        ),
        section(t!("sample.commandbar"), [bar, compact_bar], cx),
    ]
}

#[inline(never)]
pub(super) fn dialogs_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.demo;
    let note = |text: SharedString, cx: &App| {
        div()
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(crate::theme::text_secondary(cx))
            .child(text)
            .into_any_element()
    };

    // ContentDialog: Save is the default button.
    let dialog = Some({
        let view = cx.entity().downgrade();
        content_dialog(
            "dialog",
            demo.dialog_open,
            t!("sample.save_your_work"),
            div().child(t!("sample.unsaved_changes")).into_any_element(),
            DialogButtons {
                primary: Some(t!("UI3-editor.save")),
                secondary: Some(t!("sample.don_t_save")),
                close: t!("UI3-editor.cancel"),
                default: DialogResult::Primary,
            },
            Rc::new(move |result, _, cx| {
                view.update(cx, |this, cx| {
                    this.demo.dialog_open = false;
                    this.demo.dialog_result = SharedString::from(match result {
                        DialogResult::Primary => t!("UI3-editor.save"),
                        DialogResult::Secondary => t!("sample.don_t_save"),
                        DialogResult::None => t!("UI3-editor.cancel"),
                    });
                    cx.notify();
                })
                .ok();
            }),
        )
    });
    let open_dialog = action_button(
        "dialog-open",
        t!("sample.show_dialog"),
        BtnStyle::new(ButtonVariant::Default, Size::Medium),
        cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
            this.demo.dialog_open = true;
            cx.notify();
        }),
    );
    let dialog_note = note(
        SharedString::from(t!("sample.dialog_result", result = demo.dialog_result)),
        cx,
    );

    // Flyout: arbitrary content in a light-dismiss popup.
    let flyout = Some({
        let confirm = cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
            this.demo.popup = None;
            this.demo.last = t!("sample.recents_cleared").into();
            cx.notify();
        });
        flyout_panel(
            "flyout",
            demo.popup == Some(Popup::Flyout),
            div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .items_start()
                .child(t!("sample.clear_confirmation"))
                .child(action_button(
                    "flyout-confirm",
                    t!("sample.clear_recents"),
                    BtnStyle::new(ButtonVariant::Default, Size::Medium),
                    confirm,
                ))
                .into_any_element(),
            dismiss(cx),
            cx,
        )
    });
    let flyout_button = div()
        .flex()
        .flex_col()
        .items_start()
        .child(action_button(
            "flyout-open",
            t!("sample.clear_recents_label"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            popup_toggle(Popup::Flyout, cx),
        ))
        .children(flyout)
        .into_any_element();

    // TeachingTip below its target; it stays open until closed.
    let tip = demo.tip_open.then(|| {
        let view = cx.entity().downgrade();
        let got_it = cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
            this.demo.tip_open = false;
            cx.notify();
        });
        teaching_tip(
            "tip",
            t!("sample.pin_your_favorite_samples"),
            t!("sample.pin_hint"),
            Some(action_button(
                "tip-action",
                t!("sample.got_it"),
                BtnStyle::new(ButtonVariant::Primary, Size::Medium),
                got_it,
            )),
            move |_, cx| {
                view.update(cx, |this, cx| {
                    this.demo.tip_open = false;
                    cx.notify();
                })
                .ok();
            },
            cx,
        )
    });
    let tip_target = div()
        .flex()
        .flex_col()
        .items_start()
        .child(action_button(
            "tip-target",
            t!("sample.show_tip"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                this.demo.tip_open = !this.demo.tip_open;
                cx.notify();
            }),
        ))
        .children(tip)
        .into_any_element();

    vec![
        section(
            t!("sample.contentdialog"),
            std::iter::once(div().flex().child(open_dialog).into_any_element())
                .chain(std::iter::once(dialog_note))
                .chain(dialog),
            cx,
        ),
        section(t!("sample.flyout"), [flyout_button], cx),
        section(t!("sample.teachingtip"), [tip_target], cx),
    ]
}

fn nav_items() -> [(&'static str, &'static str, Option<&'static str>, usize); 6] {
    [
        (t!("sample.home"), "fluent/globe.svg", None, 0),
        (
            t!("sample.collections"),
            "fluent/grid.svg",
            Some("group"),
            0,
        ),
        (t!("sample.recent"), "fluent/document.svg", Some("child"), 1),
        (
            t!("sample.favorites"),
            "fluent/folder.svg",
            Some("child"),
            1,
        ),
        (t!("sample.people"), "fluent/person.svg", None, 0),
        (t!("gallery.settings"), "fluent/settings.svg", None, 0),
    ]
}
fn breadcrumb_labels() -> [&'static str; 4] {
    [
        t!("sample.home"),
        t!("sample.documents"),
        t!("sample.design"),
        t!("sample.specs"),
    ]
}
fn selector() -> [&'static str; 3] {
    [
        t!("sample.recent"),
        t!("sample.shared"),
        t!("sample.favorites"),
    ]
}

#[inline(never)]
pub(super) fn navigation_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.demo;

    // NavigationView pane with an expandable group.
    // Where an item sits among those shown; a hidden child's indicator
    // stays on its group, as in WinUI.
    let navigation = nav_items();
    let documents = tab_names();
    let shown = |item: usize| {
        let hidden = |i: usize| navigation[i].2 == Some("child") && !demo.nav_expanded;
        if hidden(item) {
            1
        } else {
            (0..item).filter(|&i| !hidden(i)).count()
        }
    };
    let mut pane = div()
        .id("nav-pane")
        .relative()
        .w(px(320.))
        .py(px(4.))
        .flex()
        .flex_col();
    for (ix, (label, icon, kind, depth)) in navigation.iter().enumerate() {
        if kind == &Some("child") && !demo.nav_expanded {
            continue;
        }
        let is_group = kind == &Some("group");
        let on_click = {
            let view = cx.entity().downgrade();
            move |_: &mut Window, cx: &mut App| {
                view.update(cx, |this, cx| {
                    if is_group {
                        this.demo.nav_expanded = !this.demo.nav_expanded;
                    } else {
                        this.demo.nav_prev = this.demo.nav_selected;
                        this.demo.nav_selected = ix;
                    }
                    cx.notify();
                })
                .ok();
            }
        };
        pane = pane.child(nav_view_item(
            SharedString::from(format!("nav-item-{ix}")),
            Some(icon),
            label,
            *depth,
            !is_group && demo.nav_selected == ix,
            is_group.then_some(demo.nav_expanded),
            on_click,
            cx,
        ));
    }
    let pane = pane.child(nav_selection_indicator(
        "nav-indicator",
        4.,
        shown(demo.nav_prev),
        shown(demo.nav_selected),
        cx,
    ));
    // An item with live content: a status dot, a name and a trailing badge,
    // as the professional pane lists networks.
    let network = t!("motion.weekend_lan");
    let pane = pane.child(nav_view_item_content(
        "nav-item-network",
        network,
        InfoBadge::Dot(Status::Success).render("nav-item-network-dot", network.into(), cx),
        Some(div().truncate().child(network).into_any_element()),
        vec![status_badge(
            "nav-item-network-online",
            Status::Neutral,
            t!("UI3-shell.online_count", count = 2),
            cx,
        )],
        false,
        |_, _| {},
        cx,
    ));
    let nav = div()
        .flex()
        .flex_row()
        .gap(px(16.))
        .child(pane)
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .child(SharedString::from(t!(
                    "sample.selected",
                    name = navigation[demo.nav_selected].0
                ))),
        )
        .into_any_element();

    let crumbs = breadcrumb_bar(
        "crumbs",
        &breadcrumb_labels()[..demo.crumbs],
        index_handler(cx, |this, ix| this.demo.crumbs = ix + 1),
        cx,
    );
    let reset_crumbs = action_button(
        "crumbs-reset",
        t!("sample.reset_path"),
        BtnStyle::new(ButtonVariant::Default, Size::Medium),
        cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
            this.demo.crumbs = breadcrumb_labels().len();
            cx.notify();
        }),
    );

    let selector = selector_bar(
        "selector",
        &selector(),
        demo.selector,
        index_handler(cx, |this, ix| this.demo.selector = ix),
        cx,
    );

    let tabs: Vec<Tab> = demo
        .tabs
        .iter()
        .map(|n| Tab {
            label: documents[n % documents.len()],
            icon: "fluent/document.svg",
        })
        .collect();
    let content = SharedString::from(match demo.tabs.get(demo.tab_selected) {
        Some(n) => t!(
            "sample.contents_of",
            document = documents[n % documents.len()]
        ),
        None => t!("sample.no_open_documents").to_owned(),
    });
    let tab_view = tab_view(
        "tabs",
        &tabs,
        demo.tab_selected,
        index_handler(cx, |this, ix| this.demo.tab_selected = ix),
        index_handler(cx, |this, ix| {
            if ix < this.demo.tabs.len() {
                this.demo.tabs.remove(ix);
            }
            let last = this.demo.tabs.len().saturating_sub(1);
            this.demo.tab_selected = this.demo.tab_selected.min(last);
        }),
        {
            let view = cx.entity().downgrade();
            move |_, cx| {
                view.update(cx, |this, cx| {
                    let next = this.demo.next_tab;
                    this.demo.next_tab += 1;
                    this.demo.tabs.push(next);
                    this.demo.tab_selected = this.demo.tabs.len() - 1;
                    cx.notify();
                })
                .ok();
            }
        },
        div().child(content).into_any_element(),
        cx,
    );

    vec![
        section(t!("sample.navigationview"), [nav], cx),
        section(
            t!("sample.breadcrumbbar"),
            [crumbs, div().flex().child(reset_crumbs).into_any_element()],
            cx,
        ),
        section(t!("sample.selectorbar"), [selector], cx),
        section(t!("sample.tabview"), [tab_view], cx),
    ]
}

fn tab_names() -> [&'static str; 5] {
    [
        t!("sample.document_1"),
        t!("sample.document_2"),
        t!("sample.document_3"),
        t!("UI3-reclaim.reclaim.notes"),
        t!("sample.draft"),
    ]
}

/// An index callback that updates the gallery's demo state and redraws.
fn index_handler(
    cx: &mut Context<Gallery>,
    update: impl Fn(&mut Gallery, usize) + 'static,
) -> IndexHandler {
    let view = cx.entity().downgrade();
    Rc::new(move |ix, _, cx| {
        view.update(cx, |this, cx| {
            update(this, ix);
            cx.notify();
        })
        .ok();
    })
}

/// The four squares of WinUI Gallery's StackPanel and Grid samples
/// (StackPanelPage.xaml, GridPage.xaml: Red, Blue, Green, Yellow).
const SAMPLE_FILLS: [u32; 4] = [0xFF0000, 0x0000FF, 0x008000, 0xFFFF00];

/// A WinUI Slider with its Header above it: 14/20 text, 4 px below
/// (SliderHeaderThemeMargin 0,0,0,4, Slider_themeresources.xaml).
fn headed(header: &'static str, slider: AnyElement) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(div().text_size(px(14.)).line_height(px(20.)).child(header))
        .child(slider)
        .into_any_element()
}

fn spacing_slider(value: f32, cx: &mut Context<Gallery>) -> Entity<SliderState> {
    // WinUI Gallery's spacing sliders: 0–16 in steps of 1, starting at 8.
    let state = cx.new(|_| {
        SliderState::new()
            .min(0.)
            .max(16.)
            .step(1.)
            .default_value(SliderValue::Single(value))
    });
    cx.observe(&state, |_, _, cx| cx.notify()).detach();
    state
}

#[inline(never)]
pub(super) fn layout_page(
    view: &Gallery,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let demo = &view.demo;
    let fg = cx.theme().foreground;
    let toggle = |ix: usize, cx: &mut Context<Gallery>| -> crate::kit::controls::Handler {
        Rc::new(cx.listener(move |this, _, _, cx| {
            this.demo.layout_open[ix] = !this.demo.layout_open[ix];
            cx.notify();
        }))
    };
    let expanders = div()
        .flex()
        .flex_col()
        .gap(px(8.))
        .w(px(480.))
        .child(expander(
            "layout-expander",
            t!("sample.expander_header"),
            div()
                .child(t!("sample.this_is_in_the_content"))
                .into_any_element(),
            demo.layout_open[0],
            toggle(0, cx),
            cx,
        ))
        .child(expander(
            "layout-expander-2",
            t!("sample.expander_with_a_longer_body"),
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(t!("sample.expander_body"))
                .child(t!("sample.closed_only_the_header_shows"))
                .into_any_element(),
            demo.layout_open[1],
            toggle(1, cx),
            cx,
        ))
        .into_any_element();

    // StackPanelPage.xaml: 40x40 squares.
    let square = |fill: u32| div().size(px(40.)).flex_shrink_0().bg(gpui_kit::rgb(fill));
    let stack_spacing = demo.stack_spacing.read(cx).value().end();
    let mut stack = div()
        .id("layout-stack")
        .test_support()
        .flex()
        .gap(px(stack_spacing));
    stack = if demo.stack_horizontal {
        stack.flex_row()
    } else {
        stack.flex_col()
    };
    let stack = stack.children(SAMPLE_FILLS.map(square));
    let orientation = fluent_radio_group(
        "layout-orientation",
        t!("sample.orientation"),
        &[t!("sample.horizontal"), t!("sample.vertical")],
        if demo.stack_horizontal { 0 } else { 1 },
        false,
        cx.listener(|this, ix: &usize, _, cx| {
            this.demo.stack_horizontal = *ix == 0;
            cx.notify();
        }),
        cx,
    );
    let stack_slider = fluent_slider(
        "layout-stack-spacing",
        t!("sample.spacing"),
        &demo.stack_spacing,
        false,
        window,
        cx,
    );
    let stack_row =
        div()
            .flex()
            .flex_row()
            .gap(px(48.))
            .child(div().w(px(240.)).child(stack))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .w(px(240.))
                    .child(orientation)
                    .child(headed(t!("sample.spacing"), stack_slider))
                    .child(div().text_size(px(14.)).line_height(px(20.)).child(
                        SharedString::from(t!(
                            "sample.spacing_stack_spacing_0",
                            stack_spacing = format!("{stack_spacing:.0}")
                        )),
                    )),
            )
            .into_any_element();

    let col = demo.grid_columns.read(cx).value().end();
    let row = demo.grid_rows.read(cx).value().end();
    // GridPage.xaml: a 240x160 grid of 3 columns and 3 rows with 50x50
    // squares in four of its cells.
    let cell = |fill: Option<u32>| {
        let c = div().h(px(50.)).w(px(50.));
        match fill {
            Some(f) => c.bg(gpui_kit::rgb(f)),
            None => c,
        }
    };
    let grid = div()
        .id("layout-grid")
        .test_support()
        .w(px(240.))
        .h(px(160.))
        .grid()
        .grid_cols(3)
        .gap_x(px(col))
        .gap_y(px(row))
        .child(cell(Some(SAMPLE_FILLS[0])))
        .child(cell(None))
        .child(cell(Some(SAMPLE_FILLS[1])))
        .child(cell(None))
        .child(cell(Some(SAMPLE_FILLS[2])))
        .child(cell(None))
        .child(cell(None))
        .child(cell(None))
        .child(cell(Some(SAMPLE_FILLS[3])));
    let col_slider = fluent_slider(
        "layout-grid-columns",
        t!("sample.columnspacing"),
        &demo.grid_columns,
        false,
        window,
        cx,
    );
    let row_slider = fluent_slider(
        "layout-grid-rows",
        t!("sample.rowspacing"),
        &demo.grid_rows,
        false,
        window,
        cx,
    );
    let grid_row = div()
        .flex()
        .flex_row()
        .gap(px(48.))
        .child(grid)
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .w(px(240.))
                .child(headed(t!("sample.columnspacing"), col_slider))
                .child(headed(t!("sample.rowspacing"), row_slider)),
        )
        .into_any_element();

    let lines = (1..=24).map(|n| {
        div()
            .py(px(6.))
            .text_size(px(14.))
            .line_height(px(20.))
            .text_color(fg)
            .child(SharedString::from(t!("sample.item_n", n = n)))
    });
    let scroller = div()
        .w(px(320.))
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .child(scroll_viewer(
            "layout-scroll",
            200.,
            div()
                .px(px(12.))
                .flex()
                .flex_col()
                .children(lines)
                .into_any_element(),
            window,
            cx,
        ))
        .into_any_element();

    let wide = (1..=24).map(|n| {
        div()
            .flex_shrink_0()
            .w(px(96.))
            .py(px(6.))
            .text_size(px(14.))
            .line_height(px(20.))
            .text_color(fg)
            .child(SharedString::from(t!("sample.item_n", n = n)))
    });
    let handle = crate::kit::layout::scroll_handle("layout-scroll-horizontal", window, cx);
    let sideways = div()
        .w(px(320.))
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .child(scroll_viewer_horizontal(
            "layout-scroll-horizontal",
            &handle,
            div()
                .px(px(12.))
                .pb(px(12.))
                .flex()
                .flex_row()
                .children(wide),
            cx,
        ))
        .into_any_element();

    let cards = card("layout-card", cx)
        .w(px(320.))
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .font_semibold()
                .text_color(fg)
                .child(t!("sample.card")),
        )
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(fg)
                .child(t!("sample.card_body")),
        )
        .into_any_element();
    vec![
        section(t!("sample.expander"), [expanders], cx),
        section(t!("sample.card"), [cards], cx),
        section(t!("sample.stackpanel"), [stack_row], cx),
        section(t!("sample.grid"), [grid_row], cx),
        section(t!("sample.scrollviewer"), [scroller], cx),
        section(t!("sample.scrollviewer_horizontal"), [sideways], cx),
    ]
}

#[inline(never)]
pub(super) fn feedback_page(view: &Gallery, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    use gpui_kit::{StatefulInteractiveElement as _, component::Sizable as _};
    let fg = cx.theme().foreground;
    let badges = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .gap(px(8.))
        .child(status_badge(
            "badge-success",
            Status::Success,
            t!("sample.18_ms_direct"),
            cx,
        ))
        .child(status_badge(
            "badge-caution",
            Status::Caution,
            t!("sample.relayed"),
            cx,
        ))
        .child(status_badge(
            "badge-critical",
            Status::Critical,
            t!("sample.offline"),
            cx,
        ))
        .child(status_badge(
            "badge-info",
            Status::Informational,
            t!("host.connecting"),
            cx,
        ))
        .child(status_badge(
            "badge-neutral",
            Status::Neutral,
            t!("state.stopped"),
            cx,
        ))
        .into_any_element();
    // A badge in a narrow column truncates and shows its text in a tooltip.
    let narrow = div()
        .w(px(140.))
        .flex()
        .child(status_badge(
            "badge-long",
            Status::Success,
            t!("sample.42_ms_direct_via_relay_eu_west"),
            cx,
        ))
        .into_any_element();

    let ip_row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(fg)
                .child("10.144.144.3"),
        )
        .child(copy_button(
            "copy-ip",
            t!("sample.copy_ip_address"),
            t!("sample.copied"),
            "10.144.144.3",
        ))
        .into_any_element();

    let hint = div()
        .id("tooltip-target")
        .test_support()
        .tooltip(fluent_tooltip(t!("sample.connection_type_hint")))
        .tooltip_show_delay(TOOLTIP_SHOW_DELAY)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .text_size(px(14.))
        .line_height(px(20.))
        .text_color(fg)
        .child(t!("sample.connection_type"))
        .child(
            gpui_kit::component::Icon::default()
                .path("fluent/info.svg")
                .with_size(gpui_kit::component::Size::Size(px(16.)))
                .text_color(crate::theme::text_secondary(cx)),
        )
        .into_any_element();

    let caption = |text: &'static str, cx: &Context<Gallery>| {
        div()
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(crate::theme::text_secondary(cx))
            .child(text)
            .into_any_element()
    };
    let bars = div()
        .w(px(360.))
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(caption(t!("sample.adapter_step"), cx))
        .child(progress_bar(
            "progress-determinate",
            t!("sample.creating_virtual_adapter"),
            Some(0.4),
            ProgressState::Running,
            cx,
        ))
        .child(caption(t!("host.connecting"), cx))
        .child(progress_bar(
            "progress-indeterminate",
            t!("host.connecting"),
            None,
            ProgressState::Running,
            cx,
        ))
        .child(caption(t!("sample.paused"), cx))
        .child(progress_bar(
            "progress-paused",
            t!("sample.paused"),
            Some(0.6),
            ProgressState::Paused,
            cx,
        ))
        .child(caption(t!("sample.failed"), cx))
        .child(progress_bar(
            "progress-error",
            t!("sample.failed"),
            Some(0.8),
            ProgressState::Error,
            cx,
        ))
        .into_any_element();
    // A loading state sits beside the bars so the page keeps its height.
    let bars = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_start()
        .gap(px(24.))
        .child(bars)
        .child(loading_state("loading-state", t!("host.connecting"), cx))
        .into_any_element();

    let empty = empty_state(
        "empty-networks",
        "fluent/globe.svg",
        t!("sample.no_networks_yet"),
        t!("sample.empty_networks_hint"),
        Some(action_button(
            "empty-create",
            t!("sample.create_network"),
            BtnStyle::new(ButtonVariant::Primary, Size::Medium),
            cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
                this.demo.last = t!("sample.create_network").into();
                cx.notify();
            }),
        )),
        cx,
    );

    let popout = div()
        .flex()
        .flex_col()
        .items_start()
        .gap(px(8.))
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(fg)
                .child(t!("sample.popout_hint")),
        )
        .child(action_button(
            "popout-open",
            t!("sample.pop_out"),
            BtnStyle::new(ButtonVariant::Default, Size::Medium),
            cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| this.open_popout(cx)),
        ))
        .into_any_element();

    let cards = selection_cards(
        "mode-cards",
        t!("sample.how_do_you_want_to_use_easytier"),
        &[
            CardChoice {
                icon: "fluent/people-community.svg",
                title: t!("sample.simple"),
                description: t!("sample.simple_description"),
            },
            CardChoice {
                icon: "fluent/developer-board.svg",
                title: t!("sample.professional"),
                description: t!("sample.professional_description"),
            },
        ],
        view.demo.mode_choice,
        {
            let view = cx.entity().downgrade();
            Rc::new(move |ix, _, cx| {
                view.update(cx, |this, cx| {
                    this.demo.mode_choice = ix;
                    cx.notify();
                })
                .ok();
            })
        },
        cx,
    );

    vec![
        section(t!("sample.status_badge"), [badges, narrow], cx),
        section(t!("sample.copy_button"), [ip_row], cx),
        section(t!("sample.tooltip"), [hint], cx),
        section(t!("sample.progressbar"), [bars], cx),
        section(t!("sample.empty_state"), [empty], cx),
        section(t!("sample.selection_cards"), [cards], cx),
        section(t!("sample.pop_out_window"), [popout], cx),
    ]
}

/// The room status pop-out (doc#23 S3): an always-on-top, resizable window
/// with its own title bar, the room's address, and a scrolling peer list.
pub(super) struct RoomPopOut;

/// Demo peers: name, virtual address, status, latency text.
fn peers() -> [(&'static str, &'static str, Status, &'static str); 9] {
    [
        (
            "alice-desktop",
            "10.144.144.4",
            Status::Success,
            t!("sample.12_ms_direct"),
        ),
        (
            "bob-laptop",
            "10.144.144.5",
            Status::Success,
            t!("sample.18_ms_direct"),
        ),
        (
            "carol-nas",
            "10.144.144.6",
            Status::Caution,
            t!("sample.64_ms_relayed"),
        ),
        (
            "dave-steamdeck",
            "10.144.144.7",
            Status::Success,
            t!("sample.23_ms_direct"),
        ),
        (
            "erin-phone",
            "10.144.144.8",
            Status::Caution,
            t!("sample.97_ms_relayed"),
        ),
        (
            "frank-server-in-the-basement",
            "10.144.144.9",
            Status::Success,
            t!("sample.5_ms_direct"),
        ),
        (
            "grace-tablet",
            "10.144.144.10",
            Status::Informational,
            t!("host.connecting"),
        ),
        (
            "heidi-pc",
            "10.144.144.11",
            Status::Critical,
            t!("sample.offline"),
        ),
        (
            "ivan-mini",
            "10.144.144.12",
            Status::Success,
            t!("sample.31_ms_direct"),
        ),
    ]
}

impl gpui_kit::Render for RoomPopOut {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        use crate::kit::popout;
        let fg = cx.theme().foreground;
        let secondary = crate::theme::text_secondary(cx);
        let header = div()
            .flex_shrink_0()
            .px(px(16.))
            .pb(px(12.))
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(20.))
                            .line_height(px(28.))
                            .font_semibold()
                            .child(t!("motion.weekend_lan")),
                    )
                    .child(status_badge(
                        "popout-badge",
                        Status::Success,
                        t!("sample.connected"),
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .text_color(secondary)
                            .child("10.144.144.3"),
                    )
                    .child(copy_button(
                        "popout-copy",
                        t!("sample.copy_ip_address"),
                        t!("sample.copied"),
                        "10.144.144.3",
                    )),
            );
        let mut rows = div().flex().flex_col().pb(px(4.));
        for (ix, (name, ip, status, latency)) in peers().into_iter().enumerate() {
            let row = div()
                .w_full()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .truncate()
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .child(name),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(secondary)
                                .child(ip),
                        ),
                )
                .child(div().flex_shrink_0().max_w(px(160.)).child(status_badge(
                    SharedString::from(format!("popout-peer-{ix}-badge")),
                    status,
                    latency,
                    cx,
                )))
                .into_any_element();
            rows = rows.child(popout::list_view_item(
                SharedString::from(format!("popout-peer-{ix}")),
                t!(
                    "sample.peer_summary",
                    name = name,
                    ip = ip,
                    latency = latency
                ),
                row,
                cx,
            ));
        }
        crate::i18n::root()
            .id("popout-root")
            .test_support()
            .size_full()
            .flex()
            .flex_col()
            .bg(popout::surface(cx))
            .text_color(fg)
            .child(popout::title_bar(
                "popout-title",
                "fluent/people-community.svg",
                t!("motion.weekend_lan"),
                t!("control.close"),
                Rc::new(|_, window, _| window.remove_window()),
                window,
                cx,
            ))
            .child(header)
            .child(
                div()
                    .flex_shrink_0()
                    .px(px(16.))
                    .pb(px(4.))
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .font_semibold()
                    .child(t!("UI3-editor.peers")),
            )
            .child(crate::kit::layout::scroll_viewer_fill(
                "popout-peers",
                rows.into_any_element(),
                window,
                cx,
            ))
    }
}

impl Gallery {
    /// Opens the room pop-out, or brings the open one forward: one per room.
    pub(super) fn open_popout(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.demo.popout
            && handle
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
        {
            return;
        }
        let options = crate::kit::popout::window_options(
            t!("motion.weekend_lan"),
            px(420.),
            px(520.),
            gpui_kit::size(px(320.), px(240.)),
            cx,
        );
        self.demo.popout = gpui_kit::open_window(options, cx, |window, cx| {
            crate::kit::popout::pin(window);
            cx.new(|_| RoomPopOut)
        })
        .ok()
        .map(|(handle, _)| handle);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Specimen {
    Index,
    Groups,
    Footer,
    Badges,
    List,
    Table,
    Search,
    Toc,
    Description,
    Statistics,
}

impl Specimen {
    pub(super) const PAGES: [(Self, &'static str); 9] = [
        (Self::Groups, "kit-groups"),
        (Self::Footer, "kit-footer"),
        (Self::Badges, "kit-badges"),
        (Self::List, "kit-list"),
        (Self::Table, "kit-table"),
        (Self::Search, "kit-search"),
        (Self::Toc, "kit-toc"),
        (Self::Description, "kit-description"),
        (Self::Statistics, "kit-statistics"),
    ];

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Index => t!("kit.shell_data"),
            Self::Groups => t!("kit.group_headers"),
            Self::Footer => t!("kit.footer"),
            Self::Badges => t!("kit.badges"),
            Self::List => t!("kit.list"),
            Self::Table => t!("kit.table"),
            Self::Search => t!("kit.search"),
            Self::Toc => t!("kit.toc"),
            Self::Description => t!("kit.description"),
            Self::Statistics => t!("kit.statistics"),
        }
    }
}

use crate::kit::{
    description::{description_list, stat_card},
    list::{
        ListRow, list_view, list_view_item, selectable_list, virtual_list_item, virtual_list_view,
    },
    navigation::{InfoBadge, PaneItem, navigation_pane},
    search::search_box,
    table::{Column, DataTable, ElementColumn, Row, element_table, element_table_row},
    toc::table_of_contents,
};
use gpui_kit::{
    ListAlignment, ListState, ScrollHandle, StatefulInteractiveElement as _,
    UniformListScrollHandle,
};

const NODES: [(&str, &str, &str); 3] = [
    ("atlas", "192.0.2.10", "TCP"),
    ("juniper", "192.0.2.12", "UDP"),
    ("cedar", "192.0.2.11", "QUIC"),
];

pub(super) struct KitDemo {
    table: Entity<DataTable>,
    query: Entity<InputState>,
    rows: ListState,
    selected: Option<usize>,
    pane_item: usize,
    anchors: ScrollHandle,
    /// The virtualized ListView sample.
    events: UniformListScrollHandle,
    /// The element table sample's horizontal ScrollViewer.
    cells: ScrollHandle,
    pub(super) content_focus: gpui_kit::FocusHandle,
}

fn demo_table(cx: &mut Context<Gallery>) -> Entity<DataTable> {
    cx.new(|_| {
        DataTable::new(
            "node-table",
            vec![
                Column {
                    label: t!("kit.host").into(),
                    width: px(200.),
                },
                Column {
                    label: t!("UI3-detail.network.addresses").into(),
                    width: px(200.),
                },
            ],
            NODES
                .iter()
                .map(|&(name, ip, protocol)| Row {
                    cells: vec![name.into(), ip.into()],
                    details: Some(format!("{} · {} {ip}", t!("kit.connection"), protocol).into()),
                })
                .collect(),
            px(204.),
        )
    })
}

impl KitDemo {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Gallery>) -> Self {
        let query = cx.new(|cx| InputState::new(window, cx).placeholder(t!("kit.search_hint")));
        cx.observe(&query, |_, _, cx| cx.notify()).detach();
        Self {
            table: demo_table(cx),
            query,
            rows: ListState::new(2, ListAlignment::Top, px(24.)),
            selected: Some(0),
            pane_item: 0,
            anchors: ScrollHandle::default(),
            events: UniformListScrollHandle::new(),
            cells: ScrollHandle::new(),
            content_focus: cx.focus_handle(),
        }
    }

    pub(super) fn localize(&mut self, window: &mut Window, cx: &mut Context<Gallery>) {
        self.table = demo_table(cx);
        self.query.update(cx, |input, cx| {
            input.set_placeholder(t!("kit.search_hint"), window, cx)
        });
    }
}

fn specimen_link(id: &'static str, page: Specimen, cx: &Context<Gallery>) -> AnyElement {
    action_button(
        id,
        page.title(),
        BtnStyle::new(ButtonVariant::Link, Size::Medium),
        cx.listener(move |view, _, window, cx| {
            // The activated link disappears. Keep Tab navigation inside the new page.
            view.kit.content_focus.focus(window, cx);
            view.page = Page::Kit(page);
            cx.notify();
        }),
    )
}

fn pane_sample(
    view: &Gallery,
    compact: bool,
    footer_sample: bool,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> AnyElement {
    use crate::kit::navigation::group_header;
    let select = index_handler(cx, |this, ix| this.kit.pane_item = ix);
    let item = |ix, id, label: &'static str, icon, badge, cx: &Context<Gallery>| {
        let select = select.clone();
        PaneItem {
            label: label.into(),
            icon,
            selected: view.kit.pane_item == ix,
            badge,
        }
        .render(id, compact, move |window, cx| select(ix, window, cx), cx)
    };
    let body = vec![
        group_header("pane-networks", t!("kit.networks"), compact, cx),
        item(0, "pane-atlas", "atlas", "fluent/globe.svg", None, cx),
        item(1, "pane-cedar", "cedar", "fluent/globe.svg", None, cx),
        group_header("pane-system", t!("kit.system"), compact, cx),
        item(
            2,
            "pane-report",
            t!("kit.cleanup"),
            "fluent/broom.svg",
            Some((InfoBadge::Count(2), t!("kit.pending", count = 2).into())),
            cx,
        ),
    ];
    let footer = item(
        3,
        "pane-settings",
        t!("gallery.settings"),
        "fluent/settings.svg",
        None,
        cx,
    );
    div()
        .h(px(if footer_sample { 144. } else { 240. }))
        .w(px(if compact { 48. } else { 264. }))
        .p_1()
        .rounded(px(6.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .child(navigation_pane("sample-pane", body, footer, window, cx))
        .into_any_element()
}

/// An element table: a remove button in each row's last cell, scrolling
/// sideways below 520 px.
fn element_cells_sample(scroll: &ScrollHandle, cx: &App) -> AnyElement {
    let columns = [
        ElementColumn {
            label: t!("kit.host").into(),
            width: Some(px(140.)),
        },
        ElementColumn {
            label: t!("UI3-detail.network.addresses").into(),
            width: None,
        },
        ElementColumn {
            label: t!("sample.remove").into(),
            width: Some(px(140.)),
        },
    ];
    let rows = NODES
        .iter()
        .enumerate()
        .map(|(ix, &(name, ip, _))| {
            element_table_row(
                SharedString::from(format!("node-cells-row-{ix}")),
                format!("{name} · {ip}"),
                &columns,
                px(520.),
                vec![
                    div().child(name).into_any_element(),
                    div().child(ip).into_any_element(),
                    action_button(
                        SharedString::from(format!("node-cells-remove-{ix}")),
                        t!("sample.remove"),
                        BtnStyle::new(ButtonVariant::Secondary, Size::Small),
                        |_, _, _| {},
                    ),
                ],
                cx,
            )
            .into_any_element()
        })
        .collect();
    element_table(
        "node-cells",
        t!("sample.table_cells"),
        &columns,
        px(520.),
        rows,
        scroll,
        cx,
    )
}

pub(super) fn kit_page(
    view: &Gallery,
    page: Specimen,
    window: &mut Window,
    cx: &mut Context<Gallery>,
) -> Vec<AnyElement> {
    let content = match page {
        Specimen::Index => {
            return Specimen::PAGES
                .into_iter()
                .map(|(page, id)| specimen_link(id, page, cx))
                .collect();
        }
        Specimen::Groups | Specimen::Footer => pane_sample(
            view,
            window.viewport_size().width < px(720.),
            page == Specimen::Footer,
            window,
            cx,
        ),
        Specimen::Badges => {
            let mut row = div().flex().flex_row().flex_wrap().gap_4();
            for (id, badge, label) in [
                (
                    "badge-count",
                    InfoBadge::Count(2),
                    t!("kit.pending", count = 2),
                ),
                (
                    "badge-dot",
                    InfoBadge::Dot(Status::Critical),
                    t!("kit.attention").to_owned(),
                ),
                (
                    "badge-icon",
                    InfoBadge::Icon("fluent/info.svg"),
                    t!("gallery.information").to_owned(),
                ),
            ] {
                row = row.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .id((gpui_kit::ElementId::from(id), "caption"))
                                .test_support()
                                .child(label.clone()),
                        )
                        .child(badge.render(id, label.into(), cx)),
                );
            }
            row.into_any_element()
        }
        Specimen::List => {
            let list = selectable_list(
                "nodes-list",
                Rc::from([
                    ListRow {
                        title: t!("sample.home").into(),
                        secondary: "atlas · 192.0.2.10".into(),
                    },
                    ListRow {
                        title: t!("sample.shared").into(),
                        secondary: "juniper · 192.0.2.12".into(),
                    },
                ]),
                view.kit.selected,
                &view.kit.rows,
                px(200.),
                index_handler(cx, |this, ix| this.kit.selected = Some(ix)),
            );
            // The eager ListView whose rows carry their own actions.
            let select = index_handler(cx, |this, ix| this.kit.selected = Some(ix));
            let items = [
                (t!("sample.home"), "atlas · 192.0.2.10"),
                (t!("sample.shared"), "juniper · 192.0.2.12"),
            ]
            .into_iter()
            .enumerate()
            .map(|(ix, (title, secondary))| {
                let select = select.clone();
                list_view_item(
                    SharedString::from(format!("nodes-list-actions-{ix}")),
                    title,
                    vec![secondary.into_any_element()],
                    view.kit.selected == Some(ix),
                    vec![action_button(
                        SharedString::from(format!("nodes-list-actions-remove-{ix}")),
                        t!("sample.remove"),
                        BtnStyle::new(ButtonVariant::Ghost, Size::Small).icon("fluent/delete.svg"),
                        |_, _, _| {},
                    )],
                    move |window, cx| select(ix, window, cx),
                    cx,
                )
            })
            .collect();
            div()
                .w(px(320.))
                .flex()
                .flex_col()
                .gap_4()
                .child(list)
                .child(
                    div()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .font_semibold()
                        .child(t!("sample.list_actions")),
                )
                .child(list_view(
                    "nodes-list-actions",
                    t!("sample.list_actions"),
                    items,
                    view.kit.selected,
                    select,
                ))
                .child(
                    div()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .font_semibold()
                        .child(t!("sample.virtual_list")),
                )
                .child(virtual_list_view(
                    "gallery-events",
                    t!("sample.virtual_list"),
                    500,
                    40.,
                    200.,
                    &view.kit.events,
                    |index, cx| {
                        let text = t!("sample.item_n", n = index + 1);
                        virtual_list_item(("gallery-event", index), text.clone(), 40., cx)
                            .child(div().truncate().child(text))
                            .into_any_element()
                    },
                    cx,
                ))
                .into_any_element()
        }
        Specimen::Table => div()
            .flex()
            .flex_col()
            .gap_4()
            .child(view.kit.table.clone())
            .child(
                div()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .font_semibold()
                    .child(t!("sample.table_cells")),
            )
            .child(element_cells_sample(&view.kit.cells, cx))
            .into_any_element(),
        Specimen::Search => {
            let query = view.kit.query.read(cx).value().to_lowercase();
            let mut results = div().flex().flex_col().gap_2().child(search_box(
                "nodes-search",
                t!("kit.search_hint"),
                &view.kit.query,
            ));
            let mut any = false;
            for (ix, (name, ip, _)) in NODES
                .iter()
                .enumerate()
                .filter(|(_, (name, ip, _))| name.contains(&query) || ip.contains(&query))
            {
                any = true;
                results = results.child(
                    div()
                        .id(("result", ix))
                        .test_support()
                        .child(format!("{name} · {ip}")),
                );
            }
            results
                .children((!any).then(|| t!("kit.no_matches")))
                .into_any_element()
        }
        Specimen::Toc => {
            let headings = [
                t!("UI3-detail.network.overview"),
                t!("UI3-detail.network.nodes"),
                t!("UI3-detail.network.routes"),
            ];
            let mut scroll = div()
                .id("section-scroll")
                .test_support()
                .h(px(140.))
                .overflow_y_scroll()
                .track_scroll(&view.kit.anchors);
            for (ix, title) in headings.iter().enumerate() {
                scroll = scroll.child(
                    div()
                        .id(("anchor", ix))
                        .test_support()
                        .min_h(px(140.))
                        .p_2()
                        .bg(crate::theme::card_fill(cx))
                        .child(*title),
                );
            }
            div()
                .flex()
                .flex_row()
                .gap_4()
                .child(table_of_contents(
                    "section-links",
                    t!("kit.toc"),
                    &headings,
                    &view.kit.anchors,
                    cx,
                ))
                .child(scroll.flex_1())
                .into_any_element()
        }
        Specimen::Description => description_list(
            "node-description",
            [
                (t!("kit.host").into(), "atlas".into()),
                (
                    t!("UI3-detail.network.addresses").into(),
                    "192.0.2.10".into(),
                ),
                (t!("kit.transport").into(), "TCP".into()),
            ],
            cx,
        ),
        Specimen::Statistics => div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap_2()
            .child(stat_card(
                "nodes-stat",
                t!("UI3-detail.network.nodes").into(),
                "3".into(),
                cx,
            ))
            .child(stat_card(
                "routes-stat",
                t!("UI3-detail.network.routes").into(),
                "2".into(),
                cx,
            ))
            .child(stat_card(
                "traffic-stat",
                t!("UI3-detail.network.traffic").into(),
                t!("UI3-detail.network.mib", value = 42).into(),
                cx,
            ))
            .into_any_element(),
    };
    vec![content]
}
