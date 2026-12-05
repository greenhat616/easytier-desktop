//! A local civil date field. Bounds are inclusive. Choosing a day emits DateSelected.
use gpui_kit::{
    AnyElement, App, Context, ElementId, Entity, EventEmitter, FocusHandle,
    InteractiveElement as _, IntoElement, KeyDownEvent, ParentElement as _, Render, RenderOnce,
    Role, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    anchored,
    component::{ActiveTheme as _, Icon, Sizable as _, Size, button::ButtonVariant},
    deferred, div, px,
};
use jiff::{Span, civil::Date};

use super::{
    controls::{flyout_surface, light_dismiss_layer, popup_focus},
    motion::{PopupKind, PopupMotion},
    ui::{BtnStyle, action_button},
};
use crate::{
    i18n::t,
    theme::{self, ControlState},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DateSelected(pub Date);

pub struct DatePicker {
    id: &'static str,
    label: SharedString,
    selected: Option<Date>,
    min: Date,
    max: Date,
    cursor: Date,
    today: Date,
    open: bool,
}

impl EventEmitter<DateSelected> for DatePicker {}

impl DatePicker {
    /// The caller owns timezone and contract conversion. To require a future date,
    /// pass tomorrow's local date as the minimum.
    pub fn new(
        id: &'static str,
        label: impl Into<SharedString>,
        selected: Option<Date>,
        min: Option<Date>,
        max: Option<Date>,
    ) -> Self {
        let today = jiff::ZonedDateTime::now().date();
        Self {
            id,
            label: label.into(),
            selected,
            min: min.unwrap_or(Date::MIN),
            max: max.unwrap_or(Date::MAX),
            today,
            cursor: selected.unwrap_or(today),
            open: false,
        }
    }

    pub fn value(&self) -> Option<Date> {
        self.selected
    }

    fn show(&mut self, today: Date) {
        if self.min <= self.max {
            self.today = today;
            self.cursor = self.selected.unwrap_or(today).clamp(self.min, self.max);
            self.open = true;
        }
    }

    fn step(&self, span: Span) -> Date {
        let edge = if span.is_negative() {
            self.min
        } else {
            self.max
        };
        self.cursor
            .checked_add(span)
            .unwrap_or(edge)
            .clamp(self.min, self.max)
    }

    fn commit(&mut self, date: Date, cx: &mut Context<Self>) {
        if self.open && (self.min..=self.max).contains(&date) {
            self.selected = Some(date);
            self.open = false;
            cx.emit(DateSelected(date));
            cx.notify();
        }
    }

    fn key(&mut self, event: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        if !self.open {
            return;
        }
        let span = match event.keystroke.key.as_str() {
            "left" => Span::new().days(-1),
            "right" => Span::new().days(1),
            "up" => Span::new().days(-7),
            "down" => Span::new().days(7),
            "pageup" => Span::new().months(-1),
            "pagedown" => Span::new().months(1),
            "enter" => {
                self.commit(self.cursor, cx);
                cx.stop_propagation();
                return;
            }
            "escape" => {
                self.open = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => return,
        };
        self.cursor = self.step(span);
        cx.notify();
        cx.stop_propagation();
    }

    fn month_button(&self, forward: bool, focus: &FocusHandle, cx: &Context<Self>) -> AnyElement {
        let (suffix, label, icon, months) = if forward {
            ("next", t!("K4.next"), "fluent/chevron-right.svg", 1)
        } else {
            ("prev", t!("K4.previous"), "fluent/chevron-left.svg", -1)
        };
        let next = self.step(Span::new().months(months));
        let focus = focus.clone();
        // The flyout may be nested in a scrolling editor. Use the same
        // lightweight button primitive as the day cells, rather than mounting
        // a full component button inside the calendar's deferred layout.
        let disabled = next.first_of_month() == self.cursor.first_of_month();
        let color = if disabled {
            theme::text_disabled(cx)
        } else {
            cx.theme().foreground
        };
        let hover = theme::subtle_fill_secondary(cx);
        let pressed = theme::subtle_fill_tertiary(cx);
        let mut button = gpui_kit::base::Button::new((ElementId::from(self.id), suffix))
            .accessibility_label(label)
            .disabled(disabled)
            .size(px(32.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(4.))
            .child(
                Icon::default()
                    .path(icon)
                    .with_size(Size::Small)
                    .text_color(color),
            );
        if !disabled {
            button = button
                .hover(move |s| s.bg(hover))
                .active(move |s| s.bg(pressed))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    if this.open {
                        this.cursor = next;
                        focus.focus(window, cx);
                        cx.notify();
                    }
                }));
        }
        button.into_any_element()
    }

    fn day_cell(&self, date: Date, cx: &Context<Self>) -> AnyElement {
        let enabled = (self.min..=self.max).contains(&date);
        let selected = self.selected == Some(date);
        let today = self.today == date;
        let accent = theme::accent_fill(ControlState::Rest, cx);
        let hover = theme::subtle_fill_secondary(cx);
        let label = if today {
            t!("K4.today", date = date)
        } else {
            date.to_string()
        };
        let mut day = gpui_kit::base::Button::new((self.id, date.day() as usize))
            .focusable(false)
            .accessibility_label(label)
            .disabled(!enabled)
            .aria_selected(selected)
            .relative()
            .size(px(36.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(4.))
            .child(date.day().to_string());
        if selected && enabled {
            day = day.bg(accent).text_color(theme::text_on_accent(cx));
        } else if enabled {
            day = day.hover(move |s| s.bg(hover));
        } else {
            day = day.text_color(theme::text_disabled(cx));
        }
        if self.cursor == date {
            day = day
                .aria_active_descendant()
                .border_1()
                .border_color(cx.theme().foreground);
        }
        if today {
            day = day.child(
                div()
                    .absolute()
                    .bottom(px(3.))
                    .w(px(10.))
                    .h(px(2.))
                    .rounded(px(1.))
                    .bg(if selected && enabled {
                        theme::text_on_accent(cx)
                    } else {
                        accent
                    }),
            );
        }
        if enabled {
            day = day
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| this.commit(date, cx)));
        }
        day.into_any_element()
    }

    #[inline(never)]
    fn calendar(&self, focus: &FocusHandle, cx: &Context<Self>) -> AnyElement {
        let monday_first = &*gpui_kit::component::locale() == "zh-CN";
        let month = self.cursor.first_of_month();
        let title = t!(
            "K4.month_title",
            month = month_name(month.month()),
            year = month.year()
        );
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(title)
            .child(
                div()
                    .flex()
                    .child(self.month_button(false, focus, cx))
                    .child(self.month_button(true, focus, cx)),
            );
        let names = [
            t!("K4.sun"),
            t!("K4.mon"),
            t!("K4.tue"),
            t!("K4.wed"),
            t!("K4.thu"),
            t!("K4.fri"),
            t!("K4.sat"),
        ];
        let mut labels = div()
            .flex()
            .text_size(px(12.))
            .text_color(theme::text_secondary(cx));
        for i in 0..7 {
            labels = labels.child(
                div()
                    .w(px(36.))
                    .h(px(28.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(names[(i + usize::from(monday_first)) % 7]),
            );
        }
        let mut body = div().flex().flex_col().child(header).child(labels);
        let offset = week_offset(month, monday_first);
        let count = month.days_in_month() as usize;
        for row in 0..(offset + count).div_ceil(7) {
            let mut week = div().flex();
            for col in 0..7 {
                let cell = row * 7 + col;
                if cell < offset {
                    week = week.child(div().size(px(36.)));
                } else if cell < offset + count {
                    let date = Date::new(month.year(), month.month(), (cell - offset + 1) as i8)
                        .expect("day is within the displayed month");
                    week = week.child(self.day_cell(date, cx));
                }
            }
            body = body.child(week);
        }
        body.into_any_element()
    }

    fn surface(&self, focus: &FocusHandle, cx: &Context<Self>) -> AnyElement {
        flyout_surface(cx)
            .id((ElementId::from(self.id), "calendar"))
            .test_support()
            .role(Role::Dialog)
            .aria_label(t!("K4.field", label = &self.label, value = self.cursor))
            .occlude()
            .mt(px(4.))
            .p(px(12.))
            .text_size(px(14.))
            .line_height(px(20.))
            .text_color(cx.theme().foreground)
            .on_key_down(cx.listener(Self::key))
            .child(self.calendar(focus, cx))
            .track_focus(focus)
            .into_any_element()
    }

    #[inline(never)]
    fn popup(&self, cx: &Context<Self>) -> AnyElement {
        let id = self.id;
        let motion = PopupMotion::new(id, self.open, PopupKind::Flyout);
        let animate = motion.clone();
        let owner = cx.weak_entity();
        let dismiss = light_dismiss_layer(move |_, cx| {
            let _ = owner.update(cx, |this, cx| {
                this.open = false;
                cx.notify();
            });
        });
        let picker = cx.entity();
        let popup = popup_focus(id, move |focus| {
            animate.animate(
                (ElementId::from(id), "motion"),
                CalendarSurface {
                    picker,
                    focus: focus.clone(),
                }
                .into_any_element(),
            )
        });
        motion.gate(
            div()
                .child(motion.interactive(dismiss))
                .child(
                    deferred(anchored().snap_to_window_with_margin(px(8.)).child(popup))
                        .with_priority(crate::kit::controls::layer::POPUP),
                )
                .into_any_element(),
        )
    }
}

// Build the day buttons only while the motion gate displays the flyout, including its exit.
#[derive(IntoElement)]
struct CalendarSurface {
    picker: Entity<DatePicker>,
    focus: FocusHandle,
}

impl RenderOnce for CalendarSurface {
    fn render(self, _: &mut Window, cx: &mut App) -> impl IntoElement {
        self.picker
            .update(cx, |picker, cx| picker.surface(&self.focus, cx))
    }
}

fn week_offset(first: Date, monday_first: bool) -> usize {
    let day = first.weekday();
    if monday_first {
        day.to_monday_zero_offset() as usize
    } else {
        day.to_sunday_zero_offset() as usize
    }
}

fn month_name(month: i8) -> &'static str {
    match month {
        1 => t!("K4.jan"),
        2 => t!("K4.feb"),
        3 => t!("K4.mar"),
        4 => t!("K4.apr"),
        5 => t!("K4.may"),
        6 => t!("K4.jun"),
        7 => t!("K4.jul"),
        8 => t!("K4.aug"),
        9 => t!("K4.sep"),
        10 => t!("K4.oct"),
        11 => t!("K4.nov"),
        12 => t!("K4.dec"),
        _ => unreachable!("civil date month is between 1 and 12"),
    }
}

impl Render for DatePicker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let value = self
            .selected
            .map(|d| d.to_string())
            .unwrap_or_else(|| t!("K4.choose").to_owned());
        let trigger = action_button(
            self.id,
            t!("K4.field", label = &self.label, value = value),
            BtnStyle::new(ButtonVariant::Secondary, Size::Medium).disabled(self.min > self.max),
            cx.listener(|this, _, _, cx| {
                this.show(jiff::ZonedDateTime::now().date());
                cx.notify();
            }),
        );
        div()
            .flex()
            .flex_col()
            .items_start()
            .child(trigger)
            .child(self.popup(cx))
    }
}

#[cfg(test)]
mod tests;
