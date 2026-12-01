use super::*;
use gpui_kit::{
    AppContext as _, Bounds, ElementId, TestAppContext, WindowBounds, WindowOptions, size,
    test::TestWindowExt as _,
};
use jiff::civil::date;
use std::{cell::RefCell, rc::Rc};

#[test]
fn chinese_headers_use_numeric_months() {
    let keys = [
        "K4.jan", "K4.feb", "K4.mar", "K4.apr", "K4.may", "K4.jun", "K4.jul", "K4.aug", "K4.sep",
        "K4.oct", "K4.nov", "K4.dec",
    ];
    for (index, key) in keys.into_iter().enumerate() {
        let month = rust_i18n::t!(key, locale = "zh-CN");
        let title = rust_i18n::t!(
            "K4.month_title",
            locale = "zh-CN",
            year = 2026,
            month = month
        );
        assert_eq!(title, format!("2026年{}月", index + 1));
    }
}

#[test]
fn calendar_math_handles_leap_years_week_starts_and_bounds() {
    let jan = date(2024, 1, 31);
    let mut picker = DatePicker::new("date", "Date", Some(jan), None, None);
    picker.show(jan);
    assert_eq!(picker.step(Span::new().months(1)), date(2024, 2, 29));
    assert_eq!(picker.step(Span::new().months(-1)), date(2023, 12, 31));
    let sunday = date(2024, 9, 1);
    assert_eq!(week_offset(sunday, false), 0);
    assert_eq!(week_offset(sunday, true), 6);
    for edge in [Date::MIN, Date::MAX] {
        picker.cursor = edge;
        let direction = if edge == Date::MIN { -1 } else { 1 };
        assert_eq!(picker.step(Span::new().days(direction)), edge);
        assert_eq!(picker.step(Span::new().months(direction)), edge);
    }
    let tomorrow = jan.tomorrow().unwrap();
    let mut future = DatePicker::new("date", "Expiry", None, Some(tomorrow), None);
    future.show(jan);
    assert_eq!(future.cursor, tomorrow);
    assert_eq!(future.step(Span::new().days(-7)), tomorrow);
    let mut empty = DatePicker::new("date", "Date", None, Some(tomorrow), Some(jan));
    empty.show(jan);
    assert!(!empty.open);
}

#[gpui_kit::test]
fn keyboard_pointer_and_dismissal_share_the_bounded_selection(cx: &mut TestAppContext) {
    let jan = date(2024, 1, 31);
    let end = date(2024, 3, 2);
    let (handle, picker) = cx.update(|cx| {
        gpui_kit::init(cx);
        crate::theme::install_palette(cx);
        cx.set_reduce_motion(true);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    Default::default(),
                    size(px(360.), px(440.)),
                ))),
                ..Default::default()
            },
            cx,
            |_, cx| {
                cx.new(|_| DatePicker::new("expiry", "Expiry", Some(jan), Some(jan), Some(end)))
            },
        )
        .unwrap()
    });
    let changes = Rc::new(RefCell::new(Vec::new()));
    let received = changes.clone();
    let _subscription = cx.update(|cx| {
        cx.subscribe(&picker, move |_, event: &DateSelected, _| {
            received.borrow_mut().push(event.0);
        })
    });
    let mut frame = |test: &mut dyn FnMut(&mut Window, &mut gpui_kit::App)| {
        cx.update_window(handle, |_, w, cx| {
            w.render_frame(cx);
            test(w, cx);
        })
        .unwrap();
        cx.run_until_parked();
    };
    let dialog = (ElementId::from("expiry"), "calendar");
    frame(&mut |w, cx| {
        assert!(w.find("expiry").label().unwrap().contains("Expiry"));
        w.press("tab", cx);
        w.press("enter", cx);
    });
    frame(&mut |w, cx| {
        // Pin the system date for this frame so the today marker is exercised inside the bounds.
        picker.update(cx, |picker, cx| {
            picker.today = jan;
            cx.notify();
        });
        w.render_frame(cx);
        assert_eq!(
            w.find(("expiry", 31usize)).label(),
            Some(t!("K4.today", date = jan).as_str())
        );
        let bounds = w.find(dialog.clone()).bounds();
        assert!(bounds.origin.x >= px(0.) && bounds.right() <= px(360.));
        assert!(bounds.origin.y >= px(0.) && bounds.bottom() <= px(440.));
        assert_eq!(w.find(("expiry", 30usize)).disabled(), Some(true));
        assert_eq!(
            w.find((ElementId::from("expiry"), "prev")).disabled(),
            Some(true)
        );
        w.click(("expiry", 30usize), cx);
        for key in ["left", "up", "pagedown"] {
            w.press(key, cx);
            w.render_frame(cx);
        }
        assert_eq!(picker.read(cx).cursor, date(2024, 2, 29));
        w.press("down", cx);
        w.render_frame(cx);
        assert_eq!(picker.read(cx).cursor, end);
        w.press("pageup", cx);
        w.render_frame(cx);
        assert_eq!(picker.read(cx).cursor, date(2024, 2, 2));
        w.press("escape", cx);
    });
    frame(&mut |w, cx| {
        assert!(w.try_find(dialog.clone()).is_none());
        assert_eq!(picker.read(cx).value(), Some(jan));
        assert!(changes.borrow().is_empty());
        w.click("expiry", cx);
    });
    frame(&mut |w, cx| {
        w.press("right", cx);
        w.render_frame(cx);
        w.press("enter", cx);
    });
    frame(&mut |w, cx| {
        assert_eq!(changes.borrow().as_slice(), &[date(2024, 2, 1)]);
        w.click("expiry", cx);
    });
    frame(&mut |w, cx| {
        w.click((ElementId::from("expiry"), "next"), cx);
        w.render_frame(cx);
        assert_eq!(
            w.find((ElementId::from("expiry"), "next")).disabled(),
            Some(true)
        );
        w.press("right", cx);
        w.render_frame(cx);
        w.press("enter", cx);
    });
    frame(&mut |w, cx| {
        assert!(w.try_find(dialog.clone()).is_none());
        assert_eq!(picker.read(cx).value(), Some(end));
        assert_eq!(changes.borrow().as_slice(), &[date(2024, 2, 1), end]);
        w.click("expiry", cx);
    });
    frame(&mut |w, cx| {
        w.click(("expiry", 1usize), cx);
    });
    frame(&mut |w, cx| {
        assert!(w.try_find(dialog.clone()).is_none());
        assert_eq!(
            changes.borrow().as_slice(),
            &[date(2024, 2, 1), end, date(2024, 3, 1)]
        );
        assert_eq!(picker.read(cx).value(), Some(date(2024, 3, 1)));
    });
}
