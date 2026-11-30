//! Product cleanup pages rendered against a fake host report.
use super::{FakeInstaller, FakeTray, report_store};
use etd_app::{AppBridge, ui_prefs::UiMode};
use etd_ui::{MainView, Section, UiController, model::SettingsPage};
use gpui_kit::{
    AppContext as _, Bounds, HeadlessAppContext, WindowBounds, WindowOptions,
    component::{Theme, ThemeMode},
    platform::{current_headless_renderer, current_platform},
    px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

fn captures(folder: Option<&Path>) {
    for (locale, mode) in [
        ("en", ThemeMode::Light),
        ("en", ThemeMode::Dark),
        ("zh-CN", ThemeMode::Light),
        ("zh-CN", ThemeMode::Dark),
    ] {
        for compact in [false, true] {
            let assets = Arc::new(etd_ui::assets::FluentAssets);
            let mut app = if folder.is_some() {
                HeadlessAppContext::with_platform(
                    current_platform(true).text_system(),
                    assets,
                    current_headless_renderer,
                )
            } else {
                HeadlessAppContext::with_asset_source(Arc::new(gpui_kit::NoopTextSystem), assets)
            };
            let (commands, _receiver) = async_channel::unbounded();
            let (_sender, states) = async_channel::bounded(1);
            let (handle, _) = app.update(|cx| {
                gpui_kit::init(cx);
                etd_ui::theme::install_palette(cx);
                etd_ui::i18n::init(Some(locale));
                Theme::change(mode, None, cx);
                cx.set_reduce_motion(true);
                let (tray, _, _) = FakeTray::available();
                let (installer, _) = FakeInstaller::ok();
                let controller = UiController::new_for_window(
                    AppBridge { commands, states },
                    None,
                    Box::new(tray),
                    installer,
                    false,
                    Rc::new(|_| {}),
                    cx,
                );
                controller.apply_store(report_store(), cx);
                controller.model.update(cx, |m, cx| {
                    m.mode = Some(if compact { UiMode::Simple } else { UiMode::Pro });
                    m.active_section = Section::Reclaim;
                    m.simple_settings = compact;
                    m.settings_page = SettingsPage::Cleanup;
                    cx.notify();
                });
                let (w, h) = if compact { (360., 620.) } else { (1160., 800.) };
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            Default::default(),
                            size(px(w), px(h)),
                        ))),
                        focus: false,
                        show: false,
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| MainView::new(controller, window, cx)),
                )
                .unwrap()
            });
            app.run_until_parked();
            app.update_window(handle, |_, w, cx| {
                w.render_frame(cx);
                assert!(w.find("candidate-delete-cand-1").visible());
                assert_eq!(w.try_find("candidate-network-cand-1").is_none(), compact);
                let instance = w.find("reclaim-instance-q1-2");
                let expected = match (locale, compact) {
                    ("en", true) => "Office LAN · Cleanup paused",
                    ("en", false) => "Office LAN · generation 2 · Cleanup paused",
                    ("zh-CN", true) => "Office LAN · 清理已暂停",
                    ("zh-CN", false) => "Office LAN · 第 2 代 · 清理已暂停",
                    _ => unreachable!(),
                };
                assert_eq!(instance.label(), Some(expected));
            })
            .unwrap();
            if let Some(folder) = folder {
                let page = if compact { "simple" } else { "pro" };
                let theme = if mode.is_dark() { "dark" } else { "light" };
                app.capture_screenshot(handle)
                    .unwrap()
                    .save(folder.join(format!("cleanup-{page}-{locale}-{theme}.png")))
                    .unwrap();
            }
        }
    }
}

#[test]
fn both_cleanup_layouts_render_in_english_and_chinese() {
    captures(None);
}

#[test]
#[ignore = "requires the gallery's offscreen renderer and GALLERY_SCREENSHOT_DIR"]
fn capture_cleanup_pages() {
    let folder =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&folder).unwrap();
    captures(Some(&folder));
}
