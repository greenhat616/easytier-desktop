//! Offscreen captures of the professional admin pages through the product shell.
use super::harness::{FakeInstaller, FakeTray, click_scrolled, connected_store};
use etd_app::{AppBridge, StateStore, pro::telemetry::LoadState, ui_prefs::LanguagePreference};
use etd_contract::{
    EventCursor, Role, capability,
    v1::{
        AllowEntry, CoreEntry, CoreSupport, GetAllowListResponse, ListCoresResponse, OsPrincipal,
        os_principal,
    },
};
use etd_ui::{
    MainView, UiController,
    i18n::Diagnostic,
    shell::platform::{DesktopFeature, DesktopPlatform},
};
use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, HeadlessAppContext, ScrollDelta, WindowBounds,
    WindowOptions,
    component::{Theme, ThemeMode},
    platform::{current_headless_renderer, current_platform},
    point, px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

// The gallery exposes supported settings without probing the capture runner.
struct GalleryDesktop;

impl DesktopPlatform for GalleryDesktop {
    fn supports(&self, _: DesktopFeature) -> bool {
        true
    }

    fn launch_at_login(&self) -> Result<bool, Diagnostic> {
        Ok(false)
    }

    fn set_launch_at_login(&self, _: bool) -> Result<(), Diagnostic> {
        panic!("gallery must not write desktop settings")
    }

    fn reveal_folder(&self, _: &Path) -> Result<(), Diagnostic> {
        panic!("gallery must not open a folder")
    }
}

fn service_snapshot() -> StateStore {
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::LOGS,
        capability::ADMIN_CORES,
        capability::ADMIN_ALLOW_LIST,
        capability::ADMIN_PURGE,
    ]);
    store.connection_generation = Some(1);
    store.revision = 12;
    let session = store.negotiated.as_mut().unwrap();
    session.host_build = env!("CARGO_PKG_VERSION").into();
    store.cursor = Some(EventCursor {
        stream_id: session.stream_id.clone(),
        seq: 4,
    });
    store.default_core_version = "2.7.1".into();
    store.cores = LoadState::Loaded(ListCoresResponse {
        default_version: store.default_core_version.clone(),
        cores: [
            (
                "2.7.1",
                "7",
                CoreSupport::Profiled,
                "79b031e768503ac46df0a25c2d4e7366a98449b804e1080b1a15d51db991586c",
            ),
            (
                "2.7.0",
                "7",
                CoreSupport::Profiled,
                "12dc176b2da325d7b8ea657d75fe8bba8f40a2f17e1a12ff62198613044f2fef",
            ),
            (
                "2.6.3",
                "6",
                CoreSupport::LifecycleOnly,
                "766b87fa57a46d56fac45e7a2f3efb9c5aff6f0e01dc4f85abaaf963a9c30cc4",
            ),
        ]
        .into_iter()
        .map(|(version, rev, support, digest)| CoreEntry {
            version: version.into(),
            proto_revision: rev.into(),
            sha256: digest.into(),
            support: support as i32,
            ..Default::default()
        })
        .collect(),
    });
    store.allow_list = LoadState::Loaded(GetAllowListResponse {
        revision: store.revision,
        entries: if cfg!(windows) {
            vec![
                (
                    "LocalSystem",
                    os_principal::Id::WindowsUserSid("S-1-5-18".into()),
                    Role::Admin,
                ),
                (
                    "Network viewers",
                    os_principal::Id::WindowsGroupSid("S-1-5-21-100-200-300-2001".into()),
                    Role::Viewer,
                ),
                (
                    "Administrators",
                    os_principal::Id::WindowsGroupSid("S-1-5-32-544".into()),
                    Role::Admin,
                ),
            ]
        } else {
            vec![
                ("root", os_principal::Id::UnixUid(0), Role::Admin),
                (
                    "network-viewers",
                    os_principal::Id::UnixGid(2001),
                    Role::Viewer,
                ),
                (
                    "desktop-admin",
                    os_principal::Id::UnixUid(1001),
                    Role::Admin,
                ),
            ]
        }
        .into_iter()
        .map(|(name, id, role)| AllowEntry {
            display_name: name.into(),
            principal: Some(OsPrincipal { id: Some(id) }),
            role: role as i32,
        })
        .collect(),
    });
    store
}

/// Verify complete controls and text boxes, including with the gallery renderer's real fonts.
fn check_narrow_confirmation(w: &gpui_kit::Window, page: &str, real_fonts: bool) {
    let viewport = w.viewport_size();
    let controls: &[&str] = match page {
        "purge-confirm" => &[
            "pro-purge-confirm-title",
            "pro-purge-confirm-body",
            "pro-purge-confirm-primary",
            "pro-purge-confirm-close",
        ],
        "access-confirm" => &[
            "access-confirm-title",
            "access-confirm-body",
            "access-confirm-primary",
            "access-confirm-close",
        ],
        "access-protected" => &[
            "access-confirm-title",
            "access-policy-reason",
            "access-confirm-close",
        ],
        "core-confirm" => &[
            "core-review-title",
            "core-review-body",
            "core-review-primary",
            "core-review-close",
        ],
        "uninstall-confirm" => &[
            "settings-uninstall-confirmation",
            "settings-confirm-uninstall",
            "settings-cancel-uninstall",
        ],
        _ => return,
    };
    for &id in controls {
        let bounds = w.find(id).bounds();
        assert!(
            bounds.origin.x >= px(16.)
                && bounds.right() <= viewport.width - px(16.)
                && bounds.origin.y >= px(0.)
                && bounds.bottom() <= viewport.height
                && bounds.size.width > px(0.)
                && bounds.size.height > px(0.),
            "{page}: {id} {bounds:?} outside {viewport:?}"
        );
    }
    if matches!(page, "purge-confirm" | "access-confirm") {
        let primary = w.find(controls[2]).bounds();
        let close = w.find(controls[3]).bounds();
        assert!(
            primary.bottom() <= close.origin.y,
            "{page}: actions must stack"
        );
    }
    if real_fonts && page == "purge-confirm" {
        assert!(
            w.find("pro-purge-confirm-body").bounds().size.height > px(20.),
            "narrow confirmation must wrap"
        );
    }
}

fn capture(
    app: &mut HeadlessAppContext,
    main: AnyWindowHandle,
    marker: &'static str,
    output: Option<&Path>,
    page: &str,
    locale: &str,
    theme: &str,
) {
    app.run_until_parked();
    app.update_window(main, |_, w, cx| {
        w.render_frame(cx);
        if w.viewport_size().width == px(440.) {
            check_narrow_confirmation(w, page, output.is_some());
        }
        assert!(
            w.find(marker).visible(),
            "{page} {locale} {theme}: {marker}"
        );
    })
    .unwrap();
    if let Some(path) = output {
        app.capture_screenshot(main)
            .unwrap()
            .save(path.join(format!("pro-admin-{page}-{locale}-{theme}.png")))
            .unwrap();
    }
}

fn exercise(output: Option<&Path>) {
    for (locale, language, width, height) in [
        ("en", LanguagePreference::En, 1120., 800.),
        ("zh-CN", LanguagePreference::ZhCn, 440., 740.),
    ] {
        for (theme, mode) in [("light", ThemeMode::Light), ("dark", ThemeMode::Dark)] {
            let assets = Arc::new(etd_ui::assets::FluentAssets);
            let mut app = if output.is_some() {
                HeadlessAppContext::with_platform(
                    current_platform(true).text_system(),
                    assets,
                    current_headless_renderer,
                )
            } else {
                HeadlessAppContext::with_asset_source(Arc::new(gpui_kit::NoopTextSystem), assets)
            };
            let (commands, command_rx) = async_channel::unbounded();
            let (_states_tx, states) = async_channel::bounded(1);
            let (tray, _, _) = FakeTray::available();
            let (installer, installs) = FakeInstaller::ok();
            let main = app.update(|cx| {
                gpui_kit::init(cx);
                etd_ui::theme::install_palette(cx);
                cx.set_reduce_motion(true);
                etd_ui::i18n::init(Some(locale));
                Theme::change(mode, None, cx);
                let controller = UiController::new_for_window(
                    AppBridge { commands, states },
                    None,
                    Box::new(tray),
                    installer,
                    false,
                    Rc::new(|_| {}),
                    cx,
                );
                controller.set_desktop_platform(Arc::new(GalleryDesktop), cx);
                controller.model.update(cx, |m, _| {
                    m.language = language;
                    m.service_installed = true;
                });
                controller.apply_store(service_snapshot(), cx);
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            Default::default(),
                            size(px(width), px(height)),
                        ))),
                        focus: false,
                        show: false,
                        ..Default::default()
                    },
                    cx,
                    |w, cx| cx.new(|cx| MainView::new(controller, w, cx)),
                )
                .unwrap()
                .0
            });

            for (page, destination, marker) in [
                ("kernels", "nav-cores", "core-select-2.7.0"),
                ("access", "nav-access", "access-row-1"),
                ("settings", "pro-settings", "pro-settings-page"),
            ] {
                app.update_window(main, |_, w, cx| {
                    w.render_frame(cx);
                    if width < 700. && page != "kernels" {
                        w.click("pro-back-networks", cx);
                    }
                    w.click(destination, cx);
                })
                .unwrap();
                capture(&mut app, main, marker, output, page, locale, theme);
                if page == "kernels" {
                    app.update_window(main, |_, w, cx| w.click("core-select-2.7.0", cx))
                        .unwrap();
                    capture(
                        &mut app,
                        main,
                        "core-review-close",
                        output,
                        "core-confirm",
                        locale,
                        theme,
                    );
                    app.update_window(main, |_, w, cx| w.click("core-review-close", cx))
                        .unwrap();
                } else if page == "access" {
                    for (row, marker, name) in [
                        (
                            "access-remove-0",
                            "access-policy-reason",
                            "access-protected",
                        ),
                        (
                            "access-remove-1",
                            "access-confirm-primary",
                            "access-confirm",
                        ),
                    ] {
                        app.update_window(main, |_, w, cx| w.click(row, cx))
                            .unwrap();
                        capture(&mut app, main, marker, output, name, locale, theme);
                        app.update_window(main, |_, w, cx| w.click("access-confirm-close", cx))
                            .unwrap();
                    }
                } else if page == "settings" {
                    for (control, page_name) in [
                        ("pro-settings-close-to-tray", "settings-startup"),
                        ("pro-purge-data", "settings-service"),
                    ] {
                        app.update_window(main, |_, w, cx| {
                            let view = w.find("pro-settings-page").bounds();
                            let target = w.find(control).bounds();
                            w.scroll(
                                "pro-settings-page",
                                ScrollDelta::Pixels(point(
                                    px(0.),
                                    view.center().y - target.center().y,
                                )),
                                cx,
                            );
                        })
                        .unwrap();
                        capture(&mut app, main, control, output, page_name, locale, theme);
                    }
                    app.update_window(main, |_, w, cx| w.click("pro-purge-data", cx))
                        .unwrap();
                    capture(
                        &mut app,
                        main,
                        "pro-purge-confirm-primary",
                        output,
                        "purge-confirm",
                        locale,
                        theme,
                    );
                    app.update_window(main, |_, w, cx| {
                        w.click("pro-purge-confirm-close", cx);
                        click_scrolled(w, "pro-settings-page", "settings-uninstall-service", cx);
                        let viewport = w.find("pro-settings-page").bounds();
                        let target = w.find("settings-confirm-uninstall").bounds();
                        w.scroll(
                            "pro-settings-page",
                            ScrollDelta::Pixels(point(
                                px(0.),
                                viewport.center().y - target.center().y,
                            )),
                            cx,
                        );
                    })
                    .unwrap();
                    capture(
                        &mut app,
                        main,
                        "settings-confirm-uninstall",
                        output,
                        "uninstall-confirm",
                        locale,
                        theme,
                    );
                    app.update_window(main, |_, w, cx| w.click("settings-cancel-uninstall", cx))
                        .unwrap();
                }
            }
            assert_eq!(installs.load(std::sync::atomic::Ordering::SeqCst), 0);
            while let Ok(command) = command_rx.try_recv() {
                assert!(
                    !matches!(
                        command,
                        etd_app::UserCommand::SelectCore { .. }
                            | etd_app::UserCommand::SetAllowList { .. }
                            | etd_app::UserCommand::PurgeAllData { .. }
                    ),
                    "the gallery must only preview administrative changes"
                );
            }
        }
    }
    etd_ui::i18n::init(Some("en"));
}

#[test]
fn admin_pages_render_at_both_widths() {
    exercise(None);
}

#[test]
#[ignore = "requires the offscreen renderer and GALLERY_SCREENSHOT_DIR"]
fn capture_admin_pages() {
    let output =
        PathBuf::from(std::env::var_os("GALLERY_SCREENSHOT_DIR").expect("GALLERY_SCREENSHOT_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    exercise(Some(&output));
}
