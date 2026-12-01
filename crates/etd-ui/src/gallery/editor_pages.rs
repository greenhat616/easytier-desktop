//! Host-free specimens for the editor controls. Drafts exist only in this gallery window.
use super::{Gallery, Page};
use crate::{
    SecretMode,
    i18n::t,
    kit::{
        code_box::{TextStyle, code_box},
        date_picker::DatePicker,
        field::{FieldState, field},
        row_list::{EditorRow, row_list},
        secret_field::SecretField,
        suggest::SuggestBox,
        token_input::TokenInput,
        ui::{BtnStyle, action_button},
        url_input::UrlInput,
    },
};
use gpui_kit::{
    AnyElement, AppContext as _, Context, ElementId, Entity, IntoElement, ParentElement as _,
    Styled as _, Window,
    component::{
        Size,
        button::ButtonVariant,
        input::{Input, InputEvent, InputState, TextareaState},
    },
    div,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Specimen {
    Index,
    Field,
    Secret,
    Rows,
    Url,
    Tokens,
    Multiline,
    Code,
    Suggest,
    Date,
}
impl Specimen {
    pub(super) const PAGES: [(Self, &'static str); 9] = [
        (Self::Field, "edit-field"),
        (Self::Secret, "edit-secret"),
        (Self::Rows, "edit-rows"),
        (Self::Url, "edit-url"),
        (Self::Tokens, "edit-tokens"),
        (Self::Multiline, "edit-multiline"),
        (Self::Code, "edit-code"),
        (Self::Suggest, "edit-suggest"),
        (Self::Date, "edit-date"),
    ];
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Index => t!("kit.editor_inputs"),
            Self::Field => t!("kit.field_states"),
            Self::Secret => t!("kit.network_secret"),
            Self::Rows => t!("kit.editable_rows"),
            Self::Url => t!("kit.url_composer"),
            Self::Tokens => t!("kit.token_input"),
            Self::Multiline => t!("kit.multiline"),
            Self::Code => t!("kit.code_box"),
            Self::Suggest => t!("kit.suggestions"),
            Self::Date => t!("K4.date_picker"),
        }
    }
}

pub(super) struct Demo {
    name: Entity<InputState>,
    required: Entity<InputState>,
    read_only: Entity<InputState>,
    locked: Entity<InputState>,
    secret: SecretField,
    rows: Vec<Entity<InputState>>,
    url: Entity<UrlInput>,
    tokens: Entity<TokenInput>,
    prose: Entity<TextareaState>,
    code: Entity<TextareaState>,
    suggest: Entity<SuggestBox>,
    date: Entity<DatePicker>,
}
impl Demo {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Gallery>) -> Self {
        let mut input = |s: &'static str| cx.new(|cx| InputState::new(window, cx).default_value(s));
        let name = input("atlas");
        let required = input("");
        let read_only = input("192.0.2.10");
        let locked = input("11010");
        let rows = vec![
            input("tcp://192.0.2.10:11010"),
            input("udp://192.0.2.11:11010"),
        ];
        cx.subscribe(&required, |_, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                cx.notify()
            }
        })
        .detach();
        Self {
            name,
            required,
            read_only,
            locked,
            rows,
            secret: SecretField::default(),
            url: cx.new(|cx| {
                UrlInput::new(
                    "endpoint",
                    vec!["tcp".into(), "udp".into(), "quic".into()],
                    "192.0.2.10".into(),
                    Some(11010),
                    window,
                    cx,
                )
            }),
            tokens: cx.new(|cx| {
                TokenInput::new(
                    "subnets",
                    vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
                    window,
                    cx,
                )
            }),
            prose: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .rows(4)
                    .default_value("tcp://192.0.2.10:11010\nudp://192.0.2.11:11010")
            }),
            code: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .rows(6)
                    .default_value("hostname = \"atlas\"\nlisteners = [\"tcp://0.0.0.0:11010\"]")
            }),
            date: cx.new(|_| expiry_picker()),
            suggest: cx.new(|cx| {
                SuggestBox::new(
                    "node-suggest",
                    vec!["atlas".into(), "cedar".into(), "juniper".into()],
                    window,
                    cx,
                )
            }),
        }
    }
}
fn expiry_picker() -> DatePicker {
    let today = jiff::ZonedDateTime::now().date();
    DatePicker::new(
        "expiry-date",
        t!("K4.expiry"),
        None,
        today.tomorrow().ok(),
        None,
    )
}

fn fields(view: &Gallery, cx: &Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.editor;
    let validity = if demo.required.read(cx).value().trim().is_empty() {
        FieldState::Invalid(t!("kit.network_name_required").into())
    } else {
        FieldState::Editable
    };
    vec![
        field(
            "help-field",
            t!("kit.host"),
            Some(t!("kit.host_help").into()),
            &demo.name,
            FieldState::Editable,
            cx,
        ),
        field(
            "required-field",
            t!("kit.network_name"),
            None,
            &demo.required,
            validity,
            cx,
        ),
        field(
            "read-only-field",
            t!("kit.addresses"),
            None,
            &demo.read_only,
            FieldState::ReadOnly,
            cx,
        ),
        field(
            "locked-field",
            t!("kit.port"),
            None,
            &demo.locked,
            FieldState::Locked(t!("kit.version_lock").into()),
            cx,
        ),
    ]
}

fn rows(view: &Gallery, cx: &mut Context<Gallery>) -> AnyElement {
    let rows = view.editor.rows.iter().enumerate().map(|(ix, input)| {
        let key = ElementId::from(("peer", input.entity_id()));
        let label = t!("kit.peer_number", number = ix + 1);
        EditorRow {
            key: key.clone(),
            label: label.clone().into(),
            editor: Input::new(input)
                .id(key)
                .aria_label(label)
                .into_any_element(),
        }
    });
    let owner = cx.weak_entity();
    row_list(
        "add-peer",
        rows,
        t!("kit.add_peer"),
        cx.listener(|this, _, window, cx| {
            let input = cx.new(|cx| InputState::new(window, cx));
            input.update(cx, |state, cx| state.focus(window, cx));
            this.editor.rows.push(input);
            cx.notify();
        }),
        move |key, w, c| {
            let _ = owner.update(c, |this, cx| {
                let rows = &mut this.editor.rows;
                let Some(index) = rows
                    .iter()
                    .position(|input| ElementId::from(("peer", input.entity_id())) == *key)
                else {
                    return;
                };
                rows.remove(index);
                if let Some(input) = rows.get(index).or_else(|| rows.last()) {
                    input.update(cx, |input, cx| input.focus(w, cx));
                } else {
                    this.kit.content_focus.focus(w, cx);
                }
                cx.notify();
            });
        },
    )
}

pub(super) fn page(view: &Gallery, page: Specimen, cx: &mut Context<Gallery>) -> Vec<AnyElement> {
    let demo = &view.editor;
    let content = match page {
        Specimen::Index => {
            return Specimen::PAGES
                .into_iter()
                .map(|(spec, id)| {
                    action_button(
                        id,
                        spec.title(),
                        BtnStyle::new(ButtonVariant::Link, Size::Medium),
                        cx.listener(move |this, _, window, cx| {
                            this.kit.content_focus.focus(window, cx);
                            this.page = Page::Editor(spec);
                            cx.notify();
                        }),
                    )
                })
                .collect();
        }
        Specimen::Field => return fields(view, cx),
        Specimen::Secret => {
            let owner = cx.weak_entity();
            demo.secret.render(
                "secret-policy",
                t!("kit.secret_caption"),
                move |mode: SecretMode, w, c| {
                    let _ = owner.update(c, |this, cx| {
                        this.editor.secret.select(mode, w, cx);
                        cx.notify();
                    });
                },
                cx,
            )
        }
        Specimen::Rows => rows(view, cx),
        Specimen::Url => demo.url.clone().into_any_element(),
        Specimen::Tokens => demo.tokens.clone().into_any_element(),
        Specimen::Suggest => demo.suggest.clone().into_any_element(),
        Specimen::Date => demo.date.clone().into_any_element(),
        Specimen::Multiline => code_box(
            "prose",
            t!("kit.multiline"),
            &demo.prose,
            TextStyle::Prose,
            cx,
        ),
        Specimen::Code => code_box("code", t!("kit.code_box"), &demo.code, TextStyle::Code, cx),
    };
    vec![div().w_full().child(content).into_any_element()]
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(super) fn capture_screenshots(
    cx: &mut gpui_kit::HeadlessAppContext,
    handle: gpui_kit::AnyWindowHandle,
    name: &str,
    output: &std::path::Path,
) {
    use gpui_kit::test::TestWindowExt as _;
    for (page, id) in Specimen::PAGES {
        cx.update_window(handle, |_, window, cx| {
            window.click("gallery-nav-editor", cx);
            window.render_frame(cx);
            window.click(id, cx);
            window.render_frame(cx);
            if page == Specimen::Suggest {
                window.click("node-suggest", cx);
                window.press("down", cx);
            } else if page == Specimen::Date {
                window.click("expiry-date", cx);
                window.render_frame(cx);
                assert!(
                    window
                        .find((ElementId::from("expiry-date"), "calendar"))
                        .visible()
                );
            } else if page == Specimen::Secret {
                window.click("secret-policy-1", cx);
            }
        })
        .unwrap();
        cx.run_until_parked();
        if page == Specimen::Suggest {
            cx.update_window(handle, |_, window, cx| {
                window.render_frame(cx);
                assert!(window.find(("node-suggest", 1usize)).visible());
            })
            .unwrap();
        }
        cx.capture_screenshot(handle)
            .unwrap()
            .save(output.join(format!("gallery-{id}-{name}.png")))
            .unwrap();
        if matches!(page, Specimen::Date | Specimen::Suggest) {
            cx.update_window(handle, |_, window, cx| {
                window.press("escape", cx);
                window.render_frame(cx);
            })
            .unwrap();
        }
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(super) fn capture_narrow_date(cx: &mut gpui_kit::HeadlessAppContext, output: &std::path::Path) {
    use gpui_kit::{Bounds, WindowBounds, WindowOptions, px, size, test::TestWindowExt as _};
    let (handle, _) = cx.update(|cx| {
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    Default::default(),
                    size(px(360.), px(440.)),
                ))),
                focus: false,
                show: false,
                ..Default::default()
            },
            cx,
            |_, cx| cx.new(|_| expiry_picker()),
        )
        .unwrap()
    });
    cx.update_window(handle, |_, w, cx| {
        crate::theme::set_preference(crate::preferences::ThemePreference::Light, w, cx);
        w.render_frame(cx);
        w.click("expiry-date", cx);
        w.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle, |_, w, cx| {
        w.render_frame(cx);
        assert!(
            w.find((ElementId::from("expiry-date"), "calendar"))
                .visible()
        );
    })
    .unwrap();
    cx.capture_screenshot(handle)
        .unwrap()
        .save(output.join("gallery-edit-date-zh-CN-narrow.png"))
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::tests::tab_to;
    use gpui_kit::{
        App, Bounds, TestAppContext, WindowBounds, WindowOptions, px, size,
        test::{TestQueryExt as _, TestWindowExt as _},
    };

    struct GalleryTest<'a> {
        cx: &'a mut TestAppContext,
        handle: gpui_kit::AnyWindowHandle,
        view: Entity<Gallery>,
    }
    impl GalleryTest<'_> {
        // Finish each interaction before checking effects delivered by GPUI subscriptions.
        fn step(&mut self, test: impl FnOnce(&Entity<Gallery>, &mut Window, &mut App)) {
            self.cx
                .update_window(self.handle, |_, w, cx| {
                    w.render_frame(cx);
                    test(&self.view, w, cx)
                })
                .unwrap();
            self.cx.run_until_parked();
        }
    }
    fn gallery(cx: &mut TestAppContext) -> GalleryTest<'_> {
        let (handle, view) = cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::install_palette(cx);
            cx.set_reduce_motion(true);
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds {
                        origin: Default::default(),
                        size: size(px(1200.), px(1000.)),
                    })),
                    ..Default::default()
                },
                cx,
                |w, c| c.new(|c| Gallery::new(w, c)),
            )
            .unwrap()
        });
        GalleryTest { cx, handle, view }
    }
    fn open(id: &'static str, w: &mut Window, cx: &mut App) {
        w.click("gallery-nav-editor", cx);
        w.render_frame(cx);
        tab_to(w, id, cx);
        w.press("enter", cx);
        w.render_frame(cx);
    }
    fn tab_to_label(label: &str, w: &mut Window, cx: &mut App) {
        for _ in 0..60 {
            w.press("tab", cx);
            w.render_frame(cx);
            if w.find_by_label(label).focused() == Some(true) {
                return;
            }
        }
        panic!("Tab did not reach {label}");
    }
    fn select_all(w: &mut Window, cx: &mut App) {
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
    }

    #[gpui_kit::test]
    fn editor_field_and_secret_states(cx: &mut TestAppContext) {
        let mut g = gallery(cx);
        g.step(|view, w, cx| {
            open("edit-field", w, cx);
            let message = (ElementId::from("required-field"), "message");
            assert_eq!(
                w.find(message.clone()).label(),
                Some(t!("kit.network_name_required"))
            );
            tab_to(w, "required-field", cx);
            w.input("office", cx);
            w.render_frame(cx);
            assert!(w.try_find(message).is_none());
            for (id, before) in [("read-only-field", "192.0.2.10"), ("locked-field", "11010")] {
                tab_to(w, id, cx);
                w.input("9", cx);
                w.render_frame(cx);
                assert_eq!(w.find(id).value(), Some(before));
            }
            open("edit-secret", w, cx);
            assert_eq!(view.read(cx).editor.secret.mode(), SecretMode::Keep);
            tab_to(w, "secret-policy-1", cx);
            w.press("space", cx);
            w.render_frame(cx);
            let replacement = view.read(cx).editor.secret.replacement().unwrap();
            let first = replacement.entity_id();
            let appearance = replacement.read(cx).presentation();
            assert_eq!(appearance.placeholder(), t!("kit.enter_new_secret"));
            assert!(appearance.is_masked());
            assert!(replacement.read(cx).value().is_empty());
            tab_to(w, "secret-policy-replacement", cx);
            // Protected input does not publish its contents to accessibility.
            w.input("x", cx);
            assert!(w.find("secret-policy-replacement").value().is_none());
            tab_to(w, "secret-policy-2", cx);
            w.press("space", cx);
            w.render_frame(cx);
            assert_eq!(view.read(cx).editor.secret.mode(), SecretMode::Clear);
            assert!(view.read(cx).editor.secret.replacement().is_none());
            tab_to(w, "secret-policy-1", cx);
            w.press("space", cx);
            w.render_frame(cx);
            assert_ne!(
                first,
                view.read(cx)
                    .editor
                    .secret
                    .replacement()
                    .unwrap()
                    .entity_id()
            );
        });
    }
    #[gpui_kit::test]
    fn editor_rows_tokens_and_url_are_keyboard_editable(cx: &mut TestAppContext) {
        let mut g = gallery(cx);
        g.step(|view, w, cx| {
            open("edit-rows", w, cx);
            tab_to(w, "add-peer", cx);
            w.press("enter", cx);
            w.render_frame(cx);
            let rows = &view.read(cx).editor.rows;
            assert_eq!(rows.len(), 3);
            let id = ElementId::from(("peer", rows[2].entity_id()));
            assert_eq!(w.find(id.clone()).focused(), Some(true));
            w.input("quic://192.0.2.20:11010", cx);
            w.press("tab", cx);
            w.render_frame(cx);
            assert_eq!(w.find((id, "remove")).focused(), Some(true));
            w.press("enter", cx);
            w.render_frame(cx);
            assert_eq!(view.read(cx).editor.rows.len(), 2);
            open("edit-tokens", w, cx);
            tab_to(w, "subnets", cx);
            w.input("198.51.100.0/24", cx);
            w.press("enter", cx);
            w.render_frame(cx);
        });
        g.step(|view, w, cx| {
            let tokens = view.read(cx).editor.tokens.clone();
            assert_eq!(tokens.read(cx).values()[2], "198.51.100.0/24");
            tab_to_label(&t!("kit.remove_item", item = "192.0.2.0/24"), w, cx);
            w.press("enter", cx);
            w.render_frame(cx);
            assert_eq!(tokens.read(cx).values().len(), 2);
            assert_eq!(tokens.read(cx).values()[0], "2001:db8::/32");
            open("edit-url", w, cx);
            tab_to(w, "endpoint-host", cx);
            select_all(w, cx);
            w.input("node/path", cx);
            assert_eq!(
                view.read(cx).editor.url.read(cx).endpoint(cx),
                Err(crate::kit::url_input::EndpointError::Host)
            );
            select_all(w, cx);
            w.input("2001:db8::1", cx);
            w.render_frame(cx);
            assert_eq!(
                view.read(cx).editor.url.read(cx).endpoint(cx).unwrap(),
                "tcp://[2001:db8::1]:11010"
            );
            w.press("tab", cx);
            w.press("up", cx);
            w.render_frame(cx);
            assert_eq!(
                view.read(cx).editor.url.read(cx).endpoint(cx).unwrap(),
                "tcp://[2001:db8::1]:11011"
            );
        });
    }
    #[gpui_kit::test]
    fn editor_multiline_and_suggestions_support_keyboard_and_mouse(cx: &mut TestAppContext) {
        let mut g = gallery(cx);
        g.step(|_, w, cx| {
            for (id, label) in [
                ("edit-multiline", t!("kit.multiline")),
                ("edit-code", t!("kit.code_box")),
            ] {
                open(id, w, cx);
                tab_to_label(label, w, cx);
                select_all(w, cx);
                w.input("one", cx);
                w.press("enter", cx);
                w.input("two", cx);
                w.render_frame(cx);
                assert_eq!(w.find_by_label(label).value(), Some("one\ntwo"));
            }
            open("edit-suggest", w, cx);
            tab_to(w, "node-suggest", cx);
            w.input("ed", cx);
            w.render_frame(cx);
        });
        g.step(|_, w, cx| {
            assert!(w.find(("node-suggest", 1usize)).visible());
            assert!(w.try_find(("node-suggest", 0usize)).is_none());
            w.press("down", cx);
            w.press("enter", cx);
            w.render_frame(cx);
        });
        g.step(|view, w, cx| {
            assert_eq!(view.read(cx).editor.suggest.read(cx).value(cx), "cedar");
            assert!(w.try_find(("node-suggest", 1usize)).is_none());
            w.press("down", cx);
        });
        g.step(|_, w, cx| {
            assert!(w.find(("node-suggest", 1usize)).visible());
            w.press("escape", cx);
        });
        g.step(|_, w, cx| {
            assert!(w.try_find(("node-suggest", 1usize)).is_none());
            select_all(w, cx);
            w.press("backspace", cx);
            w.render_frame(cx);
        });
        g.step(|_, w, cx| {
            w.click(("node-suggest", 2usize), cx);
            w.render_frame(cx);
        });
        g.step(|view, _, cx| {
            assert_eq!(view.read(cx).editor.suggest.read(cx).value(cx), "juniper");
        });
    }
    #[gpui_kit::test]
    fn editor_expanded_labels_fit(cx: &mut TestAppContext) {
        let mut g = gallery(cx);
        g.step(|_, w, cx| {
            w.click("gallery-pseudo", cx);
            w.render_frame(cx);
            w.click("gallery-nav-editor", cx);
            w.render_frame(cx);
            let fits =
                |text: &str, bounds: gpui_kit::Bounds<gpui_kit::Pixels>, inset: f32, w: &Window| {
                    assert!(text.starts_with('['), "{text}");
                    let run = w.text_style().to_run(text.len());
                    let width = w
                        .text_system()
                        .shape_line(text.to_owned().into(), px(14.), &[run], None)
                        .width;
                    assert!(
                        width <= bounds.size.width - px(inset) + px(1.),
                        "{text} needs {width:?}, in {bounds:?}"
                    );
                };
            for (page, id) in Specimen::PAGES {
                let node = w.find(id);
                assert_eq!(node.label(), Some(page.title()));
                fits(page.title(), node.bounds(), 22., w);
            }
            for (page, label, inset) in [
                ("edit-field", t!("kit.version_lock"), 0.),
                ("edit-secret", t!("kit.replace_secret"), 28.),
                ("edit-rows", t!("kit.add_peer"), 44.),
                ("edit-url", t!("kit.host"), 24.),
                ("edit-tokens", t!("kit.add_token"), 22.),
                ("edit-multiline", t!("kit.multiline"), 16.),
                ("edit-code", t!("kit.code_box"), 16.),
                ("edit-suggest", t!("kit.suggestions"), 24.),
            ] {
                open(page, w, cx);
                fits(label, w.find_by_label(label).bounds(), inset, w);
            }
            w.click("gallery-pseudo", cx);
        });
    }
}
