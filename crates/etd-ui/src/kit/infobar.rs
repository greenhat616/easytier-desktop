//! Fluent inline status and error messages.

use super::ui::{BtnStyle, action_button};
use crate::i18n::t;
use gpui_kit::{
    AnyElement, App, ClickEvent, ElementId, Hsla, InteractiveElement as _, IntoElement,
    ParentElement as _, Role, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _,
    base::LogicalStyledExt as _,
    component::{ActiveTheme as _, Icon, Sizable as _, Size, StyledExt as _},
    div, px, rgb,
};
use gpui_kit::{RenderOnce, Window, component::button::ButtonVariant};

/// Semantic InfoBar presentation, with neutral text on an opaque composited
/// tint. The badge's icon matches severity without relying on color alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfoSeverity {
    Informational,
    Success,
    Warning,
    Error,
}

pub(super) fn info_colors(severity: InfoSeverity, cx: &App) -> (Hsla, Hsla, Hsla) {
    let t = cx.theme();
    // WinUI Common_themeresources_any.xaml SystemFill colors. Resolve
    // translucent informational surfaces over our opaque content layer.
    let (background, icon) = match (t.is_dark(), severity) {
        (false, InfoSeverity::Informational) => (0xF7F7F7, t.info),
        (true, InfoSeverity::Informational) => (0x2F2F2F, t.info),
        (false, InfoSeverity::Success) => (0xDFF6DD, rgb(0x0F7B0F).into()),
        (true, InfoSeverity::Success) => (0x393D1B, rgb(0x6CCB5F).into()),
        (false, InfoSeverity::Warning) => (0xFFF4CE, rgb(0x9D5D00).into()),
        (true, InfoSeverity::Warning) => (0x433519, rgb(0xFCE100).into()),
        (false, InfoSeverity::Error) => (0xFDE7E9, rgb(0xC42B1C).into()),
        (true, InfoSeverity::Error) => (0x442726, rgb(0xFF99A4).into()),
    };
    let bg: Hsla = rgb(background).into();
    // WinUI's single CardStrokeColorDefault brush composites differently
    // on each severity fill (light 0x0F000000, dark 0x19000000).
    let stroke = Hsla::from(rgb(0)).opacity(if t.is_dark() { 25. / 255. } else { 15. / 255. });
    let border = Hsla::from(bg.to_rgb().blend(stroke.to_rgb()));
    (bg, icon, border)
}

pub struct FluentInfoBar {
    id: ElementId,
    title: Option<SharedString>,
    message: SharedString,
    severity: InfoSeverity,
    role: Role,
    actions: Vec<AnyElement>,
    close: Option<AnyElement>,
    details: Option<String>,
}

impl FluentInfoBar {
    pub fn new(
        id: impl Into<ElementId>,
        severity: InfoSeverity,
        message: impl Into<SharedString>,
    ) -> Self {
        Self {
            id: id.into(),
            title: None,
            message: message.into(),
            severity,
            role: Role::Alert,
            actions: Vec::new(),
            close: None,
            details: None,
        }
    }
    pub fn title(mut self, title: impl Into<SharedString>) -> Self {
        self.title = Some(title.into());
        self
    }
    pub fn details(mut self, details: Option<String>) -> Self {
        self.details = details.filter(|text| !text.trim().is_empty());
        self
    }
    pub fn status(mut self) -> Self {
        self.role = Role::Status;
        self
    }
    pub fn actions(mut self, actions: impl IntoIterator<Item = AnyElement>) -> Self {
        self.actions.extend(actions);
        self
    }
    pub fn close(mut self, close: AnyElement) -> Self {
        self.close = Some(close);
        self
    }
    /// WinUI's IsClosable close button: a 38 px subtle button with the 16 px
    /// Dismiss glyph at the bar's trailing edge (InfoBarCloseButtonSize 38,
    /// InfoBarCloseButtonGlyphSize 16), named "Close" for assistive tech.
    pub fn closable(
        self,
        id: impl Into<ElementId>,
        on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.close(action_button(
            id,
            t!("control.close"),
            BtnStyle::new(ButtonVariant::Ghost, Size::Size(px(38.)))
                .icon("fluent/dismiss.svg")
                .icon_only(),
            on_close,
        ))
    }

    #[inline(never)]
    pub fn render(self, cx: &App) -> AnyElement {
        let (bg, semantic, border) = info_colors(self.severity, cx);
        let icon = match self.severity {
            InfoSeverity::Informational => "fluent/info-filled.svg",
            InfoSeverity::Success => "fluent/checkmark-circle-filled.svg",
            InfoSeverity::Warning => "fluent/error-circle-filled.svg",
            InfoSeverity::Error => "fluent/dismiss-circle-filled.svg",
        };
        let badge = div()
            .id("infobar-severity")
            .test_support()
            .size(px(16.))
            .mt(px(12.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .child(
                Icon::default()
                    .path(icon)
                    .with_size(Size::Medium)
                    .text_color(semantic),
            );
        let aria_label: SharedString = match &self.title {
            Some(title) => t!("control.error_detail", title = title, reason = self.message).into(),
            None => self.message.clone(),
        };
        // Flex-auto retains intrinsic text width for wrap decisions; flex-1's
        // zero basis squeezed the title and message into a thin column beside
        // the actions. WinUI exposes one ActionButton; additional actions are
        // custom content below the message, not a row of three competing for
        // its text width.
        let body = div()
            .id("infobar-body")
            .test_support()
            .min_w_0()
            .flex_auto()
            .flex_row_dir(cx)
            .flex_wrap()
            .items_center()
            .gap_x(px(12.))
            .gap_y(px(4.))
            .py(px(9.))
            .children(
                self.title
                    .map(|title| div().font_semibold().text_size(px(14.)).child(title)),
            )
            .child(
                div()
                    .flex_auto()
                    .min_w_0()
                    .text_size(px(14.))
                    .child(self.message),
            );
        let multi_actions = self.actions.len() > 1;
        let actions = (!self.actions.is_empty()).then(|| {
            div()
                .id("infobar-actions")
                .test_support()
                .min_w_0()
                .flex_row_dir(cx)
                .flex_wrap()
                .items_center()
                .gap_2()
                .py(px(3.))
                .children(self.actions)
        });
        let content = div().flex_1().min_w_0().flex().gap_x(px(16.)).gap_y(px(4.));
        let content = if multi_actions {
            content
                .flex_col()
                .items_start()
                .child(body.w_full().flex_none())
                .children(actions)
        } else {
            content
                .flex_row_dir(cx)
                .flex_wrap()
                .items_center()
                .child(body)
                .children(actions)
        };
        let content = if let Some(text) = self.details {
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(content)
                .child(detail_disclosure(self.id.clone(), text))
                .into_any_element()
        } else {
            content.into_any_element()
        };
        let close_inset = if self.close.is_some() {
            px(6.)
        } else {
            px(16.)
        };
        div()
            .id(self.id)
            .role(self.role)
            .test_support()
            .aria_label(aria_label)
            // Banners sit in flex columns above a growing page; shrinking
            // would clip the opened details against the bottom edge.
            .flex_shrink_0()
            .min_h(px(48.))
            .ps(px(16.), cx)
            .pe(close_inset, cx)
            .py(px(4.))
            .rounded(px(4.))
            .border_1()
            .border_color(border)
            .bg(bg)
            .text_color(cx.theme().foreground)
            .text_size(px(14.))
            .line_height(px(20.))
            .flex_row_dir(cx)
            .items_start()
            .gap(px(14.))
            .child(badge)
            .child(content)
            .children(self.close)
            .into_any_element()
    }
}

pub(crate) fn detail_disclosure(id: impl Into<ElementId>, text: String) -> AnyElement {
    Details {
        bar_id: id.into(),
        text,
    }
    .into_any_element()
}

#[derive(IntoElement)]
struct Details {
    bar_id: ElementId,
    text: String,
}

impl RenderOnce for Details {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let expanded = window.use_keyed_state((self.bar_id, "expanded"), cx, |_, _| false);
        let open = *expanded.read(cx);
        let toggle = action_button(
            "infobar-details-toggle",
            if open {
                t!("control.hide_details")
            } else {
                t!("control.show_details")
            },
            BtnStyle::new(ButtonVariant::Link, Size::XSmall).icon(if open {
                "fluent/chevron-up.svg"
            } else {
                "fluent/chevron-down.svg"
            }),
            move |_, window, cx| {
                expanded.update(cx, |open, _| *open = !*open);
                window.refresh();
            },
        );
        div()
            .flex()
            .flex_col()
            .items_start()
            // The toggle's own height spaces a collapsed bar; open text would
            // otherwise end on the bar's 4 px edge.
            .pb(px(if open { 8. } else { 0. }))
            .child(toggle)
            .children(open.then(|| {
                div()
                    .id("infobar-details-text")
                    .test_support()
                    .aria_label(self.text.clone())
                    .text_sm()
                    .child(self.text)
            }))
    }
}
