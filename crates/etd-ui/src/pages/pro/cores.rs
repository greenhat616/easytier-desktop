//! Kernel inventory and selection of the default for subsequent starts.
use super::admin::page_visible;
use crate::kit::dialogs::{DialogButtons, DialogResult, content_dialog};
use crate::kit::feedback::{Status, status_badge};
use crate::kit::layout::{ScrollSize, card, scroll_handle, scroll_viewer_area};
use crate::kit::progress::{empty_state, loading_state};
use crate::{
    UiModel,
    i18n::t,
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    model::Section,
    shell::MainView,
    theme,
};
use etd_app::{
    OperationKind, UserCommand,
    pro::{telemetry::LoadState, vm::AdminGuard},
};
use etd_contract::{
    HostMode,
    v1::{CoreEntry, CoreSupport, ListCoresResponse},
};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::{Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::rc::Rc;

pub(super) fn support_label(support: CoreSupport) -> SharedString {
    match support {
        CoreSupport::Profiled => t!("UI3-admin.core.profiled"),
        CoreSupport::LifecycleOnly => t!("UI3-admin.core.lifecycle"),
        CoreSupport::Rejected => t!("UI3-admin.core.rejected"),
        CoreSupport::Unspecified => t!("UI3-admin.core.unknown"),
    }
    .into()
}

#[derive(Clone, PartialEq)]
pub(crate) struct Confirmation {
    guard: AdminGuard,
    target: CoreEntry,
    previous_default: String,
}

impl Confirmation {
    fn offer(model: &UiModel, list: &ListCoresResponse, target: &CoreEntry) -> Option<Self> {
        let store = &model.store;
        let eligible = match target.support() {
            CoreSupport::Profiled => true,
            CoreSupport::LifecycleOnly => store.negotiated.as_ref()?.host_mode == HostMode::User,
            _ => false,
        };
        if !eligible
            || target.version.is_empty()
            || target.version == list.default_version
            || store.session_host_exited
            || !store.has_capability(etd_contract::capability::ADMIN_CORES)
            || store
                .operations
                .iter()
                .any(|op| op.kind == OperationKind::SelectCore && !op.status.is_finished())
        {
            return None;
        }
        Some(Self {
            guard: AdminGuard::capture(store)?,
            target: target.clone(),
            previous_default: list.default_version.clone(),
        })
    }

    pub(crate) fn current(&self, view: &MainView, cx: &App) -> bool {
        let model = view.controller.model.read(cx);
        let LoadState::Loaded(list) = &model.store.cores else {
            return false;
        };
        page_visible(&view.controller, Section::Cores, cx)
            && list.cores.contains(&self.target)
            && Self::offer(model, list, &self.target).as_ref() == Some(self)
    }
}

#[inline(never)]
fn metadata(core: &CoreEntry, cx: &App) -> AnyElement {
    let revision = if core.proto_revision.is_empty() {
        "—"
    } else {
        &core.proto_revision
    };
    let digest = if core.sha256.is_empty() {
        "—"
    } else {
        &core.sha256
    };
    // Keep the complete digest legible even when only a narrow column is available.
    let mut hash = div()
        .id(SharedString::from(format!("core-sha-{}", core.version)))
        .test_support()
        .aria_label(format!("SHA-256 {digest}"))
        .flex()
        .flex_row()
        .flex_wrap()
        .text_xs()
        .gap_x_1()
        .child("SHA-256");
    let characters: Vec<char> = digest.chars().collect();
    for group in characters.chunks(16) {
        hash = hash.child(group.iter().collect::<String>());
    }
    div()
        .flex()
        .flex_col()
        .gap_1()
        .text_sm()
        .text_color(theme::text_secondary(cx))
        .child(t!("UI3-admin.core.protocol", proto = revision))
        .child(hash)
        .into_any_element()
}

#[inline(never)]
fn row(
    view: &MainView,
    list: &ListCoresResponse,
    core: &CoreEntry,
    cx: &Context<MainView>,
) -> AnyElement {
    let offer = Confirmation::offer(view.controller.model.read(cx), list, core);
    let support = core.support();
    let status = match support {
        CoreSupport::Profiled => Status::Success,
        CoreSupport::LifecycleOnly => Status::Caution,
        CoreSupport::Rejected => Status::Critical,
        CoreSupport::Unspecified => Status::Neutral,
    };
    let default = core.version == list.default_version;
    let choose = action_button(
        SharedString::from(format!("core-select-{}", core.version)),
        if default {
            t!("UI3-admin.core.default")
        } else {
            t!("UI3-admin.core.choose")
        },
        BtnStyle::new(ButtonVariant::Default, Size::Small).disabled(offer.is_none()),
        cx.listener(move |view, _, _, cx| {
            if let Some(choice) = &offer {
                if choice.current(view, cx) {
                    view.core_confirmation = Some(choice.clone());
                    view.core_error = None;
                } else {
                    view.core_error = Some(t!("UI3-admin.session_changed"));
                }
                cx.notify();
            }
        }),
    );
    card(SharedString::from(format!("core-row-{}", core.version)), cx)
        .w_full()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(div().font_semibold().child(core.version.clone()))
                .child(status_badge(
                    SharedString::from(format!("core-support-{}", core.version)),
                    status,
                    support_label(support),
                    cx,
                ))
                .child(div().flex_1())
                .child(choose),
        )
        .child(metadata(core, cx))
        .children((support == CoreSupport::LifecycleOnly).then(|| {
            div()
                .text_xs()
                .text_color(theme::text_secondary(cx))
                .child(t!("UI3-admin.core.lifecycle_hint"))
        }))
        .into_any_element()
}

/// The kernel choice confirmation, a ContentDialog open while a choice is
/// offered. Its Set as default button appears only while the offer is
/// still current.
#[inline(never)]
fn review(
    view: &MainView,
    choice: Option<&Confirmation>,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let valid = choice.is_some_and(|choice| choice.current(view, cx));
    let body = match choice {
        Some(choice) => div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_semibold().child(t!(
                "UI3-admin.core.confirm",
                version = choice.target.version
            )))
            .child(metadata(&choice.target, cx))
            .child(t!("UI3-admin.core.hint"))
            .children((!valid).then(|| {
                FluentInfoBar::new(
                    "core-stale",
                    InfoSeverity::Warning,
                    t!("UI3-admin.session_changed"),
                )
                .status()
                .render(cx)
            })),
        None => div(),
    };
    let offered = choice.cloned();
    let weak = cx.entity().downgrade();
    content_dialog(
        "core-review",
        choice.is_some(),
        t!("UI3-admin.core.choose"),
        body.into_any_element(),
        DialogButtons {
            primary: valid.then(|| t!("UI3-admin.core.choose")),
            secondary: None,
            close: t!("UI2-settings.cancel"),
            default: DialogResult::None,
        },
        Rc::new(move |result, _, cx| {
            let _ = weak.update(cx, |view, cx| {
                let Some(offered) = &offered else {
                    return;
                };
                if view.core_confirmation.as_ref() != Some(offered) {
                    return;
                }
                view.core_confirmation = None;
                if result == DialogResult::Primary {
                    view.core_error = if !offered.current(view, cx) {
                        Some(t!("UI3-admin.session_changed"))
                    } else {
                        view.controller.queue_command(UserCommand::SelectCore {
                            version: offered.target.version.clone(),
                            guard: offered.guard.clone(),
                        });
                        None
                    };
                }
                cx.notify();
            });
        }),
    )
}

#[inline(never)]
pub(crate) fn render(
    view: &MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let dialog = review(view, view.core_confirmation.as_ref(), cx);
    let store = &view.controller.model.read(cx).store;
    let mut page = div().flex().flex_col().px_5().pb_4().gap_2().child(dialog);
    let refresh = action_button(
        "cores-refresh",
        t!("host.refresh"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .disabled(matches!(store.cores, LoadState::Loading)),
        cx.listener(|view, _, _, cx| view.controller.refresh_admin_page(Section::Cores, cx)),
    );
    page = page.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(div().flex_1().text_sm().child(t!("UI3-admin.core.hint")))
            .child(refresh),
    );
    if let Some(error) = view.core_error {
        page =
            page.child(FluentInfoBar::new("core-error", InfoSeverity::Warning, error).render(cx));
    }
    let page = match &store.cores {
        LoadState::Idle | LoadState::Loading => page.child(loading_state(
            "cores-loading",
            t!("UI3-admin.core.loading"),
            cx,
        )),
        LoadState::Failed(f) => {
            let d = crate::i18n::host::failure(f);
            page.child(
                FluentInfoBar::new("cores-read-error", InfoSeverity::Error, d.summary)
                    .details(d.details)
                    .render(cx),
            )
        }
        LoadState::Loaded(list) if list.cores.is_empty() => page.child(empty_state(
            "cores-empty",
            "fluent/developer-board.svg",
            t!("UI3-admin.core.empty"),
            "",
            None,
            cx,
        )),
        LoadState::Loaded(list) => page.children(
            list.cores
                .iter()
                .map(|core| row(view, list, core, cx))
                .collect::<Vec<_>>(),
        ),
    };
    let handle = scroll_handle("admin-cores", window, cx);
    scroll_viewer_area("admin-cores", ScrollSize::Fill, &handle, page, cx).into_any_element()
}
