//! Community server directory. Choosing a node only edits the room form.
use crate::{
    i18n::t,
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    shell::MainView,
};
use etd_app::{
    UserCommand,
    simple::{
        public_nodes::{PublicNode, PublicNodesError, PublicNodesState},
        vm::SimpleAction,
    },
};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

#[derive(Clone, Copy)]
pub(super) enum QueueError {
    Full,
    Closed,
}

fn request(view: &mut MainView, cx: &mut Context<MainView>) {
    view.simple_form.public_nodes_queue_error = view
        .controller
        .queue_command(UserCommand::LoadPublicNodes)
        .err()
        .map(|error| {
            if error.is_full() {
                QueueError::Full
            } else {
                QueueError::Closed
            }
        });
    cx.notify();
}

pub(super) fn open_button(disabled: bool, cx: &mut Context<MainView>) -> Option<AnyElement> {
    if !MainView::public_nodes_available(cx) {
        return None;
    }
    Some(action_button(
        "public-nodes-open",
        t!("UI2-nodes.open"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .full_width()
            .disabled(disabled),
        cx.listener(|this, _, _, cx| {
            this.simple_form.public_nodes_open = true;
            this.simple_form.public_nodes_returning = false;
            this.simple_form.public_nodes_from_settings =
                this.controller.model.read(cx).simple_settings;
            request(this, cx);
        }),
    ))
}

pub(super) fn close(view: &mut MainView, cx: &mut Context<MainView>) {
    if view.simple_form.public_nodes_open {
        view.simple_form.public_nodes_open = false;
        view.simple_form.public_nodes_returning = true;
        view.simple_form.public_nodes_queue_error = None;
        view.controller.send_command(UserCommand::ClosePublicNodes);
        cx.notify();
    }
}

fn error_message(error: PublicNodesError) -> String {
    match error {
        PublicNodesError::Unavailable => t!("UI2-nodes.unavailable"),
        PublicNodesError::Timeout => t!("UI2-nodes.timeout"),
        PublicNodesError::TooLarge => t!("UI2-nodes.too_large"),
        PublicNodesError::InvalidResponse => t!("UI2-nodes.invalid"),
    }
    .to_owned()
}

fn node_card(
    index: usize,
    node: &PublicNode,
    disabled: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let uri = node.uri.clone();
    let muted = cx.theme().muted_foreground;
    div()
        .id(("public-node", index))
        .test_support()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .child(
            div()
                .id(("public-node-name", index))
                .test_support()
                .font_semibold()
                .text_sm()
                .truncate()
                .child(node.name.clone()),
        )
        .child(
            div()
                .id(("public-node-uri", index))
                .test_support()
                .text_sm()
                .text_color(muted)
                .truncate()
                .child(node.uri.clone()),
        )
        .children(node.region.as_ref().map(|region| {
            div()
                .text_xs()
                .text_color(muted)
                .truncate()
                .child(t!("UI2-nodes.region", region = region))
        }))
        .children(node.latency_ms.map(|ms| {
            div()
                .text_xs()
                .text_color(muted)
                .child(t!("UI2-nodes.latency", ms = ms))
        }))
        .children((!node.allow_relay).then(|| {
            div()
                .text_xs()
                .text_color(muted)
                .child(t!("UI2-nodes.no_relay"))
        }))
        .child(action_button(
            SharedString::from(format!("public-node-select-{index}")),
            t!("UI2-nodes.choose"),
            BtnStyle::new(ButtonVariant::Default, Size::Small)
                .full_width()
                .disabled(disabled),
            cx.listener(move |this, _, window, cx| {
                let current = this.controller.model.read(cx);
                if !this.simple_form.public_nodes_open
                    || (!this.simple_form.public_nodes_from_settings
                        && current.simple_vm().action != SimpleAction::Connect)
                    || !matches!(&current.store.public_nodes, PublicNodesState::Ready(nodes)
                        if nodes.iter().any(|node| node.uri == uri))
                {
                    return;
                }
                let entered = this.simple_form.servers.read(cx).value().to_string();
                if !entered.split_whitespace().any(|entry| entry == uri) {
                    let value = if entered.trim().is_empty() {
                        uri.clone()
                    } else {
                        format!("{} {}", entered.trim_end(), uri)
                    };
                    this.simple_form.servers.update(cx, |input, cx| {
                        input.set_value(value, window, cx);
                    });
                }
                close(this, cx);
            }),
        ))
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let model = view.controller.model.read(cx);
    let state = model.store.public_nodes.clone();
    let disabled = !view.simple_form.public_nodes_from_settings
        && model.simple_vm().action != SimpleAction::Connect;
    let loading = matches!(state, PublicNodesState::Loading);
    let mut body = div()
        .id("public-nodes-picker")
        .test_support()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(t!("UI2-nodes.hint")),
        )
        .child(action_button(
            "public-nodes-refresh",
            t!("UI2-nodes.refresh"),
            BtnStyle::new(ButtonVariant::Default, Size::Small)
                .full_width()
                .loading(loading)
                .disabled(loading),
            cx.listener(|this, _, _, cx| request(this, cx)),
        ));
    if let Some(error) = view.simple_form.public_nodes_queue_error {
        body = body.child(
            FluentInfoBar::new(
                "public-nodes-queue-error",
                InfoSeverity::Error,
                match error {
                    QueueError::Full => t!("UI2-nodes.queue_full"),
                    QueueError::Closed => t!("UI2-nodes.queue_closed"),
                },
            )
            .render(cx),
        );
    }
    match state {
        PublicNodesState::Idle => {
            body = body.child(
                div()
                    .id("public-nodes-not-loaded")
                    .test_support()
                    .text_sm()
                    .child(t!("UI2-nodes.not_loaded")),
            );
        }
        PublicNodesState::Loading => {
            body = body.child(
                div()
                    .id("public-nodes-loading")
                    .test_support()
                    .text_sm()
                    .child(t!("UI2-nodes.loading")),
            );
        }
        PublicNodesState::Ready(nodes) if nodes.is_empty() => {
            body = body.child(
                div()
                    .id("public-nodes-empty")
                    .test_support()
                    .text_sm()
                    .child(t!("UI2-nodes.empty")),
            );
        }
        PublicNodesState::Ready(nodes) => {
            for (index, node) in nodes.iter().enumerate() {
                body = body.child(node_card(index, node, disabled, cx));
            }
        }
        PublicNodesState::Failed(error) => {
            body = body.child(
                FluentInfoBar::new(
                    "public-nodes-error",
                    InfoSeverity::Error,
                    error_message(error),
                )
                .render(cx),
            );
        }
    }
    body.into_any_element()
}
