//! Community server directory. Choosing a node only edits the room form.
use crate::{
    i18n::t,
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    shell::MainView,
};
use etd_app::{
    UserCommand,
    simple::public_nodes::{PublicNode, PublicNodesError, PublicNodesState},
};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

pub(super) fn open_button(disabled: bool, cx: &mut Context<MainView>) -> AnyElement {
    action_button(
        "public-nodes-open",
        t!("UI2-nodes.open"),
        BtnStyle::new(ButtonVariant::Default, Size::Small)
            .full_width()
            .disabled(disabled),
        cx.listener(|this, _, _, cx| {
            this.simple_form.public_nodes_open = true;
            this.simple_form.public_nodes_returning = false;
            this.controller.send_command(UserCommand::LoadPublicNodes);
            cx.notify();
        }),
    )
}

pub(super) fn close(view: &mut MainView, cx: &mut Context<MainView>) {
    if view.simple_form.public_nodes_open {
        view.simple_form.public_nodes_open = false;
        view.simple_form.public_nodes_returning = true;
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

fn node_card(index: usize, node: &PublicNode, cx: &mut Context<MainView>) -> AnyElement {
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
        .child(action_button(
            SharedString::from(format!("public-node-select-{index}")),
            t!("UI2-nodes.choose"),
            BtnStyle::new(ButtonVariant::Default, Size::Small).full_width(),
            cx.listener(move |this, _, window, cx| {
                let current = this.controller.model.read(cx);
                if !this.simple_form.public_nodes_open
                    || !matches!(&current.store.public_nodes, PublicNodesState::Ready(nodes)
                        if nodes.iter().any(|node| node.uri == uri))
                {
                    return;
                }
                this.simple_form.servers.update(cx, |input, cx| {
                    input.set_value(uri.clone(), window, cx);
                });
                close(this, cx);
            }),
        ))
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let state = view.controller.model.read(cx).store.public_nodes.clone();
    let loading = matches!(state, PublicNodesState::Idle | PublicNodesState::Loading);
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
            cx.listener(|this, _, _, _| this.controller.send_command(UserCommand::LoadPublicNodes)),
        ));
    match state {
        PublicNodesState::Idle | PublicNodesState::Loading => {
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
                body = body.child(node_card(index, node, cx));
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
