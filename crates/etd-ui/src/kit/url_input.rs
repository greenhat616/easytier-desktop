//! Compose an endpoint from an allowed protocol, a host and a numeric port.
use crate::i18n::t;
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, TestSupportExt as _, Window,
    component::{
        IndexPath,
        input::{Input, InputEvent, InputState, NumberInput},
        select::{SearchableVec, Select, SelectEvent, SelectState},
    },
    div, px,
};
use std::net::Ipv6Addr;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EndpointError {
    Protocol,
    Host,
    Port,
}

pub struct UrlInput {
    id: &'static str,
    protocol: Entity<SelectState<SearchableVec<SharedString>>>,
    host: Entity<InputState>,
    port: Entity<InputState>,
}

impl UrlInput {
    /// The first protocol is initially selected. The caller supplies the protocol choices appropriate for this field.
    pub fn new(
        id: &'static str,
        protocols: Vec<SharedString>,
        host: SharedString,
        port: Option<u16>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let first = (!protocols.is_empty()).then(|| IndexPath::new(0));
        let protocol =
            cx.new(|cx| SelectState::new(SearchableVec::new(protocols), first, window, cx));
        let host = cx.new(|cx| InputState::new(window, cx).default_value(host));
        let port = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(port.map(|p| p.to_string()).unwrap_or_default())
                .step(1.)
                .min(0.)
                .max(65535.)
        });
        cx.subscribe(
            &protocol,
            |_, _, _: &SelectEvent<SearchableVec<SharedString>>, cx| cx.notify(),
        )
        .detach();
        for input in [&host, &port] {
            cx.subscribe(input, |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify()
                }
            })
            .detach();
        }
        Self {
            id,
            protocol,
            host,
            port,
        }
    }
    pub fn endpoint(&self, cx: &App) -> Result<String, EndpointError> {
        let scheme = self
            .protocol
            .read(cx)
            .selected_value()
            .ok_or(EndpointError::Protocol)?;
        let host = self.host.read(cx).value();
        let port = self
            .port
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .map_err(|_| EndpointError::Port)?;
        let host = host.trim();
        let address = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = address.parse::<Ipv6Addr>() {
            return Ok(format!("{scheme}://[{ip}]:{port}"));
        }
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || ":/@?#[]\\%".contains(c))
        {
            return Err(EndpointError::Host);
        }
        Ok(format!("{scheme}://{host}:{port}"))
    }
}

impl Render for UrlInput {
    #[inline(never)]
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let preview = match self.endpoint(cx) {
            Ok(url) => url,
            Err(EndpointError::Protocol) => t!("kit.choose_protocol").to_owned(),
            Err(EndpointError::Host) => t!("kit.enter_host").to_owned(),
            Err(EndpointError::Port) => t!("kit.enter_port").to_owned(),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .child(self.protocol_column())
                    .child(self.host_column())
                    .child(self.port_column()),
            )
            .child(
                div()
                    .id(format!("{}-preview", self.id))
                    .test_support()
                    .text_sm()
                    .child(preview),
            )
            .into_any_element()
    }
}

impl UrlInput {
    #[inline(never)]
    fn protocol_column(&self) -> AnyElement {
        column(
            t!("kit.protocol"),
            Select::new(&self.protocol)
                .id(format!("{}-protocol", self.id))
                .accessibility_label(t!("kit.protocol"))
                .into_any_element(),
        )
    }

    #[inline(never)]
    fn host_column(&self) -> AnyElement {
        column(
            t!("kit.host"),
            Input::new(&self.host)
                .id(format!("{}-host", self.id))
                .aria_label(t!("kit.host"))
                .into_any_element(),
        )
    }

    #[inline(never)]
    fn port_column(&self) -> AnyElement {
        column(
            t!("kit.port"),
            NumberInput::new(&self.port)
                .accessibility_label(t!("kit.port"))
                .into_any_element(),
        )
    }
}

#[inline(never)]
fn column(label: &'static str, input: AnyElement) -> AnyElement {
    div()
        .min_w(px(150.))
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .child(label)
        .child(input)
        .into_any_element()
}
