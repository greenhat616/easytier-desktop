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
    protocols: Vec<SharedString>,
    default_port: Option<fn(&str) -> Option<u16>>,
    last_protocol: Option<SharedString>,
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
            cx.new(|cx| SelectState::new(SearchableVec::new(protocols.clone()), first, window, cx));
        let host = cx.new(|cx| InputState::new(window, cx).default_value(host));
        let port = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(port.map(|p| p.to_string()).unwrap_or_default())
                .step(1.)
                .min(0.)
                .max(65535.)
        });
        cx.subscribe_in(
            &protocol,
            window,
            |this, _, event: &SelectEvent<SearchableVec<SharedString>>, window, cx| {
                let SelectEvent::Confirm(chosen) = event;
                this.follow_default_port(chosen.clone(), window, cx);
                cx.notify();
            },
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
        let last_protocol = protocols.first().cloned();
        Self {
            id,
            protocol,
            host,
            port,
            protocols,
            default_port: None,
            last_protocol,
        }
    }

    /// When the protocol changes while the port still holds the previous
    /// protocol's default, the port follows to the new protocol's default.
    pub fn with_default_ports(mut self, default_port: fn(&str) -> Option<u16>) -> Self {
        self.default_port = Some(default_port);
        self
    }

    fn follow_default_port(
        &mut self,
        chosen: Option<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let previous = std::mem::replace(&mut self.last_protocol, chosen.clone());
        let (Some(default_port), Some(previous), Some(chosen)) =
            (self.default_port, previous, chosen)
        else {
            return;
        };
        let entered = self.port.read(cx).value().trim().parse::<u16>().ok();
        if let Some(next) = default_port(&chosen)
            && entered.is_some()
            && entered == default_port(&previous)
        {
            self.port.update(cx, |input, cx| {
                input.set_value(next.to_string(), window, cx)
            });
        }
    }

    /// Loads `uri` into the fields when [`split_endpoint`] accepts it for
    /// this input's protocols; otherwise leaves them unchanged and returns
    /// false, so an address the fields cannot show is never rewritten.
    pub fn prefill(&mut self, uri: &str, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let protocols: Vec<&str> = self.protocols.iter().map(SharedString::as_ref).collect();
        let Some((scheme, host, port)) = split_endpoint(uri, &protocols) else {
            return false;
        };
        let scheme = SharedString::from(scheme.to_owned());
        self.protocol.update(cx, |select, cx| {
            select.set_selected_value(&scheme, window, cx)
        });
        self.host
            .update(cx, |input, cx| input.set_value(host.to_owned(), window, cx));
        self.port
            .update(cx, |input, cx| input.set_value(port.to_owned(), window, cx));
        self.last_protocol = Some(scheme);
        true
    }
    pub fn endpoint(&self, cx: &App) -> Result<String, EndpointError> {
        let scheme = self
            .protocol
            .read(cx)
            .selected_value()
            .ok_or(EndpointError::Protocol)?;
        compose(
            scheme,
            &self.host.read(cx).value(),
            &self.port.read(cx).value(),
        )
    }
}

/// `scheme://host:port`, with an IPv6 host in brackets.
fn compose(scheme: &str, host: &str, port: &str) -> Result<String, EndpointError> {
    let port = port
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

/// The protocol, host and port of `uri` when composing them gives `uri`
/// back unchanged and the protocol is one of `protocols`; `None` for an
/// address with a path, user, query or unknown protocol.
pub fn split_endpoint<'a>(uri: &'a str, protocols: &[&str]) -> Option<(&'a str, &'a str, &'a str)> {
    let (scheme, authority) = uri.split_once("://")?;
    let (host, port) = authority.rsplit_once(':')?;
    (protocols.contains(&scheme) && compose(scheme, host, port).as_deref() == Ok(uri))
        .then_some((scheme, host, port))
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

#[cfg(test)]
mod tests {
    use super::split_endpoint;

    const PROTOCOLS: [&str; 3] = ["tcp", "udp", "ws"];

    #[test]
    fn only_addresses_the_fields_reproduce_exactly_are_split() {
        assert_eq!(
            split_endpoint("tcp://public.easytier.top:11010", &PROTOCOLS),
            Some(("tcp", "public.easytier.top", "11010"))
        );
        assert_eq!(
            split_endpoint("udp://[2001:db8::1]:11010", &PROTOCOLS),
            Some(("udp", "[2001:db8::1]", "11010"))
        );
        for uri in [
            "ws://relay.example:11011/path",
            "wss://relay.example:11012",
            "tcp://relay.example",
            "tcp://user@relay.example:11010",
            "tcp://[2001:0db8::1]:11010",
        ] {
            assert_eq!(split_endpoint(uri, &PROTOCOLS), None, "{uri}");
        }
    }
}
