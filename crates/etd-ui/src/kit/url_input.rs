//! Compose an endpoint from an allowed protocol, a host and a numeric port.
use crate::{
    i18n::t,
    kit::{
        controls::{combo_box, number_box},
        ui::FluentInput,
    },
};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, TestSupportExt as _, Window,
    component::{
        ActiveTheme as _,
        input::{InputEvent, InputState},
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
    /// Index into `protocols`; `None` only when there are no protocols.
    protocol: Option<usize>,
    protocol_open: bool,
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
        let protocol = (!protocols.is_empty()).then_some(0);
        let host = cx.new(|cx| InputState::new(window, cx).default_value(host));
        let port = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(port.map(|p| p.to_string()).unwrap_or_default())
                .step(1.)
                .min(0.)
                .max(65535.)
        });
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
            protocol_open: false,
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
        self.protocol = self.protocols.iter().position(|p| p == scheme);
        let scheme = SharedString::from(scheme.to_owned());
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
            .and_then(|ix| self.protocols.get(ix))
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
        let fg = cx.theme().foreground;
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
                    .child(self.protocol_column(cx))
                    .child(self.host_column(fg))
                    .child(self.port_column(cx)),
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
    /// A WinUI ComboBox; choosing a protocol may move the port to its default.
    #[inline(never)]
    fn protocol_column(&self, cx: &mut Context<Self>) -> AnyElement {
        let toggle = cx.listener(|this, _: &gpui_kit::ClickEvent, _, cx| {
            this.protocol_open = !this.protocol_open;
            cx.notify();
        });
        let select = cx.listener(|this, ix: &usize, window, cx| {
            this.protocol_open = false;
            if this.protocol != Some(*ix) {
                this.protocol = Some(*ix);
                let chosen = this.protocols.get(*ix).cloned();
                this.follow_default_port(chosen, window, cx);
            }
            cx.notify();
        });
        let dismiss = cx.listener(|this, _: &(), _, cx| {
            this.protocol_open = false;
            cx.notify();
        });
        combo_box(
            SharedString::from(format!("{}-protocol", self.id)),
            Some(t!("kit.protocol")),
            &self.protocols,
            self.protocol.unwrap_or(usize::MAX),
            self.protocol_open,
            120.,
            toggle,
            move |ix, window, cx| select(&ix, window, cx),
            move |window, cx| dismiss(&(), window, cx),
            cx,
        )
    }

    #[inline(never)]
    fn host_column(&self, fg: gpui_kit::Hsla) -> AnyElement {
        // TextBox header: BodyTextBlock 14/20 with an 8 px gap, as combo_box
        // and number_box draw theirs, so the three boxes line up.
        div()
            .min_w(px(150.))
            .flex_1()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(fg)
                    .child(t!("kit.host")),
            )
            .child(FluentInput::new(
                SharedString::from(format!("{}-host", self.id)),
                t!("kit.host"),
                &self.host,
            ))
            .into_any_element()
    }

    /// A WinUI NumberBox; the spin buttons and Up/Down step within 0..=65535.
    #[inline(never)]
    fn port_column(&self, cx: &mut Context<Self>) -> AnyElement {
        let port = self.port.clone();
        number_box(
            SharedString::from(format!("{}-port", self.id)),
            t!("kit.port"),
            &self.port,
            move |dir, window, cx| {
                port.update(cx, |input, cx| {
                    let current = input.value().trim().parse::<f64>().unwrap_or(0.);
                    let next = (current + dir).clamp(0., 65535.);
                    input.set_value(next.to_string(), window, cx);
                });
            },
            cx,
        )
    }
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
