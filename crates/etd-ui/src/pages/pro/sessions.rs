//! Read-only connection diagnostics for the professional network pages.
mod rows;

use crate::{
    UiController, UiModel,
    i18n::t,
    kit::{
        list::{ListRow, selectable_list},
        progress::{empty_state, loading_state},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::DetailTab,
    theme,
};
use etd_app::{
    StateStore, UserCommand,
    pro::diagnostics::{
        DiagnosticError, DiagnosticGuard, DiagnosticKind as Kind, DiagnosticState as State,
        DiagnosticUnavailable as Why, DiagnosticWatch, diagnostic_available,
    },
};
use etd_contract::{InstanceId, Role, v1::Node};
use gpui_kit::{
    AnyElement, App, InteractiveElement as _, IntoElement, ListAlignment, ListState,
    ParentElement as _, RenderOnce, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    component::{Size, button::ButtonVariant},
    div, px,
};
use std::rc::Rc;

/// Connections availability is a capability-level check, independent of peer ID.
/// Only a peer explicitly selected from the current node list may enter a watch.
pub(crate) const CONNECTIONS_PROBE: Kind = Kind::Connections(0);

/// A queued selection from an old frame cannot authorize a query on a new network or run.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PeerSelection {
    instance: InstanceId,
    epoch: u64,
    generation: u64,
    stream: String,
    core: String,
    role: Role,
    peer: u32,
}
impl PeerSelection {
    fn capture(model: &UiModel, id: &InstanceId, peer: u32) -> Option<Self> {
        let store = &model.store;
        let status = store.instance(id)?.status.as_ref()?;
        let welcome = store.negotiated.as_ref()?;
        Some(Self {
            instance: id.clone(),
            epoch: status.epoch,
            generation: store.connection_generation?,
            stream: welcome.stream_id.clone(),
            core: status.core_version.clone(),
            role: welcome.role,
            peer,
        })
    }
    pub(crate) fn current(&self, m: &UiModel) -> bool {
        m.detail_tab == DetailTab::Nodes
            && m.selected_instance.as_ref() == Some(&self.instance)
            && Self::capture(m, &self.instance, self.peer).as_ref() == Some(self)
            && diagnostic_available(&m.store, &self.instance, Kind::Connections(self.peer)).is_ok()
            && peers(&m.store, &self.instance).any(|p| p.peer_id == self.peer)
    }
}

fn peers<'a>(store: &'a StateStore, id: &InstanceId) -> impl Iterator<Item = &'a Node> {
    store
        .watched
        .as_ref()
        .filter(|w| &w.id == id)
        .and_then(|w| w.nodes.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|n| !n.is_self)
}

pub(crate) fn watch(
    m: &UiModel,
    id: &InstanceId,
    selected: Option<&PeerSelection>,
) -> Option<DiagnosticWatch> {
    let mut watch = DiagnosticWatch::new(id.clone());
    // Pending intent lets the actor obtain the catalog; it gates every actual query itself.
    let allowed = |kind| {
        matches!(
            diagnostic_available(&m.store, id, kind),
            Ok(()) | Err(Why::CatalogPending)
        )
    };
    match m.detail_tab {
        DetailTab::Overview => {
            watch.local_node = allowed(Kind::LocalNode);
            watch.acl_hits = allowed(Kind::AclHits);
            watch.portal_devices = allowed(Kind::PortalDevices);
            watch.proxy_sessions = allowed(Kind::ProxySessions);
        }
        DetailTab::Nodes => watch.connections = selected.filter(|s| s.current(m)).map(|s| s.peer),
        _ => return None,
    }
    let any = watch.kinds().next().is_some();
    any.then_some(watch)
}

fn reason(why: Why) -> &'static str {
    match why {
        Why::HostNotReady => t!("CC-ui.host_not_ready"),
        Why::OlderHost => t!("CC-ui.older_host"),
        Why::Role => t!("CC-ui.role"),
        Why::HostUnsupported => t!("CC-ui.host_unsupported"),
        Why::NotRunning => t!("CC-ui.not_running"),
        Why::CatalogPending => t!("CC-ui.catalog_pending"),
        Why::CatalogFailed => t!("CC-ui.catalog_failed"),
        Why::CatalogUnavailable => t!("CC-ui.catalog_unavailable"),
        Why::CoreUnsupported => t!("CC-ui.core_unsupported"),
    }
}

fn unavailable(
    why: Why,
    instance: &InstanceId,
    kind: Kind,
    id: &'static str,
    controller: &UiController,
    cx: &App,
) -> AnyElement {
    let mut description = reason(why).to_string();
    if why == Why::CatalogFailed
        && let etd_app::pro::telemetry::LoadState::Failed(error) =
            &controller.model.read(cx).store.cores
    {
        description.push(' ');
        description.push_str(&crate::i18n::host::failure(error).summary);
    }
    let mut message = div()
        .flex()
        .flex_col()
        .items_start()
        .gap_1()
        .text_sm()
        .text_color(theme::text_secondary(cx))
        .child(status_line(
            id,
            "reason",
            InfoSeverity::Informational,
            description,
            cx,
        ));
    if why == Why::CatalogFailed {
        let controller = controller.clone();
        let instance = instance.clone();
        message = message.child(action_button(
            (gpui_kit::ElementId::from(id), "retry"),
            t!("CC-ui.retry"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            move |_, _, cx| {
                let model = controller.model.read(cx);
                let page = if matches!(kind, Kind::Connections(_)) {
                    DetailTab::Nodes
                } else {
                    DetailTab::Overview
                };
                if controller.pro_page_visible(crate::model::Section::Instances, cx)
                    && model.selected_instance.as_ref() == Some(&instance)
                    && model.detail_tab == page
                    && diagnostic_available(&model.store, &instance, kind)
                        == Err(Why::CatalogFailed)
                {
                    controller.send_command(UserCommand::LoadCores);
                }
            },
        ));
    }
    message.into_any_element()
}

fn status_line(
    id: &'static str,
    state: &'static str,
    severity: InfoSeverity,
    text: String,
    cx: &App,
) -> AnyElement {
    FluentInfoBar::new((gpui_kit::ElementId::from(id), state), severity, text)
        .status()
        .render(cx)
}

fn failure(error: &DiagnosticError) -> String {
    match error {
        DiagnosticError::SessionChanged => t!("POLISH.session_changed").into(),
        DiagnosticError::InvalidResponse => t!("CC-ui.invalid").to_owned(),
        DiagnosticError::Request(err)
            if err.code() == Some(etd_contract::ErrorCode::InstanceBusy) =>
        {
            t!("POLISH.busy").into()
        }
        DiagnosticError::Request(err) => crate::i18n::host::failure(err).summary,
    }
}

fn card(
    id: &'static str,
    title: &'static str,
    cx: &App,
) -> gpui_kit::base::ObservedElement<gpui_kit::Stateful<gpui_kit::Div>> {
    div()
        .id(id)
        .test_support()
        .aria_label(title)
        .flex()
        .flex_col()
        .min_w_0()
        .gap_2()
        .p_3()
        .rounded(px(8.))
        .border_1()
        .border_color(theme::card_stroke(cx))
        .bg(theme::card_fill(cx))
        .child(div().text_base().child(title))
}

pub(crate) fn overview(controller: &UiController, cx: &App) -> AnyElement {
    let m = controller.model.read(cx);
    let Some(id) = m.selected_instance.as_ref() else {
        return div().into_any_element();
    };
    let mut body = div()
        .id("cc-overview")
        .test_support()
        .aria_label(t!("CC-ui.title"))
        .flex()
        .flex_col()
        .gap_2();
    let kinds = [
        Kind::LocalNode,
        Kind::AclHits,
        Kind::ProxySessions,
        Kind::PortalDevices,
    ];
    if let Err(why) = diagnostic_available(&m.store, id, kinds[0])
        && kinds[1..]
            .iter()
            .all(|k| diagnostic_available(&m.store, id, *k) == Err(why))
    {
        return body
            .child(card("cc-status", t!("CC-ui.title"), cx).child(unavailable(
                why,
                id,
                kinds[0],
                "cc-status",
                controller,
                cx,
            )))
            .into_any_element();
    }
    for kind in kinds {
        // A viewer's read-only summary contains just counts and virtual device status.
        if kind.exposes_endpoints()
            && m.store
                .negotiated
                .as_ref()
                .is_some_and(|n| n.role == Role::Viewer)
        {
            continue;
        }
        body = body.child(section(controller, id, kind, cx));
    }
    body.into_any_element()
}

fn section(controller: &UiController, id: &InstanceId, kind: Kind, cx: &App) -> AnyElement {
    let store = &controller.model.read(cx).store;
    let (key, title) = match kind {
        Kind::LocalNode => ("cc-local", t!("CC-ui.local")),
        Kind::Connections(_) => ("cc-connections", t!("CC-ui.connections")),
        Kind::ProxySessions => ("cc-proxy", t!("CC-ui.sessions")),
        Kind::AclHits => ("cc-acl", t!("CC-ui.rules")),
        Kind::PortalDevices => ("cc-devices", t!("CC-ui.devices")),
    };
    let mut body = card(key, title, cx);
    if let Err(why) = diagnostic_available(store, id, kind) {
        return body
            .child(unavailable(why, id, kind, key, controller, cx))
            .into_any_element();
    }
    let epoch = store
        .instance(id)
        .and_then(|e| e.status.as_ref())
        .map(|s| s.epoch);
    let state = store
        .diagnostics
        .as_ref()
        .filter(|s| &s.instance == id && Some(s.epoch) == epoch)
        .and_then(|s| s.states.get(&kind));
    let retry = state.filter(|s| s.can_retry()).and_then(|_| {
        let intent = watch(
            controller.model.read(cx),
            id,
            controller.diagnostic_peer().as_ref(),
        )?;
        let guard = DiagnosticGuard::capture(store, &intent)?;
        let ctrl = controller.clone();
        Some(action_button(
            (gpui_kit::ElementId::from(key), "retry"),
            t!("CC-ui.retry"),
            BtnStyle::new(ButtonVariant::Default, Size::Small),
            move |_, _, cx| {
                let model = ctrl.model.read(cx);
                if ctrl.pro_page_visible(crate::model::Section::Instances, cx)
                    && model.selected_instance.as_ref() == Some(&guard.instance)
                    && watch(model, &guard.instance, ctrl.diagnostic_peer().as_ref())
                        .and_then(|intent| DiagnosticGuard::capture(&model.store, &intent))
                        .as_ref()
                        == Some(&guard)
                {
                    ctrl.try_send_command(UserCommand::RetryDiagnostics(
                        Box::new(guard.clone()),
                        kind,
                    ));
                }
            },
        ))
    });
    let sample = match state {
        Some(State::Ready(sample)) if Some(sample.epoch) == epoch => sample,
        Some(State::Stale { sample, error }) if Some(sample.epoch) == epoch => {
            body = body
                .child(status_line(
                    key,
                    "stale",
                    InfoSeverity::Warning,
                    t!("CC-ui.stale", reason = failure(error)),
                    cx,
                ))
                .children(retry);
            sample
        }
        Some(State::Failed(error)) => {
            return body
                .child(status_line(
                    key,
                    "failed",
                    InfoSeverity::Error,
                    failure(error),
                    cx,
                ))
                .children(retry)
                .into_any_element();
        }
        _ => {
            return body
                .child(loading_state(
                    SharedString::from(format!("{key}-loading")),
                    t!("CC-ui.loading"),
                    cx,
                ))
                .into_any_element();
        }
    };
    if sample.truncated {
        body = body.child(t!("CC-ui.truncated"));
    }
    let viewer = store
        .negotiated
        .as_ref()
        .is_none_or(|n| n.role == Role::Viewer);
    let scope = format!(
        "{}-{}-{}-{:?}-{:?}",
        id.as_str(),
        sample.epoch,
        store.connection_generation.unwrap_or_default(),
        kind,
        store.negotiated.as_ref().map(|n| n.role)
    );
    body.child(rows::contents(kind, sample, viewer, scope.into(), cx))
        .into_any_element()
}

pub(crate) fn connections(controller: &UiController, cx: &App) -> AnyElement {
    let m = controller.model.read(cx);
    let Some(id) = m.selected_instance.as_ref() else {
        return div().into_any_element();
    };
    let peer = controller.diagnostic_peer().filter(|s| s.current(m));
    let kind = peer
        .as_ref()
        .map_or(CONNECTIONS_PROBE, |s| Kind::Connections(s.peer));
    if diagnostic_available(&m.store, id, kind).is_err() {
        return section(controller, id, kind, cx);
    }
    let mut body = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(PeerPicker(controller.clone()));
    if peer.is_some() {
        body = body.child(section(controller, id, kind, cx));
    }
    body.into_any_element()
}

#[derive(IntoElement)]
struct PeerPicker(UiController);
impl RenderOnce for PeerPicker {
    fn render(self, w: &mut Window, cx: &mut App) -> impl IntoElement {
        let m = self.0.model.read(cx);
        let Some(id) = m.selected_instance.as_ref() else {
            return div().into_any_element();
        };
        if diagnostic_available(&m.store, id, CONNECTIONS_PROBE).is_err() {
            return div().into_any_element();
        }
        let mut choices = Vec::new();
        let mut rows = Vec::new();
        for node in peers(&m.store, id) {
            if let Some(choice) = PeerSelection::capture(m, id, node.peer_id) {
                choices.push(choice);
                rows.push(ListRow {
                    title: if node.hostname.is_empty() {
                        node.peer_id.to_string().into()
                    } else {
                        node.hostname.clone().into()
                    },
                    secondary: node.ipv4_cidr.clone().into(),
                });
            }
        }
        let selected = self
            .0
            .diagnostic_peer()
            .and_then(|s| choices.iter().position(|c| *c == s));
        let mut body = card("cc-peer-picker", t!("CC-ui.choose_peer"), cx);
        if rows.is_empty() {
            return body
                .child(empty_state(
                    "cc-peer-picker-empty",
                    "fluent/people-community.svg",
                    t!("CC-ui.no_peers"),
                    "",
                    None,
                    cx,
                ))
                .into_any_element();
        }
        let height = px(rows.len().min(3) as f32 * 50.);
        let list = w
            .use_keyed_state("cc-peer-list-state", cx, |_, _| {
                ListState::new(rows.len(), ListAlignment::Top, px(48.))
            })
            .read(cx)
            .clone();
        body = body.child(selectable_list(
            "cc-peer-list",
            rows.into(),
            selected,
            &list,
            height,
            Rc::new(move |i, _, cx| {
                if let Some(choice) = choices.get(i) {
                    self.0.select_diagnostic_peer(choice.clone(), cx);
                }
            }),
        ));
        body.into_any_element()
    }
}
