//! The selected network's redacted event stream. The shell owns the watch.
use crate::{
    MainView, UiModel,
    i18n::t,
    kit::feedback::{Status, status_badge},
    kit::list::{virtual_list_handle, virtual_list_item, virtual_list_view},
    kit::progress::{empty_state, loading_state},
    kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    model::{DetailTab, Section},
};
use etd_app::{
    HostLink, UserCommand,
    pro::timeline::{
        TIMELINE_LIMIT, TimelineEntry, TimelineFailure, TimelineUnavailable, timeline_available,
    },
};
use etd_contract::{
    HostPhase, InstanceId, Role, VERSION_MAJOR, capability,
    v1::{GapReason, TimelineKind, kernel_timeline_item::Payload},
};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    Styled as _, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::rc::Rc;

/// Only proved networks get the tab. Retain an already-open watch across
/// a transient refresh/stop so the actor can resume its validated cursor;
/// no retained history is rendered until the exact proof returns.
pub(crate) fn tab_available(model: &UiModel, id: &InstanceId) -> bool {
    let store = &model.store;
    match timeline_available(store, id) {
        Ok(()) => true,
        Err(
            TimelineUnavailable::HostNotReady
            | TimelineUnavailable::NotRunning
            | TimelineUnavailable::CatalogPending
            | TimelineUnavailable::CatalogFailed,
        ) if model.detail_tab == DetailTab::Timeline
            && model.selected_instance.as_ref() == Some(id)
            && store.instance(id).is_some()
            && matches!(
                store.link,
                HostLink::Connected | HostLink::Reconnecting { .. }
            )
            && store.phase == HostPhase::Serving
            && store.unverified_host.is_none()
            && !store.session_host_exited
            && store.negotiated.as_ref().is_some_and(|n| {
                n.major == VERSION_MAJOR
                    && n.minor >= 2
                    && n.host_phase == HostPhase::Serving
                    && n.has_capability(capability::ADMIN_CORES)
                    && matches!(n.role, Role::Viewer | Role::Control | Role::Admin)
                    && n.has_capability(capability::EVENTS_KERNEL)
            }) =>
        {
            true
        }
        _ => false,
    }
}

pub(crate) fn unavailable(reason: TimelineUnavailable) -> &'static str {
    use TimelineUnavailable as R;
    match reason {
        R::HostNotReady => t!("CE-ui.host_refreshing"),
        R::OlderHost => t!("CE-ui.older_service"),
        R::Role => t!("CE-ui.timeline_permission"),
        R::HostUnsupported => t!("CE-ui.service_unsupported"),
        R::NotRunning => t!("CE-ui.timeline_not_running"),
        R::CatalogPending => t!("CE-ui.catalog_pending"),
        R::CatalogFailed => t!("CE-ui.catalog_failed"),
        R::CatalogUnavailable => t!("CE-ui.catalog_unavailable"),
        R::CoreUnsupported => t!("CE-ui.kernel_unsupported"),
    }
}

/// A failed initial inventory must be actionable before the timeline tab
/// is eligible to appear. Retry checks the same selected network and gate.
#[inline(never)]
pub(crate) fn catalog_retry(view: &MainView, cx: &mut Context<MainView>) -> Option<AnyElement> {
    let model = view.controller.model.read(cx);
    let id = model.selected_instance.as_ref()?;
    if model.detail_tab == DetailTab::Timeline
        || timeline_available(&model.store, id) != Err(TimelineUnavailable::CatalogFailed)
        || !view.controller.pro_page_visible(Section::Instances, cx)
    {
        return None;
    }
    let target = id.clone();
    let retry = action_button(
        "timeline-catalog-retry",
        t!("CE-ui.retry"),
        BtnStyle::new(ButtonVariant::Secondary, Size::Small),
        cx.listener(move |view, _, _, cx| {
            let model = view.controller.model.read(cx);
            if view.controller.pro_page_visible(Section::Instances, cx)
                && model.selected_instance.as_ref() == Some(&target)
                && timeline_available(&model.store, &target)
                    == Err(TimelineUnavailable::CatalogFailed)
            {
                view.controller.send_command(UserCommand::LoadCores);
            }
        }),
    );
    Some(
        FluentInfoBar::new(
            "timeline-catalog-failed",
            InfoSeverity::Warning,
            t!("CE-ui.catalog_failed"),
        )
        .actions(vec![retry])
        .status()
        .render(cx),
    )
}

fn gap_label(gap: GapReason) -> &'static str {
    match gap {
        GapReason::UpstreamRollover => t!("CE-ui.gap_rollover"),
        GapReason::Retention => t!("CE-ui.gap_retention"),
        GapReason::NewEpoch => t!("CE-ui.gap_run"),
        GapReason::HostRestart => t!("CE-ui.gap_service"),
        GapReason::Unspecified => t!("CE-ui.timeline_invalid"),
    }
}

fn event_label(kind: TimelineKind) -> &'static str {
    match kind {
        TimelineKind::PeerUp => t!("CE-ui.peer_up"),
        TimelineKind::PeerDown => t!("CE-ui.peer_down"),
        TimelineKind::ConnectionUp => t!("CE-ui.connection_up"),
        TimelineKind::ConnectionDown => t!("CE-ui.connection_down"),
        TimelineKind::InterfaceReady => t!("CE-ui.interface_ready"),
        TimelineKind::AddressChanged => t!("CE-ui.address_changed"),
        TimelineKind::ListenerFailed => t!("CE-ui.listener_failed"),
        TimelineKind::ConfigChanged => t!("CE-ui.config_changed"),
        TimelineKind::CredentialChanged => t!("CE-ui.credential_changed"),
        TimelineKind::Unspecified => t!("CE-ui.timeline_invalid"),
    }
}

fn failure(error: &TimelineFailure) -> String {
    match error {
        TimelineFailure::InvalidItem => t!("CE-ui.timeline_invalid").into(),
        TimelineFailure::Ended => t!("CE-ui.timeline_ended").into(),
        TimelineFailure::Request(error) => crate::i18n::host::failure(error).summary,
    }
}

/// One line per event: time, event, peer and any warning badge.
const ROW_HEIGHT: f32 = 40.;

#[inline(never)]
fn row(index: usize, entry: &TimelineEntry, cx: &App) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    let (event, warning) = match entry {
        TimelineEntry::CursorReset => (None, Some(t!("CE-ui.cursor_reset"))),
        TimelineEntry::Item(item) => match &item.payload {
            Some(Payload::Event(event)) => (Some(event), None),
            Some(Payload::Gap(gap)) => (None, Some(gap_label(gap.reason()))),
            None => (None, Some(t!("CE-ui.timeline_invalid"))),
        },
    };
    let time = event
        .map(|event| super::overview::timestamp(event.at_unix_ms).unwrap_or_else(|| "—".into()));
    let label = event
        .map(|event| {
            let mut parts = vec![
                time.clone().unwrap_or_default(),
                event_label(event.kind()).to_owned(),
            ];
            parts.extend(
                event
                    .peer_id
                    .map(|id| t!("CE-ui.event_peer", peer = id).to_string()),
            );
            parts.join(" · ")
        })
        .or_else(|| warning.map(str::to_owned))
        .unwrap_or_default();
    let mut line = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .min_w_0()
        .text_sm();
    if let Some(event) = event {
        line = line
            .child(div().flex_shrink_0().text_color(muted).children(time))
            .child(div().flex_shrink_0().child(event_label(event.kind())))
            .children(event.peer_id.map(|id| {
                div()
                    .min_w_0()
                    .truncate()
                    .child(t!("CE-ui.event_peer", peer = id))
            }));
    }
    virtual_list_item(format!("timeline-row-{index}"), label, ROW_HEIGHT, cx)
        .child(line.children(
            warning.map(|text| {
                status_badge(format!("timeline-gap-{index}"), Status::Caution, text, cx)
            }),
        ))
        .into_any_element()
}

#[inline(never)]
pub(crate) fn render(
    view: &MainView,
    window: &mut Window,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let scroll = view
        .controller
        .model
        .read(cx)
        .selected_instance
        .as_ref()
        .map(|id| format!("timeline-events-{}", id.0))
        .map(|key| virtual_list_handle(key, window, cx));
    let model = view.controller.model.read(cx);
    if model.detail_tab != DetailTab::Timeline
        || !view.controller.pro_page_visible(Section::Instances, cx)
    {
        return div().into_any_element();
    }
    let Some(id) = model.selected_instance.as_ref() else {
        return div().into_any_element();
    };
    let availability = timeline_available(&model.store, id)
        .and(model.store.timeline_unavailable.map_or(Ok(()), Err));
    let target = id.clone();
    let retry = action_button(
        "timeline-retry",
        t!("CE-ui.retry"),
        BtnStyle::new(ButtonVariant::Secondary, Size::Small).disabled(!matches!(
            availability,
            Ok(()) | Err(TimelineUnavailable::CatalogFailed)
        )),
        cx.listener(move |view, _, _, cx| {
            let model = view.controller.model.read(cx);
            if model.detail_tab == DetailTab::Timeline
                && model.selected_instance.as_ref() == Some(&target)
                && view.controller.pro_page_visible(Section::Instances, cx)
            {
                match timeline_available(&model.store, &target)
                    .and(model.store.timeline_unavailable.map_or(Ok(()), Err))
                {
                    Ok(()) => view
                        .controller
                        .send_command(UserCommand::RetryKernelTimeline),
                    Err(TimelineUnavailable::CatalogFailed) => {
                        view.controller.send_command(UserCommand::LoadCores)
                    }
                    _ => {}
                }
            }
        }),
    );
    let mut page = div()
        .id("page-timeline")
        .test_support()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(div().text_lg().font_semibold().child(t!("CE-ui.timeline")))
                .child(retry),
        );
    if let Err(reason) = availability {
        return page
            .child(
                FluentInfoBar::new(
                    "timeline-unavailable",
                    InfoSeverity::Informational,
                    unavailable(reason),
                )
                .status()
                .render(cx),
            )
            .into_any_element();
    }
    let Some(timeline) = model
        .store
        .kernel_timeline
        .as_ref()
        .filter(|timeline| &timeline.instance == id)
    else {
        return page
            .child(loading_state(
                "timeline-loading",
                t!("CE-ui.timeline_loading"),
                cx,
            ))
            .into_any_element();
    };
    page = page.child(div().flex().child(if timeline.connected {
        status_badge(
            "timeline-stream-state",
            Status::Success,
            t!("CE-ui.timeline_live"),
            cx,
        )
    } else {
        status_badge(
            "timeline-stream-state",
            Status::Neutral,
            t!("CE-ui.timeline_paused"),
            cx,
        )
    }));
    if timeline.truncated {
        page = page.child(
            FluentInfoBar::new(
                "timeline-truncated",
                InfoSeverity::Warning,
                t!("CE-ui.timeline_truncated"),
            )
            .status()
            .render(cx),
        );
    }
    if let Some(error) = &timeline.error {
        page = page.child(
            FluentInfoBar::new("timeline-error", InfoSeverity::Warning, failure(error))
                .status()
                .render(cx),
        );
    }
    if timeline.entries.is_empty() {
        page = page.child(empty_state(
            "timeline-empty",
            "fluent/document-text.svg",
            t!("CE-ui.timeline_empty"),
            "",
            None,
            cx,
        ));
    }
    let Some(scroll) = scroll else {
        return page.into_any_element();
    };
    let entries: Rc<[TimelineEntry]> = timeline
        .entries
        .iter()
        .rev()
        .take(TIMELINE_LIMIT)
        .cloned()
        .collect();
    page.child(virtual_list_view(
        "timeline-events",
        t!("CE-ui.timeline"),
        entries.len(),
        ROW_HEIGHT,
        480.,
        &scroll,
        move |index, cx| row(index, &entries[index], cx),
        cx,
    ))
    .into_any_element()
}
