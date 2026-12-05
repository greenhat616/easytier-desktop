//! Host logs and the notices and exits received during the current session.
use super::logs::LogPage;
use crate::{
    MainView,
    i18n::{host, t},
    kit::feedback::fluent_tooltip,
    kit::progress::empty_state,
    theme,
};
use etd_app::{StateStore, pro::telemetry::LogTarget};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _, Role,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, div, px, uniform_list,
};
use std::{cmp::Reverse, collections::HashMap};

pub(crate) fn render(view: &MainView, _: &mut Context<MainView>) -> AnyElement {
    LogPage::new(view.controller.model.clone(), LogTarget::Host).into_any_element()
}

#[derive(Clone, Copy)]
enum EventIndex {
    Notice(usize),
    Exit(usize),
}

fn matching_events<'a>(
    store: &'a StateStore,
    target: &'a LogTarget,
) -> impl Iterator<Item = (i64, EventIndex)> + 'a {
    // The host page covers the whole session, including networks since removed.
    let matches = move |id: &str| match target {
        LogTarget::Host => true,
        LogTarget::Instance(selected) => selected.0 == id,
    };
    let notices = store
        .session_notices
        .iter()
        .enumerate()
        .filter(move |(_, n)| matches(&n.notice.instance_id))
        .map(|(i, n)| (n.at_unix_ms, EventIndex::Notice(i)));
    let exits = store
        .session_exits
        .entries()
        .iter()
        .enumerate()
        .filter(move |(_, e)| matches(&e.exited.instance_id))
        .map(|(i, e)| (e.at_unix_ms, EventIndex::Exit(i)));
    notices.chain(exits)
}

pub(super) fn event_count(store: &StateStore, target: &LogTarget) -> usize {
    match target {
        LogTarget::Host => store.session_notices.len() + store.session_exits.entries().len(),
        LogTarget::Instance(_) => matching_events(store, target).count(),
    }
}

pub(super) fn events(store: &StateStore, target: &LogTarget, cx: &App) -> AnyElement {
    let mut rows: Vec<_> = matching_events(store, target).collect();
    let heading = t!("UI3-logs.session_events");
    let page = div().flex().flex_col().gap_2().child(
        div()
            .id("events-heading")
            .role(Role::Heading)
            .child(heading),
    );
    if rows.is_empty() {
        return page
            .child(empty_state(
                "events-empty",
                "fluent/document-text.svg",
                t!("UI3-logs.no_events"),
                "",
                None,
                cx,
            ))
            .into_any_element();
    }
    rows.sort_by_key(|(at, _)| Reverse(*at));
    // Resolve holder names against the same snapshot as these event indices.
    let deferred: HashMap<_, _> = rows
        .iter()
        .filter_map(|(_, event)| {
            let EventIndex::Notice(i) = *event else {
                return None;
            };
            let n = &store.session_notices[i].notice;
            (n.code == "start.deferred")
                .then(|| host::start_wait(&n.message, store))
                .flatten()
                .map(|text| (i, text))
        })
        .collect();
    let notices = store.session_notices.clone();
    let exits = store.session_exits.clone();
    let profiles = store.profiles.iter().map(|p| (&p.instance_id, &p.spec));
    let instances = store
        .instances
        .values()
        .filter_map(|entry| Some((&entry.id, entry.desired.as_ref()?.spec.as_ref()?)));
    // Prefer the host's current name when both it and a saved profile have one.
    let names: HashMap<_, _> = profiles
        .chain(instances)
        .filter_map(|(id, spec)| {
            [&spec.display_name, &spec.network_name]
                .into_iter()
                .find(|name| !name.is_empty())
                .map(|name| (id.0.clone(), name.clone()))
        })
        .collect();
    let muted = theme::text_secondary(cx);
    let list = uniform_list("session-events", rows.len(), move |range, _, cx| {
        range
            .map(|index| {
                let (at, event) = rows[index];
                let (id, summary, details) = match event {
                    EventIndex::Notice(i) => {
                        let notice = &notices[i].notice;
                        let diag = deferred.get(&i).map_or_else(
                            || host::notice(notice),
                            |summary| crate::i18n::Diagnostic::new(summary.clone(), ""),
                        );
                        (
                            notice.instance_id.as_str(),
                            diag.summary,
                            diag.details.unwrap_or_default(),
                        )
                    }
                    EventIndex::Exit(i) => {
                        let exit = &exits.entries()[i].exited;
                        let summary = t!("UI3-logs.exited", epoch = exit.epoch);
                        let detail = exit
                            .exit
                            .as_ref()
                            .and_then(|info| {
                                info.signal
                                    .map(|signal| t!("UI3-logs.signal", signal = signal))
                                    .or_else(|| {
                                        info.code.map(|code| t!("UI3-logs.exit_code", code = code))
                                    })
                            })
                            .unwrap_or_default();
                        (exit.instance_id.as_str(), summary, detail)
                    }
                };
                let source = if id.is_empty() {
                    t!("kit.log_host")
                } else {
                    names.get(id).map_or(id, String::as_str)
                };
                let timestamp = jiff::Timestamp::from_millisecond(at)
                    .map(|stamp| stamp.strftime("%F %T UTC").to_string())
                    .unwrap_or_else(|_| t!("UI3-logs.unknown_time").to_string());
                let metadata = format!("{timestamp}  ·  {source}");
                let body = if details.is_empty() {
                    summary
                } else {
                    format!("{summary} — {details}")
                };
                let label = format!("{metadata}\n{body}");
                div()
                    .id(("session-event", index))
                    .test_support()
                    .role(Role::ListItem)
                    .aria_label(label.clone())
                    .tooltip(fluent_tooltip(label))
                    .h(px(54.))
                    .px_3()
                    .flex()
                    .flex_col()
                    .justify_center()
                    .overflow_hidden()
                    .border_b_1()
                    .border_color(theme::card_stroke(cx))
                    .child(div().text_xs().text_color(muted).truncate().child(metadata))
                    .child(div().text_sm().truncate().child(body))
            })
            .collect()
    })
    .w_full()
    .h(px(360.));
    page.child(list).into_any_element()
}
