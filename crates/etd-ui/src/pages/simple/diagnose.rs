//! The narrow diagnosis page captures one read-model result and reveals it
//! locally. It does not send a command or initiate a poll.
use crate::{
    i18n::{Diagnostic, t},
    kit::{
        progress::{ProgressState, progress_bar},
        theme_transition::{Arrival, arrive},
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    shell::MainView,
};
use etd_app::simple::diagnose::{CheckStatus, DiagnosisCheck, DiagnosisReport, diagnose};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div, px,
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Route {
    #[default]
    Closed,
    Results,
    Cleanup,
}

#[derive(Default)]
pub(crate) struct DiagnosisState {
    pub route: Route,
    pub returning: bool,
    sequence: u64,
    run: Option<Run>,
}

struct Run {
    report: DiagnosisReport,
    detail: Option<Diagnostic>,
    started: Instant,
    reveal: bool,
}

pub(crate) fn run_now(view: &mut MainView, cx: &mut Context<MainView>) {
    let model = view.controller.model.read(cx);
    let now = cx.background_executor().now();
    let selected = model.simple_instance.as_ref();
    let elapsed = model
        .empty_members_since
        .as_ref()
        .filter(|(id, _)| Some(id) == selected)
        .map(|(_, since)| now.saturating_duration_since(*since));
    let report = diagnose(&model.store, selected, model.simple_host(), elapsed);
    let detail = report
        .node_failure
        .as_ref()
        .map(crate::i18n::host::failure)
        .or_else(|| {
            report
                .blocker_banner
                .as_ref()
                .map(|state| super::lobby::banner::diagnostic(state, &model.store, selected).1)
        });
    view.diagnosis.sequence = view.diagnosis.sequence.wrapping_add(1);
    view.diagnosis.run = Some(Run {
        report,
        detail,
        started: now,
        reveal: true,
    });
    view.diagnosis.route = Route::Results;
    view.diagnosis.returning = false;
    cx.notify();
}

pub(crate) fn back(view: &mut MainView, from_cleanup: bool, cx: &mut Context<MainView>) {
    view.diagnosis.route = if from_cleanup {
        Route::Results
    } else {
        Route::Closed
    };
    view.diagnosis.returning = true;
    cx.notify();
}

fn cleanup_button(cx: &mut Context<MainView>) -> AnyElement {
    action_button(
        "diagnose-cleanup",
        t!("UI2-diag.view_cleanup"),
        BtnStyle::new(ButtonVariant::Default, Size::Small).full_width(),
        cx.listener(|view, _, _, cx| {
            if let Some(run) = &mut view.diagnosis.run {
                run.reveal = false;
            }
            view.diagnosis.route = Route::Cleanup;
            view.diagnosis.returning = false;
            cx.notify();
        }),
    )
}

#[inline(never)]
pub(crate) fn render(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let Some(run) = &view.diagnosis.run else {
        return div().into_any_element();
    };
    // Entrance uses the measured 667 ms duration and 35 ms stagger in the
    // shared kit. Results are already known; the bar only accompanies reveal.
    let animating = !cx.reduce_motion()
        && view.diagnosis.route == Route::Results
        && run.reveal
        && cx
            .background_executor()
            .now()
            .saturating_duration_since(run.started)
            < Duration::from_millis(667 + 35 * run.report.checks.len() as u64);
    let heading = if animating {
        t!("UI2-diag.checking")
    } else if run.report.blocked() {
        t!("UI2-diag.stopped")
    } else if run.report.has_unconfirmed() {
        t!("UI2-diag.complete_unconfirmed")
    } else {
        t!("UI2-diag.complete")
    };
    let mut body = div()
        .id("diagnose-page")
        .test_support()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .id("diagnose-summary")
                .test_support()
                .aria_label(heading)
                .font_semibold()
                .child(heading),
        )
        .children(animating.then(|| {
            progress_bar(
                "diagnose-progress",
                heading,
                None,
                ProgressState::Running,
                cx,
            )
        }));
    for (index, check) in run.report.checks.iter().enumerate() {
        let mut row = render_check(check, cx);
        if check.status() == CheckStatus::Blocked {
            if let Some(detail) = &run.detail {
                row = row.child(
                    FluentInfoBar::new(
                        "diagnose-blocker-detail",
                        InfoSeverity::Warning,
                        detail.summary.clone(),
                    )
                    .details(detail.details.clone())
                    .render(cx),
                );
            }
            if let Some(count) = run.report.blocker_cleanup {
                row = row
                    .child(div().text_sm().child(cleanup_message(count)))
                    .child(cleanup_button(cx));
            }
        } else if matches!(check, DiagnosisCheck::Cleanup(count) if *count > 0) {
            row = row.child(cleanup_button(cx));
        }
        let element = row.into_any_element();
        body = body.child(if animating {
            arrive(
                format!("diagnose-{}-{index}", view.diagnosis.sequence),
                Arrival::Entrance {
                    order: index,
                    stagger: true,
                },
                element,
            )
        } else {
            element
        });
    }
    body.child(action_button(
        "diagnose-again",
        t!("UI2-diag.check_again"),
        BtnStyle::new(ButtonVariant::Default, Size::Medium).full_width(),
        cx.listener(|view, _, _, cx| run_now(view, cx)),
    ))
    .into_any_element()
}

fn render_check(
    check: &DiagnosisCheck,
    cx: &gpui_kit::App,
) -> impl ParentElement + IntoElement + use<> {
    use CheckStatus::*;
    let (id, title, text) = wording(check);
    let (mark, status, color) = match check.status() {
        Confirmed => (
            "✓",
            t!("UI2-diag.confirmed"),
            crate::theme::winui_brush(cx, 0x0F7B0FFF, 0x6CCB5FFF),
        ),
        Unconfirmed => (
            "!",
            t!("UI2-diag.unconfirmed"),
            crate::theme::winui_brush(cx, 0x9D5D00FF, 0xFCE100FF),
        ),
        Blocked => (
            "×",
            t!("UI2-diag.blocked"),
            crate::theme::winui_brush(cx, 0xC42B1CFF, 0xFF99A4FF),
        ),
        Hint => ("i", t!("UI2-diag.hint"), cx.theme().muted_foreground),
        Skipped => ("–", t!("UI2-diag.skipped"), cx.theme().muted_foreground),
    };
    div()
        .id(id)
        .test_support()
        .aria_label(format!("{title}: {status}. {text}"))
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::card_stroke(cx))
        .bg(crate::theme::card_fill(cx))
        .child(
            div()
                .flex()
                .gap_2()
                .items_start()
                .child(
                    div()
                        .w(px(18.))
                        .flex_shrink_0()
                        .font_semibold()
                        .text_color(color)
                        .child(mark),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(div().font_semibold().child(title))
                        .child(div().text_xs().text_color(color).child(status))
                        .child(div().text_sm().child(text)),
                ),
        )
}

fn cleanup_message(count: usize) -> String {
    if count == 1 {
        t!("UI2-diag.cleanup_one").to_owned()
    } else {
        t!("UI2-diag.cleanup_pending", count = count)
    }
}

fn wording(check: &DiagnosisCheck) -> (&'static str, &'static str, String) {
    use DiagnosisCheck::*;
    let (id, title, text) = match check {
        HostAvailable => ("diagnose-host", t!("UI2-diag.host"), t!("UI2-diag.host_ok")),
        HostUnavailable => (
            "diagnose-host",
            t!("UI2-diag.host"),
            t!("UI2-diag.host_unavailable"),
        ),
        PermissionGranted => (
            "diagnose-role",
            t!("UI2-diag.permission"),
            t!("UI2-diag.permission_ok"),
        ),
        PermissionDenied => (
            "diagnose-role",
            t!("UI2-diag.permission"),
            t!("UI2-diag.permission_denied"),
        ),
        HostNotServing => (
            "diagnose-role",
            t!("UI2-diag.permission"),
            t!("UI2-diag.host_not_serving"),
        ),
        RoomRunning => (
            "diagnose-room",
            t!("UI2-diag.room"),
            t!("UI2-diag.room_running"),
        ),
        RoomNotRunning => (
            "diagnose-room",
            t!("UI2-diag.room"),
            t!("UI2-diag.room_not_running"),
        ),
        NodesUnavailable => (
            "diagnose-servers",
            t!("UI2-diag.servers"),
            t!("UI2-diag.nodes_unavailable"),
        ),
        RemoteConnectionObserved => (
            "diagnose-servers",
            t!("UI2-diag.servers"),
            t!("UI2-diag.remote_observed"),
        ),
        ServerReachabilityUnknown => (
            "diagnose-servers",
            t!("UI2-diag.servers"),
            t!("UI2-diag.server_unknown"),
        ),
        NoConfiguredServers => (
            "diagnose-servers",
            t!("UI2-diag.servers"),
            t!("UI2-diag.no_servers"),
        ),
        NoMembers { invite_hint: false } => (
            "diagnose-members",
            t!("UI2-diag.members"),
            t!("UI2-diag.no_members"),
        ),
        NoMembers { invite_hint: true } => (
            "diagnose-members",
            t!("UI2-diag.members"),
            t!("UI2-diag.invite_hint"),
        ),
        FirewallHint => (
            "diagnose-firewall",
            t!("UI2-diag.firewall"),
            t!("UI2-diag.firewall_hint"),
        ),
        Cleanup(0) => (
            "diagnose-cleanup-row",
            t!("UI2-diag.cleanup"),
            t!("UI2-diag.cleanup_none"),
        ),
        MembersVisible(1) => (
            "diagnose-members",
            t!("UI2-diag.members"),
            t!("UI2-diag.member_visible"),
        ),
        MembersVisible(count) => {
            return (
                "diagnose-members",
                t!("UI2-diag.members"),
                t!("UI2-diag.members_visible", count = count),
            );
        }
        Cleanup(count) => {
            return (
                "diagnose-cleanup-row",
                t!("UI2-diag.cleanup"),
                cleanup_message(*count),
            );
        }
    };
    (id, title, text.to_owned())
}
