//! Reclaim report view with per-item candidate confirmation (`Delete` / `Keep`),
//! conflict release (`Keep` only), quarantined instance retries, and reclaim notes.
//!
//! Each section and row uses `#[inline(never)]` helpers returning [`AnyElement`]
//! to keep Windows debug stack frames small.

pub(crate) use render_reclaim_view as render;

use crate::i18n::t;

use std::collections::BTreeMap;

use etd_app::{StateStore, UserCommand, pro::vm::read_only_reason};
use etd_contract::{
    InstanceId, Role, capability,
    v1::{
        Candidate, CandidateAction, CandidateOrigin, Conflict, InstanceReclaim, Notice,
        ReclaimStatus,
    },
};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    component::{ActiveTheme as _, Size, StyledExt as _, button::ButtonVariant},
    div,
};

use crate::kit::ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button};
use crate::shell::MainView;

fn on_reclaim_page(model: &crate::model::UiModel) -> bool {
    model.mode == Some(etd_app::ui_prefs::UiMode::Pro)
        && model.active_section == crate::model::Section::Reclaim
}

fn can_retry(model: &crate::model::UiModel) -> bool {
    on_reclaim_page(model)
        && !model.store.session_host_exited
        && read_only_reason(&model.store).is_none()
        && model.store.has_capability(capability::RECLAIM)
}

fn current_decision(store: &StateStore, id: &str, action: CandidateAction) -> bool {
    !id.is_empty()
        && (store
            .reclaim
            .candidates
            .iter()
            .any(|c| c.candidate_id == id)
            || (action == CandidateAction::Keep
                && store.reclaim.conflicts.iter().any(|c| c.conflict_id == id)))
}

#[inline(never)]
pub fn render_reclaim_view(view: &MainView, cx: &mut Context<MainView>) -> AnyElement {
    let (report, writable, can_resolve, is_admin, decisions) = {
        let model = view.controller.model.read(cx);
        let can_resolve = model.can_resolve_candidates();
        let is_admin = model
            .store
            .negotiated
            .as_ref()
            .is_some_and(|n| n.role == Role::Admin);
        (
            model.store.reclaim.clone(),
            can_retry(model),
            can_resolve,
            is_admin,
            model.candidate_decisions.clone(),
        )
    };

    let refresh_btn = action_button(
        "btn-reclaim-refresh",
        t!("UI3-reclaim.reclaim.refresh_snapshot"),
        BtnStyle::new(ButtonVariant::Default, Size::Small).outline(),
        cx.listener(|this, _, _, _| {
            this.controller.send_command(UserCommand::Refresh);
        }),
    );

    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_lg()
                .font_semibold()
                .child(t!("UI3-reclaim.reclaim.title")),
        )
        .child(refresh_btn);

    let mut sections: Vec<AnyElement> = Vec::new();
    let all_clean = report.instances.is_empty()
        && report.candidates.is_empty()
        && report.conflicts.is_empty()
        && report.notes.is_empty();

    if all_clean {
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;
        sections.push(
            div()
                .id("reclaim-clean")
                .test_support()
                .aria_label(t!("UI3-reclaim.reclaim.all_system_resources_are_clean"))
                .p_4()
                .rounded_md()
                .border_1()
                .border_color(border)
                .text_sm()
                .text_color(muted)
                .child(t!("UI3-reclaim.reclaim.clean_detail"))
                .into_any_element(),
        );
    } else {
        if !report.instances.is_empty() {
            sections.push(render_reclaim_instances(&report.instances, writable, cx));
        }
        if !report.candidates.is_empty() {
            sections.push(render_reclaim_candidates(
                &report.candidates,
                &decisions,
                can_resolve,
                is_admin,
                cx,
            ));
        }
        if !report.conflicts.is_empty() {
            sections.push(render_reclaim_conflicts(
                &report.conflicts,
                &decisions,
                can_resolve,
                cx,
            ));
        }
        if !report.candidates.is_empty() || !report.conflicts.is_empty() {
            sections.push(render_submit_bar(decisions.len(), can_resolve, cx));
        }
        if !report.notes.is_empty() {
            sections.push(render_notes_section(&report.notes, cx));
        }
    }

    div()
        .id("reclaim-report-view")
        .test_support()
        .aria_label(t!("shell.reclaim_report"))
        .flex()
        .flex_col()
        .gap_4()
        .p_5()
        .size_full()
        .overflow_y_scroll()
        .child(header)
        .children(sections)
        .into_any_element()
}

#[inline(never)]
fn render_reclaim_instances(
    instances: &[InstanceReclaim],
    writable: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let cards: Vec<AnyElement> = instances
        .iter()
        .map(|item| render_reclaim_instance_card(item, writable, cx))
        .collect();
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .child(t!("UI3-reclaim.reclaim.instance_reclaim_records")),
        )
        .children(cards)
        .into_any_element()
}

#[inline(never)]
fn render_reclaim_instance_card(
    item: &InstanceReclaim,
    writable: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let border = crate::theme::card_stroke(cx);
    let card = crate::theme::card_fill(cx);

    let status_label = match item.status() {
        ReclaimStatus::Clean => t!("UI3-reclaim.reclaim.clean"),
        ReclaimStatus::InProgress => t!("UI3-reclaim.reclaim.in_progress"),
        ReclaimStatus::Quarantined => t!("UI3-reclaim.reclaim.quarantined"),
        ReclaimStatus::AwaitingConfirmation => t!("UI3-reclaim.reclaim.awaiting_confirmation"),
        _ => t!("UI3-detail.network.unspecified"),
    };
    let inst_id = InstanceId(item.instance_id.clone());
    let epoch = item.epoch;
    let retry_btn = action_button(
        SharedString::from(format!("btn-reclaim-retry-{}", item.instance_id)),
        t!("UI3-reclaim.reclaim.retry_reclaim"),
        BtnStyle::new(ButtonVariant::Warning, Size::XSmall)
            .disabled(!writable || item.status() != ReclaimStatus::Quarantined),
        cx.listener(move |this, _, _, cx| {
            let model = this.controller.model.read(cx);
            if can_retry(model)
                && model.store.reclaim.instances.iter().any(|i| {
                    i.instance_id == inst_id.0
                        && i.epoch == epoch
                        && i.status() == ReclaimStatus::Quarantined
                })
            {
                this.controller
                    .send_command(UserCommand::RetryReclaim(inst_id.clone()));
            }
        }),
    );

    let mut card = div()
        .id(SharedString::from(format!(
            "reclaim-instance-{}",
            item.instance_id
        )))
        .test_support()
        .aria_label(SharedString::from(t!(
            "UI3-reclaim.reclaim.instance_epoch",
            instance = item.instance_id,
            epoch = item.epoch,
            status_label = status_label
        )))
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(border)
        .bg(card)
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_medium().child(t!(
                    "UI3-reclaim.reclaim.instance_heading",
                    instance = item.instance_id,
                    epoch = item.epoch,
                    status_label = status_label
                )))
                .child(retry_btn),
        );

    if !item.reason.is_empty() {
        card = card.child(
            FluentInfoBar::new(
                "reclaim-instance-reason",
                InfoSeverity::Informational,
                t!("UI3-reclaim.reclaim.instance_note"),
            )
            .details(Some(item.reason.clone()))
            .status()
            .render(cx),
        );
    }
    for (index, residue) in item.residues.iter().enumerate() {
        let summary = t!(
            "UI3-reclaim.reclaim.residue",
            kind = residue.kind,
            identity = residue.identity,
            failures = residue.failures
        );
        card = card.child(
            FluentInfoBar::new(("reclaim-residue", index), InfoSeverity::Warning, summary)
                .details(Some(residue.last_error.clone()))
                .status()
                .render(cx),
        );
    }
    card.into_any_element()
}

#[inline(never)]
fn render_reclaim_candidates(
    candidates: &[Candidate],
    decisions: &BTreeMap<String, CandidateAction>,
    can_resolve: bool,
    is_admin: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    let warning = cx.theme().warning;

    let rows: Vec<AnyElement> = candidates
        .iter()
        .map(|candidate| {
            let chosen = decisions.get(&candidate.candidate_id).copied();
            render_candidate_row(candidate, chosen, can_resolve, cx)
        })
        .collect();

    let mut section = div()
        .id("reclaim-candidates-section")
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .child(t!("UI3-reclaim.reclaim.candidate_heading")),
        )
        .child(
            div()
                .text_xs()
                .text_color(muted)
                .child(t!("UI3-reclaim.reclaim.candidate_help")),
        );

    if !is_admin {
        section = section.child(
            div()
                .text_xs()
                .text_color(warning)
                .child(t!("UI3-reclaim.reclaim.admin_required")),
        );
    }

    section.children(rows).into_any_element()
}

#[inline(never)]
fn render_candidate_row(
    candidate: &Candidate,
    chosen: Option<CandidateAction>,
    can_resolve: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let border = crate::theme::card_stroke(cx);
    let card = crate::theme::card_fill(cx);

    let cid = candidate.candidate_id.clone();
    let delete_target = candidate.clone();
    let keep_target = candidate.clone();
    let origin = match candidate.origin() {
        CandidateOrigin::NoCredential => t!("UI3-reclaim.reclaim.no_creation_credential"),
        CandidateOrigin::LedgerLost => t!("UI3-reclaim.reclaim.ledger_lost_repair_index"),
        CandidateOrigin::PrefixMatch => t!("UI3-reclaim.reclaim.prefix_match_only"),
        _ => t!("UI3-reclaim.reclaim.unknown_origin"),
    };
    let summary = t!(
        "UI3-reclaim.reclaim.candidate_summary",
        kind = candidate.kind,
        identity = candidate.identity,
        origin = origin
    );

    let del_btn = action_button(
        SharedString::from(format!("candidate-delete-{cid}")),
        t!("UI3-reclaim.reclaim.delete_ours"),
        BtnStyle::new(
            if chosen == Some(CandidateAction::Delete) {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Secondary
            },
            Size::XSmall,
        )
        .disabled(!can_resolve || cid.is_empty()),
        cx.listener(move |this, _, _, cx| {
            this.controller.model.update(cx, |m, cx| {
                if on_reclaim_page(m)
                    && m.can_resolve_candidates()
                    && !delete_target.candidate_id.is_empty()
                    && m.store.reclaim.candidates.contains(&delete_target)
                {
                    m.set_candidate_decision(
                        delete_target.candidate_id.clone(),
                        CandidateAction::Delete,
                    );
                    cx.notify();
                }
            });
        }),
    );

    let keep_btn = action_button(
        SharedString::from(format!("candidate-keep-{cid}")),
        t!("UI3-reclaim.reclaim.keep_not_ours"),
        BtnStyle::new(
            if chosen == Some(CandidateAction::Keep) {
                ButtonVariant::Primary
            } else {
                ButtonVariant::Secondary
            },
            Size::XSmall,
        )
        .disabled(!can_resolve || cid.is_empty()),
        cx.listener(move |this, _, _, cx| {
            this.controller.model.update(cx, |m, cx| {
                if on_reclaim_page(m)
                    && m.can_resolve_candidates()
                    && !keep_target.candidate_id.is_empty()
                    && m.store.reclaim.candidates.contains(&keep_target)
                {
                    m.set_candidate_decision(
                        keep_target.candidate_id.clone(),
                        CandidateAction::Keep,
                    );
                    cx.notify();
                }
            });
        }),
    );

    div()
        .id(SharedString::from(format!("candidate-row-{cid}")))
        .test_support()
        .aria_label(SharedString::from(summary))
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(border)
        .bg(card)
        .child(
            div()
                .flex_1()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().font_medium().child(t!(
                    "UI3-detail.network.coded_detail",
                    code = candidate.kind,
                    message = candidate.identity
                )))
                .child(
                    FluentInfoBar::new(
                        "candidate-origin",
                        InfoSeverity::Informational,
                        t!(
                            "UI3-reclaim.reclaim.candidate_origin",
                            origin = origin,
                            instance = candidate.instance_id,
                            epoch = candidate.epoch
                        ),
                    )
                    .details(Some(candidate.detail.clone()))
                    .status()
                    .render(cx),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .gap_2()
                .child(del_btn)
                .child(keep_btn),
        )
        .into_any_element()
}

#[inline(never)]
fn render_reclaim_conflicts(
    conflicts: &[Conflict],
    decisions: &BTreeMap<String, CandidateAction>,
    can_resolve: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let rows: Vec<AnyElement> = conflicts
        .iter()
        .map(|conflict| {
            let chosen = decisions.get(&conflict.conflict_id).copied();
            render_conflict_row(conflict, chosen, can_resolve, cx)
        })
        .collect();
    div()
        .id("reclaim-conflicts-section")
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .child(t!("UI3-reclaim.reclaim.conflicts_heading")),
        )
        .children(rows)
        .into_any_element()
}

#[inline(never)]
fn render_conflict_row(
    conflict: &Conflict,
    chosen: Option<CandidateAction>,
    can_resolve: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let warning = cx.theme().warning;
    let cid = conflict.conflict_id.clone();
    let keep_target = conflict.clone();
    let summary = t!(
        "UI3-reclaim.reclaim.conflict_summary",
        kind = conflict.kind,
        identity = conflict.identity,
        expected = conflict.expected,
        found = conflict.found
    );
    let keep_btn = action_button(
        SharedString::from(format!("conflict-keep-{cid}")),
        t!("UI3-reclaim.reclaim.keep_release_record"),
        BtnStyle::new(
            if chosen == Some(CandidateAction::Keep) {
                ButtonVariant::Primary
            } else {
                ButtonVariant::Secondary
            },
            Size::XSmall,
        )
        .disabled(!can_resolve || cid.is_empty()),
        cx.listener(move |this, _, _, cx| {
            this.controller.model.update(cx, |m, cx| {
                if on_reclaim_page(m)
                    && m.can_resolve_candidates()
                    && !keep_target.conflict_id.is_empty()
                    && m.store.reclaim.conflicts.contains(&keep_target)
                {
                    m.set_candidate_decision(
                        keep_target.conflict_id.clone(),
                        CandidateAction::Keep,
                    );
                    cx.notify();
                }
            });
        }),
    );

    div()
        .id(SharedString::from(format!("conflict-row-{cid}")))
        .test_support()
        .aria_label(SharedString::from(summary.clone()))
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(warning)
        .bg(warning.opacity(0.1))
        .child(div().flex_1().text_xs().child(summary))
        .child(keep_btn)
        .into_any_element()
}

#[inline(never)]
fn render_submit_bar(
    decided_count: usize,
    can_resolve: bool,
    cx: &mut Context<MainView>,
) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    let btn = action_button(
        "btn-submit-candidate-decisions",
        SharedString::from(t!(
            "UI3-reclaim.reclaim.apply_count",
            decided_count = decided_count
        )),
        BtnStyle::new(ButtonVariant::Primary, Size::Small)
            .disabled(!can_resolve || decided_count == 0),
        cx.listener(|this, _, _, cx| {
            let decisions = this.controller.model.update(cx, |m, cx| {
                if !on_reclaim_page(m)
                    || !m.can_resolve_candidates()
                    || !m
                        .candidate_decisions
                        .iter()
                        .all(|(id, action)| current_decision(&m.store, id, *action))
                {
                    return Vec::new();
                }
                let out = m.take_candidate_decisions();
                cx.notify();
                out
            });
            if !decisions.is_empty() {
                this.controller
                    .send_command(UserCommand::ResolveCandidates(decisions));
            }
        }),
    );
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_end()
        .gap_3()
        .child(
            div()
                .text_xs()
                .text_color(muted)
                .child(if decided_count == 1 {
                    t!("UI3-reclaim.reclaim.decision_single").to_owned()
                } else {
                    t!(
                        "UI3-reclaim.reclaim.decision_count",
                        decided_count = decided_count
                    )
                }),
        )
        .child(btn)
        .into_any_element()
}

#[inline(never)]
fn render_notes_section(notes: &[Notice], cx: &Context<MainView>) -> AnyElement {
    let rows: Vec<AnyElement> = notes
        .iter()
        .enumerate()
        .map(|(index, note)| {
            let diagnostic = crate::i18n::host::notice(note);
            let severity = if crate::i18n::host::failed_sweep(note).is_some() {
                InfoSeverity::Warning
            } else {
                InfoSeverity::Informational
            };
            FluentInfoBar::new(("reclaim-note", index), severity, diagnostic.summary)
                .details(diagnostic.details)
                .status()
                .render(cx)
        })
        .collect();
    div()
        .id("reclaim-notes-section")
        .test_support()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .child(t!("UI3-reclaim.reclaim.notes")),
        )
        .children(rows)
        .into_any_element()
}
