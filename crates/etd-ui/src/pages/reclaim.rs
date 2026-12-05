//! Cleanup report shared by the professional workspace and simple settings.
mod rows;

use crate::{
    MainView, UiController, UiModel,
    i18n::{host, t},
    kit::{
        controls::{Segment, segmented_control},
        dialogs::{DialogButtons, DialogResult, content_dialog},
        layout::{ScrollSize, scroll_handle, scroll_viewer_area},
        progress::empty_state,
        ui::{BtnStyle, FluentInfoBar, InfoSeverity, action_button},
    },
    model::{ReclaimNotice, Section, SettingsPage},
    theme,
};
use etd_app::{
    UserCommand,
    pro::{
        reclaim::{ReclaimGuard, decision_allowed},
        vm::read_only_reason,
    },
    ui_prefs::UiMode,
};
use etd_contract::{
    InstanceId, capability,
    v1::{CandidateAction, CandidateDecision, ReclaimStatus},
};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement, ParentElement as _, Render,
    RenderOnce, SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _,
    Window,
    component::{Size, StyledExt as _, button::ButtonVariant},
    div,
};
use std::{collections::BTreeMap, rc::Rc};

pub(crate) use render_reclaim_view as render;

pub fn render_reclaim_view(view: &MainView, _: &mut Context<MainView>) -> AnyElement {
    ReportPage {
        controller: view.controller.clone(),
        compact: false,
        diagnosis: None,
    }
    .into_any_element()
}

pub(super) fn render_compact(
    view: &MainView,
    diagnosis: Option<gpui_kit::WeakEntity<MainView>>,
) -> AnyElement {
    ReportPage {
        controller: view.controller.clone(),
        compact: true,
        diagnosis,
    }
    .into_any_element()
}

#[derive(IntoElement)]
struct ReportPage {
    controller: UiController,
    compact: bool,
    diagnosis: Option<gpui_kit::WeakEntity<MainView>>,
}

impl RenderOnce for ReportPage {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let id = if self.diagnosis.is_some() {
            "diagnosis-cleanup"
        } else if self.compact {
            "simple-cleanup"
        } else {
            "professional-cleanup"
        };
        window.use_keyed_state(id, cx, |_, cx| {
            cx.observe(&self.controller.model, |_, _, cx| cx.notify())
                .detach();
            ReportView {
                page: self,
                review: None,
                candidates: Default::default(),
            }
        })
    }
}

struct ReportView {
    page: ReportPage,
    review: Option<Review>,
    candidates: rows::CandidateRows,
}

#[derive(Clone, PartialEq)]
struct Review {
    guard: Option<ReclaimGuard>,
    generation: u64,
    choices: BTreeMap<String, CandidateAction>,
}

impl ReportPage {
    fn active(&self, m: &UiModel, cx: &App) -> bool {
        !m.choosing_privilege
            && if self.compact {
                m.mode == Some(UiMode::Simple)
                    && match &self.diagnosis {
                        Some(view) => {
                            !m.simple_settings
                                && view.upgrade().is_some_and(|v| {
                                    v.read(cx).diagnosis.route
                                        == super::simple::diagnose::Route::Cleanup
                                })
                        }
                        None => m.simple_settings && m.settings_page == SettingsPage::Cleanup,
                    }
            } else {
                m.mode == Some(UiMode::Pro) && m.active_section == Section::Reclaim
            }
    }

    fn writable(&self, m: &UiModel, cx: &App) -> bool {
        self.active(m, cx)
            && !m.store.session_host_exited
            && read_only_reason(&m.store).is_none()
            && m.store.has_capability(capability::RECLAIM)
    }
}

impl ReportView {
    fn can_review(&self, m: &UiModel, review: &Review, cx: &App) -> bool {
        self.page.active(m, cx)
            && review.guard.is_some()
            && review.guard == ReclaimGuard::capture(&m.store)
            && m.reclaim_generation == review.generation
            && !review.choices.is_empty()
            && review.choices == m.candidate_decisions
            && review
                .choices
                .iter()
                .all(|(id, action)| decision_allowed(&m.store.reclaim, id, *action))
    }

    /// The decision for one candidate or conflict, a pick-one choice
    /// between `actions`.
    #[inline(never)]
    fn choices(
        &self,
        id: &str,
        prefix: &'static str,
        actions: &[CandidateAction],
        enabled: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let m = self.page.controller.model.read(cx);
        let generation = m.reclaim_generation;
        let segments = actions
            .iter()
            .map(|&action| {
                let (verb, label) = match action {
                    CandidateAction::Delete => ("delete", t!("UI3-reclaim.reclaim.delete_ours")),
                    _ => ("keep", t!("UI3-reclaim.reclaim.keep_not_ours")),
                };
                Segment::new(SharedString::from(format!("{prefix}-{verb}-{id}")), label)
                    .disabled(!enabled || !decision_allowed(&m.store.reclaim, id, action))
            })
            .collect();
        let selected = m
            .candidate_decisions
            .get(id)
            .and_then(|chosen| actions.iter().position(|a| a == chosen));
        let group = SharedString::from(format!("{prefix}-decision-{id}"));
        let actions = actions.to_vec();
        let id = id.to_owned();
        let select = cx.listener(move |this, ix: &usize, _, cx| {
            let Some(&action) = actions.get(*ix) else {
                return;
            };
            let page = &this.page;
            page.controller.model.update(cx, |m, cx| {
                if enabled
                    && page.active(m, cx)
                    && m.can_resolve_candidates()
                    && generation == m.reclaim_generation
                    && decision_allowed(&m.store.reclaim, &id, action)
                {
                    m.set_candidate_decision(id.clone(), action);
                    cx.notify();
                }
            });
        });
        segmented_control(
            group,
            t!("UI3-reclaim.reclaim.decision"),
            segments,
            selected,
            Rc::new(move |ix, window, cx| select(&ix, window, cx)),
            cx,
        )
    }

    fn confirm(&mut self, shown: &Review, cx: &mut Context<Self>) {
        if self.review.as_ref() != Some(shown) {
            return;
        }
        self.review = None;
        if let Some(guard) = shown.guard.clone()
            && self.can_review(self.page.controller.model.read(cx), shown, cx)
        {
            let decisions = shown
                .choices
                .iter()
                .map(|(id, action)| CandidateDecision {
                    candidate_id: id.clone(),
                    action: *action as i32,
                })
                .collect();
            let result = self
                .page
                .controller
                .queue_command(UserCommand::ResolveCandidates { guard, decisions });
            self.page.controller.model.update(cx, |m, cx| {
                if result {
                    m.candidate_decisions.clear();
                    m.reclaim_notice = None;
                }
                cx.notify();
            });
        }
        cx.notify();
    }

    #[inline(never)]
    fn review_controls(
        &self,
        m: &UiModel,
        scroll: &gpui_kit::ScrollHandle,
        cx: &Context<Self>,
    ) -> AnyElement {
        let shown = Review {
            guard: ReclaimGuard::capture(&m.store),
            generation: m.reclaim_generation,
            choices: m.candidate_decisions.clone(),
        };
        let open = self.review.as_ref() == Some(&shown) && self.can_review(m, &shown, cx);
        let mut body = div().flex().flex_col().gap_2();
        if open {
            for (id, action) in &shown.choices {
                if let Some(line) = self.review_line(m, id, *action) {
                    body = body.child(
                        div()
                            .id(SharedString::from(format!("cleanup-review-{id}")))
                            .test_support()
                            .aria_label(line.clone())
                            .child(line),
                    );
                }
            }
        }
        let weak = cx.weak_entity();
        let reviewed = shown.clone();
        let dialog = content_dialog(
            "cleanup-confirm",
            open,
            t!("UI3-reclaim.reclaim.confirm_title"),
            scroll_viewer_area(
                "cleanup-review-items",
                ScrollSize::Fit(Some(220.)),
                scroll,
                body,
                cx,
            )
            .into_any_element(),
            DialogButtons {
                primary: Some(t!("UI3-reclaim.reclaim.apply")),
                secondary: None,
                close: t!("UI3-reclaim.reclaim.cancel"),
                default: DialogResult::None,
            },
            Rc::new(move |answer, _, cx| {
                let _ = weak.update(cx, |this, cx| {
                    if answer == DialogResult::Primary {
                        this.confirm(&reviewed, cx);
                    } else {
                        this.review = None;
                        cx.notify();
                    }
                });
            }),
        );
        div()
            .child(action_button(
                "btn-submit-candidate-decisions",
                t!(
                    "UI3-reclaim.reclaim.apply_count",
                    decided_count = shown.choices.len()
                ),
                BtnStyle::new(ButtonVariant::Primary, Size::Small)
                    .disabled(!self.can_review(m, &shown, cx)),
                cx.listener(move |this, _, _, cx| {
                    if this.can_review(this.page.controller.model.read(cx), &shown, cx) {
                        this.review = Some(shown.clone());
                        cx.notify();
                    }
                }),
            ))
            .child(dialog)
            .into_any_element()
    }

    fn retry(&self, id: &str, epoch: u64, cx: &Context<Self>) -> AnyElement {
        let m = self.page.controller.model.read(cx);
        let generation = m.reclaim_generation;
        let id = InstanceId(id.to_owned());
        action_button(
            SharedString::from(format!("btn-reclaim-retry-{id}")),
            t!("UI3-reclaim.reclaim.retry_reclaim"),
            BtnStyle::new(ButtonVariant::Secondary, Size::Small)
                .disabled(!self.page.writable(m, cx) || id.0.is_empty()),
            cx.listener(move |this, _, _, cx| {
                let m = this.page.controller.model.read(cx);
                if this.page.writable(m, cx)
                    && m.reclaim_generation == generation
                    && !id.0.is_empty()
                    && m.store.reclaim.instances.iter().any(|i| {
                        i.instance_id == id.0
                            && i.epoch == epoch
                            && i.status() == ReclaimStatus::Quarantined
                    })
                {
                    this.page
                        .controller
                        .send_command(UserCommand::RetryReclaim(id.clone()));
                }
            }),
        )
    }
}

impl Render for ReportView {
    #[inline(never)]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let page_scroll =
            (!self.page.compact).then(|| scroll_handle("reclaim-report-view", window, cx));
        let review_scroll = scroll_handle("cleanup-review-items", window, cx);
        let m = self.page.controller.model.read(cx);
        let report = &m.store.reclaim;
        if self
            .review
            .as_ref()
            .is_some_and(|r| !self.can_review(m, r, cx))
        {
            self.review = None;
        }
        let header = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_lg()
                    .font_semibold()
                    .child(t!("UI3-reclaim.reclaim.title")),
            )
            .child(action_button(
                "btn-reclaim-refresh",
                t!("UI3-reclaim.reclaim.refresh_snapshot"),
                BtnStyle::new(ButtonVariant::Default, Size::Small),
                cx.listener(|this, _, _, cx| {
                    if this.page.active(this.page.controller.model.read(cx), cx) {
                        this.page.controller.send_command(UserCommand::Refresh);
                    }
                }),
            ));
        let mut page = div()
            .flex()
            .flex_col()
            .gap_3()
            .w_full()
            .min_w_0()
            .text_sm()
            .child(header);
        if !self.page.compact {
            page = page.p_5();
        }
        if let Some((generation, notice)) = m.reclaim_notice
            && generation == m.store.reclaim_generation
        {
            let (id, message) = match notice {
                ReclaimNotice::Changed => {
                    ("cleanup-report-changed", t!("UI3-reclaim.reclaim.changed"))
                }
                ReclaimNotice::Disconnected => (
                    "cleanup-disconnected",
                    t!("UI3-reclaim.reclaim.disconnected"),
                ),
            };
            page = page.child(FluentInfoBar::new(id, InfoSeverity::Warning, message).render(cx));
        }
        if report.generated_unix_ms > 0
            && let Ok(stamp) = jiff::Timestamp::from_millisecond(report.generated_unix_ms)
        {
            page = page.child(
                div()
                    .text_xs()
                    .text_color(theme::text_secondary(cx))
                    .child(t!(
                        "UI3-reclaim.reclaim.generated",
                        time = jiff::ZonedDateTime::new(stamp, jiff::tz::TimeZone::system())
                            .strftime("%F %T %:z")
                    )),
            );
        }
        let active = self.page.active(m, cx);
        let can_resolve = active && m.can_resolve_candidates();
        if (!report.candidates.is_empty() || !report.conflicts.is_empty())
            && let Some(n) = &m.store.negotiated
        {
            let hint = if !m.store.has_capability(capability::RECLAIM_CANDIDATES)
                || !m.store.has_capability(capability::RECLAIM)
            {
                Some(t!("UI3-reclaim.reclaim.capability_required"))
            } else if n.role != etd_contract::Role::Admin {
                Some(t!("UI3-reclaim.reclaim.admin_required"))
            } else {
                None
            };
            if let Some(hint) = hint {
                page = page.child(
                    FluentInfoBar::new(
                        "cleanup-permission-hint",
                        InfoSeverity::Informational,
                        hint,
                    )
                    .status()
                    .render(cx),
                );
            }
        }
        self.candidates.sync(&m.store, window, cx);
        if !self.candidates.rows.is_empty() {
            page = page.child(self.candidate_table(m, can_resolve, cx));
        }
        for item in &report.instances {
            page = page.child(self.instance_row(item, m, cx));
        }
        if !report.conflicts.is_empty() {
            page = page.child(
                div()
                    .font_semibold()
                    .child(t!("UI3-reclaim.reclaim.conflicts_heading")),
            );
            for item in &report.conflicts {
                page = page.child(self.conflict_row(item, can_resolve, cx));
            }
        }
        if !report.candidates.is_empty() || !report.conflicts.is_empty() {
            page = page.child(self.review_controls(m, &review_scroll, cx));
        }
        if !report.notes.is_empty() {
            let mut notes = div()
                .id("reclaim-notes-section")
                .test_support()
                .flex()
                .flex_col()
                .gap_1()
                .child(t!("UI3-reclaim.reclaim.notes"));
            for (index, n) in report.notes.iter().enumerate() {
                let diagnostic = host::notice(n);
                let severity = if host::failed_sweep(n).is_some() {
                    InfoSeverity::Warning
                } else {
                    InfoSeverity::Informational
                };
                notes = notes.child(
                    FluentInfoBar::new(("reclaim-note", index), severity, diagnostic.summary)
                        .details(diagnostic.details)
                        .status()
                        .render(cx),
                );
            }
            page = page.child(notes);
        }
        if report.instances.is_empty()
            && report.candidates.is_empty()
            && report.conflicts.is_empty()
            && report.notes.is_empty()
        {
            let label = if m.store.sync == etd_app::SyncState::Synced
                && m.store.link == etd_app::HostLink::Connected
            {
                t!("UI3-reclaim.reclaim.clean_detail")
            } else {
                t!("UI3-reclaim.reclaim.waiting")
            };
            page = page.child(empty_state(
                "reclaim-clean",
                "fluent/broom.svg",
                label,
                "",
                None,
                cx,
            ));
        }
        match page_scroll {
            Some(handle) => {
                scroll_viewer_area("reclaim-report-view", ScrollSize::Full, &handle, page, cx)
                    .aria_label(t!("shell.reclaim_report"))
                    .into_any_element()
            }
            None => page
                .id("reclaim-report-view")
                .test_support()
                .aria_label(t!("shell.reclaim_report"))
                .into_any_element(),
        }
    }
}
