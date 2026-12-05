//! Report rows and their presentation after the host publishes a new report.
use super::ReportView;
use crate::{
    UiModel,
    i18n::t,
    kit::{
        feedback::{Status, status_badge},
        infobar::detail_disclosure,
        theme_transition::{self, DELETE_FADE, Move, leaving_opacity},
    },
    theme,
};
use etd_app::{HostLink, StateStore};
use etd_contract::{
    HostMode, InstanceId,
    v1::{Candidate, CandidateAction, CandidateOrigin, Conflict, InstanceReclaim, ReclaimStatus},
};
use gpui_kit::{
    AnyElement, App, Context, InteractiveElement as _, IntoElement as _, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    component::StyledExt as _, div, px,
};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct CandidateRows {
    pub(super) rows: Vec<(Candidate, Option<Instant>)>,
    session: Option<(HostMode, String, Option<u64>)>,
    closing_gap_until: Option<Instant>,
}

impl CandidateRows {
    pub(super) fn sync(&mut self, store: &StateStore, window: &mut Window, cx: &App) {
        let now = cx.background_executor().now();
        let session = store.negotiated.as_ref().map(|n| {
            (
                n.host_mode,
                n.stream_id.clone(),
                store.connection_generation,
            )
        });
        let mut next: Vec<_> = store
            .reclaim
            .candidates
            .iter()
            .cloned()
            .map(|c| (c, None))
            .collect();
        self.closing_gap_until = self.closing_gap_until.filter(|until| *until > now);
        if session.is_some()
            && self.session == session
            && !cx.reduce_motion()
            && store.link == HostLink::Connected
            && store.unverified_host.is_none()
        {
            for (index, (old, since)) in self.rows.drain(..).enumerate() {
                if next
                    .iter()
                    .any(|(row, _)| row.candidate_id == old.candidate_id)
                {
                    continue;
                }
                let since = since.unwrap_or_else(|| {
                    let movement = Move::close_gap();
                    self.closing_gap_until = Some(
                        now + DELETE_FADE
                            + Duration::from_secs_f32(
                                (movement.delay_ms + movement.duration_ms) / 1000.,
                            ),
                    );
                    now
                });
                if now.saturating_duration_since(since) < DELETE_FADE {
                    next.insert(index.min(next.len()), (old, Some(since)));
                    window.request_animation_frame();
                }
            }
        } else {
            self.closing_gap_until = None;
        }
        self.session = session;
        self.rows = next;
    }
}

fn kind(code: &str) -> &'static str {
    match code {
        "win.tun" | "linux.tun" | "macos.utun" | "tun.interface" => t!("UI3-reclaim.kind.adapter"),
        "route" => t!("UI3-reclaim.kind.route"),
        "win.firewall_rule"
        | "win.program_firewall_rule"
        | "win.fence_filter"
        | "linux.fence_rule"
        | "macos.fence_rule" => t!("UI3-reclaim.kind.firewall"),
        "win.nrpt_rule"
        | "linux.resolved_link"
        | "win.magic_dns_recovery"
        | "macos.resolver_file" => t!("UI3-reclaim.kind.dns"),
        "upnp_mapping" => t!("UI3-reclaim.kind.port"),
        "run_dir" => t!("UI3-reclaim.kind.folder"),
        "process" => t!("UI3-reclaim.kind.process"),
        "driver" => t!("UI3-reclaim.kind.driver"),
        "win.registry_value" => t!("UI3-reclaim.kind.registry"),
        "win.network_profile" => t!("UI3-reclaim.kind.profile"),
        "service_registration" => t!("UI3-reclaim.kind.service"),
        _ => t!("UI3-reclaim.kind.other"),
    }
}

fn reason(c: &Candidate) -> &'static str {
    match c.origin() {
        CandidateOrigin::NoCredential => t!("UI3-reclaim.reclaim.no_creation_credential"),
        CandidateOrigin::LedgerLost => t!("UI3-reclaim.reclaim.ledger_lost_repair_index"),
        CandidateOrigin::PrefixMatch => t!("UI3-reclaim.reclaim.prefix_match_only"),
        _ => t!("UI3-reclaim.reclaim.unknown_origin"),
    }
}

fn network(m: &UiModel, id: &str, epoch: u64) -> String {
    if id.is_empty() {
        return t!("UI3-reclaim.reclaim.unknown_network").into();
    }
    let id = InstanceId(id.to_owned());
    let name = m
        .store
        .instance(&id)
        .map(|e| e.display_name())
        .or_else(|| {
            let p = m.store.profiles.iter().find(|p| p.instance_id == id)?;
            [&p.spec.display_name, &p.spec.network_name]
                .into_iter()
                .find(|s| !s.is_empty())
                .map(String::as_str)
        })
        .unwrap_or(id.as_str());
    if epoch == 0 {
        name.into()
    } else {
        t!("UI3-reclaim.reclaim.generation", name = name, epoch = epoch)
    }
}

// The editable table uses the same Fluent cell padding and separators as K1's
// sortable text table. The action column contains real focusable controls.
fn cell(col: usize, header: bool, content: AnyElement) -> AnyElement {
    let mut cell = div()
        .id(("cleanup-column", col))
        .role(if header {
            Role::ColumnHeader
        } else {
            Role::Cell
        })
        .px_2()
        .py_2()
        .min_w_0()
        .child(content);
    cell = match col {
        0 => cell.w(px(100.)).flex_shrink_0(),
        1 | 2 => cell.flex_1(),
        3 => cell.w(px(126.)).flex_shrink_0(),
        _ => cell.w(px(130.)).flex_shrink_0(),
    };
    cell.into_any_element()
}

impl ReportView {
    pub(super) fn review_line(
        &self,
        m: &UiModel,
        id: &str,
        action: CandidateAction,
    ) -> Option<String> {
        let report = &m.store.reclaim;
        let object = if let Some(row) = report.candidates.iter().find(|c| c.candidate_id == id) {
            let mut object = format!("{} · {}", kind(&row.kind), row.identity);
            if !self.page.compact {
                object.push_str(" · ");
                object.push_str(&network(m, &row.instance_id, row.epoch));
            }
            object
        } else {
            let row = report.conflicts.iter().find(|c| c.conflict_id == id)?;
            t!(
                "UI3-reclaim.reclaim.review_conflict",
                kind = kind(&row.kind),
                object = row.identity
            )
        };
        Some(if action == CandidateAction::Delete {
            t!("UI3-reclaim.reclaim.review_delete", object = object)
        } else {
            t!("UI3-reclaim.reclaim.review_keep", object = object)
        })
    }

    #[inline(never)]
    pub(super) fn candidate_table(
        &self,
        m: &UiModel,
        enabled: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let compact = self.page.compact;
        let heading = t!(
            "UI3-reclaim.reclaim.candidate_heading",
            count = m.store.reclaim.candidates.len()
        );
        let mut grid = div()
            .id("cleanup-candidates-table")
            .test_support()
            .role(Role::Table)
            .aria_label(heading.clone())
            .w_full()
            .flex()
            .flex_col();
        if !compact {
            let mut header = crate::kit::table::table_header("cleanup-column-headings", cx)
                .text_xs()
                .font_semibold();
            for (i, label) in [
                t!("UI3-reclaim.column.type"),
                t!("UI3-reclaim.column.object"),
                t!("UI3-reclaim.column.reason"),
                t!("UI3-reclaim.column.network"),
                t!("UI3-reclaim.column.action"),
            ]
            .into_iter()
            .enumerate()
            {
                header = header.child(cell(i, true, div().child(label).into_any_element()));
            }
            grid = grid.min_w(px(740.)).child(header);
        }
        let now = cx.background_executor().now();
        for (candidate, since) in &self.candidates.rows {
            let row = self.candidate_row(candidate, m, enabled && since.is_none(), cx);
            let key = SharedString::from(format!("cleanup-placement-{}", candidate.candidate_id));
            let row = if let Some(since) = since {
                let opacity = leaving_opacity(now.saturating_duration_since(*since), DELETE_FADE)
                    .unwrap_or(0.);
                div().opacity(opacity).child(row).into_any_element()
            } else {
                row
            };
            // Start recording positions during the fade. Scrolling and entering
            // the page do not by themselves move rows relative to one another.
            grid = grid.child(if self.candidates.closing_gap_until.is_some() {
                theme_transition::reposition(key, Move::close_gap(), row)
            } else {
                row
            });
        }
        let section = div()
            .id("reclaim-candidates-section")
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_semibold().child(heading))
            .child(
                div()
                    .text_sm()
                    .child(t!("UI3-reclaim.reclaim.candidate_help")),
            );
        section
            .child(
                div()
                    .id("candidate-table-scroll")
                    .flex_shrink_0()
                    .w_full()
                    .min_w_0()
                    .overflow_x_scroll()
                    .child(grid),
            )
            .into_any_element()
    }

    #[inline(never)]
    fn candidate_row(
        &self,
        c: &Candidate,
        m: &UiModel,
        enabled: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let summary = t!(
            "UI3-reclaim.reclaim.candidate_summary",
            kind = kind(&c.kind),
            identity = c.identity,
            origin = reason(c)
        );
        let mut row = div()
            .id(SharedString::from(format!(
                "candidate-row-{}",
                c.candidate_id
            )))
            .test_support()
            .role(Role::Row)
            .aria_label(summary)
            .w_full()
            .flex()
            .border_t_1()
            .border_color(theme::card_stroke(cx));
        let details = [c.kind.as_str(), c.detail.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let why = div()
            .min_w_0()
            .flex()
            .flex_col()
            .items_start()
            .child(reason(c))
            .children((!details.is_empty()).then(|| {
                detail_disclosure(
                    SharedString::from(format!("candidate-info-{}", c.candidate_id)),
                    details,
                )
            }));
        let actions = div()
            .flex()
            .flex_wrap()
            .gap_1()
            .child(self.choice(
                &c.candidate_id,
                "candidate",
                CandidateAction::Delete,
                enabled,
                cx,
            ))
            .child(self.choice(
                &c.candidate_id,
                "candidate",
                CandidateAction::Keep,
                enabled,
                cx,
            ));
        if self.page.compact {
            row = row
                .flex_col()
                .py_2()
                .gap_2()
                .child(
                    div()
                        .font_semibold()
                        .child(format!("{} · {}", kind(&c.kind), c.identity)),
                )
                .child(why)
                .child(actions);
        } else {
            row = row
                .child(cell(
                    0,
                    false,
                    div().child(kind(&c.kind)).into_any_element(),
                ))
                .child(cell(
                    1,
                    false,
                    div().child(c.identity.clone()).into_any_element(),
                ))
                .child(cell(2, false, why.into_any_element()))
                .child(cell(
                    3,
                    false,
                    div()
                        .id(SharedString::from(format!(
                            "candidate-network-{}",
                            c.candidate_id
                        )))
                        .test_support()
                        .aria_label(network(m, &c.instance_id, c.epoch))
                        .child(network(m, &c.instance_id, c.epoch))
                        .into_any_element(),
                ))
                .child(cell(4, false, actions.into_any_element()));
        }
        row.into_any_element()
    }

    #[inline(never)]
    pub(super) fn conflict_row(
        &self,
        c: &Conflict,
        enabled: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let title = format!("{} · {}", kind(&c.kind), c.identity);
        let details = t!(
            "UI3-reclaim.reclaim.conflict_summary",
            kind = c.kind,
            identity = c.identity,
            expected = c.expected,
            found = c.found
        );
        div()
            .id(SharedString::from(format!(
                "conflict-row-{}",
                c.conflict_id
            )))
            .test_support()
            .aria_label(title.clone())
            .border_t_1()
            .border_color(theme::card_stroke(cx))
            .py_2()
            .flex()
            .flex_col()
            .items_start()
            .gap_1()
            .child(div().font_semibold().child(title))
            .child(t!("UI3-reclaim.reclaim.conflict_reason"))
            .child(detail_disclosure(
                SharedString::from(format!("conflict-info-{}", c.conflict_id)),
                details,
            ))
            .child(self.choice(
                &c.conflict_id,
                "conflict",
                CandidateAction::Keep,
                enabled,
                cx,
            ))
            .into_any_element()
    }

    #[inline(never)]
    pub(super) fn instance_row(
        &self,
        i: &InstanceReclaim,
        m: &UiModel,
        cx: &Context<Self>,
    ) -> AnyElement {
        let (status, badge) = match i.status() {
            ReclaimStatus::Clean => (t!("UI3-reclaim.reclaim.clean"), Status::Success),
            ReclaimStatus::InProgress => {
                (t!("UI3-reclaim.reclaim.in_progress"), Status::Informational)
            }
            ReclaimStatus::Quarantined => (t!("UI3-reclaim.reclaim.quarantined"), Status::Critical),
            ReclaimStatus::AwaitingConfirmation => (
                t!("UI3-reclaim.reclaim.awaiting_confirmation"),
                Status::Caution,
            ),
            _ => (t!("UI3-detail.network.unspecified"), Status::Neutral),
        };
        let name = if self.page.compact && i.status() == ReclaimStatus::Quarantined {
            Some(network(m, &i.instance_id, 0))
        } else if self.page.compact {
            None
        } else {
            Some(network(m, &i.instance_id, i.epoch))
        };
        let title = match &name {
            Some(name) => format!("{name} · {status}"),
            None => status.to_owned(),
        };
        let mut row = div()
            .id(SharedString::from(format!(
                "reclaim-instance-{}-{}",
                i.instance_id, i.epoch
            )))
            .test_support()
            .aria_label(title.clone())
            .py_2()
            .border_t_1()
            .border_color(theme::card_stroke(cx))
            .flex()
            .flex_col()
            .items_start()
            .gap_1()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .children(name.map(|name| div().font_semibold().child(name)))
                    .child(status_badge(
                        SharedString::from(format!("reclaim-status-{}-{}", i.instance_id, i.epoch)),
                        badge,
                        status,
                        cx,
                    )),
            );
        if !i.reason.is_empty() {
            row = row.child(detail_disclosure(
                "instance-cleanup-details",
                i.reason.clone(),
            ));
        }
        for (index, r) in i.residues.iter().enumerate() {
            row = row.child(
                div()
                    .id(("residue", index))
                    .child(t!(
                        "UI3-reclaim.reclaim.residue",
                        kind = kind(&r.kind),
                        identity = r.identity,
                        failures = r.failures
                    ))
                    .children((!r.last_error.is_empty()).then(|| {
                        detail_disclosure(("residue-error", index), r.last_error.clone())
                    })),
            );
        }
        if i.status() == ReclaimStatus::Quarantined {
            row = row.child(self.retry(&i.instance_id, i.epoch, cx));
        }
        row.into_any_element()
    }
}
