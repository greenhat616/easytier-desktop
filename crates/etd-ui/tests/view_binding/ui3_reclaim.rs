//! Reclaim report and per-object decisions.
use super::harness::{FakeInstaller, FakeTray, TestHarness, click_scrolled, connected_store};
use etd_app::UserCommand;
use etd_contract::v1::{
    Candidate, CandidateAction, CandidateOrigin, Conflict, InstanceReclaim, Notice, ReclaimStatus,
    Residue, ResidueState,
};
use etd_contract::{InstanceId, ReclaimReport, capability};
use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AppContext as _, TestAppContext};

#[path = "ui3_reclaim/gallery.rs"]
mod gallery;

fn report_store() -> etd_app::StateStore {
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ]);
    store.connection_generation = Some(1);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: store.negotiated.as_ref().unwrap().stream_id.clone(),
        ..Default::default()
    });
    store.reclaim = ReclaimReport {
        generated_unix_ms: 1_782_552_000_000,
        instances: vec![InstanceReclaim {
            instance_id: "q1".into(),
            epoch: 2,
            status: ReclaimStatus::Quarantined as i32,
            residues: vec![Residue {
                effect_id: "eff-1".into(),
                kind: "win.firewall_rule".into(),
                identity: "EasyTier etd-q1 - TCP".into(),
                failures: 5,
                last_error: "access denied".into(),
                state: ResidueState::Failing as i32,
            }],
            reason: "5 consecutive failures".into(),
        }],
        candidates: vec![
            Candidate {
                candidate_id: "cand-1".into(),
                kind: "win.firewall_rule".into(),
                identity: "EasyTier etd-abc - UDP".into(),
                origin: CandidateOrigin::NoCredential as i32,
                instance_id: "q1".into(),
                epoch: 2,
                detail: "planned record without credential".into(),
            },
            Candidate {
                candidate_id: "cand-2".into(),
                kind: "tun.interface".into(),
                identity: "etd-thirdparty".into(),
                origin: CandidateOrigin::PrefixMatch as i32,
                instance_id: String::new(),
                epoch: 0,
                detail: "prefix match only".into(),
            },
        ],
        conflicts: vec![Conflict {
            kind: "tun.interface".into(),
            identity: "etd-q1".into(),
            expected: "LUID=1".into(),
            found: "LUID=2".into(),
            effect_id: "eff-2".into(),
            conflict_id: "conf-1".into(),
        }],
        notes: Vec::new(),
    };
    let room = super::harness::make_entry(
        "q1",
        "Office LAN",
        etd_contract::InstanceState::Stopped,
        etd_contract::v1::ManagementAccess::LifecycleOnly,
        false,
    );
    store.instances.insert(room.id.clone(), room);
    store
}

#[gpui_kit::test]
fn reclaim_sweep_shows_the_host_reason_when_details_are_opened(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[capability::INSTANCES, capability::RECLAIM]);
    let reason =
        "sweep failed: indeterminate: Windows sweep class firewall failed: fw_timeout: test detail";
    store.reclaim.notes.push(Notice {
        code: "reclaim.note".into(),
        message: reason.into(),
        ..Default::default()
    });
    harness.push_store(store, cx);
    cx.update_window(harness.window, |_, window, cx| {
        window.click("nav-reclaim", cx);
        assert!(window.find("reclaim-notes-section").visible());
        assert!(window.try_find("infobar-details-text").is_none());
        window.click("infobar-details-toggle", cx);
        assert_eq!(window.find("infobar-details-text").label(), Some(reason));
    })
    .unwrap();
}

#[gpui_kit::test]
fn reclaim_report_per_item_candidate_confirmation(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);

    let store = report_store();
    harness.push_store(store, cx);
    let _ = harness.drain_commands();

    cx.update_window(harness.window, |_, window, cx| {
        window.click("nav-reclaim", cx);
    })
    .unwrap();
    // The incoming page starts 140 px lower. Let the entrance settle before
    // scrolling the report to its last controls, as it does on the desktop.
    cx.executor()
        .advance_clock(etd_ui::kit::page_transition::PageTransition::Entrance.duration());
    cx.update_window(harness.window, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            window.find("candidate-network-cand-1").label(),
            Some("Office LAN · generation 2")
        );
        assert!(window.try_find("conflict-delete-conf-1").is_none());
        assert!(window.try_find("candidate-row-cand-1").is_some());
        assert!(window.try_find("candidate-row-cand-2").is_some());
        assert!(window.try_find("conflict-row-conf-1").is_some());

        // Per-item confirmation: Delete cand-1, Keep cand-2, Keep conf-1.
        click_scrolled(window, "reclaim-report-view", "candidate-delete-cand-1", cx);
        click_scrolled(window, "reclaim-report-view", "candidate-keep-cand-2", cx);
        click_scrolled(window, "reclaim-report-view", "conflict-keep-conf-1", cx);
        click_scrolled(
            window,
            "reclaim-report-view",
            "btn-submit-candidate-decisions",
            cx,
        );

        window.render_frame(cx);
        assert_eq!(
            window.find("cleanup-review-cand-1").label(),
            Some("Delete · Firewall rule · EasyTier etd-abc - UDP · Office LAN · generation 2")
        );
        assert_eq!(
            window.find("cleanup-review-conf-1").label(),
            Some("Keep · Changed object · Network adapter · etd-q1")
        );
        window.click("cleanup-confirm-primary", cx);

        // Retry reclaim for quarantined instance q1.
        click_scrolled(window, "reclaim-report-view", "btn-reclaim-retry-q1", cx);
    })
    .unwrap();

    let cmds = harness.drain_commands();
    let decisions = cmds
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::ResolveCandidates { decisions: d, .. } => Some(d.clone()),
            _ => None,
        })
        .expect("expected ResolveCandidates command");
    assert_eq!(decisions.len(), 3);
    assert!(
        decisions
            .iter()
            .any(|d| { d.candidate_id == "cand-1" && d.action() == CandidateAction::Delete })
    );
    assert!(
        decisions
            .iter()
            .any(|d| { d.candidate_id == "cand-2" && d.action() == CandidateAction::Keep })
    );
    assert!(
        decisions
            .iter()
            .any(|d| { d.candidate_id == "conf-1" && d.action() == CandidateAction::Keep })
    );
    assert!(cmds.contains(&UserCommand::RetryReclaim(InstanceId("q1".into()))));
}

#[gpui_kit::test]
fn reclaim_actions_follow_the_current_host_role_and_phase(cx: &mut TestAppContext) {
    use etd_contract::{HostPhase, Role};
    cx.update(|cx| cx.set_reduce_motion(true));
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ]);
    store.connection_generation = Some(1);
    store.cursor = Some(etd_contract::EventCursor {
        stream_id: store.negotiated.as_ref().unwrap().stream_id.clone(),
        ..Default::default()
    });
    store.reclaim.instances.push(InstanceReclaim {
        instance_id: "old-network".into(),
        epoch: 2,
        status: ReclaimStatus::Quarantined as i32,
        ..Default::default()
    });
    store.reclaim.candidates.push(Candidate {
        candidate_id: "candidate".into(),
        ..Default::default()
    });
    store.reclaim.conflicts.push(Conflict {
        conflict_id: "conflict".into(),
        ..Default::default()
    });
    harness.push_store(store.clone(), cx);
    cx.update_window(harness.window, |_, w, cx| {
        w.click("nav-reclaim", cx);
        click_scrolled(w, "reclaim-report-view", "candidate-delete-candidate", cx);
        assert_ne!(
            w.find("btn-submit-candidate-decisions").disabled(),
            Some(true)
        );
    })
    .unwrap();
    for (role, phase, retry_allowed) in [
        (Role::Control, HostPhase::Serving, true),
        (Role::Viewer, HostPhase::Serving, false),
        (Role::Admin, HostPhase::DiagnosticOnly, false),
    ] {
        store.negotiated.as_mut().unwrap().role = role;
        store.phase = phase;
        harness.push_store(store.clone(), cx);
        harness.drain_commands();
        cx.update_window(harness.window, |_, w, cx| {
            for id in [
                "candidate-delete-candidate",
                "candidate-keep-candidate",
                "conflict-keep-conflict",
                "btn-submit-candidate-decisions",
            ] {
                assert_eq!(w.find(id).disabled(), Some(true));
                click_scrolled(w, "reclaim-report-view", id, cx);
            }
            assert_eq!(
                w.find("btn-reclaim-retry-old-network").disabled() == Some(true),
                !retry_allowed
            );
            click_scrolled(
                w,
                "reclaim-report-view",
                "btn-reclaim-retry-old-network",
                cx,
            );
        })
        .unwrap();
        let commands = harness.drain_commands();
        assert!(
            !commands
                .iter()
                .any(|cmd| matches!(cmd, UserCommand::ResolveCandidates { .. }))
        );
        assert_eq!(
            commands.contains(&UserCommand::RetryReclaim(InstanceId("old-network".into()))),
            retry_allowed
        );
    }
}

#[gpui_kit::test]
fn changing_the_report_cancels_an_open_delete_confirmation(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    h.push_store(store.clone(), cx);
    cx.update(|cx| cx.set_reduce_motion(true));
    cx.update_window(h.window, |_, w, cx| {
        w.click("nav-reclaim", cx);
        click_scrolled(w, "reclaim-report-view", "candidate-delete-cand-1", cx);
        click_scrolled(
            w,
            "reclaim-report-view",
            "btn-submit-candidate-decisions",
            cx,
        );
        w.render_frame(cx);
        assert!(w.find("cleanup-confirm-primary").visible());
    })
    .unwrap();
    // The selected row and report timestamp stay identical. An unrelated change
    // still expires the confirmation the user was looking at.
    store.reclaim.candidates[1].identity.push_str(" changed");
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("cleanup-confirm-primary").is_none());
        assert!(w.find("cleanup-report-changed").visible());
        assert_eq!(
            w.find("btn-submit-candidate-decisions").disabled(),
            Some(true)
        );
    })
    .unwrap();
    assert!(
        !h.drain_commands()
            .iter()
            .any(|c| matches!(c, UserCommand::ResolveCandidates { .. }))
    );
}

#[gpui_kit::test]
fn simple_cleanup_hides_network_and_confirms_the_selected_object(cx: &mut TestAppContext) {
    use etd_app::ui_prefs::UiMode;
    use etd_ui::model::SettingsPage;
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    store.reclaim.candidates.truncate(1);
    store.reclaim.instances.clear();
    store.reclaim.conflicts.clear();
    h.push_store(store, cx);
    cx.update(|cx| {
        cx.set_reduce_motion(true);
        h.controller.model.update(cx, |m, cx| {
            m.mode = Some(UiMode::Simple);
            m.simple_settings = true;
            m.settings_page = SettingsPage::Cleanup;
            cx.notify();
        });
    });
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("candidate-network-cand-1").is_none());
        w.click("candidate-keep-cand-1", cx);
        w.click("btn-submit-candidate-decisions", cx);
        assert_eq!(
            w.find("cleanup-review-cand-1").label(),
            Some("Keep · Firewall rule · EasyTier etd-abc - UDP")
        );
        w.click("cleanup-confirm-primary", cx);
    })
    .unwrap();
    let cmds = h.drain_commands();
    assert!(cmds.iter().any(|c| matches!(c, UserCommand::ResolveCandidates { decisions: ds, .. } if ds.len()==1 && ds[0].candidate_id=="cand-1" && ds[0].action()==CandidateAction::Keep)));
}

#[gpui_kit::test]
fn removed_candidate_fades_without_accepting_input_then_leaves_the_table(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| w.click("nav-reclaim", cx))
        .unwrap();
    cx.executor()
        .advance_clock(etd_ui::kit::page_transition::PageTransition::Entrance.duration());
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("candidate-row-cand-1").visible());
    })
    .unwrap();
    store.reclaim.candidates.remove(0);
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(w.find("candidate-delete-cand-1").disabled(), Some(true))
    })
    .unwrap();
    cx.executor()
        .advance_clock(etd_ui::kit::theme_transition::DELETE_FADE);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("candidate-row-cand-1").is_none());
        assert!(w.find("candidate-row-cand-2").visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn changed_selections_are_explained_before_review_and_reselection_clears_the_notice(
    cx: &mut TestAppContext,
) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("nav-reclaim", cx);
        w.click("candidate-keep-cand-1", cx);
    })
    .unwrap();
    store.revision += 1;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("cleanup-report-changed").visible());
        w.click("candidate-keep-cand-1", cx);
        assert!(w.try_find("cleanup-report-changed").is_none());
    })
    .unwrap();
    store.link = etd_app::HostLink::Closed;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.find("cleanup-disconnected").visible());
        assert!(w.try_find("cleanup-report-changed").is_none());
    })
    .unwrap();
    store.reclaim = Default::default();
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("cleanup-disconnected").is_none())
    })
    .unwrap();
}

#[gpui_kit::test]
fn reduced_motion_removes_rows_immediately_and_conflicts_still_explain_permission(
    cx: &mut TestAppContext,
) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("nav-reclaim", cx);
        assert!(w.find("candidate-row-cand-1").visible());
    })
    .unwrap();
    store.reclaim.candidates.clear();
    store.negotiated.as_mut().unwrap().role = etd_contract::Role::Viewer;
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(w.try_find("candidate-row-cand-1").is_none());
        assert_eq!(
            w.find("cleanup-permission-hint").label(),
            Some("An administrator must confirm these choices.")
        );
    })
    .unwrap();
    let session = store.negotiated.as_mut().unwrap();
    session.role = etd_contract::Role::Admin;
    session
        .capabilities
        .retain(|cap| cap != capability::RECLAIM_CANDIDATES);
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, _| {
        assert_eq!(
            w.find("cleanup-permission-hint").label(),
            Some("This background service does not support cleanup decisions.")
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn closed_command_queue_explains_unsent_cleanup_and_keeps_the_choices(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = report_store();
    store.reclaim.instances.clear();
    store.reclaim.candidates.truncate(1);
    store.reclaim.conflicts.clear();
    cx.update(|cx| cx.set_reduce_motion(true));
    h.push_store(store, cx);
    let window = h.window;
    drop(h);
    cx.update_window(window, |_, w, cx| {
        w.click("nav-reclaim", cx);
        w.click("candidate-keep-cand-1", cx);
        w.click("btn-submit-candidate-decisions", cx);
        w.click("cleanup-confirm-primary", cx);
        assert!(w.find("cleanup-send-failed").visible());
        assert_ne!(
            w.find("btn-submit-candidate-decisions").disabled(),
            Some(true)
        );
    })
    .unwrap();
}
