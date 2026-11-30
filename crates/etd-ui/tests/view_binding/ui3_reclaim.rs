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

    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ]);
    store.reclaim = ReclaimReport {
        generated_unix_ms: 1000,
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

        // Retry reclaim for quarantined instance q1.
        click_scrolled(window, "reclaim-report-view", "btn-reclaim-retry-q1", cx);
    })
    .unwrap();

    let cmds = harness.drain_commands();
    let decisions = cmds
        .iter()
        .find_map(|cmd| match cmd {
            UserCommand::ResolveCandidates(d) => Some(d.clone()),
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
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let harness = TestHarness::new(cx, Box::new(tray), installer, false);
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::RECLAIM,
        capability::RECLAIM_CANDIDATES,
    ]);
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
                .any(|cmd| matches!(cmd, UserCommand::ResolveCandidates(_)))
        );
        assert_eq!(
            commands.contains(&UserCommand::RetryReclaim(InstanceId("old-network".into()))),
            retry_allowed
        );
    }
}
