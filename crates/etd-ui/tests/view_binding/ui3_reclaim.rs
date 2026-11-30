//! Reclaim report and per-object decisions.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store};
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
        assert!(window.try_find("candidate-row-cand-1").is_some());
        assert!(window.try_find("candidate-row-cand-2").is_some());
        assert!(window.try_find("conflict-row-conf-1").is_some());

        // Per-item confirmation: Delete cand-1, Keep cand-2, Keep conf-1.
        window.click("candidate-delete-cand-1", cx);
        window.click("candidate-keep-cand-2", cx);
        window.click("conflict-keep-conf-1", cx);
        window.click("btn-submit-candidate-decisions", cx);

        // Retry reclaim for quarantined instance q1.
        window.click("btn-reclaim-retry-q1", cx);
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
