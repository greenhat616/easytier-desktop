//! Read-only diagnosis routes, snapshot stability and passive member evidence.
use super::{
    harness::{TestHarness, connected_store, make_entry},
    simple::harness,
};
use etd_app::{Failure, HostLink, StateStore, WatchedInstance};
use etd_client::CallError;
use etd_contract::{
    InstanceId, InstanceState, QueryKind, capability,
    v1::{Candidate, ManagementAccess, Node},
};
use gpui_kit::{
    App, AppContext as _, ScrollDelta, TestAppContext, Window, point, px, test::TestWindowExt as _,
};
use std::time::Duration;

const ROOM: &str = "34efaac9-5534-4527-9aae-85f6a974b10a";

fn room_store(other: bool) -> StateStore {
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::TUN,
        capability::QUERY_NODES,
    ]);
    let mut room = make_entry(
        ROOM,
        "Weekend",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    room.desired.as_mut().unwrap().spec.as_mut().unwrap().peers =
        vec!["tcp://relay.example:11010".into()];
    store.instances.insert(room.id.clone(), room);
    let mut watched = WatchedInstance::new(InstanceId(ROOM.into()));
    let mut nodes = vec![
        Node {
            is_self: true,
            ipv4_cidr: "10.1.1.1/24".into(),
            ..Default::default()
        },
        Node {
            peer_id: 2,
            tunnels: vec!["tcp".into()],
            ..Default::default()
        },
    ];
    if other {
        nodes.push(Node {
            peer_id: 3,
            ipv4_cidr: "10.1.1.2/24".into(),
            ..Default::default()
        });
    }
    watched.nodes = Some(nodes);
    store.watched = Some(watched);
    store
}

fn scroll_to(w: &mut Window, id: &'static str, cx: &mut App) {
    w.render_frame(cx);
    let viewport = w.find(("simple-scroll", 9usize)).bounds();
    let target = w.find(id).bounds();
    w.scroll(
        ("simple-scroll", 9usize),
        ScrollDelta::Pixels(point(px(0.), viewport.center().y - target.center().y)),
        cx,
    );
    assert!(w.find(id).visible(), "diagnosis row {id} not reachable");
}

fn begin(h: &TestHarness, cx: &mut TestAppContext) {
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-diagnose", cx);
        assert!(w.find("diagnose-page").visible());
        assert!(w.try_find("diagnose-progress").is_none());
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}

#[gpui_kit::test]
fn diagnosis_stops_at_first_blocker_and_only_rechecks_on_request(cx: &mut TestAppContext) {
    let h = harness(cx);
    h.push_store(
        StateStore {
            link: HostLink::NoHost,
            ..Default::default()
        },
        cx,
    );
    begin(&h, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(
            w.find("diagnose-host")
                .label()
                .unwrap()
                .contains("No usable background service connection")
        );
        assert!(w.try_find("diagnose-role").is_none());
        assert!(w.try_find("diagnose-members").is_none());
        assert!(w.try_find("diagnose-cleanup-row").is_none());
    })
    .unwrap();

    // Passive publications do not silently replace a completed diagnosis.
    h.push_store(room_store(true), cx);
    h.drain_commands();
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.try_find("diagnose-role").is_none());
        w.click("diagnose-again", cx);
        assert!(
            w.find("diagnose-servers")
                .label()
                .unwrap()
                .contains("individual servers cannot be verified")
        );
        assert!(
            w.find("diagnose-members")
                .label()
                .unwrap()
                .contains("One other member")
        );
        assert!(
            w.find("diagnose-firewall")
                .label()
                .unwrap()
                .contains("firewall rules")
        );
        assert_eq!(
            w.find("diagnose-summary").label(),
            Some("Check complete · Some items are unconfirmed")
        );
        w.click("diagnose-back", cx);
        assert!(w.find("simple-lobby").visible());
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}

#[gpui_kit::test]
fn diagnosis_empty_room_reuses_the_existing_15_second_observation(cx: &mut TestAppContext) {
    let h = harness(cx);
    let store = room_store(false);
    h.push_store(store.clone(), cx);
    begin(&h, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(
            !w.find("diagnose-members")
                .label()
                .unwrap()
                .contains("Ask a friend")
        );
        assert!(w.try_find("diagnose-firewall").is_none());
        w.click("diagnose-back", cx);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_secs(16));
    h.push_store(store, cx);
    begin(&h, cx);
    cx.update_window(h.window, |_, w, _| {
        assert!(
            w.find("diagnose-members")
                .label()
                .unwrap()
                .contains("Ask a friend")
        );
        assert!(w.try_find("diagnose-firewall").is_none());
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}

#[gpui_kit::test]
fn diagnosis_query_failure_has_details_and_does_not_claim_empty_room(cx: &mut TestAppContext) {
    let h = harness(cx);
    let mut store = room_store(false);
    store.watched.as_mut().unwrap().errors.push((
        QueryKind::Nodes,
        Failure::Call(CallError::Transport("test node query interrupted".into())),
    ));
    h.push_store(store, cx);
    begin(&h, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(
            w.find("diagnose-servers")
                .label()
                .unwrap()
                .contains("node list is not available")
        );
        assert!(w.try_find("diagnose-members").is_none());
        scroll_to(w, "diagnose-blocker-detail", cx);
        w.click("infobar-details-toggle", cx);
        assert!(
            w.find("infobar-details-text")
                .label()
                .unwrap()
                .contains("test node query interrupted")
        );
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}

#[gpui_kit::test]
fn diagnosis_cleanup_link_opens_existing_report_and_returns_to_same_result(
    cx: &mut TestAppContext,
) {
    let h = harness(cx);
    let mut store = room_store(true);
    store.reclaim.candidates.push(Candidate {
        candidate_id: "pending".into(),
        identity: "old room adapter".into(),
        ..Default::default()
    });
    h.push_store(store, cx);
    begin(&h, cx);
    cx.update_window(h.window, |_, w, cx| {
        scroll_to(w, "diagnose-cleanup", cx);
        assert!(
            w.find("diagnose-cleanup-row")
                .label()
                .unwrap()
                .contains("1 cleanup item")
        );
        w.click("diagnose-cleanup", cx);
        assert!(w.find("reclaim-report-view").visible());
        assert!(w.try_find("candidate-network-pending").is_none());
        w.click("btn-reclaim-refresh", cx);
        w.click("diagnose-back", cx);
        assert!(w.find("diagnose-page").visible());
        assert!(
            w.find("diagnose-cleanup-row")
                .label()
                .unwrap()
                .contains("1 cleanup item")
        );
        w.click("diagnose-back", cx);
        assert!(w.find("simple-lobby").visible());
    })
    .unwrap();
    assert_eq!(h.drain_commands(), [etd_app::UserCommand::Refresh]);
}

#[gpui_kit::test]
fn diagnosis_progress_finishes_with_entrance_and_never_sends_a_command(cx: &mut TestAppContext) {
    let h = harness(cx);
    h.push_store(room_store(true), cx);
    h.drain_commands();
    cx.update(|cx| cx.set_reduce_motion(false));
    cx.update_window(h.window, |_, w, cx| w.click("simple-diagnose", cx))
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(250));
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("diagnose-progress").visible());
        assert_eq!(w.find("diagnose-summary").label(), Some("Checking…"));
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_secs(1));
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.try_find("diagnose-progress").is_none());
        assert_eq!(
            w.find("diagnose-summary").label(),
            Some("Check complete · Some items are unconfirmed")
        );
        w.click("diagnose-back", cx);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_secs(1));
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("simple-lobby").visible());
        assert!(w.try_find("diagnose-progress").is_none());
    })
    .unwrap();
    assert!(h.drain_commands().is_empty());
}
