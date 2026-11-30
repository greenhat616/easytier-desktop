//! Professional network measurements from the selected, watched host instance.
use super::harness::{FakeInstaller, FakeTray, TestHarness, connected_store, make_entry};
use etd_app::{Failure, WatchedInstance};
use etd_contract::{
    InstanceId, InstanceState, QueryKind, capability,
    v1::{ManagementAccess, PeerTraffic, Route, TrafficStats},
};
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};
use std::time::{Duration, Instant};

#[gpui_kit::test]
fn live_cards_routes_and_peer_totals_follow_only_the_selected_watch(cx: &mut TestAppContext) {
    let (tray, _, _) = FakeTray::available();
    let (installer, _) = FakeInstaller::ok();
    let h = TestHarness::new(cx, Box::new(tray), installer, false);
    cx.update(|cx| cx.set_reduce_motion(true));
    let mut store = connected_store(&[
        capability::INSTANCES,
        capability::QUERY_TRAFFIC,
        capability::QUERY_ROUTES,
    ]);
    let mut entry = make_entry(
        "a",
        "First network",
        InstanceState::ReadyFull,
        ManagementAccess::Available,
        false,
    );
    entry.status.as_mut().unwrap().state_since_unix_ms =
        jiff::Timestamp::now().as_millisecond() - (2 * 60 + 14) * 60_000;
    let mut watch = WatchedInstance::new(entry.id.clone());
    store.instances.insert(entry.id.clone(), entry);
    let mut stats = TrafficStats::default();
    let t = Instant::now();
    watch.throughput.observe(3, 1000, t, &stats);
    stats.rx_bytes = 256;
    stats.tx_bytes = 64;
    stats.peers.push(PeerTraffic {
        peer_id: 7,
        rx_bytes: 256,
        tx_bytes: 64,
    });
    watch
        .throughput
        .observe(3, 3000, t + Duration::from_secs(2), &stats);
    watch.traffic = Some(stats);
    watch.routes = Some(vec![
        Route {
            peer_id: 7,
            hostname: "remote".into(),
            ipv4_cidr: "192.0.2.7/32".into(),
            proxy_cidrs: vec!["198.51.100.0/24".into()],
            next_hop_peer_id: 5,
            cost: 2,
            path_latency_us: 14500,
        },
        Route {
            peer_id: 9,
            hostname: "second".into(),
            cost: 10,
            ..Default::default()
        },
    ]);
    store.watched = Some(watch);
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        let card = w.find("overview-state");
        let state = card.label().unwrap();
        assert!(state.contains("2h 14m") || state.contains("2 小时 14 分钟"));
        assert!(
            w.find("overview-address")
                .label()
                .unwrap()
                .contains("10.144.144.1")
        );
        let measurement = w.find("overview-traffic");
        assert!(measurement.label().unwrap().contains("256 B"));
        assert!(measurement.label().unwrap().contains("128.00 B/s"));
        assert!(w.find("overview-throughput").visible());
        w.click("tab-routes", cx);
        let row = w.find("route-row-7");
        assert!(row.label().unwrap().contains("198.51.100.0/24"));
        assert!(row.label().unwrap().contains("14.50"));
        w.click("routes-table-header-cost", cx);
        assert!(w.find("route-row-7").bounds().top() < w.find("route-row-9").bounds().top());
        w.click("routes-table-header-cost", cx);
        assert!(w.find("route-row-9").bounds().top() < w.find("route-row-7").bounds().top());
        w.click("tab-traffic", cx);
        assert!(w.find("traffic-by-peer").visible());
        assert!(w.find("traffic-peer-7").label().unwrap().contains("64 B"));
    })
    .unwrap();
    store.watched.as_mut().unwrap().errors.push((
        QueryKind::Traffic,
        Failure(etd_client::CallError::Unavailable(
            "poll interrupted".into(),
        )),
    ));
    h.push_store(store.clone(), cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(w.find("traffic-query-error").visible());
        w.click("tab-overview", cx);
        assert!(!w.find("overview-traffic").label().unwrap().contains("B/s"));
    })
    .unwrap();
    store.watched.as_mut().unwrap().id = InstanceId("other".into());
    h.push_store(store, cx);
    cx.update_window(h.window, |_, w, cx| {
        assert!(
            !w.find("overview-traffic")
                .label()
                .unwrap()
                .contains("256 B")
        );
        w.click("tab-routes", cx);
        assert!(w.try_find("route-row-7").is_none());
        w.click("tab-traffic", cx);
        assert!(w.try_find("traffic-totals").is_none());
    })
    .unwrap();
}
