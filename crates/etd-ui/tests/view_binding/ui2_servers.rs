//! Simple-mode server list: rows, the add and edit dialog, and row commands.
use super::{
    harness::{connected_store, replace_room_servers, room_servers},
    simple::harness,
};
use etd_contract::capability;
use gpui_kit::{AppContext as _, TestAppContext, test::TestWindowExt as _};

fn open_server_settings(cx: &mut TestAppContext) -> super::harness::TestHarness {
    let h = harness(cx);
    h.push_store(
        connected_store(&[capability::INSTANCES, capability::TUN]),
        cx,
    );
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-settings", cx);
        w.click("settings-servers", cx);
    })
    .unwrap();
    h
}

#[gpui_kit::test]
fn template_prefills_the_dialog_and_adds_a_second_row(cx: &mut TestAppContext) {
    let h = open_server_settings(cx);
    cx.update_window(h.window, |_, w, cx| {
        assert_eq!(room_servers(w), [etd_app::simple::DEFAULT_SERVER]);
        w.click(("simple-server-more", 0usize), cx);
        w.click("simple-server-template", cx);
        assert_eq!(
            w.find("simple-server-endpoint-host").value(),
            Some("public.easytier.top")
        );
        w.click("simple-server-endpoint-host", cx);
        w.press(
            if cfg!(target_os = "macos") {
                "cmd-a"
            } else {
                "ctrl-a"
            },
            cx,
        );
        w.input("second.example", cx);
        w.click("simple-server-dialog-primary", cx);
        assert_eq!(
            room_servers(w),
            [
                etd_app::simple::DEFAULT_SERVER,
                "tcp://second.example:11010"
            ]
        );
        w.click(("simple-server-more", 1usize), cx);
        w.click("simple-server-up", cx);
        assert_eq!(
            room_servers(w),
            [
                "tcp://second.example:11010",
                etd_app::simple::DEFAULT_SERVER
            ]
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn an_invalid_address_keeps_the_dialog_open_with_its_reason(cx: &mut TestAppContext) {
    let h = open_server_settings(cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-server-add", cx);
        w.click("simple-server-dialog-primary", cx);
        assert!(w.find("simple-server-error").visible());
        assert!(w.find("simple-server-dialog-primary").visible());
        assert_eq!(room_servers(w), [etd_app::simple::DEFAULT_SERVER]);
        w.click("simple-server-dialog-close", cx);
        assert!(w.try_find("simple-server-dialog-primary").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn deleting_every_row_leaves_an_empty_list_and_add_restores_one(cx: &mut TestAppContext) {
    let h = open_server_settings(cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click(("simple-server-more", 0usize), cx);
        w.click("simple-server-delete", cx);
        assert!(room_servers(w).is_empty());
        assert!(w.find("simple-servers-empty").visible());
        replace_room_servers(w, "relay.example", cx);
        assert_eq!(room_servers(w), ["tcp://relay.example:11010"]);
    })
    .unwrap();
}

/// The protocol ComboBox opens inside the add-server ContentDialog and picks
/// udp, with motion on. (Its drop-down must also paint above the dialog;
/// the test harness reports hit areas and clips, not paint order, so that
/// part is pinned by `kit::controls::layer`'s ordering test.)
#[gpui_kit::test]
fn the_protocol_combo_box_opens_inside_the_dialog_and_picks_udp(cx: &mut TestAppContext) {
    let h = open_server_settings(cx);
    let settle = |cx: &mut TestAppContext| {
        cx.executor()
            .advance_clock(std::time::Duration::from_secs(1));
        cx.run_until_parked();
    };
    cx.update(|cx| cx.set_reduce_motion(false));
    cx.update_window(h.window, |_, w, cx| w.click("simple-server-add", cx))
        .unwrap();
    settle(cx);
    cx.update_window(h.window, |_, w, cx| {
        w.click("simple-server-endpoint-protocol", cx)
    })
    .unwrap();
    settle(cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("simple-server-endpoint-protocol-item-1").visible());
        w.click("simple-server-endpoint-protocol-item-1", cx);
    })
    .unwrap();
    settle(cx);
    cx.update_window(h.window, |_, w, cx| {
        w.render_frame(cx);
        assert!(
            w.try_find("simple-server-endpoint-protocol-item-1")
                .is_none_or(|item| !item.visible())
        );
        assert_eq!(
            w.find("simple-server-endpoint-protocol").value(),
            Some("udp")
        );
        w.click("simple-server-endpoint-host", cx);
        w.input("relay.example", cx);
        w.click("simple-server-dialog-primary", cx);
        assert_eq!(
            room_servers(w),
            [etd_app::simple::DEFAULT_SERVER, "udp://relay.example:11010"]
        );
    })
    .unwrap();
}
