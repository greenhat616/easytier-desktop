//! The single-instance guard across integrity levels (topic#131 T2): an
//! elevated window ("Run as administrator") must still take a normal,
//! non-elevated second launch instead of letting it open a second window.
#![cfg(windows)]
#[path = "session_support/mod.rs"]
mod session_support;
use etd_ipc::platform::single_instance::{Acquired, acquire};
use session_support::*;
use std::sync::mpsc;

/// The runner's elevated token holds the instance; the launch runs on a
/// thread impersonating a restricted Medium copy, as a non-elevated UI of
/// the same account would. Both sides stay in this one process.
#[test]
#[ignore = "Windows administrator CI runner: elevated runner token and a restricted Medium copy"]
fn a_non_elevated_launch_hands_over_to_an_elevated_window() {
    let app = format!("etd-ipc-single-elevated-{}", std::process::id());
    let Acquired::Primary(primary) = acquire(&app, &[], &|_| {}) else {
        panic!("the elevated runner must become the instance");
    };
    let (tx, rx) = mpsc::channel();
    let _guard = primary.serve(move |args| tx.send(args).is_ok());
    let medium = restricted_token(MEDIUM);
    let launch = std::thread::spawn({
        let app = app.clone();
        move || {
            impersonating(&medium, || {
                match acquire(
                    &app,
                    &["https://easytier.cn/comp_cfg?cfg=x".into()],
                    &|_| {},
                ) {
                    Acquired::Primary(_) => "primary".to_owned(),
                    Acquired::Secondary => "secondary".to_owned(),
                    Acquired::Unguarded(error) => format!("unguarded: {error}"),
                }
            })
        }
    });
    assert_eq!(launch.join().unwrap(), "secondary");
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ["https://easytier.cn/comp_cfg?cfg=x"]
    );
}
