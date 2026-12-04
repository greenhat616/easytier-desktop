//! Later launches of the app (topic#131 T2): each brings the window up, and a
//! share link or code among its arguments opens the join form prefilled.
//!
//! Launch arguments come from another process. They are only ever read as
//! share links or codes (`decode_share`), never as command-line switches,
//! file paths or configuration, and they are never logged: an invitation
//! carries the room password.
use super::UiController;
use crate::shell::MainView;
use etd_app::{simple::decode_share, ui_prefs::UiMode, window_tray::WindowInput};
use etd_ipc::platform::single_instance::{Guard, Primary};
use gpui_kit::App;

impl UiController {
    /// Serves later launches and applies this launch's own arguments. Keep
    /// the returned guard until the process ends. While the exit gate runs,
    /// later launches are told to wait and take over instead.
    pub fn serve_launches(&self, primary: Primary, own_args: &[String], cx: &mut App) -> Guard {
        let (tx, rx) = async_channel::unbounded::<Vec<String>>();
        let gate = self.exit_gate.clone();
        let guard =
            primary.serve(move |args| !gate.is_triggered() && tx.send_blocking(args).is_ok());
        self.open_invitation(own_args, cx);
        let ctrl = self.clone();
        cx.spawn(async move |cx| {
            while let Ok(args) = rx.recv().await {
                cx.update(|cx| {
                    ctrl.handle_window_input(WindowInput::ShowRequested, cx);
                    ctrl.open_invitation(&args, cx);
                });
            }
        })
        .detach();
        guard
    }

    /// The first share link or code among `args`, into the simple-mode join
    /// form. Other arguments, and links in professional mode, are ignored.
    fn open_invitation(&self, args: &[String], cx: &mut App) {
        let Some(text) = args.iter().find(|arg| decode_share(arg.trim()).is_ok()) else {
            return;
        };
        if self.model.read(cx).mode != Some(UiMode::Simple) {
            return;
        }
        let Some(handle) = self.active_window.borrow().map(|(_, handle)| handle) else {
            return;
        };
        let _ = handle.update(cx, |root, window, cx| {
            if let Ok(view) = root.downcast::<MainView>() {
                view.update(cx, |view, cx| {
                    view.simple_form.set_creating(false, window, cx);
                    view.simple_form.import_invitation(text, window, cx);
                    cx.notify();
                });
            }
        });
    }
}
