//! UI-independent application logic: state store, host launching, profiles,
//! window/tray state. No gpui, no OS bindings.
//!
//! Frozen interfaces (F0): `launcher`, `profiles`, `tray`. Everything else
//! is owned by A1.
pub mod launcher;
pub mod profiles;
pub mod tray;

pub mod bridge;
pub mod cleanup_report;
pub mod exit_gate;
pub mod launcher_session;
pub mod launcher_user;
pub mod notify;
pub mod pro;
pub mod profiles_toml;
pub mod reducer;
pub mod simple;
pub mod state;
pub mod ui_prefs;
pub mod window_tray;

pub use bridge::*;
pub use exit_gate::*;
pub use launcher::*;
pub use profiles::*;
pub use state::*;
pub use tray::*;
