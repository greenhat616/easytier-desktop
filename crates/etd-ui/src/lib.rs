//! Desktop UI (`etd-ui`, package U1) built on `gpui-kit`, `tray-icon`, and `muda`.
//!
//! All views bind strictly to [`etd_app::StateStore`] and dispatch [`etd_app::UserCommand`]
//! through [`etd_app::AppBridge`]. Network secrets are never stored locally and are scrubbed
//! from the editor immediately after submission.

rust_i18n::i18n!("locales", fallback = "en");

pub mod assets;
pub mod composition;
pub mod gallery;
pub mod i18n;
pub mod kit;
pub mod pages;
mod preferences;
pub mod shell;
pub mod theme;
pub mod tray;
pub mod views;
pub mod vm;

pub use pages::editor;
pub use shell::controller;
pub use vm::model;

pub use composition::{
    ElevatedAwareLauncher, LocalGrpcClientFactory, PlatformServiceInstaller,
    PlatformSessionCleaner, ServiceInstaller, SessionCleaner, build_local_services,
    default_profile_store, is_process_elevated, ui_elevation,
};
pub use controller::{ExitHook, UiController};
pub use editor::{NetworkEditorState, SecretMode};
pub use model::{DetailTab, InstallStatus, Section, UiModel};
pub use shell::MainView;
pub use tray::NativeTrayBackend;
