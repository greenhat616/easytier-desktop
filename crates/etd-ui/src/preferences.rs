//! Presentation of the shared app-layer preference types.
use crate::i18n::t;
use etd_app::ui_prefs::PreferencesError;
pub(crate) use etd_app::ui_prefs::ThemePreference;
use std::path::PathBuf;

pub(crate) enum PreferenceNotice {
    Unavailable,
    Failed(PreferencesError),
    Restored(PathBuf),
}

pub(crate) fn theme_label(choice: ThemePreference) -> &'static str {
    match choice {
        ThemePreference::FollowSystem => t!("theme.follow_system"),
        ThemePreference::Light => t!("theme.light"),
        ThemePreference::Dark => t!("theme.dark"),
    }
}
