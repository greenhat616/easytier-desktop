//! Secret-free, UI-only preferences stored atomically beside the profile library.
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// View selection; an unset preference means the first-run choice is pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UiMode {
    Simple,
    Pro,
}

/// Explicit override or system-selected UI language.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LanguagePreference {
    #[default]
    FollowSystem,
    #[serde(rename = "zh-CN")]
    ZhCn,
    En,
}

/// Explicit override or desktop-selected theme (compatible with the old file).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemePreference {
    #[default]
    FollowSystem,
    Light,
    Dark,
}

impl ThemePreference {
    /// Resolve the preference against the current OS appearance.
    pub fn is_dark(self, system_dark: bool) -> bool {
        match self {
            Self::FollowSystem => system_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

/// UI state only, never a network spec, share link or network credential.
/// Recent rooms are names, in most-recent-first order.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPreferences {
    pub mode: Option<UiMode>,
    /// Host instance id selected for simple mode; other instances are untouched.
    pub simple_instance: Option<uuid::Uuid>,
    pub language: LanguagePreference,
    pub theme: ThemePreference,
    pub launch_at_login: bool,
    /// UI choice; only the service host can restore a network at boot.
    pub reconnect_at_boot: bool,
    /// UI choice; session-form hosts always disconnect at UI exit.
    pub disconnect_on_exit: bool,
    pub member_notifications: bool,
    pub recent_rooms: Vec<String>,
}

impl UiPreferences {
    /// Move a room name to the front without retaining duplicate names.
    pub fn remember_room(&mut self, name: &str) {
        self.recent_rooms.retain(|room| room != name);
        self.recent_rooms.insert(0, name.to_owned());
    }
}

/// Local preference I/O. Errors never include file contents.
#[derive(Debug, thiserror::Error)]
pub enum PreferencesError {
    #[error("invalid UI preferences")]
    Invalid,
    #[error("UI preferences I/O failed: {0}")]
    Io(#[from] io::Error),
}

/// The sole writer of `ui-preferences.json`; synchronous filesystem operations.
#[derive(Debug, Clone)]
pub struct UiPreferencesStore {
    path: PathBuf,
}

impl UiPreferencesStore {
    /// Use an explicit file path (including for temporary test files).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Standard UI preferences file; `None` if no config directory is known.
    pub fn default_store() -> Option<Self> {
        crate::profiles_toml::TomlProfileStore::default_path()
            .map(|path| Self::new(path.with_file_name("ui-preferences.json")))
    }

    /// Missing files and older theme-only files use defaults for missing fields.
    pub fn load(&self) -> Result<UiPreferences, PreferencesError> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| PreferencesError::Invalid),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(UiPreferences::default()),
            Err(error) => Err(error.into()),
        }
    }

    /// Atomically replace the whole file, never truncate it in place. Refuse to
    /// overwrite malformed preferences, preserving the original for recovery.
    pub fn save(&self, prefs: &UiPreferences) -> Result<(), PreferencesError> {
        self.load()?;
        let directory = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(directory)?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer_pretty(&mut file, prefs).map_err(|_| PreferencesError::Invalid)?;
        file.write_all(b"\n")?;
        file.as_file().sync_all()?;
        file.persist(&self.path).map_err(|error| error.error)?;
        #[cfg(unix)]
        fs::File::open(directory)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_migration_and_atomic_replace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let store = UiPreferencesStore::new(&path);
        assert_eq!(store.load().unwrap(), UiPreferences::default());
        fs::write(&path, br#"{"theme":"dark","network_secret":null}"#).unwrap();
        let mut prefs = store.load().unwrap();
        assert_eq!(prefs.theme, ThemePreference::Dark);
        prefs.mode = Some(UiMode::Simple);
        prefs.simple_instance = Some(uuid::Uuid::new_v4());
        prefs.language = LanguagePreference::ZhCn;
        prefs.launch_at_login = true;
        prefs.reconnect_at_boot = true;
        prefs.disconnect_on_exit = true;
        prefs.member_notifications = true;
        prefs.remember_room("first");
        prefs.remember_room("second");
        prefs.remember_room("first");
        store.save(&prefs).unwrap();
        assert_eq!(store.load().unwrap(), prefs);
        assert_eq!(prefs.recent_rooms, ["first", "second"]);
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 9);
        assert!(json.get("network_secret").is_none());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn malformed_file_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        fs::write(&path, b"malformed").unwrap();
        let store = UiPreferencesStore::new(&path);
        assert!(matches!(
            store.save(&UiPreferences::default()),
            Err(PreferencesError::Invalid)
        ));
        assert_eq!(fs::read(path).unwrap(), b"malformed");
    }
}
