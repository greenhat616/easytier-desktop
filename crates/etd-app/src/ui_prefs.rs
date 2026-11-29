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
#[serde(default, deny_unknown_fields)]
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
    /// Move a room name to the front without duplicates, keeping the latest ten.
    pub fn remember_room(&mut self, name: &str) {
        self.recent_rooms.retain(|room| room != name);
        self.recent_rooms.insert(0, name.to_owned());
        self.recent_rooms.truncate(RECENT_ROOMS_LIMIT);
    }
}

/// Local preference I/O. Errors never include file contents.
#[derive(Debug, thiserror::Error)]
pub enum PreferencesError {
    #[error("invalid UI preferences")]
    Invalid,
    #[error("unsupported UI preferences version {found}")]
    UnsupportedVersion { found: u32 },
    #[error("UI preferences I/O failed: {0}")]
    Io(#[from] io::Error),
}

const VERSION: u32 = 1;
const RECENT_ROOMS_LIMIT: usize = 10;

#[derive(Deserialize)]
struct FileVersion {
    // Version 0 is the legacy unversioned theme-only file.
    #[serde(default)]
    version: u32,
}

#[derive(Serialize)]
struct PreferencesDocument<'a> {
    version: u32,
    #[serde(flatten)]
    prefs: &'a UiPreferences,
}

fn parse(bytes: &[u8]) -> Result<UiPreferences, PreferencesError> {
    // Check the header separately, so an unsupported version is refused
    // even if its other fields no longer match our schema. This also refuses
    // duplicate or malformed version keys rather than guessing a version.
    let FileVersion { version } =
        serde_json::from_slice(bytes).map_err(|_| PreferencesError::Invalid)?;
    if version != 0 && version != VERSION {
        return Err(PreferencesError::UnsupportedVersion { found: version });
    }
    let mut document: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| PreferencesError::Invalid)?;
    document
        .as_object_mut()
        .ok_or(PreferencesError::Invalid)?
        .remove("version");
    let mut prefs: UiPreferences =
        serde_json::from_value(document).map_err(|_| PreferencesError::Invalid)?;
    prefs.recent_rooms.truncate(RECENT_ROOMS_LIMIT);
    Ok(prefs)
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
            Ok(bytes) => parse(&bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(UiPreferences::default()),
            Err(error) => Err(error.into()),
        }
    }

    /// Atomically replace the whole file, never truncate it in place. Refuse to
    /// overwrite malformed or unsupported preferences, preserving the original
    /// for recovery or a newer application.
    pub fn save(&self, prefs: &UiPreferences) -> Result<(), PreferencesError> {
        self.load()?;
        let mut prefs = prefs.clone();
        prefs.recent_rooms.truncate(RECENT_ROOMS_LIMIT);
        let directory = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(directory)?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer_pretty(
            &mut file,
            &PreferencesDocument {
                version: VERSION,
                prefs: &prefs,
            },
        )
        .map_err(|_| PreferencesError::Invalid)?;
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
        fs::write(&path, br#"{"theme":"dark"}"#).unwrap();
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
        assert_eq!(json.as_object().unwrap().len(), 10);
        assert_eq!(json["version"], VERSION);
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

    #[test]
    fn newer_or_unknown_files_are_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let store = UiPreferencesStore::new(&path);
        let future = br#"{"version":2,"theme":"future-theme","new_field":42}"#;
        fs::write(&path, future).unwrap();
        assert!(matches!(
            store.load(),
            Err(PreferencesError::UnsupportedVersion { found: 2 })
        ));
        assert!(matches!(
            store.save(&UiPreferences::default()),
            Err(PreferencesError::UnsupportedVersion { found: 2 })
        ));
        assert_eq!(fs::read(&path).unwrap(), future);

        for invalid in [
            br#"{"version":null}"#.as_slice(),
            br#"{"version":99,"version":1}"#,
            br#"{"version":1,"network_secret":null}"#,
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(matches!(
                store.save(&UiPreferences::default()),
                Err(PreferencesError::Invalid)
            ));
            assert_eq!(fs::read(&path).unwrap(), invalid);
        }
    }

    #[test]
    fn recent_rooms_keep_only_ten_most_recent_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiPreferencesStore::new(dir.path().join("ui-preferences.json"));
        let mut prefs = UiPreferences::default();
        for n in 0..12 {
            prefs.remember_room(&n.to_string());
        }
        assert_eq!(
            prefs.recent_rooms,
            (2..12).rev().map(|n| n.to_string()).collect::<Vec<_>>()
        );
        prefs.remember_room("5");
        assert_eq!(prefs.recent_rooms[0], "5");
        assert_eq!(
            prefs
                .recent_rooms
                .iter()
                .filter(|room| *room == "5")
                .count(),
            1
        );
        // Even if another caller sets the public list directly, save/load are bounded.
        prefs
            .recent_rooms
            .extend(["older1".into(), "older2".into()]);
        store.save(&prefs).unwrap();
        assert_eq!(
            store.load().unwrap().recent_rooms,
            prefs.recent_rooms[..RECENT_ROOMS_LIMIT]
        );
    }
}
