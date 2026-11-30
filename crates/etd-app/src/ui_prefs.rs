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
    /// The selected room was created by simple mode. Legacy preferences and
    /// rooms taken over from professional mode have no ownership marker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simple_owned_instance: Option<uuid::Uuid>,
    pub language: LanguagePreference,
    pub theme: ThemePreference,
    pub launch_at_login: bool,
    /// Reconnect the last selected room when the app opens. The serialized
    /// legacy field name is retained; this does not change host boot policy.
    pub reconnect_at_boot: bool,
    /// UI choice; session-form hosts always disconnect at UI exit.
    pub disconnect_on_exit: bool,
    pub member_notifications: bool,
    pub recent_rooms: Vec<String>,
}

/// One step of the opt-in startup reconnect. A session host must be opened
/// first so a missing remembered instance never creates a passwordless room.
#[derive(Debug, Clone, PartialEq)]
pub enum StartupJoinAction {
    Wait,
    Skip,
    OpenHost(crate::UserCommand),
    Join(crate::UserCommand),
}

/// Plan an app-start reconnect from the verified host snapshot, not a saved
/// password or incomplete profile. `host_requested` prevents repeat prompts.
pub fn startup_join_action(
    store: &crate::StateStore,
    selected: Option<&etd_contract::InstanceId>,
    host: Option<etd_contract::HostMode>,
    host_requested: bool,
) -> StartupJoinAction {
    use crate::{
        HostLink, SyncState, UserCommand,
        simple::vm::{can_control, privileged_host},
    };
    use StartupJoinAction::{Join, OpenHost, Skip, Wait};
    use etd_contract::{HostMode, HostPhase};
    let Some(id) = selected else {
        return Skip;
    };
    let Some(host) = host.filter(|mode| privileged_host(*mode)) else {
        return Wait;
    };
    if store.unverified_host.is_some()
        || store.session_host_exited
        || store.simple_connecting.is_some()
    {
        return Skip;
    }
    match store.link {
        HostLink::Connected => {
            if store.sync != SyncState::Synced {
                return Wait;
            }
            if store
                .negotiated
                .as_ref()
                .is_none_or(|n| n.host_mode != host)
            {
                // Do not abandon any already connected host on startup.
                return Skip;
            }
            if store.phase == HostPhase::SelfCheck {
                return Wait;
            }
            if store.phase != HostPhase::Serving || !can_control(store) {
                return Skip;
            }
            if check_startup_room(store, id, host).is_err() {
                return Skip;
            }
            Join(UserCommand::StartRememberedRoom {
                host,
                instance: id.clone(),
            })
        }
        HostLink::NoHost | HostLink::Idle | HostLink::Closed => {
            if host == HostMode::Service || host_requested {
                return Wait;
            }
            if store
                .profiles
                .iter()
                .any(|profile| &profile.instance_id == id)
            {
                OpenHost(UserCommand::Connect(host))
            } else if store.link == HostLink::NoHost {
                Skip
            } else {
                Wait
            }
        }
        HostLink::Launching(_) | HostLink::Connecting => Wait,
        _ => Skip,
    }
}

/// A startup attempt is deliberately dropped, not surfaced as a manual-join
/// error, when the remembered room or its verified host is no longer eligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupReconnectRefusal {
    RoomGone,
    NotEligible,
}

pub(crate) fn check_startup_room(
    store: &crate::StateStore,
    id: &etd_contract::InstanceId,
    host: etd_contract::HostMode,
) -> Result<(), StartupReconnectRefusal> {
    use crate::{
        HostLink, InstanceCondition, SyncState,
        simple::vm::{can_control, privileged_host},
    };
    use StartupReconnectRefusal::{NotEligible, RoomGone};
    use etd_contract::{Desired, HostPhase};
    if !privileged_host(host)
        || store.link != HostLink::Connected
        || store.sync != SyncState::Synced
        || store.phase != HostPhase::Serving
        || !can_control(store)
        || store.unverified_host.is_some()
        || store.session_host_exited
        || store.simple_connecting.is_some()
        || store
            .negotiated
            .as_ref()
            .is_none_or(|n| n.host_mode != host)
    {
        return Err(NotEligible);
    }
    let entry = store.instance(id).ok_or(RoomGone)?;
    if entry.condition() != InstanceCondition::Stopped
        || entry.desired_state() != Desired::Stopped
        || entry
            .desired
            .as_ref()
            .and_then(|d| d.spec.as_ref())
            .is_none()
    {
        return Err(NotEligible);
    }
    Ok(())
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
    #[error("could not finish resetting preferences; original saved at {backup}: {source}")]
    ResetAfterBackup { backup: PathBuf, source: io::Error },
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

/// Writes `ui-preferences.json` using synchronous filesystem operations.
/// Locking and version checks coordinate upgraded writers only. Older theme-only
/// binaries can still overwrite the shared file without observing either rule.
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
        match self.read_bytes()? {
            Some(bytes) => parse(&bytes),
            None => Ok(UiPreferences::default()),
        }
    }

    fn read_bytes(&self) -> io::Result<Option<Vec<u8>>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Atomically replace the whole file, never truncate it in place. Refuse to
    /// overwrite malformed or unsupported preferences, preserving the original
    /// for recovery or a newer application.
    pub fn save(&self, prefs: &UiPreferences) -> Result<(), PreferencesError> {
        let _lock = self.lock_writer()?;
        self.load()?;
        self.write(prefs)
    }

    /// Change only the requested fields of the latest supported document.
    pub fn update(&self, change: impl FnOnce(&mut UiPreferences)) -> Result<(), PreferencesError> {
        let _lock = self.lock_writer()?;
        let mut prefs = self.load()?;
        change(&mut prefs);
        self.write(&prefs)
    }

    /// Recover only a currently invalid document. A stale reset offer leaves a
    /// repaired or missing file alone; a future schema is always refused.
    pub fn reset_corrupt(&self) -> Result<Option<PathBuf>, PreferencesError> {
        let _lock = self.lock_writer()?;
        let Some(bytes) = self.read_bytes()? else {
            return Ok(None);
        };
        match parse(&bytes) {
            Ok(_) => return Ok(None),
            Err(PreferencesError::Invalid) => {}
            Err(error) => return Err(error),
        }

        let defaults = self.prepare(&UiPreferences::default())?;
        let backup = self.back_up(&bytes)?;
        self.publish_reset(defaults, backup).map(Some)
    }

    fn back_up(&self, original: &[u8]) -> io::Result<PathBuf> {
        let mut file = tempfile::NamedTempFile::new_in(self.directory())?;
        file.write_all(original)?;
        file.as_file().sync_all()?;
        let mut path = self.path.with_added_extension("bad");
        loop {
            match file.persist_noclobber(&path) {
                Ok(_) => return Ok(path),
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    file = error.file;
                    path = self
                        .path
                        .with_added_extension(format!("{}.bad", uuid::Uuid::new_v4()));
                }
                Err(error) => return Err(error.error),
            }
        }
    }

    fn publish_reset(
        &self,
        defaults: tempfile::NamedTempFile,
        backup: PathBuf,
    ) -> Result<PathBuf, PreferencesError> {
        // Commit the backup directory entry before replacing the original.
        if let Err(source) = self.sync_directory().and_then(|()| self.publish(defaults)) {
            return Err(PreferencesError::ResetAfterBackup { backup, source });
        }
        Ok(backup)
    }

    fn directory(&self) -> &Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    fn lock_writer(&self) -> Result<fs::File, PreferencesError> {
        fs::create_dir_all(self.directory())?;
        // Never unlink the sidecar: replacing a locked inode could let a
        // second process acquire an independent lock on the new file.
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.path.with_added_extension("lock"))?;
        file.lock()?;
        Ok(file)
    }

    fn write(&self, prefs: &UiPreferences) -> Result<(), PreferencesError> {
        self.publish(self.prepare(prefs)?)
            .map_err(PreferencesError::Io)
    }

    fn prepare(&self, prefs: &UiPreferences) -> Result<tempfile::NamedTempFile, PreferencesError> {
        let mut prefs = prefs.clone();
        prefs.recent_rooms.truncate(RECENT_ROOMS_LIMIT);
        let directory = self.directory();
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
        Ok(file)
    }

    fn publish(&self, file: tempfile::NamedTempFile) -> io::Result<()> {
        file.persist(&self.path).map_err(|error| error.error)?;
        self.sync_directory()
    }

    fn sync_directory(&self) -> io::Result<()> {
        #[cfg(unix)]
        fs::File::open(self.directory())?.sync_all()?;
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
        assert!(path.with_added_extension("lock").is_file());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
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
    fn simultaneous_updates_keep_independent_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let start = std::sync::Barrier::new(3);
        std::thread::scope(|threads| {
            for dark in [false, true] {
                let store = UiPreferencesStore::new(&path);
                let start = &start;
                threads.spawn(move || {
                    start.wait();
                    store
                        .update(|prefs| {
                            if dark {
                                prefs.theme = ThemePreference::Dark;
                            } else {
                                prefs.remember_room("room");
                            }
                        })
                        .unwrap();
                });
            }
            start.wait();
        });
        let prefs = UiPreferencesStore::new(path).load().unwrap();
        assert_eq!(prefs.theme, ThemePreference::Dark);
        assert_eq!(prefs.recent_rooms, ["room"]);
    }

    #[test]
    fn reset_preserves_each_invalid_file_and_refuses_other_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let store = UiPreferencesStore::new(&path);
        let mut backups = Vec::new();
        for data in ["bad json", r#"{"version":1,"unknown":true}"#] {
            fs::write(&path, data).unwrap();
            assert!(matches!(
                store.update(|_| panic!("cannot edit corrupt preferences")),
                Err(PreferencesError::Invalid)
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), data);
            let backup = store.reset_corrupt().unwrap().unwrap();
            assert_eq!(backup.extension().unwrap(), "bad");
            backups.push((backup, data));
            assert_eq!(store.load().unwrap(), UiPreferences::default());
            assert!(store.reset_corrupt().unwrap().is_none());
        }
        assert_ne!(backups[0].0, backups[1].0);
        for (backup, data) in backups {
            assert_eq!(fs::read_to_string(backup).unwrap(), data);
        }
        let newer = r#"{"version":2,"theme":"future"}"#;
        fs::write(&path, newer).unwrap();
        assert!(matches!(
            store.update(|_| panic!("cannot edit future preferences")),
            Err(PreferencesError::UnsupportedVersion { found: 2 })
        ));
        assert!(matches!(
            store.reset_corrupt(),
            Err(PreferencesError::UnsupportedVersion { found: 2 })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
    }

    #[test]
    fn existing_backup_is_preserved_on_name_collision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let occupied = path.with_added_extension("bad");
        fs::write(&occupied, b"prior recovery").unwrap();
        fs::write(&path, [0xff, 0x00]).unwrap();
        let store = UiPreferencesStore::new(&path);
        let backup = store.reset_corrupt().unwrap().unwrap();
        assert_ne!(backup, occupied);
        assert_eq!(fs::read(occupied).unwrap(), b"prior recovery");
        assert_eq!(fs::read(backup).unwrap(), [0xff, 0x00]);
        assert_eq!(store.load().unwrap(), UiPreferences::default());
    }

    #[test]
    fn failed_default_publication_reports_the_completed_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-preferences.json");
        let store = UiPreferencesStore::new(&path);
        let original = b"original bytes";
        fs::write(&path, original).unwrap();
        let defaults = store.prepare(&UiPreferences::default()).unwrap();
        let backup = store.back_up(original).unwrap();
        // Simulate a publication failure after the full backup was committed.
        fs::remove_file(defaults.path()).unwrap();
        let error = store.publish_reset(defaults, backup.clone()).unwrap_err();
        assert!(
            matches!(error, PreferencesError::ResetAfterBackup { backup: reported, .. } if reported == backup)
        );
        assert_eq!(fs::read(backup).unwrap(), original);
        assert_eq!(fs::read(&path).unwrap(), original);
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
