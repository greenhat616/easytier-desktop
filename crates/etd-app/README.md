# etd-app

UI-independent application logic for the desktop client (UI side, library). It holds the
state store the views bind to, reduces host snapshots and events into it, runs the
background tokio runtime that talks to the host, finds or starts a host, keeps the
user's profile library, and drives the window/tray state table and the exit sequence.
It has no `gpui` and no OS binding crates; `etd-ui` supplies those.

## Public surface

| Item | Purpose |
| --- | --- |
| `HostLauncher`, `HostTarget`, `LaunchError` (`launcher.rs`, frozen) | Find (`probe`) or start (`ensure`) a host of one form. |
| `Profile`, `ProfileStore`, `ProfileError` (`profiles.rs`, frozen) | The user's saved network configurations. |
| `TrayBackend`, `TrayMenu`, `TrayEvent`, `TrayIndicator`, `TrayError` (`tray.rs`, frozen) | Minimal tray surface; implemented in `etd-ui`. Not `Send`. |
| `StateStore`, `HostLink`, `InstanceCondition`, `Operation`, `Failure`, `AppServices` (`state.rs`) | The whole read model of the UI and its injected services. Failure preserves client errors or typed local causes for presentation. |
| `AppRuntime`, `AppBridge`, `UserCommand`, `BridgeConfig` (`bridge.rs`) | Background runtime and the UI's two channel ends. |
| `ExitGate`, `ExitSteps`, `ExitDeadlines`, `ExitReport` (`exit_gate.rs`) | The single exit path. |
| `window_tray::{WindowTray, TrayDriver, tray_counts}` | Window/tray state machine, tray driver and unlocalized tray counts. |
| `launcher_user::LocalHostLauncher` | Real launcher: installed service or spawned user host. |
| `profiles_toml::TomlProfileStore` | Real profile store (TOML file). |
| `ui_prefs::{UiPreferences, UiPreferencesStore}` | Secret-free UI preferences, atomic JSON replacement. |
| `simple::{SimpleView, RoomShare}` | Simple-mode spec projection and merge, room preset and invitation codecs. |
| `simple::room::{RoomDraft, InviteLink, remember_connected_room}` | Generate or import a room, prepare a temporary invite and remember successful joins without credentials. |
| `simple::vm::{SimpleVm, pick_simple_instance, simple_host_mode, quit_disconnect}` | Simple room state, actions, selection and exit policy. |
| `simple::diagnose::{diagnose, DiagnosisReport}` | Read-only ordered connection diagnosis from one verified snapshot; stops at the first blocker and never probes. |
| `simple::public_nodes` | Explicit HTTPS public-directory loads when a source is configured (currently unset), bounded paging/parsing and a read-only picker state; no room data is sent, no background polling or automatic connection. |
| `simple::tray_model::SimpleTrayModel` | Selected room status/IP, aggregate indicator and localized menu fields. |
| `pro::vm::{ProVm, AdminGuard, PurgeConfirmation}` | Professional navigation, state and capability-driven actions; confirmations bound to the current verified host connection and revision; the bridge forwards its observed connection to the client for transport-pinned administrative sends. |
| `pro::fields::{FIELDS, FieldRow, FieldState}` | Eleven-group configuration registry, with stable field labels, contract locks, host/core capabilities and rejection mapping. |
| `pro::telemetry` / `pro::tray_model::ProTrayModel` | Bounded log and throughput buffers, admin read states, and professional tray rows. |
| `pro::toml_transfer` | Host-built portable TOML previews; raw `TomlInput` is transient, redacted and cleared on drop (best effort), safe error coordinates are typed, explicit typed patch presence retained, stopped-instance commit with pinned receipt-only recovery, fixed-schema export with omissions. |
| `pro::timeline` | Bounded redacted kernel timeline on the exact running profile, independent cursor and explicit retention/epoch/host/reset gaps. |
| `pro::runtime` | Local non-live classifications (not host-validated; no write-only values sent), typed preview availability and read-only host validation for a proven live field; one-shot live confirmation bound to revision/epoch/session and exact running-core proof, receipt-only recovery and realization readback; saved/effective console levels. |
| `pro::diagnostics::{DiagnosticWatch, DiagnosticKind, diagnostic_available}` | Explicit Batch C query subscriptions tied to the verified connection, role, exact running core and epoch. Typed availability reasons explain why a view cannot query; retry a failed inventory with LoadCores. Per-kind results retain partial-source metadata and mark the last good sample stale after a transient failure; refusals pause that kind and clear the sample. |
| `notify::node_list_diff` | Member arrivals and departures between successful queries. |

`lib.rs`, `Cargo.toml` and the three frozen modules belong to the `freeze-v1` interface
set: change them only through an approved change request (see
[Frozen interfaces](../../docs/development/workflow.md#frozen-interfaces)).

## Dependencies and boundaries

- **Used by:** `etd-ui` (normal), `etd-testkit` (normal; fakes of the frozen traits).
- **Depends on:** `etd-client`, `etd-contract`, `etd-ipc`; `etd-testkit` as a
  dev-dependency only.
- **Must not depend on:** `etd-core-easytier` or any `easytier*` crate, anywhere in its
  closure (rule 1); system binding crates such as `windows*`, `nix`, `libc` (rule 2).
  Checked by `cargo xtask check-boundaries`, see
  [`../../xtask/README.md`](../../xtask/README.md).

## Key modules

| Module | Responsibility |
| --- | --- |
| `state` | `StateStore`, instance conditions ("cut, unconfirmed" is never folded into "stopped"), `Secret` / `SecretInput`, `SUGGESTED_LISTENERS`. |
| `reducer` | Pure functions: snapshot, event and connection changes into the store. Events apply strictly in cursor order; duplicates are dropped; a gap, a different host run or a host resync request marks the store stale and asks for a new snapshot. |
| `bridge` (+ `request`, `tasks`) | Background actor, one host session at a time, mutation queue, lost-reply recovery, query polling, profile writer. |
| `exit_gate` | Ordered exit with per-step deadlines. |
| `window_tray` | Window/tray state table, tray summary and menu, `TrayDriver`. |
| `launcher_user` | `LocalHostLauncher`, service and user-host configuration, spawner. |
| `profiles_toml` | Versioned TOML profile library with atomic replace and migration. |
| `ui_prefs` | UI mode, selected simple instance, language, theme, switches and recent room names. |
| `simple` | Merge displayed fields without changing hidden professional settings; online preset for new rooms only; official and EasytierGame invitation formats. |
| `simple::vm` / `simple::tray_model` | Pure simple-mode presentation, other running IDs, hidden-setting count, member availability, tray and exit intent. |
| `notify` | Peer-id based node list changes, excluding self and ignoring unavailable samples. |

### gpui <-> tokio bridge

`AppRuntime::start` builds a multi-thread tokio runtime (2 workers) and drives it from
its own thread (`etd-tokio`). The UI never enters a tokio context and no task is shared
between executors. The UI holds an `AppBridge`: `commands` (unbounded `async-channel`
of `UserCommand`) and `states` (bounded to one value, the latest `StateStore`; a slow
reader skips intermediate states). All state lives in one actor that never waits on the
host: each host call runs in its own task and reports back as a message.

Mutations are sent one at a time, each with the revision the store showed when it was
sent. A revision conflict is reported, never retried with a newer revision. A request
whose reply was lost is looked up by request id (up to `recovery_attempts`) and is only
ever resent unchanged, so it takes effect at most once. When a user host vanishes, the
actor starts it again from reconnect attempt `relaunch_after` (default 2).

Simple-mode `ConnectSimple` holds the user's password in memory while an
explicitly selected service or elevated session connects. It waits for the
host's current synchronized snapshot before enqueuing one running Apply. A new
room uses the gaming preset; an existing stopped room merges only displayed
settings. An active room is never restarted by a late join, and switching
away from an active session-form host is refused so unrelated networks are
not stopped by dropping its lease. A failed handshake, cancelled elevation,
or exit discards the pending join. A typed join failure explains when the
requested settings were not applied. Installing the service while a selected
room is active on an elevated session leaves that room controllable there.
`WatchMembers(Some(id))` remembers the visible room even before a host exists,
polls nodes only every three seconds while it is ready, and re-arms across
host sessions; `None` cancels the intent and task, and late results are ignored.
`confirm_stop_other_networks` captures the named other rooms and their host
connection before confirmation. `StopOtherNetworks` revalidates the same
connection, host run, synchronized snapshot, role, serving phase and each
named room before queueing and again before dispatch, never adding rooms.

Professional `Watch(Some(id))` polls the visible network's supported queries,
clearing data on selection, generation or connection changes. Traffic rates are
derived from adjacent cumulative samples and their timestamps, never persisted;
query gaps preserve recent history and break the plotted line. Epoch changes,
counter resets, selection and connection changes clear the history.
Non-advancing host timestamps fall back to local monotonic time. `WatchLogs`
follows the visible host or network log, retaining at most 500 host-redacted
lines; switching tabs or disconnecting cancels the previous stream and discards
late results. Log text is excluded from Debug output.
The event page can show `session_notices` for the current host session,
independently of the short banner queue.
The `session_exits` history retains the last 200 timestamped exit events
in stream order (including repeated exits from one instance); it is also
available on `ProVm` and excluded from Debug output and persistence.

`LoadCores` and `LoadAllowList` distinguish idle, loading, loaded and failed
states. The three administration mutations share the ordinary receipt/revision
queue, but require an `AdminGuard` captured before confirmation and revalidated
before enqueue and dispatch. Access-list writes also require the loaded list's
revision. Purge requires a `PurgeConfirmation` produced after the UI's second
confirmation. A reconnect invalidates the confirmation; a lost receipt may be
looked up, never replayed on a changed connection or host run.

### Exit gate

Every exit path goes through `ExitGate::run`, on the UI executor, before the toolkit is
told to quit. The order is fixed and runs once:

1. **Settle instances**: apply commands already queued, wait for pending requests and
   profile writes, then give the lease back to a session-form host (user or elevated
   session) with the requested `LeaseRelease`. For a simple room on a service,
   `DisconnectSimpleOnExit` orders the selected simple-owned room's stop after
   any pending Apply when disconnect-on-exit is enabled. A pre-existing
   professional room is not stopped just because it is selected in Simple mode.
2. **Stop subscriptions**: cancel the event stream and query polling tasks.
3. **Stop the tokio runtime** and join its thread without blocking the caller.
4. **Quit the UI** (the caller's closure removes the tray icon and quits).

Default deadlines are 2.5 s, 0.5 s and 1.5 s, so an exit stays under five seconds. A
failed or late step is recorded in the `ExitReport` and never stops the following steps.

### Window and tray state table

| Input | Shown, tray | Shown, no tray | Hidden |
| --- | --- | --- | --- |
| Close requested | close, hidden | keep window | nothing |
| Window gone (current generation) | hidden | reopen | nothing |
| Window gone (old generation) | nothing | nothing | nothing |
| Show / icon / "open" | focus | focus | open (new generation) |
| Tray lost | no tray | nothing | open (new generation) |
| Exit | begin exit | begin exit | begin exit |

Closing the window is not exiting. Every window has a generation, so a late "gone"
report for an older window changes nothing. The tray counts as unavailable until an
icon is installed, so the first window always opens. Once exit began every input is
ignored. The host link is not an input: losing the host leaves window and tray alone.

### User-host launcher

`LocalHostLauncher::probe` returns the service when it answers or its binary is
installed, else a user host that already answers; it starts nothing. `ensure(User)`
spawns `etd-host run --mode user` as the current user (null stdio, `CREATE_NO_WINDOW`
on Windows, not killed when the UI drops it; it ends through its lease) and waits up to
20 s for it to answer. Its endpoint is `\\.\pipe\easytier-desk-user-<SID>` on Windows
and `host.sock` in the user's runtime directory on Linux and macOS. A host counts as
reachable only after the connector verified the server process; if something else
answers, nothing is started and nothing is sent. `ensure(Service)` never installs:
`LaunchError::NotInstalled` lets the UI offer installation. The elevated-session form
returns `LaunchError::Unsupported` (planned).

### Profiles and secrets

`TomlProfileStore` keeps `profiles.toml` in the user's configuration directory
(`TomlProfileStore::default_path`). Schema version 1 is used for legacy-only
profiles; an unversioned file is
migrated on load and rewritten on the next save; a newer or unparsable file is never
overwritten. Saves write a temporary file in the same directory and rename it into
place. Network secrets are not persisted by the UI: the stored layout has no secret
field, `SecretFreeSpec` and `scrub_secret` remove it before anything is kept, the
reducer drops any secret a snapshot carries, and `Secret`'s `Debug` output is masked.
A secret only travels to the host inside an Apply, as `SecretInput::Set`.
The professional editor separates 1.1 key and credential choices into
`ExtendedSecretInputs`; the actor checks explicit understood capabilities against
the synchronized Welcome and current exact core inventory before injecting them
into the wire request. Neither the clean spec nor the saved profile carries them.
Batch B ACL declaration secrets are write-only choices keyed by exact group name;
retaining one requires the current matching declaration identity and source.
Batch B writes require contract 1.2 and explicit understood markers. Rows still
present in the next configuration require proof from both Welcome and the matching
profiled core. A cleared row needs only the marker, even if support was withdrawn.
Simple-mode edits preserve those rows and refuse replacement if that proof cannot
be established. A pending inventory read defers that edit and its same-network
jobs, not independent mutations.

The WireGuard device-configuration action captures the current verified administrator,
running instance epoch, active profiled core and device declaration. The result is
returned through a disposable one-shot receiver, never through the state store or
operation history. Its configuration wrapper masks Debug output, is not Clone
or serializable, and best-effort clears owned initialized bytes on drop, including
a canceled one-shot delivery. Explicit export transfers ownership and clearing
responsibility to the caller; transport and allocator copies are not guaranteed wiped.
Stale sessions or lost replies yield at most the metadata receipt;
manual retry is receipt lookup only. Server-key replacement confirms a stopped
instance, its current key generation and revision. The host remains responsible for
proving that reclaim is complete.

`UiPreferencesStore` owns the separate, versioned `ui-preferences.json` file,
including the existing theme preference. It atomically replaces the file and
loads a missing file or an older theme-only file using defaults. Recent rooms
store only the ten most recent names, not passwords or invitations. Field
updates hold an exclusive lock on a persistent sidecar while reading and
replacing the current document. Explicit recovery copies a malformed file or
one with unknown fields to a unique `.bad` backup before publishing defaults.
Files with an unsupported version are preserved by current writers. Older theme-only
binaries do not honor the lock or version check and can overwrite the shared file.

The startup reconnect preference keeps its legacy serialized name
`reconnect_at_boot` but means reconnect the last selected room when the UI
opens. `startup_join_action` requires a verified synchronized privileged host
and an existing stopped instance. The actor rechecks before dispatching
`SetDesired(Running)` only; a disappeared room is quietly skipped and no
`Apply` is constructed, even if the room vanishes after the UI selects it.
It never creates a new room from a secret-free profile. A per-connection host
may first require one authorization prompt. The service independently restores
instances left desired Running.

`SimpleView::merge` takes the latest host snapshot and the write-only password
input; an empty input keeps the host's existing secret. A room rename updates
both network and display names, but other edits preserve a custom display name.
`create_spec` applies the gaming preset only when creating an instance. Invitation
values are temporary,
not part of the preferences or profile schemas. The official `comp_cfg` codec
uses zlib and unpadded Base64URL of field-number JSON; the EasytierGame decoder
uses standard Base64 of URI-encoded JSON. Both import only room, password and
server fields, and reject oversized payloads, unsupported endpoints, userinfo,
and room names longer than 256 Unicode characters or containing control or bidi
formatting characters.

`simple::room` generates independent 64-bit grouped room names and UUID-v4
passwords (122 random bits), preserving server and option choices. Its import
updates only room identity and servers, keeping the local hostname and
options. `InviteLink` masks the
entire URL in Debug and cannot be serialized. An invitation needs an explicit
in-memory password; a snapshot or preference cannot recover it. After a
successful join, `remember_connected_room` copies only the name of the selected
ready room from the synchronized privileged host, using the existing ten-name
list. Call it inside `UiPreferencesStore::update` to persist only that field.

`RoomDraft::into_connect` reuses a selected ID only when its verified current
snapshot has the same room name and server list. A passwordless invitation also
requires an open room. If the selected room is protected, the app creates a new
ID with the game preset and an explicit clear-secret operation. Capture `RoomSwitch::begin`
before changing the selected ID, then call `finish` inside the atomic
preferences update when the new simple-created Apply is accepted. It records
the ownership marker (`simple_owned_instance`; missing in legacy files) and
provides a session-bound `RetireSimpleRoom` command only if the previous
selection was simple-created and is desired and observed stopped. Pro-owned
rooms are unlinked, never removed. The actor rechecks the exact accepted
create request, verified connection generation, role and stopped old ID
before enqueueing and dispatching the retirement.
The retirement is deliberately one-shot: a previous room that cannot be
proved stopped on the matching connection remains in the professional list;
there is no automatic retry against a later host or state. The actor checks
the selected room identity again before Apply preparation and dispatch; a
room changed elsewhere is refused instead of merging the wrong secret or
hidden settings. `RoomSwitch::is_abandoned` detects a failed or superseded
creation after its command has been processed.

Contract 1.1 profiles keep the full non-secret configuration and use schema
version 2 only if an extended row is active. Secure-mode sources and managed
credential metadata survive a round trip; public/private keys and credential
secrets and URI userinfo never enter the profile library or the state store.
A simple-mode edit declares the rows it carries through from the latest complete
snapshot.
Contract 1.2 Batch B rows (ACL, WireGuard device metadata and DNS) use profile
version 3, including explicitly present empty messages. Versions 1 and 2 remain
readable and are used when no Batch B row is present. ACL declaration secrets,
portal key-generation hints and one-time device configuration are never stored.
The concrete TOML export returns a notice that URI credentials are omitted,
even when its input was already redacted. Imports never recreate userinfo;
an unchanged endpoint on an existing instance retains its host-stored
credentials, but a new instance or changed endpoint has none unless supplied.

## Testing

```sh
cargo nextest run -p etd-app
```

All tests are unprivileged and use fakes from `etd-testkit`; none touch the real host.

- `tests/bridge.rs`: the runtime driven only through the two channels and the exit gate.
- `tests/real_client.rs`: the runtime with the real gRPC client against the scripted
  in-memory contract server.
- `tests/reducer.rs`: snapshot and event reduction, ordering and resync.
- `tests/exit_gate.rs`: exit order, deadlines, run-once.
- `tests/window_tray.rs`: the state table, plus proptest convergence under reordered
  events.
- `tests/simple_vm.rs`: simple lobby states, host choice, selected room and
  member/tray projections; bridge fake tests check join and quit ordering.
- `tests/pro_vm.rs`: professional state table, navigation, field capabilities,
  throughput and tray toggles; bridge fake tests check logs and admin guards.
- `tests/launcher.rs`: probe and ensure with scripted connectors and processes.
- `tests/profiles.rs`: atomic replace, migration, never losing the original (proptest).

See also [`../etd-ui/README.md`](../etd-ui/README.md) and
[`../../docs/testing/README.md`](../../docs/testing/README.md).
