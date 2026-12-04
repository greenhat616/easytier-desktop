# etd-ui

The desktop UI of EasyTier Desktop (UI side; binary `etd-ui` plus a library). It is built
on GPUI through `gpui-kit` 0.11 (features `component`, `assets`, `x11`, `gpui-fast`) with
a native tray from `tray-icon` + `muda`. All views bind to `etd_app::StateStore` and send
`etd_app::UserCommand`s through `etd_app::AppBridge`; the UI never talks to the host
itself and never starts a kernel. Visual design is in progress: this README describes
what exists today.

When a public-directory source is configured, the simple server settings and lobby
identity fields can open a picker; loading, empty and failure states leave manual
server entry available.
Selecting a row appends its URI to the in-memory server list. The source is currently
unset; both entry points are hidden until a working official directory is configured.

## Running

```sh
cargo run -p etd-ui
```

The binary looks for `etd-host` next to its own executable (to start a user host or to
run the service installer) and for an installed service host at the platform's
protected install directory. Start-up wiring in `src/main.rs`:

0. `single_instance::acquire` (etd-ipc): a later launch hands its arguments to the
   running window and exits here. The running window comes to the front, and a
   share link or code among the arguments opens the simple-mode join form prefilled
   (`UiController::serve_launches`, `shell/controller/launch.rs`). Arguments are
   only read as share links or codes, never as switches or paths, and never logged.
   The installers register the `easytierpp://` URL scheme to start the app with the
   link as its argument (`easytierpp://join?cfg=...`, the official link's payload).
1. `build_local_services()`: real gRPC client factory (`GrpcHostClient` over
   `LocalConnector`), `LocalHostLauncher` wrapped in `ElevatedAwareLauncher`, and
   `TomlProfileStore` at its default path.
2. `AppRuntime::start` puts tokio on its background thread (see
   [`../etd-app/README.md`](../etd-app/README.md)).
3. GPUI runs with `QuitMode::Explicit` and `FluentAssets`; `theme::init` installs the
   Fluent theme; `UiController::start` opens the first window and installs the tray.
   Every exit runs `etd_app::ExitGate` (with `LeaseRelease::StopInstances`) before
   `cx.quit()`.

## Public surface

| Item | Purpose |
| --- | --- |
| `UiController`, `ExitHook` | Main-thread coordinator: bridge, `WindowTray`, `TrayDriver`, exit gate, window generations, service installation. |
| `MainView` | Routes first run and both modes. The professional pane lists networks, system pages and settings. |
| `UiModel`, `Section`, `DetailTab`, `InstallStatus` | GPUI entity wrapping the latest `StateStore` plus view-only selection. |
| `NetworkEditorState`, `SecretMode` | Network configuration editor. |
| `NativeTrayBackend` | `etd_app::TrayBackend` over `tray-icon` + `muda`. |
| `build_local_services`, `LocalGrpcClientFactory`, `ElevatedAwareLauncher` | Composition root. |
| `ServiceInstaller`, `PlatformServiceInstaller` | Runs `etd-host install --allow-user <SID or UID>` when the user accepts the offer. |
| `assets::FluentAssets`, `theme::{init, install_palette}` | Icons and theme. |

`lib.rs` and `Cargo.toml` are part of the `freeze-v1` interface set.

### Logs and panics

`src/logging.rs` sends `tracing` output (filter from `RUST_LOG`, default `info`) to
`etd-ui.log` in the per-user local data directory, which never roams:

| Platform | Folder |
| --- | --- |
| Windows | `%LOCALAPPDATA%\EasyTierDesk\data\logs` |
| macOS | `~/Library/Application Support/EasyTierDesk/logs` |
| Linux | `$XDG_DATA_HOME/easytierdesk/logs` (default `~/.local/share/easytierdesk/logs`) |

A file is rotated before a write would take it past 1 MiB; the current file and four
older ones (`etd-ui.log.1`, newest, to `.4`) are kept, so the folder stays under about
5 MiB. A panic hook writes the panic message, the thread name and a captured backtrace
to the same file synchronously, then runs the default hook. A debug build also logs to
stdout; a release build (no console on Windows) logs to stdout only if the folder cannot
be opened. No network secret reaches these events: the store strips it from every spec,
and the host redacts its own errors. Panic messages are written as they are. There is
an "Open log folder" entry in S4 that opens this directory in the desktop file manager.

## Dependencies and boundaries

- **Used by:** nothing in the workspace (top of the UI side).
- **Depends on:** `etd-app`, `etd-client`, `etd-contract`, `etd-ipc`, `etd-sysfx-os`
  (elevation check, installed host directory, Windows appearance and DWM calls);
  `directories` for the log folder;
  `etd-testkit` as a dev-dependency only.
- **Must not depend on:** `etd-core-easytier` or any `easytier*` crate anywhere in its
  closure (rule 1), nor directly on system binding crates such as `windows*`, `nix` or
  `libc` (rule 2); OS calls go through `etd-sysfx-os`. See
  [`../../xtask/README.md`](../../xtask/README.md).

## Key modules

| Module | Responsibility |
| --- | --- |
| `main.rs` | Binary entry point, wiring described above. |
| `logging` (binary) | Rotated log file and panic hook (above). |
| `composition` | Production services; elevation-aware launcher (an elevated UI refuses to start a user host and offers the service instead); platform service installer. |
| `shell/controller.rs` | `UiController`: applies `WindowAction`s, pumps tray events, runs the exit gate. When GPUI quits without our exit command (logoff or shutdown; on macOS also Quit from the Dock), its quit hook runs the gate with `ExitReason::SessionEnd`, blocking under the gate's deadlines because the process ends right after. |
| `vm/model.rs`, `vm/{simple,pro}.rs` | Shared model, simple room state, and professional navigation and capability gates. |
| `pages/pro/editor/` | Eleven registry-driven editor groups. Suggested listeners come from `etd_app::SUGGESTED_LISTENERS` (port 11010 set, no `faketcp`). |
| `shell/mod.rs`, `shell/navigation.rs` | Root routing, responsive professional navigation pane and page transitions. |
| `pages/onboarding.rs`, `pages/simple/` | Mode and privilege choices, room form, connected members and settings. The lobby and the pop-out share the members panel. |
| `shell/controller/{simple,pro,notify}.rs` | Simple room commands and subscriptions, professional navigation and member notifications. |
| `shell/banners.rs` | Header and banners: host reconnecting, "cut, unconfirmed" with retry, not installed (offer install), elevated user-host refusal, upgrade required, unverified host, keep-window notice, operations bar. |
| `pages/pro/{network,overview,nodes,routes,traffic}.rs` | Network controls and capability-gated detail tabs with status cards, measured throughput, nodes, routes and per-peer traffic. |
| `pages/reclaim.rs` | Reclaim report with per-item candidate decisions (Delete / Keep), conflict release, quarantine retries. |
| `kit/` | Fluent controls, InfoBars, menus, layout and motion shared with the gallery. |
| `i18n/` | Language detection, root font fallback, translated host errors and notices, and pseudo-locale preview. |
| `theme` / `preferences` | Fluent theme and the persisted theme choice (below). |
| `assets` | `FluentAssets` (embedded Fluent UI icons composed with `gpui-kit`) and `app_icons` (embedded Triad tray and X11 window PNGs). |
| `tray` | `NativeTrayBackend`, rendering the Triad tray icon per state (`connected`, `connecting`, `disconnected`), taskbar theme (`light`/`dark`), and DPI (`16`/`24`). |

The `#[inline(never)]` helpers returning `AnyElement` are deliberate: unoptimised debug
builds otherwise overflow the 1 MiB main-thread stack on Windows.

### Simple mode

First run offers Simple and Professional modes. Simple mode opens a 360-pixel-wide lobby.
The user installs the service or, on a supported Windows account, approves an elevated
session when connecting. Choosing the session option in onboarding saves that choice.

The Join tab accepts room details, an official invitation link, or an EasytierGame
share code. The Create tab generates a room name and password. Recent rooms store
only names. An invitation includes the password and servers, so anyone with the
link can join. After relaunch the user supplies the password again to share a
protected room.

Joining a room sends the room name, local device name, servers and optional password.
For a new room the app applies the game preset and requests Running together.
Leaving the password blank when editing keeps the existing password. Pasting an
invitation with an explicitly empty password creates a separate room if the
matching selection is protected. After an identity-change refusal, confirming a
separate room keeps the previous room in the professional list.
Editing an existing room preserves fields managed by professional mode. The password
stays in memory. Servers are a list in the lobby's identity section and the S4 server subpage.
Add and Edit open a dialog with a protocol choice, host and port; a row can be
used as a template for a new one, moved up or deleted. A row whose address the
dialog cannot reproduce (a path, user or other protocol) can only be moved or
deleted. S4 Settings contains name and server subpages sharing the room form,
startup/quit preferences, member notification preference, language, theme, mode,
service status, installation and confirmed removal, and a link to pending cleanup.
The elevated session always disconnects on quit. Opt-in startup reconnect opens the
remembered host if needed and joins only the existing verified stopped room. The
service independently restores rooms left running. The desktop adapter reads back
login startup after each change, including overrides in Windows startup settings.
Member notifications use the lobby's assigned-IPv4 count and stay quiet while the
main window is visible and focused. Settings refreshes desktop availability on
open and on return to the window. Unavailable controls explain the cause. The MSI
registers the Windows toast identity on its Start menu shortcut. Previews and UI
tests use an injected platform.

The simple lobby's **Diagnose** action captures one published state and the existing
empty-member observation. It renders ordered status rows with shared Entrance
motion (or immediately under reduced motion); Check again reads the latest state.
It issues no query, probe, mutation or new member poll. A visible remote tunnel
is evidence, not proof of a particular configured server or game reachability.
An unavailable host, role, stopped room or missing node list truncates the checks;
cleanup links open the existing report and never resolve anything automatically.
Service removal stops all rooms and removes their service-side saved state; the UI
keeps its secret-free profile library and returns to per-connection mode if supported,
otherwise first run. Removal is explicitly confirmed and executed through the protected
installed host with platform authorization. Failures retain service state in the UI
and show a diagnostic with Details.

The Magic DNS editor exposes custom domains, zones and A/AAAA/CNAME records only
when both the background service and exact selected kernel prove `config.dns`.
Empty zone cache time means no caching; an empty record cache time inherits the zone.
The form offers 300 seconds, warns about suffix-wide routing and restart, and reports
located validation failures without echoing opaque host diagnostics. Removing an
existing DNS configuration is explicit and keeps its understood marker even when
support is withdrawn; offline saves preserve other stored DNS data.

Professional mode lists networks by instance ID in the navigation pane. Selecting
one opens its overview. The pane also shows saved profiles, the Simple-mode room,
network status and peer counts when available. At narrow widths, Back returns
to the list. Host logs and cleanup reports are separate destinations; available
pages follow the host capabilities and role. With the host offline, Save locally
writes a secret-free profile on this computer. Reconnecting does not apply it
to the host. A saved-only profile can also be edited or deleted offline. The title-bar status opens details
for the current connection. Viewer and diagnostic sessions expose read-only
controls. Switching modes preserves the running networks and their host.

The Kernels page shows the installed versions, protocol revisions, support and SHA-256
digests. Administrators can confirm a new default for subsequent network starts.
A change in the connection, revision or selected kernel invalidates the confirmation.
Service administrators can inspect the access list. Professional Settings includes
service details, host logs, service removal, start at login and the existing Simple
mode member notification preference. It also shows how closing the window behaves
with the current tray. Viewers can change the local theme and language. Changes to the service access list and clearing all data require confirmation on
the same host session. The access review protects seeded administrators, requires
at least one administrator and limits all-users groups to view-only access.

The professional editor opens access rules when the service and selected kernel
both advertise support. Each direction has one chain. Rules run from highest to
lowest priority, and moving a rule swaps the priorities of adjacent rules.
New rules start disabled.
Group declarations have write-only secrets. Imported groups and a changed
network identity require fresh values. A Simple room with these declarations
can carry its edited name and password into the Professional editor.
Hosts using protocol 1.2 or later accept an explicit policy removal even when
the kernel lacks the row. Undo restores the original policy before saving.

In the professional editor, **Check changes** reports whether a saved network
can accept the current edit while running. A single supported change that the
service has validated has a separate confirmation button. Changing the draft,
service connection or configuration revision requires a new check. The editor
shows acceptance immediately and reports that the change took effect only after
the running network confirms it. The network Logs tab shows the saved console
log level and the level reported by the current kernel separately.

The professional Overview shows the selected network’s state, virtual addresses and
cumulative traffic. Its five-minute chart uses intervals measured while that network
is watched. The Nodes and Routes tables support sorting. Both the Nodes tab and
the separate nodes window show name, virtual IPv4, latency, connection and traffic
by default. The Columns picker adds IPv6, loss, tunnels, NAT, version and peer ID.
The nodes window uses the network’s display name, follows the selected network
and keeps a nodes-only watch when the main detail page is hidden. The Traffic tab
shows received and sent bytes and packets, with a per-peer breakdown. When the background service and the running kernel support connection diagnostics,
the Overview also shows local addresses, access-rule counters, proxy sessions and
connected devices. A source that cannot report its sessions has its own row.
The Nodes tab loads connection details for the selected peer. Viewers can read
aggregate rule counters, virtual device addresses and health. A transient refresh
failure labels the retained values with the reason. Changing the run, connection
or role resets the diagnostic subscription.

The lobby and optional 420 × 520 members window display IP, latency and connection
path. They share a three-second nodes subscription while either members view is open.
Enabling member notifications keeps this subscription active for the selected room
while the UI is in the tray. The first sample after connecting starts the baseline.
Stopping other networks requires confirming their names and IDs on the current host.
The simple tray menu shows room status, copies the current IP and disconnects the
selected room. Closing the main window hides it when a tray is available. Quitting
uses the exit gate and the saved disconnect preference, stopping only a service
room with a matching simple-owned preference marker. Selecting a pre-existing
running professional room does not assume ownership; the lobby explains this
once. If the app command channel closes, a single persistent shell banner explains
that new requests cannot be sent and the app must be reopened.

### Languages and the component gallery

The desktop and gallery use the same `rust-i18n` locale as `gpui-component`.
Simplified Chinese system locales select `zh-CN`. Other system locales select
English. The Chinese root text style adds Microsoft YaHei UI on Windows,
PingFang SC on macOS and Noto Sans CJK SC on Linux after the theme font.

The shell owns `locales/en.yml` and `locales/zh-CN.yml`. Each UI package owns
`<package>.en.yml` and `<package>.zh-CN.yml` with matching keys starting with
`<package>.`, for example `UI2-lobby.room`. Gallery, sample, and motion labels
keep their existing namespaces in separate files. Catalogs use flat keys and
named substitutions.

The gallery accepts `--locale=en` and `--locale=zh-CN` for preview, for example
`cargo run --locked -p etd-ui --example gallery -- --locale=zh-CN`.
Its pseudo-locale switch expands English labels by 40 percent. Catalog tests
compare source keys and substitutions in both languages, and a headless view
test checks expanded navigation labels against their rendered width.

### Fluent theme

`assets/fluent-theme.json` is a `gpui-kit` theme set with two profiles, "EasyTier Fluent
Light" and "EasyTier Fluent Dark", embedded at compile time. `src/theme.rs` installs both
and reapplies the matching one whenever the mode or the system style changes. The user
picks Follow system / Light / Dark under Appearance in Settings; the change applies
live. The shared `etd_app::ui_prefs::UiPreferencesStore` updates the theme field in
`ui-preferences.json` beside `profiles.toml`. The desktop also reads the saved language.
For a damaged preferences file, the app offers a reset that preserves the original
under a unique `.bad` name. A newer file version stays intact.


### Icons

- **UI icons:** `assets/fluent/` holds a subset of Microsoft's Fluent System Icons (24 px
  regular SVGs, unmodified, MIT). [`assets/fluent/NOTICE.md`](assets/fluent/NOTICE.md)
  lists each file with its upstream path and commit; the license text is in
  [`assets/fluent/LICENSE.txt`](assets/fluent/LICENSE.txt). Keep both in sync when adding
  an icon, and add the file to the table in `src/assets.rs`.
- **Application & tray icons:** the Triad icon set lives in
  [`packaging/assets/icons/`](../../packaging/assets/README.md). On Windows, `build.rs`
  and `app.rc` embed `packaging/assets/icons/app.ico` as icon resource `1` (used by
  Explorer, shortcuts, GPUI, and `WM_SETICON`); on Linux, `WindowOptions` sets
  `app_id = "easytier-desktop"` and embeds `app-64.png` for X11 `_NET_WM_ICON`; the system
  tray loads the pre-rendered Triad tray PNGs and switches `light`/`dark` and `16`/`24`
  live with taskbar theme and DPI.

## Platform notes

- **Windows:** the theme follows the system accent colour when it gives readable text
  (contrast-checked), prefers Segoe UI Variable when installed, sets per-window DWM dark
  mode, and uses a Mica backdrop only when the system supports it, direct composition is
  not disabled (`GPUI_DISABLE_DIRECT_COMPOSITION`) and DWM accepts it; otherwise the
  window is opaque. The tray backend probes the icon after install so a desktop without
  a taskbar reports "no tray" and the window stays open. The service installer elevates
  through a UAC prompt; all child processes use `CREATE_NO_WINDOW`.
- **macOS:** the theme choice sets the application's native appearance; the installer
  asks for administrator rights through `osascript`.
- **Linux:** the tray uses `tray-icon`'s `ksni` (StatusNotifierItem) backend; without a
  tray the window cannot hide. The installer runs through `pkexec`.

## Testing

```sh
cargo nextest run -p etd-ui
```

The Linux gallery workflow captures simple-mode states in English, Simplified Chinese and
the expanded pseudo-locale using fake host data. The `view_binding` suite shares
`tests/view_binding/harness.rs` across its package modules and runs the real `MainView`
and `UiController` in GPUI's headless `TestAppContext`, with a fake tray, fake installer
and fakes from `etd-testkit`, and covers: live theme switching, instance conditions
(waiting, gave up, cut unconfirmed), capability-gated pages, that the editor never stores
a secret, reclaim per-item confirmation, the reconnecting banner, the not-installed and
elevated-refusal flows, trayless fallback and exit gate order, the session-end exit,
hide to tray and restore,
the icon asset source, and rendering every view on a 768 KiB stack (the Windows
stack-overflow guard). Unit tests in `src/theme.rs`,
`src/assets.rs` and `src/tray.rs` cover accent contrast, Mica fallback, font choice,
preference round trips and indicator icons; those in `src/logging.rs` (binary target)
cover size rotation, the kept count, appending to an existing file, the panic record and
the local (non-roaming) folder. Nothing here is privileged.
