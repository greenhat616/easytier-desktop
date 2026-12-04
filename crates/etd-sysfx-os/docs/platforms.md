# Per-OS adapters

What `etd-sysfx-os` does on each platform: which effect kinds it observes and reclaims,
how it proves ownership before deleting anything, how the management-port fence is
installed and verified, where the boot id comes from, and what it deliberately leaves
alone. The engine that drives these adapters, and the general rule "names locate,
credentials or exclusive containers authorise", are described in
[`etd-sysfx` ledger-and-reclaim.md](../../etd-sysfx/docs/ledger-and-reclaim.md). The
effects themselves are predicted by
[`etd-core-easytier`](../../etd-core-easytier/README.md).

`adapters(&OsConfig)` returns one `OsAdapters` per platform: reclaimers (one per kind),
a sweeper, a boot-id source, an observer and an optional fence. `Process` and
`RuntimeDir` are reclaimed by `etd-host-core`, not here. Every system tool is started
from a fixed system path with a cleared environment and a timeout; no request data is
ever executed as code.

## Summary

| | Windows (`src/windows/`) | Linux (`src/linux/`) | macOS (`src/macos/`) |
| --- | --- | --- | --- |
| Reclaimers | WFP fence, wintun adapter, interface and program firewall rules, registry values, NRPT rule, Magic DNS recovery, network profile, routes, drivers | TUN, systemd-resolved link, routes, nftables fence | utun, routes, PF fence, resolver files |
| Interface credential | adapter LUID + device instance id | interface index + boot id | interface index + boot id |
| Fence container | WFP provider + sublayer `51e7d002-7bc3-43b9-a795-7b80c196382f` | one nftables table `inet etd_f_<id>_<port>` per fence | PF anchor `com.apple/easytier-desk` |
| Fence identity rule | service: permit SYSTEM; elevated session: permit SYSTEM and enabled Administrators; block everyone else | reject unless socket uid is 0 | block unless user is 0 |
| Dropped-privilege probe | service: process as `NT AUTHORITY\LocalService`; elevated session: restricted Medium copy of the host token | socket created with fsuid 65534 | `sudo -n -u nobody nc -z` |
| Boot id | UUID in a volatile registry key | `/proc/sys/kernel/random/boot_id` | `sysctl kern.bootsessionuuid` |
| Magic DNS | one upstream recovery record, replayed once the host image and election checks are clear | per-link resolve1 settings reverted on the verified link | one record per predicted `/etc/resolver` file, removed only while marked and no Magic DNS server runs |
| Fence available | always offered (installation needs SYSTEM) | always offered (installation needs root) | only when the host runs as root |

## Windows

System queries and changes use native APIs (IP Helper, CfgMgr, WFP, registry, SCM,
ToolHelp, and FirewallAPI.dll's flat functions for firewall rules). The System
service also uses PowerShell to preflight Magic DNS and for the firewall fallback
on Windows builds whose rules the native layout cannot read.

**Firewall rules and the Windows build (doc#27).** Rules are read through a hand-written
layout of `FW_RULE` at binary version 2.27; no SDK header declares it. On the builds the
gate has passed on (20348, 26100, 26200) it is used as it is. On any other build it is
judged first, read-only:

- The host starts its own image as `etd-host fw-selfcheck` (a hidden command) and reads
  one line from it. A layout that does not fit can fault or damage the heap, so the host
  never reads through it before a verdict. The child runs without a window, with a fixed
  environment, in a job that ends it with the host, for at most 10 s.
- The child reads every rule and counts: rules with a status [MS-FASP] does not list,
  rules with a usable status (OK, or partially ignored: Windows ships such rules), usable
  rules whose id, direction and strings read, and readable rules whose direction, name,
  group and application agree with the registry value of the same id
  (`FirewallPolicy\FirewallRules`). The layout is accepted unless more than a tenth of
  the statuses are unlisted, fewer than nine tenths of the usable rules read, fewer than
  20 readable rules (or all of them, if fewer) have a comparable registry value, or fewer
  than nine tenths of those agree. Rules of a package or a user carry no weight: anybody
  can add them.
- Only a verdict is remembered, for the life of the process: accepted, or not readable
  (also when the child faults). A stopped firewall service, a timeout, a killed child or
  a verdict about another FirewallAPI.dll version than the one loaded is answered as
  such and asked again on the next call. Nothing is written to disk.
- The child never has the host's rights. It is started under a restricted copy of the
  host's own token: `BUILTIN\Administrators` deny-only, no privileges, Medium
  integrity. Reading the rule store needs no more. So whatever file is started, it
  runs with no more rights than the user who could have put it there. What that user
  can still do is make the check of their own host say something false; rules are
  still deleted only by their recorded id.
- Only SYSTEM and Administrators can open the child process, and nothing below High
  integrity can read or write it, so the user's other processes cannot make it print a
  result of their own. (A host without administrator rights cannot set that on the
  process.) This covers the process and its first thread. The threads the child starts
  later take their access list from its token, which names the user, and stay open to
  the user's processes: on Windows Server 2022 and 2025 the child does not start
  (STATUS_DLL_INIT_FAILED) under any default access list that takes rights from the
  user. A process of the same user can therefore still make the child print a result of
  its own. That gains a wrong verdict about the user's own machine and nothing else.
- A host that another account started does not run the check. After a UAC prompt
  answered with another administrator's password the host is that administrator, and
  the child would be that account in a folder the person at the desktop may write. The
  host compares its own user with the user of the process that started it (for a UAC
  start, the process that asked), by SID, without looking up an account name. It reads
  that once, when it starts, and keeps it, so a user interface closed later changes
  nothing. If the process could not be opened then, the check is never run. The result is
  `fw_check_interrupted`. The service is exempt.
- As a second line, the child is started from the file the host itself runs from. In the portable
  layout the image is in a folder the user can write, and the path the host was started
  with may run through a junction the user can point elsewhere; a file put in its place
  would otherwise be started with the host's administrator token. For each start the
  host opens its running image by the name the kernel has for it, takes that file's
  final path (no link or junction left in it), opens the path without write or delete
  sharing, and requires the same volume and file id as the running image. It keeps
  that handle until the child exists, so the file cannot be renamed, deleted or
  rewritten in between and no folder above it can be renamed. The handle is not kept
  longer: an upgrade renames a running image. This cannot be complete: a running image
  that is not held can be renamed between asking for its name and opening it, which is
  why the child has no rights worth taking.

On every listing and deletion, whatever the build: a rule that could be ours (its id is
on record, its name starts with `EasyTier `, or its group is EasyTier; a package's or a
user's rule only by a recorded id) whose status is not usable or whose fields do not
read stops the operation. A foreign one is skipped. A recorded rule that the list does
not hold is absent only if the registry does not hold it either. A deletion passes the
id on record, not a string read from the rule.

Every firewall error starts with its cause, `fw_<reason> build=<n> rule="<name>": ...`,
and the app words what the user sees from it:

| Reason | Meaning | Remembered |
|---|---|---|
| `fw_unavailable` | The layout does not read this build's rules (by the counts, or the child faulted) and there is no PowerShell this host may use instead (the message says why), FirewallAPI.dll lacks a function, or the build is not 64-bit Windows 10/11. Never from the status of a call | For the life of the process |
| `fw_service_stopped` | The firewall service cannot be reached | No |
| `fw_check_interrupted` | The self-check gave no verdict (timeout, killed child, start failure, image not verified, nothing to judge by) | No |
| `fw_timeout` | A call outlived its bound; its outcome is unknown | No |
| `fw_list_incomplete` | The rule list cannot be trusted to hold every rule of ours | No |
| `fw_rule_damaged` | A rule that could be ours cannot be read | No |
| `fw_rule_changed` | The rule is not the one on record; not deleted | No |
| `fw_still_present` | The rule is still there after its deletion | No |
| `fw_powershell_failed` | The PowerShell fallback could not be started, ended early or answered with an error | No |

While cleanup is unavailable the host refuses to start a network whose plan has
firewall rules, so it never creates a rule it could not remove.

**The PowerShell fallback (doc#27 section 4; human ruling, topic#51 msg#2390).** In the
system service, a build whose layout the child reported unreadable is not left without
cleanup. Listing and deleting firewall rules then go through the firewall cmdlets
(`Get-NetFirewallRule`, `Remove-NetFirewallRule`) of a PowerShell the host starts. No
build known today needs it.

- *When.* Only after a verdict the child returned, or a crash of the child. A timeout, a
  stopped service, a missing function or any other missing evidence never leads to
  PowerShell. Product code has no switch that forces the fallback.
- *Not under a user's token.* The elevated session host never starts PowerShell; there
  the build stays without cleanup (`fw_unavailable`, which says so). The ruling allowed
  both host forms on one condition (doc#27 section 5.2): a shell that, with the user's
  known folders redirected, writes or loads anything in them is not used under a user's
  token unless a tested switch stops it. Measured on Windows Server 2022 and 2025, both
  shells do, and nothing stops them:
  - pwsh 7 reads `powershell.config.json` from the user's Documents. An execution
    policy in that file outranks the `-ExecutionPolicy` argument, and a transcription
    policy in it makes pwsh write a transcript, as administrator, into any directory the
    file names. It also creates `Microsoft\PowerShell` in the user's Local AppData.
  - Windows PowerShell 5.1 creates `Microsoft\Windows\PowerShell` in the user's Local
    AppData (through a junction too) and looks for its start-up profile data there;
    signature checks create a `LocalLow` directory beside it. It reads
    `HKCU\Software\Microsoft\.NETFramework`.
  - Both honour COM classes registered in HKCU. The signature policy stops such a class
    from loading an unsigned DLL; a Microsoft-signed DLL it names is loaded.

  Windows answers "where is Documents" from the user's registry hive, so neither the
  process environment nor an argument changes any of this.
- *Which PowerShell.* `<Program Files>\PowerShell\<N>\pwsh.exe` with the highest number
  `N`, then `System32\WindowsPowerShell\v1.0\powershell.exe`. Both roots are read from
  the machine (`ProgramFilesDir` in HKLM, the system directory), never from the
  environment. Nothing is searched: no `PATH`, no app alias, no Store copy, no per-user
  copy. The file, its folder and every folder above must be plain (no link or junction),
  owned by SYSTEM, Administrators or TrustedInstaller, and not changeable by anybody
  else; folders above the executable's own may allow others to add a file or a folder
  (every user may at a drive's root), nothing more. The path must resolve to itself. A
  candidate that fails is skipped with its reason.
- *Checked again at every start.* The same checks run each time a shell is started, and
  then also cover what it is made of: for pwsh every file and folder of its installation
  (runtime, modules, its machine-wide `powershell.config.json`), for Windows PowerShell
  the entries of its folder, for both every module of the in-box module folder in
  System32, the only other folder on the module path. If anything there is a link or
  could be changed by a non-administrator, nothing is started. What Windows itself
  protects (the .NET Framework, System32, HKLM, the SYSTEM account's profile) is trusted
  as System32 is.
- *How it is started.* Without a window, with `-NoLogo -NoProfile -NonInteractive
  -OutputFormat Text -ExecutionPolicy <policy> -EncodedCommand` and one constant script;
  in a job that ends it with the host; with only its three pipes inherited; with an
  environment built from nothing (system paths, module path of the in-box modules only,
  temporary files in `Windows\SystemTemp` or else the SYSTEM profile's own folder and
  never in `Windows\Temp`, where every user may create files,
  telemetry and update check off, profilers off); with process mitigations: no extension
  points, no remote or low-integrity images, System32 preferred. Windows PowerShell runs
  with `AllSigned` and loads Microsoft-signed images only. pwsh 7 cannot run that way:
  under `AllSigned` it does not import its own modules, and under the signature policy
  it does not start on Windows Server 2022; it runs with `RemoteSigned` and without that
  policy. The script turns module autoloading off and imports `NetSecurity` by its
  absolute System32 path. Requests and answers are single JSON lines; nothing from a
  request is ever part of script text.
- *Who decides.* The host, as on the native path. The script returns every rule as it
  is; the host decides what is ours, what is usable and what is absent, and reads the
  registry (`FirewallPolicy\FirewallRules`) itself for "absent" and for the rules of a
  package or a user. A deletion names the recorded id, and the script checks name,
  group, program and direction again in the same step before it removes the rule.
- *Lifetime.* One shell serves the requests of one operation and ends three seconds
  after the last one. A whole operation (a listing, or a deletion with the listings
  before and after it) has 15 s from the moment it was asked for: no step starts after
  that, and one that reaches it is ended and answered `fw_timeout`, outcome unknown.
  Checking and starting the shell count against the same 15 s. That is about three times
  the slowest first request measured (5.2 s); a machine slower than that fails with
  `fw_timeout` before anything is deleted, and the next reclaim tries again. The
  caller waits 3 s longer, which with the self-check stays under the 30 s a client
  waits for the host. A host that is shutting down or handing its lock on gives a
  request in flight two seconds, then ends the job the shells run in and waits until no
  process of it is left; if that cannot be confirmed it keeps its lock, as for a native
  call still in flight. Ending the shells never waits for one that is being started:
  that one is created suspended and is ended before it runs. An operation that was
  under way then asks nothing more of a shell and starts none.

*The risk, in plain words (doc#27 section 5.3).* PowerShell runs with the rights of the
host: here, as SYSTEM. What it reads then belongs to the machine: its own files, the
in-box modules, HKLM, and SYSTEM's own registry hive and profile. Changing any of those
takes an administrator, who needs no help to become SYSTEM. So in the service the
fallback adds no way for a user without administrator rights to gain them. What it does
add is a large program running as SYSTEM where otherwise a few calls into one DLL
would: machine-wide PowerShell settings and policies now reach the host, and a fault in
PowerShell or in a module it loads is a fault in a SYSTEM process.

The risk the ruling weighed (a program running as the signed-in user, without
administrator rights, gaining them through an elevated PowerShell; of the kind accepted
for the kernel's own firewall call in topic#51 msg#2182) is the reason the elevated
session host does not use the fallback: the measurements above are that risk, seen.

The user can see that the fallback is active: `etd-host doctor` prints `Firewall
cleanup: PowerShell fallback (<shell>, <path>): <why the native path is not used>` and
what that means on the next line, and a reclaim that used it says so in its report.

**Host form.** Derived from the host's own token, never configured: a SYSTEM token is
the system service; any other elevated token is the elevated session (doc#13), whose
fence differs (below) and whose user profile, HKCU and environment are untrusted,
because the same user's non-elevated processes can write them. An elevated process
also follows COM class and proxy/stub registrations in that HKCU (shown on the CI
runner, doc#17 v2), so no host form does COM activation or remoting: every query and
deletion is an in-process native call, and DLLs are loaded from System32 only. The
Windows native gate checks this under planted HKCU COM registrations with Process
Monitor on every run. The one HKCU read left is combase's start-up feature-flag key
(`HKCU\Software\Classes\Local Settings\Software\Microsoft\Ole\FeatureDevelopmentProperties`),
present because the `windows` crate's error type imports oleaut32 and the WinRT error
API set; it does no activation, and the gate shows junk there changes nothing.

| Kind | Observed as | Reclaim |
| --- | --- | --- |
| `win.tun` | Adapter by name or derived GUID; present only with an IP interface or a live PnP devnode (phantom table rows ignored). Credential `WinAdapter { luid, device_instance_id }` | Never uninstalled: a live adapter with our credential answers `NotDeletable`, so the record is a candidate that closes once the adapter is gone (whether it can outlive its creator is spike S2) |
| `route` | Routes whose interface is the adapter | Verify only: `Busy` while any remain |
| `win.firewall_rule` | Rule by exact display name and group; credential = rule id. A same-name rule in another group is reported as foreign | Delete by rule id, re-checked in the same script step |
| `win.program_firewall_rule` | Credential = rule id, name, program path, direction, group (core-binary scope) | Delete only if program, direction and group still match |
| `win.registry_value` | Current value (no credential) | Restore-if-ours: put `original` back only while the value equals `ours` |
| `win.nrpt_rule` | Rule key under `DnsPolicyConfig` | Delete by GUID if name and group match |
| `win.network_profile` | Profile by `ProfileName`; credential = profile GUID | Delete by GUID, plus the unmanaged signatures that point to that GUID |
| `win.magic_dns_recovery` | Presence of `HKLM\SOFTWARE\EasyTier\MagicDNS` | Replay upstream's record: delete the listed NRPT rules, restore saved `SearchList` values, delete the record |
| `win.fence_filter` | Filters of the fence in the product sublayer (exclusive container) | Delete the four filters; the sublayer and provider go with the last fence |
| `driver` | wintun / WinDivert service by name (no credential) | Not removed by this crate (see below) |

**Magic DNS launch preflight.** Before committing a plan and again on replay, the
System service checks the active IPv4 TCP exclusion table for the kernel's
loopback election port 49813. If Windows reserved it, the service refuses
Magic DNS before launch. It also reads effective NRPT policy for the primary
domain and each configured zone.
A matching domain or descendant routed to other DNS servers, or a failed
query, returns a fixed prerequisite error. The orchestrator waits for the
read during planning, with a 15-second timeout for the PowerShell query.

Group Policy can also suppress a new local rule without exposing a conflicting
namespace in that preflight. Upstream checks whether its rules took effect
after writing them. If Windows suppressed a rule or policy changed in between,
the kernel can continue running while the affected names fail to resolve.
Domains learned from peers are first known at runtime.

The elevated session supports legacy Magic DNS without zones and leaves policy
checking to the kernel. An existing effective NRPT policy can route the domain
elsewhere while the instance continues running without system DNS for that domain.

**Magic DNS gate.** The recovery record is machine-wide and shared with any other
EasyTier installation. Before each mutating stage the reclaimer re-reads the record and
checks the host process images and the IPv4 listener table for the Magic DNS election
socket at `127.0.0.1:49813`. A wildcard listener on this port also covers loopback.
A candidate with an image the host cannot resolve, such as a process-isolated container
peer, is ignored when it has no host election listener. An image outside the protected
kernel store, or a verified EasyTier listener even inside the store, keeps the record in
place. Store membership is checked by directory identity. The first gate can return
`HeldBy` with the process name and image only while the system still holds every entry the record
lists (each NRPT rule present, each saved `SearchList` different from its original): an
earlier replay interrupted part-way leaves the system short of that, so it must finish.
The engine adds the durable half: it honours `HeldBy` only on the record's first attempt
(an observation alone cannot tell a value changed and then restored by someone else).
The record then becomes a conflict, left in place, and closes once the key is gone (the
other EasyTier's own clean-up removes it). An unverified listener owner, a failed process or listener enumeration,
a changed record, a record whose entries are not all in place or
cannot be read, or a holder that appears once this replay has changed something is
`Busy`, and the engine retries towards quarantine. A
conflict is never replayed: if the other EasyTier never used Magic DNS and exits, our
state stays in the key until the next EasyTier that enables Magic DNS cleans it (our next
start included) or an administrator keeps the record.

If cleanup reports an unverified owner of TCP port 49813, use the reported PID to
identify the listening application. Once that application releases the port, retry cleanup.

**Fence.** Key = UUIDv5(sublayer, `instance:epoch:port`). `install` adds, in one WFP
transaction, four filters at `ALE_AUTH_CONNECT` (IPv4 and IPv6 × permit and block) for
TCP to `127.0.0.1` / `::1` on the port: permit when the connecting token matches the
form's `ALE_USER_ID` descriptor, block otherwise. Filters and containers carry a
SYSTEM/Administrators security descriptor, and a container whose ACL admits an
ordinary user is never treated as exclusive. A port that is already fenced is refused.
`verify` requires all four filters, of the verifying host's own form, before and after
(absent either time is `Missing`), exactly one listener on the exact address owned by
the expected pid (a wildcard listener is rejected), a successful host connection, and a
refusal (`WSAEACCES`) seen by a probe of the form's unprivileged identity.

| | System service (SYSTEM token) | Elevated session (other elevated token) |
| --- | --- | --- |
| Permit descriptor | `D:P(A;;0x1;;;SY)` | `D:P(A;;0x1;;;SY)(A;;0x1;;;BA)`: Administrators matches only where the group is enabled, so SYSTEM and elevated administrators; never the user SID or a group a non-elevated token has enabled |
| Filters, provider, sublayer | persistent; owner SYSTEM | non-persistent, in a non-dynamic engine session: they outlive the host until BFE stops; owner Administrators |
| Ledger persistence | `Persistent` | `UntilReboot`: the next start closes the record by boot id; a BFE restart while running is caught by the runtime fence re-verification (all filters missing) |
| Negative probe | No child process: a dedicated host thread impersonates (`SetThreadToken`, `SecurityImpersonation`) a `LogonUserW` LocalService token (no stored password), checks that its effective token is `S-1-5-19`, not SYSTEM, without enabled Administrators, at System integrity, then connects as below; only the connect's `WSAEACCES` is a refusal | No child process: a dedicated host thread impersonates (`SetThreadToken`, `SecurityImpersonation`) a restricted copy of the host token (Administrators deny-only, minimal privileges, Medium integrity), checks that its effective token is that user with Administrators deny-only at Medium, then creates, binds and connects a socket in separate steps (only the connect's `WSAEACCES` is a refusal; any earlier failure is an error), and reverts. The probe's application id is `etd-host.exe`: a third-party filter keyed on another executable is outside what it represents. A child of the same user could be ended by any of the user's processes with the "refused" exit code; a thread of the elevated host cannot be reached that way |

An existing fence is read back as exactly one of the two shapes (persistence flag and
permit descriptor must agree, and all four filters must have the same form), whichever
form installed it, so either host can reclaim the other's records, but only a fence of
the verifying host's form verifies. Installing requires the container to have the
installing form's persistence; an empty container of the other form (no filter at all
in the sublayer) is deleted and recreated.

**Boot id.** A random UUID stored as `BootId` in the volatile key
`HKLM\SOFTWARE\EasyTierDesk\Volatile` (proven volatile, ACL SYSTEM + Administrators)
for a privileged host, or under `HKCU` for a user host, where it ends at logoff.

**Sweep.** WFP fences (exclusive, removable), `etd-` adapters, interface firewall rules
and network profiles (derived or prefix candidates), program rules whose program lies
in the kernel store, registry values under re-derived adapter GUIDs, the Magic DNS
record and the wintun / WinDivert drivers (candidates only).

**Not reclaimed.** The wintun adapter and routes are verified, never deleted. Drivers
are product scope; the reclaimer probes them but has no removal path. The UPnP mapping
is record-only. A registry value someone else changed is left as is. Magic DNS is left
in place, as a conflict, while another EasyTier process runs.

## Linux

Snapshots come from `ip -j` (iproute2), mutations of links go through rtnetlink by
interface index, DNS through the resolve1 D-Bus API, fences through `nft`.

| Kind | Observed as | Reclaim |
| --- | --- | --- |
| `linux.tun` | Link by name; credential `UnixInterface { index, boot }` | Only if index and boot id equal the recorded credential and the link is a TUN: `RTM_DELLINK` by index |
| `route` | Routes whose device (or a next hop) is the link | Verify only: `Busy`; the kernel drops them with the link |
| `linux.resolved_link` | resolve1 link settings on the link; credential = the link's credential | `RevertLink` on the credential-checked index (or `SetLinkDNS` for restore-if-ours); no resolve1 service means nothing to revert |
| `linux.fence_rule` | Marked fence table (exclusive container) | Delete the table by handle |

The observer also reads `RuntimeDir` (file identity: device + inode) and `Process`
records for the host, and finds TUN names held by a pid through `/proc/<pid>/fdinfo`.

**Fence.** Table `inet etd_f_<UUIDv5(instance:epoch)>_<port>` with the comment
`easytier-desk rpc fence v1`, an `output` chain at priority -150 and two rules that
reject (TCP reset) connections to `127.0.0.1` / `::1` on the port when `meta skuid != 0`.
Table, chain and rules are one `nft` transaction (`create table` is exclusive); a retry
adopts only a marked table. `install` needs root. `verify` requires the expected live
listener, a host connection, and a refusal from a socket created on a thread whose
fsuid is 65534; the table handle and rules must be unchanged and the rule's packet
counter must have grown. `remove` refuses (`Busy`) while a protected kernel (euid 0,
image inside the kernel store, matched by device and inode) still listens on the port,
and re-scans the listeners before deleting; unrelated listeners are logged and left
running.

**Boot id.** `/proc/sys/kernel/random/boot_id`.

**Sweep.** Runtime directories under a host-owned, non-writable root (exclusive),
`etd-` links with their routes and resolve1 settings (derived or prefix candidates),
and fence tables (exclusive; only when running as root).

**Not reclaimed.** Routes are never deleted by name or destination. `/etc/resolv.conf`
is never rewritten. `/dev/net/tun` is never created or deleted here. Unrelated
listeners on a fenced port are left running.

## macOS

| Kind | Observed as | Reclaim |
| --- | --- | --- |
| `macos.utun` | `utunN` read back by the host; credential `UnixInterface { index, boot }` | Verify only: `Busy` until Darwin destroys the utun after its last control socket closes |
| `route` | Routes through that utun | Verify only, as above |
| `macos.fence_rule` | Rule in the product PF anchor (exclusive container) | Remove the rule and reload the anchor |

A utun or route record whose name was never read back (the kernel died before
readiness) holds no name and no credential. It is reached only after every process
record of the generation is closed; as an independent check, a live utun control
socket held by a process of the kernel's uid that runs one of upstream's helper
programs, or whose `-c` configuration lies in the generation's epoch directory, keeps
it indeterminate. No name is guessed.

Index and boot id can match while the utun already belongs to someone else: unit
numbers are reused. The probe therefore also checks who holds the utun's control
socket. If no holder is a protected kernel of this generation (kernel uid, image in the
kernel store, `-c` configuration not in another epoch directory), the old record counts
as gone and the new owner is left untouched.

**Fence.** Rules `block return out quick on lo0 ... to 127.0.0.1|::1 port = <port>
user != 0 label "etd-<UUIDv5(instance:epoch)>-v4|v6"` in anchor
`com.apple/easytier-desk`, persistence `UntilReboot`. Writers serialise on a lock in
the maintenance directory, and PF is enabled through a product reference token that the
service installer takes and releases (`install_anchor` / `uninstall_anchor`). A label or
port already in use is refused. `verify` requires the expected listener, a host
connection, and a refused `sudo -n -u nobody nc -z` probe whose attempt raised this
rule's label packet counter. Removal checks that no protected kernel listener remains
(image vnode in the kernel store, kernel uid) and leaves unrelated listeners running.

**Boot id.** `sysctl kern.bootsessionuuid`.

**Magic DNS.** Upstream's election winner deletes every `/etc/resolver` file carrying
its marker and takes over unmarked files of its domains. A marked file is EasyTier's
by definition (topic#120 msg#4346); the host pre-checks the predicted names so no
unmarked file, symlink or directory is taken over, and admits Magic DNS only for the
exact arm64 release. `macos.resolver_file` records are reclaimed after the kernel
process (`rank::AFTER_PROCESS`): `src/macos/resolver.rs` accepts only a plain name
directly under `/etc/resolver`, opens it with `O_NOFOLLOW`, and removes it only while
it is a regular file starting with the marker. While something listens on
`127.0.0.1:49813` the live election winner manages the directory: the record closes as
`Reclaimed::HandedOver` with a fixed note and nothing is touched.

**Sweep.** PF fence rules only (exclusive), and only as root.

**Not reclaimed.** utun and routes (Darwin removes them; deleting a route by CIDR could
hit an unrelated LAN), and `/etc/resolver` files other than this plan's predicted names.

## Service and appearance

`service/` installs and removes the host as a system service: copies binaries to an
admin-only location, creates the `easytier-desk` group (Unix), registers SCM /
systemd / launchd, keeps a durable lifecycle journal in a maintenance directory that
survives uninstall, and provides the host and maintenance locks. On macOS it also
takes and releases the PF reference. `service/ci_fixture.rs` exists only with the
`ci-test-fixtures` feature on Windows. `appearance.rs` reads desktop appearance for the
UI (accent colours, dark mode, transparency, Mica support) and on Windows sets the
dark-mode attribute of the application's own windows; it changes no OS setting.

## Privileged tests and CI

All tests below are `#[ignore]`, assert a CI-only environment variable, and run only
with `--profile privileged --run-ignored only` on disposable runners. Never run them on
a developer machine.

| Platform | Test files | Workflow |
| --- | --- | --- |
| Windows | `windows_reclaim.rs`: volatile boot marker, network profile and signature cleanup, registry + NRPT + Magic DNS recovery, firewall reclaim and same-name conflict, real wintun after a kill (`ETD_O1_CORE`, the bundled v2.7.1 release kernel from `cargo xtask fetch-cores`). `windows_fence.rs`: WFP fence as LocalSystem (scheduled task) with a second local account as the denied client, and the elevated session fence as the runner's administrator (non-persistent filters, restricted Medium copy refused while the listener is up). `windows_fw_fallback.rs` (feature `ci-test-fixtures`, `.github/workflows/windows-fw-fallback.yml`): the PowerShell fallback with pwsh 7 and Windows PowerShell on Server 2022 and 2025: rows equal to the native rows, deletion by id with the credential checks, names and paths outside ASCII, the fixed paths, idle end, the time one operation has and shutdown, the system service (as LocalSystem) after a verdict and after a crash, no shell under a user's token, and under Process Monitor what each shell does there with the user's known folders redirected and under HKCU COM plants. `windows_session_inputs.rs` (feature `ci-test-fixtures`): a planted personal module, a poisoned module analysis cache and HKCU .NET profiler settings (event 1022 for a worker-like control, none for the workers) do not reach the workers of an elevated host that is not SYSTEM, whose environment holds only the explicit variables | `.github/workflows/o1-windows.yml` (also clippy and unprivileged lib tests) |
| Linux | `linux_reclaim.rs`: real link, route and resolve1, plus runs without resolved and without a system bus. `linux_fence.rs`: fence survives host death, second account, kernel-store image check | `.github/workflows/o2-linux.yml`; it also parses Debian 12 and Fedora 44 `nft` output with the lib's ignored fixture tests and checks the pinned kernel's TUN capability as root, with `CAP_NET_ADMIN`, and without |
| macOS | `macos_reclaim.rs` (utun ownership, verify-only reclaim, unnamed utun records), `macos_fence.rs` (PF fence, host death, second account), `macos_resolver.rs` (rejected Magic DNS keeps foreign resolvers), lib test `missing_image_preserves_foreign_identity` | `.github/workflows/o3-macos.yml` (also the `etd-host` install roundtrip) |
| all | `service/**` through `etd-host`'s `install_roundtrip` | `.github/workflows/ci.yml` job `privileged-install`; job `check` runs the unprivileged tests on all three systems |

The platform workflows run on pushes to their dedicated branches that touch the
platform's files, and on manual dispatch; `ci.yml` runs on every push and pull request.
