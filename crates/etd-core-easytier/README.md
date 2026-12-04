# etd-core-easytier

The EasyTier adapter: the one implementation of the
[`etd-core-api`](../etd-core-api/README.md) `CoreDriver`, and the only crate in the
workspace allowed to depend on EasyTier. It identifies `easytier-core` binaries, pairs
them with an adapter profile, turns a `NetworkSpec` into a TOML file and a command line,
predicts the system side effects the kernel will cause, and talks to the kernel's
loopback management RPC. Host side, library only; linked into `etd-host`.

## Pinned upstream

`easytier-proto` (feature `api`) and `easytier-core` (feature `management-rpc`) come
from the EasyTier git repository at revision
`c97f36b8d40f3bde7a95cc9ec99fe95fe35a6ff0` (workspace version 2.7.1), pinned in the
root `Cargo.toml` with default features off. `PROTOTYPE_REVISION` holds the same hash.
Upstream types never leave this crate.

The kernel shipped beside the host is the official upstream release v2.7.1 (commit
`0d9c52b169dc2112687ddefcf571cd01d383193c`, pinned in `packaging/cores.toml`). Its
management proto, CLI and TOML schema are byte-identical to `c97f36b`, so the linked
crates and this adapter serve both.

## Public surface

`lib.rs` (frozen at `freeze-v1`) only wires `EasyTierDriver` to the modules below.

| Item | Purpose |
| --- | --- |
| `EasyTierDriver` | `CoreDriver` implementation used by the host |
| `identify::identify`, `parse_version_output` | Run `<binary> --version` and parse the version and commit |
| `profiles::{Profile, ALL, profile_for, find, by_id}` | Adapter profiles: `2.7.1-c97f36b` (source-built development kernels, fixtures) and `2.7.1-0d9c52b` (the bundled release) |
| `plan::{plan_launch, plan_for, Platform}` | Pure launch planning; `plan_for` plans for any platform (used by tests) |
| `plan::spec::{Settings, redact_uri, kernel_instance_id, render_toml}` | Spec validation and TOML |
| `plan::effects::{adapter_guid, interface_rule_names, program_rule_names, ...}` | Side-effect prediction helpers |
| `plan::classify::{classify, enforce, exclusive, WINDOWS_MAGIC_DNS}` | Feature classification |
| `session::attach` | Management session (`CoreSession`) |

### Identify and profiles

The two exact 2.7.1 profiles expose the verified contract 1.1 configuration
rows. A few more rows are verified only for the exact bundled release
(`0d9c52b`) under System privilege:

- Static IPv6, on every platform. It requires global unicast or ULA with
  prefix length 16 through 128, enabled IPv6 and TUN.
- Manual routes, on every platform (Windows on render evidence). The host
  advertises and accepts them on the system service host only.
- Secure mode (own keys), credential join and managed credentials, on the Linux
  system service, macOS arm64 system service and Windows x86_64 system service. On macOS the host requires
  the `aarch64-apple-darwin` 2.7.1 binary with SHA-256
  `08824503bdea341015ce9dbfed3153c953ee933a595f217063fb7010f205cb77`.
  On Windows the host requires the bundled `x86_64-pc-windows-msvc` 2.7.1 /
  `0d9c52b1` kernel with SHA-256
  `f0ebba93149fad5f520b9f35486f97459e5cbc949a70b9617b051e7e5260daa9`.
  The catalog, running profile, launch and replay use the same verified entry.

The key tests exercise four generations per row, including authenticated peers
and a cleared generation with visible kernel output. They check contract
outputs, receipts, events, StreamLogs, the effective log directory, epoch
configuration cleanup and `host.log*`. Linux also checks the service journal.
On macOS the installed launchd job has no stdout or stderr file redirection.
After uninstall, each row's scan found all four probes and zero private fixture
markers. Counts are cumulative from before installation through the sample.
The scan covers persisted records readable by `log show`. Private arguments can
appear as `<private>`. The scan checks raw NDJSON and decoded `eventMessage`;
other fields are searched in their JSON-escaped form.
[macOS arm64 proof run](https://github.com/greenhat616/easytier-desktop/actions/runs/46993574638)

On Windows, three clean runners used the host and CLI binaries from the
successful plain-peer control. Each row verified remote admission before and
after kernel and host recovery, then cleared the keys and observed kernel
output. The contract, host logs, effective epoch directory and attributable
Windows events contained zero synthetic-key matches. Each uninstall removed
the epoch configuration. The native inventory excluded two Windows Service
Hardening filter groups owned by the Docker peer fixture: before product
installation the fixture created 32 QUARANTINE filters and 16 WF filters.
[Plain control](https://github.com/greenhat616/easytier-desktop/actions/runs/47111234422/job/144270267048),
[own keys](https://github.com/greenhat616/easytier-desktop/actions/runs/47111234422/job/144279168877),
[credential join](https://github.com/greenhat616/easytier-desktop/actions/runs/47111234422/job/144279168901),
[managed credentials](https://github.com/greenhat616/easytier-desktop/actions/runs/47111234422/job/144279168806).

- On the Windows x86_64 System service, the release with SHA-256
  `f0ebba93149fad5f520b9f35486f97459e5cbc949a70b9617b051e7e5260daa9`
  supports ACL configuration, DNS zones, the WireGuard portal, one-time client claims and
  key regeneration. Planning and replay verify the kernel digest.
  - With the relay running, paused and resumed, TCP replies numbered 1/0/1,
    UDP 2/0/2 and outbound ICMP 1/0/1. The container had no inbound ICMP
    route. The native WireGuard client selected the private peer's /32,
    established a fresh handshake and delivered echo 1/0/1.
    [Overlay control](https://github.com/greenhat616/easytier-desktop/actions/runs/47135029399/job/144354682147),
    [WireGuard control](https://github.com/greenhat616/easytier-desktop/actions/runs/47135028926/job/144354681775).
  - The installed service enforced the Linux ACL shape limits and refused six
    inbound configurations under `config.acl.inbound_icmp`. Across six epochs,
    the rate limit passed 3/40 replies, then 40/40 after removal. The final
    generation checked CIDR and group matches, outbound traffic and subnet
    forwarding. [Windows ACL proof](https://github.com/greenhat616/easytier-desktop/actions/runs/47162645147/job/144454089275).
  - A CONTROL claim was refused, ADMIN claimed once, and replay returned zero
    key bytes. The native client delivered 3/3 echoes before and after kernel
    and host restarts. Removal and rotation rejected the old identity. The
    new identity delivered 3/3. The stop check compared the final generation's
    native firewall rules, and uninstall verified the retained shared driver
    and its notice. The proof found zero marker matches across 22 retained
    replies rescanned with 78 forms and in the attributable event records read.
    [Windows portal proof](https://github.com/greenhat616/easytier-desktop/actions/runs/47162645147/job/144454089576).
  - On Windows Server 2022, the system resolver returned the configured A and
    CNAME answers across both crash recoveries and a zone change. The fifth
    generation returned to the default `et.net` domain. All five reached the
    peer with 3/3 echoes. The service refused conflicting exact and descendant
    NRPT policies and an active reservation of TCP 49813. Stop preserved the
    foreign rule. After uninstall, effective policy, local rules and adapter
    search lists matched the pre-install state, and the recovery key was gone.
    [Windows DNS proof](https://github.com/greenhat616/easytier-desktop/actions/runs/47206807354/job/144613114465).
  - Docker created the two WSH filter groups described above before product
    installation. Separately, Windows updated its MpsSvc Quarantine filters
    as interfaces appeared. Both jobs reported two additions and zero missing
    filters in that group at uninstall. Product firewall rules were checked
    against their native identities in each generation.
- ACL, DNS zones and the WireGuard portal (batch B), on Linux x86_64,
  for the exact release binary, on the system service host only (topic#118,
  reviewed by opus and astra). The proof ran on x86_64 runners only; other
  architectures stay locked until their own proof. Each row's
  native proof ran four or five host epochs (kernel crash, host crash, a
  changed generation), with the effect observed from a peer in a test network
  namespace, the native cleanup comparison, and no marker of any secret in any
  contract output, StreamLogs, events, etd-ctl, `host.log*`, the kernel's
  epoch log directory or the service unit's journal.
  - ACL (runs 46960757516, 46967952722): inbound allow, explicit and default
    drop, priority order, disabling a rule and the chain, a packet rate limit
    (3 of a 40-packet burst at 2 pps, burst 3), source CIDRs, source groups
    with a peer holding the group credential, an outbound chain, and a forward
    chain for TCP through a subnet proxy. Replies to locally initiated flows
    pass an inbound drop; `stateful` only records statistics. Not proven and
    refused by name: `destination_groups` (`config.acl.destination_groups`),
    source ports (`config.acl.source_ports`), and any non-TCP rule in a
    forward chain (`config.acl.forward_protocol`) or out chain
    (`config.acl.outbound_protocol`), and any default action other than Allow
    on an out or forward chain (`config.acl.chain_default`), since a Drop
    default there would act on protocols no proof observed. Launch and the
    live policy path refuse the same configurations. Relayed peer-to-peer
    traffic never meets the forward chain in 2.7.1; only subnet-proxy traffic
    does.
  - DNS zones (runs 46960757516, 46967961058, 46967971487, 46970545361): a peer
    name under the suffix, A and CNAME records, NXDOMAIN for a missing name,
    changes on restart, nothing after stop. Only with systemd-resolved in the
    system query path (the resolved stub in `/etc/resolv.conf`, or `resolve`
    on the `hosts:` line of `/etc/nsswitch.conf`), which is the only Linux
    method upstream 2.7.1 supports; the host neither advertises nor plans
    `config.dns` otherwise, and an unreadable `/etc/resolv.conf` counts as
    otherwise. The check runs at every start and replay, so a later resolver
    change stops such an instance with a `config.dns` prerequisite error. A zone takes over its whole suffix: with a zone
    at `example.com.`, the public `www.example.com` returns NXDOMAIN until the
    zone is cleared (accepted design, msg#3982).
  - WireGuard portal (run 46987578148): a device file is claimed once by an
    ADMIN (a CONTROL caller is refused); a kernel `wg` peer handshakes and
    passes traffic; removing the device or rotating the key (stopped
    instance) refuses the old identity; no master or device private key,
    raw or clamped, in any output, with every reply rescanned after the last
    key existed. Each device address must be a free host address inside the
    instance's IPv4 network (`ipv4_cidr`, or `dhcp_ipv4_cidr` with DHCP).
    Upstream 2.7.1 accepts any client address, but a device outside the
    network handshakes and gets no replies, so it is refused
    (`vpn_portal.devices[i].virtual_ipv4_cidr`). A claim for a device not in
    the configuration is refused with `portal_device=unknown`. The device
    inventory and live device edits stay unadvertised, as do ACL hit counters
    and live ACL edits.
- ACL, the WireGuard portal, DNS zones and Magic DNS on macOS arm64, for the
  exact `aarch64-apple-darwin` release binary (SHA-256 `08824503…cb77`,
  asserted at runtime), on the launchd system service host only (topic#120,
  reviewed by opus and astra). The effect source is a `no_tun` peer on the
  same runner whose `port_forward` carries TCP and UDP across the overlay
  into the product's virtual address. Every epoch scans contract outputs,
  StreamLogs, events, etd-ctl, `host.log*`, the epoch log directory (file
  logging off) and the cumulative unified log with epoch canaries: zero hits.
  For events this means zero hits in the events read; the scan reads one
  stream id with contiguous sequence numbers up to the snapshot cursor and
  fails on a gap, resubscribing after each published ResyncRequired. After
  uninstall the full unified log, without a predicate, has zero hits.
  - ACL (run 47082583200, 6 epochs): the same cells as Linux with an Allow in-chain
    default, plus an Any+Allow rule with a source group (hit and miss), out
    and forward chains with an open control each, and the rate limit (3 of
    40 limited, 40 of 40 lifted). No runner path delivers ICMP into the
    product over the overlay on macOS, so an in chain that could drop ICMP is
    refused by name (`config.acl.inbound_icmp`): a Drop default (also on a
    disabled chain), or an ICMP, ICMPv6 or Any rule that drops or has a rate
    limit. Unlimited Allow rules for ICMP or Any stay available. Each of the
    six shapes was refused before planning with exactly that feature and an
    unchanged revision.
  - WireGuard portal (run 47082608231, 5 epochs): an ADMIN claims a device file
    once (CONTROL refused, a replay returns no key bytes), a `wireguard-go`
    client handshakes and pings the peer through the tunnel and the overlay,
    removing the device or rotating the key refuses the old identity, and
    every reply is rescanned with every marker form (master and device keys,
    raw and clamped) after the last key existed.
  - Magic DNS and DNS zones (runs 47094024613, 47094045850). Upstream writes
    one `/etc/resolver/<name>` file per domain (the magic domain, each zone
    origin, `search.easytier`), headed `# Added by easytier`; whichever
    EasyTier process wins the `127.0.0.1:49813` election writes them and, on
    start and stop, deletes every other file carrying that marker. A marked
    file is EasyTier's by definition (ruling msg#4346): starting Magic DNS
    removes stale marked files left by any EasyTier. Before every start and
    replay the host checks each predicted name with `lstat` and refuses
    (`magic_dns`, fixed reason) one that exists and is not a marked regular
    file, since upstream would take over a symlink target or another
    program's file of the same name. Each predicted file is recorded and,
    after a crash, removed once the kernel is gone and only while still
    marked; while another EasyTier serves the election its records close as
    handed over and the files stay its own. Cells: peer names, A and CNAME
    records and a missing name through the system resolver, a zone change on
    restart, Magic DNS without zones, cleanup after stop, refusals for an
    unmarked file, a symlink and a directory, and a live external EasyTier
    whose file stays byte-identical while our domain joins and leaves its
    set. Names learned from peers at run time are not predicted; the
    election winner removes them.

- Mapped listeners, UPnP (`disable_upnp`), the TCP and symmetric hole-punching
  controls and the port whitelist, on the Linux x86_64 system service, for the
  exact release binary (topic#128, reviewed by opus and astra). The service
  runs in the runner's root namespace. Only traffic to a test WAN goes through
  test-owned NAT gateway namespaces, with miniupnpd as the router's IGD and
  coturn as the two STUN servers. Each row ran five host epochs with the native
  cleanup comparison and the redaction scans of batch B. Each epoch was judged
  by three things: what the gateways and a test peer saw since that epoch's
  kernel started, the host's node query, and the ledger. Run 47244257342.
  - UPnP: by default the kernel discovers the gateway's IGD and adds a UDP
    mapping while it resolves a hole-punching socket, and the plan records the
    300 s lease. With `disable_upnp`, no discovery, no mapping and no record,
    and UDP hole punching still connects. NAT-PMP never left the test gateway.
    Mappings are not reliably removed when the kernel stops: one run deleted
    four, another none. After stop or uninstall a mapping can stay on the
    router until its 300 s lease ends.
  - Symmetric punching: behind a randomising NAT the host is classified
    Symmetric and sends one round to 85–86 distinct NAT ports within 5 s,
    then connects directly. With `disable_sym_hole_punching`, at most 2 ports
    in any 5 s, and the peer stays relayed.
  - TCP punching (UDP punching off): direct TCP by default; with
    `disable_tcp_hole_punching`, no punch SYN and the peer stays relayed.
  - Mapped listeners: a peer with no listener of its own reaches the host
    through a gateway port forward to the advertised `tcp://` address. Without
    the mapped listener the forward stays unused and the peer is relayed. Bad
    URLs, credentials, a scheme without a listener, invalid or reversed
    whitelist ports, and a whitelist beside an enabled inbound ACL chain are
    refused with fixed texts, also for key-bearing specs.
  - Port whitelist: listed TCP and UDP ports and ranges stay open from a peer
    and others are dropped. Changing or clearing the lists takes effect in the
    next generation, and traffic the host starts is unaffected.
- The port whitelist also on the macOS arm64 (run 47240588201) and Windows x86_64
  (run 47248484136) system services, for their exact release binaries, with the
  same cells on the batch B harness. Upstream's whitelist chain has no ICMP
  rule, so the macOS and Windows inbound ICMP limits do not apply.

- Mapped listeners, UPnP (`disable_upnp`) and the hole-punching controls also
  on the macOS arm64 and Windows x86_64 system services, for their exact
  release binaries, on the Linux native proof (run 47244257342) and
  per-platform render tests (human ruling topic#128 msg#4701). These rows only
  change what the kernel advertises or attempts; none changes the host OS. The
  render tests read the TOML back through upstream's loader, check that the
  router mapping is recorded only without `disable_upnp`, and check the fixed
  refusal texts (`plan_snapshots.rs`
  `nat_rows_render_parse_back_and_refuse_for_system_release`).

The adapter refuses any active unadvertised row instead of rendering it as an
older default.

`identify` runs the binary with `--version` from its bundle directory, with an empty
environment and a fixed system `PATH`, a 10 s timeout and a 4 KiB output limit, and
parses forms such as `easytier-core 2.7.1-c97f36b8-20261124`,
`2.7.1-v2.7.0-12-gc97f36b8-20261124` or the release's `2.7.1-0d9c52b1-20261115`. A profile matches only the exact version and a
revision of at least seven hex digits that prefixes the profile's full hash; a dirty
(`~`) or git-less build matches nothing. A privileged host refuses a kernel without a
profile (`NoProfile`); a user host may run it lifecycle-only. A profile grants no
trust: only binaries whose SHA-256 is in `etd-host`'s `cores.lock` can be installed or
launched. Both profiles have `deny_all_verified = false`, so a `DenyAll` guard cannot be
planned yet: on a privileged host a fence failure ends with the instance gave up (fail
closed) instead of a deny-all generation. Set the flag only for a kernel build whose
deny-all allow list has been verified to reject every source.

### `plan_launch`

Pure: depends only on the `LaunchContext` and the target platform (no clock, file
system or environment), so a committed generation replays to the same plan.

- Checks: the guard is allowed for the privilege and profile (System: `Fence`, or
  `DenyAll` only when verified; User: `Unguarded`, or `LifecycleOnly` without profile);
  the management address is loopback with a fixed port; the interface name is a
  derived `etd-<8 lower-case hex>` name (`etd_sysfx::naming::interface_name`); the
  runtime directory is absolute; a TUN instance has `ipv4_cidr` or DHCP.
- Command line: `-c <run>/config.toml --rpc-portal <addr> --rpc-portal-whitelist
  <addr>/32 --disable-env-parsing --console-log-level info --file-log-dir <run>`, empty
  environment, working directory = the epoch directory. The whitelist is the exact
  portal address, or `255.255.255.255/32` for `DenyAll`. No `NetworkOptions` flag is
  passed, so upstream never merges CLI values into the file.
- TOML: upstream's `Config` schema, with `rpc_portal` never written. Every flag the
  spec controls is explicit. `dev_name` is the derived name on Windows and Linux and is
  omitted on macOS (the system assigns `utunN`). `instance_id` is the contract id when
  it is a UUID, otherwise a UUIDv5 of it. An empty listener list means no listeners.
- Windows adapter GUID: UUIDv5(NAMESPACE_URL, `https://easytier.rs/wintun/` +
  lower-case name), written braced and upper case (`effects::adapter_guid`).
- Readiness: 2 s minimum uptime, then an address on the named interface (Windows,
  Linux), on an interface the kernel holds (macOS), or a listener for `no_tun`.

### Feature classification

| Feature | Verdict |
| --- | --- |
| TUN (`no_tun = false`) | Supported on a privileged host; `Disabled` on a user host |
| `magic_dns` | Windows: `SingleWriter { "windows.magic_dns" }`; macOS: `SingleWriter { "macos.magic_dns" }` (the host admits only the exact arm64 release on the System service and pre-checks the `/etc/resolver` files); Linux: Supported; without TUN or privilege nothing is written |
| `public_ipv6_provider` | `Rejected` (unmodelled) on privileged Linux; otherwise Supported |
| peers, listeners, proxy CIDRs, exit nodes, exit node, SOCKS5, port forwards | Supported |

`enforce` turns the first `Disabled` into `FeatureRejected` and all `Rejected` into
`UnmodelledEffects`; `exclusive` lists the single-writer claims.

### Predicted effects (privileged host)

| Platform | Records |
| --- | --- |
| Windows | WinDivert driver (product scope); with TUN: wintun driver (product), wintun adapter, routes via the adapter, 2 program firewall rules (core-binary scope), 8 per-interface firewall rules, 7 Tcpip/Tcpip6/NetBT registry values (restore-if-ours), network-list profile, and with Magic DNS one upstream recovery record (`HKLM\SOFTWARE\EasyTier\MagicDNS`) |
| Linux | TUN, routes via it, and with Magic DNS the systemd-resolved link settings |
| macOS | utun with unknown name, routes via it |
| all, also user hosts | Unless `disable_upnp`: UPnP / NAT-PMP mapping, record-only lease of 300 s (the router may keep it up to 300 s after stop) |

Each entry in `plan/effects.rs` cites the upstream code that creates it. How the host
records and reclaims these is described in
[`etd-sysfx` docs](../etd-sysfx/docs/ledger-and-reclaim.md) and
[`etd-sysfx-os` platforms](../etd-sysfx-os/docs/platforms.md).

### Secrets

The network secret appears only in the generated file: never on the command line, in
the environment, in `Debug` output (`Settings`, `PlannedFile`), errors, logs or
snapshots. URI userinfo is shown as `***@`. Session errors never carry upstream's
instance error text, which can contain configuration.

### Session

`attach` requires a profile match and a concrete loopback endpoint, then opens
upstream's `StandAloneClient` over a TCP tunnel and requires exactly one kernel
instance. RPCs time out after 6 s. `wait_ready` polls `collect_network_info` every
100 ms until the instance runs and reports node info; `query` maps nodes, routes and
traffic to contract types; `poll_events` reconciles upstream's rolling 20-entry event
list into a cursor history (up to 1024 events) and emits `EventHistoryGap` when entries
were lost between polls.

## Dependencies and boundaries

- **Used by:** `etd-host` only.
- **Depends on:** `etd-contract`, `etd-core-api`, `etd-proc`, `etd-sysfx`, and the
  pinned `easytier-proto` / `easytier-core`.
- **Must not be reachable from:** `etd-ui`, `etd-app`, `etd-client`, or
  `etd-host-core` and its tests. No other crate may depend on `easytier*`.

## Testing

```sh
cargo nextest run -p etd-core-easytier
cargo test --doc -p etd-core-easytier
```

| Test file | Covers |
| --- | --- |
| `plan_snapshots.rs` | `insta` snapshots of command line and TOML (`tests/snapshots/`) for basic, DHCP, full, no-TUN user host, Magic DNS, no-secret specs per platform; no `rpc_portal`, `-c` only into the epoch directory, upstream's loader accepts every file, replay determinism |
| `plan_classify.rs` | Verdicts and refusals, guards per host, deny-all whitelist, invalid specs |
| `plan_effects.rs` | Predicted records per platform, verbatim rule names, scopes |
| `plan_identity.rs` | Derived interface name and Windows GUID against upstream vectors |
| `plan_redaction.rs` | Secret only in the file; `Debug`, errors, logs and snapshots redacted |
| `session_inproc.rs` | Session against an in-process RPC stub over loopback TCP |
| `session_real.rs` | `#[ignore]`: identify, launch, ready and query against the bundled release kernel; needs `ETD_EASYTIER_CORE` (`cargo xtask fetch-cores --target host --github-env ETD_EASYTIER_CORE`); `ci.yml` `check` runs it on all three OSes |
| `src/session/tests.rs`, `src/profiles` | Unit tests over upstream's in-process ring tunnel; profile matching |

`plan_fixtures.rs` and `session_support/` are shared helpers. Update snapshots with
`cargo insta review` after an intended change.
