# etd-client

The host-facing client library shared by the UI (`etd-app` / `etd-ui`) and the CLI
(`etd-ctl`). It defines the `HostClient` trait, which is everything a client sees of a
host, and implements it as `GrpcHostClient`: tonic over an authenticated
[`etd-ipc`](../etd-ipc/README.md) connection. The implementation handles the
`etd.v1` handshake, capability gating, reconnect with backoff, gap-free event
resumption and lost-reply recovery. It is on the UI side and never depends on EasyTier.

## Public surface

| Item | Purpose |
| --- | --- |
| `HostClient` (frozen, `host_client.rs`) | Async trait: `snapshot`, `subscribe`, `apply`, `set_desired`, `remove_instance`, `receipt`, `query`, `query_at_epoch`, `query_endpoints`, `validate_apply`, `apply_runtime`, `change_status`, `import_toml`, `commit_toml_import`, `export_toml`, `stream_kernel_events`, `logs`, `reclaim_report`, `retry_reclaim`, `retry_start`, `resolve_candidates`, `release_lease`, `allow_list`, `set_allow_list`, `cores`, `select_core`, `purge_all_data`, plus `confirmed_mutation`, `confirmed_claim_portal_client`, `negotiated()` and `connection()` |
| `CallError` (frozen) | `VersionMismatch`, `Unsupported`, `SessionChanged`, `Unavailable`, `HostNotVerified`, `PermissionDenied`, `ElevationRequired`, `Conflict`, `RequestIdReused`, `Rejected(ErrorDetail)`, `Cancelled`, `Transport` |
| `ConnectionState` (frozen) | `Connecting`, `Connected(Negotiated)`, `Reconnecting { attempt }`, `UpgradeRequired { .. }`, `Closed` |
| `new_request_id()` (frozen) | Fresh UUID v4 `RequestId` for a `MutationHeader` |
| `grpc::GrpcHostClient` | `new(connector, endpoint, options)`, `close()`; closes on drop |
| `grpc::ClientOptions` | Client kind, build string, backoff and timeouts |
| `grpc::is_deadline(error)` | Classifies client-generated deadlines and gRPC DeadlineExceeded without matching diagnostic prose in callers. |
| `stub` | tonic client stubs for `etd.v1`, reusing `etd_contract::v1` messages |

Mutations take the contract request messages unchanged. The caller fills the
`MutationHeader`: a fresh request id per logical request, reused verbatim on retry, and
the revision it last saw. See
[the contract versioning notes](../etd-contract/docs/versioning.md#idempotent-mutations).

## Behaviour of `GrpcHostClient`

- **Connecting.** `new` spawns a supervisor task (it panics outside a Tokio runtime).
  Each connection is one session: native server verification through the
  `Connector`, then `Handshake`. A session's channel never dials twice, so the
  capabilities, role and stream id are renegotiated after every reconnect.
- **Backoff.** Exponential backoff with jitter from `backoff_min` to `backoff_max`,
  never giving up. A connection that lasted `stable_after` resets the backoff.
- **No waiting calls.** Without a live session a call fails at once with the reason of
  the last attempt. Watch `connection()` to wait instead.
- **Version.** Every call carries `etd-contract-version: 1.0`. A host with another
  major version leads to `UpgradeRequired`; minor versions gate newer configuration
  fields and operations, not connection establishment.
- **Capabilities.** A call whose capability is missing from the `Welcome` fails
  locally with `Unsupported` and is never sent. `Query` checks the capability of the
  query kind it is asked for.
- **Confirmed administration.** `confirmed_mutation` accepts the connection watch
  receiver captured with the confirmation and an envelope for an administrative
  mutations. The gRPC client pins the session before validating the watch; a different
  publication (including reconnect to the same host run) is a definite `SessionChanged`
  refusal. A subsequent transport failure cannot redirect the mutation to a new session.
  The compatibility default checks the watch but does not pin a transport.
  WireGuard server-key replacement and one-time device configuration delivery
  require protocol 1.2, a verified privileged administrator and the corresponding
  Welcome capabilities; their compatibility defaults refuse the call. Both pin the
  confirmed session. A lost device-configuration reply is recovered only as a
  receipt with no configuration bytes; the claim is never re-sent. The client
  best-effort clears the initialized decoded configuration bytes on rejection or
  session suppression. A valid response transfers ownership to the caller, which
  must use a disposable buffer and must not cache, log, or persist the result.
  This does not guarantee that transport or allocator copies are wiped.
- **Events.** `subscribe(after)` survives reconnects. It resumes from the last
  delivered cursor and drops duplicates, so each event arrives once. Subscribing "from
  now" takes a snapshot first so that it has a cursor. The stream ends after yielding
  `ResyncRequired`, or after yielding an error such as a host rejection, `Unsupported`,
  `VersionMismatch` or `Cancelled`. Losing the connection is not an error.
- **Logs.** `logs` has no cursor; a broken log stream is reported, not resumed.
- **Lost replies.** A status that carries an `ErrorDetail` is a definite answer.
  `Unavailable`, `Unknown`, `Internal`, `Cancelled`, `Aborted` and `DeadlineExceeded`
  without one, and the request timeout, leave the outcome unknown. In that case the
  client looks the receipt up with `GetReceipt` for up to `recovery_timeout`. It never
  re-sends the mutation. If nothing is found, the original error is returned, and the
  caller may retry with the same request.
- **Verification failures.** A connector's refusal (`PermissionDenied` without an OS
  error code) becomes `HostNotVerified`. An OS access denial, a refused connection or a
  reset becomes `Unavailable`.

`ClientOptions::default()`: `ClientKind::Desktop`, backoff 200 ms to 5 s, stable after
5 s, connect (verification plus handshake) 10 s, request 30 s, recovery 15 s.

## Capability per call

| Capability | Calls |
| --- | --- |
| `instances` | `snapshot`, `subscribe`, `apply`, `set_desired`, `remove_instance`, `receipt`, `retry_start` |
| `query.nodes` / `query.routes` / `query.traffic` | `query` by kind |
| `query.acl_hits` / `query.portal_devices` | `query_at_epoch` (Viewer or above; 1.2 and exact observed connection/epoch) |
| `runtime.validate` | Read-only `validate_apply` (Control or above; current verified 1.2 connection and observed revision) |
| `runtime.apply` | `apply_runtime` (Control or above; observed connection, nonzero epoch and confirmation revision; recover receipt only, never replay) |
| `runtime.status` | `change_status` (Viewer or above; current observed connection, ticket readback) |
| `toml.import` / `toml.commit` / `toml.export` | Pinned 1.2 CONTROL portable config; raw parser errors redacted, typed commit recovers only receipts. |
| `events.kernel` | Pinned 1.2 VIEWER kernel timeline stream; fixed bounded items on the requested epoch. App owns cursor/gap recovery. |
| `query.local_node` / `query.connections` / `query.proxy_sessions` | `query_endpoints` (Control/Admin only; same 1.2 and connection/epoch guards; no fallback to Query) |
| `logs` | `logs` |
| `reclaim` | `reclaim_report`, `retry_reclaim` |
| `reclaim.candidates` | `resolve_candidates` |
| `lease` | `release_lease` |
| `admin.allow_list` | `allow_list`, `set_allow_list` |
| `admin.cores` | `cores`, `select_core` |
| `admin.purge` | `purge_all_data` |
| `config.acl`, `config.vpn_portal`, `config.dns` | Batch B `apply` fields need advertised proof; clear markers need only 1.2 |
| `config.vpn_portal` + `portal.claim_client` | `confirmed_claim_portal_client`; 1.2 privileged admin |
| `config.vpn_portal` + `portal.regenerate_key` | Confirmed server-key replacement; 1.2 privileged admin |

## Dependencies and boundaries

- **Used by:** `etd-app`, `etd-ui`, `etd-ctl`, `etd-testkit` (normal); `etd-host` (dev).
- **Depends on:** `etd-contract`, `etd-ipc`; `etd-testkit` as a dev-dependency.
- **Must not depend on:** `etd-core-easytier` or any `easytier*` crate anywhere in its
  dependency closure, dev-dependencies included (rule 1 of
  `cargo xtask check-boundaries`); no system binding crates directly (rule 2).

## Key modules

| Module | Responsibility |
| --- | --- |
| `host_client.rs` | Frozen `HostClient`, `CallError`, `ConnectionState`, `new_request_id` |
| `grpc.rs` | `GrpcHostClient`, `ClientOptions`, version metadata interceptor, error mapping |
| `negotiate.rs` | Handshake, major check, capability gating |
| `reconnect.rs` | Supervisor and backoff, single-dial sessions, resumable subscription, receipt recovery |
| `build.rs` | Client-only tonic stubs from `../etd-contract/proto` |

## Testing

```sh
cargo nextest run -p etd-client
cargo test --doc -p etd-client
```

The tests run against `etd-testkit`'s in-memory transport, so nothing here is
privileged and no real process or socket is involved.

| Test file | Covers |
| --- | --- |
| `negotiate.rs` | Upgrade flow, capability gating and renegotiation, metadata on every call, typed rejections, impostor never spoken to |
| `reconnect.rs` | Resume from cursor, duplicates, resync, backoff growth and reset, hung handshake, close and drop, broken log stream; property test for exactly-once in-order delivery |
| `receipt_retry.rs` | Lost replies recovered by `GetReceipt` and never re-sent; outcome left open when the host stays away |
| `portal.rs` | Pinned 1.2 administration, one-time result, receipt-only lost-reply recovery, stale-session refusal and redacted failures |
| `contract_service.rs` | Against the real `etd-host-core` contract service (`ContractHost`): handshake per host form, mutation and receipt semantics, event resume and resync |
