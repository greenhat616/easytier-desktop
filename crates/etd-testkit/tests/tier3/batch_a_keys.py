"""Private, runner-owned credential publication acceptance; no raw output."""

import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

from product import recovery, spec
from service import Desktop, command, eventually, require_runner
from inventory import digest

PEER_IP = "192.0.2.42"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SERVICE_UNIT = "easytier-desk-host.service"


class KeyLeak(AssertionError):
    """A private marker in a named sink. Carries only the fixed sink name
    and a hit count, never the matched bytes."""

    def __init__(self, sink, hits=None):
        super().__init__(sink)
        self.sink = sink
        self.hits = hits


class ProofFailure(AssertionError):
    """Only fixed, non-secret diagnostic codes may be emitted."""


RPC_STAGES = (
    "transport", "handshake", "markers", "snapshot", "nodes", "redacted-spec",
    "routes-traffic", "receipt", "reclaim", "typed-error", "log-stream-open",
    "log-stream-read", "log-stream-empty", "event-stream",
)


def require(condition, code):
    if not condition:
        raise ProofFailure(code)


def hits(data, patterns):
    return sum(data.count(pattern) for pattern in patterns)


def check(data, patterns, sink):
    found = hits(data, patterns)
    if found:
        raise KeyLeak(sink, found)


def representations(keys, network_secret):
    patterns = {network_secret.encode()}
    for key in keys:
        for value in key.values():
            raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            assert len(raw) == 32, "invalid ephemeral key length"
            patterns.update((raw, value.encode(), raw.hex().encode(), raw.hex().upper().encode(),
                             base64.b64encode(raw), base64.urlsafe_b64encode(raw),
                             base64.b64encode(raw).rstrip(b"="), base64.urlsafe_b64encode(raw).rstrip(b"="),
                             str(list(raw)).encode(), json.dumps(list(raw), separators=(",", ":")).encode()))
    return sorted(patterns)


def key_material():
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        path = Path(directory) / "key-material.json"
        result = command(os.environ["ETD_G2_KEY_FIXTURE"], "--ignored", "--exact", "proof_generate_key_material",
                         env=dict(os.environ, ETD_G2_KEY_FILE=str(path)), check=False)
        assert result.returncode == 0 and path.is_file(), "ephemeral material generation failed"
        keys = json.loads(path.read_bytes())
        path.unlink()
    assert len(keys) == 3, "expected three independent fixture key pairs"
    return keys


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def own(key):
    return {"own_keys": {"private_key": key["private"], "public_key": key["public"]}}


def credential(key):
    return {"credential": {"secret": key["private"]}}


def grant(key):
    return {"credential_id": "runner-credential", "credential_secret": key["private"],
            "groups": [], "allow_relay": False, "allowed_proxy_cidrs": [],
            "expiry_unix": int(time.time()) + 3600, "reusable": True}


def fixture_configuration(case, keys, network_secret, port, address="127.0.0.1"):
    host_key, peer_key, temporary = keys
    configuration = spec()
    configuration.update(network_name=f"batch-a-{uuid.uuid4()}", network_secret=network_secret,
                         peers=[f"tcp://{address}:{port}"], stun_servers=[],
                         stun_servers_v6=[], tcp_stun_servers=[])
    peer_secret, peer_grants = network_secret, []
    configuration["secure_mode"] = own(host_key)
    if case == "credential":
        configuration.update(network_secret="", secure_mode=credential(temporary))
        peer_grants = [grant(temporary)]
    elif case == "managed_credentials":
        configuration["managed_credentials"] = [grant(temporary)]
        peer_key, peer_secret = temporary, None
    elif case != "own_keys":
        raise ValueError("unknown credential proof case")
    return configuration, peer_key, peer_secret, peer_grants


@contextmanager
def peer(configuration, key, secret, grants, port, *, namespace=None, address="127.0.0.1", proxy=None, dial=None):
    require_runner()
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        root = Path(directory)
        bundle = root / "core"
        shutil.copytree(Path(os.environ["ETD_G2_BIN"]) / "cores" / "2.7.1", bundle)
        binary = bundle / ("easytier-core.exe" if os.name == "nt" else "easytier-core")
        assert digest(binary) == os.environ["ETD_G2_SHA"], "fixture kernel digest differs"
        # Only test-owned materials/configuration and a loopback listener.
        listeners = 'listeners = []' if dial is not None else f'listeners = ["tcp://{address}:{port}"]'
        content = [f'instance_name = "{uuid.uuid4()}"', f'instance_id = "{uuid.uuid4()}"',
                   f'ipv4 = "{PEER_IP}/28"', listeners,
                   'stun_servers = []', 'stun_servers_v6 = []', 'tcp_stun_servers = []',
                   '[network_identity]', f'network_name = {json.dumps(configuration["network_name"])}']
        if secret is not None:
            content.append(f'network_secret = {json.dumps(secret)}')
        if dial is not None:
            content.extend(["[[peer]]", f"uri = {json.dumps(dial)}"])
        if key is not None:
            content.extend(['[secure_mode]', 'enabled = true',
                            f'local_private_key = {json.dumps(key["private"])}',
                            f'local_public_key = {json.dumps(key["public"])}'])
        content.extend(['[flags]', 'no_tun = true', 'use_smoltcp = true', 'enable_ipv6 = false',
                        'disable_udp_hole_punching = true', 'disable_upnp = true'])
        for entry in grants:
            content.append('[[managed_credentials]]')
            for field, value in entry.items():
                content.append(f'{field} = {json.dumps(value)}')
        if proxy is not None:
            content.extend(["[[proxy_network]]", f'cidr = {json.dumps(proxy)}'])
        path = root / "config.toml"
        path.write_text("\n".join(content), encoding="utf-8")
        # Fixture qualification uses process liveness and typed observations.
        # Never collect or retain this peer's diagnostic output.
        prefix = ["/usr/sbin/ip", "netns", "exec", namespace] if namespace else []
        management_port = local_port()
        process = subprocess.Popen([*prefix, binary, "-c", path, "--disable-env-parsing",
                                    "--console-log-level", "off", "--file-log-level", "off",
                                    "--rpc-portal", f"127.0.0.1:{management_port}",
                                    "--rpc-portal-whitelist", "127.0.0.1/32"], cwd=root,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
        process.fixture_management_port = management_port
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)


def public_check(host, instance, request, patterns, active, action, diagnostic):
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, request, "0", directory)
        if hasattr(host, "ui"):
            desktop.env["ETD_G2_SESSION_DIR"] = str(host.dir)
        args, env, path = desktop.args(action)
        result = command(*args, env=env, input=json.dumps([[list(pattern) for pattern in patterns], PEER_IP, active]), check=False)
        check(result.stdout.encode(), patterns, "contract-client-stdout")
        check(result.stderr.encode(), patterns, "contract-client-stderr")
        # Only accept exact, compile-time stage markers. Never print RPC
        # status text, native stderr, or arbitrary exception messages.
        stages = [name for line in result.stderr.splitlines() for name in RPC_STAGES
                  if line.strip() == f"KEY_PROOF_STAGE={name}"]
        diagnostic[:] = [stages[-1] if stages else "unmarked-probe"]
        if "KEY_PUBLICATION_LEAK" in result.stdout + result.stderr:
            # The contract client asserts zero matches per sink; the last
            # stage marker names the sink it was reading.
            raise KeyLeak(f"contract:{diagnostic[0]}")
        if result.returncode or not path.is_file():
            return None
        data = path.read_bytes()
        check(data, patterns, "contract-client-reply")
        return json.loads(data)


def scan_log_files(paths, patterns, sink):
    """Whole-file, counts-only scan; returns (files, bytes)."""
    files = size = 0
    for path in paths:
        if not path.is_file():
            continue
        data = path.read_bytes()
        files, size = files + 1, size + len(data)
        check(data, patterns, sink)
    return files, size


def scan_journal(patterns, when, journal):
    """Counts-only scan of the installed service unit's journal. The bytes
    stay in this process's memory: never printed, written or uploaded."""
    if sys.platform != "linux":
        return
    subprocess.run(["journalctl", "--sync"], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
    result = subprocess.run(["journalctl", "--no-pager", "--all", "-o", "cat", "-u", SERVICE_UNIT],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
    require(result.returncode == 0, "journald-read")
    data = result.stdout
    journal.append((when, data.count(b"\n"), len(data), hits(data, patterns)))
    check(data, patterns, f"journald:{when}")


def verify_rendered(host, instance, view, configuration, expected_key, active, diagnostic):
    # Inspect only the protected test generation's logging state; never
    # print its configuration or raw logs.
    diagnostic[:] = ["protected-configuration"]
    epoch = host.runtime / instance / str(view["epoch"])
    with (epoch / "config.toml").open("rb") as stream:
        rendered = tomllib.load(stream)
    require(bool(rendered.get("secure_mode")) == active, "secure-mode-presence")
    identity = {"network_name": configuration["network_name"]}
    if configuration.get("network_secret"):
        identity["network_secret"] = configuration["network_secret"]
    require(rendered.get("network_identity") == identity, "protected-identity")
    require([item["uri"] for item in rendered.get("peer", [])] == configuration.get("peers", []),
            "protected-peer-list")
    require(rendered.get("listeners", []) == configuration.get("listeners", []),
            "protected-listener-list")
    if active:
        require(rendered["secure_mode"].get("local_private_key") == expected_key["private"], "protected-private-key")
        require(rendered["secure_mode"].get("local_public_key") == expected_key["public"], "protected-public-key")
        expected_grants = configuration.get("managed_credentials", [])
        require(rendered.get("managed_credentials", []) == expected_grants, "protected-managed-list")
    else:
        require(not rendered.get("managed_credentials"), "managed-list-cleared")
    diagnostic[:] = ["production-log-policy"]
    for file in epoch.iterdir():
        if file.is_file() and "easytier.log" in file.name and active:
            require(file.stat().st_size == 0, "production-file-logger")


def verify_publication(host, instance, view, request, patterns, active, diagnostic, journal):
    diagnostic[:] = ["host-log-files"]
    files, size = scan_log_files(host.state.glob("host.log*"), patterns, "host.log*")
    if hasattr(host, "log"):
        scan_log_files([host.log], patterns, "session-host-log")
    for action in ("status", "reclaim-report"):
        diagnostic[:] = [action]
        check(json.dumps(host.ctl(action)).encode(), patterns, f"ctl-{action}")
    result = public_check(host, instance, request, patterns, active, "proof_key_publication", diagnostic)
    require(result is not None, "contract-publication")
    diagnostic[:] = ["journald"]
    scan_journal(patterns, f"epoch-{int(view['epoch'])}", journal)
    return (view["epoch"], result["logs"], result["events"], files, size)


def run(case, form, *, namespace=None):
    require_runner()
    keys = key_material()
    network_secret = uuid.uuid4().hex + uuid.uuid4().hex
    patterns = representations(keys, network_secret)
    port = local_port()
    address = "198.51.100.2" if namespace else "127.0.0.1"
    if namespace:
        assert sys.platform == "linux" and form == "service"
    configuration, peer_key, peer_secret, peer_grants = fixture_configuration(case, keys, network_secret, port, address)
    owner_listens = namespace is not None and case == "managed_credentials"
    owner_dial = f"tcp://198.51.100.1:{port}" if owner_listens else None
    if owner_listens:
        configuration.update(peers=[], no_listener=False, listeners=[owner_dial])
    request = str(uuid.uuid4())
    stage = "initialization"
    captured = io.StringIO()
    publication_results = []
    journal = []
    diagnostic = ["not-started"]
    process = None
    try:
        with redirect_stdout(captured), redirect_stderr(captured), ExitStack() as peer_stack:
            def start_peer():
                nonlocal stage, process
                stage = "private peer preparation"
                diagnostic[:] = ["peer-start"]
                require(process is None, "previous-peer-not-closed")
                process = peer_stack.enter_context(peer(configuration, peer_key, peer_secret, peer_grants,
                                                        port,
                                                        namespace=namespace, address=address, dial=owner_dial))
                diagnostic[:] = ["peer-listener"]
                def listening():
                    require(process.poll() is None, "peer-exited-before-listener")
                    if namespace:
                        from batch_a_key_baseline import peer_sockets
                        readiness_address = "127.0.0.1" if owner_listens else address
                        readiness_port = process.fixture_management_port if owner_listens else port
                        listener, _ = peer_sockets(process, readiness_port, readiness_address, namespace)
                        return listener is True
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                            return True
                    except OSError:
                        return False
                eventually("private fixture listener", listening, bool)
                diagnostic[:] = ["host-generation-start"]
            def prepare():
                nonlocal stage
                if owner_listens:
                    stage = "owner generation start"
                else:
                    start_peer()

            def verify(host, instance, view, snapshot):
                nonlocal stage, process
                stage = f"epoch {view['epoch']} protected configuration"
                try:
                    verify_rendered(host, instance, view, configuration,
                                    keys[2] if case == "credential" else keys[0], True, diagnostic)
                    if owner_listens:
                        start_peer()
                    stage = f"epoch {view['epoch']} admission"
                    require(process is not None, "peer-not-prepared")
                    def admitted():
                        require(process.poll() is None, "peer-exited-before-admission")
                        result = public_check(host, instance, request, patterns, True,
                                              "proof_key_admission", diagnostic)
                        if result is None:
                            return None
                        if not result["peer_seen"]:
                            diagnostic[:] = ["peer-absent-from-nodes"]
                            if result["remote_nodes"] == 0:
                                diagnostic[:] = ["no-remote-nodes"]
                            elif result["remote_ipv4"] == 0:
                                diagnostic[:] = ["remote-nodes-no-ipv4"]
                        return result["peer_seen"]
                    eventually("authorized test peer admission", admitted, lambda value: value is True)
                    require(process.poll() is None, "peer-exited-after-admission")
                    stage = f"epoch {view['epoch']} publication"
                    publication_results.append(verify_publication(
                        host, instance, view, request, patterns, True, diagnostic, journal))
                finally:
                    peer_stack.close()
                    process = None
            def cleared(host, instance, view, snapshot):
                nonlocal stage
                stage = "cleared generation publication"
                verify_rendered(host, instance, view, replacement, None, False, diagnostic)
                publication_results.append(verify_publication(
                    host, instance, view, request, patterns, False, diagnostic, journal))
            replacement = {**configuration, "secure_mode": None, "managed_credentials": [],
                           "network_secret": "", "peers": [], "listeners": [], "no_listener": True}
            args = dict(configuration=configuration, verify_configuration=verify,
                        replacement=replacement, verify_replacement=cleared, request_id=request,
                        prepare_generation=prepare,
                        verify_output=lambda value: check(json.dumps(value).encode(), patterns,
                                                          "lifecycle-output"))
            if form == "session":
                assert os.name == "nt", "Windows-only session"
                from session import recovery as session_recovery
                session_recovery(**args)
            elif form == "service":
                recovery(**args)
            else:
                raise ValueError("unknown host form")
            stage = "captured host lifecycle and cleanup output"
            check(captured.getvalue().encode(), patterns, "captured-lifecycle-output")
            stage = "journald at teardown"
            diagnostic[:] = ["journald"]
            scan_journal(patterns, "teardown", journal)
    except KeyLeak as leak:
        # Fixed sink name and a count only; no matched bytes.
        found = "unknown" if leak.hits is None else int(leak.hits)
        print(f"key non-disclosure failed at {stage}: sink={leak.sink} hits={found}", flush=True)
        raise SystemExit(1) from None
    except ProofFailure as error:
        # ProofFailure is created only by fixed-code require() calls above.
        print(f"credential proof failed at {stage}: {diagnostic[0]} / {error}", flush=True)
        raise SystemExit(1) from None
    except Exception as error:
        # Never print the exception text, raw capture or traceback. Only
        # builtin exception classes selected by this fixed allowlist.
        kinds = (AssertionError, TimeoutError, FileNotFoundError, PermissionError,
                 OSError, ValueError, KeyError, subprocess.TimeoutExpired)
        kind = next((cls.__name__ for cls in kinds if type(error) is cls), "other")
        print(f"credential proof failed at {stage}: {diagnostic[0]} / {kind}", flush=True)
        raise SystemExit(1) from None
    finally:
        captured.close()
    print("key-bearing generations: public logs contain host events only (possibly empty)", flush=True)
    for epoch, logs, events, files, size in publication_results:
        print(f"publication verified epoch {int(epoch)}: contract hello/snapshot/Query(nodes,routes,traffic)/"
              f"receipt/reclaim/typed-error hits=0, StreamLogs lines={int(logs)} hits=0, "
              f"events={int(events)} hits=0, ctl status/reclaim-report hits=0, "
              f"host.log* files={int(files)} bytes={int(size)} hits=0", flush=True)
    for when, lines, size, found in journal:
        print(f"journald {SERVICE_UNIT} {when}: lines={int(lines)} bytes={int(size)} hits={int(found)}", flush=True)
    print(f"credential proof {case}/{form}: lifecycle, admission, publication and cleanup passed", flush=True)


if __name__ == "__main__":
    try:
        run(*sys.argv[1].split(":"))
    except Exception:
        # Even fixture initialization errors must not expose material.
        print("credential proof initialization failed", flush=True)
        raise SystemExit(1) from None
