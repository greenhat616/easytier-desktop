"""Private, runner-owned credential publication acceptance; no raw output."""

import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid

from product import recovery, spec
from service import Desktop, Service, command, eventually, require_runner
from inventory import digest

PEER_IP = "192.0.2.42"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SERVICE_UNIT = "easytier-desk-host.service"


class KeyLeak(AssertionError):
    """A private marker in a named sink. Carries only the fixed sink name
    and a hit count, never the matched bytes."""

    def __init__(self, sink, hits):
        super().__init__(sink)
        self.sink = sink
        self.hits = int(hits)


class ProofFailure(AssertionError):
    """Only fixed, non-secret diagnostic codes may be emitted."""


RPC_STAGES = (
    "transport", "handshake", "markers", "snapshot", "nodes", "redacted-spec",
    "routes", "traffic", "receipt", "reclaim", "typed-error", "log-stream-open",
    "log-stream-read", "log-stream-empty", "event-stream", "event-stream-open",
    "event-stream-timeout", "event-stream-error", "event-stream-ended", "event-stream-empty", "event-stream-resync", "event-stream-gap",
)

# Fixed output categories the contract probe (desktop.rs) reports a hit count
# for. Its only leak report is `KEY_LEAK sink=<category> hits=<count>`.
CONTRACT_SINKS = (
    "hello", "snapshot", "query-nodes", "redacted-spec", "query-routes", "query-traffic",
    "receipt", "reclaim-report", "typed-error-message", "typed-error-details",
    "host-stream-logs", "stream-logs", "events",
)
CONTRACT_LEAK = re.compile(r"KEY_LEAK sink=([a-z-]+) hits=([0-9]+)")


def require(condition, code):
    if not condition:
        raise ProofFailure(code)


def hits(data, patterns):
    return sum(data.count(pattern) for pattern in patterns)


def check(data, patterns, sink):
    found = hits(data, patterns)
    if found:
        raise KeyLeak(sink, found)


def encodings(raw):
    """Every agreed representation of one secret byte string."""
    return {raw, raw.hex().encode(), raw.hex().upper().encode(),
            base64.b64encode(raw), base64.urlsafe_b64encode(raw),
            base64.b64encode(raw).rstrip(b"="), base64.urlsafe_b64encode(raw).rstrip(b"="),
            str(list(raw)).encode(), json.dumps(list(raw), separators=(",", ":")).encode()}


def clamp(raw):
    """The X25519 scalar the kernel derives from a private key (RFC 7748)."""
    scalar = bytearray(raw)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return bytes(scalar)


def representations(keys, network_secret):
    # The network secret is text: its UTF-8 bytes in every representation.
    patterns = encodings(network_secret.encode())
    for key in keys:
        for name, value in key.items():
            raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            assert len(raw) == 32, "invalid ephemeral key length"
            patterns.add(value.encode())
            patterns.update(encodings(raw))
            if name == "private":
                patterns.update(encodings(clamp(raw)))
    return sorted(patterns)


def contract_leak(output):
    """The contract probe's own counted leak report, or None. A leak marker
    without a well-formed report is a failure in its own right."""
    for line in output.splitlines():
        found = CONTRACT_LEAK.fullmatch(line.strip())
        if found and found[1] in CONTRACT_SINKS:
            return KeyLeak(f"contract:{found[1]}", int(found[2]))
    if "KEY_PUBLICATION_LEAK" in output:
        raise ProofFailure("contract-leak-unreported")
    return None


def sentinel_self_test():
    """Inert, test-owned values: the marker set covers every agreed form, and
    a hit fails with its sink and a count only. Nothing here is a secret."""
    secret = "etd-inert-sentinel~?"
    private = base64.urlsafe_b64encode(bytes([0xfb, 0xff, *range(3, 33)])).rstrip(b"=").decode()
    public = base64.urlsafe_b64encode(bytes(range(64, 96))).rstrip(b"=").decode()
    patterns = set(representations([{"private": private, "public": public}], secret))
    expected = {
        # network secret: raw, hex, HEX, base64 (padded, unpadded, both alphabets), byte lists
        b"etd-inert-sentinel~?", b"6574642d696e6572742d73656e74696e656c7e3f",
        b"6574642D696E6572742D73656E74696E656C7E3F", b"ZXRkLWluZXJ0LXNlbnRpbmVsfj8=",
        b"ZXRkLWluZXJ0LXNlbnRpbmVsfj8",
        b"[101,116,100,45,105,110,101,114,116,45,115,101,110,116,105,110,101,108,126,63]",
        b"[101, 116, 100, 45, 105, 110, 101, 114, 116, 45, 115, 101, 110, 116, 105, 110, 101, "
        b"108, 126, 63]",
        # private key as given, and its raw forms
        b"-_8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
        b"+/8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", b"+/8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
        b"-_8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        b"fbff030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        b"FBFF030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
        bytes([0xfb, 0xff, *range(3, 33)]),
        # clamped private scalar
        bytes([0xf8, 0xff, *range(3, 32), 0x60]),
        b"f8ff030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f60",
        b"F8FF030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F60",
        b"+P8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A=", b"+P8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A",
        b"-P8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A=", b"-P8DBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A",
        b"[248,255,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,96]",
        # public key as given and raw
        public.encode(), bytes(range(64, 96)),
    }
    missing = sum(form not in patterns for form in expected)
    require(missing == 0, f"sentinel-marker-set-missing-{missing}")
    # A hit fails with sink and count only, never content.
    for form in expected:
        try:
            check(b"prefix " + form + b" middle " + form, sorted(patterns), "sentinel-sink")
        except KeyLeak as leak:
            require(leak.sink == "sentinel-sink" and leak.hits >= 2, "sentinel-leak-count")
            require(str(leak) == "sentinel-sink" and leak.args == ("sentinel-sink",),
                    "sentinel-leak-content")
        else:
            raise ProofFailure("sentinel-leak-not-detected")
    check(b"nothing private here", sorted(patterns), "sentinel-sink")
    # Contract probe failure path: a fixed category and a count.
    leak = contract_leak("KEY_PROOF_STAGE=routes\nKEY_LEAK sink=query-routes hits=3\n")
    require(leak is not None and leak.sink == "contract:query-routes" and leak.hits == 3,
            "sentinel-contract-report")
    require(contract_leak("KEY_PROOF_STAGE=traffic\n") is None, "sentinel-contract-clean")
    for malformed in ("KEY_PUBLICATION_LEAK\n", "KEY_LEAK sink=unlisted hits=1\nKEY_PUBLICATION_LEAK\n"):
        try:
            contract_leak(malformed)
        except ProofFailure as error:
            require(str(error) == "contract-leak-unreported", "sentinel-contract-malformed")
        else:
            raise ProofFailure("sentinel-contract-malformed-accepted")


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
        # The contract probe counts matches per fixed output category.
        leak = contract_leak(result.stderr)
        if leak is not None:
            raise leak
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
    """Counts-only scan of the installed service unit's journal (Linux). The
    bytes stay in this process's memory: never printed, written or uploaded."""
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


class ServiceLog:
    """Cumulative since before launchd installation, including late-flushed events."""

    def __init__(self, host):
        self.start = time.strftime("%Y-%m-%d %H:%M:%S")
        self.samples = []
        self.canaries = set()
        self.host, self.core = str(host.host), str(host.core)

    def scan(self, patterns, when):
        canary = None
        if when.startswith("epoch-"):
            canary = f"etd-proof-{uuid.uuid4()}"
            subprocess.run(["/usr/bin/logger", "-p", "user.notice", canary], timeout=10,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True)
            self.canaries.add(canary)
        needs_launchd = when in ("key-free", "post-uninstall")
        deadline = time.monotonic() + 30
        while True:
            counts, size, seen = self.read_counts(patterns, canary)
            require(counts[0] == counts[1] == 0, "unexpected-unified-host-or-core-record")
            if (not canary or seen) and (not needs_launchd or counts[2] > 0):
                break
            require(time.monotonic() < deadline,
                    "unified-log-canary-missing" if canary and not seen else "unified-log-launchd-empty")
            time.sleep(3)
        self.samples.append((when, *counts, size))

    def read_counts(self, patterns, canary=None):
        label = "easytier-desk-host"
        domain = f"system/{label}"
        host_paths = (self.host, "/System/Volumes/Data" + self.host)
        core_paths = (self.core, "/System/Volumes/Data" + self.core)
        images = ", ".join(f'"{path}"' for path in (*host_paths, *core_paths))
        predicate = (f'processImagePath IN {{{images}}} OR '
                     f'(process == "launchd" AND (eventMessage CONTAINS "{label}" OR '
                     f'category IN {{"{label}", "{domain}"}} OR category BEGINSWITH "{domain} [")) OR '
                     'process IN {"pfctl", "route", "ifconfig"}')
        if canary:
            predicate += f' OR eventMessage == "{canary}"'
        result = subprocess.run(["/usr/bin/log", "show", "--style", "json", "--info", "--debug",
                                 "--start", self.start, "--predicate", predicate],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
        require(result.returncode == 0, "unified-log-read")
        check(result.stdout, patterns, "unified-log")
        records = json.loads(result.stdout)
        require(isinstance(records, list), "unified-log-format")
        counts = [0, 0, 0, 0]
        size = 0
        seen = False
        for record in records:
            message = record.get("eventMessage")
            if canary and message == canary:
                seen = True
            image = record.get("processImagePath", "")
            category = record.get("category") or ""
            if image in host_paths:
                source = 0
            elif image in core_paths:
                source = 1
            elif Path(image).name == "launchd" and (label in (message or "") or category in (label, domain) or
                                                    category.startswith(domain + " [")):
                source = 2
            elif Path(image).name in ("pfctl", "route", "ifconfig"):
                source = 3
            else:
                continue
            data = (message or "").encode()
            check(data, patterns, "unified-log-message")
            counts[source] += 1
            size += len(data)
        return counts, size, seen

    def scan_full_window(self, patterns, epochs=4):
        # Only this disposable CI row's generated values are matched. Consume
        # OS records directly from a pipe, retaining only counts and canary IDs.
        with subprocess.Popen(["/usr/bin/log", "show", "--style", "ndjson", "--info", "--debug",
                               "--start", self.start], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            timeout = threading.Timer(240, proc.kill)
            timeout.start()
            seen = set()
            records = size = 0
            try:
                for raw in proc.stdout:
                    size += len(raw)
                    check(raw, patterns, "unified-log-full-window")
                    record = json.loads(raw)
                    require(isinstance(record, dict), "unified-log-full-window-format")
                    if "timestamp" in record:
                        records += 1
                    message = record.get("eventMessage")
                    if isinstance(message, str):
                        check(message.encode(), patterns, "unified-log-full-window-message")
                        if message in self.canaries:
                            seen.add(message)
                require(proc.wait() == 0, "unified-log-full-window-read")
            finally:
                timeout.cancel()
                if proc.poll() is None:
                    proc.kill()
        require(records > 0 and len(seen) == len(self.canaries) == epochs, "unified-log-full-window-control")
        return records, size, len(seen)


def verify_launchd_stdio(host):
    path = Path("/Library/LaunchDaemons/easytier-desk-host.plist")
    require(path.is_file() and not path.is_symlink(), "launchd-plist-unavailable")
    with path.open("rb") as stream:
        plist = plistlib.load(stream)
    require(plist.get("Label") == "easytier-desk-host" and
            plist.get("ProgramArguments", [])[:1] == [str(host.host)], "launchd-plist-identity")
    require("StandardOutPath" not in plist and "StandardErrorPath" not in plist,
            "launchd-stdio-destination-present")


def epoch_file_log_dir(host, instance, epoch):
    import psutil
    expected = (host.runtime / instance / str(epoch)).resolve(strict=True)
    require(expected.is_dir(), "epoch-directory")
    processes = [proc for proc in psutil.process_iter(["exe"]) if proc.info["exe"] == str(host.core)]
    require(len(processes) == 1, "single-installed-kernel")
    args = processes[0].cmdline()
    paths = [Path(value) for flag, value in zip(args, args[1:]) if flag == "--file-log-dir"]
    require(len(paths) == 1 and paths[0].is_absolute(), "single-absolute-file-log-dir")
    actual = paths[0].resolve(strict=True)
    require(actual == expected and actual.is_dir(), "file-log-dir-matches-epoch")
    return actual


def epoch_logs(root):
    # scandir propagates listing errors. Inspect only ordinary files in the owned tree.
    with os.scandir(root) as entries:
        for item in entries:
            require(not item.is_symlink(), "linked-epoch-entry")
            if item.is_dir(follow_symlinks=False):
                yield from epoch_logs(item.path)
            elif ".log" in item.name and item.is_file(follow_symlinks=False):
                yield Path(item.path)


def scan_files(host, patterns, epoch_dir=None):
    files, size = scan_log_files(host.state.glob("host.log*"), patterns, "host.log*")
    if epoch_dir is None and not host.runtime.exists():
        return files, size, 0, 0
    epochs, epoch_size = scan_log_files(epoch_logs(epoch_dir or host.runtime), patterns, "epoch-logs")
    return files, size, epochs, epoch_size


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
    verify_launchd_stdio(host)
    directory = epoch_file_log_dir(host, instance, view["epoch"])
    files, size, epochs, epoch_size = scan_files(host, patterns, directory)
    if active:
        require(epoch_size == 0, "key-epoch-raw-file-logger")
    require(files > 0 and size > 0, "host-files-empty")
    if hasattr(host, "log"):
        scan_log_files([host.log], patterns, "session-host-log")
    for action in ("status", "reclaim-report"):
        diagnostic[:] = [action]
        check(json.dumps(host.ctl(action)).encode(), patterns, f"ctl-{action}")
    result = public_check(host, instance, request, patterns, active, "proof_key_publication", diagnostic)
    require(result is not None, "contract-publication")
    diagnostic[:] = ["unified-log"]
    journal.scan(patterns, f"epoch-{int(view['epoch'])}")
    return (view["epoch"], result["host_logs"], result["logs"], result["events"], files, size, epochs, epoch_size)


def run(case, form, *, namespace=None):
    require_runner()
    require(sys.platform == "darwin" and form == "service" and namespace is None and
            os.environ.get("GITHUB_REF_NAME") == "wbs/CA-macos-key-proof", "proof-scope")
    sentinel_self_test()
    print("sentinel self-test passed: marker set and counted failure paths", flush=True)
    keys = key_material()
    network_secret = uuid.uuid4().hex + uuid.uuid4().hex
    patterns = representations(keys, network_secret)
    port = local_port()
    address = "198.51.100.2" if namespace else "127.0.0.1"
    if namespace:
        assert sys.platform == "linux" and form == "service"
    configuration, peer_key, peer_secret, peer_grants = fixture_configuration(case, keys, network_secret, port, address)
    owner_listens = case == "managed_credentials"
    owner_dial = f"tcp://127.0.0.1:{port}" if owner_listens else None
    if owner_listens:
        configuration.update(peers=[], no_listener=False, listeners=[owner_dial])
    request = str(uuid.uuid4())
    stage = "initialization"
    captured = io.StringIO()
    publication_results = []
    host_paths = Service()
    journal = ServiceLog(host_paths)
    teardown_files = []
    stopped_samples = []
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
                    from batch_a_key_baseline import peer_sockets
                    readiness_port = process.fixture_management_port if owner_listens else port
                    listener, _ = peer_sockets(process, readiness_port, address)
                    return listener is True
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
            def stopped(host, instance):
                verify_launchd_stdio(host)
                result = public_check(host, instance, request, patterns, False, "proof_key_stopped", diagnostic)
                require(result is not None, "stopped-contract-publication")
                stopped_samples.append(result)
                for action in ("status", "reclaim-report"):
                    check(json.dumps(host.ctl(action)).encode(), patterns, f"ctl-{action}")
                teardown_files.append(("after-stop", *scan_files(host, patterns)))
                journal.scan(patterns, "after-stop")

            args = dict(verify_stopped=stopped, configuration=configuration, verify_configuration=verify,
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
            stage = "post-uninstall publication"
            diagnostic[:] = ["post-uninstall"]
            teardown_files.append(("post-uninstall", *scan_files(host_paths, patterns)))
            journal.scan(patterns, "post-uninstall")
            full_records, full_bytes, full_canaries = journal.scan_full_window(patterns)
            require(len(publication_results) == 4 and len({row[0] for row in publication_results}) == 4,
                    "four-distinct-epochs")
            require(not list(host_paths.runtime.rglob("config.toml")), "residual-epoch-config")
    except KeyLeak as leak:
        # Fixed sink name and a count only; no matched bytes.
        print(f"key non-disclosure failed at {stage}: sink={leak.sink} hits={int(leak.hits)}", flush=True)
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
    for epoch, host_logs, logs, events, files, size, epochs, epoch_size in publication_results:
        print(f"publication verified epoch {int(epoch)}: contract {'/'.join(CONTRACT_SINKS[:-2])} "
              f"hits=0, host-stream={host_logs} instance-stream={logs} hits=0, "
              f"events={int(events)} hits=0, ctl status/reclaim-report hits=0, "
              f"host.log* files={files} bytes={size} hits=0, actual-dir=verified epoch-files={epochs} bytes={epoch_size} hits=0", flush=True)
    for row in stopped_samples:
        print(f"after-stop host-stream={row['host_logs']} instance-stream={row['logs']} events={row['events']} hits=0", flush=True)
    for when, files, size, epochs, epoch_size in teardown_files:
        print(f"{when} host-files={files} bytes={size} epoch-files={epochs} bytes={epoch_size} hits=0", flush=True)
    print("unified-log scope: stored records visible to log show; private argument placeholders remain redacted", flush=True)
    for when, host, kernel, launchd, helpers, size in journal.samples:
        control = " epoch-canary=seen" if when.startswith("epoch-") else ""
        print(f"unified-log {when} cumulative host={host} kernel={kernel} launchd={launchd} "
              f"helpers={helpers} bytes={size} hits=0{control}", flush=True)
    print("launchd installed plist: StandardOutPath absent, StandardErrorPath absent in all epochs and after stop", flush=True)
    print(f"unified-log full-window records={full_records} bytes={full_bytes} epoch-canaries={full_canaries} hits=0", flush=True)
    print(f"credential proof {case}/{form}: lifecycle, admission, publication and cleanup passed", flush=True)


if __name__ == "__main__":
    try:
        run(*sys.argv[1].split(":"))
    except Exception:
        # Even fixture initialization errors must not expose material.
        print("credential proof initialization failed", flush=True)
        raise SystemExit(1) from None
