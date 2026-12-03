"""Synthetic fixture checks shared with the authenticated macOS service proof."""
import base64
import json
import os
from pathlib import Path
import re
import tempfile
import time
import tomllib
import uuid
from product import spec
from service import Desktop, command

PEER_IP = "192.0.2.42"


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
    "log-stream-read", "log-stream-empty", "event-stream",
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


def epoch_file_log_dir(host, instance, epoch):
    import psutil
    expected = (host.runtime / instance / str(epoch)).resolve(strict=True)
    require(expected.is_dir(), "epoch-directory")
    processes = [proc for proc in psutil.process_iter(["exe"]) if proc.info["exe"] and Path(proc.info["exe"]) == host.core]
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
            require(not item.is_symlink() and not Path(item.path).is_junction(), "linked-epoch-entry")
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
