"""Batch B native proof (topic#118) on an isolated Linux link: ACL, Magic DNS
and the WireGuard portal through the installed System service.

Each row runs the full lifecycle (start, kernel crash, host crash, changed
generations, stop, uninstall). The effect is observed from the peer side of
a test-owned network namespace. Every product sink and journald is scanned
for every representation of the run-generated secrets; a hit fails with its
sink and a count only. Nothing raw is printed, written or uploaded.
"""
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

import psutil

from batch_a_key_baseline import peer_sockets, query_nodes
from batch_a_key_netns import local_topology
from consistency import check_closed
from batch_a_keys import (CONTRACT_LEAK, CONTRACT_SINKS, RPC_STAGES, SERVICE_UNIT, KeyLeak,
                          ProofFailure, check, clamp, encodings, hits, local_port, require,
                          scan_journal, scan_log_files, sentinel_self_test)
from inventory import digest
from product import recovery, spec
from service import Desktop, command, eventually, require_runner

IP = "/usr/sbin/ip"
HOST_IP, PEER_IP = "192.0.2.41", "192.0.2.42"
# Forwarded traffic: a second namespace on a subnet the host proxies, so a
# packet from the peer reaches the host addressed to an IP that is not its own.
FORWARD_LINK = ("198.51.100.5", "198.51.100.6")
FORWARD_SUBNET = "198.51.100.4/30"
TRAFFIC = Path(__file__).with_name("batch_b_traffic.py")
# The portal refuses documentation and loopback endpoints: its link uses a
# private /30 that the runner does not route.
LINKS = {"wireguard": ("10.254.73.1", "10.254.73.2")}
DEFAULT_LINK = ("198.51.100.1", "198.51.100.2")
DEVICE = "proof-device"
# Inside the network's /28, so the host's own replies route back over its TUN.
DEVICE_IP = "192.0.2.45"
CB_SINKS = CONTRACT_SINKS + (
    "apply-receipt", "apply-error-message", "apply-error-details", "claim-receipt",
    "claim-file", "claim-error-message", "claim-error-details", "rotate-receipt",
    "rotate-error-message", "rotate-error-details", "allow-error-message",
    "allow-error-details",
)
TCP_TIMEOUT = "3"


def wire(patterns):
    return [list(pattern) for pattern in patterns]


def probe_leak(output):
    """The probe's counted leak report, or None; a marker without a
    well-formed report fails in its own right."""
    for line in output.splitlines():
        found = CONTRACT_LEAK.fullmatch(line.strip())
        if found and found[1] in CB_SINKS:
            return KeyLeak(f"contract:{found[1]}", int(found[2]))
    if "KEY_PUBLICATION_LEAK" in output:
        raise ProofFailure("contract-leak-unreported")
    return None


def probe(action, instance, request, payload, patterns, user=None):
    """Run one contract probe operation; markers travel on stdin only. The
    reply file is read into memory and removed at once. `user`: a local
    account (pwd entry) to run it as, with no supplementary groups."""
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        desktop = Desktop(instance, request, "0", directory)
        args, env, path = desktop.args(action)
        extra = {}
        if user is not None:
            image = Path(directory) / "probe"
            shutil.copy2(args[0], image)
            image.chmod(0o755)
            os.chown(directory, user.pw_uid, user.pw_gid)
            args = [str(image), *args[1:]]
            extra = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [],
                     "cwd": directory}
        result = command(*args, env=env, input=json.dumps(payload), check=False, timeout=180,
                         **extra)
        check(result.stdout.encode(), patterns, "contract-client-stdout")
        check(result.stderr.encode(), patterns, "contract-client-stderr")
        leak = probe_leak(result.stderr)
        if leak is not None:
            raise leak
        # Only exact, compile-time stage markers; never status text or stderr.
        stages = [name for line in result.stderr.splitlines() for name in RPC_STAGES
                  if line.strip() == f"KEY_PROOF_STAGE={name}"]
        # Event payload variant names and counts only (alphanumeric, bounded).
        for line in result.stderr.splitlines():
            found = re.fullmatch(r"KEY_PROOF_EVENT_KIND=([A-Za-z0-9]{1,40}):(\d{1,9})", line.strip())
            if found:
                print(f"event kind {found[1]}={int(found[2])}", file=sys.__stdout__, flush=True)
        require(result.returncode == 0 and path.is_file(),
                f"probe-{action}" + (f"-at-{stages[-1]}" if stages else ""))
        data = path.read_bytes()
        path.unlink()
    return json.loads(data)


def traffic(namespace, *args, timeout=60):
    prefix = [IP, "netns", "exec", namespace] if namespace else []
    result = command(*prefix, sys.executable, "-B", TRAFFIC, *args, check=False, timeout=timeout)
    require(result.returncode == 0 and result.stdout.strip(), "traffic-helper")
    return json.loads(result.stdout.strip().splitlines()[-1])


@contextmanager
def servers(namespace, tcp_ports=(), udp_ports=()):
    prefix = [IP, "netns", "exec", namespace] if namespace else []
    process = subprocess.Popen([*prefix, sys.executable, "-B", str(TRAFFIC), "serve",
                                ",".join(map(str, tcp_ports)), ",".join(map(str, udp_ports))],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    try:
        require(process.stdout.readline().strip() == "READY", "traffic-server")
        yield process
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


@contextmanager
def tun_peer(namespace, address, port, network_name, network_secret, hostname, groups=()):
    """A plain EasyTier peer with its own TUN, inside the test namespace only.
    Its configuration holds test-owned values (`groups`: throwaway ACL group
    credentials it declares and is a member of); its output is discarded."""
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        root = Path(directory)
        bundle = root / "core"
        shutil.copytree(Path(os.environ["ETD_G2_BIN"]) / "cores" / "2.7.1", bundle)
        binary = bundle / "easytier-core"
        require(digest(binary) == os.environ["ETD_G2_SHA"], "fixture-kernel-digest")
        content = [f'instance_name = "{uuid.uuid4()}"', f'instance_id = "{uuid.uuid4()}"',
                   f'hostname = {json.dumps(hostname)}', f'ipv4 = "{PEER_IP}/28"',
                   f'listeners = ["tcp://{address}:{port}"]',
                   'stun_servers = []', 'stun_servers_v6 = []', 'tcp_stun_servers = []',
                   '[network_identity]', f'network_name = {json.dumps(network_name)}',
                   f'network_secret = {json.dumps(network_secret)}',
                   '[flags]', 'no_tun = false', 'dev_name = "etdpeer0"', 'enable_ipv6 = false',
                   'disable_udp_hole_punching = true', 'disable_upnp = true']
        if groups:
            content.extend(['[acl.acl_v1.group]',
                            f'members = {json.dumps([name for name, _ in groups])}'])
            for name, secret in groups:
                content.extend(['[[acl.acl_v1.group.declares]]',
                                f'group_name = {json.dumps(name)}',
                                f'group_secret = {json.dumps(secret)}'])
        path = root / "config.toml"
        path.write_text("\n".join(content), encoding="utf-8")
        management = local_port()
        process = subprocess.Popen([IP, "netns", "exec", namespace, binary, "-c", path,
                                    "--disable-env-parsing", "--console-log-level", "off",
                                    "--file-log-level", "off",
                                    "--rpc-portal", f"127.0.0.1:{management}",
                                    "--rpc-portal-whitelist", "127.0.0.1/32"],
                                   cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            def listening():
                require(process.poll() is None, "peer-exited-before-listener")
                listener, _ = peer_sockets(process, port, address, namespace)
                return listener is True
            eventually("test peer listener", listening, bool)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)


def ping(namespace, target, count=3, interface=None):
    prefix = [IP, "netns", "exec", namespace] if namespace else []
    extra = ["-I", interface] if interface else []
    result = command(*prefix, "ping", "-n", "-q", "-c", str(count), "-i", "0.3", "-W", "2",
                     *extra, target, check=False, timeout=60)
    for line in result.stdout.splitlines():
        if " received" in line:
            return int(line.split(",")[1].split()[0])
    return 0


def rendered(host, instance, view):
    """The protected generation's launch file, in memory only."""
    with (host.runtime / instance / str(view["epoch"]) / "config.toml").open("rb") as stream:
        return tomllib.load(stream)


LOG_LEVELS = ("default", "off", "error", "warn", "info", "debug", "trace")


def scan_epoch_logs(directory, epoch_dir, skip, markers):
    """(files, bytes) under the kernel's log directory, which must resolve to
    the epoch directory itself. Enumeration errors propagate; every file but
    `skip` is scanned whole. Counts only."""
    require(Path(directory).resolve(strict=True) == Path(epoch_dir).resolve(strict=True),
            "file-log-dir-not-epoch")
    def fail(error):
        raise error
    files = size = 0
    for root, _, names in os.walk(directory, onerror=fail, followlinks=False):
        for name in sorted(names):
            path = Path(root) / name
            if path.resolve() == Path(skip).resolve():
                continue
            data = path.read_bytes()
            files, size = files + 1, size + len(data)
            check(data, markers, "kernel-file-log")
    return files, size


def kernel_file_logs(host, instance, view, markers):
    """The live kernel's own file log directory and level, read from its
    command line while it runs; the directory must be the epoch's."""
    epoch_dir = host.runtime / instance / str(view["epoch"])
    launch = str(epoch_dir / "config.toml")
    kernels = []
    for process in psutil.process_iter(["cmdline"]):
        args = process.info["cmdline"] or []
        if launch in args:
            kernels.append(args)
    require(len(kernels) == 1, "file-log-kernel")
    args = kernels[0]

    def value(flag):
        return args[args.index(flag) + 1] if flag in args[:-1] else None
    directory, level = value("--file-log-dir"), value("--file-log-level") or "default"
    require(directory is not None, "file-log-dir-missing")
    require(level in LOG_LEVELS, "file-log-level-unrecognised")
    files, size = scan_epoch_logs(directory, epoch_dir, launch, markers)
    return {"level": level, "files": files, "bytes": size}


ERROR_CODE = re.compile(r"ERROR_CODE_[A-Z0-9_]{1,48}")


def code_label(body):
    """A refusal code for printing: a validated enum name only."""
    code = body.get("error_code") if isinstance(body, dict) else None
    if code is None:
        return "NONE"
    return code if isinstance(code, str) and ERROR_CODE.fullmatch(code) else "UNRECOGNISED"


def refusal_label(action, body):
    """A fixed label for a refused operation: the validated code and the
    number of features the host named, never their text."""
    features = body.get("features", []) if isinstance(body, dict) else []
    return f"{action}-refused-{code_label(body)}-features={len(features)}"


def resolve(name):
    command("resolvectl", "flush-caches", check=False)
    return traffic(None, "resolve", name)


def derive_device_key(master, name):
    """Upstream named-device derivation: HKDF-SHA256, one output block."""
    label = b"wireguard-client"
    info = (len(label).to_bytes(4, "big") + label
            + len(name.encode()).to_bytes(4, "big") + name.encode())
    prk = hmac.new(b"easytier/wireguard-portal/v1", master, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def device_file(text):
    """Parse the claimed device file; values stay in memory."""
    fields = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("["):
            key, value = line.split("=", 1)
            fields[key.strip()] = value.split("#", 1)[0].strip()
    require(all(key in fields for key in
                ("PrivateKey", "Address", "PublicKey", "AllowedIPs", "Endpoint")), "device-file-shape")
    private = base64.b64decode(fields["PrivateKey"], validate=True)
    require(len(private) == 32, "device-key-length")
    return {"private": private, "private_text": fields["PrivateKey"],
            "address": fields["Address"], "public": fields["PublicKey"],
            "allowed": [item.strip() for item in fields["AllowedIPs"].split(",") if item.strip()],
            "endpoint": fields["Endpoint"]}


@contextmanager
def wireguard(namespace, device):
    """A real kernel WireGuard peer in the test namespace."""
    name = "etdwg0"
    def ns(*args, **kwargs):
        return command(IP, "netns", "exec", namespace, *args, **kwargs)
    ns(IP, "link", "add", name, "type", "wireguard")
    try:
        ns("wg", "set", name, "private-key", "/dev/stdin", input=device["private_text"] + "\n")
        ns("wg", "set", name, "peer", device["public"], "endpoint", device["endpoint"],
           "allowed-ips", ",".join(device["allowed"]), "persistent-keepalive", "5")
        ns(IP, "addr", "add", device["address"], "dev", name)
        ns(IP, "link", "set", name, "up")
        for prefix in device["allowed"]:
            network = ipaddress.ip_network(prefix, strict=False)
            if network.version == 4 and network.prefixlen < 32:
                ns(IP, "route", "replace", str(network), "dev", name)
        yield name
    finally:
        ns(IP, "link", "del", name, check=False)


def wireguard_facts(namespace, name):
    """Booleans only: whether the host's virtual IP routes over the device,
    and whether the device has sent and received any bytes."""
    route = command(IP, "netns", "exec", namespace, IP, "-j", "route", "get", HOST_IP,
                    check=False)
    routed = route.returncode == 0 and any(
        entry.get("dev") == name for entry in json.loads(route.stdout or "[]"))
    transfer = command(IP, "netns", "exec", namespace, "wg", "show", name, "transfer",
                       check=False).stdout.split()
    rx, tx = (int(transfer[1]), int(transfer[2])) if len(transfer) == 3 else (0, 0)
    return f"routed={routed} rx={rx > 0} tx={tx > 0}"


def handshakes(namespace, name):
    result = command(IP, "netns", "exec", namespace, "wg", "show", name, "latest-handshakes",
                     check=False)
    stamps = [int(line.split()[-1]) for line in result.stdout.splitlines() if line.split()]
    return max(stamps, default=0)


def batch_b_self_test():
    """Inert values only: the device-key derivation matches upstream's pinned
    vector, the probe's leak report parses to a sink and a count, and the
    device file parser reads exactly the agreed fields."""
    require(list(derive_device_key(bytes([7] * 32), "laptop")) == [
        5, 98, 244, 32, 245, 111, 41, 24, 163, 149, 201, 218, 22, 228, 8, 224, 134, 16,
        173, 29, 62, 138, 202, 41, 172, 230, 189, 237, 207, 100, 51, 236], "self-test-derivation")
    leak = probe_leak("KEY_LEAK sink=claim-file hits=2\nKEY_PUBLICATION_LEAK\n")
    require(leak is not None and leak.sink == "contract:claim-file" and leak.hits == 2,
            "self-test-probe-report")
    require(probe_leak("KEY_PROOF_STAGE=markers\n") is None, "self-test-probe-clean")
    try:
        probe_leak("KEY_LEAK sink=unlisted hits=1\nKEY_PUBLICATION_LEAK\n")
    except ProofFailure:
        pass
    else:
        raise ProofFailure("self-test-probe-malformed-accepted")
    inert = base64.b64encode(bytes(range(32))).decode()
    parsed = device_file(f"[Interface]\nPrivateKey = {inert}\nAddress = 192.0.2.50/32\n\n"
                         f"[Peer]\nPublicKey = {inert}\nAllowedIPs = 192.0.2.32/28, 192.0.2.48/28\n"
                         "Endpoint = 10.254.73.1:51820 # replace wildcard with the public address\n"
                         "PersistentKeepalive = 25\n")
    require(parsed["private"] == bytes(range(32)) and parsed["endpoint"] == "10.254.73.1:51820"
            and parsed["allowed"] == ["192.0.2.32/28", "192.0.2.48/28"], "self-test-device-file")
    # Kept replies are rescanned with keys registered later: a key misplaced in
    # a raw receipt, or anywhere in a device file but its own PrivateKey line,
    # is caught; the one authorized value is not.
    sentinel = Proof("wireguard", "inert-namespace", ("198.51.100.1", "198.51.100.2"))
    device_key, master = bytes(range(32, 64)), bytes(range(64, 96))
    device_text = base64.b64encode(device_key).decode()
    clean = {"config": f"[Interface]\nPrivateKey = {device_text}\n", "receipt": True}
    sentinel.defer("claim-file", clean, exempt=device_text)
    sentinel.add_secret(device_key)
    sentinel.add_secret(master)
    require(sentinel.rescan() == 1, "self-test-rescan-clean")
    misplaced = [
        ("receipt", {"receipt": True, "receipt_hex": (b"\x12\x20" + master).hex()}, None),
        ("rotate", {"rotated": True, "response_hex": (b"\x0a\x20" + clamp(master)).hex()}, None),
        ("claim-file", {"config": clean["config"] + f"# {device_key.hex()}\n"}, device_text),
        ("claim-file", {"config": clean["config"]
                        + f"PublicKey = {base64.b64encode(master).decode()}\n"}, device_text),
    ]
    for label, body, exempt in misplaced:
        probe_case = Proof("wireguard", "inert-namespace", ("198.51.100.1", "198.51.100.2"))
        probe_case.defer(label, body, exempt=exempt)
        probe_case.add_secret(device_key)
        probe_case.add_secret(master)
        try:
            probe_case.rescan()
        except KeyLeak:
            continue
        raise ProofFailure(f"self-test-rescan-missed-{label}")
    # Refusal labels carry a validated code and a count, never host text.
    raw = {"error_code": "ERROR_CODE_CORE_UNAVAILABLE", "features": ["inert text", "more"]}
    require(refusal_label("apply", raw) == "apply-refused-ERROR_CODE_CORE_UNAVAILABLE-features=2",
            "self-test-refusal-label")
    for odd in ({"error_code": "ERROR_CODE_X inert text"}, {"error_code": 7}, {"error_code": ""}):
        require(code_label(odd) == "UNRECOGNISED", "self-test-code-unvalidated")
    require(code_label({}) == "NONE", "self-test-code-none")
    # The log directory must be the epoch's; enumeration errors propagate.
    with tempfile.TemporaryDirectory() as directory:
        epoch = Path(directory) / "7"
        (epoch / "sub").mkdir(parents=True)
        (epoch / "config.toml").write_bytes(b"inert launch")
        (epoch / "sub" / "easytier.log").write_bytes(b"inert log line")
        other = Path(directory) / "other"
        other.mkdir()
        require(scan_epoch_logs(epoch, epoch, epoch / "config.toml", [b"absent"]) == (1, 14),
                "self-test-log-scan")
        require(scan_epoch_logs(Path(directory) / "7" / "sub" / "..", epoch,
                                epoch / "config.toml", [b"absent"]) == (1, 14),
                "self-test-log-resolved")
        try:
            scan_epoch_logs(other, epoch, epoch / "config.toml", [])
        except ProofFailure:
            pass
        else:
            raise ProofFailure("self-test-log-other-accepted")
        try:
            scan_epoch_logs(epoch, epoch, epoch / "config.toml", [b"log line"])
        except KeyLeak:
            pass
        else:
            raise ProofFailure("self-test-log-marker-missed")
        try:
            scan_epoch_logs(epoch / "missing", epoch, epoch / "config.toml", [])
        except (OSError, ProofFailure):
            pass
        else:
            raise ProofFailure("self-test-log-missing-accepted")
        # A walk error (not a path check) must propagate, not be skipped.
        def unreadable(*_args, **_kwargs):
            raise PermissionError("inert")
        listing, os.scandir = os.scandir, unreadable
        try:
            scan_epoch_logs(epoch, epoch, epoch / "config.toml", [])
        except PermissionError:
            pass
        else:
            raise ProofFailure("self-test-log-walk-error-skipped")
        finally:
            os.scandir = listing


def whitelist_ports():
    """TCP ports for the whitelist cells: `listed`, `other` and a narrow
    range, all distinct, with `listed` and `other` outside the range (astra
    msg#4690: independently drawn endpoints could span `other`)."""
    def free(port):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
                return True
            except OSError:
                return False
    listed, other = local_port(), local_port()
    while other == listed:
        other = local_port()
    for _ in range(200):
        low = local_port()
        for high in range(low + 1, min(low + 16, 65536)):
            if free(high) and not any(low <= port <= high for port in (listed, other)):
                ports = {"listed": listed, "other": other, "range_low": low, "range_high": high}
                require(len(set(ports.values())) == 4, "whitelist-ports-distinct")
                return ports
    raise ProofFailure("whitelist-ports-unavailable")


def whitelist_fixture(ports):
    """The fixture condition the cells rely on, as booleans."""
    low, high = ports["range_low"], ports["range_high"]
    return {"ports_distinct": len(set(ports.values())) == len(ports),
            "listed_other_outside_range": not any(low <= ports[name] <= high
                                                  for name in ("listed", "other"))}


class Proof:
    def __init__(self, case, namespace, link):
        self.case = case
        self.namespace = namespace
        self.host_address, self.peer_address = link
        self.network_secret = secrets.token_hex(32)
        self.patterns = set(encodings(self.network_secret.encode()))
        self.request = str(uuid.uuid4())
        self.instance = None
        self.journal = []
        self.publications = []
        self.file_logs = []
        self.observations = []
        self.diagnostic = ["not-started"]
        self.stage = "initialization"
        self.understood_extra = []
        self.deferred = []

    # -- secrets ------------------------------------------------------------
    def add_secret(self, raw, private=True):
        self.patterns.update(encodings(raw))
        if private:
            self.patterns.update(encodings(clamp(raw)))

    def markers(self):
        return sorted(self.patterns)

    def defer(self, label, body, exempt=None):
        """Keep a probe reply, raw contract bytes included, to scan again once
        every key of the run is known. `exempt`: the one authorized
        PrivateKey value of a claimed device file, removed before keeping."""
        text = json.dumps(body)
        if exempt is not None:
            require(text.count(exempt) == 1, "claim-file-private-key-count")
            text = text.replace(exempt, "")
        chunks = [text.encode()]
        for key, value in body.items():
            if key.endswith("_hex") and isinstance(value, str):
                chunks.append(bytes.fromhex(value))
        self.deferred.append((label, chunks))

    def rescan(self):
        """Every kept reply against the final marker set. Counts only."""
        markers = self.markers()
        for label, chunks in self.deferred:
            for chunk in chunks:
                check(chunk, markers, f"rescan-{label}")
        return len(self.deferred)

    # -- product operations ----------------------------------------------------
    def apply(self, configuration, instance, request, revision):
        self.instance = instance
        self.diagnostic[:] = ["apply"]
        body = probe("proof_cb_apply", instance, request,
                     {"spec": configuration, "desired": "running", "revision": int(revision),
                      "understood_extra": self.understood_extra, "patterns": wire(self.markers())},
                     self.markers())
        self.defer("apply", body)
        require("error_code" not in body, refusal_label("apply", body))
        return body

    def claim(self, request, original=None, user=None, revision=None):
        """`original`: the first reply, to resend that exact request.
        `revision`: the ledger revision to expect, when the published snapshot
        has not advanced (an allow-list commit does not move it). A reply with
        a device file is kept by the caller, with its key exempted."""
        self.diagnostic[:] = ["portal-claim"]
        pinned = {key: int(original[key]) for key in ("revision", "epoch")} if original else {}
        if revision is not None:
            pinned.setdefault("revision", int(revision))
        body = probe("proof_cb_claim", self.instance, request,
                     {"device": DEVICE, "patterns": wire(self.markers()), **pinned},
                     self.markers(), user=user)
        if not body.get("config"):
            self.defer("claim", body)
        return body

    def control_claim(self):
        """n1: a CONTROL-role caller (a dropped-privilege subprocess as the
        runner account) is refused a device file."""
        import pwd  # POSIX only; the self-test also runs elsewhere
        self.diagnostic[:] = ["control-claim"]
        user = pwd.getpwnam("runner")
        require(user.pw_uid != 0, "control-user-is-root")
        granted = probe("proof_cb_allow", self.instance, str(uuid.uuid4()),
                        {"uid": user.pw_uid, "patterns": wire(self.markers())}, self.markers())
        require(granted.get("receipt") is True, refusal_label("control-grant", granted))
        try:
            body = self.claim(str(uuid.uuid4()), user=user)
        finally:
            self.diagnostic[:] = ["control-withdraw"]
            withdrawn = probe("proof_cb_allow", self.instance, str(uuid.uuid4()),
                              {"uid": None, "patterns": wire(self.markers())}, self.markers())
        require(withdrawn.get("receipt") is True, refusal_label("control-withdraw", withdrawn))
        require(not body.get("config"), "control-claim-released")
        code = code_label(body)
        require(code in ("ERROR_CODE_PERMISSION_DENIED", "ERROR_CODE_ELEVATION_REQUIRED"),
                "control-claim-code")
        return code, int(withdrawn["revision"])

    def check_output(self, value):
        check(json.dumps(value).encode(), self.markers(), "lifecycle-output")

    def publication(self, host, view, peer, active):
        """Every product sink for this generation, counts only."""
        markers = self.markers()
        self.diagnostic[:] = ["host-log-files"]
        files, size = scan_log_files(host.state.glob("host.log*"), markers, "host.log*")
        for action in ("status", "reclaim-report"):
            self.diagnostic[:] = [action]
            check(json.dumps(host.ctl(action)).encode(), markers, f"ctl-{action}")
        self.diagnostic[:] = ["contract-publication"]
        result = probe("proof_key_publication", self.instance, self.request,
                       [wire(markers), peer, active], markers)
        self.diagnostic[:] = ["kernel-file-log"]
        self.file_logs.append((int(view["epoch"]),
                               kernel_file_logs(host, self.instance, view, markers)))
        self.diagnostic[:] = ["journald"]
        scan_journal(markers, f"epoch-{int(view['epoch'])}", self.journal)
        self.publications.append((view["epoch"], result["logs"], result["events"], files, size))

    def admitted(self):
        self.diagnostic[:] = ["peer-admission"]
        eventually("test peer admission", lambda: query_nodes(self.instance, self.request),
                   lambda result: result is not None and result["peer_seen"], timeout=120)

    def observe(self, view, stage, **values):
        self.observations.append((int(view["epoch"]), stage, values))

    # -- ACL -----------------------------------------------------------------
    def acl_case(self):
        # Inbound: from the peer namespace to the host.
        inbound = ("allow", "deny", "other", "order", "cidr", "cidr_miss", "group", "group_miss")
        ports = {name: local_port() for name in inbound}
        ports["rate"] = free_udp_port()
        # Host-initiated (outbound) targets in the peer namespace, and
        # forwarded targets in the proxied namespace.
        for name in ("control", "out", "fwd_ok", "fwd_drop"):
            ports[name] = local_port()
        acl_secret, other_secret = secrets.token_hex(32), secrets.token_hex(32)
        for secret in (acl_secret, other_secret):
            self.add_secret(secret.encode(), private=False)
        peer_port = local_port()
        forward_target = FORWARD_LINK[1]

        def rule(name, priority, protocol, action, port=None, **extra):
            body = {"name": name, "priority": priority, "enabled": True,
                    "protocol": protocol, "action": action, **extra}
            if port is not None:
                body["ports"] = [port]
            return body

        def policy(stage):
            limited = {"packets_per_second": 2, "burst": 3} if stage == "A" else {}
            rules = [
                rule("icmp", 900, "icmp", "allow"),
                {**rule("allow", 800, "tcp", "allow", ports["allow"]), "enabled": stage != "B"},
                rule("deny", 700, "tcp", "drop", ports["deny"]),
                # Reorder: the higher priority wins; B and D swap the two.
                rule("order-drop", 600 if stage == "A" else 500, "tcp", "drop", ports["order"]),
                rule("order-allow", 500 if stage == "A" else 600, "tcp", "allow", ports["order"]),
                rule("rate", 400, "udp", "allow", ports["rate"], **limited),
            ]
            chains = [{"name": "proof-inbound", "direction": "in", "enabled": stage != "C",
                       "default_action": "drop", "rules": rules}]
            if stage == "D":
                rules += [
                    rule("cidr", 300, "tcp", "allow", ports["cidr"],
                         source_cidrs=[f"{PEER_IP}/32"]),
                    rule("cidr-miss", 290, "tcp", "allow", ports["cidr_miss"],
                         source_cidrs=["192.0.2.46/32"]),
                    rule("group", 200, "tcp", "allow", ports["group"],
                         source_groups=["etd-proof"]),
                    rule("group-miss", 190, "tcp", "allow", ports["group_miss"],
                         source_groups=["etd-other"]),
                ]
                chains += [
                    {"name": "proof-outbound", "direction": "out", "enabled": True,
                     "default_action": "allow",
                     "rules": [rule("out-drop", 100, "tcp", "drop", ports["out"],
                                    destination_cidrs=[f"{PEER_IP}/32"])]},
                    {"name": "proof-forward", "direction": "forward", "enabled": True,
                     "default_action": "allow",
                     "rules": [rule("fwd-drop", 100, "tcp", "drop", ports["fwd_drop"],
                                    destination_cidrs=[f"{forward_target}/32"])]},
                ]
            return {"chains": chains,
                    "declares": [{"name": "etd-proof", "secret": acl_secret},
                                 {"name": "etd-other", "secret": other_secret}],
                    "members": ["etd-proof"]}

        base = {**self.base_spec(peer_port), "proxy_cidrs": [FORWARD_SUBNET]}
        stages = {stage: {**base, "acl": policy(stage)} for stage in "ABCD"}
        closed = {"cidr": 0, "cidr_miss": 0, "group": 0, "group_miss": 0}
        expected = {
            "A": {"allow": 1, "deny": 0, "other": 0, "order": 0, **closed},
            "B": {"allow": 0, "deny": 0, "other": 0, "order": 1, **closed},
            "C": {name: 1 for name in inbound},
            "D": {"allow": 1, "deny": 0, "other": 0, "order": 1,
                  "cidr": 1, "cidr_miss": 0, "group": 1, "group_miss": 0},
        }
        chain_counts = {"A": 1, "B": 1, "C": 0, "D": 3}
        burst = 40

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"acl {stage} epoch {view['epoch']}"
                self.diagnostic[:] = ["rendered-acl"]
                chains = rendered(host, instance, view).get("acl", {}).get("acl_v1", {}).get("chains", [])
                require(len(chains) == chain_counts[stage], "rendered-acl-chains")
                self.admitted()
                self.diagnostic[:] = ["data-path"]
                eventually("peer reaches the host over the TUN",
                           lambda: ping(self.namespace, HOST_IP, 1), lambda n: n == 1, timeout=90)
                seen = {}
                for name in inbound:
                    self.diagnostic[:] = [f"tcp-{name}"]
                    want = expected[stage][name]

                    def attempt(name=name):
                        return traffic(self.namespace, "tcp", HOST_IP, str(ports[name]),
                                       TCP_TIMEOUT)
                    # Group membership arrives with the peer's routes.
                    seen[name] = (eventually("group-matched rule", attempt, lambda n: n == 1,
                                             timeout=60)
                                  if name == "group" and want == 1 else attempt())
                    require(seen[name] == want, f"acl-{stage}-{name}")
                self.diagnostic[:] = ["udp-rate"]
                replies = traffic(self.namespace, "udp", HOST_IP, str(ports["rate"]), str(burst), "3")
                if stage == "A":
                    # Burst 3 at 2 packets/s: a back-to-back burst of 40 passes a handful.
                    require(1 <= replies <= 13, "acl-rate-limited")
                else:
                    require(replies >= burst - 2, "acl-rate-lifted")
                # opus msg#3296 m1: a reply to a locally initiated connection
                # passes the inbound default drop (statistics-only tracking).
                self.diagnostic[:] = ["local-initiated-control"]
                seen["control"] = traffic(None, "tcp", PEER_IP, str(ports["control"]), TCP_TIMEOUT)
                require(seen["control"] == 1, "acl-local-reply-control")
                self.diagnostic[:] = ["outbound"]
                seen["out"] = traffic(None, "tcp", PEER_IP, str(ports["out"]), TCP_TIMEOUT)
                require(seen["out"] == (0 if stage == "D" else 1), f"acl-{stage}-out")
                # Forwarded: from the peer to the proxied subnet through the
                # host. The open port first, so a 0 on the dropped port is the
                # rule and not a missing route.
                self.diagnostic[:] = ["forward-open"]
                seen["fwd_ok"] = eventually(
                    "forwarded open port", lambda: traffic(
                        self.namespace, "tcp", forward_target, str(ports["fwd_ok"]), TCP_TIMEOUT),
                    lambda n: n == 1, timeout=90)
                self.diagnostic[:] = ["forward-dropped"]
                seen["fwd_drop"] = traffic(self.namespace, "tcp", forward_target,
                                           str(ports["fwd_drop"]), TCP_TIMEOUT)
                require(seen["fwd_drop"] == (0 if stage == "D" else 1), f"acl-{stage}-forward")
                self.observe(view, stage, **seen, rate=f"{replies}/{burst}")
                self.publication(host, view, PEER_IP, True)
            return run

        with ExitStack() as stack:
            proxied = stack.enter_context(
                local_topology(host_address=FORWARD_LINK[0], peer_address=FORWARD_LINK[1]))
            settle_link(proxied)
            stack.enter_context(servers(None, [ports[name] for name in inbound], [ports["rate"]]))
            stack.enter_context(servers(self.namespace, [ports["control"], ports["out"]]))
            stack.enter_context(servers(proxied, [ports["fwd_ok"], ports["fwd_drop"]]))
            stack.enter_context(tun_peer(self.namespace, self.peer_address, peer_port,
                                         base["network_name"], self.network_secret,
                                         f"etd-peer-{secrets.token_hex(4)}",
                                         groups=[("etd-proof", acl_secret)]))
            self.lifecycle(stages["A"], verify("A"),
                           [(stages[stage], verify(stage)) for stage in "BCD"])

    # -- port whitelist (topic#128) ------------------------------------------------
    def whitelist_case(self):
        """tcp_whitelist / udp_whitelist: upstream builds an inbound chain that
        allows the listed ports and drops other TCP and UDP to the host. The
        stages move the lists, then clear them."""
        tcp = whitelist_ports()
        fixture = whitelist_fixture(tcp)
        require(all(fixture.values()), "whitelist-fixture")
        self.observations.append((0, "fixture", fixture))
        udp = {name: free_udp_port() for name in ("listed", "other")}
        control = local_port()
        peer_port = local_port()
        low, high = sorted((tcp["range_low"], tcp["range_high"]))
        base = self.base_spec(peer_port)
        self.understood_extra = ["config.port_whitelist"]
        stages = {
            "A": {**base, "tcp_whitelist": [str(tcp["listed"]), f"{low}-{high}"],
                  "udp_whitelist": [str(udp["listed"])]},
            "B": {**base, "tcp_whitelist": [str(tcp["other"])],
                  "udp_whitelist": [str(udp["other"])]},
            "C": dict(base),
        }
        expected = {
            "A": {"listed": 1, "other": 0, "range_low": 1, "range_high": 1,
                  "udp_listed": 1, "udp_other": 0},
            "B": {"listed": 0, "other": 1, "range_low": 0, "range_high": 0,
                  "udp_listed": 0, "udp_other": 1},
            "C": {"listed": 1, "other": 1, "range_low": 1, "range_high": 1,
                  "udp_listed": 1, "udp_other": 1},
        }
        burst = 10

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"whitelist {stage} epoch {view['epoch']}"
                self.diagnostic[:] = ["rendered-whitelist"]
                rendered_spec = rendered(host, instance, view)
                listed = (len(rendered_spec.get("tcp_whitelist", [])),
                          len(rendered_spec.get("udp_whitelist", [])))
                require(listed == {"A": (2, 1), "B": (1, 1), "C": (0, 0)}[stage],
                        "rendered-whitelist")
                self.admitted()
                self.diagnostic[:] = ["data-path"]
                # No ICMP rule in the whitelist chain: ping passes in every stage.
                eventually("peer reaches the host over the TUN",
                           lambda: ping(self.namespace, HOST_IP, 1), lambda n: n == 1, timeout=90)
                seen = {}
                for name in tcp:
                    self.diagnostic[:] = [f"tcp-{name}"]
                    seen[name] = traffic(self.namespace, "tcp", HOST_IP, str(tcp[name]),
                                         TCP_TIMEOUT)
                for name in udp:
                    self.diagnostic[:] = [f"udp-{name}"]
                    replies = traffic(self.namespace, "udp", HOST_IP, str(udp[name]), str(burst), "3")
                    # Raw replies; judged below: a dropped port exactly 0 (astra msg#4687).
                    seen[f"udp_{name}"] = replies
                # Traffic the host starts: observed (the whitelist's TCP allow
                # is stateful, its drop is not; doc#49).
                self.diagnostic[:] = ["local-initiated"]
                seen["host_initiated"] = traffic(None, "tcp", PEER_IP, str(control), TCP_TIMEOUT)
                failed = []
                for name, want in expected[stage].items():
                    if name.startswith("udp_"):
                        ok = seen[name] >= burst - 2 if want else seen[name] == 0
                    else:
                        ok = seen[name] == want
                    if not ok:
                        failed.append(name)
                for name in udp:
                    seen[f"udp_{name}"] = f"{seen[f'udp_{name}']}/{burst}"
                # Counts first, so a failing generation still reports them.
                self.observe(view, stage, **seen)
                require(not failed, f"whitelist-{stage}-{'+'.join(failed)}")
                self.publication(host, view, PEER_IP, False)
            return run

        with ExitStack() as stack:
            stack.enter_context(servers(None, list(tcp.values()), list(udp.values())))
            stack.enter_context(servers(self.namespace, [control]))
            stack.enter_context(tun_peer(self.namespace, self.peer_address, peer_port,
                                         base["network_name"], self.network_secret,
                                         f"etd-peer-{secrets.token_hex(4)}"))
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"])

    # -- Magic DNS -----------------------------------------------------------
    def dns_case(self):
        peer_port = local_port()
        service_port = local_port()
        peer_name = f"etd-peer-{secrets.token_hex(4)}"
        base = {**self.base_spec(peer_port), "magic_dns": True,
                "hostname": f"etd-host-{secrets.token_hex(4)}"}
        suffix, zone = "etdproof.test", "etdzone.test"
        names = {"peer": f"{peer_name}.{suffix}", "api": f"api.{zone}",
                 "alias": f"alias.{zone}", "next": f"next.{zone}", "missing": f"missing.{zone}"}

        def dns(stage):
            records = [{"owner": "api", "type": "A", "value": PEER_IP if stage == "A" else "192.0.2.44"},
                       {"owner": "alias", "type": "CNAME", "value": f"api.{zone}."}]
            if stage == "B":
                records.append({"owner": "next", "type": "A", "value": PEER_IP})
            return {"domain": f"{suffix}.", "zones": [{"origin": f"{zone}.", "ttl_seconds": 1,
                                                       "records": records}]}

        def answer(name):
            return resolve(names[name])

        self.diagnostic[:] = ["dns-baseline"]
        for name in names:
            require(answer(name)["status"] != "ok", "dns-baseline-resolves")

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"dns {stage} epoch {view['epoch']}"
                self.admitted()
                self.diagnostic[:] = ["peer-name"]
                eventually("peer name through the virtual network", lambda: answer("peer"),
                           lambda result: result["addresses"] == [PEER_IP], timeout=90)
                want = {"api": [PEER_IP] if stage == "A" else ["192.0.2.44"],
                        "alias": [PEER_IP] if stage == "A" else ["192.0.2.44"]}
                if stage == "B":
                    want["next"] = [PEER_IP]
                for name, addresses in want.items():
                    self.diagnostic[:] = [f"zone-{name}"]
                    eventually(f"zone record {name}", lambda name=name: answer(name),
                               lambda result, addresses=addresses: result["addresses"] == addresses,
                               timeout=60)
                self.diagnostic[:] = ["zone-missing"]
                missing = answer("missing")["status"]
                require(missing != "ok", "dns-missing-resolves")
                if stage == "A":
                    require(answer("next")["status"] != "ok", "dns-next-before-restart")
                # The resolved peer name carries traffic to the peer's endpoint.
                self.diagnostic[:] = ["dns-traffic"]
                reached = traffic(None, "tcp", answer("peer")["addresses"][0], str(service_port),
                                  TCP_TIMEOUT)
                require(reached == 1, "dns-traffic")
                self.observe(view, stage, peer_name="ok", zone="ok", cname="ok",
                             missing=missing, traffic=reached)
                self.publication(host, view, PEER_IP, False)
            return run

        def after_stop(service, instance):
            self.stage = "dns after stop"
            self.diagnostic[:] = ["dns-cleared"]
            for name in names:
                self.diagnostic[:] = [f"dns-cleared-{name}"]
                eventually(f"{name} no longer resolves", lambda name=name: answer(name),
                           lambda result: result["status"] != "ok", timeout=60)

        with ExitStack() as stack:
            stack.enter_context(servers(self.namespace, [service_port]))
            stack.enter_context(tun_peer(self.namespace, self.peer_address, peer_port,
                                         base["network_name"], self.network_secret, peer_name))
            self.lifecycle({**base, "dns": dns("A")}, verify("A"), [({**base, "dns": dns("B")}, verify("B"))],
                           after_stop=after_stop)

    def dns_overlap_case(self):
        # opus msg#3341 m2: a zone whose origin is a real public domain.
        peer_port = local_port()
        base = {**self.base_spec(peer_port), "magic_dns": True,
                "hostname": f"etd-host-{secrets.token_hex(4)}"}
        inside, real, unrelated = "etd-proof.example.com", "www.example.com", "example.org"
        zone = {"domain": "etdproof.test.",
                "zones": [{"origin": "example.com.", "ttl_seconds": 1,
                           "records": [{"owner": "etd-proof", "type": "A", "value": PEER_IP}]}]}

        def public(result):
            return result["status"] == "ok" and all(
                not ipaddress.ip_address(address).is_private and
                ipaddress.ip_address(address) not in ipaddress.ip_network("192.0.2.0/24")
                for address in result["addresses"])

        self.diagnostic[:] = ["overlap-baseline"]
        require(public(resolve(real)), "overlap-baseline-real-unresolved")
        require(public(resolve(unrelated)), "overlap-baseline-unrelated-unresolved")
        require(resolve(inside)["status"] != "ok", "overlap-baseline-inside-resolves")

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"dns-overlap {stage} epoch {view['epoch']}"
                self.admitted()
                if stage == "A":
                    self.diagnostic[:] = ["overlap-inside"]
                    eventually("zone record under the real domain", lambda: resolve(inside),
                               lambda result: result["addresses"] == [PEER_IP], timeout=90)
                    outcome = resolve(real)
                    category = "real" if public(outcome) else f"shadowed-{outcome['status']}"
                    # The accepted design (msg#3982): the zone takes over the
                    # whole suffix, so a real name under it is NXDOMAIN.
                    require(category == "shadowed-nxdomain", "overlap-not-shadowed")
                    self.diagnostic[:] = ["overlap-unrelated"]
                    require(public(resolve(unrelated)), "overlap-unrelated-affected")
                    self.observe(view, stage, inside="ok", real_name=category, unrelated="real")
                else:
                    # The cleared zone takes effect with this restart.
                    self.diagnostic[:] = ["overlap-cleared"]
                    eventually("real domain restored", lambda: resolve(real), public, timeout=90)
                    require(resolve(inside)["status"] != "ok", "overlap-inside-after-clear")
                    self.observe(view, stage, inside="cleared", real_name="real", unrelated="real")
                self.publication(host, view, PEER_IP, False)
            return run

        def after_stop(service, instance):
            self.stage = "dns-overlap after stop"
            self.diagnostic[:] = ["overlap-after-stop-real"]
            eventually("real domain after stop", lambda: resolve(real), public, timeout=60)
            require(resolve(inside)["status"] != "ok", "overlap-inside-after-stop")

        self.understood_extra = ["config.dns"]
        with tun_peer(self.namespace, self.peer_address, peer_port, base["network_name"],
                      self.network_secret, f"etd-peer-{secrets.token_hex(4)}"):
            self.lifecycle({**base, "dns": zone}, verify("A"), [(base, verify("cleared"))],
                           after_stop=after_stop)
        shadowed = [values["real_name"] for _, stage, values in self.observations if stage == "A"]
        require(shadowed == ["shadowed-nxdomain"] * 3, "overlap-shadowing-epochs")

    # -- WireGuard portal -----------------------------------------------------
    def wireguard_case(self):
        port = free_udp_port()
        base = {**self.base_spec(None), "vpn_portal": {
            "enabled": True, "listen_socket": f"{self.host_address}:{port}",
            "devices": [{"name": DEVICE, "virtual_ipv4_cidr": f"{DEVICE_IP}/28"}]}}
        removed = {**base, "vpn_portal": {**base["vpn_portal"], "devices": []}}
        state = {"master": None, "device": None, "claim": str(uuid.uuid4())}

        def master_key(host, instance, view):
            self.diagnostic[:] = ["portal-master"]
            portal = rendered(host, instance, view).get("vpn_portal_config", {})
            raw = base64.b64decode(portal.get("wireguard_private_key", ""), validate=True)
            require(len(raw) == 32, "portal-master-length")
            self.add_secret(raw)
            return raw

        def accepted(device, view, stage):
            with wireguard(self.namespace, device) as name:
                self.diagnostic[:] = ["wireguard-handshake"]
                eventually("device handshake", lambda: handshakes(self.namespace, name),
                           lambda stamp: stamp > 0, timeout=90)
                self.diagnostic[:] = ["wireguard-traffic"]
                try:
                    replies = eventually("device traffic",
                                         lambda: ping(self.namespace, HOST_IP, 3, name),
                                         lambda n: n > 0, timeout=60)
                except AssertionError:
                    self.diagnostic[:] = ["wireguard-traffic "
                                          + wireguard_facts(self.namespace, name)]
                    raise
            return replies

        def refused(device):
            with wireguard(self.namespace, device) as name:
                self.diagnostic[:] = ["wireguard-refused"]
                end = time.monotonic() + 20
                replies = 0
                while time.monotonic() < end:
                    replies += ping(self.namespace, HOST_IP, 2, name)
                stamp = handshakes(self.namespace, name)
            require(replies == 0 and stamp == 0, "old-identity-accepted")
            return replies

        def claim_new(view, stage, revision=None):
            body = self.claim(state["claim"], revision=revision)
            require("config" in body and body["config"], refusal_label("claim", body))
            device = device_file(body["config"])
            self.defer("claim-file", body, exempt=device["private_text"])
            body["config"] = None
            self.add_secret(device["private"])
            derived = derive_device_key(state["master"], DEVICE) == device["private"]
            # Same request id again: the durable receipt, never the bytes.
            replay = self.claim(state["claim"], original=body)
            require("error_code" not in replay, refusal_label("claim-replay", replay))
            require(replay.get("receipt") is True and replay.get("config") == "", "claim-replay")
            again = self.claim(str(uuid.uuid4()))
            require("error_code" in again, "claim-not-one-time")
            return device, derived, code_label(again)

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"wireguard {stage} epoch {view['epoch']}"
                master = master_key(host, instance, view)
                require([c.get("name") for c in rendered(host, instance, view)
                         .get("vpn_portal_config", {}).get("clients", [])] ==
                        ([DEVICE] if stage == "A" else []), "rendered-portal-devices")
                if state["master"] is None:
                    state["master"] = master
                    control, revision = self.control_claim()
                    state["device"], derived, second = claim_new(view, stage, revision)
                    self.observe(view, stage, control_claim=control, claim="released-once",
                                 replay_bytes=0, second_claim=second,
                                 derivation_matches=derived)
                else:
                    require(master == state["master"], "portal-master-changed")
                    again = self.claim(str(uuid.uuid4()))
                    require("error_code" in again, "claim-after-restart")
                    self.observe(view, stage, claim=code_label(again))
                if stage == "A":
                    replies = accepted(state["device"], view, stage)
                    self.observe(view, stage, handshake=1, ping=f"{replies}/3")
                else:
                    refused(state["device"])
                    self.observe(view, stage, handshake=0, ping="0", identity="refused")
                self.publication(host, view, None, True)
            return run

        def after_stop(service, instance):
            # Rotation needs a stopped, reclaimed instance.
            self.stage = "wireguard rotation"
            self.diagnostic[:] = ["portal-rotate"]
            rotated = probe("proof_cb_rotate", instance, str(uuid.uuid4()),
                            {"patterns": wire(self.markers())}, self.markers())
            self.defer("rotate", rotated)
            require(rotated.get("rotated") is True, refusal_label("rotate", rotated))
            self.check_output(rotated)
            before = int(service.view(instance).get("epoch", 0))
            revision = str(service.ctl("status")["revision"])
            receipt = self.apply(base, instance, str(uuid.uuid4()), revision)
            self.check_output(receipt)
            view = service.ready(instance, after=before)
            self.stage = f"wireguard rotated epoch {view['epoch']}"
            master = master_key(service, instance, view)
            require(master != state["master"], "portal-master-not-rotated")
            old = state["device"]
            self.diagnostic[:] = ["rotated-old-identity"]
            refused(old)
            state["master"], state["claim"] = master, str(uuid.uuid4())
            state["device"], derived, second = claim_new(view, "rotated")
            require(state["device"]["private"] != old["private"], "device-key-not-rotated")
            replies = accepted(state["device"], view, "rotated")
            self.observe(view, "rotated", old_identity="refused", claim="released-once",
                         second_claim=second, derivation_matches=derived, handshake=1,
                         ping=f"{replies}/3")
            self.publication(service, view, None, True)
            self.check_output(service.ctl("stop", instance))
            eventually("stopped rotated instance", lambda: service.view(instance),
                       lambda status: status.get("state") == "stopped", timeout=75)
            check_closed(service, instance, view["epoch"])
            # The portal socket is gone with the generation.
            self.diagnostic[:] = ["portal-socket-closed"]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((self.host_address, port))

        self.lifecycle(base, verify("A"), [(removed, verify("removed"))], after_stop=after_stop,
                       revision_moves=True)

    # -- shared --------------------------------------------------------------
    def base_spec(self, peer_port):
        configuration = spec()
        configuration.update(network_name=f"batch-b-{uuid.uuid4()}",
                             network_secret=self.network_secret,
                             stun_servers=[], stun_servers_v6=[], tcp_stun_servers=[])
        if peer_port is not None:
            configuration["peers"] = [f"tcp://{self.peer_address}:{peer_port}"]
        return configuration

    def lifecycle(self, configuration, verify, stages, *, after_stop=None, revision_moves=False):
        recovery(configuration=configuration, verify_configuration=verify,
                 replacements=stages, request_id=self.request, apply=self.apply,
                 verify_output=self.check_output, after_stop=after_stop,
                 revision_moves=revision_moves)

    def run(self):
        {"acl": self.acl_case, "dns": self.dns_case, "dns_overlap": self.dns_overlap_case,
         "wireguard": self.wireguard_case, "whitelist": self.whitelist_case}[self.case]()


def settle_link(namespace):
    """The fresh veth must not change during the install-to-uninstall
    comparison: no IPv6 on the host side, and its routes stable first."""
    host_link = f"etdh{namespace.split('-', 1)[1]}"
    command("sysctl", "-q", "-w", f"net.ipv6.conf.{host_link}.disable_ipv6=1")
    command(IP, "netns", "exec", namespace, "sysctl", "-q", "-w",
            "net.ipv6.conf.all.disable_ipv6=1")
    def rows():
        return [command(IP, "-j", family, "route", "show", "table", "all", "dev", host_link).stdout
                for family in ("-4", "-6")]
    end, last, stable = time.monotonic() + 60, None, 0
    while stable < 4:
        require(time.monotonic() < end, "link-routes-unsettled")
        now = rows()
        stable, last = (stable + 1 if now == last else 0), now
        time.sleep(1)


def failure_context(error, captured, proof):
    """Where the proof stopped: exception class names, tier-three code
    locations and counts only. Never exception text or captured output."""
    here = Path(__file__).resolve().parent
    # A cleanup failure can mask the first one: report the whole chain.
    chain = []
    while error is not None and len(chain) < 4:
        chain.append(error)
        error = error.__context__
    for depth, item in enumerate(chain):
        frames = []
        trace = item.__traceback__
        while trace is not None:
            name = Path(trace.tb_frame.f_code.co_filename).resolve()
            if name.parent == here or name.parent.name == "sysdiff":
                frames.append(f"{name.name}:{trace.tb_lineno}")
            trace = trace.tb_next
        print(f"failure location [{depth}] {type(item).__name__}: "
              f"{' > '.join(frames[-6:]) or 'unknown'}", flush=True)
    markers = proof.markers() if proof else []
    text = captured.getvalue()
    print(f"captured lifecycle output: lines={len(text.splitlines())} "
          f"marker hits={hits(text.encode(), markers)}", flush=True)


def run(case):
    require_runner()
    assert sys.platform == "linux"
    assert case in ("acl", "dns", "dns_overlap", "wireguard", "whitelist")
    sentinel_self_test()
    batch_b_self_test()
    print("sentinel self-test passed: marker set, counted failure paths, device-key derivation",
          flush=True)
    link = LINKS.get(case, DEFAULT_LINK)
    captured = io.StringIO()
    proof = None
    try:
        with redirect_stdout(captured), redirect_stderr(captured):
            with local_topology(host_address=link[0], peer_address=link[1]) as namespace:
                settle_link(namespace)
                proof = Proof(case, namespace, link)
                proof.run()
                proof.stage = "rescan of kept replies with the final marker set"
                rescanned = proof.rescan()
                proof.stage = "captured host lifecycle and cleanup output"
                check(captured.getvalue().encode(), proof.markers(), "captured-lifecycle-output")
                proof.stage = "journald at teardown"
                scan_journal(proof.markers(), "teardown", proof.journal)
    except KeyLeak as leak:
        stage = proof.stage if proof else "initialization"
        print(f"non-disclosure failed at {stage}: sink={leak.sink} hits={int(leak.hits)}", flush=True)
        raise SystemExit(1) from None
    except ProofFailure as error:
        stage, diagnostic = (proof.stage, proof.diagnostic[0]) if proof else ("initialization", "-")
        print(f"batch B {case} failed at {stage}: {diagnostic} / {error}", flush=True)
        failure_context(error, captured, proof)
        raise SystemExit(1) from None
    except Exception as error:
        # Never print exception text, raw capture or traceback.
        kinds = (AssertionError, TimeoutError, FileNotFoundError, PermissionError,
                 OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired)
        kind = next((cls.__name__ for cls in kinds if type(error) is cls), "other")
        stage, diagnostic = (proof.stage, proof.diagnostic[0]) if proof else ("initialization", "-")
        print(f"batch B {case} failed at {stage}: {diagnostic} / {kind}", flush=True)
        failure_context(error, captured, proof)
        raise SystemExit(1) from None
    finally:
        captured.close()
    for epoch, stage, values in proof.observations:
        fields = " ".join(f"{key}={value}" for key, value in values.items())
        print(f"{case} epoch {int(epoch)} stage {stage}: {fields}", flush=True)
    for epoch, logs, events, files, size in proof.publications:
        print(f"publication verified epoch {int(epoch)}: contract {'/'.join(CONTRACT_SINKS[:-2])} "
              f"hits=0, StreamLogs lines={int(logs)} hits=0, events={int(events)} hits=0, "
              f"ctl status/reclaim-report hits=0, host.log* files={int(files)} "
              f"bytes={int(size)} hits=0", flush=True)
    for epoch, logs in proof.file_logs:
        print(f"kernel file log epoch {int(epoch)}: dir=epoch level={logs['level']} "
              f"files={int(logs['files'])} bytes={int(logs['bytes'])} hits=0", flush=True)
    for when, lines, size, found in proof.journal:
        print(f"journald {SERVICE_UNIT} {when}: lines={int(lines)} bytes={int(size)} hits={int(found)}",
              flush=True)
    print(f"kept replies rescanned with all {len(proof.patterns)} marker forms: "
          f"replies={int(rescanned)} hits=0", flush=True)
    print(f"batch B {case}: lifecycle, peer-side effect, publication and cleanup passed "
          f"({len(proof.patterns)} marker forms)", flush=True)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except SystemExit:
        raise
    except Exception:
        print("batch B proof initialization failed", flush=True)
        raise SystemExit(1) from None
