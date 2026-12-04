"""Batch B native proof on macOS arm64 (topic#120): ACL, the WireGuard
portal and Magic DNS / DNS zones through the installed launchd System service.

The Linux harness (batch_b_netns.py) runs its peers in a network namespace.
macOS has none, so this uses the loopback topology qualified by Q0 (run
47066280188): a smoltcp peer on 127.0.0.1 whose upstream port_forward
carries TCP and UDP into the product's virtual address over the overlay. ICMP
cannot be sent into the product here, so in-chain shapes that change ICMP are
refused on macOS (config.acl.inbound_icmp) and proven as refusals only.

Every product sink, the unified log (no predicate) and launchd are scanned for
every representation of the run-generated secrets; a hit fails with its sink
and a count only. Nothing raw is printed, written or uploaded.
"""
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import base64
import io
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
import uuid

import batch_b_netns as linux
from batch_b_netns import (DEVICE, DEVICE_IP, HOST_IP, PEER_IP, Proof, code_label, derive_device_key,
                           device_file, failure_context, free_udp_port, probe, refusal_label,
                           rendered, servers, traffic, wire, kernel_file_logs)
from batch_a_keys import (CONTRACT_SINKS, KeyLeak, ProofFailure, ServiceLog, check, epoch_file_log_dir,
                          local_port, require, scan_files, sentinel_self_test, verify_launchd_stdio)
from consistency import check_closed
from inventory import digest
from service import Service, command, eventually, require_runner

TCP_TIMEOUT = "3"
# Loopback aliases, added before install and removed after uninstall.
FORWARD_SUBNET, FORWARD_TARGET = "198.18.20.0/24", "198.18.20.1"
OUT_REAL, OUT_REAL_TARGET = "198.18.30.0/24", "198.18.30.1"
OUT_MAPPED, OUT_TARGET = "10.77.0.0/24", "10.77.0.1"
# The portal refuses loopback and documentation endpoints.
PORTAL_ADDRESS = "10.254.73.1"
ALIASES = (FORWARD_TARGET, OUT_REAL_TARGET, PORTAL_ADDRESS)
RELEASE_SHA256 = "08824503bdea341015ce9dbfed3153c953ee933a595f217063fb7010f205cb77"


@contextmanager
def loopback_aliases():
    for address in ALIASES:
        command("/sbin/ifconfig", "lo0", "alias", f"{address}/32")
    try:
        yield
    finally:
        for address in ALIASES:
            command("/sbin/ifconfig", "lo0", "-alias", address, check=False)


@contextmanager
def smol_peer(port, network_name, network_secret, hostname, *, groups=(), forwards=(),
              proxy=None, tun=False, dns_domain=None, ipv4=PEER_IP):
    """A plain EasyTier peer without TUN (smoltcp) listening on loopback, with
    upstream port_forward entries `(proto, local_port, "addr:port")` into the
    overlay and an optional mapped proxy network `(real, mapped)`. With `tun`
    and `dns_domain` it is instead an independent EasyTier with a TUN and
    Magic DNS under that domain (an external publisher). Test-owned values
    only; its output is discarded."""
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        root = Path(directory)
        bundle = root / "core"
        shutil.copytree(Path(os.environ["ETD_G2_BIN"]) / "cores" / "2.7.1", bundle)
        binary = bundle / "easytier-core"
        require(digest(binary) == os.environ["ETD_G2_SHA"] == RELEASE_SHA256, "fixture-kernel-digest")
        content = [f'instance_name = "{uuid.uuid4()}"', f'instance_id = "{uuid.uuid4()}"',
                   f'hostname = {json.dumps(hostname)}', f'ipv4 = "{ipv4}/28"',
                   f'listeners = ["tcp://127.0.0.1:{port}"]',
                   'stun_servers = []', 'stun_servers_v6 = []', 'tcp_stun_servers = []',
                   '[network_identity]', f'network_name = {json.dumps(network_name)}',
                   f'network_secret = {json.dumps(network_secret)}',
                   '[flags]', f'no_tun = {json.dumps(not tun)}', f'use_smoltcp = {json.dumps(not tun)}',
                   'enable_ipv6 = false', 'disable_udp_hole_punching = true', 'disable_upnp = true',
                   f'accept_dns = {json.dumps(dns_domain is not None)}']
        if dns_domain is not None:
            content.extend(['[dns]', f'domain = {json.dumps(dns_domain)}'])
        if groups:
            content.extend(['[acl.acl_v1.group]',
                            f'members = {json.dumps([name for name, _ in groups])}'])
            for name, secret in groups:
                content.extend(['[[acl.acl_v1.group.declares]]',
                                f'group_name = {json.dumps(name)}',
                                f'group_secret = {json.dumps(secret)}'])
        for proto, local, destination in forwards:
            content.extend(['[[port_forward]]', f'bind_addr = "127.0.0.1:{local}"',
                            f'dst_addr = "{destination}"', f'proto = "{proto}"'])
        if proxy is not None:
            real, mapped = proxy
            content.extend(['[[proxy_network]]', f'cidr = "{real}"', f'mapped_cidr = "{mapped}"'])
        path = root / "config.toml"
        path.write_text("\n".join(content), encoding="utf-8")
        management = local_port()
        process = subprocess.Popen([binary, "-c", path, "--disable-env-parsing",
                                    "--console-log-level", "off", "--file-log-level", "off",
                                    "--rpc-portal", f"127.0.0.1:{management}",
                                    "--rpc-portal-whitelist", "127.0.0.1/32"],
                                   cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            def listening():
                require(process.poll() is None, "peer-exited-before-listener")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        return True
                except OSError:
                    return False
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


def local_tcp(port):
    return traffic(None, "tcp", "127.0.0.1", str(port), TCP_TIMEOUT)


def ping(target, count=3, interface=None):
    extra = ["-b", interface] if interface else []
    result = command("/sbin/ping", "-n", "-q", "-c", str(count), "-i", "0.3", "-W", "2000",
                     "-t", str(count + 4), *extra, target, check=False, timeout=60)
    found = re.search(r"(\d+) packets received", result.stdout)
    return int(found.group(1)) if found else 0


@contextmanager
def wireguard(device):
    """A real userspace WireGuard device (wireguard-go) on its own utun. Only
    the smoltcp peer's address is routed over it: the product's own address
    is local to this machine (Q0)."""
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        name_file = Path(directory) / "name"
        env = {**os.environ, "WG_TUN_NAME_FILE": str(name_file)}
        process = subprocess.Popen(["wireguard-go", "-f", "utun"], env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            name = eventually("wireguard-go utun", lambda: name_file.read_text().strip()
                              if name_file.is_file() else "", bool, timeout=30)
            command("wg", "set", name, "private-key", "/dev/stdin", input=device["private_text"] + "\n")
            command("wg", "set", name, "peer", device["public"], "endpoint", device["endpoint"],
                    "allowed-ips", ",".join(device["allowed"]), "persistent-keepalive", "5")
            address = device["address"].split("/")[0]
            command("/sbin/ifconfig", name, "inet", address, address, "netmask", "255.255.255.255", "up")
            command("/sbin/route", "-q", "-n", "add", "-inet", f"{PEER_IP}/32", "-interface", name)
            yield name
        finally:
            command("/sbin/route", "-q", "-n", "delete", "-inet", f"{PEER_IP}/32", check=False)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)


RESOLVER = Path("/etc/resolver")
MARKER = b"# Added by easytier\n"


def resolve(name):
    """The system resolver's IPv4 answer for `name`, through Directory
    Services (the path /etc/resolver feeds). Test-owned names only."""
    command("/usr/bin/dscacheutil", "-flushcache", check=False)
    command("/usr/bin/killall", "-HUP", "mDNSResponder", check=False)
    result = command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", name, check=False,
                     timeout=30)
    addresses = sorted(set(re.findall(r"^ip_address: (\S+)$", result.stdout, re.M)))
    return {"status": "ok" if addresses else "none", "addresses": addresses}


def resolver_file(name):
    """`absent`, `marked` or `other` for /etc/resolver/<name>, never followed."""
    path = RESOLVER / name
    try:
        if path.is_symlink() or not path.is_file():
            return "other" if path.exists() or path.is_symlink() else "absent"
        with path.open("rb") as stream:
            return "marked" if stream.read(len(MARKER)) == MARKER else "other"
    except FileNotFoundError:
        return "absent"


def file_bytes(name):
    path = RESOLVER / name
    return path.read_bytes() if path.is_file() and not path.is_symlink() else None


def handshakes(name):
    result = command("wg", "show", name, "latest-handshakes", check=False)
    stamps = [int(line.split()[-1]) for line in result.stdout.splitlines() if line.split()]
    return max(stamps, default=0)


class MacProof(Proof):
    portal_address = PORTAL_ADDRESS
    forward_address = "127.0.0.1"
    forward_subnet, forward_target = FORWARD_SUBNET, FORWARD_TARGET
    out_proxy, out_target = (OUT_REAL, OUT_MAPPED), OUT_TARGET
    aliases = staticmethod(loopback_aliases)
    peer = staticmethod(smol_peer)
    wg_client = staticmethod(wireguard)
    echo = staticmethod(ping)
    handshake = staticmethod(handshakes)
    forward_tcp = staticmethod(local_tcp)
    service_log_type = ServiceLog

    # Each value updates the otherwise enabled inbound chain with Allow default.
    icmp_refusal_shapes = {
        "icmp-drop": {"rules": [{"name": "r", "priority": 10, "enabled": True,
                                 "protocol": "icmp", "action": "drop"}]},
        "any-drop": {"rules": [{"name": "r", "priority": 10, "enabled": True,
                                "protocol": "any", "action": "drop"}]},
        "icmp-rate": {"rules": [{"name": "r", "priority": 10, "enabled": True, "protocol": "icmp",
                                 "action": "allow", "packets_per_second": 2, "burst": 3}]},
        "any-rate": {"rules": [{"name": "r", "priority": 10, "enabled": True, "protocol": "any",
                                "action": "allow", "packets_per_second": 2, "burst": 3}]},
        "default-drop": {"default_action": "drop"},
        "disabled-default-drop": {"default_action": "drop", "enabled": False},
    }

    def acl_servers(self, stack, ports, inbound):
        stack.enter_context(servers(None, [ports[name] for name in inbound], [ports["rate"]]))
        stack.enter_context(servers(None, [ports["out_ok"], ports["out"],
                                           ports["fwd_ok"], ports["fwd_drop"]]))

    def whitelist_servers(self, stack, tcp_ports, udp_ports):
        """Echo servers on the host's overlay address for the whitelist cell."""
        stack.enter_context(servers(None, tcp_ports, udp_ports))

    def __init__(self, case):
        super().__init__(case, None, (self.portal_address, self.forward_address))
        self.service_log = self.service_log_type(Service())
        self.unified = []

    def publication(self, host, view, peer, active):
        """Every product sink for this generation, counts only."""
        markers = self.markers()
        epoch = int(view["epoch"])
        self.diagnostic[:] = ["launchd-stdio"]
        verify_launchd_stdio(host)
        self.diagnostic[:] = ["log-files"]
        directory = epoch_file_log_dir(host, self.instance, epoch)
        files, size, epochs, epoch_size = scan_files(host, markers, directory)
        for action in ("status", "reclaim-report"):
            self.diagnostic[:] = [action]
            check(json.dumps(host.ctl(action)).encode(), markers, f"ctl-{action}")
        self.diagnostic[:] = ["contract-publication"]
        result = probe("proof_key_publication", self.instance, self.request,
                       [wire(markers), peer, active], markers)
        self.diagnostic[:] = ["kernel-file-log"]
        self.file_logs.append((epoch, kernel_file_logs(host, self.instance, view, markers)))
        self.diagnostic[:] = ["unified-log"]
        self.service_log.scan(markers, f"epoch-{epoch}")
        self.publications.append((epoch, result["host_logs"], result["logs"], result["events"],
                                  files, size, epochs, epoch_size, int(result.get("resyncs", 0))))

    def refuse(self, service, configuration, feature_count, label,
               feature="config.acl.inbound_icmp"):
        """An Apply the host must refuse before planning: a fixed label only."""
        revision = int(service.ctl("status")["revision"])
        body = probe("proof_cb_apply", str(uuid.uuid4()), str(uuid.uuid4()),
                     {"spec": configuration, "desired": "stopped", "revision": revision,
                      "understood_extra": self.understood_extra, "patterns": wire(self.markers())},
                     self.markers())
        require(int(service.ctl("status")["revision"]) == revision, f"refusal-{label}-committed")
        self.defer(f"refusal-{label}", body)
        require(code_label(body) == "ERROR_CODE_FEATURE_REJECTED", f"refusal-{label}-code")
        require(len(body.get("features", [])) == feature_count, f"refusal-{label}-features")
        # The exact fixed name (astra msg#4309); printed only as a boolean.
        require(body.get("features") == [feature], f"refusal-{label}-feature-name")
        return refusal_label("apply", body) + "-" + feature.rsplit(".", 1)[-1]

    # -- ACL -----------------------------------------------------------------
    def acl_case(self):
        inbound = ("allow", "deny", "other", "order", "cidr", "cidr_miss", "group", "group_miss",
                   "any_group", "any_group_miss")
        ports = {name: local_port() for name in inbound}
        for name in ("out_ok", "out", "fwd_ok", "fwd_drop"):
            ports[name] = local_port()
        ports["rate"] = free_udp_port()
        forwards = {name: local_port() for name in (*inbound, "fwd_ok", "fwd_drop")}
        forwards["rate"] = free_udp_port()
        acl_secret, other_secret = secrets.token_hex(32), secrets.token_hex(32)
        for secret in (acl_secret, other_secret):
            self.add_secret(secret.encode(), private=False)
        peer_port = local_port()

        def rule(name, priority, protocol, action, port=None, **extra):
            body = {"name": name, "priority": priority, "enabled": True,
                    "protocol": protocol, "action": action, **extra}
            if port is not None:
                body["ports"] = [port]
            return body

        def closed(name, priority):
            # The in default must stay Allow on macOS: a TCP drop for the
            # same port right below an allow rule makes the allow observable.
            return rule(f"{name}-closed", priority, "tcp", "drop", ports[name])

        def policy(stage):
            limited = {"packets_per_second": 2, "burst": 3} if stage == "A" else {}
            rules = [
                # An unlimited ICMP Allow stays open on macOS (msg#4243).
                rule("icmp", 900, "icmp", "allow"),
                {**rule("allow", 800, "tcp", "allow", ports["allow"]), "enabled": stage != "B"},
                closed("allow", 790),
                rule("deny", 700, "tcp", "drop", ports["deny"]),
                rule("order-drop", 600 if stage == "A" else 500, "tcp", "drop", ports["order"]),
                rule("order-allow", 500 if stage == "A" else 600, "tcp", "allow", ports["order"]),
                rule("rate", 400, "udp", "allow", ports["rate"], **limited),
            ]
            chains = [{"name": "proof-inbound", "direction": "in", "enabled": stage != "C",
                       "default_action": "allow", "rules": rules}]
            if stage == "D":
                rules += [
                    rule("cidr", 300, "tcp", "allow", ports["cidr"], source_cidrs=[f"{PEER_IP}/32"]),
                    closed("cidr", 295),
                    rule("cidr-miss", 290, "tcp", "allow", ports["cidr_miss"],
                         source_cidrs=["192.0.2.46/32"]),
                    closed("cidr_miss", 285),
                    rule("group", 200, "tcp", "allow", ports["group"], source_groups=["etd-proof"]),
                    closed("group", 195),
                    rule("group-miss", 190, "tcp", "allow", ports["group_miss"],
                         source_groups=["etd-other"]),
                    closed("group_miss", 185),
                    # Any + Allow + source group (msg#4243), above its own miss.
                    rule("any-group-miss", 182, "any", "allow", source_groups=["etd-other"]),
                    closed("any_group_miss", 181),
                    rule("any-group", 180, "any", "allow", source_groups=["etd-proof"]),
                    closed("any_group", 175),
                ]
                chains += [
                    {"name": "proof-outbound", "direction": "out", "enabled": True,
                     "default_action": "allow",
                     "rules": [rule("out-drop", 100, "tcp", "drop", ports["out"],
                                    destination_cidrs=[f"{self.out_target}/32"])]},
                    {"name": "proof-forward", "direction": "forward", "enabled": True,
                     "default_action": "allow",
                     "rules": [rule("fwd-drop", 100, "tcp", "drop", ports["fwd_drop"],
                                    destination_cidrs=[f"{self.forward_target}/32"])]},
                ]
            return {"chains": chains,
                    "declares": [{"name": "etd-proof", "secret": acl_secret},
                                 {"name": "etd-other", "secret": other_secret}],
                    "members": ["etd-proof"]}

        base = {**self.base_spec(peer_port), "proxy_cidrs": [self.forward_subnet]}
        stages = {stage: {**base, "acl": policy(stage)} for stage in "ABCD"}
        shut = {"cidr": 1, "cidr_miss": 1, "group": 1, "group_miss": 1, "any_group": 1,
                "any_group_miss": 1}
        expected = {
            "A": {"allow": 1, "deny": 0, "other": 1, "order": 0, **shut},
            "B": {"allow": 0, "deny": 0, "other": 1, "order": 1, **shut},
            "C": {name: 1 for name in inbound},
            "D": {"allow": 1, "deny": 0, "other": 1, "order": 1, "cidr": 1, "cidr_miss": 0,
                  "group": 1, "group_miss": 0, "any_group": 1, "any_group_miss": 0},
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
                eventually("peer reaches the host over the overlay",
                           lambda: self.forward_tcp(forwards["other"]), lambda n: n == 1, timeout=90)
                seen = {}
                for name in inbound:
                    self.diagnostic[:] = [f"tcp-{name}"]
                    want = expected[stage][name]

                    def attempt(name=name):
                        return self.forward_tcp(forwards[name])
                    seen[name] = (eventually("group-matched rule", attempt, lambda n: n == 1,
                                             timeout=60)
                                  if name in ("group", "any_group") and want == 1 else attempt())
                    require(seen[name] == want, f"acl-{stage}-{name}")
                self.diagnostic[:] = ["udp-rate"]
                replies = traffic(None, "udp", self.forward_address, str(forwards["rate"]), str(burst), "3")
                if stage == "A":
                    require(1 <= replies <= 13, "acl-rate-limited")
                else:
                    require(replies >= burst - 2, "acl-rate-lifted")
                # Outbound: the host to the peer's mapped proxy network.
                self.diagnostic[:] = ["outbound-open"]
                seen["out_ok"] = eventually(
                    "outbound open port",
                    lambda: traffic(None, "tcp", self.out_target, str(ports["out_ok"]), TCP_TIMEOUT),
                    lambda n: n == 1, timeout=90)
                self.diagnostic[:] = ["outbound"]
                seen["out"] = traffic(None, "tcp", self.out_target, str(ports["out"]), TCP_TIMEOUT)
                require(seen["out"] == (0 if stage == "D" else 1), f"acl-{stage}-out")
                # Forwarded: from the peer to the host's proxied subnet.
                self.diagnostic[:] = ["forward-open"]
                seen["fwd_ok"] = eventually("forwarded open port",
                                            lambda: self.forward_tcp(forwards["fwd_ok"]),
                                            lambda n: n == 1, timeout=90)
                self.diagnostic[:] = ["forward-dropped"]
                seen["fwd_drop"] = self.forward_tcp(forwards["fwd_drop"])
                require(seen["fwd_drop"] == (0 if stage == "D" else 1), f"acl-{stage}-forward")
                self.observe(view, stage, **seen, rate=f"{replies}/{burst}")
                self.publication(host, view, PEER_IP, True)
            return run

        def refusals(service):
            """The macOS inbound ICMP shapes, refused by name before planning."""
            def inbound(**chain):
                return {**base, "acl": {"chains": [{"name": "refused", "direction": "in",
                                                    "enabled": True, "default_action": "allow",
                                                    "rules": [], **chain}]}}
            return {name: self.refuse(service, inbound(**chain), 1, name)
                    for name, chain in self.icmp_refusal_shapes.items()}

        with ExitStack() as stack:
            self.acl_servers(stack, ports, inbound)
            peer_forwards = [("tcp", forwards[name], f"{HOST_IP}:{ports[name]}") for name in inbound]
            peer_forwards += [("tcp", forwards[name], f"{self.forward_target}:{ports[name]}")
                              for name in ("fwd_ok", "fwd_drop")]
            peer_forwards.append(("udp", forwards["rate"], f"{HOST_IP}:{ports['rate']}"))
            stack.enter_context(self.peer(peer_port, base["network_name"], self.network_secret,
                                         f"etd-peer-{secrets.token_hex(4)}",
                                         groups=[("etd-proof", acl_secret)],
                                         forwards=peer_forwards, proxy=self.out_proxy))
            refused = {}

            def after_stop(service, instance):
                self.stage = "acl refusals"
                refused.update(refusals(service))

            self.lifecycle(stages["A"], verify("A"),
                           [(stages[stage], verify(stage)) for stage in "BCD"], after_stop=after_stop)
            self.observations.append((0, "refusals", refused))

    # -- port whitelist (topic#128) ------------------------------------------------
    def whitelist_case(self):
        """tcp_whitelist / udp_whitelist through the peer's forwards to the
        host's overlay address: listed ports open, other TCP and UDP dropped
        (upstream's whitelist chain has no ICMP rule). The stages move the
        lists, then clear them."""
        tcp_names = ("listed", "other", "range_low", "range_high")
        ports = linux.whitelist_ports()
        fixture = linux.whitelist_fixture(ports)
        require(all(fixture.values()), "whitelist-fixture")
        self.observations.append((0, "fixture", fixture))
        low, high = sorted((ports["range_low"], ports["range_high"]))
        udp = {name: free_udp_port() for name in ("listed", "other")}
        forwards = {name: local_port() for name in tcp_names}
        udp_forwards = {name: free_udp_port() for name in udp}
        peer_port = local_port()
        base = self.base_spec(peer_port)
        self.understood_extra = ["config.port_whitelist"]
        stages = {
            "A": {**base, "tcp_whitelist": [str(ports["listed"]), f"{low}-{high}"],
                  "udp_whitelist": [str(udp["listed"])]},
            "B": {**base, "tcp_whitelist": [str(ports["other"])],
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
                configuration = rendered(host, instance, view)
                listed = (len(configuration.get("tcp_whitelist", [])),
                          len(configuration.get("udp_whitelist", [])))
                require(listed == {"A": (2, 1), "B": (1, 1), "C": (0, 0)}[stage],
                        "rendered-whitelist")
                self.admitted()
                self.diagnostic[:] = ["data-path"]
                # The port open in every stage first, so a 0 below is the
                # whitelist and not a missing path.
                open_port = "range_low" if stage != "B" else "other"
                eventually("peer reaches the host over the overlay",
                           lambda: self.forward_tcp(forwards[open_port]),
                           lambda n: n == 1, timeout=90)
                seen = {}
                for name in tcp_names:
                    self.diagnostic[:] = [f"tcp-{name}"]
                    seen[name] = self.forward_tcp(forwards[name])
                for name in udp:
                    self.diagnostic[:] = [f"udp-{name}"]
                    replies = traffic(None, "udp", self.forward_address, str(udp_forwards[name]),
                                      str(burst), "3")
                    # Raw replies; judged below: a dropped port exactly 0 (astra msg#4687).
                    seen[f"udp_{name}"] = replies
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
            self.whitelist_servers(stack, [ports[name] for name in tcp_names], list(udp.values()))
            peer_forwards = [("tcp", forwards[name], f"{HOST_IP}:{ports[name]}")
                             for name in tcp_names]
            peer_forwards += [("udp", udp_forwards[name], f"{HOST_IP}:{udp[name]}") for name in udp]
            stack.enter_context(self.peer(peer_port, base["network_name"], self.network_secret,
                                          f"etd-peer-{secrets.token_hex(4)}",
                                          forwards=peer_forwards))
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"])

    # -- WireGuard portal -----------------------------------------------------
    def wireguard_case(self):
        port = free_udp_port()
        peer_port = local_port()
        base = {**self.base_spec(peer_port), "vpn_portal": {
            "enabled": True, "listen_socket": f"{self.portal_address}:{port}",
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

        def accepted(device):
            with self.wg_client(device) as name:
                self.diagnostic[:] = ["wireguard-handshake"]
                eventually("device handshake", lambda: self.handshake(name), lambda stamp: stamp > 0,
                           timeout=90)
                self.diagnostic[:] = ["wireguard-traffic"]
                # The smoltcp peer answers echo over the overlay (Q0).
                return eventually("device traffic", lambda: self.echo(PEER_IP, 3),
                                  lambda n: n > 0, timeout=60)

        def refused(device):
            with self.wg_client(device) as name:
                self.diagnostic[:] = ["wireguard-refused"]
                end = time.monotonic() + 20
                replies = 0
                while time.monotonic() < end:
                    replies += self.echo(PEER_IP, 2)
                stamp = self.handshake(name)
            require(replies == 0 and stamp == 0, "old-identity-accepted")

        def claim_new(revision=None):
            body = self.claim(state["claim"], revision=revision)
            require("config" in body and body["config"], refusal_label("claim", body))
            device = device_file(body["config"])
            self.defer("claim-file", body, exempt=device["private_text"])
            body["config"] = None
            self.add_secret(device["private"])
            derived = derive_device_key(state["master"], DEVICE) == device["private"]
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
                self.admitted()
                if state["master"] is None:
                    state["master"] = master
                    control, revision = self.control_claim()
                    state["device"], derived, second = claim_new(revision)
                    self.observe(view, stage, control_claim=control, claim="released-once",
                                 replay_bytes=0, second_claim=second, derivation_matches=derived)
                else:
                    require(master == state["master"], "portal-master-changed")
                    again = self.claim(str(uuid.uuid4()))
                    require("error_code" in again, "claim-after-restart")
                    self.observe(view, stage, claim=code_label(again))
                if stage == "A":
                    replies = accepted(state["device"])
                    self.observe(view, stage, handshake=1, ping=f"{replies}/3")
                else:
                    refused(state["device"])
                    self.observe(view, stage, handshake=0, ping="0", identity="refused")
                self.publication(host, view, None, True)
            return run

        def after_stop(service, instance):
            self.stage = "wireguard rotation"
            self.diagnostic[:] = ["portal-rotate"]
            rotated = probe("proof_cb_rotate", instance, str(uuid.uuid4()),
                            {"patterns": wire(self.markers())}, self.markers())
            self.defer("rotate", rotated)
            require(rotated.get("rotated") is True, refusal_label("rotate", rotated))
            self.check_output(rotated)
            before = int(service.view(instance).get("epoch", 0))
            revision = str(service.ctl("status")["revision"])
            self.check_output(self.apply(base, instance, str(uuid.uuid4()), revision))
            view = service.ready(instance, after=before)
            self.stage = f"wireguard rotated epoch {view['epoch']}"
            yield view
            master = master_key(service, instance, view)
            require(master != state["master"], "portal-master-not-rotated")
            old = state["device"]
            self.diagnostic[:] = ["rotated-old-identity"]
            refused(old)
            state["master"], state["claim"] = master, str(uuid.uuid4())
            state["device"], derived, second = claim_new()
            require(state["device"]["private"] != old["private"], "device-key-not-rotated")
            replies = accepted(state["device"])
            self.observe(view, "rotated", old_identity="refused", claim="released-once",
                         second_claim=second, derivation_matches=derived, handshake=1,
                         ping=f"{replies}/3")
            self.publication(service, view, None, True)
            self.check_output(service.ctl("stop", instance))
            eventually("stopped rotated instance", lambda: service.view(instance),
                       lambda status: status.get("state") == "stopped", timeout=75)
            check_closed(service, instance, view["epoch"])
            self.diagnostic[:] = ["portal-socket-closed"]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((self.portal_address, port))

        with self.peer(peer_port, base["network_name"], self.network_secret,
                       f"etd-peer-{secrets.token_hex(4)}"):
            self.lifecycle(base, verify("A"), [(removed, verify("removed"))], after_stop=after_stop,
                           revision_moves=True)

    # -- Magic DNS and DNS zones ----------------------------------------------
    dns_resolve = staticmethod(resolve)
    dns_ping = staticmethod(ping)
    dns_conflicts = ("unmarked", "symlink", "directory")

    def dns_entries(self, stage, suffix, zone):
        expected = {suffix: "absent", zone: "absent", "et.net": "absent", "search.easytier": "absent"}
        if stage in ("A", "B"):
            expected.update({suffix: "marked", zone: "marked", "search.easytier": "marked"})
        elif stage == "magic":
            expected.update({"et.net": "marked", "search.easytier": "marked"})
        actual = {name: resolver_file(name) for name in expected}
        require(actual == expected, "dns-resolver-files")
        return {"files": "/".join(f"{k}={v}" for k, v in sorted(actual.items()))}

    @contextmanager
    def dns_conflict(self, label, suffix, zone):
        target = RESOLVER / zone
        if label == "unmarked":
            target.write_bytes(b"nameserver 192.0.2.53\n")
        elif label == "symlink":
            target.symlink_to("/etc/hosts")
        else:
            target.mkdir()
        try:
            before = (target.lstat().st_ino, file_bytes(zone))
            yield
            require((target.lstat().st_ino, file_bytes(zone)) == before, "dns-refusal-touched")
            require(all(resolver_file(name) == "absent" for name in (suffix, "et.net", "search.easytier")),
                    "dns-refusal-wrote")
        finally:
            if label == "directory":
                target.rmdir()
            else:
                target.unlink()

    def dns_case(self):
        """Peer names and zone records through the system resolver, a zone change on
        restart, Magic DNS without zones, cleanup, and the resolver pre-check
        refusals (lead ruling msg#4346)."""
        peer_port = local_port()
        peer_name = f"etd-peer-{secrets.token_hex(4)}"
        base = {**self.base_spec(peer_port), "magic_dns": True,
                "hostname": f"etd-host-{secrets.token_hex(4)}"}
        suffix, zone = "etdproof.test", "etdzone.test"
        names = {"peer": f"{peer_name}.{suffix}", "api": f"api.{zone}", "alias": f"alias.{zone}",
                 "next": f"next.{zone}", "missing": f"missing.{zone}",
                 "default": f"{peer_name}.et.net"}

        def dns(stage):
            records = [{"owner": "api", "type": "A", "value": PEER_IP if stage == "A" else "192.0.2.44"},
                       {"owner": "alias", "type": "CNAME", "value": f"api.{zone}."}]
            if stage == "B":
                records.append({"owner": "next", "type": "A", "value": PEER_IP})
            return {"domain": f"{suffix}.", "zones": [{"origin": f"{zone}.", "ttl_seconds": 1,
                                                       "records": records}]}

        def answer(name):
            return self.dns_resolve(names[name])

        def ours(result):
            # et.net is a public domain that may answer any name: only our
            # answers count, never its own.
            return PEER_IP in result["addresses"] or "192.0.2.44" in result["addresses"]

        self.diagnostic[:] = ["dns-baseline"]
        for name in names:
            self.diagnostic[:] = [f"dns-baseline-{name}"]
            result = answer(name)
            require(not ours(result) and (name == "default" or result["status"] != "ok"),
                    "dns-baseline-resolves")
        self.dns_entries("baseline", suffix, zone)

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"dns {stage} epoch {view['epoch']}"
                self.admitted()
                peer = "default" if stage == "magic" else "peer"
                self.diagnostic[:] = ["peer-name"]
                eventually("peer name through system DNS", lambda: answer(peer),
                           lambda result: result["addresses"] == [PEER_IP], timeout=120)
                self.diagnostic[:] = ["native-dns-entries"]
                entries = self.dns_entries(stage, suffix, zone)
                values = {"peer_name": "ok"}
                if stage == "magic":
                    # Zones and their suffix are gone with the configuration.
                    require(answer("api")["status"] != "ok", "dns-magic-zone-resolves")
                else:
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
                    require(answer("missing")["status"] != "ok", "dns-missing-resolves")
                    if stage == "A":
                        require(answer("next")["status"] != "ok", "dns-next-before-restart")
                    values.update(zone="ok", cname="ok", missing="none")
                # The resolved peer name carries traffic to the peer.
                self.diagnostic[:] = ["dns-traffic"]
                values["ping"] = f"{self.dns_ping(answer(peer)['addresses'][0], 3)}/3"
                require(values["ping"] != "0/3", "dns-traffic")
                values.update(entries)
                self.observe(view, stage, **values)
                self.publication(host, view, PEER_IP, False)
            return run

        refused = {}

        def after_stop(service, instance):
            self.stage = "dns after stop"
            for name in names:
                self.diagnostic[:] = [f"dns-cleared-{name}"]
                eventually(f"{name} no longer resolves", lambda name=name: answer(name),
                           lambda result, name=name: not ours(result)
                           and (name == "default" or result["status"] != "ok"), timeout=60)
            self.diagnostic[:] = ["dns-entries-cleared"]
            self.dns_entries("stopped", suffix, zone)
            self.stage = "dns refusals"
            for label in self.dns_conflicts:
                self.diagnostic[:] = [f"dns-refusal-{label}"]
                with self.dns_conflict(label, suffix, zone):
                    refused[label] = self.refuse(service, {**base, "dns": dns("A")}, 1, label,
                                                 feature="magic_dns")

        self.understood_extra = ["config.dns"]
        with self.peer(peer_port, base["network_name"], self.network_secret, peer_name):
            self.lifecycle({**base, "dns": dns("A")}, verify("A"),
                           [({**base, "dns": dns("B")}, verify("B")), (base, verify("magic"))],
                           after_stop=after_stop)
        self.observations.append((0, "refusals", refused))

    def dns_external_case(self):
        """A live external EasyTier owns the Magic DNS election (ruling
        msg#4346): its resolver file survives our start, kernel crash, host
        crash, stop and reclaim byte for byte; our domain joins its set and
        leaves it again; our records are handed over, never held open."""
        peer_port, external_port = local_port(), local_port()
        peer_name = f"etd-peer-{secrets.token_hex(4)}"
        external_host = f"etd-ext-{secrets.token_hex(4)}"
        base = {**self.base_spec(peer_port), "magic_dns": True,
                "hostname": f"etd-host-{secrets.token_hex(4)}",
                "dns": {"domain": "etdproof.test."}}
        ours, theirs = "etdproof.test", "extproof.test"
        external_ip = "10.148.0.1"
        held = {}

        def verify(stage):
            def run(host, instance, view, snapshot):
                self.stage = f"dns-external {stage} epoch {view['epoch']}"
                self.admitted()
                self.diagnostic[:] = ["joined-domain"]
                # Our domain joins the external winner's set.
                eventually("our peer name through the external server",
                           lambda: resolve(f"{peer_name}.{ours}"),
                           lambda result: result["addresses"] == [PEER_IP], timeout=120)
                require(resolver_file(ours) == "marked", "dns-external-joined-file")
                self.diagnostic[:] = ["external-file"]
                require(file_bytes(theirs) == held["bytes"], "dns-external-file-changed")
                require(resolve(f"{external_host}.{theirs}")["addresses"] == [external_ip],
                        "dns-external-name")
                self.observe(view, stage, joined="ok", external_file="identical",
                             external_name="ok")
                self.publication(host, view, PEER_IP, False)
            return run

        def after_stop(service, instance):
            self.stage = "dns-external after stop"
            self.diagnostic[:] = ["joined-domain-left"]
            eventually("our domain leaves the external set", lambda: resolver_file(ours),
                       lambda state: state == "absent", timeout=120)
            self.diagnostic[:] = ["external-file-after-stop"]
            require(file_bytes(theirs) == held["bytes"], "dns-external-file-after-stop")
            require(resolve(f"{external_host}.{theirs}")["addresses"] == [external_ip],
                    "dns-external-name-after-stop")
            # Records were handed to the live owner, not held open.
            notes = json.dumps(service.ctl("reclaim-report"))
            handed = notes.count("left to it")
            self.observations.append((0, "after-stop", {"external_file": "identical",
                                                        "handed_over_notes": int(handed)}))

        with ExitStack() as stack:
            # Started first, so it wins the election and is in the baseline.
            stack.enter_context(smol_peer(external_port, f"ext-{uuid.uuid4()}", secrets.token_hex(16),
                                          external_host, tun=True, dns_domain=f"{theirs}.",
                                          ipv4=external_ip))
            self.diagnostic[:] = ["external-winner"]
            eventually("external resolver file", lambda: resolver_file(theirs),
                       lambda state: state == "marked", timeout=120)
            eventually("external name", lambda: resolve(f"{external_host}.{theirs}"),
                       lambda result: result["addresses"] == [external_ip], timeout=120)
            held["bytes"] = file_bytes(theirs)
            stack.enter_context(smol_peer(peer_port, base["network_name"], self.network_secret,
                                          peer_name))
            self.understood_extra = ["config.dns"]
            self.lifecycle(base, verify("A"), [], after_stop=after_stop)
        # Upstream does not clean up on SIGTERM: whatever the terminated
        # external process left is recorded, then removed as test fixture
        # state (only its own marked files).
        self.diagnostic[:] = ["external-cleared"]
        left = [name for name in (theirs, "search.easytier") if resolver_file(name) == "marked"]
        self.observations.append((0, "external-terminated", {"marked_files_left": len(left)}))
        for name in left:
            (RESOLVER / name).unlink()

    def run(self):
        {"acl": self.acl_case, "wireguard": self.wireguard_case, "dns": self.dns_case,
         "dns_external": self.dns_external_case, "whitelist": self.whitelist_case}[self.case]()


def observations(case, proof):
    """Fixed labels, booleans and counts recorded by the cells."""
    for epoch, stage, values in (proof.observations if proof else []):
        fields = " ".join(f"{key}={value}" for key, value in values.items())
        print(f"{case} epoch {int(epoch)} stage {stage}: {fields}", flush=True)


def run(case):
    require_runner()
    assert sys.platform == "darwin" and os.uname().machine == "arm64"
    assert os.environ.get("GITHUB_REF_NAME") in ("wbs/CB-proof-2", "wbs/CB-proof-3")
    assert case in ("acl", "wireguard", "dns", "dns_external", "whitelist")
    require(os.environ.get("ETD_G2_SHA") == RELEASE_SHA256, "release-digest")
    sentinel_self_test()
    linux.batch_b_self_test()
    print("sentinel self-test passed: marker set, counted failure paths, device-key derivation",
          flush=True)
    captured = io.StringIO()
    proof = None
    try:
        with redirect_stdout(captured), redirect_stderr(captured):
            with MacProof.aliases():
                proof = MacProof(case)
                proof.run()
            proof.stage = "rescan of kept replies with the final marker set"
            rescanned = proof.rescan()
            proof.stage = "captured host lifecycle and cleanup output"
            check(captured.getvalue().encode(), proof.markers(), "captured-lifecycle-output")
            proof.stage = "unified log after uninstall"
            proof.service_log.scan(proof.markers(), "post-uninstall")
            full = proof.service_log.scan_full_window(proof.markers(), len(proof.publications))
    except KeyLeak as leak:
        stage = proof.stage if proof else "initialization"
        print(f"non-disclosure failed at {stage}: sink={leak.sink} hits={int(leak.hits)}", flush=True)
        raise SystemExit(1) from None
    except ProofFailure as error:
        stage, diagnostic = (proof.stage, proof.diagnostic[0]) if proof else ("initialization", "-")
        print(f"batch B {case} failed at {stage}: {diagnostic} / {error}", flush=True)
        failure_context(error, captured, proof)
        observations(case, proof)
        raise SystemExit(1) from None
    except Exception as error:
        kinds = (AssertionError, TimeoutError, FileNotFoundError, PermissionError,
                 OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired)
        kind = next((cls.__name__ for cls in kinds if type(error) is cls), "other")
        stage, diagnostic = (proof.stage, proof.diagnostic[0]) if proof else ("initialization", "-")
        print(f"batch B {case} failed at {stage}: {diagnostic} / {kind}", flush=True)
        failure_context(error, captured, proof)
        observations(case, proof)
        raise SystemExit(1) from None
    finally:
        captured.close()
    observations(case, proof)
    for epoch, host_logs, logs, events, files, size, epochs, epoch_size, resyncs in proof.publications:
        print(f"publication verified epoch {int(epoch)}: contract {'/'.join(CONTRACT_SINKS[:-2])} "
              f"hits=0, host-stream={int(host_logs)} instance-stream={int(logs)} hits=0, "
              f"events={int(events)} resyncs={int(resyncs)} hits=0, ctl status/reclaim-report hits=0, "
              f"host.log* files={int(files)} bytes={int(size)} hits=0, "
              f"epoch-files={int(epochs)} bytes={int(epoch_size)} hits=0", flush=True)
    for epoch, logs in proof.file_logs:
        print(f"kernel file log epoch {int(epoch)}: dir=epoch level={logs['level']} "
              f"files={int(logs['files'])} bytes={int(logs['bytes'])} hits=0", flush=True)
    for when, host, kernel, launchd, helpers, size in proof.service_log.samples:
        print(f"unified-log {when} cumulative host={int(host)} kernel={int(kernel)} "
              f"launchd={int(launchd)} helpers={int(helpers)} bytes={int(size)} hits=0", flush=True)
    records, size, canaries = full
    print(f"unified-log full-window (no predicate) records={int(records)} bytes={int(size)} "
          f"epoch-canaries={int(canaries)} hits=0", flush=True)
    print(f"kept replies rescanned with all {len(proof.patterns)} marker forms: "
          f"replies={int(rescanned)} hits=0", flush=True)
    print(f"batch B {case} (macOS arm64): lifecycle, peer-side effect, publication and cleanup "
          f"passed ({len(proof.patterns)} marker forms)", flush=True)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except SystemExit:
        raise
    except Exception:
        print("batch B proof initialization failed", flush=True)
        raise SystemExit(1) from None
