"""Q0 (topic#128): can test-owned Linux network namespaces model the NAT rows?

Pinned release kernels only, no product. The host role runs in the runner's
root namespace, as the System service will in the proof; only traffic to the
test WAN 11.22.33.0/24 (upstream's own UPnP test range,
easytier/src/tests/upnp_test.rs) is routed through gateway namespace gwA.
The runner's default route is untouched.

  root  172.30.1.2  --  gwA 172.30.1.1 | 11.22.33.1   NAT (cone or random-fully)
                                miniupnpd on the LAN side
  wan   bridge 11.22.33.0/24: R1 .10 relay + STUN, R2 .11 STUN only
  gwB   11.22.33.2 | 172.30.2.1  NAT (cone)  --  lanB 172.30.2.2 peer B
  (scenario mapped: peer B sits on the WAN bridge at .20 instead)

Output is fixed labels and counts only. Nothing here is a product secret: the
network secret is generated per run and never printed.
"""
import ipaddress
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

IP = "/usr/sbin/ip"
WAN = "11.22.33"
R1, R2, GWA_WAN, GWB_WAN, B_WAN = (f"{WAN}.10", f"{WAN}.11", f"{WAN}.1", f"{WAN}.2", f"{WAN}.20")
# STUN: two coturn servers (UDP and TCP). EasyTier relays as UDP STUN
# servers answered each other's responses in a loop (Q0 run 47233505408).
T1, T2, STUN_PORT = f"{WAN}.12", f"{WAN}.13", 3478
HOST_LAN, GWA_LAN, B_LAN, GWB_LAN = "172.30.1.2", "172.30.1.1", "172.30.2.2", "172.30.2.1"
PORT = 11010
# R2 on its own port: two relays on one bridge and one port lost a UDP bind.
R2_PORT = 11011
MAPPED_PORT = 5001
NS = {name: f"etdq0-{name}" for name in ("gwA", "wan", "gwB", "lanB")}
SECRET = secrets.token_hex(16)
NETWORK = f"q0-{secrets.token_hex(4)}"
UPNP_DESCRIPTION = "EasyTier udp hole punch"
failures = []


def label(name, value):
    print(f"q0 {name}={value}", flush=True)


def require_runner():
    for name, expected in (("ETD_G2_CI", "1"), ("GITHUB_ACTIONS", "true"),
                           ("RUNNER_ENVIRONMENT", "github-hosted")):
        if os.environ.get(name) != expected:
            sys.exit(f"q0 refused: {name}")
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        sys.exit("q0 refused: needs root on Linux")


def run(*args, ns=None, check=True, capture=False):
    argv = ([IP, "netns", "exec", NS[ns]] if ns else []) + [str(a) for a in args]
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if check and result.returncode != 0:
        # Topology commands carry no secret: show them and the first error line.
        detail = (result.stderr.strip().splitlines() or [""])[0][:200]
        raise RuntimeError(f"{ns or 'root'}: {' '.join(str(a) for a in args)[:200]}: {detail}")
    return result.stdout if capture else result.returncode


# -- topology -----------------------------------------------------------------

def build(stack, sym):
    for ns in NS.values():
        run(IP, "netns", "add", ns)
        stack.callback(run, IP, "netns", "del", ns, check=False)
    for ns in NS:
        run(IP, "link", "set", "lo", "up", ns=ns)
    run(IP, "link", "add", "br0", "type", "bridge", ns="wan")
    run(IP, "link", "set", "br0", "up", ns="wan")
    run(IP, "addr", "add", f"{R1}/24", "dev", "br0", ns="wan")
    run(IP, "addr", "add", f"{R2}/24", "dev", "br0", ns="wan")
    for ip in (T1, T2):
        run(IP, "addr", "add", f"{ip}/24", "dev", "br0", ns="wan")
    # root <-> gwA
    run(IP, "link", "add", "etdA0", "type", "veth", "peer", "name", "etdA1")
    stack.callback(run, IP, "link", "del", "etdA0", check=False)
    run(IP, "link", "set", "etdA1", "netns", NS["gwA"])
    run(IP, "addr", "add", f"{HOST_LAN}/24", "dev", "etdA0")
    run(IP, "link", "set", "etdA0", "up")
    run(IP, "route", "add", f"{WAN}.0/24", "via", GWA_LAN, "dev", "etdA0")
    # IGD discovery (SSDP) only; NAT-PMP would still go to the default gateway.
    run(IP, "route", "add", "239.255.255.250/32", "dev", "etdA0")
    run(IP, "addr", "add", f"{GWA_LAN}/24", "dev", "etdA1", ns="gwA")
    run(IP, "link", "set", "etdA1", "up", ns="gwA")
    for gw, wan_ip in (("gwA", GWA_WAN), ("gwB", GWB_WAN)):
        inner, outer = f"{gw}w", f"{gw}wb"
        run(IP, "link", "add", inner, "type", "veth", "peer", "name", outer, ns="wan")
        run(IP, "link", "set", inner, "netns", NS[gw], ns="wan")
        run(IP, "link", "set", outer, "master", "br0", ns="wan")
        run(IP, "link", "set", outer, "up", ns="wan")
        run(IP, "addr", "add", f"{wan_ip}/24", "dev", inner, ns=gw)
        run(IP, "link", "set", inner, "up", ns=gw)
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=gw)
    # gwB <-> lanB
    run(IP, "link", "add", "etdB1", "type", "veth", "peer", "name", "etdB0", ns="gwB")
    run(IP, "link", "set", "etdB0", "netns", NS["lanB"], ns="gwB")
    run(IP, "addr", "add", f"{GWB_LAN}/24", "dev", "etdB1", ns="gwB")
    run(IP, "link", "set", "etdB1", "up", ns="gwB")
    run(IP, "addr", "add", f"{B_LAN}/24", "dev", "etdB0", ns="lanB")
    run(IP, "link", "set", "etdB0", "up", ns="lanB")
    run(IP, "route", "add", "default", "via", GWB_LAN, ns="lanB")
    nat("gwA", "gwAw", sym)
    nat("gwB", "gwBw", False)


def nft_chain(ns, chain, hook, priority):
    run("nft", "add", "table", "ip", "etdq0", ns=ns)
    run("nft", "add", "chain", "ip", "etdq0", chain,
        f"{{ type nat hook {hook} priority {priority} ; }}", ns=ns)


def nat(ns, wan_if, sym):
    nft_chain(ns, "post", "postrouting", 100)
    run("nft", "add", "rule", "ip", "etdq0", "post", "oifname", wan_if, "masquerade",
        *(["random,fully-random"] if sym else []), ns=ns)
    # Like a home router, drop unsolicited packets to the gateway itself.
    # Dropped before confirmation, they leave no conntrack entry that would
    # take the tuple a later outbound punch needs and force a new port.
    run("nft", "add", "chain", "ip", "etdq0", "in",
        "{ type filter hook input priority 0 ; }", ns=ns)
    run("nft", "add", "rule", "ip", "etdq0", "in", "iifname", wan_if, "ct", "state", "new",
        "counter", "drop", ns=ns)


def dnat_mapped():
    nft_chain("gwA", "pre", "prerouting", -100)
    run("nft", "add", "rule", "ip", "etdq0", "pre", "iifname", "gwAw", "tcp", "dport",
        str(MAPPED_PORT), "counter", "dnat", "to", f"{HOST_LAN}:{PORT}", ns="gwA")


def dnat_hits():
    text = run("nft", "list", "chain", "ip", "etdq0", "pre", ns="gwA", capture=True)
    for line in text.splitlines():
        if "dnat" in line and "packets" in line:
            return int(line.split("packets")[1].split()[0])
    return 0


def move_b_to_wan(stack):
    run(IP, "link", "add", "bw", "type", "veth", "peer", "name", "bwb", ns="wan")
    run(IP, "link", "set", "bw", "netns", NS["lanB"], ns="wan")
    run(IP, "link", "set", "bwb", "master", "br0", ns="wan")
    run(IP, "link", "set", "bwb", "up", ns="wan")
    run(IP, "route", "del", "default", ns="lanB")
    run(IP, "link", "set", "etdB0", "down", ns="lanB")
    run(IP, "addr", "add", f"{B_WAN}/24", "dev", "bw", ns="lanB")
    run(IP, "link", "set", "bw", "up", ns="lanB")


class Miniupnpd:
    def __init__(self, stack):
        root = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"], prefix="q0-upnp-"))
        stack.callback(shutil.rmtree, root, True)
        self.leases = root / "leases"
        self.leases.write_text("")
        conf = root / "miniupnpd.conf"
        conf.write_text("\n".join([
            "ext_ifname=gwAw", "listening_ip=etdA1", "port=5000",
            "enable_natpmp=no", "enable_upnp=yes", "secure_mode=no", "system_uptime=yes",
            f"lease_file={self.leases}", f"ext_ip={GWA_WAN}",
            f"uuid={uuid.uuid4()}", "upnp_table_name=etdupnp",
            "upnp_nat_table_name=etdupnp", "upnp_forward_chain=fwd_upnp",
            "upnp_nat_chain=pre_upnp", "upnp_nat_postrouting_chain=post_upnp",
            "allow 1024-65535 172.30.1.0/24 1024-65535",
            "deny 0-65535 0.0.0.0/0 0-65535", ""]))
        # The chains miniupnpd adds its rules to (its nft_init.sh, by hand).
        # Its family varies by version: provide both.
        for family in ("ip", "inet"):
            run("nft", "add", "table", family, "etdupnp", ns="gwA")
            for chain in ("fwd_upnp", "pre_upnp", "post_upnp"):
                run("nft", "add", "chain", family, "etdupnp", chain, ns="gwA")
            for chain, hook, kind, prio, target in (
                    ("etd_fwd", "forward", "filter", 0, "fwd_upnp"),
                    ("etd_pre", "prerouting", "nat", -101, "pre_upnp"),
                    ("etd_post", "postrouting", "nat", 99, "post_upnp")):
                run("nft", "add", "chain", family, "etdupnp", chain,
                    f"{{ type {kind} hook {hook} priority {prio} ; }}", ns="gwA")
                run("nft", "add", "rule", family, "etdupnp", chain, "jump", target, ns="gwA")
        binary = shutil.which("miniupnpd") or "/usr/sbin/miniupnpd"
        self.log = root / "miniupnpd.log"
        with open(self.log, "wb") as log:
            self.process = subprocess.Popen(
                [IP, "netns", "exec", NS["gwA"], binary, "-d", "-f", str(conf)],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(self.stop)
        time.sleep(2)
        label("miniupnpd_running", self.process.poll() is None)

    def ours(self):
        count = 0
        if not self.leases.exists():
            return 0
        for line in self.leases.read_text().splitlines():
            if line.endswith(UPNP_DESCRIPTION) and line.startswith("UDP:"):
                count += 1
        return count

    def tail(self, n=25):
        """miniupnpd's own log (router side: no product data)."""
        lines = self.log.read_text(errors="replace").splitlines() if self.log.exists() else []
        return [line[:160] for line in lines[-n:]]

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


class Coturn:
    def __init__(self, stack, ip):
        binary = shutil.which("turnserver") or "/usr/bin/turnserver"
        self.process = subprocess.Popen(
            [IP, "netns", "exec", NS["wan"], binary, "-n", "--stun-only", "--no-cli", "--no-tls",
             "--no-dtls", f"--listening-ip={ip}", f"--listening-port={STUN_PORT}",
             "--log-file=stdout", "--simple-log"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(self.process.kill)


def guard_natpmp(stack):
    """NAT-PMP goes to the default gateway (upstream `common/upnp.rs`), which in
    the root namespace is the runner's: drop and count any that is not for gwA."""
    run("nft", "add", "table", "ip", "etdq0guard")
    stack.callback(run, "nft", "delete", "table", "ip", "etdq0guard", check=False)
    run("nft", "add", "chain", "ip", "etdq0guard", "out",
        "{ type filter hook output priority 0 ; }")
    run("nft", "add", "rule", "ip", "etdq0guard", "out", "udp", "dport", "5351", "ip", "daddr",
        "!=", GWA_LAN, "counter", "drop")


def guard_hits():
    text = run("nft", "list", "chain", "ip", "etdq0guard", "out", capture=True)
    for line in text.splitlines():
        if "packets" in line:
            return int(line.split("packets")[1].split()[0])
    return 0


class Capture:
    """Count packets matching a filter on one interface (no payloads kept)."""

    def __init__(self, interface, expression, ns=None):
        argv = ([IP, "netns", "exec", NS[ns]] if ns else []) + [
            "tcpdump", "-n", "-l", "-q", "-i", interface, expression]
        self.process = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
        self.count = 0
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        time.sleep(1)

    def _read(self):
        for line in self.process.stdout:
            if " IP " in line:
                self.count += 1

    def close(self):
        time.sleep(1)
        self.process.terminate()
        self.process.wait(timeout=10)
        self.thread.join(timeout=5)
        return self.count


# -- kernels ------------------------------------------------------------------

class Kernel:
    def __init__(self, stack, name, ns, *, ip=None, listen=(), peer=None, flags=(),
                 extra=(), network=NETWORK, rpc=15888, log=False, secret=None, prefix=24):
        root = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"], prefix=f"q0-{name}-"))
        stack.callback(shutil.rmtree, root, True)
        self.ns, self.rpc = ns, f"127.0.0.1:{rpc}"
        lines = [f'hostname = "q0-{name}"', f'instance_name = "q0-{name}"',
                 f'instance_id = "{uuid.uuid4()}"',
                 f'listeners = [{", ".join(json.dumps(u) for u in listen)}]',
                 f'stun_servers = ["{T1}:{STUN_PORT}", "{T2}:{STUN_PORT}"]', "stun_servers_v6 = []",
                 f'tcp_stun_servers = ["{T1}:{STUN_PORT}", "{T2}:{STUN_PORT}"]']
        if ip:
            lines.append(f'ipv4 = "{ip}/{prefix}"')
        lines += list(extra)
        lines += ["[network_identity]", f'network_name = "{network}"',
                  f'network_secret = "{secret or SECRET}"']
        if peer:
            lines += ["[[peer]]", f'uri = "{peer}"']
        lines += ["[flags]", "no_tun = true", "enable_ipv6 = false"] + list(flags)
        config = root / "config.toml"
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        core = Path(os.environ["ETD_G2_CORE"])
        argv = ([IP, "netns", "exec", NS[ns]] if ns else []) + [
            str(core), "-c", str(config), "--disable-env-parsing", "--rpc-portal", self.rpc,
            "--console-log-level", "off"] + (
                ["--file-log-level", "debug", "--file-log-dir", str(root / "logs")] if log
                else ["--file-log-level", "off"])
        self.logs = root / "logs"
        self.process = subprocess.Popen(argv, cwd=root, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(self.stop)

    def cli(self, *args):
        cli = os.environ["ETD_Q0_CLI"]
        argv = ([IP, "netns", "exec", NS[self.ns]] if self.ns else []) + [
            cli, "-p", self.rpc, "-o", "json", *args]
        out = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            self.cli_error = (out.returncode, (out.stderr.strip().splitlines() or [""])[0][:200])
            return None

    def alive(self):
        return self.process.poll()

    def log_files(self):
        return sorted(str(p.relative_to(self.logs)) for p in self.logs.rglob("*"))             if self.logs.exists() else ["<no log dir>"]

    def log_modules(self):
        """Line count per `easytier...::module` path: shape only, no content."""
        import collections
        import re
        counts = collections.Counter()
        for path in (p for p in self.logs.rglob("*") if p.is_file()) if self.logs.exists() else []:
            for line in path.read_text(errors="replace").splitlines():
                found = re.search(r"(easytier[\w:]*)", line)
                counts[found.group(1) if found else "-"] += 1
        return counts.most_common(25)

    def punch_log(self, limit=60):
        """Hole punching lines from a test kernel's own log (test network
        only), plus the first few STUN responder lines."""
        lines, responder = [], []
        files = sorted((p for p in self.logs.rglob("*") if p.is_file()),
                       key=lambda p: p.stat().st_mtime) if self.logs.exists() else []
        for path in files:
            with open(path, errors="replace") as handle:
                for line in handle:
                    line = line.rstrip()
                    if "secret" in line.lower() or SECRET in line:
                        continue
                    if "stun::responder" in line or "socket::udp::layer" in line:
                        if len(responder) < 6:
                            responder.append(line[:260])
                    elif "hole_punch" in line or "port_mapping" in line:
                        lines.append(line[:260])
        return responder + lines[:limit]

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)


def walk(value, key):
    if isinstance(value, dict):
        for k, v in value.items():
            if k == key:
                yield v
            yield from walk(v, key)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v, key)


def nat_types(kernel):
    node = kernel.cli("node")
    udp = next(iter(walk(node, "udp_nat_type")), None)
    tcp = next(iter(walk(node, "tcp_nat_type")), None)
    return udp, tcp


def peer_row(kernel, hostname):
    rows = kernel.cli("peer") or []
    found = [r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)
             and r.get("hostname") == hostname]
    return found[0] if found else None


def tunnel_remotes(kernel):
    """Remote URLs of B's live connections (verbose peer list)."""
    data = subprocess.run(
        ([IP, "netns", "exec", NS[kernel.ns]] if kernel.ns else [])
        + [os.environ["ETD_Q0_CLI"], "-p", kernel.rpc, "-v", "-o", "json", "peer"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True).stdout
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError:
        return []
    remotes = []
    for addr in walk(parsed, "remote_addr"):
        url = addr.get("url") if isinstance(addr, dict) else addr
        if isinstance(url, str):
            remotes.append(url)
    return remotes


def conntrack(ns, proto, dst):
    """Distinct translated source ports (reply dport) of flows to `dst`."""
    text = run("conntrack", "-L", "-p", proto, "-d", dst, ns=ns, check=False, capture=True)
    ports, established = set(), 0
    for line in text.splitlines():
        fields = line.split()
        dports = [f.split("=", 1)[1] for f in fields if f.startswith("dport=")]
        if len(dports) >= 2:
            ports.add(dports[1])
        if "ESTABLISHED" in fields:
            established += 1
    return len(ports), established


def stun_probe(server, port=PORT):
    """One EasyTier-style binding request (tid prefix 0xdeadbeef); True if
    anything answers."""
    import socket
    import struct
    request = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + bytes.fromhex("deadbeef") + os.urandom(8)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(request, (server, port))
        try:
            sock.recvfrom(2048)
            return True
        except OSError:
            return False


def wait_for(what, probe, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = probe()
        if value:
            return value
        time.sleep(2)
    return probe()


def scenario(name, *, sym=False, host_flags=(), b_flags=(), both_flags=(), mapped=False,
             advertise=True, window=150):
    print(f"q0 --- scenario {name}", flush=True)
    with ExitStack() as stack:
        build(stack, sym)
        upnp = Miniupnpd(stack)
        guard_natpmp(stack)
        Coturn(stack, T1)
        Coturn(stack, T2)
        if mapped:
            dnat_mapped()
            move_b_to_wan(stack)
        ssdp = Capture("etdA1", "udp dst port 1900", ns="gwA")
        pmp_gwa = Capture("etdA1", "udp dst port 5351", ns="gwA")
        pmp_out = Capture("any", "udp dst port 5351")
        r1 = Kernel(stack, "r1", "wan", listen=[f"tcp://{R1}:{PORT}", f"udp://{R1}:{PORT}"])
        r2 = Kernel(stack, "r2", "wan", listen=[f"udp://{R2}:{R2_PORT}", f"tcp://{R2}:{R2_PORT}"],
                    network=f"q0-stun-{secrets.token_hex(4)}", rpc=15889)
        time.sleep(5)
        label(f"{name}.relays_alive", {"r1": r1.alive(), "r2": r2.alive()})
        label(f"{name}.wan_tcp", sorted({line.split()[3] for line in run(
            "ss", "-Hltn", ns="wan", capture=True).splitlines() if len(line.split()) > 3}))
        label(f"{name}.stun_probe", {"r1": stun_probe(R1), "r2": stun_probe(R2, R2_PORT)})
        label(f"{name}.wan_udp", sorted({line.split()[3] for line in run(
            "ss", "-Hlun", ns="wan", capture=True).splitlines() if len(line.split()) > 3}))
        host_extra = ([f'mapped_listeners = ["tcp://{GWA_WAN}:{MAPPED_PORT}"]']
                      if mapped and advertise else [])
        host = Kernel(stack, "host", None, ip="10.144.144.1",
                      listen=[f"tcp://0.0.0.0:{PORT}", f"udp://0.0.0.0:{PORT}"],
                      peer=f"tcp://{R1}:{PORT}", flags=list(both_flags) + list(host_flags),
                      extra=host_extra, log=True)
        # Mapped cells: B on the WAN has no listener, so the host cannot
        # dial it (it did in run 47235085354) and B can only reach the host
        # through what the host advertises.
        b = Kernel(stack, "b", "lanB", ip="10.144.144.2",
                   listen=[] if mapped else [f"tcp://0.0.0.0:{PORT}", f"udp://0.0.0.0:{PORT}"],
                   peer=f"tcp://{R1}:{PORT}", flags=list(both_flags) + list(b_flags), log=True)
        types = wait_for("nat types", lambda: (lambda t: t if all(v not in (None, 0, "Unknown")
                                                                    for v in t) else None)(
            nat_types(host)), 60)
        label(f"{name}.alive", {"host": host.alive(), "b": b.alive()})
        label(f"{name}.host_nat", types)
        for who, kernel in (("host", host), ("b", b)):
            node = kernel.cli("node")
            # Never print `config`: it holds the run's network secret.
            label(f"{name}.{who}_stun_info", node.get("stun_info") if isinstance(node, dict)
                  else getattr(kernel, "cli_error", None))
            rows = kernel.cli("peer")
            label(f"{name}.{who}_peers", [
                {k: r.get(k) for k in ("hostname", "cost", "tunnel_proto", "nat_type")}
                for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)])
        label(f"{name}.b_nat", nat_types(b))
        peer_dst = B_WAN if mapped else GWB_WAN
        direct = wait_for("p2p", lambda: (peer_row(b, "q0-host") or {}).get("cost") == "p2p",
                          window)
        label(f"{name}.b_sees_host_p2p", bool(direct))
        row = peer_row(b, "q0-host") or {}
        label(f"{name}.b_tunnel", row.get("tunnel_proto"))
        remotes = [r for r in tunnel_remotes(b) if GWA_WAN in r]
        label(f"{name}.b_remotes_to_gwA", sorted({r.split("://")[0] + "://" + r.split("://")[1].split("/")[0]
                                                  for r in remotes}))
        label(f"{name}.gwA_udp_ports_to_peer", conntrack("gwA", "udp", peer_dst)[0])
        label(f"{name}.gwA_tcp_to_peer", conntrack("gwA", "tcp", peer_dst))
        if not mapped:
            label(f"{name}.gwB_udp_ports_to_host", conntrack("gwB", "udp", GWA_WAN)[0])
        label(f"{name}.upnp_mappings", upnp.ours())
        for line in upnp.tail():
            print(f"q0 {name}.miniupnpd| {line}", flush=True)
        if mapped:
            label(f"{name}.dnat_hits", dnat_hits())
        label(f"{name}.ssdp_at_gwA", ssdp.close())
        label(f"{name}.natpmp_at_gwA", pmp_gwa.close())
        label(f"{name}.natpmp_anywhere", pmp_out.close())
        label(f"{name}.natpmp_dropped_not_gwA", guard_hits())
        for who, kernel in (("host", host), ("b", b)):
            label(f"{name}.{who}_log_files", kernel.log_files())
            label(f"{name}.{who}_log_modules", kernel.log_modules())
            for line in kernel.punch_log():
                print(f"q0 {name}.{who}_log| {line}", flush=True)


def main():
    require_runner()
    for tool in ("nft", "conntrack", "tcpdump", "miniupnpd"):
        label(f"tool.{tool}", bool(shutil.which(tool) or Path(f"/usr/sbin/{tool}").exists()))
    which = sys.argv[1:] or ["cone", "cone_noupnp", "sym", "sym_off", "sym2", "sym_off2",
                             "tcp", "tcp_off", "mapped0", "mapped"]
    no_udp = ["disable_udp_hole_punching = true"]
    no_tcp = ["disable_tcp_hole_punching = true"]
    plans = {
        # UDP cells: TCP punching off on both sides, so only UDP can go direct
        # (with it on, TCP punched first in run 47234840113).
        "cone": {"both_flags": no_tcp},
        "cone_noupnp": {"both_flags": no_tcp, "host_flags": ["disable_upnp = true"]},
        "sym": {"sym": True, "both_flags": no_tcp},
        "sym_off": {"sym": True, "both_flags": no_tcp,
                    "host_flags": ["disable_sym_hole_punching = true"]},
        "sym2": {"sym": True, "both_flags": no_tcp},
        "sym_off2": {"sym": True, "both_flags": no_tcp,
                     "host_flags": ["disable_sym_hole_punching = true"]},
        "tcp": {"both_flags": no_udp + ["disable_upnp = true"]},
        "tcp_off": {"both_flags": no_udp + ["disable_upnp = true"],
                    "host_flags": ["disable_tcp_hole_punching = true"]},
        # Same topology and DNAT as `mapped`; the host advertises nothing.
        "mapped0": {"mapped": True, "advertise": False,
                    "both_flags": no_udp + ["disable_upnp = true"],
                    "host_flags": ["disable_tcp_hole_punching = true"]},
        "mapped": {"mapped": True, "both_flags": no_udp + ["disable_upnp = true"],
                   "host_flags": ["disable_tcp_hole_punching = true"]},
    }
    for name in which:
        try:
            scenario(name, **plans[name])
        except Exception as error:  # report and continue with the next scenario
            failures.append(name)
            label(f"{name}.error", f"{type(error).__name__}: {error}")
    label("failures", ",".join(failures) or "none")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
