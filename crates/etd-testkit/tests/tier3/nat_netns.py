"""NAT rows native proof (topic#128 doc#49): router mapping (disable_upnp),
hole punching controls and mapped listeners through the installed System
service on Linux x86_64.

The service and its kernel stay in the runner's root namespace. Only the
test WAN 11.22.33.0/24 is routed through the test-owned gateway namespace
gwA (topology and fixtures from the Q0 qualification, `nat_q0.py`, runs
47235085354 and 47236863715). Each row runs the full lifecycle (start,
kernel crash, host crash, changed generations, stop, uninstall); every
generation is judged on what the gateways and peer B saw since that
generation's kernel started, and on the host's own node query and ledger.

Output is fixed labels and counts only. The network secret is generated per
run, held in memory and in test-owned fixture files, and scanned for in
every product sink and journald like batch B.
"""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

import nat_q0 as q0
from batch_a_keys import KeyLeak, ProofFailure, check, require, scan_journal, sentinel_self_test
from batch_b_netns import (PEER_IP, Proof, batch_b_self_test, code_label, failure_context, probe,
                           wire)
from consistency import installed_image, scope
from service import Desktop, command, eventually, require_runner

PORT = q0.PORT
LISTENERS = [f"tcp://0.0.0.0:{PORT}", f"udp://0.0.0.0:{PORT}"]
STUN = [f"{q0.T1}:{q0.STUN_PORT}", f"{q0.T2}:{q0.STUN_PORT}"]
MAPPED = f"tcp://{q0.GWA_WAN}:{q0.MAPPED_PORT}"
NAT_ROWS = ["config.mapped_listeners", "config.hole_punching_controls", "config.disable_upnp",
            "config.port_whitelist"]
# Symmetric NAT with SymToCone: distinct NAT ports toward the peer within
# any 5 s. Run 47242703574: 86-87 per generation by default, in one round;
# with disable_sym_hole_punching 9 over 9 retry rounds (one port each).
SPRAY_MIN, SPRAY_OFF_MAX = 20, 4
DIRECT_WINDOW, RELAY_HOLD = 180, 90
KNOWN_NAT = re.compile(r"[A-Za-z]{1,24}")


class Recorder:
    """Wall-clock times (and source ports) of packets matching a filter on one
    test-owned interface. Headers only: tcpdump -q prints no payload."""

    def __init__(self, stack, ns, interface, expression):
        argv = ([q0.IP, "netns", "exec", q0.NS[ns]] if ns else []) + [
            "tcpdump", "-n", "-l", "-q", "-tt", "-i", interface, expression]
        self.process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
        self.packets = []
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        stack.callback(self.close)
        time.sleep(1)

    def _read(self):
        pattern = re.compile(r"^(\d+\.\d+) .*IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > ")
        for line in self.process.stdout:
            found = pattern.match(line)
            if found:
                self.packets.append((float(found[1]), int(found[3])))

    def since(self, start):
        return [port for when, port in list(self.packets) if when >= start]

    def burst(self, start, span=5.0):
        """The most distinct source ports seen within any `span` seconds:
        one punch round's signature. The relayed peer is retried every few
        seconds, so a generation's total grows with the waiting time."""
        packets = sorted((when, port) for when, port in list(self.packets) if when >= start)
        best, first = 0, 0
        for last in range(len(packets)):
            while packets[last][0] - packets[first][0] > span:
                first += 1
            best = max(best, len({port for _, port in packets[first:last + 1]}))
        return best

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


class RouterLog:
    """Wall-clock times of miniupnpd's own log lines containing `needle`
    (router side: no product data)."""

    def __init__(self, stack, path, needles):
        self.path, self.needles = path, needles
        self.events = []
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._poll, daemon=True)
        self.thread.start()
        stack.callback(self.stopped.set)

    def _poll(self):
        offset = 0
        while not self.stopped.is_set():
            if self.path.exists():
                with open(self.path, "rb") as handle:
                    handle.seek(offset)
                    chunk = handle.read()
                complete = chunk.rfind(b"\n") + 1
                offset += complete
                now = time.time()
                for line in chunk[:complete].decode(errors="replace").splitlines():
                    for needle in self.needles:
                        if needle in line:
                            self.events.append((now, needle))
            time.sleep(0.5)

    def since(self, start, needle):
        time.sleep(1)
        return sum(1 for when, name in list(self.events) if when >= start and name == needle)


class Lab:
    """The Q0 topology with the proof network's relay and peer B."""

    def __init__(self, stack, network_name, network_secret, *, sym=False, mapped=False,
                 b_flags=()):
        q0.build(stack, sym)
        # The fresh veth must not change during the install/uninstall
        # comparison: no IPv6 on it, routes settled first.
        command("sysctl", "-q", "-w", "net.ipv6.conf.etdA0.disable_ipv6=1")
        self.upnp = q0.Miniupnpd(stack)
        q0.guard_natpmp(stack)
        q0.Coturn(stack, q0.T1)
        q0.Coturn(stack, q0.T2)
        self.mapped = mapped
        if mapped:
            q0.dnat_mapped()
            q0.move_b_to_wan(stack)
        # From the host only: not miniupnpd's own announcements.
        self.ssdp = Recorder(stack, "gwA", "etdA1",
                             f"udp dst port 1900 and src host {q0.HOST_LAN}")
        self.pmp_gwa = Recorder(stack, "gwA", "etdA1",
                                f"udp dst port 5351 and src host {q0.HOST_LAN}")
        peer = q0.B_WAN if mapped else q0.GWB_WAN
        # Punch traffic only: not the direct connector's dials to peer B's
        # advertised listener port (run 47240575078 counted those too).
        self.udp_out = Recorder(stack, "gwA", "gwAw",
                                f"udp and src host {q0.GWA_WAN} and dst host {peer}"
                                f" and not dst port {PORT}")
        self.syn_out = Recorder(stack, "gwA", "gwAw",
                                f"tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0"
                                f" and src host {q0.GWA_WAN} and dst host {peer}"
                                f" and not dst port {PORT}")
        # The relay is a member of the proof network; peer B is the observed peer.
        self.r1 = q0.Kernel(stack, "r1", "wan", listen=[f"tcp://{q0.R1}:{PORT}",
                                                        f"udp://{q0.R1}:{PORT}"],
                            network=network_name, secret=network_secret)
        self.b = q0.Kernel(stack, "b", "lanB", ip=PEER_IP, prefix=28,
                           listen=[] if mapped else LISTENERS, peer=f"tcp://{q0.R1}:{PORT}",
                           flags=list(b_flags), network=network_name, secret=network_secret)
        time.sleep(3)
        require(self.r1.alive() is None and self.b.alive() is None, "fixture-kernels")
        self.router = RouterLog(stack, self.upnp.log, ("AddAnyPortMapping", "DeletePortMapping"))
        settle_routes()

    def b_sees_host(self):
        row = q0.peer_row(self.b, "etd-nat-host") or {}
        return row.get("cost")

    def b_remotes(self):
        return sorted({r.split("://")[0] + "://" + r.split("://")[1].split("/")[0]
                       for r in q0.tunnel_remotes(self.b) if q0.GWA_WAN in r})


def settle_routes():
    def rows():
        return [command(q0.IP, "-j", family, "route", "show", "table", "all", "dev", "etdA0").stdout
                for family in ("-4", "-6")]
    end, last, stable = time.monotonic() + 60, None, 0
    while stable < 4:
        require(time.monotonic() < end, "link-routes-unsettled")
        now = rows()
        stable, last = (stable + 1 if now == last else 0), now
        time.sleep(1)


def kernel_born(service, snapshot):
    cores = [value[1] for key, value in snapshot.rows.items()
             if key[0] == "process" and installed_image(value) == service.core]
    require(len(cores) == 1, "one-installed-kernel")
    return float(cores[0])


def nat_peer(instance, request):
    """The host's view of peer B: seen, tunnel protocols, cost and its own
    NAT type (fixed names only)."""
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, request, "0", directory)
        args, env, path = desktop.args("proof_nat_peer")
        result = command(*args, env=env, input=json.dumps(PEER_IP), check=False)
        if result.returncode or not path.is_file():
            return None
        body = json.loads(path.read_bytes())
    tunnels = [t for t in body.get("tunnels", []) if t in ("tcp", "udp", "quic", "wg", "other")]
    nat = body.get("self_nat")
    return {"seen": body.get("seen") is True, "tunnels": tunnels, "direct": bool(tunnels),
            "self_nat": nat if isinstance(nat, str) and KNOWN_NAT.fullmatch(nat) else "other"}


class NatProof(Proof):
    def __init__(self, case):
        super().__init__(case, None, ("172.30.1.2", PEER_IP))
        self.understood_extra = list(NAT_ROWS)
        self.network_name = f"etd-nat-{uuid.uuid4()}"
        self.lab = None

    def base_spec(self, peer_port=None):
        configuration = super().base_spec(None)
        configuration.update(network_name=self.network_name, no_listener=False, listeners=list(LISTENERS),
                             hostname="etd-nat-host",
                             peers=[f"tcp://{q0.R1}:{PORT}"],
                             stun_servers=list(STUN), stun_servers_v6=[],
                             tcp_stun_servers=list(STUN))
        configuration["flags"] = {"disable_ipv6": True}
        return configuration

    def stage_spec(self, flags=(), **extra):
        configuration = {**self.base_spec(), **extra}
        configuration["flags"] = {"disable_ipv6": True, **{name: True for name in flags}}
        return configuration

    # -- one generation ---------------------------------------------------------
    def window(self, service, instance, view, snapshot, stage, *, direct, proto, extra=None):
        """Wait for the expected path to peer B, then count what the gateway
        saw since this generation's kernel started."""
        lab = self.lab
        self.stage = f"{self.case} {stage} epoch {view['epoch']}"
        born = kernel_born(service, snapshot) - 1
        self.admitted()
        self.diagnostic[:] = ["host-view"]
        if direct:
            seen = eventually("direct path to peer B",
                              lambda: nat_peer(instance, self.request),
                              lambda r: r is not None and proto in r["tunnels"],
                              timeout=DIRECT_WINDOW)
            cost = eventually("peer B sees a direct path", lambda: lab.b_sees_host(),
                              lambda c: c == "p2p", timeout=60)
        else:
            time.sleep(RELAY_HOLD)
            seen = nat_peer(instance, self.request)
            require(seen is not None and seen["seen"], "host-view")
            cost = lab.b_sees_host()
        values = {"host_tunnels": "+".join(seen["tunnels"]) or "relay",
                  "b_cost": cost or "none", "host_nat": seen["self_nat"]}
        require(seen["direct"] == direct, f"{self.case}-{stage}-host-direct")
        require((cost == "p2p") == direct, f"{self.case}-{stage}-peer-direct")
        values["udp_ports_to_b"] = len(set(lab.udp_out.since(born)))
        values["udp_burst_to_b"] = lab.udp_out.burst(born)
        values["syn_to_b"] = len(lab.syn_out.since(born))
        values["ssdp"] = len(lab.ssdp.since(born))
        values["natpmp_at_gwA"] = len(lab.pmp_gwa.since(born))
        values["natpmp_elsewhere"] = q0.guard_hits()
        values["router_adds"] = lab.router.since(born, "AddAnyPortMapping")
        require(values["natpmp_elsewhere"] == 0, "natpmp-left-the-lab")
        # The record-only UPnP lease effect of this generation.
        values["ledger_upnp"] = sum(
            r["kind"] == "upnp_mapping" for r in service.effects()
            if r["scope"] == scope(instance, view["epoch"]))
        if extra:
            values.update(extra())
        self.observe(view, stage, **values)
        # No key-bearing configuration (only the network secret).
        self.publication(service, view, PEER_IP, False)
        return values

    # -- cases -------------------------------------------------------------------
    def upnp_case(self):
        """Cone NAT; UDP punching only (TCP punching off on both sides). The
        kernel asks gwA's IGD for a mapping while it resolves a punch socket's
        public address, unless disable_upnp."""
        no_tcp = ["disable_tcp_hole_punching"]
        stages = {"A": self.stage_spec(no_tcp), "B": self.stage_spec(no_tcp + ["disable_upnp"]),
                  "C": self.stage_spec(no_tcp)}

        def verify(stage):
            def run(service, instance, view, snapshot):
                values = self.window(service, instance, view, snapshot, stage,
                                     direct=True, proto="udp")
                mapped = stage != "B"
                values["leases"] = self.lab.upnp.ours()
                require((values["ssdp"] > 0) == mapped, f"upnp-{stage}-ssdp")
                require((values["router_adds"] > 0) == mapped, f"upnp-{stage}-router-add")
                require(values["ledger_upnp"] == (1 if mapped else 0), f"upnp-{stage}-ledger")
                require(values["syn_to_b"] == 0, f"upnp-{stage}-tcp-punch-off")
                require(values["natpmp_at_gwA"] == 0, f"upnp-{stage}-natpmp")
                if mapped:
                    require(values["leases"] >= 1, f"upnp-{stage}-lease")
            return run

        def after_stop(service, instance):
            # Observed only: the router's lease list once the last default
            # generation stopped (upstream removes its mapping on drop).
            time.sleep(5)
            self.observations.append((0, "after-stop", {
                "router_deletes": self.lab.router.since(0, "DeletePortMapping"),
                "leases_left": self.lab.upnp.ours()}))

        with ExitStack() as stack:
            self.lab = Lab(stack, stages["A"]["network_name"], self.network_secret,
                           b_flags=["disable_tcp_hole_punching = true"])
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"],
                           after_stop=after_stop)

    def sym_case(self):
        """The host behind random-fully NAT (classified Symmetric), peer B
        behind cone NAT. By default the host sprays many NAT ports at B
        (SymToCone); disable_sym_hole_punching leaves it relayed."""
        no_tcp = ["disable_tcp_hole_punching"]
        stages = {"A": self.stage_spec(no_tcp),
                  "B": self.stage_spec(no_tcp + ["disable_sym_hole_punching"]),
                  "C": self.stage_spec(no_tcp)}

        def verify(stage):
            def run(service, instance, view, snapshot):
                spray = stage != "B"
                values = self.window(service, instance, view, snapshot, stage,
                                     direct=spray, proto="udp")
                # Classified from STUN in this same generation (astra msg#4673).
                require("symmetric" in values["host_nat"].lower(), f"sym-{stage}-classified")
                if spray:
                    require(values["udp_burst_to_b"] >= SPRAY_MIN, f"sym-{stage}-spray")
                else:
                    require(values["udp_burst_to_b"] <= SPRAY_OFF_MAX, "sym-B-no-spray")
            return run

        with ExitStack() as stack:
            self.lab = Lab(stack, stages["A"]["network_name"], self.network_secret, sym=True,
                           b_flags=["disable_tcp_hole_punching = true"])
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"])

    def tcp_case(self):
        """Cone NAT with UDP punching off on both sides: TCP punching is the
        only direct path, unless disable_tcp_hole_punching."""
        no_udp = ["disable_udp_hole_punching"]
        stages = {"A": self.stage_spec(no_udp),
                  "B": self.stage_spec(no_udp + ["disable_tcp_hole_punching"]),
                  "C": self.stage_spec(no_udp)}

        def verify(stage):
            def run(service, instance, view, snapshot):
                punch = stage != "B"
                values = self.window(service, instance, view, snapshot, stage,
                                     direct=punch, proto="tcp")
                require((values["syn_to_b"] > 0) == punch, f"tcp-{stage}-syn")
            return run

        with ExitStack() as stack:
            self.lab = Lab(stack, stages["A"]["network_name"], self.network_secret,
                           b_flags=["disable_udp_hole_punching = true"])
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"])

    def mapped_case(self):
        """Peer B on the WAN with no listener; gwA forwards tcp/5001 to the
        host's listener. Punching is off on the host, so the advertised
        mapped listener is the only direct path. Stage B advertises none."""
        off = ["disable_udp_hole_punching", "disable_tcp_hole_punching"]
        stages = {"A": self.stage_spec(off, mapped_listeners=[MAPPED]),
                  "B": self.stage_spec(off),
                  "C": self.stage_spec(off, mapped_listeners=[MAPPED])}
        refusals_done = []

        def verify(stage):
            def run(service, instance, view, snapshot):
                advertised = stage != "B"
                before = q0.dnat_hits()
                values = self.window(service, instance, view, snapshot, stage,
                                     direct=advertised, proto="tcp")
                remotes = self.lab.b_remotes()
                hits = q0.dnat_hits() - before
                self.observations[-1][2].update(
                    b_remote_mapped=MAPPED in remotes, dnat_hits=q0.dnat_hits())
                require((MAPPED in remotes) == advertised, f"mapped-{stage}-remote")
                require(values["syn_to_b"] == 0, f"mapped-{stage}-no-host-dial")
                if not advertised:
                    require(hits == 0, "mapped-B-dnat")
                if stage == "A" and not refusals_done:
                    refusals_done.append(self.refusals(service, instance, view))
            return run

        with ExitStack() as stack:
            self.lab = Lab(stack, stages["A"]["network_name"], self.network_secret,
                           mapped=True)
            self.lifecycle(stages["A"], verify("A"), [(stages[s], verify(s)) for s in "BC"])

    def refusals(self, service, instance, view):
        """Typed refusals with their fixed texts, on a key-bearing spec."""
        acl = {"chains": [{"name": "proof-inbound", "direction": "in", "enabled": True,
                           "default_action": "allow", "rules": []}],
               "declares": [], "members": []}
        cases = {
            "mapped_url": ({"mapped_listeners": ["::bad"]}, "mapped_listeners: invalid URL"),
            "mapped_credentials": (
                {"mapped_listeners": [f"tcp://user@{q0.GWA_WAN}:{q0.MAPPED_PORT}"]},
                "mapped_listeners: requires a supported listener protocol and an advertised "
                "host and port"),
            "mapped_no_listener": (
                {"mapped_listeners": [f"wss://{q0.GWA_WAN}:{q0.MAPPED_PORT}"]},
                "mapped_listeners: requires a supported listener protocol and an advertised "
                "host and port"),
            "tcp_whitelist_reversed": ({"tcp_whitelist": ["9-8"]}, "tcp_whitelist: reversed range"),
            "udp_whitelist_port": ({"udp_whitelist": ["70000"]}, "udp_whitelist: invalid port"),
            "whitelist_with_inbound_chain": (
                {"tcp_whitelist": ["80"], "acl": acl},
                "acl.chains[0] is an enabled inbound chain. A port whitelist already creates "
                "an inbound chain."),
        }
        labels = {}
        for name, (extra, fixed) in cases.items():
            self.diagnostic[:] = [f"refusal-{name}"]
            configuration = {**self.stage_spec(["disable_udp_hole_punching",
                                                "disable_tcp_hole_punching"]), **extra}
            revision = int(service.ctl("status")["revision"])
            body = probe("proof_cb_apply", instance, str(uuid.uuid4()),
                         {"spec": configuration, "desired": "running", "revision": revision,
                          "understood_extra": self.understood_extra + ["config.acl"],
                          "patterns": wire(self.markers())}, self.markers())
            self.defer(f"refusal-{name}", body)
            message = bytes.fromhex(body.get("message_hex", "")).decode(errors="replace")
            kept = message.count(fixed) == 1
            labels[name] = f"{code_label(body)}/fixed-text={'kept' if kept else 'missing'}"
            require(code_label(body) == "ERROR_CODE_INVALID_SPEC" and kept, f"refusal-{name}")
        require(service.view(instance).get("epoch") == view["epoch"], "refusal-moved-generation")
        self.observations.append((int(view["epoch"]), "refusals", labels))
        return labels

    def run(self):
        {"upnp": self.upnp_case, "sym": self.sym_case, "tcp": self.tcp_case,
         "mapped": self.mapped_case}[self.case]()


def run(case):
    require_runner()
    assert sys.platform == "linux"
    assert case in ("upnp", "sym", "tcp", "mapped")
    for tool in ("nft", "conntrack", "tcpdump", "miniupnpd", "turnserver"):
        require(command("sh", "-c", f"command -v {tool}", check=False).returncode == 0,
                f"tool-{tool}")
    require(os.path.isfile(os.environ.get("ETD_Q0_CLI", "")), "tool-easytier-cli")
    sentinel_self_test()
    batch_b_self_test()
    print("sentinel self-test passed: marker set, counted failure paths, device-key derivation",
          flush=True)
    captured = io.StringIO()
    proof = None
    try:
        with redirect_stdout(captured), redirect_stderr(captured):
            proof = NatProof(case)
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
        print(f"NAT {case} failed at {stage}: {diagnostic} / {error}", flush=True)
        report(proof, case)
        failure_context(error, captured, proof)
        raise SystemExit(1) from None
    except Exception as error:
        kinds = (AssertionError, TimeoutError, FileNotFoundError, PermissionError,
                 OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired)
        kind = next((cls.__name__ for cls in kinds if type(error) is cls), "other")
        stage, diagnostic = (proof.stage, proof.diagnostic[0]) if proof else ("initialization", "-")
        print(f"NAT {case} failed at {stage}: {diagnostic} / {kind}", flush=True)
        report(proof, case)
        failure_context(error, captured, proof)
        raise SystemExit(1) from None
    finally:
        captured.close()
    report(proof, case)
    for epoch, logs, events, files, size in proof.publications:
        print(f"publication verified epoch {int(epoch)}: StreamLogs lines={int(logs)} hits=0, "
              f"events={int(events)} hits=0, ctl status/reclaim-report hits=0, "
              f"host.log* files={int(files)} bytes={int(size)} hits=0", flush=True)
    for when, lines, size, found in proof.journal:
        print(f"journald {when}: lines={int(lines)} bytes={int(size)} hits={int(found)}",
              flush=True)
    print(f"kept replies rescanned with all {len(proof.patterns)} marker forms: "
          f"replies={int(rescanned)} hits=0", flush=True)
    print(f"NAT {case}: lifecycle, network-side effect, ledger, publication and cleanup passed "
          f"({len(proof.patterns)} marker forms)", flush=True)


def report(proof, case):
    """Observations so far: fixed labels and counts only."""
    if proof is None:
        return
    for epoch, stage, values in proof.observations:
        fields = " ".join(f"{key}={value}" for key, value in values.items())
        print(f"{case} epoch {int(epoch)} stage {stage}: {fields}", flush=True)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except SystemExit:
        raise
    except Exception:
        print("NAT proof initialization failed", flush=True)
        raise SystemExit(1) from None
