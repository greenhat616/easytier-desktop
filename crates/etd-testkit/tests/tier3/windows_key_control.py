"""Key-free admission and log controls on a disposable x64 Windows System service."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import ipaddress
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
import uuid

from product import spec
from service import Desktop, Service, UninstallInventoryMismatch, command, eventually, require_runner
from consistency import record_windows_adapter, scope
from inventory import WINDOWS_PEER_CONTAINER_ACTIVE
from windows_key_events import EventFailure, EventWindow, NO_WINDOW

IMAGE = "mcr.microsoft.com/windows/servercore@sha256:e3945d74c66f90f05c156bf32ad22f6642f27166a090cbd45a2035aab054c83e"
PEER_IP = "192.0.2.42"
PEER_PORT = 21477
RELEASE = "f0ebba93149fad5f520b9f35486f97459e5cbc949a70b9617b051e7e5260daa9"


class FixtureFailure(RuntimeError):
    """Fixed infrastructure stage/code, with no command or kernel output."""


def docker(*args, timeout=60):
    try:
        result = subprocess.run(["docker.exe", *args], stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise FixtureFailure(f"docker {args[0]} timeout") from None
    if result.returncode:
        detail = result.stderr.decode("utf-8", "replace").lower()
        code = next((label for phrase, label in (
            ("cannot find the file", "missing-path-or-daemon"),
            ("cannot connect", "daemon-unavailable"), ("pipe/docker", "daemon-pipe"),
            ("no matching manifest", "image-platform"), ("manifest unknown", "image-not-found"),
            ("no such network", "network-missing"), ("network nat not found", "network-missing"),
            ("no space", "disk-full"), ("not enough space", "disk-full"),
            ("operating system", "image-os"), ("hcs::", "host-compute-service"),
            ("access is denied", "access-denied"), ("not found", "not-found"),
            ("timeout", "timeout"), ("tls", "tls"), ("lookup", "dns"),
        ) if phrase in detail), "unclassified")
        raise FixtureFailure(f"docker {args[0]} rc={int(result.returncode)} cause={code}")
    return result.stdout.decode("utf-8").strip()


@contextmanager
def peer_container():
    # HNS assigns the fixture its own private IP. Do not publish a port. Only
    # the verified bundle and this fixture's temporary configuration are mounted.
    bundle = Path(os.environ["ETD_G2_CORE"]).resolve(strict=True).parent
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        name = f"etd-key-proof-{uuid.uuid4().hex}"
        if docker("info", "--format", "{{.OSType}}").lower() != "windows":
            raise FixtureFailure("Docker is not using a Windows engine")
        docker("pull", IMAGE, timeout=900)
        try:
            docker("run", "--detach", "--name", name, "--isolation", "process", "--network", "nat",
                   "-v", f"{bundle}:C:\\core:ro", "-v", f"{directory}:C:\\proof:ro", IMAGE,
                   "ping.exe", "-t", "127.0.0.1", timeout=240)
            net = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name))
            if list(net) != ["nat"]:
                raise FixtureFailure("unexpected container networks")
            address, gateway = [ipaddress.IPv4Address(net["nat"][key]) for key in ("IPAddress", "Gateway")]
            local = ipaddress.IPv4Network((address, net["nat"]["IPPrefixLen"]), strict=False)
            private = [ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
            if not any(local.subnet_of(block) for block in private):
                raise FixtureFailure(f"fixture NAT subnet is outside RFC1918 (prefix length {local.prefixlen})")
            if gateway not in local or address == gateway:
                raise FixtureFailure("fixture NAT gateway is outside the subnet or equals the peer")
            token = WINDOWS_PEER_CONTAINER_ACTIVE.set(True)
            try:
                yield name, Path(directory), str(address), str(gateway)
            finally:
                WINDOWS_PEER_CONTAINER_ACTIVE.reset(token)
        finally:
            if docker("ps", "--all", "--quiet", "--filter", f"name=^/{name}$"):
                docker("rm", "--force", name, timeout=90)


def start_plain_peer(container, directory, address, network):
    config = (f'instance_id = "{uuid.uuid4()}"\ninstance_name = "windows-key-control"\n'
              f'ipv4 = "{PEER_IP}/28"\nlisteners = ["tcp://{address}:{PEER_PORT}"]\n'
              'stun_servers = []\nstun_servers_v6 = []\ntcp_stun_servers = []\n'
              f'[network_identity]\nnetwork_name = "{network}"\n'
              '[flags]\nno_tun = true\nuse_smoltcp = true\nenable_ipv6 = false\n'
              'disable_udp_hole_punching = true\ndisable_upnp = true\n')
    (directory / "config.toml").write_text(config, encoding="utf-8")
    docker("exec", "--detach", container, r"C:\core\easytier-core.exe", "-c", r"C:\proof\config.toml",
           "--disable-env-parsing", "--file-log-level", "off", "--console-log-level", "off",
           "--rpc-portal", "127.0.0.1:15888", "--rpc-portal-whitelist", "127.0.0.1/32")


def query_peer(instance, request):
    with tempfile.TemporaryDirectory() as directory:
        args, env, path = Desktop(instance, request, "0", directory).args("proof_baseline_nodes")
        result = command(*args, env=env, input=json.dumps(PEER_IP), check=False)
        return (result.returncode == 0 and path.is_file()
                and json.loads(path.read_bytes())["peer_seen"] is True)


def marker_diagnostic(message, container):
    # The product formats the candidate as PID plus a Rust debug-quoted name.
    # Never publish arbitrary process names, image paths, or command lines.
    found = re.search(r'marker candidate PID ([0-9]{1,10}) \("([^"\r\n]*)"\)', message, re.I)
    fields = re.search(r"candidate marker fields are unobservable: "
                       r"((?:owner|image|argv)(?:, (?:owner|image|argv))*)\b", message, re.I)
    missing = fields[1].lower().replace(", ", ",") if fields else "unreported"
    if not found:
        return f"candidate=unavailable missing-marker-fields={missing}"
    pid, name = int(found[1]), found[2].lower()
    known = {"easytier-core.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe",
             "svchost.exe", "lsass.exe", "cexecsvc.exe", "conhost.exe", "ping.exe",
             "registry", "system", "vmmem", "sihost.exe", "fontdrvhost.exe", "winlogon.exe"}
    label = name if name in known else "other-image"
    # Inspect the exact PID inside the existing private container. Report only
    # whether it exists there and whether its image is the mounted proof kernel.
    script = (f"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; "
              r"if (!$p) {'absent'} elseif ($p.Path -eq 'C:\core\easytier-core.exe') "
              "{'peer-image'} else {'present'}")
    try:
        observed = docker("exec", container, "powershell.exe", "-NoProfile", "-NonInteractive",
                          "-Command", script, timeout=15)
    except Exception:
        observed = "unavailable"
    if observed not in ("present", "absent", "peer-image"):
        observed = "unavailable"
    return f"candidate={label} missing-marker-fields={missing} container-pid-observation={observed}"


def safe_failure(error):
    testkit = Path(__file__).resolve().parents[2]
    sites = [f"{Path(frame.filename).name}:{frame.lineno}"
             for frame in traceback.extract_tb(error.__traceback__)
             if Path(frame.filename).is_relative_to(testkit)]
    site = " -> ".join(sites) or "unknown-site"
    detail = str(error) if isinstance(error, (EventFailure, FixtureFailure, UninstallInventoryMismatch)) else type(error).__name__
    return f"{detail} [{site}]"


@contextmanager
def preserve_test_failure(manager, evidence):
    primary = None
    try:
        with manager as resource:
            try:
                yield resource
            except Exception as error:
                primary = error
                print(f"Control body failed: {safe_failure(error)}", file=evidence, flush=True)
                raise
    except Exception as final:
        if primary is not None and final is not primary:
            print(f"Additional control teardown failure: {safe_failure(final)}", file=evidence, flush=True)
            raise primary from None
        raise


def control():
    require_runner()
    if (sys.platform != "win32" or os.environ.get("RUNNER_ARCH") != "X64"
            or os.environ.get("GITHUB_REF_NAME") != "wbs/CA-windows-key-proof"
            or os.environ.get("ETD_G2_SHA") != RELEASE):
        raise RuntimeError("unexpected proof target")
    evidence = sys.stdout
    stage = "private peer network"
    try:
        service = Service()
        with preserve_test_failure(peer_container(), evidence) as (container, directory, address, _):
            instance, request = str(uuid.uuid4()), str(uuid.uuid4())
            network = f"key-free-{uuid.uuid4()}"
            start_plain_peer(container, directory, address, network)
            configuration = spec()
            configuration.update(network_name=network, peers=[f"tcp://{address}:{PEER_PORT}"],
                                 stun_servers=[], stun_servers_v6=[], tcp_stun_servers=[])
            events = EventWindow()
            stage = "install"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), preserve_test_failure(service.installed(), evidence):
                stage = "installed event channels and scanner sentinel"
                events.qualify_scanner()
                with redirect_stdout(evidence):
                    events.verify("key-free-installed")
                stage = "plain generation"
                baseline = service.inventory()
                service.apply(configuration, instance, request, str(service.ctl("status")["revision"]))
                try:
                    ready = service.ready(instance)
                except AssertionError:
                    # Only publish known states and counters from the public status.
                    # The free-form message and kernel log stay on the runner.
                    try:
                        view = service.view(instance)
                    except Exception:
                        view = {}
                    state = view.get("state")
                    if state not in ("starting", "stopped", "stopping", "reclaiming", "backoff",
                                     "gave_up", "cut_unconfirmed", "quarantined", "waiting",
                                     "ready_basic", "ready_full"):
                        state = "unknown"
                    message = str(view.get("message", "")).lower()
                    causes = [word for word in ("marker candidate", "enumeration", "readiness",
                                                "interface", "driver", "spawn", "fence", "firewall",
                                                "denied", "ledger", "timeout", "exit", "reclaim")
                              if word in message]
                    counters = {key: value for key in ("epoch", "restart_attempt", "open_residues")
                                if type(value := view.get(key)) is int}
                    print(f"Plain generation readiness: state={state} counts={counters} "
                          f"message-categories={causes} {marker_diagnostic(message, container)}",
                          file=evidence, flush=True)
                    raise
                stage = "plain remote peer in Nodes"
                eventually(stage, lambda: query_peer(instance, request), bool, timeout=100)
                # Identify the installed generation's native adapter and ledger-owned
                # driver services before stopping it, for comparison with the final diff.
                observed = service.inventory()
                iface = ready.get("interface_name")
                adapter = observed.rows.get(("interface", iface), {})
                records = service.effects()
                [tun] = [r for r in records if r["kind"] == "win.tun" and r["state"] != "reclaimed"
                         and r["scope"] == scope(instance, ready["epoch"])]
                record_windows_adapter(baseline, observed, tun["key"], iface, service.adapter_indices)
                drivers = sorted({r["key"].get("name", "").lower() for r in records
                                  if r["kind"] == "driver" and r["scope"] == "product"
                                  and r["state"] != "reclaimed"} & {"wintun", "windivert"})
                print(f"Plain remote peer in Nodes: epoch={int(ready['epoch'])} "
                      f"adapter={json.dumps(iface)} guid={json.dumps(adapter.get('guid'))} "
                      f"index={adapter.get('index')} product-drivers={json.dumps(drivers)}",
                      file=evidence, flush=True)
                stage = "event controls"
                events.mark()
                with redirect_stdout(evidence):
                    events.verify("key-free-running")
                stage = "plain stop"
                service.ctl("stop", instance)
                eventually(stage, lambda: service.view(instance), lambda v: v.get("state") == "stopped", timeout=240)
                with redirect_stdout(evidence):
                    events.verify("key-free-stopped", before_uninstall=True)
                stopped = service.inventory()
                service.retained_drivers = {
                    name: stopped.rows["service", name] for name in drivers
                    if ("service", name) not in baseline.rows and ("service", name) in stopped.rows
                }
                stage = "uninstall"
            stage = "post-uninstall event window"
            events.verify("key-free-post-uninstall", after_uninstall=True)
            print("Windows x64 System service: plain remote peer in Nodes, stop, uninstall and log controls passed",
                  flush=True)
    except Exception as error:
        raise SystemExit(f"Windows key-free control failed at {stage}: {safe_failure(error)}") from None


if __name__ == "__main__":
    control()
