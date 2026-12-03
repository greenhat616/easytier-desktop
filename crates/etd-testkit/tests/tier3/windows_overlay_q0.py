"""Measure a release-kernel overlay on one disposable Windows host and its NAT peer.

The host process is a stand-in for the relaying product kernel during Q0 only.
Each protocol uses new probes after suspending and resuming that same process.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import psutil

ROOT = Path(__file__).resolve().parents[4]
TIER3 = Path("crates/etd-testkit/tests/tier3")
sys.path.insert(0, str(ROOT / "key-fixtures" / TIER3))
from windows_key_control import FixtureFailure, NO_WINDOW, RELEASE, docker, peer_container
from service import require_runner
sys.path.insert(0, str(ROOT / "batch-b-fixtures" / TIER3))
from batch_b_traffic import tcp, udp

PRODUCT, SMOL, TUN = "192.0.2.41", "192.0.2.42", "192.0.2.43"
PEER_PORT, ECHO_PORT = 21477, 21478
PS = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"


def run(*args, timeout=30):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                          creationflags=NO_WINDOW)


def shell(script):
    result = run(PS, "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference='Stop'; " + script)
    if result.returncode:
        raise FixtureFailure("host PowerShell fixture operation failed")
    return result.stdout.decode().strip()


def config(network, address, *, tun, listens=(), peers=(), forwards=(), admin_network=False):
    fields = [f'instance_id = "{uuid.uuid4()}"', f'ipv4 = "{address}/28"',
              f'listeners = {json.dumps(listens)}', 'stun_servers = []', 'stun_servers_v6 = []',
              'tcp_stun_servers = []', '[network_identity]', f'network_name = "{network}"']
    if admin_network:
        fields.append('network_secret = "${Q0_NETWORK_SECRET}"')
    fields.extend(['[flags]', f'no_tun = {json.dumps(not tun)}', f'use_smoltcp = {json.dumps(not tun)}',
                   'enable_ipv6 = false', 'disable_udp_hole_punching = true', 'disable_upnp = true'])
    for target in peers:
        fields.extend(['[[peer]]', f'uri = "{target}"'])
    for kind, ip in forwards:
        fields.extend(['[[port_forward]]', f'proto = "{kind}"', f'bind_addr = "{ip}:{ECHO_PORT}"',
                       f'dst_addr = "{PRODUCT}:{ECHO_PORT}"'])
    return "\n".join(fields) + "\n"


def kernel_args(binary, path):
    return [str(binary), "-c", str(path), "--disable-env-parsing", "--console-log-level", "off",
            "--file-log-level", "off", "--rpc-portal", "127.0.0.1:15888",
            "--rpc-portal-whitelist", "127.0.0.1/32"]


@contextmanager
def host_kernel(core, path):
    proc = subprocess.Popen(kernel_args(core, path), cwd=path.parent, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)


def attempts(probe, timeout):
    end = time.monotonic() + timeout
    while True:
        count = probe()
        if count or time.monotonic() >= end:
            return count
        time.sleep(1)


def measure(proc, probes):
    def sample(timeout):
        if proc.poll() is not None:
            raise FixtureFailure("host kernel exited")
        return {name: attempts(probe, timeout) for name, probe in probes.items()}

    before = sample(12)
    relay = psutil.Process(proc.pid)
    relay.suspend()
    try:
        stopped = sample(0)
    finally:
        relay.resume()
    after = sample(12)
    qualified = {}
    for name in probes:
        qualified[name] = bool(before[name] and not stopped[name] and after[name])
        print(f"Q0 {name} running={before[name]} paused={stopped[name]} resumed={after[name]} "
              f"qualified={int(qualified[name])}", flush=True)
    return qualified


def echo_server(stack, kind):
    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
    sock.bind((PRODUCT, ECHO_PORT))
    if kind == socket.SOCK_STREAM:
        sock.listen()

    def serve():
        try:
            while True:
                if kind == socket.SOCK_STREAM:
                    conn, addr = sock.accept()
                    with conn:
                        if addr[0] == SMOL:
                            conn.settimeout(5)
                            try:
                                conn.sendall(conn.recv(128))
                            except OSError:
                                pass
                else:
                    packet, addr = sock.recvfrom(128)
                    if addr[0] == SMOL:
                        sock.sendto(packet, addr)
        except OSError:
            pass  # The stack closes the listener on exit.

    threading.Thread(target=serve, daemon=True).start()


def route_check(source, destination):
    # Find-NetRoute returns both an address and a route. Require the chosen
    # source to be the fixture VIP before sending anything to a test address.
    return (f"$r=@(Find-NetRoute -RemoteIPAddress '{destination}' -ErrorAction SilentlyContinue); "
            f"if (@($r | Where-Object IPAddress -eq '{source}').Count -eq 1) {{'yes'}} else {{'no'}}")


def forward_and_echo(core):
    network = "q0-" + uuid.uuid4().hex
    with ExitStack() as stack:
        name, directory, address, _ = stack.enter_context(peer_container())
        host_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])))
        peer_cfg = config(network, SMOL, tun=False, listens=[f"tcp://{address}:{PEER_PORT}"],
                          forwards=[(kind, address) for kind in ("tcp", "udp")])
        (directory / "peer.toml").write_text(peer_cfg, encoding="utf-8")
        docker("exec", "--detach", name, *kernel_args(r"C:\core\easytier-core.exe", r"C:\proof\peer.toml"))
        path = host_dir / "host.toml"
        path.write_text(config(network, PRODUCT, tun=True, peers=[f"tcp://{address}:{PEER_PORT}"]),
                        encoding="utf-8")
        proc = stack.enter_context(host_kernel(core, path))
        if not attempts(lambda: shell(route_check(PRODUCT, SMOL)) == "yes", 55):
            raise FixtureFailure("missing host TUN route to test peer")
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            echo_server(stack, kind)
        for proto in ("TCP", "UDP"):
            rule = "ETD-Q0-" + uuid.uuid4().hex
            shell(f"New-NetFirewallRule -Name '{rule}' -DisplayName '{rule}' -Direction Inbound "
                  f"-LocalAddress {PRODUCT} -RemoteAddress {SMOL} -LocalPort {ECHO_PORT} "
                  f"-Action Allow -Protocol {proto} | Out-Null")
            stack.callback(shell, f"Remove-NetFirewallRule -Name '{rule}'")
        ping = Path(os.environ["SystemRoot"]) / "System32/ping.exe"

        def peer_echo():
            r = run(ping, "-4", "-n", "1", "-w", "1500", SMOL)
            return int(r.returncode == 0 and f"reply from {SMOL}: bytes=".encode() in r.stdout.lower())

        return measure(proc, {"tcp_into_product": lambda: tcp(address, ECHO_PORT, 2),
                              "udp_into_product": lambda: udp(address, ECHO_PORT, 2, 2),
                              "echo_to_peer": peer_echo})


def icmp_into_product(core):
    network = "q0-" + uuid.uuid4().hex
    with ExitStack() as stack:
        name, directory, address, _ = stack.enter_context(peer_container())
        peer_cfg = config(network, TUN, tun=True, listens=[f"tcp://{address}:{PEER_PORT}"])
        (directory / "tun.toml").write_text(peer_cfg, encoding="utf-8")
        docker("exec", "--detach", name, *kernel_args(r"C:\core\easytier-core.exe", r"C:\proof\tun.toml"))
        host_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])))
        path = host_dir / "host.toml"
        path.write_text(config(network, PRODUCT, tun=True, peers=[f"tcp://{address}:{PEER_PORT}"]),
                        encoding="utf-8")
        proc = stack.enter_context(host_kernel(core, path))

        def has_route():
            result = docker("exec", name, "powershell.exe", "-NoProfile", "-NonInteractive",
                            "-Command", route_check(TUN, PRODUCT))
            return result == "yes"

        if not attempts(has_route, 45):
            print("Q0 icmp_into_product qualified=0 reason=container-tun-route-unavailable", flush=True)
            return {"icmp_into_product": False}
        if not attempts(lambda: shell(route_check(PRODUCT, TUN)) == "yes", 30):
            raise FixtureFailure("missing host TUN return route")
        rule = "ETD-Q0-" + uuid.uuid4().hex
        shell(f"New-NetFirewallRule -Name '{rule}' -DisplayName '{rule}' -Direction Inbound "
              f"-LocalAddress {PRODUCT} -RemoteAddress {TUN} -Action Allow -Protocol ICMPv4 -IcmpType 8 | Out-Null")
        stack.callback(shell, f"Remove-NetFirewallRule -Name '{rule}'")

        def probe():
            # The shell always exits successfully; a failed ping is a measurement.
            script = (f"$lines = ping.exe -4 -n 1 -w 1500 {PRODUCT}; "
                      f"if ($LASTEXITCODE -eq 0 -and ($lines -like '*Reply from {PRODUCT}: bytes=*')) "
                      "{'1'} else {'0'}")
            return int(docker("exec", name, "powershell.exe", "-NoProfile", "-NonInteractive",
                              "-Command", script))
        return measure(proc, {"icmp_into_product": probe})


def main():
    require_runner()
    if sys.platform != "win32" or os.environ.get("RUNNER_ARCH") != "X64" or             os.environ.get("GITHUB_REF_NAME") != "wbs/CB-windows-network-proof":
        raise FixtureFailure("wrong target")
    core = Path(os.environ["ETD_G2_CORE"]).resolve(strict=True)
    if hashlib.sha256(core.read_bytes()).hexdigest() != RELEASE:
        raise FixtureFailure("unexpected kernel digest")
    print(f"Q0 core_sha256={RELEASE}", flush=True)
    results = {}
    for test in (forward_and_echo, icmp_into_product):
        try:
            results.update(test(core))
        except (OSError, subprocess.SubprocessError, FixtureFailure) as error:
            detail = str(error) if isinstance(error, FixtureFailure) else type(error).__name__
            print(f"Q0 {test.__name__} infrastructure={detail}", flush=True)
            results[test.__name__] = False
    return int(not all(results.values()))


if __name__ == "__main__":
    sys.exit(main())
