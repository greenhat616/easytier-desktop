"""Q0 (topic#120): does the macOS loopback topology carry traffic over the overlay?

Three native release kernels on one hosted runner, in one test network:
  P  product stand-in, TUN, 10.144.144.1, listens on loopback
  T  peer with TUN, 10.144.144.2, dials P
  N  peer without TUN (smoltcp), 10.144.144.3, dials P, forwards loopback
     TCP and UDP ports to P's virtual address

Each positive probe is repeated with the relaying kernel stopped (SIGSTOP):
a probe that still succeeds was delivered inside the machine, not over the
overlay. tcpdump counts packets on P's utun and on lo0. Output is fixed labels
and counts only; no kernel output is read or kept.
"""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

NET = "10.144.144"
P_IP, T_IP, N_IP = f"{NET}.1", f"{NET}.2", f"{NET}.3"
TCP_PORT, UDP_PORT = 7001, 7002
failures = []


def label(name, value):
    print(f"q0 {name}={value}", flush=True)


def require_runner():
    for name, expected in (("ETD_G2_CI", "1"), ("GITHUB_ACTIONS", "true"),
                           ("RUNNER_ENVIRONMENT", "github-hosted")):
        if os.environ.get(name) != expected:
            sys.exit(f"q0 refused: {name}")
    if sys.platform != "darwin" or os.geteuid() != 0:
        sys.exit("q0 refused: needs root on macOS")


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Kernel:
    def __init__(self, stack, name, ip, *, tun, listen=None, dial=None, forwards=()):
        root = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"], prefix=f"q0-{name}-"))
        stack.callback(shutil.rmtree, root, True)
        lines = [f'instance_name = "q0-{name}"', f'instance_id = "{uuid.uuid4()}"',
                 f'ipv4 = "{ip}/24"',
                 f'listeners = ["tcp://127.0.0.1:{listen}"]' if listen else "listeners = []",
                 "stun_servers = []", "stun_servers_v6 = []", "tcp_stun_servers = []",
                 "[network_identity]", f'network_name = "q0-{NETWORK}"',
                 f'network_secret = "{SECRET}"']
        if dial:
            lines += ["[[peer]]", f'uri = "tcp://127.0.0.1:{dial}"']
        lines += ["[flags]", f"no_tun = {'false' if tun else 'true'}",
                  f"use_smoltcp = {'false' if tun else 'true'}", "enable_ipv6 = false",
                  "disable_udp_hole_punching = true", "disable_upnp = true"]
        for proto, bind, dst in forwards:
            lines += ["[[port_forward]]", f'bind_addr = "127.0.0.1:{bind}"',
                      f'dst_addr = "{dst}"', f'proto = "{proto}"']
        config = root / "config.toml"
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        core = Path(os.environ["ETD_G2_CORE"])
        self.process = subprocess.Popen(
            [core, "-c", config, "--disable-env-parsing", "--console-log-level", "off",
             "--file-log-level", "off"], cwd=root, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(self.stop)

    def stop(self):
        if self.process.poll() is None:
            os.kill(self.process.pid, signal.SIGCONT)
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)

    def paused(self):
        kernel = self

        class Pause:
            def __enter__(self):
                os.kill(kernel.process.pid, signal.SIGSTOP)
                time.sleep(1)

            def __exit__(self, *_):
                os.kill(kernel.process.pid, signal.SIGCONT)
                time.sleep(3)
        return Pause()


def utun_for(ip, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        text = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
        current = None
        for line in text.splitlines():
            head = re.match(r"^(\S+):", line)
            if head:
                current = head.group(1)
            elif current and current.startswith("utun") and re.search(rf"\binet {re.escape(ip)}\b", line):
                return current
        time.sleep(1)
    return None


class Capture:
    """Count packets matching a filter on one interface (no payloads kept)."""

    def __init__(self, interface, expression, direction="inout"):
        self.process = subprocess.Popen(
            ["/usr/sbin/tcpdump", "-n", "-l", "-q", "-Q", direction, "-i", interface, expression],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.count = 0
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        time.sleep(1)

    def _read(self):
        for _ in self.process.stdout:
            self.count += 1

    def close(self):
        time.sleep(1)
        self.process.terminate()
        self.process.wait(timeout=10)
        self.thread.join(timeout=5)
        return self.count


def bound_ping(interface, dst, count=3):
    result = subprocess.run(["/sbin/ping", "-n", "-q", "-c", str(count), "-W", "1000",
                             "-t", str(count + 3), "-b", interface, dst],
                            capture_output=True, text=True)
    match = re.search(r"(\d+) packets received", result.stdout)
    return int(match.group(1)) if match else 0


def tcp_probe(port, seen):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(b"q0-tcp")
            return sock.recv(16) == b"q0-tcp"
    except OSError:
        return False


def udp_probe(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        for _ in range(3):
            try:
                sock.sendto(b"q0-udp", ("127.0.0.1", port))
                data, _ = sock.recvfrom(16)
                if data == b"q0-udp":
                    return True
            except OSError:
                pass
    return False


def serve(stack, seen):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((P_IP, TCP_PORT))
    tcp.listen()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((P_IP, UDP_PORT))
    stack.callback(tcp.close)
    stack.callback(udp.close)

    def tcp_loop():
        while True:
            try:
                conn, addr = tcp.accept()
            except OSError:
                return
            seen.append(("tcp", addr[0]))
            with conn:
                conn.settimeout(5)
                try:
                    conn.sendall(conn.recv(16))
                except OSError:
                    pass

    def udp_loop():
        while True:
            try:
                data, addr = udp.recvfrom(16)
            except OSError:
                return
            seen.append(("udp", addr[0]))
            udp.sendto(data, addr)

    threading.Thread(target=tcp_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()


def expect(name, positive, negative):
    label(f"{name}.overlay", positive)
    label(f"{name}.relay_stopped", negative)
    if not positive or negative:
        failures.append(name)


NETWORK = uuid.uuid4().hex[:12]
SECRET = uuid.uuid4().hex


def main():
    require_runner()
    listen = free_port()
    forward_tcp, forward_udp = free_port(), free_port(socket.SOCK_DGRAM)
    with ExitStack() as stack:
        product = Kernel(stack, "p", P_IP, tun=True, listen=listen)
        p_if = utun_for(P_IP)
        tun_peer = Kernel(stack, "t", T_IP, tun=True, dial=listen)
        t_if = utun_for(T_IP)
        smol = Kernel(stack, "n", N_IP, tun=False, dial=listen,
                      forwards=[("tcp", forward_tcp, f"{P_IP}:{TCP_PORT}"),
                                ("udp", forward_udp, f"{P_IP}:{UDP_PORT}")])
        label("product_utun", "found" if p_if else "missing")
        label("peer_utun", "found" if t_if else "missing")
        if not (p_if and t_if):
            sys.exit("q0 failed: no utun")
        seen = []
        serve(stack, seen)
        # Settle: peers connected and routes published.
        deadline = time.time() + 90
        while time.time() < deadline and not tcp_probe(forward_tcp, seen):
            time.sleep(2)

        # 1. TUN peer to product, socket bound to the peer's utun. The reply
        # to a local source is delivered locally, so the measure is the echo
        # requests the product kernel writes into its utun (direction in).
        echo = f"icmp[icmptype] == icmp-echo and src host {T_IP}"

        def requests(pause=None, count=10):
            on_p, on_lo = Capture(p_if, echo, "in"), Capture("lo0", echo)
            if pause:
                with pause.paused():
                    replies = bound_ping(t_if, P_IP, count)
            else:
                replies = bound_ping(t_if, P_IP, count)
            return on_p.close(), on_lo.close(), replies

        arrived, lo_count, replies = requests()
        label("bound_ping.sent", 10)
        label("bound_ping.product_utun_in", arrived)
        label("bound_ping.lo0", lo_count)
        label("bound_ping.replies", replies)
        stopped_p = requests(product)[0]
        stopped_t = requests(tun_peer)[0]
        label("bound_ping.product_stopped.product_utun_in", stopped_p)
        label("bound_ping.peer_stopped.product_utun_in", stopped_t)
        expect("bound_ping", arrived >= 8, stopped_p > 0 or stopped_t > 0)

        # 2. Does the smoltcp peer answer echo? (portal data-plane target)
        on_p = Capture(p_if, f"icmp and host {N_IP}")
        replies = bound_ping(p_if, N_IP)
        p_count = on_p.close()
        with smol.paused():
            stopped = bound_ping(p_if, N_IP)
        label("smol_echo.product_utun_packets", p_count)
        expect("smol_echo", replies > 0, stopped > 0)

        # 3. port_forward TCP and UDP from the smoltcp peer into P's address.
        seen.clear()
        on_p = Capture(p_if, f"tcp and src host {N_IP}")
        ok = tcp_probe(forward_tcp, seen)
        p_count = on_p.close()
        with product.paused():
            stopped = tcp_probe(forward_tcp, seen)
        label("forward_tcp.product_utun_packets", p_count)
        label("forward_tcp.source_is_peer", any(s == ("tcp", N_IP) for s in seen))
        expect("forward_tcp", ok and p_count > 0, stopped)

        seen.clear()
        on_p = Capture(p_if, f"udp and src host {N_IP}")
        ok = udp_probe(forward_udp)
        p_count = on_p.close()
        with product.paused():
            stopped = udp_probe(forward_udp)
        label("forward_udp.product_utun_packets", p_count)
        label("forward_udp.source_is_peer", any(s == ("udp", N_IP) for s in seen))
        expect("forward_udp", ok and p_count > 0, stopped)

        # 4. Unbound ping to the product's own address is local: control.
        on_p = Capture(p_if, "icmp", "in")
        replies = bound_ping("lo0", P_IP, 10)
        label("local_control.replies", replies)
        label("local_control.product_utun_in", on_p.close())
        for kernel in (product, tun_peer, smol):
            label("kernel_alive", kernel.process.poll() is None)
    label("failed", ",".join(failures) or "none")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
