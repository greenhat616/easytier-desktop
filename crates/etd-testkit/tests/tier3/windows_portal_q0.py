"""Native WireGuard client to the pinned EasyTier portal and independent NAT peer."""
from contextlib import ExitStack, contextmanager
import base64
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid

import win32crypt
from windows_overlay_q0 import (FixtureFailure, NO_WINDOW, PEER_PORT, PRODUCT, RELEASE, SMOL,
                                attempts, config, docker, kernel_args, measure, peer_container,
                                require_runner, route_check, run, shell)
from batch_b_netns import derive_device_key

DEVICE = "192.0.2.46"
CLIENT = Path(os.environ["ProgramFiles"]) / "WireGuard"


def private_input(args, data):
    result = subprocess.run(args, input=data, capture_output=True, creationflags=NO_WINDOW,
                            timeout=15)
    if result.returncode:
        raise FixtureFailure("WireGuard key operation failed")
    return result.stdout.strip()


@contextmanager
def portal_process(core, directory, settings):
    # The pinned release accepts '-c -' as a static configuration over stdin.
    proc = subprocess.Popen(kernel_args(core, "-"), cwd=directory, stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
    try:
        with proc.stdin:
            proc.stdin.write(settings.encode("ascii"))
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)


def verify():
    require_runner()
    core = Path(os.environ["ETD_G2_CORE"]).resolve(strict=True)
    if (sys.platform != "win32" or os.environ.get("RUNNER_ARCH") != "X64"
            or os.environ.get("GITHUB_REF_NAME") != "wbs/CB-windows-network-proof"
            or hashlib.sha256(core.read_bytes()).hexdigest() != RELEASE):
        raise FixtureFailure("wrong target or kernel")
    wg = CLIENT / "wg.exe"
    manager = CLIENT / "wireguard.exe"
    network = "q0-wg-" + uuid.uuid4().hex
    tunnel = "etdq" + uuid.uuid4().hex[:8]
    with ExitStack() as stack:
        container, peer_dir, address, gateway = stack.enter_context(peer_container())
        path = peer_dir / "peer.toml"
        path.write_text(config(network, SMOL, tun=False, listens=[f"tcp://{address}:{PEER_PORT}"]),
                        encoding="utf-8")
        docker("exec", "--detach", container, *kernel_args(r"C:\core\easytier-core.exe", r"C:\proof\peer.toml"))
        host_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((gateway, 0))
            port = sock.getsockname()[1]
        endpoint = f"{gateway}:{port}"
        master = os.urandom(32)
        server_public = private_input([wg, "pubkey"], base64.b64encode(master) + b"\n").decode("ascii")
        if len(base64.b64decode(server_public, validate=True)) != 32:
            raise FixtureFailure("invalid server public key")
        device_key = base64.b64encode(derive_device_key(master, tunnel)).decode("ascii")
        settings = (config(network, PRODUCT, tun=True, peers=[f"tcp://{address}:{PEER_PORT}"])
                    + f'[vpn_portal_config]\nenabled = true\nwireguard_listen = "{endpoint}"\n'
                    + f'wireguard_private_key = "{base64.b64encode(master).decode("ascii")}"\n'
                    + f'[[vpn_portal_config.clients]]\nname = "{tunnel}"\nvirtual_ip = "{DEVICE}/28"\n')
        proc = stack.enter_context(portal_process(core, host_dir, settings))
        ping = Path(os.environ["SystemRoot"]) / "System32/ping.exe"

        def peer_echo():
            result = run(ping, "-4", "-n", "1", "-w", "1500", SMOL)
            return int(result.returncode == 0 and f"reply from {SMOL}: bytes=".encode() in result.stdout.lower())

        if not attempts(lambda: shell(route_check(PRODUCT, SMOL)) == "yes", 45):
            raise FixtureFailure("missing direct overlay route")
        if not attempts(peer_echo, 40):
            raise FixtureFailure("smoltcp echo unavailable before native tunnel")
        print("Q0 portal_direct_echo=1", flush=True)

        encrypted = host_dir / (tunnel + ".conf.dpapi")
        profile = (f"[Interface]\nPrivateKey = {device_key}\nAddress = {DEVICE}/32\n"
                   f"[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}\n"
                   f"AllowedIPs = {SMOL}/32\nPersistentKeepalive = 5\n")
        # The SCM service decrypts the machine-scoped DPAPI blob. Bind its
        # description to the tunnel name as required by WireGuard for Windows.
        encrypted.write_bytes(win32crypt.CryptProtectData(profile.encode("ascii"), tunnel,
                                                          None, None, None, 0x5))
        started = int(time.time())
        installed = run(manager, "/installtunnelservice", encrypted)
        if installed.returncode:
            raise FixtureFailure(f"native tunnel install rc={installed.returncode}")

        def uninstall():
            if run(manager, "/uninstalltunnelservice", tunnel).returncode:
                raise FixtureFailure("native tunnel removal failed")
        stack.callback(uninstall)

        def handshake():
            result = run(wg, "show", tunnel, "latest-handshakes")
            fields = result.stdout.decode("ascii").strip().split()
            return int(result.returncode == 0 and len(fields) == 2 and fields[0] == server_public
                       and fields[1].isdigit() and started <= int(fields[1]) <= time.time() + 1)

        if not attempts(lambda: shell(route_check(DEVICE, SMOL)) == "yes", 35):
            raise FixtureFailure("peer route did not select WireGuard device")
        if not attempts(handshake, 60):
            raise FixtureFailure("no fresh handshake with expected portal")
        print("Q0 portal_native_route=1 fresh_handshake=1", flush=True)

        def client_echo():
            if shell(route_check(DEVICE, SMOL)) != "yes":
                raise FixtureFailure("native tunnel lost test destination route")
            return peer_echo()

        results = measure(proc, {"wireguard_peer_echo": client_echo})
        return results["wireguard_peer_echo"]


if __name__ == "__main__":
    try:
        sys.exit(0 if verify() else 1)
    except FixtureFailure as error:
        sys.exit(f"Q0 portal infrastructure={error}")
