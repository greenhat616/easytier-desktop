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
import threading
import uuid
from unittest.mock import patch

from windows_overlay_q0 import (FixtureFailure, NO_WINDOW, PEER_PORT, PRODUCT, RELEASE, SMOL,
                                attempts, config, docker, kernel_args, measure, peer_container,
                                require_runner, route_check, shell)
from batch_b_netns import derive_device_key
from windows_wg_client import CLIENT, echo, handshake, tunnel as native_tunnel

DEVICE = "192.0.2.46"


def private_input(args, data):
    result = subprocess.run(args, input=data, capture_output=True, creationflags=NO_WINDOW,
                            timeout=15)
    if result.returncode:
        raise FixtureFailure("WireGuard key operation failed")
    return result.stdout.strip()


@contextmanager
def portal_process(core, directory, settings, master, network_secret):
    # Use the same file-based launch as the qualified direct overlay. Only
    # this fixture process gets the value referenced by the TOML placeholder.
    path = directory / "portal.toml"
    path.write_text(settings, encoding="ascii")
    args = kernel_args(core, path)
    args.remove("--disable-env-parsing")
    args[args.index("--console-log-level") + 1] = "warn"
    env = {**os.environ, "Q0_PORTAL_MASTER": base64.b64encode(master).decode("ascii"),
           "Q0_NETWORK_SECRET": network_secret}
    proc = subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
    categories = set()

    def classify():
        for line in proc.stdout:
            lowered = line.lower()
            for marker in ("error", "panic", "toml", "parse", "unknown field", "invalid",
                           "address already in use", "access is denied", "wintun", "bind",
                           "wireguard", "config file", "failed to start", "not found",
                           "requires an admin node", "unusable virtual ip", "vpn portal"):
                if marker.encode() in lowered:
                    categories.add(marker)
    reader = threading.Thread(target=classify)
    reader.start()
    try:
        yield proc
    except FixtureFailure:
        print(f"Q0 portal host_exit={proc.poll()} categories={','.join(sorted(categories.copy())) or 'none'}",
              flush=True)
        raise
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)
        reader.join(timeout=5)
        proc.stdout.close()


def verify():
    require_runner()
    core = Path(os.environ["ETD_G2_CORE"]).resolve(strict=True)
    if (sys.platform != "win32" or os.environ.get("RUNNER_ARCH") != "X64"
            or os.environ.get("GITHUB_REF_NAME") != "wbs/CB-windows-network-proof"
            or hashlib.sha256(core.read_bytes()).hexdigest() != RELEASE):
        raise FixtureFailure("wrong target or kernel")
    wg = CLIENT / "wg.exe"
    network = "q0-wg-" + uuid.uuid4().hex
    network_secret = os.urandom(32).hex()
    tunnel = "etdq" + uuid.uuid4().hex[:8]
    with ExitStack() as stack:
        container, peer_dir, address, gateway = stack.enter_context(peer_container())
        path = peer_dir / "peer.toml"
        path.write_text(config(network, SMOL, tun=False, listens=[f"tcp://{address}:{PEER_PORT}"],
                               admin_network=True),
                        encoding="utf-8")
        args = kernel_args(r"C:\core\easytier-core.exe", r"C:\proof\peer.toml")
        args.remove("--disable-env-parsing")
        # Docker copies the named variable from its own environment into
        # this exec. Its argument list and both files contain no value.
        with patch.dict(os.environ, {"Q0_NETWORK_SECRET": network_secret}):
            docker("exec", "--detach", "--env", "Q0_NETWORK_SECRET", container, *args)
        host_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((gateway, 0))
            port = sock.getsockname()[1]
        endpoint = f"{gateway}:{port}"
        master = os.urandom(32)
        server_public = private_input([wg, "pubkey"], base64.b64encode(master) + b"\n").decode("ascii")
        if len(base64.b64decode(server_public, validate=True)) != 32:
            raise FixtureFailure("invalid server public key")
        device_key = derive_device_key(master, tunnel)
        settings = (config(network, PRODUCT, tun=True, peers=[f"tcp://{address}:{PEER_PORT}"], admin_network=True)
                    + f'[vpn_portal_config]\nenabled = true\nwireguard_listen = "{endpoint}"\n'
                    + 'wireguard_private_key = "${Q0_PORTAL_MASTER}"\n'
                    + f'[[vpn_portal_config.clients]]\nname = "{tunnel}"\nvirtual_ip = "{DEVICE}/28"\n')
        proc = stack.enter_context(portal_process(core, host_dir, settings, master, network_secret))
        def direct_route():
            if proc.poll() is not None:
                raise FixtureFailure("portal kernel exited before direct route")
            return shell(route_check(PRODUCT, SMOL)) == "yes"

        if not attempts(direct_route, 60):
            addr = shell(f"@(Get-NetIPAddress -IPAddress {PRODUCT} -ErrorAction SilentlyContinue).Count")
            udp = shell(f"@(Get-NetUDPEndpoint -OwningProcess {proc.pid} -LocalPort {port} "
                        "-ErrorAction SilentlyContinue).Count")
            raise FixtureFailure(f"missing direct overlay route product_vip={int(addr)} portal_udp={int(udp)}")
        if not attempts(lambda: echo(PRODUCT, SMOL, 1), 40):
            raise FixtureFailure("smoltcp echo unavailable before native tunnel")
        print("Q0 portal_direct_echo=1", flush=True)

        device = {"private": device_key, "public": server_public, "address": f"{DEVICE}/32",
                  "endpoint": endpoint, "allowed": [f"{SMOL}/32"]}
        session = stack.enter_context(native_tunnel(device, gateway, DEVICE))
        if not attempts(lambda: handshake(session), 60):
            raise FixtureFailure("no fresh handshake with expected portal")
        print("Q0 portal_native_route=1 fresh_handshake=1", flush=True)
        results = measure(proc, {"wireguard_peer_echo": lambda: echo(DEVICE, SMOL, 1)})
        return results["wireguard_peer_echo"]


if __name__ == "__main__":
    try:
        sys.exit(0 if verify() else 1)
    except FixtureFailure as error:
        sys.exit(f"Q0 portal infrastructure={error}")
