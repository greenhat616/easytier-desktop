"""A native WireGuard tunnel scoped to the one private test peer."""
import base64
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import tempfile
import time
import uuid

import win32crypt
from windows_overlay_q0 import FixtureFailure, SMOL, attempts, route_check, run, shell

CLIENT = Path(os.environ["ProgramFiles"]) / "WireGuard"


@contextmanager
def tunnel(device, gateway, device_ip):
    address, separator, port = device["endpoint"].rpartition(":")
    if not (separator and address == gateway and port.isascii() and port.isdigit() and 0 < int(port) <= 65535):
        raise FixtureFailure("claimed endpoint outside fixture")
    if device["address"] != f"{device_ip}/32":
        raise FixtureFailure("unexpected claimed device address")
    if not any(IPv4Address(SMOL) in IPv4Network(net, strict=False) for net in device["allowed"]):
        raise FixtureFailure("claimed configuration excludes test peer")
    private = base64.b64encode(device["private"]).decode("ascii")
    public = device["public"]
    if len(device["private"]) != 32 or len(base64.b64decode(public, validate=True)) != 32:
        raise FixtureFailure("invalid native tunnel key length")
    name = "etdw" + uuid.uuid4().hex[:10]
    profile = (f"[Interface]\nPrivateKey = {private}\nAddress = {device_ip}/32\n"
               f"[Peer]\nPublicKey = {public}\nEndpoint = {gateway}:{int(port)}\n"
               f"AllowedIPs = {SMOL}/32\nPersistentKeepalive = 5\n")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        encrypted = Path(directory) / (name + ".conf.dpapi")
        # WireGuard validates the DPAPI description against its service name.
        encrypted.write_bytes(win32crypt.CryptProtectData(profile.encode("ascii"), name,
                                                          None, None, None, 0x5))
        started = int(time.time())
        manager = CLIENT / "wireguard.exe"
        installed = run(manager, "/installtunnelservice", encrypted)
        if installed.returncode:
            raise FixtureFailure(f"native tunnel install rc={installed.returncode}")
        try:
            if not attempts(lambda: shell(route_check(device_ip, SMOL)) == "yes", 35):
                raise FixtureFailure("peer route did not select WireGuard device")
            yield name, public, started
        finally:
            if run(manager, "/uninstalltunnelservice", name).returncode:
                raise FixtureFailure("native tunnel removal failed")


def handshake(device):
    name, public, started = device
    result = run(CLIENT / "wg.exe", "show", name, "latest-handshakes")
    fields = result.stdout.decode("ascii").strip().split()
    if result.returncode or len(fields) != 2 or fields[0] != public or not fields[1].isdigit():
        raise FixtureFailure("native peer handshake could not be read")
    stamp = int(fields[1])
    if stamp and not started <= stamp <= time.time() + 1:
        raise FixtureFailure("native peer handshake outside this session")
    return stamp


def echo(source, target, count):
    if target != SMOL or shell(route_check(source, target)) != "yes":
        raise FixtureFailure("unexpected route for peer echo")
    ping = Path(os.environ["SystemRoot"]) / "System32/ping.exe"
    result = run(ping, "-4", "-n", str(count), "-w", "1500", target)
    return result.stdout.lower().count(f"reply from {target}: bytes=".encode())
