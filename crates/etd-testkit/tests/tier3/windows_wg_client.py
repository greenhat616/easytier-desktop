"""A native WireGuard tunnel scoped to the one private test peer."""
import base64
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import uuid

import win32crypt
from windows_overlay_q0 import FixtureFailure, NO_WINDOW, SMOL, attempts, route_check, run, shell

CLIENT = Path(os.environ["ProgramFiles"]) / "WireGuard"


def peer_profile(device, gateway, device_ip):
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
    return (f"[Interface]\nPrivateKey = {private}\n",
            f"[Peer]\nPublicKey = {public}\nEndpoint = {gateway}:{int(port)}\n"
            f"AllowedIPs = {SMOL}/32\nPersistentKeepalive = 5\n")


@contextmanager
def tunnel(device, gateway, device_ip):
    interface, peer = peer_profile(device, gateway, device_ip)
    name = "etdw" + uuid.uuid4().hex[:10]
    profile = interface + f"Address = {device_ip}/32\n" + peer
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
            yield name, device["public"], started
        finally:
            if run(manager, "/uninstalltunnelservice", name).returncode:
                raise FixtureFailure("native tunnel removal failed")


# wg.exe accepts a file path for setconf. A one-use, current-user-only pipe
# carries the profile in memory. The native process and its input have deadlines.
SET_PROFILE = r"""
$ErrorActionPreference = 'Stop'
$name = $env:ETD_WG_TEST_INTERFACE
if ($name -cnotmatch '^etdw[a-f0-9]{10}$') { exit 2 }
$bytes = [Text.Encoding]::ASCII.GetBytes([Console]::In.ReadToEnd())
$id = 'etd-wg-' + [Guid]::NewGuid().ToString('N')
$options = [IO.Pipes.PipeOptions]::Asynchronous -bor [IO.Pipes.PipeOptions]::CurrentUserOnly
$pipe = [IO.Pipes.NamedPipeServerStream]::new($id, 'Out', 1, 'Byte', $options, 4096, 4096)
$child = $null
try {
    $ready = $pipe.WaitForConnectionAsync()
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:ProgramFiles 'WireGuard\wg.exe'))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    foreach ($a in 'setconf', $name, ("\\.\pipe\" + $id)) { $info.ArgumentList.Add($a) }
    $child = [Diagnostics.Process]::Start($info)
    if (!$ready.Wait(10000)) { exit 3 }
    if (!$pipe.WriteAsync($bytes, 0, $bytes.Length).Wait(5000)) { exit 4 }
    $pipe.Dispose()
    if (!$child.WaitForExit(10000)) { exit 5 }
    exit $child.ExitCode
} finally {
    $pipe.Dispose()
    if ($null -ne $child) {
        if (!$child.HasExited) { $child.Kill(); $child.WaitForExit() }
        $child.Dispose()
    }
}
"""


@contextmanager
def service_client(gateway, device_ip):
    """Hold one third-party interface across the product inventory comparison."""
    wg = CLIENT / "wg.exe"
    key = subprocess.run([wg, "pubkey"], input=base64.b64encode(os.urandom(32)) + b"\n",
                         capture_output=True, timeout=15, creationflags=NO_WINDOW)
    if key.returncode:
        raise FixtureFailure("native fixture key generation failed")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
        sink.bind((gateway, 0))
        bootstrap = {"private": os.urandom(32), "public": key.stdout.decode("ascii").strip(),
                     "address": f"{device_ip}/32", "allowed": [f"{SMOL}/32"],
                     "endpoint": f"{gateway}:{sink.getsockname()[1]}"}
        with tunnel(bootstrap, gateway, device_ip) as (name, bootstrap_peer, _):
            def guid():
                return shell(f"[string](Get-NetAdapter -Name '{name}' -ErrorAction Stop).InterfaceGuid")

            adapter = uuid.UUID(guid())

            def check_idle():
                peers = run(wg, "show", name, "peers")
                if peers.returncode or peers.stdout.strip() or uuid.UUID(guid()) != adapter:
                    raise FixtureFailure("native fixture interface or peer set changed")

            def remove(public):
                if run(wg, "set", name, "peer", public, "remove").returncode:
                    raise FixtureFailure("native fixture peer removal failed")
                check_idle()

            remove(bootstrap_peer)

            @contextmanager
            def session(device):
                interface, peer = peer_profile(device, gateway, device_ip)
                started = int(time.time())
                configured = subprocess.run(
                    [os.environ["ETD_PROOF_PWSH"], "-NoProfile", "-NonInteractive", "-Command", SET_PROFILE],
                    input=(interface + peer).encode("ascii"), capture_output=True, timeout=35,
                    creationflags=NO_WINDOW, env={**os.environ, "ETD_WG_TEST_INTERFACE": name})
                if configured.returncode:
                    raise FixtureFailure(f"native fixture peer setup rc={configured.returncode}")
                try:
                    if uuid.UUID(guid()) != adapter or shell(route_check(device_ip, SMOL)) != "yes":
                        raise FixtureFailure("native fixture interface or route changed")
                    yield name, device["public"], started
                finally:
                    remove(device["public"])

            yield session
            check_idle()
            print("Windows portal fixture retained one interface through uninstall; remaining peers=0",
                  flush=True)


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
