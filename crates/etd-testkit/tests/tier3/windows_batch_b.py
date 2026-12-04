"""ACL cells through the installed Windows service and a private container peer."""
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr, redirect_stdout
import ast
from collections import Counter
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import uuid
from unittest.mock import patch

from windows_overlay_q0 import (FixtureFailure, NO_WINDOW, RELEASE, SMOL, attempts, config, docker, kernel_args,
                                peer_container, require_runner, shell)
from batch_b_macos import MacProof, observations
from batch_b_netns import DEVICE_IP, Proof, probe, wire
from batch_b_traffic import tcp
from product import recovery
from service import Service
from windows_key_checks import epoch_file_log_dir, scan_files
from windows_key_events import EventWindow
from windows_key_control import safe_failure
from windows_dns_checks import WindowsDnsChecks, check_reserved_port, port_excluded, reserved_port_case
from batch_a_keys import check, require, sentinel_self_test


def inventory_differences(output):
    """Report only known categories from the shared fixture's difference lists."""
    from inventory import WINDOWS_POLICY_GROUPS

    pattern = (r"^(?:epoch ([0-9]+): unpredicted native changes|"
               r"unreclaimed native objects or changed baseline): (\[.*\])$")
    for match in re.finditer(pattern, output, re.MULTILINE):
        counts = Counter()
        for kind, name in ast.literal_eval(match[2]):
            category = kind if kind in {"firewall", "registry", "resolver", "interface", "process",
                                        "route", "runtime", "service"} else "other"
            if kind == "firewall" and name in WINDOWS_POLICY_GROUPS:
                category = name
            elif kind == "registry":
                path = name.lower().split("\\")
                for segment in ("magicdns", "dnspolicyconfig", "interfaces", "profiles", "signatures"):
                    if segment in path:
                        category = "registry/" + segment
                        # The value name only (a fixed Windows field name, never data).
                        if segment == "profiles" and re.fullmatch(r"[A-Za-z]{1,32}", path[-1]):
                            category += "/" + path[-1]
                        break
            elif kind == "service" and name in {"wintun", "windivert"}:
                category = "service/" + name
            counts[category] += 1
        yield {"stage": "inventory-difference", "epoch": int(match[1]) if match[1] else "stopped",
               "counts": dict(counts)}


class EchoPorts:
    """Listen only on the fixture addresses, including the TUN created at Apply."""
    def __init__(self, address, tcp_ports, udp_ports):
        self.stop = threading.Event()
        self.threads = []
        for proto, ports in [(socket.SOCK_STREAM, tcp_ports), (socket.SOCK_DGRAM, udp_ports)]:
            for port in ports:
                thread = threading.Thread(target=self.listen, args=(address, port, proto), daemon=True)
                self.threads.append(thread)
                thread.start()

    def listen(self, address, port, proto):
        with socket.socket(socket.AF_INET, proto) as sock:
            sock.settimeout(0.5)
            while not self.stop.is_set():
                try:
                    sock.bind((address, port))
                    break
                except OSError as err:
                    if err.winerror != 10049:
                        return
                    self.stop.wait(0.25)
            if self.stop.is_set():
                return
            if proto == socket.SOCK_STREAM:
                sock.listen()
            while not self.stop.is_set():
                try:
                    if proto == socket.SOCK_STREAM:
                        conn, _ = sock.accept()
                        with conn:
                            conn.settimeout(2)
                            while data := conn.recv(256):
                                conn.sendall(data)
                    else:
                        data, addr = sock.recvfrom(256)
                        sock.sendto(data, addr)
                except (TimeoutError, ConnectionError):
                    continue

    def close(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(timeout=3)
        require(all(not thread.is_alive() for thread in self.threads), "host-echo-stop")


CONTAINER_ECHO = r"""
param([int[]]$Ports)
$ErrorActionPreference = 'Stop'
$listeners = foreach ($port in $Ports) {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($env:Q0_BACKEND_IP), $port)
    $l.Start()
    $l
}
while ($true) {
    foreach ($l in $listeners) {
        if (!$l.Pending()) {continue}
        $client = $l.AcceptTcpClient()
        try {
            $s = $client.GetStream()
            $s.ReadTimeout = 3000
            $b = [byte[]]::new(256)
            $n = $s.Read($b, 0, $b.Length)
            $s.Write($b, 0, $n)
        } catch [IO.IOException] {} finally {$client.Dispose()}
    }
    Start-Sleep -Milliseconds 10
}
"""


class WindowsProof(WindowsDnsChecks, MacProof):
    def __init__(self, fixture, case):
        self.container, self.directory, self.forward_address, self.portal_address = fixture
        Proof.__init__(self, case, None, (self.portal_address, self.forward_address))
        self.out_proxy = (self.forward_address + "/32", self.out_target + "/32")
        self.events = EventWindow()
        self.checked_scanner = False
        self.dns_samples = []

    def apply(self, configuration, instance, request, revision):
        if self.case == "dns" and self.instance is None:
            self.fixture_dns_baseline()
            self.diagnostic[:] = ["controlled-port-reservation"]
            preexisting = check_reserved_port(Service())
            require(not preexisting, "positive-dns-port-was-reserved")
            self.dns_samples.append({"stage": "controlled-reservation", "created": True, "refused": True,
                                     "revision_unchanged": True, "native_unchanged": True, "restored": True})
        return super().apply(configuration, instance, request, revision)

    def forward_tcp(self, port):
        return tcp(self.forward_address, port, 3)

    def echo(self, target, count):
        from windows_wg_client import echo
        return echo(DEVICE_IP, target, count)

    def handshake(self, device):
        from windows_wg_client import handshake
        return handshake(device)

    def control_claim(self):
        epoch = Service().view(self.instance)["epoch"]
        env = {**os.environ, "ETD_G2_INSTANCE": self.instance, "ETD_G2_EPOCH": str(epoch),
               "ETD_HOST_CI_INSTALL": "1"}
        result = subprocess.run([env["ETD_G2_TEST_IMAGE"], "--exact", "windows_control::portal_claim_refused",
                                 "--ignored", "--nocapture"], env=env, capture_output=True,
                                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, timeout=120)
        require(result.returncode == 0, "windows-control-claim")
        prefix = b"ETD_CONTROL_RESULT="
        replies = [line[len(prefix):] for line in result.stdout.splitlines() if line.startswith(prefix)]
        require(len(replies) == 1, "windows-control-reply")
        body = json.loads(replies[0])
        for key in ("message_bytes", "detail_bytes"):
            raw = bytes(body[key])
            check(raw, self.markers(), "windows-control-refusal")
            self.deferred.append((key, [raw]))
        require(body["code"] in ("ERROR_CODE_ELEVATION_REQUIRED", "ERROR_CODE_PERMISSION_DENIED"),
                "windows-control-code")
        return body["code"], int(body["revision"])

    def whitelist_servers(self, stack, tcp_ports, udp_ports):
        """Echo on the host's overlay address behind a Windows Firewall allow
        rule from the overlay, as for ACL: the whitelist is then the only filter."""
        address = "192.0.2.41"
        for protocol, port_list in (("tcp", tcp_ports), ("udp", udp_ports)):
            name = "ETD-WL-" + uuid.uuid4().hex
            shell(f"New-NetFirewallRule -Name '{name}' -DisplayName '{name}' -Action Allow "
                  f"-Direction Inbound -Protocol {protocol} -LocalAddress {address} "
                  f"-LocalPort {','.join(map(str, port_list))} -RemoteAddress {SMOL},{address} | Out-Null")
            stack.callback(shell, f"Remove-NetFirewallRule -Name '{name}'")
        stack.callback(EchoPorts(address, tcp_ports, udp_ports).close)

    def acl_servers(self, stack, ports, inbound):
        for address, tcp_ports, udp_ports in (
            ("192.0.2.41", [ports[name] for name in inbound], [ports["rate"]]),
            (self.forward_target, [ports["fwd_ok"], ports["fwd_drop"]], []),
        ):
            if address == self.forward_target:
                if shell(f"@(Get-NetIPAddress -IPAddress {address} -ErrorAction SilentlyContinue).Count") != "0":
                    raise FixtureFailure("forward fixture address already in use")
                shell(f"New-NetIPAddress -InterfaceIndex 1 -IPAddress {address} -PrefixLength 32 "
                      "-SkipAsSource $true -PolicyStore ActiveStore | Out-Null")
                stack.callback(shell, f"Remove-NetIPAddress -InterfaceIndex 1 -IPAddress {address} "
                               "-PolicyStore ActiveStore -Confirm:$false")
            for protocol, port_list in (("tcp", tcp_ports), ("udp", udp_ports)):
                if not port_list:
                    continue
                name = "ETD-ACL-" + uuid.uuid4().hex
                local_ports = ",".join(map(str, port_list))
                shell(f"New-NetFirewallRule -Name '{name}' -DisplayName '{name}' -Action Allow "
                      f"-Direction Inbound -Protocol {protocol} -LocalAddress {address} "
                      f"-LocalPort {local_ports} -RemoteAddress {SMOL},192.0.2.41,{self.forward_target} | Out-Null")
                stack.callback(shell, f"Remove-NetFirewallRule -Name '{name}'")
            stack.callback(EchoPorts(address, tcp_ports, udp_ports).close)

        (self.directory / "echo.ps1").write_text(CONTAINER_ECHO, encoding="ascii")
        backend_ports = [ports["out_ok"], ports["out"]]
        invocation = r"& C:\proof\echo.ps1 -Ports " + ",".join(map(str, backend_ports))
        with patch.dict(os.environ, {"Q0_BACKEND_IP": self.forward_address}):
            docker("exec", "--detach", "--env", "Q0_BACKEND_IP", self.container, "powershell.exe",
                   "-NoProfile", "-NonInteractive", "-Command", invocation)
        for port in backend_ports:
            require(attempts(lambda: tcp(self.forward_address, port, 2), 25), "private-backend-echo")

    @contextmanager
    def peer(self, port, network_name, network_secret, hostname, *, groups=(), forwards=(), proxy=None):
        text = config(network_name, SMOL, tun=False, listens=[f"tcp://{self.forward_address}:{port}"],
                      admin_network=True)
        values = {"Q0_NETWORK_SECRET": network_secret}
        if groups:
            text += "[acl.acl_v1.group]\nmembers = " + json.dumps([n for n, _ in groups]) + "\n"
            for index, (name, secret) in enumerate(groups):
                key = f"Q0_GROUP_{index}"
                values[key] = secret
                text += ("[[acl.acl_v1.group.declares]]\n" + f"group_name = {json.dumps(name)}\n"
                         + 'group_secret = "${' + key + '}"\n')
        for protocol, local, dest in forwards:
            text += (f'[[port_forward]]\nproto = "{protocol}"\nbind_addr = "{self.forward_address}:{local}"\n'
                     f'dst_addr = "{dest}"\n')
        if proxy:
            real, mapped = proxy
            text += f'[[proxy_network]]\ncidr = "{real}"\nmapped_cidr = "{mapped}"\n'
        (self.directory / "peer.toml").write_text(f'hostname = "{hostname}"\n' + text, encoding="ascii")
        args = kernel_args(r"C:\core\easytier-core.exe", r"C:\proof\peer.toml")
        args.remove("--disable-env-parsing")
        options = [part for key in values for part in ("--env", key)]
        with patch.dict(os.environ, values):
            docker("exec", "--detach", *options, self.container, *args)
        yield

    def publication(self, host, view, peer, active):
        epoch = int(view["epoch"])
        markers = self.markers()
        if not self.checked_scanner:
            self.events.qualify_scanner()
            self.checked_scanner = True
        files, size, logs, log_size = scan_files(host, markers, epoch_file_log_dir(host, self.instance, epoch))
        require(files > 0 and size > 0, "host-files-empty")
        for action in ("status", "reclaim-report"):
            check(json.dumps(host.ctl(action)).encode(), markers, action)
        result = probe("proof_key_publication", self.instance, self.request,
                       [wire(markers), peer, active], markers)
        self.defer("publication", result)
        self.events.mark()
        self.events.verify(f"epoch-{epoch}", markers)
        self.publications.append((epoch, files, size, logs, log_size, result["logs"], result["events"]))

    def lifecycle(self, configuration, verify, stages, *, after_stop=None, revision_moves=False):
        def stopped(service, instance):
            self.events.verify("stopped", self.markers(), before_uninstall=True)
        with self.observe_dns_generation() if self.case == "dns" else nullcontext():
            recovery(configuration=configuration, verify_configuration=verify, replacements=stages,
                     request_id=self.request, apply=self.apply, verify_output=self.check_output,
                     after_stop=after_stop, revision_moves=revision_moves, verify_stopped=stopped)
        if self.case == "dns":
            self.check_restored_dns("after-fixtures", self.dns_before_install)


def main():
    require_runner()
    if (sys.platform != "win32" or os.environ.get("RUNNER_ARCH") != "X64"
            or os.environ.get("GITHUB_REF_NAME") not in ("wbs/CB-windows-network-proof",
                                                         "wbs/CB-windows-whitelist")
            or os.environ.get("ETD_G2_SHA") != RELEASE):
        raise FixtureFailure("unexpected Windows service target")
    case = os.environ["ETD_WINDOWS_BATCH_B_CASE"]
    if case not in ("acl", "wireguard", "dns", "dns_reserved", "whitelist"):
        raise FixtureFailure("unexpected service case")
    sentinel_self_test()
    captured = io.StringIO()
    proof = None
    try:
        if case == "dns_reserved":
            with redirect_stdout(captured), redirect_stderr(captured):
                preexisting = reserved_port_case()
            print(f"Windows DNS reserved port created={not preexisting} preexisting={preexisting} "
                  "feature=magic_dns reason=reserved revision_unchanged=True native_unchanged=True "
                  "reservation_restored=True uninstall=passed", flush=True)
            return
        with ExitStack() as stack:
            if sys.getwindowsversion().build == 20348:
                # Server 2022 needs its matching Server Core image for process isolation.
                stack.enter_context(patch("windows_key_control.IMAGE",
                    "mcr.microsoft.com/windows/servercore@sha256:1684c76f7eb7c8de20262f0779439637d1a8362cb91d3e861437397a4840a97a"))
            print(f"Windows DNS runner build={sys.getwindowsversion().build}", flush=True)
            fixture = stack.enter_context(peer_container())
            if case == "dns" and port_excluded():
                raise FixtureFailure("positive DNS fixture unavailable: TCP port 49813 excluded")
            proof = WindowsProof(fixture, case)
            if os.environ.get("ETD_WINDOWS_DNS_SCENARIO") == "first-epoch-uninstall":
                with redirect_stdout(captured), redirect_stderr(captured):
                    proof.first_epoch_uninstall()
                    check(captured.getvalue().encode(), proof.markers(), "captured-product-output")
                return
            if case == "wireguard":
                from windows_wg_client import service_client
                proof.wg_client = stack.enter_context(service_client(proof.portal_address, DEVICE_IP))
            with redirect_stdout(captured), redirect_stderr(captured):
                proof.run()
                check(captured.getvalue().encode(), proof.markers(), "captured-product-output")
                rescans = proof.rescan()
            proof.events.verify("post-uninstall", proof.markers(), after_uninstall=True)
            expected = 6 if case == "acl" else 5
            require(len(proof.publications) == expected, "service-generation-count")
            observations(case, proof)
            print(f"Windows {case} epochs={expected} marker_forms={len(proof.markers())} hits=0 rescanned={rescans}",
                  flush=True)
    except Exception as error:
        stage = proof.stage if proof else "fixture initialization"
        diag = proof.diagnostic[0] if proof and proof.diagnostic else "initialization"
        print(f"Windows {case} failed stage={stage} probe={diag} error={safe_failure(error)}", flush=True)
        # A failing uninstall can replace the original exception as it leaves
        # the installed-service context. Keep each cause's sanitized location.
        prior = error.__context__
        while prior is not None:
            print(f"Windows {case} preceding failure={safe_failure(prior)}", flush=True)
            prior = prior.__context__
        if proof:
            observations(case, proof)
            if case in ("dns", "whitelist"):
                proof.dns_samples.extend(inventory_differences(captured.getvalue()))
        raise SystemExit(1) from None
    finally:
        if proof:
            for sample in proof.dns_samples:
                print("Windows DNS native sample " + json.dumps(sample, sort_keys=True), flush=True)
        group = "wfp-group/fwpm_provider_mpssvc_wf/fwpm_sublayer_mpssvc_quarantine"
        for match in re.finditer(rf"^uninstalled {group}: (\d+) -> (\d+), missing=(\d+) extra=(\d+)$",
                                 captured.getvalue(), re.MULTILINE):
            before, after, missing, extra = map(int, match.groups())
            print(f"Windows uninstall Quarantine before={before} after={after} missing={missing} extra={extra}",
                  flush=True)


if __name__ == "__main__":
    main()
