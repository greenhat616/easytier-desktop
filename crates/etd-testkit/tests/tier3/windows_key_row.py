"""Exercise one synthetic key row on the verified hosted Windows System service."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import sys
import uuid

from product import recovery
from service import Service, eventually
from windows_key_checks import (CONTRACT_SINKS, KeyLeak, ProofFailure, check, epoch_file_log_dir,
                               fixture_configuration, key_material, public_check, representations,
                               require, scan_files, sentinel_self_test, verify_rendered)
from windows_key_control import (PEER_IP, PEER_PORT, EventFailure,
                                 docker, peer_container, safe_failure)
from windows_key_events import EventWindow


def run_peer(name, directory, address, dial, configuration, key, secret, grants):
    lines = [f'instance_id = "{uuid.uuid4()}"', 'instance_name = "private-peer"',
             f'ipv4 = "{PEER_IP}/28"',
             'listeners = []' if dial else f'listeners = ["tcp://{address}:{PEER_PORT}"]',
             'stun_servers = []', 'stun_servers_v6 = []', 'tcp_stun_servers = []',
             '[network_identity]', f'network_name = {json.dumps(configuration["network_name"])}']
    if secret is not None:
        lines.append(f'network_secret = {json.dumps(secret)}')
    if dial:
        lines.extend(['[[peer]]', f'uri = {json.dumps(dial)}'])
    lines.extend(['[secure_mode]', 'enabled = true', f'local_private_key = {json.dumps(key["private"])}',
                  f'local_public_key = {json.dumps(key["public"])}', '[flags]', 'no_tun = true',
                  'use_smoltcp = true', 'enable_ipv6 = false', 'disable_udp_hole_punching = true',
                  'disable_upnp = true'])
    for grant in grants:
        lines.append('[[managed_credentials]]')
        lines.extend(f'{field} = {json.dumps(value)}' for field, value in grant.items())
    (directory / "config.toml").write_text("\n".join(lines), encoding="utf-8")
    docker("exec", "--detach", name, r"C:\core\easytier-core.exe", "-c", r"C:\proof\config.toml",
           "--disable-env-parsing", "--file-log-level", "off", "--console-log-level", "off",
           "--rpc-portal", "127.0.0.1:15888", "--rpc-portal-whitelist", "127.0.0.1/32")


def keyed(case):
    require(case in ("own_keys", "credential", "managed_credentials"), "unknown proof row")
    # The prerequisite job validates plain admission and uninstall on the same
    # revision. Each keyed recovery needs a fresh SCM driver baseline.
    sentinel_self_test()
    evidence = sys.stdout
    stage = "fresh installation"
    diag = ["initialization"]
    captured = io.StringIO()
    markers = ()
    try:
        with peer_container() as (container, directory, address, gateway):
            controls = EventWindow()
            events = EventWindow()
            keys = key_material()
            network_secret = uuid.uuid4().hex + uuid.uuid4().hex
            markers = representations(keys, network_secret)
            config, peer_key, peer_secret, grants = fixture_configuration(
                case, keys, network_secret, PEER_PORT, address)
            owner_listens = case == "managed_credentials"
            dial = f"tcp://{gateway}:{PEER_PORT}" if owner_listens else None
            if dial:
                config.update(peers=[], no_listener=False, listeners=[dial])
            cleared = {**config, "secure_mode": None, "managed_credentials": [], "network_secret": "",
                       "peers": [], "listeners": [], "no_listener": True}
            request = str(uuid.uuid4())
            seen_epochs = set()
            events_written = 0

            def verify_installed():
                nonlocal stage
                stage = "installed scanner qualification"
                controls.qualify_scanner()
                rows = events.read(markers)
                for name, result in rows.items():
                    if result["state"] != "read" or result["hits"]:
                        raise EventFailure(f"installed channel {name} state={result['state']} hits={result['hits']}")

            def start_peer():
                run_peer(container, directory, address, dial, config, peer_key, peer_secret, grants)

            def prepare():
                nonlocal stage
                stage = "prepare generation and await readiness"
                if not owner_listens:
                    start_peer()

            def publication(host, instance, view, active):
                nonlocal events_written, stage
                epoch = int(view["epoch"])
                require(epoch not in seen_epochs, "repeated-epoch")
                stage = "effective log directory"
                epoch_dir = epoch_file_log_dir(host, instance, epoch)
                files, size, logs, log_bytes = scan_files(host, markers, epoch_dir)
                require(files > 0 and size > 0, "host-files-empty")
                require(not active or log_bytes == 0, "keyed-kernel-file-output")
                for action in ("status", "reclaim-report"):
                    check(json.dumps(host.ctl(action)).encode(), markers, "ctl-" + action)
                stage = "public contract"
                result = public_check(host, instance, request, markers, active, "proof_key_publication", diag)
                require(result is not None, "contract-publication")
                stage = "epoch event windows"
                events.mark()
                events_written += 1
                with redirect_stdout(evidence):
                    events.verify(f"epoch-{epoch}", markers)
                    print(f"publication epoch={epoch} active={active} contract={','.join(CONTRACT_SINKS)} hits=0 "
                          f"host-stream={result['host_logs']} instance-stream={result['logs']} events={result['events']} "
                          f"host-files={files} bytes={size} actual-epoch-dir=verified kernel-log-files={logs} "
                          f"kernel-log-bytes={log_bytes} hits=0", flush=True)
                seen_epochs.add(epoch)

            def verify(host, instance, view, _snapshot):
                nonlocal stage
                stage = "protected generation"
                verify_rendered(host, instance, view, config, keys[2] if case == "credential" else keys[0],
                                True, diag)
                if owner_listens:
                    start_peer()
                stage = "authorized private peer admission"
                def admitted():
                    result = public_check(host, instance, request, markers, True, "proof_key_admission", diag)
                    return result is not None and result["peer_seen"] is True
                eventually("authorized peer", admitted, bool, timeout=100)
                publication(host, instance, view, True)
                # Stop only the test peer inside its unique disposable container.
                docker("exec", container, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                       "$p=Get-Process -Name easytier-core -ErrorAction Stop; "
                       "if (@($p).Count -ne 1) {exit 2}; $p.Kill(); $p.WaitForExit()")

            def verify_clear(host, instance, view, _snapshot):
                verify_rendered(host, instance, view, cleared, None, False, diag)
                publication(host, instance, view, False)

            def verify_stopped(host, instance):
                nonlocal stage
                stage = "pre-uninstall"
                require(public_check(host, instance, request, markers, False, "proof_key_stopped", diag)
                        is not None, "stopped-contract-publication")
                for action in ("status", "reclaim-report"):
                    check(json.dumps(host.ctl(action)).encode(), markers, "stopped-" + action)
                counts = scan_files(host, markers)
                with redirect_stdout(evidence):
                    events.verify("stopped-before-uninstall", markers, before_uninstall=True)
                    print(f"after-stop host-files={counts[0]} bytes={counts[1]} "
                          f"kernel-log-files={counts[2]} bytes={counts[3]} hits=0", flush=True)

            with redirect_stdout(captured), redirect_stderr(captured):
                recovery(configuration=config, request_id=request, verify_configuration=verify,
                         replacement=cleared, verify_replacement=verify_clear, prepare_generation=prepare,
                         verify_stopped=verify_stopped, verify_installed=verify_installed,
                         verify_output=lambda value: check(json.dumps(value).encode(), markers, "lifecycle-output"))
            stage = "post-uninstall"
            check(captured.getvalue().encode(), markers, "captured-lifecycle-output")
            host = Service()
            counts = scan_files(host, markers)
            require(not list(host.runtime.rglob("config.toml")), "residual-generation-config")
            require(len(seen_epochs) == events_written == 4, "four-epochs-required")
            require(all(len(probes) == 4 for probes in events.canaries.values()), "four-channel-probes")
            events.verify("post-uninstall", markers, after_uninstall=True)
            print(f"post-uninstall host-files={counts[0]} bytes={counts[1]} kernel-log-files={counts[2]} "
                  f"bytes={counts[3]} hits=0 residual-config=0", flush=True)
            print(f"Windows key proof passed row={case} authenticated-generations=3 cleared-generations=1", flush=True)
    except Exception as error:
        # ExitStack cleanup can replace an earlier exception. Report both sites,
        # allowing only fixed proof diagnostics and checked inventory names.
        chain = []
        seen = set()
        while error is not None and id(error) not in seen:
            seen.add(id(error))
            if isinstance(error, KeyLeak):
                detail = f"fixture marker found: sink={error.sink} hits={error.hits}"
            elif isinstance(error, ProofFailure):
                detail = str(error)
            else:
                detail = safe_failure(error)
            try:
                check(detail.encode(), markers, "failure-diagnostic")
            except KeyLeak as leak:
                detail = f"fixture marker found: sink={leak.sink} hits={leak.hits}"
            chain.append(detail)
            error = error.__cause__ or error.__context__
        raise SystemExit(f"Windows key proof failed at {stage}: {diag[0]} / "
                         + " | then ".join(reversed(chain))) from None
    finally:
        captured.close()


if __name__ == "__main__":
    keyed(sys.argv[1])
