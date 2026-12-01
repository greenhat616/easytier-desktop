"""A key-free control for the hosted local-peer fixture; no native log output."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import socket
import tempfile
import uuid

import psutil

from batch_a_keys import PEER_IP, local_port, peer
from product import spec
from service import Desktop, Service, command, eventually, require_runner


def query_nodes(instance, request):
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, request, "0", directory)
        args, env, path = desktop.args("proof_baseline_nodes")
        result = command(*args, env=env, input=json.dumps(PEER_IP), check=False)
        if result.returncode or not path.is_file():
            return None
        body = json.loads(path.read_bytes())
        # Do not emit any host-provided strings or addresses.
        return {
            "peer_seen": body["peer_seen"] is True,
            **{name: int(body[name]) for name in
               ("nodes", "remote_nodes", "remote_ipv4", "remote_tunnel_indicators")},
        }


def peer_sockets(process, port):
    """Read only the disposable fixture's own sockets, not other processes."""
    try:
        sockets = psutil.Process(process.pid).net_connections(kind="tcp")
    except (psutil.Error, OSError, NotImplementedError):
        return None, None
    matching = [conn for conn in sockets if conn.laddr
                and conn.laddr.ip == "127.0.0.1" and conn.laddr.port == port]
    return (any(conn.status == psutil.CONN_LISTEN for conn in matching),
            sum(conn.status == psutil.CONN_ESTABLISHED for conn in matching))


def run():
    require_runner()
    configuration = spec()
    port = local_port()
    dial = f"tcp://127.0.0.1:{port}"
    configuration.update(network_name=f"baseline-{uuid.uuid4()}", network_secret="",
                         peers=[dial], stun_servers=[], stun_servers_v6=[], tcp_stun_servers=[])
    instance, request = str(uuid.uuid4()), str(uuid.uuid4())
    service = Service()
    observation = {"nodes": None, "remote_nodes": None, "remote_ipv4": None,
                   "remote_tunnel_indicators": None, "peer_seen": False,
                   "fixture_listener_matches_configured_dial": None,
                   "fixture_established_connections": None,
                   "fixture_peak_established_connections": None,
                   "kernel_reported_listener_match": None,
                   "peer_connect_error_count": None}
    phase = "install"
    capture = io.StringIO()
    debug_results = []
    passed = False
    try:
        with redirect_stdout(capture), redirect_stderr(capture):
            with service.installed():
                phase = "plain-peer-start"
                with peer(configuration, None, "", [], port, (), debug_results) as process:
                    def listening():
                        assert process.poll() is None, "fixture exited"
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                                return True
                        except OSError:
                            return False
                    eventually("private loopback listener", listening, bool)
                    phase = "plain-host-start"
                    revision = str(service.ctl("status")["revision"])
                    service.apply(configuration, instance, request, revision)
                    service.ready(instance)
                    phase = "nodes-observation"
                    def observe():
                        assert process.poll() is None, "fixture exited"
                        listener, established = peer_sockets(process, port)
                        observation["fixture_listener_matches_configured_dial"] = (
                            listener and configuration["peers"] == [dial]
                            if listener is not None else None)
                        observation["fixture_established_connections"] = established
                        if established is not None:
                            peak = observation["fixture_peak_established_connections"]
                            observation["fixture_peak_established_connections"] = max(peak or 0, established)
                        result = query_nodes(instance, request)
                        if result is not None:
                            observation.update(result)
                        return result is not None and result["peer_seen"]
                    eventually("plain expected local peer", observe, bool)
                    phase = "normal-stop"
                    service.ctl("stop", instance)
                    eventually("stopped instance", lambda: service.view(instance),
                               lambda body: body.get("state") == "stopped")
                phase = "uninstall-cleanup"
            passed = True
    except Exception:
        # No exception text, stdout, stderr, native log or path is published.
        pass
    finally:
        capture.close()
        # Query's public schema has no reported listener or connect-error
        # counters; preserve null, not an invented zero.
        print("key-free baseline aggregate:", json.dumps(observation, sort_keys=True), flush=True)
        print("key-free baseline phase:", phase, "passed:", passed, flush=True)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    run()
