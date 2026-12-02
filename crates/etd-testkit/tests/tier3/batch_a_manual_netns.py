"""Manual-route presence and native ownership on the qualified local-only link."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import ipaddress
import json
import sys
import tempfile
import time
import tomllib
import uuid

from batch_a import destinations, owned_interface
from batch_a_key_baseline import peer_sockets, query_nodes
from batch_a_keys import local_port, peer
from consistency import runner_noise
from product import recovery, spec
from service import Desktop, command, eventually, require_runner

ROUTE = "203.0.113.73/32"
EMPTY_WINDOW = 150.0  # Twice the automatic-route 75s convergence deadline.


def published_route(instance, request):
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, request, "0", directory)
        args, env, path = desktop.args("proof_manual_route")
        result = command(*args, env=env, check=False)
        if result.returncode or not path.is_file():
            return None
        body = json.loads(path.read_bytes())
        return {"published": body["published"] is True, **{
            key: int(body[key]) for key in ("route_count", "matching_peer_count", "matching_prefix_count")
        }}


def run(case, namespace):
    require_runner()
    assert namespace is not None or sys.platform == "darwin"
    address = "198.51.100.2" if namespace else "127.0.0.1"
    expected = {"manual_routes": [ROUTE], "manual_routes_empty": [],
                "manual_routes_automatic": None}[case]
    port = local_port()
    configuration = spec()
    configuration.update(network_name=f"route-proof-{uuid.uuid4()}",
                         peers=[f"tcp://{address}:{port}"], stun_servers=[],
                         stun_servers_v6=[], tcp_stun_servers=[])
    if expected is not None:
        configuration["manual_routes"] = expected
    replacement = {**configuration, "manual_routes": None, "peers": []}
    request = str(uuid.uuid4())
    process = None
    samples = []
    last_route_counts = None
    debug_results = []
    stage = "initialization"
    captured = io.StringIO()
    try:
        with redirect_stdout(captured), redirect_stderr(captured), ExitStack() as peers:
            def start(proxy=None):
                nonlocal process, stage
                assert process is None
                stage = "private peer preparation"
                process = peers.enter_context(peer(configuration, None, None, [], port, (), debug_results,
                                                   namespace=namespace, address=address, proxy=proxy))
                def listening():
                    assert process.poll() is None, "fixture exited before readiness"
                    listener, _ = peer_sockets(process, port, address, namespace)
                    return listener is True
                eventually("private fixture listener", listening, bool)
                stage = "host generation start"

            def close():
                nonlocal process
                peers.close()
                process = None

            def owners(live):
                target = ipaddress.ip_network(ROUTE)
                return {device for kind, device in live.rows if kind == "route"
                        and target in destinations(live, device)}

            def rendered(host, instance, view, value):
                with (host.runtime / instance / str(view["epoch"]) / "config.toml").open("rb") as stream:
                    assert tomllib.load(stream).get("routes") == value, "route wrapper differs"

            def positive(instance):
                def read():
                    assert process is not None and process.poll() is None, "fixture exited"
                    return query_nodes(instance, request)
                eventually("expected authorized peer", read,
                           lambda result: result is not None and result["peer_seen"] and result["remote_nodes"] == 1)

            def verify(host, instance, view, snapshot):
                nonlocal stage, last_route_counts
                try:
                    name = owned_interface(view, snapshot)
                    stage = "initial native wrapper and ownership"
                    assert owners(snapshot) == ({name} if expected else set())
                    rendered(host, instance, view, expected)
                    stage = "plain peer admission"
                    positive(instance)
                    # The initial peer advertises no proxy prefix. Switch the
                    # private fixture to the same local node with the test
                    # documentation prefix, leaving host config unchanged.
                    if expected is None or expected == []:
                        before = host.inventory()
                        close()
                        stage = "old peer disappearance"
                        eventually("old plain peer disappeared", lambda: query_nodes(instance, request),
                                   lambda result: result is not None and result["remote_nodes"] == 0)
                        start(ROUTE)
                        stage = "advertising peer admission"
                        positive(instance)
                        stage = "peer route publication"
                        def route_read():
                            nonlocal last_route_counts
                            result = published_route(instance, request)
                            if result is not None:
                                last_route_counts = result
                            return result
                        publication = eventually("expected documentation proxy publication", route_read,
                                                 lambda result: result is not None and result["published"])
                        stage = "native route ownership"
                        started = time.monotonic()
                        samples_in_window = 0
                        if expected is None:
                            eventually("automatic peer route", lambda: owners(host.inventory()),
                                       lambda devices: devices == {name})
                        else:
                            while True:
                                assert process is not None and process.poll() is None, "fixture exited"
                                status = query_nodes(instance, request)
                                assert status is not None and status["peer_seen"] and status["remote_nodes"] == 1
                                advertised = route_read()
                                assert advertised is not None and advertised["published"]
                                assert not owners(host.inventory()), "explicit empty learned a route"
                                samples_in_window += 1
                                if time.monotonic() - started >= EMPTY_WINDOW and samples_in_window >= 3:
                                    break
                                time.sleep(2)
                        elapsed = time.monotonic() - started
                        live = host.inventory()
                        delta = before.delta(live) - runner_noise(before, live)
                        if expected is None:
                            delta.discard(("route", name))
                        assert not delta, "learned route changed unrelated native objects"
                        close()
                        stage = "peer route withdrawal"
                        eventually("withdrawn peer route", lambda: owners(host.inventory()),
                                   lambda devices: not devices)
                        samples.append((view["epoch"], publication["route_count"], True, elapsed, samples_in_window))
                    else:
                        samples.append((view["epoch"], None, True, None, None))
                finally:
                    close()

            def cleared(host, instance, view, snapshot):
                nonlocal stage
                stage = "cleared route wrapper"
                rendered(host, instance, view, None)
                assert not owners(snapshot), "old route remains after clear"

            recovery(configuration=configuration, verify_configuration=verify,
                     prepare_generation=start, replacement=replacement,
                     verify_replacement=cleared, request_id=request)
    except Exception:
        print(f"manual-route fixture failed at {stage}", flush=True)
        print("manual-route last publication aggregate:", json.dumps(last_route_counts, sort_keys=True), flush=True)
        raise SystemExit(1) from None
    finally:
        captured.close()
    assert len(samples) == 3, "expected three verified generations"
    for epoch, count, verified, elapsed, sample_count in samples:
        route_count = "not-required" if count is None else str(int(count))
        print(f"manual-route epoch {int(epoch)}: verified={verified}, projected_routes={route_count}", flush=True)
        if elapsed is not None:
            print(f"manual-route epoch {int(epoch)}: ownership_window_seconds={elapsed:.1f}, negative_samples={sample_count}", flush=True)
    print(f"manual-route {case}: lifecycle, positive peer, wrapper, ownership and clear passed", flush=True)
