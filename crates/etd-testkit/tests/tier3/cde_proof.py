"""Manual CI-only Linux service proof. Only fixed labels and counts leave this process."""
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import ast
import base64
import os
from pathlib import Path
import re
import sys
import uuid

import grpc

# Resolve the exact reviewed CA-proof2 topology, scanner and their transitive helpers.
sys.path.insert(0, str(Path(os.environ["GITHUB_WORKSPACE"]) / "proof-fixtures/crates/etd-testkit/tests/tier3"))

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from batch_a_key_netns import local_topology
from batch_a_keys import (KeyLeak, check, fixture_configuration, local_port, peer, representations,
                          scan_journal, scan_log_files, sentinel_self_test)
from service import Service, require_runner
from cde_rpc import Instance, METADATA, connection, error_bytes, pb, require, wait
import cde_rows


def keys():
    def encode(value):
        return base64.b64encode(value).decode("ascii")
    result = []
    for _ in range(3):
        private = X25519PrivateKey.generate()
        result.append({"private": encode(private.private_bytes_raw()),
                       "public": encode(private.public_key().public_bytes_raw())})
    return result


class Scanner:
    def __init__(self, patterns):
        self.patterns = patterns
        self.records = Counter()
        self.sizes = Counter()
        self.attempts = Counter()
        self.journal = []

    def check(self, name, data):
        check(data, self.patterns, name)
        self.records[name] += 1
        self.sizes[name] += len(data)
        self.attempts[name] += 1

    def capture(self, instance, service):
        snapshot = instance.snapshot()
        instance.call("GetReclaimReport", pb.GetReclaimReportRequest())
        for owner in ("", instance.id):
            name = "host-stream" if not owner else "instance-stream"
            self.attempts[name] += 1
            for line in instance.client.StreamLogs(pb.StreamLogsRequest(instance_id=owner, tail_lines=256),
                                                    metadata=METADATA, timeout=10):
                self.check(name, line.SerializeToString())
        cursor = instance.event_cursor
        if cursor.stream_id != snapshot.cursor.stream_id:
            cursor = pb.EventCursor(stream_id=snapshot.cursor.stream_id, seq=0)
        if cursor.seq < snapshot.cursor.seq:
            events = instance.client.Subscribe(pb.SubscribeRequest(after=cursor), metadata=METADATA, timeout=10)
            try:
                for event in events:
                    self.check("events", event.SerializeToString())
                    require(not event.HasField("resync_required"), "event-scan-gap")
                    instance.event_cursor = event.cursor
                    if event.cursor.seq >= snapshot.cursor.seq:
                        break
            finally:
                events.cancel()
        for command in ("status", "reclaim-report"):
            self.check("ctl-" + command, service.call(service.client, "--json", command).encode())
        for name, paths in (("host-files", service.state.glob("host.log*")),
                            ("epoch-logs", service.runtime.rglob("*.log*"))):
            files, size = scan_log_files(paths, self.patterns, name)
            self.records[name] += files
            self.sizes[name] += size
            self.attempts[name] += 1
        scan_journal(self.patterns, "sample", self.journal)
        require(self.journal[-1][2] > 0, "empty-journal")

    def report(self):
        for source in sorted(self.attempts):
            print(f"scan source={source} samples={self.attempts[source]} records={self.records[source]}"
                  f" bytes={self.sizes[source]} hits=0", flush=True)
        print("scan source=journald samples=" + str(len(self.journal)) + " records=" + str(sum(r[1] for r in self.journal))
              + " bytes=" + str(sum(r[2] for r in self.journal)) + " hits=0", flush=True)
        require(self.records["events"] > 0 and self.records["host-files"] > 0, "missing-product-source")
        # Empty sources count only after successful collection. Keyed epochs
        # disable file logging; the two stream tails can be empty on a quiet host.
        require(all(self.attempts[s] for s in ("host-stream", "instance-stream", "epoch-logs")), "missing-stream")



def run(row):
    require_runner()
    require(sys.platform == "linux" and os.environ.get("GITHUB_REF_NAME") == "wbs/CDE-proof", "proof-scope")
    sentinel_self_test()
    material = keys()
    secret = uuid.uuid4().hex + uuid.uuid4().hex
    plain_trace = row == "log_level_plain"
    scanner = Scanner(representations([] if plain_trace else material, secret))
    port = local_port()
    config, peer_key, peer_secret, grants = fixture_configuration(
        "own_keys", material, secret, port, "198.51.100.2")
    spec = pb.NetworkSpec(display_name="CDE proof", network_name=config["network_name"], network_secret=secret,
                          hostname="cde-baseline", ipv4_cidr=config["ipv4_cidr"], no_listener=True,
                          flags=pb.NetworkFlags(disable_ipv6=True, disable_udp_hole_punching=True))
    spec.peers.extend(config["peers"])
    if plain_trace:
        peer_key = None
        config.pop("secure_mode")
    else:
        spec.secure_mode.own_keys.private_key = material[0]["private"]
        spec.secure_mode.own_keys.public_key = material[0]["public"]
    for field in ("stun_servers", "stun_servers_v6", "tcp_stun_servers"):
        getattr(spec, field).SetInParent()
    service = Service()
    stage = "netns"
    # Shared fixtures have verbose failure diagnostics. Keep them out of CI.
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            with service.installed(), local_topology() as namespace:
                stage = "peer"
                with peer(config, peer_key, peer_secret, grants, port, namespace=namespace,
                          address="198.51.100.2") as fixture, connection() as client:
                    stage = "start"
                    instance = Instance(client, scanner.check)
                    stage = "apply"
                    prior = instance.apply(spec, pb.DESIRED_RUNNING)
                    try:
                        stage = "ready"
                        status = instance.ready()
                        instance.call("GetReceipt", pb.GetReceiptRequest(request_id=prior.request_id))
                        stage = "peer-connect"
                        wait("connected-peer", lambda: len(cde_rows.nodes(instance, status.epoch)) > 1)
                        capture = lambda: scanner.capture(instance, service)
                        stage = "pre-scan"
                        capture()
                        stage = row
                        if row == "diagnostics":
                            from cde_diagnostics import diagnostics
                            diagnostics(instance, spec, status, service, capture)
                        elif plain_trace:
                            epoch = cde_rows.log_level(instance, spec, status, service, capture)
                            def trace_output():
                                lines = instance.client.StreamLogs(pb.StreamLogsRequest(instance_id=instance.id, tail_lines=256),
                                                                   metadata=METADATA, timeout=10)
                                for line in lines:
                                    if line.instance_id == instance.id and line.epoch == epoch and line.text:
                                        scanner.check("trace-instance-stream", line.SerializeToString())
                                directory = service.runtime / instance.id / str(epoch)
                                count, size = scan_log_files(directory.glob("*.log*"), scanner.patterns, "trace-epoch-files")
                                scanner.attempts["trace-epoch-files"] += 1
                                scanner.records["trace-epoch-files"] += count
                                scanner.sizes["trace-epoch-files"] += size
                                return scanner.records["trace-instance-stream"] and size
                            try:
                                wait("trace-output-present", trace_output, timeout=15)
                            except AssertionError:
                                for name in ("trace-instance-stream", "trace-epoch-files"):
                                    print(f"trace-observation source={name} records={scanner.records[name]}"
                                          f" bytes={scanner.sizes[name]}", file=sys.__stdout__, flush=True)
                                raise
                        elif row in ("portable", "live_changes"):
                            observe = cde_rows.peer_observer(namespace, fixture, instance)
                            getattr(cde_rows, row)(instance, spec, status, service, capture, observe)
                        else:
                            getattr(cde_rows, row)(instance, spec, status, service, capture)
                    finally:
                        stage_before_cleanup = stage
                        stage = "cleanup"
                        instance.stop()
                        require(not list(service.runtime.rglob("config.toml")), "residual-configuration")
                        scanner.capture(instance, service)
                        stage = stage_before_cleanup
            scan_journal(scanner.patterns, "post-uninstall", scanner.journal)
            require(scanner.journal[-1][2] > 0, "empty-post-uninstall-journal")
        scanner.report()
        print("PASS row=" + row + " cleanup=verified", flush=True)
    except KeyLeak as failure:
        print("FAIL row=" + row + " stage=" + stage + " sink=" + failure.sink + " hits=" + str(failure.hits))
        return 1
    except Exception as failure:
        # Print only labels authored in this harness, never fixture output/RPC text.
        import traceback
        while failure is not None:
            frames = traceback.extract_tb(failure.__traceback__)
            tail = frames[-1]
            origin = next((f for f in reversed(frames) if Path(f.filename).name.startswith("cde_")), tail)
            label = failure.args[0] if isinstance(failure, AssertionError) and failure.args else ""
            known = Path(tail.filename).name in ("cde_rpc.py", "cde_diagnostics.py") and isinstance(label, str) and re.fullmatch("[a-z0-9-]{1,64}", label)
            info = f"source={Path(tail.filename).name}:{tail.lineno} caller={Path(origin.filename).name}:{origin.lineno}"
            if isinstance(failure, grpc.RpcError):
                for data in error_bytes(failure):
                    scanner.check("rpc-errors", data)
                detail = dict(failure.trailing_metadata() or ()).get("grpc-status-details-bin", b"")
                info += " rpc=" + failure.code().name + " method=" + getattr(failure, "cde_method", "stream")
                for category in ("rst_stream", "http2", "http/2", "http status", "deserialize", "serialize", "metadata",
                                 "authority", "connect", "hpack", "protocol", "content-type", "compression", "header"):
                    if category in (failure.details() or "").lower():
                        info += " transport=" + category
                if detail:
                    info += " contract_code=" + str(pb.ErrorDetail.FromString(detail).code)
            if isinstance(label, str) and label.startswith("pre-install to post-uninstall differences: native="):
                native, files = label.split("native=", 1)[1].split(", installed=", 1)
                kinds = Counter(k for k, _ in ast.literal_eval(native))
                for kind in ("process", "service", "firewall", "address", "route", "interface", "listener"):
                    info += f" {kind}_delta={kinds[kind]}"
                info += " native_delta=" + str(sum(kinds.values())) + " files_delta=" + str(len(ast.literal_eval(files)))
            print(f"FAIL row={row} stage={stage} {info} error={type(failure).__name__}"
                  + (" check=" + label if known else ""), flush=True)
            failure = failure.__context__
        return 1
    return 0


if __name__ == "__main__":
    try:
        result = run(sys.argv[1])
        if result == 0 and sys.argv[1] == "log_level":
            result = run("log_level_plain")
    except Exception as final_error:
        # Last resort: keep chained exceptions and captured command output private.
        print("FAIL proof-infrastructure error=" + type(final_error).__name__, flush=True)
        result = 1
    raise SystemExit(result)
