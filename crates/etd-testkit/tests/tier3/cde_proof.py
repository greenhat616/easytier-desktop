"""Manual CI-only Linux service proof. Only fixed labels and counts leave this process."""
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import base64
import os
from pathlib import Path
import re
import sys
import uuid

# Resolve the exact reviewed CA-proof2 topology, scanner and their transitive helpers.
sys.path.insert(0, str(Path(os.environ["GITHUB_WORKSPACE"]) / "proof-fixtures/crates/etd-testkit/tests/tier3"))

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from batch_a_key_netns import local_topology
from batch_a_keys import (KeyLeak, check, fixture_configuration, local_port, peer, representations,
                          scan_journal, scan_log_files, sentinel_self_test)
from service import Service, require_runner
from cde_rpc import Instance, METADATA, connection, pb, require, wait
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
        self.bytes = 0
        self.journal = []

    def check(self, name, data):
        check(data, self.patterns, name)
        self.records[name] += 1
        self.bytes += len(data)

    def capture(self, instance, service):
        snapshot = instance.snapshot()
        instance.call("GetReclaimReport", pb.GetReclaimReportRequest())
        for owner in ("", instance.id):
            for line in instance.client.StreamLogs(pb.StreamLogsRequest(instance_id=owner, tail_lines=256),
                                                    metadata=METADATA, timeout=10):
                self.check("logs", line.SerializeToString())
        if snapshot.cursor.seq:
            cursor = pb.EventCursor(stream_id=snapshot.cursor.stream_id, seq=0)
            events = instance.client.Subscribe(pb.SubscribeRequest(after=cursor), metadata=METADATA, timeout=10)
            try:
                for event in events:
                    self.check("events", event.SerializeToString())
                    if event.cursor.seq >= snapshot.cursor.seq or event.HasField("resync_required"):
                        break
            finally:
                events.cancel()
        for command in ("status", "reclaim-report"):
            self.check("ctl-" + command, service.call(service.client, "--json", command).encode())
        for name, paths in (("host-files", service.state.glob("host.log*")),
                            ("epoch-logs", service.runtime.rglob("*.log*"))):
            files, size = scan_log_files(paths, self.patterns, name)
            self.records[name] += files
            self.bytes += size
        scan_journal(self.patterns, "sample", self.journal)
        require(self.journal[-1][2] > 0, "empty-journal")

    def report(self):
        print("scan observations=" + str(sum(self.records.values())) + " bytes=" + str(self.bytes)
              + " journal_samples=" + str(len(self.journal)) + " journal_bytes="
              + str(sum(row[2] for row in self.journal)) + " hits=0", flush=True)


def run(row):
    require_runner()
    require(sys.platform == "linux" and os.environ.get("GITHUB_REF_NAME") == "wbs/CDE-proof", "proof-scope")
    sentinel_self_test()
    material = keys()
    secret = uuid.uuid4().hex + uuid.uuid4().hex
    scanner = Scanner(representations(material, secret))
    port = local_port()
    config, peer_key, peer_secret, grants = fixture_configuration(
        "own_keys", material, secret, port, "198.51.100.2")
    spec = pb.NetworkSpec(display_name="CDE proof", network_name=config["network_name"], network_secret=secret,
                          hostname="cde-baseline", ipv4_cidr=config["ipv4_cidr"], no_listener=True,
                          flags=pb.NetworkFlags(disable_ipv6=True, disable_udp_hole_punching=True))
    spec.peers.extend(config["peers"])
    spec.secure_mode.own_keys.private_key = material[0]["private"]
    spec.secure_mode.own_keys.public_key = material[0]["public"]
    for field in ("stun_servers", "stun_servers_v6", "tcp_stun_servers"):
        getattr(spec, field).SetInParent()
    service = Service()
    stage = "netns"
    # Shared fixtures have verbose failure diagnostics. Keep them out of CI.
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            with local_topology() as namespace, service.installed():
                stage = "peer"
                with peer(config, peer_key, peer_secret, grants, port, namespace=namespace,
                          address="198.51.100.2"), connection() as client:
                    stage = "start"
                    instance = Instance(client, scanner.check)
                    prior = instance.apply(spec, pb.DESIRED_RUNNING)
                    try:
                        status = instance.ready()
                        instance.call("GetReceipt", pb.GetReceiptRequest(request_id=prior.request_id))
                        wait("connected-peer", lambda: len(cde_rows.nodes(instance, status.epoch)) > 1)
                        capture = lambda: scanner.capture(instance, service)
                        capture()
                        stage = row
                        if row == "diagnostics":
                            from cde_diagnostics import diagnostics
                            diagnostics(instance, spec, status, service, capture)
                        else:
                            getattr(cde_rows, row)(instance, spec, status, service, capture)
                    finally:
                        stage_before_cleanup = stage
                        stage = "cleanup"
                        instance.stop()
                        require(not list(service.runtime.rglob("config.toml")), "residual-configuration")
                        scanner.capture(instance, service)
                        stage = stage_before_cleanup
        scanner.report()
        print("PASS row=" + row + " cleanup=verified", flush=True)
    except KeyLeak as failure:
        print("FAIL row=" + row + " stage=" + stage + " sink=" + failure.sink + " hits=" + str(failure.hits))
        return 1
    except Exception as failure:
        # Print only labels authored in this harness, never fixture output/RPC text.
        import traceback
        tail = traceback.extract_tb(failure.__traceback__)[-1]
        location = Path(tail.filename).name
        label = failure.args[0] if isinstance(failure, AssertionError) and failure.args else ""
        known = location in ("cde_rpc.py", "cde_diagnostics.py") and isinstance(label, str) and re.fullmatch("[a-z0-9-]{1,64}", label)
        print(f"FAIL row={row} stage={stage} source={location}:{tail.lineno} error={type(failure).__name__}"
              + (" check=" + label if known else ""))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1]))
