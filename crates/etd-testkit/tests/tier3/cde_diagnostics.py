"""Exercise real Unix peer identities and bounded requests on independent HTTP/2 connections."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import ipaddress
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import threading

import grpc
from cde_rpc import METADATA, connection, error_bytes, pb, require


def samples(client, instance_id, epoch):
    for kind in (pb.QUERY_KIND_NODES, pb.QUERY_KIND_ROUTES, pb.QUERY_KIND_TRAFFIC):
        yield client.Query(pb.QueryRequest(instance_id=instance_id, expected_epoch=epoch, kind=kind),
                           metadata=METADATA, timeout=10)


def quota(instance_id, epoch, connections, errors):
    # Exactly one request above the documented capacity. No unbounded submitter.
    with ExitStack() as stack:
        clients = [stack.enter_context(connection()) for _ in range(connections)]
        for client in clients:
            client.Handshake(pb.Hello(major=1, minor=2), metadata=METADATA, timeout=5)
        count = 3 if connections == 1 else 9
        barrier = threading.Barrier(count)
        def sample(index):
            client = clients[(index // 2) % connections]
            barrier.wait(timeout=5)
            try:
                if index % 2 == 0:
                    result = client.Query(pb.QueryRequest(instance_id=instance_id, expected_epoch=epoch,
                                          kind=pb.QUERY_KIND_NODES), metadata=METADATA, timeout=12)
                    expected = "nodes"
                else:
                    result = client.QueryEndpoints(pb.EndpointQueryRequest(instance_id=instance_id, expected_epoch=epoch,
                                                   kind=pb.ENDPOINT_QUERY_KIND_LOCAL_NODE), metadata=METADATA, timeout=12)
                    expected = "local_node"
                require(result.epoch == epoch and result.WhichOneof("result") == expected, "quota-reply")
                return "accepted", result.SerializeToString()
            except grpc.RpcError as err:
                errors.extend(error_bytes(err))
                if err.code() != grpc.StatusCode.RESOURCE_EXHAUSTED:
                    raise
                detail = dict(err.trailing_metadata() or ()).get("grpc-status-details-bin", b"")
                require(pb.ErrorDetail.FromString(detail).code == pb.ERROR_CODE_INSTANCE_BUSY, "typed-quota")
                return "quota-refused", b""
        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(sample, range(count)))
        accepted = [data for state, data in results if state == "accepted"]
        require(len(accepted) == count - 1 and sum(state == "quota-refused" for state, _ in results) == 1,
                "quota-observation")
        return accepted


def worker(role, uid, gid, instance_id, epoch):
    require(os.geteuid() == uid and os.getegid() == gid and not os.getgroups(), "worker-identity")
    records, errors, quota_records = [], [], []
    with connection() as client:
        welcome = client.Handshake(pb.Hello(major=1, minor=2), metadata=METADATA, timeout=10)
        require(welcome.role == role, "transport-role")
        views = list(samples(client, instance_id, epoch))
        for view, branch in zip(views, ("nodes", "routes", "traffic"), strict=True):
            require(view.epoch == epoch and view.WhichOneof("result") == branch, "viewer-epoch")
            records.append(view.SerializeToString())
        require(any(node.ipv4_cidr.startswith("192.0.2.") for node in views[0].nodes.nodes), "virtual-address")
        peer_id = next(node.peer_id for node in views[0].nodes.nodes if not node.is_self)
        for kind in (pb.ENDPOINT_QUERY_KIND_LOCAL_NODE, pb.ENDPOINT_QUERY_KIND_CONNECTIONS,
                     pb.ENDPOINT_QUERY_KIND_PROXY_SESSIONS):
            req = pb.EndpointQueryRequest(instance_id=instance_id, expected_epoch=epoch, kind=kind)
            if kind == pb.ENDPOINT_QUERY_KIND_CONNECTIONS:
                req.peer_id = peer_id
            try:
                reply = client.QueryEndpoints(req, metadata=METADATA, timeout=12)
            except grpc.RpcError as err:
                errors.extend(error_bytes(err))
                require(role == 1 and err.code() == grpc.StatusCode.PERMISSION_DENIED, "viewer-denied")
            else:
                branch = {pb.ENDPOINT_QUERY_KIND_LOCAL_NODE: "local_node", pb.ENDPOINT_QUERY_KIND_CONNECTIONS: "connections",
                          pb.ENDPOINT_QUERY_KIND_PROXY_SESSIONS: "proxy_sessions"}[kind]
                require(role == 2 and reply.epoch == epoch and reply.WhichOneof("result") == branch, "control-endpoints")
                if kind == pb.ENDPOINT_QUERY_KIND_CONNECTIONS:
                    require(any(x.HasField("remote") and x.remote.ip == "198.51.100.2" and x.remote.port
                                for x in reply.connections.items), "control-remote")
                records.append(reply.SerializeToString())
        if role == 1:
            for view in views:
                clean = pb.QueryResponse()
                clean.CopyFrom(view)
                clean.DiscardUnknownFields()
                require(view.SerializeToString(deterministic=True) == clean.SerializeToString(deterministic=True),
                        "viewer-known-projection")
            for node in views[0].nodes.nodes:
                if node.ipv4_cidr:
                    require(ipaddress.ip_interface(node.ipv4_cidr).ip in ipaddress.ip_network("192.0.2.32/28"),
                            "viewer-overlay-only")
                require(all(tunnel.lower() == "tcp" for tunnel in node.tunnels), "viewer-transport-only")
            require(all(b"198.51.100." not in row and b"://" not in row for row in records), "viewer-endpoint-projection")
        else:
            quota_records.extend(quota(instance_id, epoch, 1, errors))
            quota_records.extend(quota(instance_id, epoch, 5, errors))
    # Only the parent reads this pipe; it scans and discards the response bytes.
    print(json.dumps([[base64.b64encode(rec).decode("ascii") for rec in group]
                      for group in (records, errors, quota_records)]))


def diagnostics(instance, spec, status, service, scan):
    original = instance.call("GetAllowList", pb.GetAllowListRequest()).entries
    subjects = [(pwd.getpwnam("nobody"), 1), (pwd.getpwnam("runner"), 2)]
    grants = [pb.AllowEntry(principal=pb.OsPrincipal(unix_uid=user.pw_uid), role=role,
                            display_name="CI role") for user, role in subjects]
    instance.call("SetAllowList", pb.SetAllowListRequest(header=instance.header(), entries=[*original, *grants]))
    by_role = {}
    try:
        for user, role in subjects:
            clients = Path(os.environ["CDE_ROLE_CLIENTS"])
            proc = subprocess.run([clients / "venv/bin/python", clients / "cde_diagnostics.py",
                    str(role), str(user.pw_uid), str(user.pw_gid), instance.id, str(status.epoch)],
                    cwd=clients, env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(clients),
                                      "PYTHONDONTWRITEBYTECODE": "1"},
                    user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                    capture_output=True, timeout=65)
            instance.scan("diagnostic-worker-stderr", proc.stderr)
            if proc.returncode != 0:
                marker = proc.stdout.strip()
                if re.fullmatch(rb"[a-z0-9-]{1,48}", marker):
                    require(False, ("viewer-" if role == 1 else "control-") + marker.decode("ascii"))
                require(False, "worker-exit")
            groups = [[base64.b64decode(encoded, validate=True) for encoded in group] for group in json.loads(proc.stdout)]
            by_role[role] = groups[0]
            for group, source in zip(groups, ("diagnostic-role-rpc", "rpc-errors", "quota-rpc"), strict=True):
                for data in group:
                    instance.scan(source, data)
        control = next(pb.QueryResponse.FromString(row) for row in by_role[2]
                       if pb.QueryResponse.FromString(row).WhichOneof("result") == "connections")
        endpoint = next(c.remote for c in control.connections.items if c.remote.ip == "198.51.100.2" and c.remote.port)
        wire = endpoint.SerializeToString()
        require(wire in control.SerializeToString(), "control-endpoint-sentinel")
        markers = (wire, endpoint.ip.encode(), str(endpoint.port).encode(), b"://")
        require(all(marker not in row for row in by_role[1] for marker in markers), "viewer-compared-to-control")
    finally:
        instance.call("SetAllowList", pb.SetAllowListRequest(header=instance.header(), entries=original))
    scan()


if __name__ == "__main__":
    try:
        worker(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]))
    except Exception as failure:
        if isinstance(failure, grpc.RpcError):
            # This pipe is captured and scanned by the parent, never logged.
            for data in error_bytes(failure):
                sys.stderr.buffer.write(data + b"\n")
            label = "rpc-" + failure.code().name.lower().replace("_", "-")
            detail = dict(failure.trailing_metadata() or ()).get("grpc-status-details-bin", b"")
            if detail:
                label += "-" + str(pb.ErrorDetail.FromString(detail).code)
        elif isinstance(failure, AssertionError):
            label = failure.args[0]
        else:
            label = "worker-" + type(failure).__name__.lower()
        print(label if isinstance(label, str) and re.fullmatch(r"[a-z0-9-]{1,48}", label) else "worker-failed")
        raise SystemExit(1) from None
