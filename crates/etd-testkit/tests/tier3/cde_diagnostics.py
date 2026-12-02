"""Exercise real Unix peer identities and bounded requests on independent HTTP/2 connections."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import threading

import grpc
from cde_rpc import METADATA, connection, pb, require


def samples(client, instance_id, epoch):
    for kind in (pb.QUERY_KIND_NODES, pb.QUERY_KIND_ROUTES, pb.QUERY_KIND_TRAFFIC):
        yield client.Query(pb.QueryRequest(instance_id=instance_id, expected_epoch=epoch, kind=kind),
                           metadata=METADATA, timeout=10)


def quota(instance_id, epoch, connections):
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
                result = client.QueryEndpoints(pb.EndpointQueryRequest(instance_id=instance_id, expected_epoch=epoch,
                    kind=pb.ENDPOINT_QUERY_KIND_LOCAL_NODE), metadata=METADATA, timeout=12)
                return result.epoch == epoch
            except grpc.RpcError as err:
                if err.code() != grpc.StatusCode.RESOURCE_EXHAUSTED:
                    raise
                return False
        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(sample, range(count)))
        require(results.count(False) == 1 and results.count(True) == count - 1, "quota-observation")


def worker(role, uid, gid, instance_id, epoch):
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    records = []
    with connection() as client:
        welcome = client.Handshake(pb.Hello(major=1, minor=2), metadata=METADATA, timeout=10)
        require(welcome.role == role, "transport-role")
        views = list(samples(client, instance_id, epoch))
        for view in views:
            require(view.epoch == epoch, "viewer-epoch")
            records.append(view.SerializeToString())
        require(any(node.ipv4_cidr.startswith("192.0.2.") for node in views[0].nodes.nodes), "virtual-address")
        peer_id = next(node.peer_id for node in views[0].nodes.nodes if not node.is_self)
        for kind in (pb.ENDPOINT_QUERY_KIND_LOCAL_NODE, pb.ENDPOINT_QUERY_KIND_CONNECTIONS):
            req = pb.EndpointQueryRequest(instance_id=instance_id, expected_epoch=epoch, kind=kind)
            if kind == pb.ENDPOINT_QUERY_KIND_CONNECTIONS:
                req.peer_id = peer_id
            try:
                reply = client.QueryEndpoints(req, metadata=METADATA, timeout=12)
            except grpc.RpcError as err:
                require(role == 1 and err.code() == grpc.StatusCode.PERMISSION_DENIED, "viewer-denied")
            else:
                require(role == 2 and reply.epoch == epoch, "control-endpoints")
                if kind == pb.ENDPOINT_QUERY_KIND_CONNECTIONS:
                    require(any(x.HasField("remote") for x in reply.connections.items), "control-remote")
                records.append(reply.SerializeToString())
        if role == 1:
            require(all(b"198.51.100." not in row and b"tcp://" not in row for row in records), "viewer-endpoint-projection")
        else:
            quota(instance_id, epoch, 1)
            quota(instance_id, epoch, 5)
    # Only the parent reads this pipe; it scans and discards the response bytes.
    print(json.dumps([base64.b64encode(rec).decode("ascii") for rec in records]))


def diagnostics(instance, spec, status, service, scan):
    original = instance.call("GetAllowList", pb.GetAllowListRequest()).entries
    subjects = [(pwd.getpwnam("nobody"), 1), (pwd.getpwnam("runner"), 2)]
    grants = [pb.AllowEntry(principal=pb.OsPrincipal(unix_uid=user.pw_uid), role=role,
                            display_name="CI role") for user, role in subjects]
    instance.call("SetAllowList", pb.SetAllowListRequest(header=instance.header(), entries=[*original, *grants]))
    try:
        for user, role in subjects:
            proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), str(role), str(user.pw_uid),
                    str(user.pw_gid), instance.id, str(status.epoch)], capture_output=True, timeout=65)
            instance.scan("diagnostic-worker-stderr", proc.stderr)
            require(proc.returncode == 0, "viewer-role-probe" if role == 1 else "control-quota-probe")
            for encoded in json.loads(proc.stdout):
                instance.scan("diagnostic-role-rpc", base64.b64decode(encoded, validate=True))
    finally:
        instance.call("SetAllowList", pb.SetAllowListRequest(header=instance.header(), entries=original))
    scan()


if __name__ == "__main__":
    try:
        worker(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]))
    except Exception:
        raise SystemExit(1) from None
