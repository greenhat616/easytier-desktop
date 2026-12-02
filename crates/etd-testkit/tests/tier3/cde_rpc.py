"""Installed Linux service RPCs used by the manually dispatched CDE proof."""
from contextlib import contextmanager
import time
import uuid

import grpc
from etd.v1 import host_pb2 as pb, host_pb2_grpc

METADATA = (("etd-contract-version", "1.2"),)
SOCKET = "unix:///run/easytier-desk/host.sock"


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def wait(label, observe, timeout=75):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = observe()
        if result:
            return result
        time.sleep(0.25)
    raise AssertionError(label)


@contextmanager
def connection():
    options = (("grpc.use_local_subchannel_pool", 1),)
    with grpc.insecure_channel(SOCKET, options=options) as channel:
        yield host_pb2_grpc.HostServiceStub(channel)


class Instance:
    def __init__(self, client, scanner):
        self.client = client
        self.scan = scanner
        self.id = str(uuid.uuid4())
        welcome = self.call("Handshake", pb.Hello(major=1, minor=2, client_kind=pb.CLIENT_KIND_CLI))
        require(welcome.role == 3 and welcome.host_mode == pb.HOST_MODE_SERVICE, "installed-admin")
        self.caps = sorted({row for row in welcome.capabilities if row.startswith("config.")})

    def call(self, method, request):
        response = getattr(self.client, method)(request, metadata=METADATA, timeout=15)
        self.scan(method, response.SerializeToString())
        return response

    def snapshot(self):
        return self.call("Snapshot", pb.SnapshotRequest())

    def header(self):
        return pb.MutationHeader(expected_revision=self.snapshot().revision, request_id=str(uuid.uuid4()))

    def view(self):
        return next(v for v in self.snapshot().instances if v.desired.instance_id == self.id)

    def ready(self, after=0):
        def observed():
            status = self.view().status
            if (status.epoch > after and status.management == pb.MANAGEMENT_ACCESS_AVAILABLE
                    and status.state in (pb.INSTANCE_STATE_READY_BASIC, pb.INSTANCE_STATE_READY_FULL)):
                return status
        return wait("ready-epoch", observed)

    def apply(self, spec, desired):
        request = pb.ApplyRequest(header=self.header(), spec=spec, desired=desired,
                                  instance_id=self.id, understood_config_capabilities=self.caps)
        return self.call("Apply", request).receipt

    def set_desired(self, desired):
        self.call("SetDesired", pb.SetDesiredRequest(header=self.header(), instance_id=self.id, desired=desired))

    def stop(self):
        self.set_desired(pb.DESIRED_STOPPED)
        def closed():
            view = self.view()
            return view.status.state == pb.INSTANCE_STATE_STOPPED and view.status.open_residues == 0
        wait("closed-generation", closed)

    def validate(self, spec):
        request = pb.ValidateApplyRequest(instance_id=self.id, spec=spec,
            understood_config_capabilities=self.caps, expected_revision=self.snapshot().revision)
        return self.call("ValidateApply", request)

    def live(self, spec, epoch):
        change = pb.ApplyRequest(header=self.header(), spec=spec, instance_id=self.id,
                                 understood_config_capabilities=self.caps)
        receipt = self.call("ApplyRuntime", pb.ApplyRuntimeRequest(proposed=change, expected_epoch=epoch)).receipt
        def settled():
            status = self.call("ChangeStatus", pb.ChangeStatusRequest(ticket=receipt.ticket))
            return status if status.state != pb.REALIZATION_PENDING else None
        return wait("runtime-settled", settled)

    def query(self, kind, epoch):
        return self.call("Query", pb.QueryRequest(instance_id=self.id, kind=kind, expected_epoch=epoch))

    def timeline(self, epoch, after=None):
        request = pb.StreamKernelEventsRequest(instance_id=self.id, expected_epoch=epoch)
        if after is not None:
            request.after.CopyFrom(after)
        stream = self.client.StreamKernelEvents(request, metadata=METADATA, timeout=20)
        try:
            item = next(stream)
            self.scan("kernel-timeline", item.SerializeToString())
            require(item.cursor.instance_id == self.id and item.cursor.epoch == epoch, "timeline-identity")
            return item
        finally:
            stream.cancel()
