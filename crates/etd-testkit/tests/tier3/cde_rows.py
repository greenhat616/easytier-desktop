"""Functional assertions. Each row receives a fresh installed service and owned peer."""
from batch_a_keys import local_port
from cde_rpc import pb, require, wait


def nodes(instance, epoch):
    return instance.query(pb.QUERY_KIND_NODES, epoch).nodes.nodes


def hostname(instance, epoch):
    return next(node.hostname for node in nodes(instance, epoch) if node.is_self)


def live_changes(instance, spec, status, service, scan):
    epoch = status.epoch
    spec.hostname = "cde-live"
    require(instance.validate(spec).mode == pb.CHANGE_MODE_LIVE, "hostname-classification")
    require(instance.live(spec, epoch).state == pb.REALIZATION_VERIFIED, "hostname-verified")
    wait("hostname-kernel-readback", lambda: hostname(instance, epoch) == spec.hostname)
    port = local_port()
    forwarding = spec.port_forwards.add(protocol=pb.TRANSPORT_PROTOCOL_TCP, bind=f"127.0.0.1:{port}",
                                        destination="192.0.2.42:1681")
    require(instance.validate(spec).mode == pb.CHANGE_MODE_LIVE, "tcp-classification")
    require(instance.live(spec, epoch).state == pb.REALIZATION_VERIFIED, "tcp-verified")
    import psutil
    pids = {p.pid for p in psutil.process_iter(["exe"]) if p.info["exe"] == str(service.core)}
    require(any(c.status == psutil.CONN_LISTEN and c.pid in pids and c.laddr.port == port
                and c.laddr.ip == "127.0.0.1" for c in psutil.net_connections("tcp")), "tcp-kernel-owner")
    require(instance.view().status.epoch == epoch, "live-epoch-stable")
    forwarding.protocol = pb.TRANSPORT_PROTOCOL_UDP
    require(instance.validate(spec).mode == pb.CHANGE_MODE_RESTART, "udp-restart")
    forwarding.protocol = pb.TRANSPORT_PROTOCOL_TCP
    spec.mtu = 1340
    require(instance.validate(spec).mode == pb.CHANGE_MODE_RESTART, "mtu-restart")
    spec.mtu = 0
    # The release normalizes host names to 32 characters. This valid desired
    # value forces a real post-patch readback mismatch without a fault hook.
    spec.hostname = "cde-readback-" + "x" * 28
    require(instance.validate(spec).mode == pb.CHANGE_MODE_LIVE, "fallback-initially-live")
    failed = instance.live(spec, epoch)
    require(failed.state == pb.REALIZATION_NEEDS_RECONCILE, "failed-readback-recorded")
    next_epoch = instance.ready(after=epoch).epoch
    require(instance.view().desired.spec.hostname == spec.hostname, "saved-spec-preserved")
    wait("fallback-kernel-readback", lambda: hostname(instance, next_epoch) == spec.hostname[:32])
    scan()


def log_level(instance, spec, status, service, scan):
    before = status.epoch
    require(status.effective_console_log_level == pb.KERNEL_LOG_LEVEL_INFO, "initial-info")
    spec.console_log_level = pb.KERNEL_LOG_LEVEL_TRACE
    require(instance.validate(spec).mode == pb.CHANGE_MODE_DEFERRED_NEXT_EPOCH, "deferred-level")
    instance.apply(spec, pb.DESIRED_RUNNING)
    view = instance.view()
    require(view.desired.spec.console_log_level == pb.KERNEL_LOG_LEVEL_TRACE
            and view.status.epoch == before and view.status.effective_console_log_level == pb.KERNEL_LOG_LEVEL_INFO,
            "saved-trace-effective-info")
    scan()
    instance.stop()
    instance.set_desired(pb.DESIRED_RUNNING)
    current = instance.ready(after=before)
    require(current.effective_console_log_level == pb.KERNEL_LOG_LEVEL_TRACE, "trace-effective")
    import psutil
    matching = []
    for proc in psutil.process_iter(["exe", "cmdline"]):
        if proc.info["exe"] == str(service.core):
            args = proc.info["cmdline"] or []
            matching.append(any(pair == ("--console-log-level", "trace") for pair in zip(args, args[1:])))
    require(matching == [True], "trace-launch-confirmed")
    wait("trace-peer-active", lambda: len(nodes(instance, current.epoch)) >= 2)
    scan()


def portable(instance, spec, status, service, scan):
    instance.stop()
    require(not any(service.runtime.rglob("config.toml")), "stopped-config-clean")
    before = instance.snapshot().revision
    preview = instance.call("ImportToml", pb.ImportTomlRequest(instance_id=instance.id,
        expected_revision=before, toml='hostname = "cde-imported"\n'))
    require(preview.revision == before and list(preview.changed_paths) == ["hostname"]
            and instance.snapshot().revision == before, "import-preview-read-only")
    receipt = instance.call("CommitTomlImport", pb.CommitTomlImportRequest(instance_id=instance.id,
                            header=instance.header(), patch=preview.patch)).receipt
    require(receipt.revision > before and instance.view().status.state == pb.INSTANCE_STATE_STOPPED, "stopped-commit")
    exported = instance.call("ExportToml", pb.ExportTomlRequest(instance_id=instance.id, expected_revision=receipt.revision))
    require({"network_secret", "secure_mode"} <= set(exported.omitted_paths), "export-omissions")
    replay = instance.call("ImportToml", pb.ImportTomlRequest(instance_id=instance.id,
                            expected_revision=receipt.revision, toml=exported.toml))
    require(replay.patch.hostname == "cde-imported" and not replay.changed_paths, "export-roundtrip")
    instance.set_desired(pb.DESIRED_RUNNING)
    epoch = instance.ready(after=status.epoch).epoch
    wait("import-kernel-readback", lambda: hostname(instance, epoch) == "cde-imported")
    wait("import-authenticated-peer", lambda: any(not n.is_self and n.ipv4_cidr.split("/")[0] == "192.0.2.42"
                                                 for n in nodes(instance, epoch)))
    scan()


def timeline(instance, spec, status, service, scan):
    prior = instance.timeline(status.epoch)
    require(prior.HasField("event") and prior.event.kind != pb.TIMELINE_KIND_UNSPECIFIED, "kernel-event")
    scan()
    instance.stop()
    instance.set_desired(pb.DESIRED_RUNNING)
    epoch = instance.ready(after=status.epoch).epoch
    changed = instance.timeline(epoch, prior.cursor, pb.GAP_REASON_NEW_EPOCH)
    require(changed.cursor.stream_id == prior.cursor.stream_id, "new-epoch-stream")
    scan()
    service.stop()
    service.start()
    new = instance.ready(after=epoch)
    restarted = instance.timeline(new.epoch, changed.cursor, pb.GAP_REASON_HOST_RESTART)
    require(restarted.cursor.stream_id != changed.cursor.stream_id,
            "host-restart-gap")
    scan()
