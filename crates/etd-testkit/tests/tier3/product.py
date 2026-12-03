"""End-to-end regressions for an installed, unmodified service image."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
import uuid

from service import Desktop, Service, assert_driver_notice, command, eventually, require_runner
from consistency import (
    FirewallReadbackPending, UnpredictedChanges, adapter_defaults, check_closed, check_generation, installed_image,
    managed_service_changes, management_processes, record_windows_adapter, runner_noise, scope, system_policy_changes, tun_created,
)
from inventory import assert_exited, capture, digest, file_identity, native_application_id, native_interface_guid
import foreign


def spec():
    return {"display_name": "G2 service regression", "network_name": "g2-ci",
            "ipv4_cidr": "192.0.2.41/28", "no_listener": True,
            "flags": {"disable_ipv6": True, "disable_udp_hole_punching": True}}


@contextmanager
def foreign_runtime(service, instance):
    # The service owns its private runtime container and can sweep orphans
    # inside it. Give another installation its own adjacent state root and
    # the *same* instance/epoch path and retain its directory/file identity.
    parent = service.host.parent.parent if sys.platform == "darwin" else service.state.parent
    with tempfile.TemporaryDirectory(prefix="easytier-desk-g2-", dir=parent) as root:
        runtime = Path(root) / "run"
        path = runtime / instance / "1"
        path.mkdir(parents=True)
        marker = path / "marker"
        marker.write_bytes(uuid.uuid4().bytes)
        ident = file_identity(marker)
        yield runtime
        assert file_identity(marker) == ident, "foreign runtime file changed"


@contextmanager
def foreign_linux():
    # Fixtures exist before the generation. They never bind its endpoint or
    # acquire its interface identity, and none carries a product credential.
    device = "etd-g2-foreign"
    table = "etd_f_g2_foreign"
    with ExitStack() as stack:
        command("ip", "link", "add", device, "type", "dummy")
        stack.callback(command, "ip", "link", "del", device)
        command("ip", "link", "set", device, "up")
        command("ip", "route", "add", "198.51.100.241/32", "dev", device)
        command("resolvectl", "dns", device, "192.0.2.53")
        command("resolvectl", "domain", device, "~g2.invalid")
        command("nft", "add", "table", "inet", table)
        stack.callback(command, "nft", "delete", "table", "inet", table)
        unit = Path("/etc/systemd/system/easytier-desk-g2-foreign.service")
        stack.callback(command, "systemctl", "daemon-reload")
        with unit.open("x") as stream:
            stream.write("[Unit]\nDescription=G2 foreign fixture\n[Service]\nExecStart=/usr/bin/true\n")
        stack.callback(unit.unlink)
        command("systemctl", "daemon-reload")
        before = file_identity(unit)
        yield {("interface", device), ("route", device), ("resolver", device),
               ("firewall", "inet/" + table), ("service", unit.name), ("service", str(unit))}
        assert file_identity(unit) == before


def assert_foreign(base, other, keys):
    for key in keys:
        assert key in base.rows, f"foreign fixture was never observed: {key}"
        assert other.rows.get(key) == base.rows[key], f"foreign fixture changed: {key}"


def wait_for_firewall_readback(service, instance, epoch):
    if os.name != "nt":
        return
    # Program rules are read back asynchronously after basic readiness.
    # Wait for the ledger, then check each credential against the native rule.
    expected_scopes = (scope(instance, epoch), {"core_binary": {"sha256": os.environ["ETD_G2_SHA"]}})
    kinds = {"win.firewall_rule", "win.program_firewall_rule"}
    def read():
        return [(r["kind"], r["state"], bool((r.get("observation") or {}).get("credential")))
                for r in service.effects() if r["scope"] in expected_scopes and r["kind"] in kinds]
    def settled(rows):
        if any(state in ("conflict", "candidate", "quarantined") for _, state, _ in rows):
            raise AssertionError(f"firewall credential readback stopped: {rows}")
        return {kind for kind, _, _ in rows} == kinds and all(
            state == "applied" and credential for _, state, credential in rows)
    eventually("firewall rule credentials", read, settled, timeout=240)


def inventory_case():
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        before = capture(root, [])
        epoch = root / "etd-g2-foreign" / "42"
        epoch.mkdir(parents=True)
        natives = {"linux": foreign_linux, "darwin": foreign.macos, "win32": foreign.windows}
        keys = stack.enter_context(natives[sys.platform]())
        image, process_key = stack.enter_context(foreign.idle_process())
        keys.update({("runtime", str(epoch)), process_key})
        observed = capture(root, [image])
        assert keys <= before.delta(observed), f"fixture invisible to inventory: {keys - before.delta(observed)}"
        assert_foreign(observed, capture(root, [image]), keys)
        for kind, count in observed.counts().items():
            print(f"{kind}: {count} native entries, {sum(key[0] == kind for key in keys)} stable fixtures")


def recovery_fixtures(service, instance, stack, native_keys=None):
    other_runtime = stack.enter_context(foreign_runtime(service, instance))
    natives = {"linux": foreign_linux, "darwin": foreign.macos, "win32": foreign.windows}
    keys = (stack.enter_context(natives[sys.platform]()) if native_keys is None
            else set(native_keys))
    foreign_image, process_key = stack.enter_context(foreign.idle_process())
    keys.add(process_key)
    def inventory():
        snapshot = service.inventory([foreign_image], [other_runtime])
        marker = other_runtime / instance / "1" / "marker"
        if marker.is_file():
            snapshot.put("runtime", marker, file_identity(marker))
        return snapshot
    return inventory, keys


def recovery(with_fixtures=True, *, configuration=None, verify_configuration=None,
             replacement=None, verify_replacement=None, request_id=None, verify_output=None,
             prepare_generation=None, apply=None, replacements=(), after_stop=None,
             revision_moves=False, verify_stopped=None):
    """`apply(spec, instance, request, revision)` replaces `etd-ctl apply` for
    rows it cannot express; `replacements` are further (spec, verify) pairs
    after `replacement`; `after_stop(service, instance)` runs once the last
    generation is stopped and closed, and must leave the instance so. If it
    starts another generation, it can yield its ready view for the same native
    and foreign-object checks before finishing its own stop and closure checks.
    `revision_moves`: a durable operation besides Apply (a portal claim)
    advances the ledger revision; a replay still returns the same receipt.
    `verify_stopped(service, instance)` checks the stopped instance before `after_stop`."""
    service = Service()
    apply = apply or service.apply
    stages = ([(replacement, verify_replacement)] if replacement is not None else []) + list(replacements)
    instance = str(uuid.uuid4())
    request = request_id or str(uuid.uuid4())
    with ExitStack() as lifetime:
        # PF can retain an empty namespace when a fixture closes. Keep the
        # independent foreign anchor alive across the complete product
        # install/uninstall comparison; never exempt its native state.
        native_keys = (lifetime.enter_context(foreign.macos())
                       if with_fixtures and configuration is not None and sys.platform == "darwin"
                       else None)
        lifetime.enter_context(service.installed(fixture_tunnel=with_fixtures and os.name == "nt"))
        stack = lifetime.enter_context(ExitStack())
        inventory, keys = (recovery_fixtures(service, instance, stack, native_keys) if with_fixtures
                           else (service.inventory, set()))
        baseline = inventory()
        service.settle_workers(baseline, baseline)
        differences = []
        generation_processes = set()
        def verify_generation(snapshot, view, verify=verify_configuration):
            end = time.monotonic() + 240
            while True:
                cores = [(int(k[1]), value[1]) for k, value in snapshot.rows.items()
                         if k[0] == "process" and installed_image(value) == service.core]
                assert len(cores) == 1, "expected exactly one installed kernel"
                pid, born = cores[0]
                generation_processes.add((pid, born))
                generation_processes.update(snapshot.descendants[pid])
                workers = management_processes(baseline, snapshot, service.host)
                service.workers_seen.update(workers)
                worker_keys = {("process", str(pid)) for pid, _ in workers}
                try:
                    verified = check_generation(baseline, snapshot, service.effects(), instance, view,
                                                service.adapter_indices, worker_keys)
                except FirewallReadbackPending:
                    # A shared Applied record can still carry the preceding
                    # epoch's rule ID while the fresh native policy is visible.
                    if time.monotonic() >= end:
                        raise
                    time.sleep(2)
                    snapshot = inventory()
                    continue
                except UnpredictedChanges as err:
                    # Finish both crashes; the accumulated difference fails below.
                    message = f"epoch {view['epoch']}: {err}"
                    print(message, flush=True)
                    differences.append(message)
                    return snapshot
                if verify is not None:
                    [name] = [key for kind, key in verified if kind == "interface"]
                    verify(service, instance, {**view, "interface_name": name}, snapshot)
                return snapshot
        keys.update(key for key in baseline.rows if key[0] == "runtime")
        revision = str(service.ctl("status")["revision"])
        desktop = Desktop(instance, request, revision, stack.enter_context(tempfile.TemporaryDirectory()))
        if prepare_generation is not None:
            prepare_generation()
        if configuration is None:
            with desktop.connected("apply"):
                receipt = eventually("durable commit", lambda: service.receipt(request), bool)
        else:
            receipt = apply(configuration, instance, request, revision)
        if verify_output is not None:
            verify_output(receipt)
        # Abrupt desktop exit after the durable request does not cancel launch.
        first = service.ready(instance)
        print(f"installed kernel ready: {first['state']} epoch={first['epoch']}", flush=True)
        wait_for_firewall_readback(service, instance, first["epoch"])
        after = verify_generation(inventory(), first)
        assert_foreign(baseline, after, keys)
        crash_targets = ()
        if with_fixtures:
            if configuration is None:
                with desktop.connected("hold"):
                    assert desktop.read("logs") > 0
                time.sleep(31)
                assert service.ready(instance)["epoch"] == first["epoch"], "client exit restarted service core"
            crash_targets = (service.core, service.host)
        for image in crash_targets:
            old_epoch = first["epoch"]
            old_dir = service.runtime / instance / str(old_epoch)
            if prepare_generation is not None:
                prepare_generation()
            old_pid = service.crash_installed(image)
            first = service.ready(instance, after=old_epoch)
            service.verify_bundle()
            wait_for_firewall_readback(service, instance, first["epoch"])
            after = inventory()
            check_closed(service, instance, old_epoch)
            assert_exited(generation_processes)
            generation_processes.clear()
            assert not old_dir.exists(), f"old generation directory remains: {old_dir}"
            # Verify the old host identity exited even if its PID was reused.
            # Compare the next generation against the replacement host.
            if image == service.host:
                prior = [k for k,v in baseline.rows.items()
                         if k[0] == "process" and installed_image(v) == service.host]
                current = [k for k,v in after.rows.items()
                           if k[0] == "process" and installed_image(v) == service.host]
                assert len(prior) == len(current) == 1
                assert_exited({(old_pid, baseline.rows[prior[0]][1])})
                del baseline.rows[prior[0]]
                baseline.rows[current[0]] = after.rows[current[0]]
                assert int(prior[0][1]) == old_pid
            after = verify_generation(after, first)
            assert_foreign(baseline, after, keys)
            # Replay the very first request across both restarts. Ticket,
            # revision and acceptance time must still be identical.
            if configuration is None:
                assert desktop.read("receipt") == desktop.read("replay") == receipt
            else:
                replay = apply(configuration, instance, request, revision)
                if verify_output is not None:
                    verify_output(replay)
                assert replay == receipt
            status = service.ctl("status")
            assert len(status["instances"]) == 1
            assert revision_moves or status["revision"] == receipt["revision"]
        for next_spec, verify_next in stages:
            old_epoch = first["epoch"]
            old_dir = service.runtime / instance / str(old_epoch)
            replacement_revision = str(service.ctl("status")["revision"])
            replacement_receipt = apply(next_spec, instance, str(uuid.uuid4()), replacement_revision)
            if verify_output is not None:
                verify_output(replacement_receipt)
            first = service.ready(instance, after=old_epoch)
            wait_for_firewall_readback(service, instance, first["epoch"])
            check_closed(service, instance, old_epoch)
            assert_exited(generation_processes)
            generation_processes.clear()
            assert not old_dir.exists(), "old generation directory remains after replacement"
            after = verify_generation(inventory(), first, verify_next)
            assert_foreign(baseline, after, keys)
        stop_receipt = service.ctl("stop", instance)
        if verify_output is not None:
            verify_output(stop_receipt)
        eventually("stopped instance", lambda: service.view(instance),
                   lambda status: status.get("state") == "stopped",
                   timeout=240 if os.name == "nt" else 75)
        check_closed(service, instance, first["epoch"])
        if verify_stopped:
            verify_stopped(service, instance)
        if after_stop is not None:
            for running in after_stop(service, instance) or ():
                wait_for_firewall_readback(service, instance, running["epoch"])
                after = verify_generation(inventory(), running, verify=None)
                assert_foreign(baseline, after, keys)
        stopped = inventory()
        assert_exited(generation_processes)
        service.settle_workers(baseline, stopped)
        assert_foreign(baseline, stopped, keys)
        remaining = baseline.delta(stopped) - managed_service_changes(baseline, stopped)
        remaining -= runner_noise(baseline, stopped) | tun_created(baseline, stopped)
        remaining -= adapter_defaults(baseline, stopped, service.adapter_indices)
        if os.name == "nt":
            for path, guid in stopped.signature_profiles.items():
                if ("registry", path) in remaining:
                    print(f"after stop: changed NLA signature {path} points to profile {guid}", flush=True)
            records = service.effects()
            program_rules = {("firewall", "policy/" + json.loads(r["observation"]["credential"]["value"])["id"])
                             for r in records if "core_binary" in r["scope"]
                             and r["kind"] == "win.program_firewall_rule" and r["state"] == "applied"}
            assert len(program_rules) == 2 and program_rules <= remaining
            # The last active snapshot verified the two native IDs, programs,
            # directions and rule groups against this installed core's ledger.
            assert_foreign(after, stopped, program_rules)
            directions = set()
            for key in program_rules:
                _, group, direction, action, enabled, image, _ = stopped.rows[key]
                assert group == "EasyTier" and enabled == "True" and action == "Allow"
                assert Path(image).samefile(service.core)
                directions.add(direction)
            assert directions == {"Inbound", "Outbound"}
            remaining -= program_rules
            remaining -= system_policy_changes(baseline, stopped, "stopped", native_application_id(service.core),
                                               fixture_tunnel=with_fixtures)
            for key in remaining.copy():
                if key[0] == "service" and key[1] in ("wintun", "windivert"):
                    assert any(r["scope"] == "product" and r["state"] != "reclaimed"
                               and r["key"].get("name", "").lower() == key[1] for r in records)
                    remaining.remove(key)
        if remaining:
            message = f"unreclaimed native objects or changed baseline: {sorted(remaining)}"
            print(message, flush=True)
            differences.append(message)
        if os.name == "nt":
            verify_shared_driver_purge(service, baseline, stopped, inventory, keys, program_rules)
        assert not differences, "\n".join(differences)


def verify_shared_driver_purge(service, baseline, stopped, inventory, foreign_keys, program_rules):
    names = {name for name in ("wintun", "windivert")
             if ("service", name) not in baseline.rows and ("service", name) in stopped.rows}
    assert "wintun" in names, "the real kernel did not load its TUN driver"
    # Shared drivers stay installed by design; record them before any check
    # below can fail, so the uninstall comparison never reports them instead.
    service.retained_drivers = {name: stopped.rows["service", name] for name in names}
    interfaces = {name: native_interface_guid(stopped.rows[kind, name]["index"])
                  for kind, name in foreign_keys if kind == "interface"}
    prior = service.ctl("reclaim-report")
    assert not prior["conflicts"]
    swept = {}
    for candidate in prior["candidates"]:
        print(f"before offline purge: candidate {candidate['kind']} "
              f"{candidate['origin']} {candidate['identity']}", flush=True)
        assert candidate["kind"] == "win.tun" and candidate["origin"] == "prefix_match"
        match = re.fullmatch(r"interface (\S+) (\{.+\})", candidate["identity"])
        assert match and match[1] not in swept, "ambiguous swept interface"
        swept[match[1]] = uuid.UUID(match[2].strip("{}"))
    assert swept == interfaces, "swept candidates differ from the native foreign interface identities"
    service.stop()
    result = command(service.installer, "reclaim", "--all", "--purge", check=False, timeout=240)
    report = re.search(r"^Reclaim: (\d+) generations, (\d+) candidates, (\d+) conflicts\s*$",
                       result.stdout, re.M)
    print(f"standalone purge exit={result.returncode}, "
          f"report={report[0].strip() if report else 'missing'}", flush=True)
    for line in result.stdout.splitlines():
        if line.strip().startswith("left in place: shared driver service "):
            print(line.strip(), flush=True)
    open_rows = [r for r in service.effects() if r["state"] != "reclaimed"]
    print(f"open ledger effects after offline purge: {[(r['kind'], r['state']) for r in open_rows]}", flush=True)
    if interfaces:
        assert all(r["kind"] == "driver" and r["scope"] == "product" and r["state"] == "candidate"
                   for r in open_rows), "unexpected open effects after blocked purge"
        assert {r["key"]["name"].lower() for r in open_rows} == names
    else:
        assert not open_rows, "completed purge left open ledger effects"
    after = inventory()
    kept = {("service", name) for name in names
            if after.rows.get(("service", name)) == stopped.rows["service", name]}
    assert len(kept) == len(names), "purge changed a retained shared driver registration"
    assert_foreign(baseline, after, foreign_keys)
    assert not program_rules & after.rows.keys(), "CoreBinary firewall rules survived purge"
    delta = baseline.delta(after) - managed_service_changes(baseline, after)
    delta -= runner_noise(baseline, after) | kept
    delta -= adapter_defaults(baseline, after, service.adapter_indices)
    delta -= system_policy_changes(baseline, after, "purged", fixture_tunnel=bool(interfaces))
    # The installed baseline included a running host. Purge is an offline
    # command, so that exact host identity must now have exited.
    hosts = [k for k, v in baseline.rows.items() if k[0] == "process" and installed_image(v) == service.host]
    assert len(hosts) == 1 and hosts[0] not in after.rows
    delta.remove(hosts[0])
    if delta:
        print(f"post-purge native differences: {sorted(delta)}", flush=True)
    assert report and int(report[2]) == len(names) + len(interfaces) and int(report[3]) == 0
    if interfaces:
        # The same-prefix tunnel belongs to the fixture. Purge cannot
        # declare completion while this non-driver candidate is present.
        assert result.returncode and "reclaim incomplete" in result.stderr
        for name, guid in interfaces.items():
            assert native_interface_guid(after.rows["interface", name]["index"]) == guid
    else:
        assert result.returncode == 0, f"standalone purge exited {result.returncode}"
        assert_driver_notice(result.stdout, service.retained_drivers)
    assert not delta, f"post-purge native differences: {sorted(delta)}"


def driver_registration(name):
    import winreg
    def subtree(key):
        subkeys, values, _ = winreg.QueryInfoKey(key)
        entries = {}
        for i in range(values):
            field, value, kind = winreg.EnumValue(key, i)
            entries[field] = (kind, value)
        children = {}
        for i in range(subkeys):
            child_name = winreg.EnumKey(key, i)
            with winreg.OpenKey(key, child_name) as child:
                children[child_name] = subtree(child)
        return entries, children
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{name}") as key:
        registry = subtree(key)
    return registry, command("sc.exe", "sdshow", name).stdout, command("sc.exe", "query", name).stdout


@contextmanager
def disabled_drivers(service, with_images):
    names = {"wintun", "windivert"}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])))
        files = {}
        base = service.inventory()
        for name in names:
            assert ("service", name) not in base.rows, f"runner already owns {name}"
            image = directory / ("g2-" + name + ".sys")
            if with_images:
                # Inert bytes. Both SCM registrations are disabled and never started.
                image.write_bytes(b"G2 disabled driver fixture\x00" + uuid.uuid4().bytes)
                files[image] = file_identity(image)
            command("sc.exe", "create", name, "type=", "kernel", "start=", "disabled",
                    "binPath=", image)
            stack.callback(command, "sc.exe", "delete", name)
        foreign_state = service.inventory()
        registrations = {name: driver_registration(name) for name in names}
        for name in sorted(names):
            native = foreign_state.rows.get(("service", name))
            print(f"pre-existing driver {name}: {native}", flush=True)
            assert native and "DISABLED" in native and str(directory / ("g2-" + name + ".sys")) in native
        try:
            yield foreign_state
        finally:
            assert_foreign(foreign_state, service.inventory(), {("service", n) for n in names})
            assert {n: driver_registration(n) for n in names} == registrations, "foreign driver registration changed"
            assert all(file_identity(file) == identity for file, identity in files.items())
            print(f"foreign registrations and {len(files)} driver images preserved", flush=True)


def driver_conflict(through_uninstall=False):
    service = Service()
    with ExitStack() as stack:
        if through_uninstall:
            foreign_state = stack.enter_context(disabled_drivers(service, with_images=True))
        stack.enter_context(service.installed())
        if not through_uninstall:
            foreign_state = stack.enter_context(disabled_drivers(service, with_images=False))
        names = {"wintun", "windivert"}
        instance = str(uuid.uuid4())
        service.apply(spec(), instance, str(uuid.uuid4()), str(service.ctl("status")["revision"]))
        def conflicts():
            return {r["key"]["name"].lower() for r in service.effects()
                    if r["kind"] == "driver" and r["state"] == "conflict" and r["scope"] == "product"}
        try:
            eventually("pre-existing driver conflicts", conflicts, lambda found: found == names,
                       timeout=240)
        except AssertionError:
            service.report_effects(instance)
            raise
        print(f"SCM preflight conflicts recorded for {sorted(names)}", flush=True)
        service.ctl("stop", instance)
        if through_uninstall:
            report = service.ctl("reclaim-report")
            for c in report["candidates"]:
                print(f"before driver uninstall: candidate {c['kind']} {c['origin']} {c['identity']}", flush=True)
        service.stop()
        assert_foreign(foreign_state, service.inventory(), {("service", n) for n in names})
        if through_uninstall:
            assert conflicts() == names, "expected the foreign driver conflicts to reach uninstall"
            service.preexisting_drivers = {n: foreign_state.rows["service", n] for n in names}
            for effect in service.effects():
                if effect["kind"] == "driver" and effect["state"] == "conflict" and effect["scope"] == "product":
                    detail = (effect.get("observation") or {}).get("detail")
                    if detail and json.loads(detail).get("image_path"):
                        service.recorded_driver_images.add(effect["key"]["name"].lower())


def program_rule_conflict():
    service = Service()
    instance = str(uuid.uuid4())
    with service.installed(), ExitStack() as stack:
        rule_id = "G2-" + str(uuid.uuid4())
        display_name = f"EasyTier {service.core} (Inbound)"
        env = dict(os.environ, G2_RULE_ID=rule_id, G2_DISPLAY=display_name, G2_PROGRAM=str(service.core))
        def policy(script):
            command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference='Stop'; " + script, env=env)
        # A disabled rule has no packet-handling effect. Its ID belongs to
        # this fixture, and there is no prior product ownership record.
        policy("New-NetFirewallRule -Name $env:G2_RULE_ID -DisplayName $env:G2_DISPLAY "
               "-Group EasyTier -Direction Inbound -Action Block -Enabled False "
               "-Program $env:G2_PROGRAM | Out-Null")
        stack.callback(policy, "Remove-NetFirewallRule -Name $env:G2_RULE_ID")
        key = ("firewall", "policy/" + rule_id)
        baseline = service.inventory()
        assert key in baseline.rows and baseline.rows[key][0] == display_name
        service.apply(spec(), instance, str(uuid.uuid4()), str(service.ctl("status")["revision"]))
        refused = eventually("pre-existing program rule refusal", lambda: service.view(instance),
                             lambda v: v.get("state") == "gave_up", timeout=240)
        assert display_name.casefold() in refused["message"].casefold(), refused["message"]
        assert all(not r.get("observation") for r in service.effects() if r["kind"] == "process")
        after = service.inventory()
        assert_foreign(baseline, after, {key})
        assert not any(installed_image(v) == service.core for k, v in after.rows.items() if k[0] == "process")
        print("Installed host refused the unowned program rule; native rule configuration preserved.")


def magic_dns():
    service = Service()
    with service.installed(), ExitStack() as stack:
        directory = Path("/etc/resolver")
        if not directory.exists():
            directory.mkdir()
            stack.callback(directory.rmdir)
        for name in ("et.net", "etd-g2-foreign"):
            path = directory / name
            with path.open("xb") as file:
                file.write(b"# G2 foreign resolver\nnameserver 192.0.2.53\n")
            stack.callback(path.unlink)
        before = service.inventory()
        config = {**spec(), "magic_dns": True}
        result = service.apply(config, str(uuid.uuid4()), str(uuid.uuid4()),
                               str(service.ctl("status")["revision"]), check=False)
        assert result.returncode == 8, f"expected product refusal; got {result.returncode} {result.stderr}"
        detail = json.loads(result.stderr)["error"]
        assert detail["error_code"] == "feature_rejected" and "magic_dns" in detail["features"], detail
        after = service.inventory()
        assert_foreign(before, after, {k for k in before.rows if k[0] == "resolver"})
        assert not service.ctl("status")["instances"], "rejected config created an instance"
        print("Installed service rejected magic_dns; resolver bytes, device and inode preserved")


@contextmanager
def following_logs(service):
    received = Event()
    with subprocess.Popen([str(service.client), "logs", "--follow"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as follower:
        def drain():
            for _ in follower.stdout:
                received.set()

        reader = Thread(target=drain, daemon=True)
        reader.start()
        try:
            assert received.wait(30) and follower.poll() is None, "no connected log follower"
            yield follower
        finally:
            if follower.poll() is None:
                follower.kill()
            follower.wait(timeout=10)
            reader.join(timeout=10)


def stop_running():
    """SCM STOP while a network runs (topic#45): the host reports STOP_PENDING
    with a moving checkpoint and reaches STOPPED inside the uninstaller's 60 s
    wait; whatever its bounded shutdown left open is reclaimed by the next
    start, which runs the instance again. Teardown then uninstalls with the
    network running again."""
    service = Service()
    instance = str(uuid.uuid4())
    with service.installed(), ExitStack() as clients:
        baseline = service.inventory()
        def ready(after=0):
            view = service.ready(instance, after=after)
            live = service.inventory()
            tuns = [r for r in service.effects() if r["kind"] == "win.tun"
                    and r["scope"] == scope(instance, view["epoch"]) and r["state"] != "reclaimed"]
            assert len(tuns) == 1, "expected a single adapter record for the running generation"
            record_windows_adapter(baseline, live, tuns[0]["key"], view["interface_name"], service.adapter_indices)
            service.workers_seen.update(management_processes(baseline, live, service.host))
            return view

        service.apply(spec(), instance, str(uuid.uuid4()), str(service.ctl("status")["revision"]))
        first = ready()
        print(f"running before STOP: {first['state']} epoch={first['epoch']}", flush=True)
        offsets = {p: p.stat().st_size for p in service.state.glob("host.log*")}
        service.report_windows_state("before STOP with a running network")
        # A client still streaming from the host when the service stops
        # (opus msg#1535): the ledger must still close and the lock go.
        follower = clients.enter_context(following_logs(service))
        started = time.monotonic()
        service.call("sc.exe", "stop", "easytier-desk-host")
        checkpoints = []
        while True:
            text = command("sc.exe", "queryex", "easytier-desk-host", check=False).stdout
            elapsed = time.monotonic() - started
            if "STOPPED" in text:
                break
            if "STOP_PENDING" in text:
                found = re.search(r"CHECKPOINT\s*:\s*0x([0-9a-fA-F]+)", text)
                hint = re.search(r"WAIT_HINT\s*:\s*0x([0-9a-fA-F]+)", text)
                if found:
                    checkpoints.append((round(elapsed, 1), int(found.group(1), 16),
                                        int(hint.group(1), 16) if hint else 0))
            if elapsed > 58:
                service.report_windows_state("STOP overran 58 s")
                service.report_stop_logs(offsets)
                raise AssertionError(f"service did not stop within 58 s; pending={checkpoints}")
            time.sleep(0.5)
        print(f"STOP took {elapsed:.1f}s; STOP_PENDING (t, checkpoint, wait_hint ms): {checkpoints}",
              flush=True)
        service.report_windows_state("after STOP")
        service.report_stop_logs(offsets)
        try:
            follower.wait(timeout=30)
        except subprocess.TimeoutExpired:
            # The CLI may keep reconnecting; the host side is what is checked.
            print("note: etd-ctl logs --follow still running 30 s after STOPPED", flush=True)
        clients.close()
        stop_log = ""
        for path in sorted(service.state.glob("host.log*")):
            with path.open("rb") as host_log:
                host_log.seek(offsets.get(path, 0))
                stop_log += host_log.read().decode("utf-8", "replace")
        assert "host shutdown: ledger closed" in stop_log, "ledger not closed with a client streaming"
        assert "shutdown.lock_kept" not in stop_log, "host not quiescent with a client streaming"
        print("STOP with a log stream connected: ledger closed, lock released", flush=True)
        assert elapsed <= 50, f"stop exceeded the host's bound: {elapsed:.1f}s"
        if elapsed > 3:
            assert checkpoints, "a stop taking seconds reported no STOP_PENDING"
            values = [c for _, c, _ in checkpoints]
            assert values == sorted(values) and values[-1] >= 1, checkpoints
            assert all(h > 0 for _, _, h in checkpoints), checkpoints
        stopped = service.inventory()
        service.retained_drivers = {
            name: stopped.rows["service", name] for name in ("wintun", "windivert")
            if ("service", name) not in baseline.rows and ("service", name) in stopped.rows
        }
        # Next start: the self-check reclaims what the bounded stop left and
        # runs the instance again.
        service.start()
        again = ready(after=first["epoch"])
        check_closed(service, instance, first["epoch"])
        print(f"restarted: {again['state']} epoch={again['epoch']}", flush=True)
        # A plain instance stop runs the same generation reclaim: time it.
        offsets = {p: p.stat().st_size for p in service.state.glob("host.log*")}
        started = time.monotonic()
        service.ctl("stop", instance)
        eventually("stopped instance", lambda: service.view(instance),
                   lambda status: status.get("state") == "stopped", timeout=240)
        print(f"instance stop took {time.monotonic() - started:.1f}s", flush=True)
        service.report_stop_logs(offsets)
        check_closed(service, instance, again["epoch"])
        service.ctl("start", instance)
        ready(after=again["epoch"])
        # Teardown verifies uninstall with the network running again.


def upgrade_payload(service, directory):
    """This build as a new installation payload: a distinct image (appended
    bytes; on macOS an ad-hoc re-signature, since appended bytes break the
    code signature) and the bundled kernels beside it."""
    image = directory / service.installer.name
    shutil.copy2(service.installer, image)
    if sys.platform == "darwin":
        service.call("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", "etd-upgrade-ci", str(image))
    else:
        with image.open("ab") as data:
            data.write(b"\0etd-upgrade-ci-payload")
    if os.name != "nt":
        image.chmod(0o755)
    shutil.copytree(service.installer.parent / "cores", directory / "cores")
    return image


def upgrade_running():
    """etd-host upgrade with a network running (PK1): stopping the old host
    closes its generation, the new host image replays the instance as a new
    generation, and the machine matches that generation's records."""
    service = Service()
    instance = str(uuid.uuid4())
    with service.installed(), tempfile.TemporaryDirectory() as payload:
        baseline = service.inventory()
        service.settle_workers(baseline, baseline)
        service.apply(spec(), instance, str(uuid.uuid4()), str(service.ctl("status")["revision"]))
        first = service.ready(instance)
        print(f"running before upgrade: {first['state']} epoch={first['epoch']}", flush=True)
        image = upgrade_payload(service, Path(payload))
        assert digest(image) != digest(service.host), "the payload image must differ from the installed one"
        started = time.monotonic()
        output = service.call(image, "upgrade")
        print(f"upgrade took {time.monotonic() - started:.1f}s: {output.strip()}", flush=True)
        assert "service upgraded" in output, output
        assert digest(service.host) == digest(image), "installed image is not the payload's"
        for leftover in (service.host.with_suffix(".prev"), service.host.with_suffix(".new")):
            assert not leftover.exists(), f"upgrade left {leftover}"
        status = eventually("upgraded service self-check", lambda: service.ctl("status"),
                            lambda body: body["host"]["phase"] == "serving")
        assert status["host"]["mode"] == "service", status
        view = service.ready(instance, after=first["epoch"])
        check_closed(service, instance, first["epoch"])
        print(f"after upgrade: {view['state']} epoch={view['epoch']}", flush=True)
        # The host process is a new one, from the replaced image.
        snapshot = service.inventory()
        prior = [k for k, v in baseline.rows.items() if k[0] == "process" and installed_image(v) == service.host]
        current = [k for k, v in snapshot.rows.items() if k[0] == "process" and installed_image(v) == service.host]
        assert len(prior) == len(current) == 1 and prior != current, (prior, current)
        del baseline.rows[prior[0]]
        baseline.rows[current[0]] = snapshot.rows[current[0]]
        wait_for_firewall_readback(service, instance, view["epoch"])
        end = time.monotonic() + 240
        while True:
            snapshot = service.inventory()
            workers = management_processes(baseline, snapshot, service.host)
            service.workers_seen.update(workers)
            try:
                check_generation(baseline, snapshot, service.effects(), instance, view, service.adapter_indices,
                                 {("process", str(pid)) for pid, _ in workers})
            except FirewallReadbackPending:
                if time.monotonic() >= end:
                    raise
                time.sleep(2)
                continue
            except UnpredictedChanges as err:
                # A short-lived process outside the product's tree (seen: a
                # runner powershell.exe) is gone from the next snapshot; a
                # change the product made stays and fails at the deadline.
                if time.monotonic() >= end:
                    raise
                print(f"generation check again: {err}", flush=True)
                time.sleep(2)
                continue
            break
        print("upgrade with a running network: old generation closed, new generation matches its records",
              flush=True)
        service.ctl("stop", instance)
        eventually("stopped instance", lambda: service.view(instance),
                   lambda status: status.get("state") == "stopped", timeout=240 if os.name == "nt" else 75)
        check_closed(service, instance, view["epoch"])
        if os.name == "nt":
            # Shared drivers stay installed, as after any stopped network.
            stopped = service.inventory()
            service.retained_drivers = {
                name: stopped.rows["service", name] for name in ("wintun", "windivert")
                if ("service", name) not in baseline.rows and ("service", name) in stopped.rows
            }


if __name__ == "__main__":
    require_runner()
    {"recovery": recovery, "clean_install": lambda: recovery(with_fixtures=False),
     "magic_dns": magic_dns, "inventory": inventory_case,
     "driver_conflict": driver_conflict, "driver_uninstall": lambda: driver_conflict(through_uninstall=True),
     "program_rule_conflict": program_rule_conflict, "stop_running": stop_running,
     "upgrade_running": upgrade_running}[sys.argv[1]]()
