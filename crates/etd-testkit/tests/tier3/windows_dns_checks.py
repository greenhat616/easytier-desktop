"""System DNS observations on the disposable Windows service runner."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import socket
import time
import tomllib
import uuid
import winreg
from unittest.mock import patch

import psutil

from batch_a_keys import ProofFailure, require
from windows_overlay_q0 import FixtureFailure, PRODUCT, attempts, shell
from windows_wg_client import echo

RECOVERY = r"SOFTWARE\EasyTier\MagicDNS"
POLICIES = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
RESOLVER = "100.100.100.101"


def read_key(path):
    """Preserve values, types and immediate subkey names for comparisons."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            children, values, _ = winreg.QueryInfoKey(key)
            return ({name: (value, kind) for name, value, kind in
                     (winreg.EnumValue(key, i) for i in range(values))},
                    sorted(winreg.EnumKey(key, i) for i in range(children)))
    except FileNotFoundError:
        return None


def search_lists():
    entries = {}
    for protocol in ("Tcpip", "Tcpip6"):
        path = rf"SYSTEM\CurrentControlSet\Services\{protocol}\Parameters\Interfaces"
        for interface in read_key(path)[1]:
            row = read_key(path + "\\" + interface)
            if row and "SearchList" in row[0]:
                entries[protocol, interface.lower()] = row[0]["SearchList"]
    return entries


def effective(sample=None):
    # Convert each native address before JSON serialization. Windows
    # PowerShell can serialize an IPAddress as a property bag.
    rows = json.loads(shell(r"""
        $rows = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop | ForEach-Object {
            $policy = $_
            $types = @()
            $servers = @(foreach ($value in $policy.NameServers) {
                if ($null -eq $value) { $types += 'null'; continue }
                if ($value -is [ipaddress]) { $types += 'ip' }
                elseif ($value -is [string]) { $types += 'string' } else { $types += 'other' }
                foreach ($part in ([string]$value).Split(';')) {
                    $candidate = $part.Trim()
                    if (!$candidate) { continue }
                    $parsed = $null
                    if ([ipaddress]::TryParse($candidate, [ref]$parsed)) { $parsed.ToString() }
                    else { throw 'Unrecognized NRPT server address' }
                }
            })
            [pscustomobject]@{names=@($policy.Namespace); servers=@($servers | Sort-Object -Unique); types=$types}
        })
        ConvertTo-Json -InputObject $rows -Depth 4 -Compress
    """))
    if sample is not None:
        targets = {"etdproof.test", "etdzone.test", "et.net"}
        selected = [row for row in rows if any(n.lower().strip(".") in targets for n in row["names"] if n)]
        sample["empty_server_rows"] = sum(not row["servers"] for row in selected)
        sample["other_server_rows"] = sum(bool(row["servers"]) and row["servers"] != [RESOLVER] for row in selected)
        for kind in ("ip", "string", "other", "null"):
            sample["server_type_" + kind] = sum(row["types"].count(kind) for row in selected)
    return sorted((tuple(sorted(str(n).lower() for n in row["names"])), tuple(sorted(row["servers"])))
                  for row in rows)


def local_rules():
    root = read_key(POLICIES)
    return {guid: read_key(POLICIES + "\\" + guid) for guid in root[1]} if root else {}


def port_excluded():
    from inventory import command
    output = command("netsh.exe", "interface", "ipv4", "show", "excludedportrange", "protocol=tcp",
                     "store=active").stdout
    return any(int(first) <= 49813 <= int(last) for first, last in
               re.findall(r"^\s*(\d+)\s+(\d+)\s*\*?\s*$", output, re.MULTILINE))


def check_reserved_port(host):
    from batch_b_netns import probe, wire
    from inventory import command
    from product import spec

    preexisting = port_excluded()
    flags = ("protocol=tcp", "startport=49813", "numberofports=1", "store=active")
    if not preexisting:
        command("netsh.exe", "interface", "ipv4", "add", "excludedportrange", *flags)
    try:
        require(port_excluded(), "dns-reservation-missing")
        revision = int(host.ctl("status")["revision"])
        before = (local_rules(), read_key(RECOVERY), search_lists(), effective())
        request = str(uuid.uuid4())
        markers = [b"etd-port-proof-output-marker"]
        body = probe("proof_cb_apply", str(uuid.uuid4()), request,
                     {"spec": {**spec(), "magic_dns": True}, "desired": "running",
                      "revision": revision, "patterns": wire(markers)}, markers)
        require(body.get("error_code") == "ERROR_CODE_FEATURE_REJECTED"
                and body.get("features") == ["magic_dns"], "dns-reservation-refusal")
        require(b"Windows reserved the Magic DNS port" in bytes.fromhex(body["details_hex"]),
                "dns-reservation-reason")
        require(int(host.ctl("status")["revision"]) == revision and host.receipt(request) is None,
                "dns-reservation-committed")
        require(before == (local_rules(), read_key(RECOVERY), search_lists(), effective()),
                "dns-reservation-native-state-changed")
    finally:
        if not preexisting:
            command("netsh.exe", "interface", "ipv4", "delete", "excludedportrange", *flags)
    require(port_excluded() == preexisting, "dns-reservation-cleanup")
    return preexisting


def reserved_port_case():
    from service import Service
    host = Service()
    with host.installed():
        return check_reserved_port(host)


def owned_rule_ids():
    recovery = read_key(RECOVERY)
    data, kind = recovery[0].get("NRPTRuleIDs", ([], None)) if recovery else ([], None)
    saved = {uuid.UUID(item) for item in data} if kind == winreg.REG_MULTI_SZ else set()
    local = {uuid.UUID(guid) for guid, (values, _) in local_rules().items()
             if values.get("Comment") == ("EasyTier Magic DNS", winreg.REG_SZ)
             and values.get("GenericDNSServers") == (RESOLVER, winreg.REG_SZ)}
    return saved, local


def cleanup_sample(host, sample, result, container):
    from inventory import command

    if result is not None:
        sample["exit"] = result.returncode
    status = command(host.installer, "uninstall", "--status", check=False)
    phase = re.search(r"Uninstall not complete: phase (Installed|Disabled|Reclaimed|Unregistered|IpcRemoved|GroupRemoved|StateRemoved|InstallRemoved)\b",
                      status.stdout)
    sample["phase"] = (phase[1] if phase else "closed" if status.stdout.startswith("No maintenance journal:")
                       else "unknown")
    saved, local = owned_rule_ids()
    sample.update(recovery_key=read_key(RECOVERY) is not None, recorded_ids=len(saved),
                  local_product_rules=len(local), recorded_rules_present=len(saved & local))
    detail = (result.stderr + result.stdout).lower() if result else ""
    if (host.state / "ledger.sqlite3").exists():
        rows = [r for r in host.effects() if r["kind"] == "win.magic_dns_recovery"
                and r["state"] != "reclaimed"]
        sample["open_dns_records"] = len(rows)
        detail += " " + " ".join(str(r.get("last_error") or "").lower() for r in rows)
    for key, wording in (("scm_stop_timeout", "service did not stop"),
                         ("ownership_retained", "ownership data retained"),
                         ("external_holder", "external easytier process"),
                         ("unreadable_candidate", "cannot read candidate"),
                         ("unproven_candidate", "cannot prove candidate"),
                         ("bad_rule_id", "nrptruleids"), ("bad_guid", "recovery guid"),
                         ("access_denied", "access is denied")):
        sample[key] = wording in detail
    candidate = re.search(r"cannot (?:prove|read) candidate (easytier[\w.-]{0,80}) pid=(\d{1,10})", detail)
    if candidate:
        from windows_key_control import docker
        sample["candidate_is_kernel"] = candidate[1] == "easytier-core.exe"
        pid = int(candidate[2])
        script = (f"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; "
                  r"if (!$p) {'absent'} elseif ($p.Path -eq 'C:\core\easytier-core.exe') "
                  "{'peer-image'} else {'present'}")
        observed = docker("exec", container, "powershell.exe", "-NoProfile", "-NonInteractive",
                          "-Command", script, timeout=15)
        sample["candidate_in_container"] = observed if observed in ("absent", "peer-image", "present") else "unknown"


def dns_sample(host, instance, epoch, summary):
    from inventory import command

    core_pids = {p.pid for p in psutil.process_iter(["exe"], ad_value=None)
                 if p.info["exe"] and Path(p.info["exe"]) == host.core}
    listeners = {c.pid for c in psutil.net_connections(kind="tcp4")
                 if c.status == psutil.CONN_LISTEN and c.laddr == ("127.0.0.1", 49813)}
    summary.update(installed_processes=len(core_pids), kernel_owns_49813=bool(core_pids & listeners),
                   other_owns_49813=bool(listeners - core_pids))
    excluded = port_excluded()
    with (host.runtime / instance / str(epoch) / "config.toml").open("rb") as stream:
        rendered = tomllib.load(stream)
    summary.update(accept_dns=rendered.get("flags", {}).get("accept_dns") is True, port_excluded=excluded,
                   product_v4_present=any(a.address == PRODUCT for rows in psutil.net_if_addrs().values()
                                          for a in rows),
                   recovery_key=read_key(RECOVERY) is not None, local_rules=len(local_rules()))
    result = command(host.client, "--json", "logs", instance, "--tail", "1000", check=False)
    summary["log_read_exit"] = result.returncode
    if result.returncode == 0:
        messages = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        lines = [m["text"].lower() for m in messages if str(m["epoch"]) == str(epoch)
                 and m["source"] in ("core_stdout", "core_stderr") and m["instance_id"] == instance]
        summary["kernel_log_lines"] = len(lines)
        for name, phrase in (("system_dns_warning", "automatic system dns configuration failed"),
                             ("retry_failed", "system dns retry failed"), ("dns_started", "dnsrunner::run_once: server started"),
                             ("interface_missing", "interface not found"),
                             ("bind_forbidden", "10013"), ("address_in_use", "10048"),
                             ("policy_conflict", "existing nrpt policy"), ("gpo_ineffective", "check group policy"),
                             ("invalid_ip_cast", "cannot convert"), ("access_denied", "access is denied"),
                             ("dns_config_error", "windows dns configuration failed")):
            summary[name] = any(phrase in line for line in lines)
    policies = effective(summary)
    summary["effective_rows"] = len(policies)
    summary["matched_namespaces"] = sum(ns.strip(".") in {"etdproof.test", "etdzone.test", "et.net"}
                                        for names, _ in policies for ns in names)


class WindowsDnsChecks:
    dns_conflicts = ("exact", "descendant")

    def first_epoch_uninstall(self):
        """Leave a live first generation by exception, as in the original failing run."""
        from batch_b_macos import local_port
        from consistency import record_windows_adapter
        import foreign
        from service import Service, eventually
        from windows_key_control import docker

        class FirstEpochInterrupted(Exception):
            pass

        host, port = Service(), local_port()
        config = {**self.base_spec(port), "magic_dns": True,
                  "dns": {"domain": "etdproof.test.", "zones": [{"origin": "etdzone.test.", "ttl_seconds": 1,
                          "records": [{"type": "A", "owner": "api", "value": "192.0.2.42"}]}]}}
        self.understood_extra = ["config.dns"]
        instance = str(uuid.uuid4())
        summary = {"stage": "first-epoch-uninstall"}
        self.dns_samples.append(summary)
        def uninstall():
            result = host.uninstall()
            cleanup_sample(host, summary, result, self.container)
            return result

        def peer_pid():
            raw = docker("exec", self.container, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                         r"@(Get-Process easytier-core -ErrorAction Stop | Where-Object Path -eq 'C:\core\easytier-core.exe').Id")
            return int(raw)

        # Keep the independent peer and unrelated native objects alive through
        # the entire uninstall. Only the client's exception initiates teardown.
        with self.peer(port, config["network_name"], self.network_secret, "etd-dns-peer"), foreign.windows(product_marked=False):
            before_rules = local_rules()
            before_search = search_lists()
            require(read_key(RECOVERY) is None, "recovery-starts-empty")
            try:
                with host.installed(fixture_tunnel=True, uninstall=uninstall):
                    baseline = host.inventory()
                    revision = host.ctl("status")["revision"]
                    self.apply(config, instance, self.request, revision)
                    require(host.ready(instance)["epoch"] == 1, "recovery-first-epoch")
                    self.admitted()
                    self.diagnostic[:] = ["two-owned-rules"]
                    def active_rules():
                        ids, rules = owned_rule_ids()
                        return ids if len(ids) == 2 and ids <= rules else set()
                    first_ids = eventually("two recorded product rules", active_rules, bool, timeout=180)
                    prior = host.effects()
                    summary["active_dns_records"] = sum(r["kind"] == "win.magic_dns_recovery" and
                                                        r["state"] != "reclaimed" for r in prior)
                    require(summary["active_dns_records"] == 1, "recovery-ledger-not-open")
                    first_pid = peer_pid()
                    snapshot = host.inventory()
                    [tun] = [r["key"] for r in prior if r["kind"] == "win.tun" and r["state"] != "reclaimed"]
                    record_windows_adapter(baseline, snapshot, tun, tun["name"], host.adapter_indices)
                    host.retained_drivers = {name: snapshot.rows["service", name] for name in ("wintun", "windivert")
                                             if ("service", name) in snapshot.rows and ("service", name) not in baseline.rows}
                    summary["active_recorded_rules"] = len(first_ids)
                    self.diagnostic[:] = ["uninstall-live-first-generation"]
                    raise FirstEpochInterrupted()
            except FirstEpochInterrupted:
                # Other exceptions from uninstall or the full inventory remain failures.
                pass
            require(summary["exit"] == 0 and summary["phase"] == "closed", "recovery-uninstall-incomplete")
            after_rules = local_rules()
            require(not first_ids.intersection(uuid.UUID(guid) for guid in after_rules), "recovery-left-recorded-rule")
            require(before_rules == after_rules and before_search == search_lists() and read_key(RECOVERY) is None,
                    "recovery-native-state")
            summary["ledger_removed"] = not (host.state / "ledger.sqlite3").exists()
            require(summary["ledger_removed"] or summary.get("open_dns_records") == 0, "recovery-open-ledger")
            require(peer_pid() == first_pid, "recovery-peer-exited")
            summary.update(recorded_rules_remaining=0, peer_survived=True, foreign_rules_restored=True)

    @contextmanager
    def observe_dns_generation(self):
        """Sample the installed kernel while the native readback is still pending."""
        import product
        from service import Service

        verify = product.check_generation
        host = Service()
        next_sample = {}

        def observed(base, live, records, instance, view, adapter_indices, worker_keys):
            epoch = int(view["epoch"])
            if time.monotonic() >= next_sample.get(epoch, 0):
                next_sample[epoch] = time.monotonic() + 45
                sample = {"epoch": epoch}
                try:
                    dns_sample(host, instance, epoch, sample)
                except Exception as error:
                    # A diagnostic must preserve the original assertion and cleanup.
                    sample["sample_error"] = type(error).__name__
                self.dns_samples.append(sample)
            return verify(base, live, records, instance, view, adapter_indices, worker_keys)

        uninstall = Service.uninstall

        def observed_uninstall(service):
            result = None
            try:
                result = uninstall(service)
                return result
            finally:
                sample = {"stage": "post-uninstall"}
                try:
                    cleanup_sample(service, sample, result, self.container)
                except Exception as error:
                    sample["sample_error"] = type(error).__name__
                self.dns_samples.append(sample)

        with patch.object(product, "check_generation", observed), patch.object(Service, "uninstall", observed_uninstall):
            yield

    @staticmethod
    def dns_resolve(name):
        try:
            addresses = sorted({row[4][0] for row in socket.getaddrinfo(name + ".", None, socket.AF_INET)})
        except socket.gaierror as error:
            if error.errno not in (11001, 11004):  # WSAHOST_NOT_FOUND / WSANO_DATA
                raise FixtureFailure(f"Windows DNS lookup error={error.errno}") from None
            addresses = []
        return {"status": "ok" if addresses else "none", "addresses": addresses}

    @staticmethod
    def dns_ping(target, count):
        return echo(PRODUCT, target, count)

    def fixture_dns_baseline(self):
        # The shared recovery fixture owns this live rule until after stop.
        # Capture its complete bytes before the product's first Apply.
        self.diagnostic[:] = ["dns-foreign-rule-baseline"]
        foreign = ((".g2-foreign.invalid",), ("192.0.2.53",))

        def read_with_fixture():
            policies = effective()
            return policies if foreign in policies else None

        policies = attempts(read_with_fixture, 240)
        require(policies is not None, "dns-foreign-rule-missing")
        require(read_key(RECOVERY) is None, "dns-preexisting-recovery")
        self.dns_baseline = policies, search_lists(), local_rules()

    def check_restored_dns(self, stage, baseline):
        policies, searches, rules = baseline
        start = time.monotonic()
        last = {}

        def restored():
            current_policies, current_searches, current_rules = effective(), search_lists(), local_rules()
            checks = {
                "effective_restored": current_policies == policies,
                "search_restored": current_searches == searches,
                "rules_restored": current_rules == rules,
                "recovery_absent": read_key(RECOVERY) is None,
            }
            if checks != last:
                last.update(checks)
                self.dns_samples.append({"stage": stage, "elapsed_seconds": int(time.monotonic() - start),
                                         "added_rules": len(current_rules.keys() - rules.keys()),
                                         "missing_rules": len(rules.keys() - current_rules.keys()),
                                         "changed_rules": sum(current_rules[k] != rules[k]
                                                              for k in rules.keys() & current_rules.keys()),
                                         "added_searches": len(current_searches.keys() - searches.keys()),
                                         "missing_searches": len(searches.keys() - current_searches.keys()),
                                         "changed_searches": sum(current_searches[k] != searches[k]
                                                                 for k in searches.keys() & current_searches.keys()),
                                         **checks})
            return all(checks.values())

        require(attempts(restored, 240), "dns-native-baseline")

    def dns_entries(self, stage, suffix, zone):
        if stage == "stopped":
            self.check_restored_dns(stage, self.dns_baseline)
            return {}
        policies, saved, searches = effective(), read_key(RECOVERY), search_lists()
        if stage in ("A", "B", "magic"):
            sample = {"stage": stage}
            for label, domain in (("primary", suffix), ("zone", zone), ("default", "et.net")):
                for form, target in (("exact", domain), ("suffix", "." + domain)):
                    targets = [servers for names, servers in policies if target in names]
                    sample[f"{label}_{form}_rows"] = len(targets)
                    sample[f"{label}_{form}_correct"] = targets.count((RESOLVER,))
            self.dns_samples.append(sample)
        try:
            return self.check_dns_entries(stage, suffix, zone, policies, saved, searches)
        except ProofFailure as error:
            # All codes from check_dns_entries are fixed test labels.
            self.dns_samples.append({"stage": stage, "assertion": str(error)})
            if stage in ("A", "B"):
                values = {"stage": stage}
                try:
                    for label in ("api", "alias", "next", "missing"):
                        answer = self.dns_resolve(label + "." + zone)
                        values[label + "_empty"] = not answer["addresses"]
                        values[label + "_peer"] = answer["addresses"] == ["192.0.2.42"]
                        values[label + "_changed"] = answer["addresses"] == ["192.0.2.44"]
                except Exception as lookup:
                    values["sample_error"] = type(lookup).__name__
                self.dns_samples.append(values)
            raise

    def check_dns_entries(self, stage, suffix, zone, policies, saved, searches):
        if stage == "baseline":
            require(saved is None, "dns-preexisting-recovery")
            self.dns_before_install = policies, searches, local_rules()
            return {}
        wanted = {suffix, zone} if stage in ("A", "B") else {"et.net"}
        for name in (suffix, zone, "et.net"):
            routes = [servers for namespaces, servers in policies
                      for ns in namespaces if ns.strip(".") == name]
            if name in wanted:
                require(routes and all(servers == (RESOLVER,) for servers in routes), "dns-nrpt-server")
                require({ns for names, _ in policies for ns in names if ns.strip(".") == name}
                        == {name, "." + name}, "dns-nrpt-namespaces")
            else:
                require(not routes, "dns-stale-namespace")
        require(saved is not None, "dns-recovery-missing")
        ids, kind = saved[0]["NRPTRuleIDs"]
        require(kind == winreg.REG_MULTI_SZ and len(set(ids)) == len(ids) == len(wanted),
                "dns-recovery-ids")
        recorded = set()
        for rule in ids:
            uuid.UUID(rule)
            native = read_key(POLICIES + "\\" + rule)[0]
            recorded.update(native["Name"][0])
            require(native["GenericDNSServers"][0] == RESOLVER, "dns-recorded-rule-server")
        require(recorded == {ns for name in wanted for ns in (name, "." + name)}, "dns-recorded-rules")
        guid = shell(f"$ip = Get-NetIPAddress -IPAddress '{PRODUCT}' -AddressFamily IPv4; "
                     "[string](Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex).InterfaceGuid")
        guid = "{" + str(uuid.UUID(guid)) + "}"
        expected_search = "et.net" if stage == "magic" else suffix
        actual = {p: value for (p, key), value in searches.items() if key == guid}
        require(actual and all(value == (expected_search, winreg.REG_SZ) for value in actual.values()),
                "dns-product-search-list")
        require({k: v for k, v in searches.items() if k[1] != guid} == self.dns_baseline[1],
                "dns-foreign-search-list")
        return {"nrpt_rules": len(ids), "recovery_ids": len(ids), "search_lists": len(actual)}

    @contextmanager
    def dns_conflict(self, label, suffix, zone):
        require(zone == "etdzone.test", "dns-conflict-fixture-domain")
        namespace = "." + ("child." if label == "descendant" else "") + zone
        server = "192.0.2.53"
        # Remove only the rule returned by this fixture's own creation.
        rule = shell(f"(Add-DnsClientNrptRule -Namespace '{namespace}' -NameServers '{server}' "
                     "-Comment 'ETD proof fixture' -PassThru -ErrorAction Stop).Name")
        rule = "{" + str(uuid.UUID(rule)) + "}"
        try:
            require(attempts(lambda: ((namespace,), (server,)) in effective(), 30), "dns-conflict-effective")
            before = effective(), local_rules(), read_key(RECOVERY), search_lists()
            require(read_key(POLICIES + "\\" + rule) and before[2] is None, "dns-conflict-baseline")
            yield
            require(before == (effective(), local_rules(), read_key(RECOVERY), search_lists()),
                    "dns-refusal-changed-native-state")
        finally:
            shell(f"Remove-DnsClientNrptRule -Name '{rule}' -Force -ErrorAction Stop")
        require(attempts(lambda: effective() == self.dns_baseline[0], 30), "dns-conflict-cleanup")
        self.dns_samples.append({"stage": "conflict-refused", "conflict": label,
                                 "native_unchanged": True, "fixture_removed": True})
