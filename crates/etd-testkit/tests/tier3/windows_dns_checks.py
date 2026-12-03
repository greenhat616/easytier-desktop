"""System DNS observations on the disposable Windows service runner."""
from contextlib import contextmanager
import json
import socket
import uuid
import winreg

from batch_a_keys import require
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


def effective():
    rows = json.loads(shell(
        "$rows = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop | ForEach-Object { "
        "[pscustomobject]@{names=@($_.Namespace); servers=@($_.NameServers)} }); "
        "ConvertTo-Json -InputObject $rows -Depth 4 -Compress"))
    return sorted((tuple(sorted(str(n).lower() for n in row["names"])),
                   tuple(sorted(str(s) for s in row["servers"]))) for row in rows)


def local_rules():
    root = read_key(POLICIES)
    return {guid: read_key(POLICIES + "\\" + guid) for guid in root[1]} if root else {}


class WindowsDnsChecks:
    dns_conflicts = ("exact", "descendant")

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

    def dns_entries(self, stage, suffix, zone):
        policies, saved, searches = effective(), read_key(RECOVERY), search_lists()
        if stage == "baseline":
            require(saved is None, "dns-preexisting-recovery")
            self.dns_baseline = policies, searches, local_rules()
        if stage in ("baseline", "stopped"):
            require((policies, searches, local_rules()) == self.dns_baseline and saved is None,
                    "dns-native-baseline")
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
