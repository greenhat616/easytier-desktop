"""A key-free control for the hosted local-peer fixture; no native log output."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import ipaddress
import io
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
import tomllib
from xml.etree import ElementTree
import uuid

import psutil

from batch_a_keys import PEER_IP, local_port, peer
from product import spec
from service import Desktop, Service, command, eventually, require_runner
from inventory import native_application_id


def query_nodes(instance, request):
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, request, "0", directory)
        args, env, path = desktop.args("proof_baseline_nodes")
        result = command(*args, env=env, input=json.dumps(PEER_IP), check=False)
        if result.returncode or not path.is_file():
            return None
        body = json.loads(path.read_bytes())
        # Do not emit any host-provided strings or addresses.
        return {
            "peer_seen": body["peer_seen"] is True,
            **{name: int(body[name]) for name in
               ("nodes", "remote_nodes", "remote_ipv4", "remote_tunnel_indicators")},
        }


def peer_sockets(process, port, address="127.0.0.1", namespace=None):
    """Read only the disposable fixture's own sockets, not other processes."""
    if namespace is not None:
        # psutil's Linux TCP table is scoped to the observer's network
        # namespace, not merely the inspected PID. Enter the *test-owned*
        # namespace for this passive observation, keeping all RPC loopback.
        result = command("/usr/sbin/ip", "netns", "exec", namespace, sys.executable,
                         "-B", "-c",
                         """import json, psutil, sys
pid, address, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
try:
    sockets = psutil.Process(pid).net_connections(kind="tcp")
    matches = [c for c in sockets if c.laddr and c.laddr.ip == address and c.laddr.port == port]
    print(json.dumps([any(c.status == psutil.CONN_LISTEN for c in matches),
                      sum(c.status == psutil.CONN_ESTABLISHED for c in matches)]))
except (psutil.Error, OSError, NotImplementedError):
    print("[null,null]")
""", process.pid, address, port, check=False)
        if result.returncode:
            return None, None
        listener, established = json.loads(result.stdout)
        return listener, established
    try:
        sockets = psutil.Process(process.pid).net_connections(kind="tcp")
    except (psutil.Error, OSError, NotImplementedError):
        return None, None
    matching = [conn for conn in sockets if conn.laddr
                and conn.laddr.ip == address and conn.laddr.port == port]
    return (any(conn.status == psutil.CONN_LISTEN for conn in matching),
            sum(conn.status == psutil.CONN_ESTABLISHED for conn in matching))


def host_socket_counts(service, port, address="127.0.0.1"):
    # Only the exact installed test kernel image, never arbitrary hosts.
    try:
        matching = [p for p in psutil.process_iter(["exe"])
                    if p.info["exe"] and Path(p.info["exe"]) == service.core]
        if len(matching) != 1:
            return None
        sockets = matching[0].net_connections(kind="tcp")
        dial = [conn for conn in sockets if conn.raddr and conn.raddr.ip == address
                and conn.raddr.port == port]
        return {"total": len(dial),
                "connecting": sum(conn.status == psutil.CONN_SYN_SENT for conn in dial),
                "established": sum(conn.status == psutil.CONN_ESTABLISHED for conn in dial),
                "other": sum(conn.status not in (psutil.CONN_SYN_SENT, psutil.CONN_ESTABLISHED)
                             for conn in dial)}
    except (psutil.Error, OSError, NotImplementedError):
        return None


def sandbox_summary(observation):
    if sys.platform != "linux":
        return
    fields = ("PrivateNetwork", "IPAddressDeny", "RestrictAddressFamilies")
    result = command("systemctl", "show", "easytier-desk-host.service",
                     *[f"--property={field}" for field in fields], check=False)
    if result.returncode:
        return
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if not all(field in values for field in fields):
        return
    observation["linux_private_network_off"] = values["PrivateNetwork"] == "no"
    observation["linux_ip_deny_empty"] = not values["IPAddressDeny"].strip()
    observation["linux_restrict_address_families_raw"] = values["RestrictAddressFamilies"]
    families = values["RestrictAddressFamilies"].split()
    # Do not infer an address-family policy from an unknown representation.
    if not families or families == ["~"]:
        family_allowed = True
    elif families == ["none"]:
        family_allowed = False
    elif all(token.startswith("AF_") for token in families):
        family_allowed = "AF_INET" in families
    elif families[0].startswith("~") and all(
            token.startswith("AF_") for token in [families[0][1:], *families[1:]]):
        family_allowed = "AF_INET" not in [families[0][1:], *families[1:]]
    else:
        family_allowed = None
    observation["linux_ipv4_family_allowed"] = family_allowed
    # These are the requested settings, not a packet-path permit verdict.
    verdicts = [observation[name] for name in ("linux_private_network_off", "linux_ip_deny_empty",
                                               "linux_ipv4_family_allowed")]
    observation["linux_sandbox_unrestricted_for_checks"] = (
        all(verdicts) if all(value is not None for value in verdicts) else None)


def loopback_overlap(value):
    # A bounded coarse audit of literal address selectors, not a packet-path
    # evaluator. Unknown constructs remain possible; no rule text is emitted.
    try:
        if isinstance(value, dict) and "prefix" in value:
            prefix = value["prefix"]
            value = f"{prefix['addr']}/{prefix['len']}"
        if not isinstance(value, str):
            return None
        network = ipaddress.ip_network(value, strict=False)
        return network.version == 4 and network.overlaps(ipaddress.ip_network("127.0.0.0/8"))
    except (ValueError, KeyError, TypeError):
        return None


def linux_firewall_summary(service, port, observation):
    if sys.platform != "linux":
        return
    # Read-only snapshots of the disposable runner's policy. Only counts of
    # possible matching denials are emitted; chain order, jumps, sets and
    # runtime cgroup matches are not represented as an effective verdict.
    owned = {r["key"]["container"] for r in service.effects()
             if r["state"] == "applied" and r["kind"] == "linux.fence_rule"}
    result = command("nft", "-j", "list", "ruleset", check=False)
    if result.returncode == 0:
        rows = json.loads(result.stdout)["nftables"]
        rules = [row["rule"] for row in rows if "rule" in row]
        base_drop = sum(row.get("chain", {}).get("policy") == "drop" for row in rows)
        possible = explicit = identity = deny_total = 0
        for rule in rules:
            exprs = rule.get("expr", [])
            if not any("drop" in expr or "reject" in expr for expr in exprs):
                continue
            deny_total += 1
            disjoint = loopback = constrained = False
            for expr in exprs:
                match = expr.get("match", {})
                left, right = match.get("left", {}), match.get("right")
                meta = left.get("meta", {}).get("key", "") if isinstance(left, dict) else ""
                payload = left.get("payload", {}).get("field", "") if isinstance(left, dict) else ""
                constrained |= meta in ("skuid", "skgid", "cgroup")
                if match.get("op") != "==":
                    continue
                if meta in ("iifname", "oifname") and isinstance(right, str) and "*" not in right:
                    loopback |= right == "lo"
                    disjoint |= right != "lo"
                elif payload in ("saddr", "daddr"):
                    overlaps = loopback_overlap(right)
                    loopback |= overlaps is True
                    disjoint |= overlaps is False
                elif payload == "dport" and isinstance(right, int):
                    disjoint |= right != port
            if not disjoint:
                possible += 1
                explicit += int(loopback)
                identity += int(constrained)
        observation.update(nft_deny_rules=deny_total, nft_drop_chain_policies=base_drop,
                           nft_possible_fixture_deny_rules=possible,
                           nft_explicit_loopback_deny_rules=explicit,
                           nft_possible_identity_scoped_deny_rules=identity,
                           nft_owned_rule_counts=sorted(sum(rule.get("table") == table for rule in rules)
                                                        for table in owned))
    result = command("iptables-save", check=False)
    if result.returncode == 0:
        possible = explicit = identity = deny_total = base_drop = 0
        for line in result.stdout.splitlines():
            if line.startswith(":") and len(line.split()) > 1:
                base_drop += int(line.split()[1] == "DROP")
            if not line.startswith("-A "):
                continue
            tokens = shlex.split(line)
            if not any(tokens[i:i+2] in (["-j", "DROP"], ["-j", "REJECT"])
                       for i in range(len(tokens))):
                continue
            deny_total += 1
            disjoint = loopback = constrained = False
            for i, token in enumerate(tokens[:-1]):
                value = tokens[i + 1]
                if token in ("--uid-owner", "--gid-owner", "--cgroup", "--path"):
                    constrained = True
                # Do not make assumptions about negated or compound selectors.
                if (i > 0 and tokens[i - 1] == "!") or value == "!":
                    continue
                if token in ("-i", "-o") and "+" not in value:
                    loopback |= value == "lo"
                    disjoint |= value != "lo"
                elif token in ("-s", "-d"):
                    overlaps = loopback_overlap(value)
                    loopback |= overlaps is True
                    disjoint |= overlaps is False
                elif token in ("--dport", "--destination-port") and value.isdecimal():
                    disjoint |= int(value) != port
            if not disjoint:
                possible += 1
                explicit += int(loopback)
                identity += int(constrained)
        observation.update(iptables_deny_rules=deny_total, iptables_drop_chain_policies=base_drop,
                           iptables_possible_fixture_deny_rules=possible,
                           iptables_explicit_loopback_deny_rules=explicit,
                           iptables_possible_identity_scoped_deny_rules=identity)


def owned_wfp_block_summary(live, service, observation):
    # Compare hashes for the installed test kernel only; no app IDs, rule
    # conditions, filter identifiers or raw XML leave the process.
    app_id = native_application_id(service.core)
    block = exact = unscoped = unknown = 0
    layers = {"FWPM_LAYER_ALE_AUTH_CONNECT_V4", "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
              "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4", "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6"}
    for (kind, name), value in live.rows.items():
        if kind != "firewall" or not name.startswith("wfp/"):
            continue
        item = ElementTree.fromstring(value[1])
        if item.findtext("subLayerKey", "").strip().strip("{}").lower() != "51e7d002-7bc3-43b9-a795-7b80c196382f":
            continue
        if item.findtext("action/type") != "FWP_ACTION_BLOCK" or item.findtext("layerKey") not in layers:
            continue
        block += 1
        apps = [cond for cond in item.findall("filterCondition/item")
                if cond.findtext("fieldKey") == "FWPM_CONDITION_ALE_APP_ID"]
        if not apps:
            unscoped += 1
            continue
        if len(apps) != 1 or apps[0].findtext("matchType") != "FWP_MATCH_EQUAL":
            unknown += 1
            continue
        data = apps[0].findtext("conditionValue/byteBlob/data")
        if not data or apps[0].findtext("conditionValue/type") != "FWP_BYTE_BLOB_TYPE":
            unknown += 1
            continue
        exact += int(hashlib.sha256(bytes.fromhex(data)).digest() == app_id)
    observation.update(own_wfp_auth_block_filters=block, own_wfp_block_exact_app_filters=exact,
                       own_wfp_block_unscoped_app_filters=unscoped,
                       own_wfp_block_unknown_app_scope_filters=unknown)


def own_policy_summary(service, port, observation):
    # Only read product ownership records and their own native readback.
    # Never modify an OS policy or assume a global permit from these checks.
    records = [r for r in service.effects() if r["state"] == "applied"]
    fences = [r["key"] for r in records if r["key"].get("type") == "fence"]
    if not fences:
        return
    observation["own_fence_declared_port_excludes_fixture"] = all(
        int(key["port"]) != port for key in fences)
    live = service.inventory()
    if os.name == "nt":
        owned_wfp_block_summary(live, service, observation)
        observation["own_fence_native_readback_matches"] = all(
            sum(kind == "firewall" and name.startswith("wfp/")
                and value[0] == f"etd-fence:{key['rule']}:{key['port']}"
                for (kind, name), value in live.rows.items()) == 4
            for key in fences)
        program_keys = [r["key"] for r in records if r["kind"] == "win.program_firewall_rule"]
        if program_keys:
            known = [[value for (kind, name), value in live.rows.items()
                      if kind == "firewall" and name.startswith("policy/")
                      and value[:2] == [key["name"], key["group"]]]
                     for key in program_keys]
            observation["own_program_rules_allow"] = all(
                len(values) == 1 and values[0][3] == "Allow" and values[0][4] == "True"
                for values in known)
    else:
        def scoped(key):
            entries = live.rows.get(("firewall", "inet/" + key["container"]), [])
            rows = [json.loads(entry) for entry in entries]
            rules = [row["rule"] for row in rows if "rule" in row]
            chains = [row["chain"] for row in rows if "chain" in row]
            if len(rules) != 2 or len(chains) != 1 or chains[0].get("policy") != "accept":
                return False
            for rule in rules:
                ports = [match.get("right") for expr in rule.get("expr", [])
                         if (match := expr.get("match")) and match.get("op") == "=="
                         and match.get("left", {}).get("payload", {}).get("field") == "dport"]
                if ports != [int(key["port"])]:
                    return False
            return True
        observation["own_fence_native_readback_matches"] = all(scoped(key) for key in fences)


def rendered_summary(service, instance, view, configuration, dial, observation):
    path = service.runtime / instance / str(view["epoch"]) / "config.toml"
    with path.open("rb") as stream:
        rendered = tomllib.load(stream)
    intended = hashlib.sha256(dial.encode()).digest()
    actual = [hashlib.sha256(item.get("uri", "").encode()).digest()
              for item in rendered.get("peer", [])]
    observation["host_rendered_dial_match"] = actual == [intended]
    observation["host_rendered_plain_identity_match"] = (
        rendered.get("network_identity") == {"network_name": configuration["network_name"]})


def run(namespace=None, *, sample_log=None):
    require_runner()
    configuration = spec()
    port = local_port()
    address = "198.51.100.2" if namespace else "127.0.0.1"
    dial = f"tcp://{address}:{port}"
    configuration.update(network_name=f"baseline-{uuid.uuid4()}",
                         peers=[dial], stun_servers=[], stun_servers_v6=[], tcp_stun_servers=[])
    instance, request = str(uuid.uuid4()), str(uuid.uuid4())
    service = Service()
    observation = {"nodes": None, "remote_nodes": None, "remote_ipv4": None,
                   "remote_tunnel_indicators": None, "peer_seen": False,
                   "fixture_listener_matches_configured_dial": None,
                   "fixture_observer_available": None, "fixture_alive_during_readiness": None,
                   "fixture_established_connections": None,
                   "fixture_peak_established_connections": None,
                   "kernel_reported_listener_match": None,
                   "peer_connect_error_count": None,
                   "host_rendered_dial_match": None, "host_rendered_plain_identity_match": None,
                   "host_dial_sockets": None, "host_peak_dial_sockets": None,
                   "host_dial_connecting": None, "host_peak_dial_connecting": None,
                   "host_dial_established": None, "host_peak_dial_established": None,
                   "host_dial_other": None, "host_peak_dial_other": None,
                   "linux_restrict_address_families_raw": None,
                   "linux_private_network_off": None, "linux_ip_deny_empty": None,
                   "linux_ipv4_family_allowed": None, "linux_sandbox_unrestricted_for_checks": None,
                   "own_fence_declared_port_excludes_fixture": None,
                   "own_fence_native_readback_matches": None, "own_program_rules_allow": None,
                   "nft_deny_rules": None, "nft_drop_chain_policies": None,
                   "nft_possible_fixture_deny_rules": None, "nft_explicit_loopback_deny_rules": None,
                   "nft_possible_identity_scoped_deny_rules": None, "nft_owned_rule_counts": None,
                   "iptables_deny_rules": None, "iptables_drop_chain_policies": None,
                   "iptables_possible_fixture_deny_rules": None, "iptables_explicit_loopback_deny_rules": None,
                   "iptables_possible_identity_scoped_deny_rules": None,
                   "own_wfp_auth_block_filters": None, "own_wfp_block_exact_app_filters": None,
                   "own_wfp_block_unscoped_app_filters": None, "own_wfp_block_unknown_app_scope_filters": None}
    phase = "install"
    capture = io.StringIO()
    passed = False
    failure_class = None
    try:
        with redirect_stdout(capture), redirect_stderr(capture):
            with service.installed():
                phase = "plain-peer-start"
                with peer(configuration, None, None, [], port, namespace=namespace, address=address) as process:
                    def listening():
                        observation["fixture_alive_during_readiness"] = process.poll() is None
                        assert observation["fixture_alive_during_readiness"], "fixture exited"
                        listener, established = peer_sockets(process, port, address, namespace)
                        observation["fixture_observer_available"] = listener is not None
                        observation["fixture_listener_matches_configured_dial"] = listener
                        observation["fixture_established_connections"] = established
                        return listener is True
                    eventually("private fixture listener", listening, bool)
                    phase = "plain-host-start"
                    revision = str(service.ctl("status")["revision"])
                    service.apply(configuration, instance, request, revision)
                    view = service.ready(instance)
                    phase = "rendered-config"
                    rendered_summary(service, instance, view, configuration, dial, observation)
                    assert observation["host_rendered_dial_match"], "rendered dial differs"
                    assert observation["host_rendered_plain_identity_match"], "rendered identity differs"
                    phase = "nodes-observation"
                    def observe():
                        assert process.poll() is None, "fixture exited"
                        listener, established = peer_sockets(process, port, address, namespace)
                        observation["fixture_observer_available"] = listener is not None
                        observation["fixture_listener_matches_configured_dial"] = (
                            listener and configuration["peers"] == [dial]
                            if listener is not None else None)
                        observation["fixture_established_connections"] = established
                        if established is not None:
                            peak = observation["fixture_peak_established_connections"]
                            observation["fixture_peak_established_connections"] = max(peak or 0, established)
                        dial_sockets = host_socket_counts(service, port, address)
                        for state, name in (("total", "sockets"), ("connecting", "connecting"),
                                            ("established", "established"), ("other", "other")):
                            count = dial_sockets[state] if dial_sockets is not None else None
                            observation[f"host_dial_{name}"] = count
                            if count is not None:
                                peak = observation[f"host_peak_dial_{name}"]
                                observation[f"host_peak_dial_{name}"] = max(peak or 0, count)
                        result = query_nodes(instance, request)
                        if result is not None:
                            observation.update(result)
                        return result is not None and result["peer_seen"]
                    try:
                        eventually("plain expected local peer", observe, bool)
                    finally:
                        # Finish read-only diagnostics on the same generation
                        # even if the positive admission assertion times out.
                        try:
                            sandbox_summary(observation)
                        except Exception:
                            pass
                        try:
                            own_policy_summary(service, port, observation)
                        except Exception:
                            pass
                        try:
                            if namespace is None:
                                linux_firewall_summary(service, port, observation)
                        except Exception:
                            pass
                    if sample_log:
                        sample_log("running")
                    phase = "normal-stop"
                    service.ctl("stop", instance)
                    eventually("stopped instance", lambda: service.view(instance),
                               lambda body: body.get("state") == "stopped")
                if sample_log:
                    sample_log("instance-stopped")
                phase = "uninstall-cleanup"
            if sample_log:
                sample_log("uninstalled")
            passed = True
    except Exception as error:
        # Only fixed class labels, never arbitrary exception text or logs.
        failure_class = next((cls.__name__ for cls in
                              (AssertionError, TimeoutError, FileNotFoundError, PermissionError,
                               ValueError, OSError, RuntimeError)
                              if type(error) is cls), "other")
    finally:
        capture.close()
        # Query's public schema has no reported listener or connect-error
        # counters; preserve null, not an invented zero.
        print("key-free baseline aggregate:", json.dumps(observation, sort_keys=True), flush=True)
        print("key-free baseline phase:", phase, "passed:", passed,
              "failure-class:", failure_class, flush=True)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    run()
