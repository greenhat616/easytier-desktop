"""Static IPv6 native acceptance; disposable hosted runners only."""

import ipaddress
import json
import os
import sys
import tempfile

from product import recovery, spec
from service import Desktop, command, eventually, require_runner
from inventory import output

IPV6 = "2001:db8:6:f::41/64"


def owned_interface(view, snapshot):
    name = view["interface_name"]
    assert name and ("interface", name) in snapshot.rows, "no observed owned interface"
    return name


def native_addresses(name, snapshot):
    # The native inventory retains prefixes on Linux and Windows. macOS's
    # inventory omits prefix lengths, so query the same owned utun directly.
    if sys.platform == "darwin":
        lines = output("/sbin/ifconfig", name).splitlines()
        addresses = [ipaddress.ip_interface(f"{parts[1].split('%')[0]}/{parts[parts.index('prefixlen') + 1]}")
                     for line in lines if (parts := line.split()) and parts[0] == "inet6"]
    elif os.name == "nt":
        addresses = [ipaddress.ip_interface(item) for item in snapshot.rows["interface", name]["addresses"]]
    else:
        addresses = [ipaddress.ip_interface(f"{ip}/{prefix}")
                     for ip, prefix in snapshot.rows["interface", name]["addresses"]]
    return addresses


def query_self_ipv6(host, instance):
    with tempfile.TemporaryDirectory() as directory:
        desktop = Desktop(instance, "proof-self-ipv6", "0", directory)
        if hasattr(host, "ui"):
            desktop.env["ETD_G2_SESSION_DIR"] = str(host.dir)
        args, env, path = desktop.args("proof_self_ipv6")
        result = command(*args, env=env, check=False)
        if result.returncode or not path.is_file():
            return None  # Management can be temporarily unavailable at basic readiness.
        return json.loads(path.read_bytes())


def static_ipv6(service, instance, view, snapshot):
    name = owned_interface(view, snapshot)
    address = ipaddress.ip_interface(IPV6)
    assert address in native_addresses(name, snapshot), "configured IPv6 address/prefix missing on owned interface"
    owners = {device for kind, device in snapshot.rows if kind == "route"
              and address.network in destinations(snapshot, device)}
    assert owners == {name}, "IPv6 connected prefix not exclusive to the owned interface"
    eventually("self IPv6 query", lambda: query_self_ipv6(service, instance),
               lambda value: bool(value) and ipaddress.ip_interface(value) == address)
    print(f"static IPv6: native address/prefix and self Query verified in epoch {view['epoch']}", flush=True)


def removed_ipv6(service, instance, view, snapshot):
    name = owned_interface(view, snapshot)
    address = ipaddress.ip_interface(IPV6)
    assert all(item.ip != address.ip for item in native_addresses(name, snapshot)), "old IPv6 address remains"
    assert not any(address.network in destinations(snapshot, device)
                   for kind, device in snapshot.rows if kind == "route"), "old IPv6 route remains"
    eventually("self IPv6 query after clear", lambda: query_self_ipv6(service, instance),
               lambda value: value is not None and (not value or ipaddress.ip_interface(value).ip != address.ip))
    print(f"static IPv6: cleared address/route and self Query verified in epoch {view['epoch']}", flush=True)


def destinations(snapshot, name):
    for entry in snapshot.rows.get(("route", name), []):
        if sys.platform == "linux":
            target = json.loads(entry).get("dst", "default")
        elif os.name == "nt":
            target = entry.split()[0]
        else:
            target = entry[0]
        try:
            yield ipaddress.ip_network(target, strict=False)
        except ValueError:
            # Native default, link and abbreviated network names are not the
            # connected prefix asserted in this case.
            continue


def run(form):
    require_runner()
    configuration = spec()
    configuration["ipv6_cidr"] = IPV6
    configuration["flags"]["disable_ipv6"] = False
    # JSON null explicitly claims the field for removal; the resulting wire
    # NetworkSpec contains no ipv6_cidr, with IPv6 itself still enabled.
    replacement = {**configuration, "ipv6_cidr": None}
    args = dict(configuration=configuration, verify_configuration=static_ipv6,
                replacement=replacement, verify_replacement=removed_ipv6)
    if form == "session":
        if os.name != "nt":
            raise ValueError("elevated session is Windows-only")
        from session import recovery as session_recovery
        session_recovery(**args)
    elif form == "service":
        recovery(**args)
    else:
        raise ValueError("unknown host form")


if __name__ == "__main__":
    run(sys.argv[1])
