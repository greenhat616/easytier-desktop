"""Single bounded plain peer qualification in an isolated Linux test link."""
from contextlib import contextmanager, nullcontext
import json
import os
import sys
import uuid

from batch_a_key_baseline import run as installed_control
from service import command, require_runner


@contextmanager
def local_topology(route_prefix=False, host_address="198.51.100.1", peer_address="198.51.100.2"):
    require_runner()
    assert sys.platform == "linux"
    # Do not add an overlapping fixture address to a pre-existing interface.
    existing = json.loads(command("/usr/sbin/ip", "-j", "addr", "show").stdout)
    assert not any(info.get("local") in (host_address, peer_address)
                   for interface in existing for info in interface.get("addr_info", []))
    suffix = uuid.uuid4().hex[:8]
    namespace = f"etdqa-{suffix}"
    host_link, peer_link = f"etdh{suffix}", f"etdp{suffix}"
    created_namespace = False
    created_link = False
    try:
        command("/usr/sbin/ip", "netns", "add", namespace)
        created_namespace = True
        command("/usr/sbin/ip", "link", "add", host_link, "type", "veth", "peer", "name", peer_link)
        created_link = True
        command("/usr/sbin/ip", "link", "set", peer_link, "netns", namespace)
        command("/usr/sbin/ip", "addr", "add", f"{host_address}/30", "dev", host_link)
        command("/usr/sbin/ip", "link", "set", host_link, "up")
        command("/usr/sbin/ip", "netns", "exec", namespace, "/usr/sbin/ip",
                "addr", "add", f"{peer_address}/30", "dev", peer_link)
        command("/usr/sbin/ip", "netns", "exec", namespace, "/usr/sbin/ip",
                "link", "set", peer_link, "up")
        command("/usr/sbin/ip", "netns", "exec", namespace, "/usr/sbin/ip",
                "link", "set", "lo", "up")
        if route_prefix:
            # The advertised documentation prefix is genuinely local to the
            # disposable peer namespace; it has no external route or traffic.
            command("/usr/sbin/ip", "netns", "exec", namespace, "/usr/sbin/ip",
                    "addr", "add", "203.0.113.73/32", "dev", "lo")
        # No default route, external endpoint or policy changes in the namespace.
        routes = json.loads(command("/usr/sbin/ip", "netns", "exec", namespace,
                                    "/usr/sbin/ip", "-j", "route", "show").stdout)
        assert not any(route.get("dst") == "default" for route in routes)
        yield namespace
    finally:
        # Only names we successfully created on this disposable runner.
        errors = []
        if created_namespace:
            pids = command("/usr/sbin/ip", "netns", "pids", namespace, check=False)
            errors.append(bool(pids.returncode or pids.stdout.strip()))
        if created_link:
            errors.append(command("/usr/sbin/ip", "link", "del", host_link,
                                  check=False).returncode)
        if created_namespace:
            errors.append(command("/usr/sbin/ip", "netns", "del", namespace,
                                  check=False).returncode)
        assert not any(errors), "isolated fixture topology cleanup failed"


def qualify_native(namespace, route_required=False):
    env = dict(os.environ)
    env.pop("ETD_G2_NETNS", None)
    env.pop("ETD_G2_ROUTE_QUALIFICATION", None)
    if namespace is not None:
        env["ETD_G2_NETNS"] = namespace
    if route_required:
        env["ETD_G2_ROUTE_QUALIFICATION"] = "1"
    result = command(os.environ["ETD_G2_NATIVE_PEER_FIXTURE"], "--ignored", "--exact",
                     "qualify_plain_native_peer_fixture", "--nocapture",
                     env=env, check=False, timeout=180)
    prefixes = ("native plain fixture aggregate: ", "native plain fixture route aggregate: ",
                "native local proxy aggregate: ")
    for line in result.stdout.splitlines():
        for prefix in prefixes:
            if prefix in line:
                value = json.loads(line.split(prefix, 1)[1])
                print(prefix + json.dumps(value, sort_keys=True), flush=True)
    if result.returncode != 0:
        known = ("fixture listener observer exited", "fixture listener observer timed out",
                 "fixture exited", "fixture readiness", "fixture attach timed out",
                 "mutual plain peer not observed", "fixture local proxy readback did not qualify",
                 "test-only proxy advertisement not observed")
        code = next((reason for reason in known if reason in result.stdout + result.stderr),
                    "qualification did not complete")
        kind = "route" if route_required else "plain"
        print(f"isolated {kind} native qualification failed: {code}; dependent proof skipped", flush=True)
        raise SystemExit(1)


def run(case="service"):
    require_runner()
    route_required = case in ("manual_routes_empty", "manual_routes_automatic")
    if sys.platform == "darwin":
        assert case in ("manual_routes", "manual_routes_empty", "manual_routes_automatic")
        # The previous macOS peer control used loopback. Do not install a
        # competing native documentation-prefix route on the same OS stack.
        topology = nullcontext(None)
    else:
        assert sys.platform == "linux"
        topology = local_topology(route_prefix=route_required)
    with topology as namespace:
        print("isolated fixture topology ready", flush=True)
        qualify_native(namespace)
        print("isolated plain native qualification passed; starting installed control", flush=True)
        installed_control(namespace)
        if case in ("own_keys", "credential", "managed_credentials"):
            from batch_a_keys import run as key_proof
            key_proof(case, "service", namespace=namespace)
        elif case in ("manual_routes", "manual_routes_empty", "manual_routes_automatic"):
            if route_required:
                qualify_native(namespace, route_required=True)
                print("isolated native route qualifier passed", flush=True)
            from batch_a_manual_netns import run as route_proof
            route_proof(case, namespace)
        elif case != "service":
            raise ValueError("unknown isolated-link proof case")


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "service")
