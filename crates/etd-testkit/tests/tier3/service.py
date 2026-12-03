"""Drive only the installed test product through its public commands."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src" / "sysdiff"))
from inventory import assert_exited, capture, command, digest, output
from consistency import adapter_defaults, managed_service_changes, management_processes, runner_noise, system_policy_changes, tun_created


def require_runner():
    required = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "ETD_G2_CI": "1"}
    if any(os.environ.get(key) != value for key, value in required.items()):
        raise RuntimeError("tier 3 requires a disposable GitHub-hosted runner")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    if temp.name != "_temp" or temp.parent not in workspace.parents:
        raise RuntimeError("tier 3 requires the hosted runner work and temp directories")
    if os.name != "nt" and os.geteuid() != 0:
        raise RuntimeError("tier 3 requires the elevated CI step")


def eventually(description, read, accept, timeout=75):
    end = time.monotonic() + timeout
    while True:
        last = read()
        if accept(last):
            return last
        if time.monotonic() >= end:
            raise AssertionError(f"timed out waiting for {description}: {last}")
        time.sleep(0.4)


def empty_pf_namespace(before, after):
    anchor = "com.apple/easytier-desk"
    key = ("firewall", "pf/anchor/" + anchor)
    if key not in before.rows and key in after.rows:
        children = output("/sbin/pfctl", "-a", anchor, "-s", "Anchors").split()
        policy = after.rows[key]
        references = []
        for (kind, path), ruleset in after.rows.items():
            if kind != "firewall" or not path.startswith("pf/anchor/"):
                continue
            parent = path.removeprefix("pf/anchor/")
            for line in ruleset["rules"] + ruleset["nat"]:
                for target in re.findall(r'\banchor\s+"([^"]+)"', line):
                    if anchor in (target.strip("/"), (parent + "/" + target).strip("/")):
                        references.append(parent)
        same_state = all(before.rows["firewall", k] == after.rows["firewall", k]
                         for k in ("pf/status", "pf/references"))
        print(f"post-uninstall PF {anchor}: rules={len(policy['rules'])}, "
              f"nat={len(policy['nat'])}, tables={len(policy['tables'])}, "
              f"children={len(children)}, explicit references={len(references)}, "
              f"original status and enable references restored={same_state}", flush=True)
        if (policy == {"rules": [], "nat": [], "tables": {}} and not children
                and not references and same_state):
            return {key}  # PF can retain an empty namespace (ruling msg#892).
    return set()


def assert_driver_notice(stdout, retained, *, recorded=None):
    preexisting = recorded is not None
    prefix = "pre-existing shared driver" if preexisting else "shared driver"
    suffix = "it belongs to other software" if preexisting else "remove it yourself if no other software uses it"
    notices = re.findall(rf"^[ \t]*left in place: {prefix} service (\S+) image (.+?); {suffix}\s*$",
                         stdout, re.M | re.I)
    assert len(notices) == len(retained) and {name.lower() for name, _ in notices} == retained.keys()
    root = Path(os.environ["SystemRoot"])
    def driver_path(raw):
        path = os.path.expandvars(raw.strip().strip('"')).removeprefix("\\??\\")
        if path.lower().startswith("\\systemroot\\"):
            return root / path[len("\\systemroot\\"):]
        return root / path if not Path(path).is_absolute() else Path(path)
    for name, description in notices:
        source = "as recorded" if preexisting and name.lower() in recorded else "from SCM, now"
        label = f" ({source})"
        assert description.endswith(label), f"expected {source} for {name}: {description}"
        image = description.removesuffix(label)
        config = retained[name.lower()]
        match = re.search(r"^\s*BINARY_PATH_NAME\s*:\s*(.+)$", config, re.M)
        assert match and not image.lower().startswith("unknown"), f"missing shared driver image for {name}"
        assert driver_path(image).samefile(driver_path(match[1])), f"shared driver report differs from SCM for {name}"
        print(f"native shared driver notice verified: {name} image {image} ({source})", flush=True)


class UninstallInventoryMismatch(AssertionError):
    """Inventory object names only, without registry or policy values."""


class Service:
    def __init__(self):
        require_runner()
        binaries = Path(os.environ["ETD_G2_BIN"])
        ext = ".exe" if os.name == "nt" else ""
        self.installer = binaries / ("etd-host" + ext)
        self.client = binaries / ("etd-ctl" + ext)
        if sys.platform == "win32":
            base = Path(os.environ["ProgramFiles"]) / "EasyTierDesk"
            self.state = Path(os.environ["ProgramData"]) / "EasyTierDesk"
        elif sys.platform == "darwin":
            base = Path("/Library/Application Support/easytier-desk")
            self.state = base / "state"
        else:
            base = Path("/usr/local/lib/easytier-desk")
            self.state = Path("/var/lib/easytier-desk")
        self.host = base / self.installer.name
        self.cores = base / "cores"
        self.core = self.cores / os.environ["ETD_G2_SHA"] / ("easytier-core" + ext)
        self.runtime = self.state / "run"
        self.retained_drivers = {}
        self.preexisting_drivers = {}
        self.recorded_driver_images = set()
        self.adapter_indices = {}
        self.workers_seen = set()

    def settle_workers(self, baseline, snapshot):
        # The SH pool can still be idle in this native sample. Remove only
        # exact, verified identities after observing their exit within 15 s.
        workers = management_processes(baseline, snapshot, self.host)
        self.workers_seen.update(workers)
        assert_exited(self.workers_seen, timeout=15)
        for pid, _ in workers:
            del snapshot.rows["process", str(pid)]

    def verify_bundle(self):
        expected = {self.core.name: os.environ["ETD_G2_SHA"]}
        if os.name == "nt":
            source = self.installer.parent / "cores" / "2.7.1"
            for name in ("Packet.dll", "wintun.dll", "WinDivert64.sys"):
                expected[name] = digest(source / name)
        actual = {}
        for entry in self.core.parent.iterdir():
            assert entry.is_file() and not entry.is_symlink(), entry.name
            actual[entry.name] = digest(entry)
        assert actual == expected, f"installed bundle differs: {sorted(actual)}"
        print(f"installed bundle SHA-256 verified: {sorted(actual.items())}", flush=True)

    def report_effects(self, instance):
        state = self.view(instance)
        print(f"instance epoch={state.get('epoch')} state={state.get('state')}", flush=True)
        for row in self.effects():
            print(f"{row['kind']} {row['state']}: {row.get('last_error') or ''}", flush=True)
        if os.name == "nt":
            self.report_windows_state("instance observation")

    def report_windows_state(self, stage):
        import psutil
        print(f"Windows {stage} at {time.time():.3f}", flush=True)
        for name in ("easytier-desk-host", "wintun", "WinDivert"):
            result = command("sc.exe", "queryex", name, check=False)
            fields = [line.strip() for line in result.stdout.splitlines()
                      if re.match(r"\s*(STATE|PID|CHECKPOINT|WAIT_HINT)\s*:", line)]
            print(f"SCM {name}: exit={result.returncode} {' '.join(fields)}", flush=True)
        psutil.process_iter.cache_clear()
        # Container image paths may not exist in the host filesystem.
        # Compare the installed path just as crash_installed does.
        cores = [p.info["pid"] for p in psutil.process_iter(["pid", "exe"], ad_value=None)
                 if p.info["exe"] and Path(p.info["exe"]) == self.core]
        print(f"installed kernel PIDs: {cores}", flush=True)
        if (self.state / "ledger.sqlite3").is_file():
            for row in self.effects():
                if row["kind"] == "driver":
                    print("driver ledger: " + json.dumps(row, sort_keys=True), flush=True)

    def report_stop_logs(self, offsets):
        lines = 0
        for path in sorted(self.state.glob("host.log*")):
            with path.open("rb") as host_log:
                host_log.seek(offsets.get(path, 0))
                for data in host_log:
                    line = data.decode("utf-8", "replace").strip()
                    if re.search(r"secret|password|token|private.key|authorization", line, re.I):
                        continue
                    if re.search(r"stop|shut|reclaim|driver|supervisor|WARN|ERROR", line, re.I):
                        print(f"host after uninstall request: {line[:600]}", flush=True)
                        lines += 1
        print(f"host shutdown log entries: {lines}", flush=True)

    def uninstall(self):
        # SCM and the product reclaimer may still be servicing the outstanding
        # lifecycle request. Read the durable phase even on a subprocess timeout.
        offsets = {}
        if os.name == "nt":
            self.report_windows_state("before uninstall STOP")
            offsets = {p: p.stat().st_size for p in self.state.glob("host.log*")}
        started = time.monotonic()
        try:
            result = command(self.installer, "uninstall", check=False,
                             timeout=240 if os.name == "nt" else 60)
        except subprocess.TimeoutExpired as error:
            for label, data in (("stdout", error.stdout), ("stderr", error.stderr)):
                print(f"uninstall {label}: {(data or b'').decode('utf-8', 'replace').strip()}")
            self.report_uninstall_phase()
            raise
        finally:
            if os.name == "nt":
                print(f"uninstall elapsed: {time.monotonic() - started:.1f}s; "
                      "test command deadline: 240s", flush=True)
                self.report_windows_state("after uninstall")
                self.report_stop_logs(offsets)
        if result.returncode:
            print(f"uninstall exited {result.returncode}; stdout={result.stdout.strip()} "
                  f"stderr={result.stderr.strip()}")
            self.report_uninstall_phase()
            if os.name == "nt" and "service did not stop" in result.stderr:
                # Observe the original STOP without retrying it. The product's
                # wait can expire while a slow native shutdown is still draining.
                end = time.monotonic() + 120
                while time.monotonic() < end:
                    status = command("sc.exe", "queryex", "easytier-desk-host", check=False)
                    if status.returncode or "STOPPED" in status.stdout:
                        break
                    time.sleep(5)
                self.report_windows_state(f"STOP follow-up at {time.monotonic() - started:.1f}s")
                self.report_stop_logs(offsets)
        return result

    def report_uninstall_phase(self):
        status = command(self.installer, "uninstall", "--status", check=False)
        print(f"uninstall --status ({status.returncode}): "
              f"{status.stdout.strip()} {status.stderr.strip()}", flush=True)

    @contextmanager
    def installed(self, *, fixture_tunnel=False, install=None, uninstall=None):
        """Install, yield, uninstall, then compare the machine with before
        the install. `install` and `uninstall` replace `etd-host install`
        and `etd-host uninstall` (the MSI runs them itself); `uninstall`
        returns a CompletedProcess."""
        if self.state.exists() or self.host.exists() or self.cores.exists():
            raise RuntimeError("test needs a fresh service installation")
        before = self.inventory()
        if install is None:
            self.call(self.installer, "install")
        else:
            install()
        try:
            self.verify_bundle()
            version = self.call(self.core, "--version").strip()
            assert re.fullmatch(r"easytier-core 2\.7\.1-0d9c52b1(?:-\S+)?", version), version
            status = eventually("installed service self-check", lambda: self.ctl("status"),
                                lambda body: body["host"]["phase"] == "serving")
            assert status["host"]["mode"] == "service" and status["host"]["role"] == "admin"
            assert status["default_core_version"] == "2.7.1", status
            print(f"installed service handshake: serving, admin; kernel probe: {version}", flush=True)
            yield self
        finally:
            # Batch B reports the full before/after delta for the MpsSvc
            # Quarantine group created on interface changes (msg#4546).
            batch_b_tunnel = (fixture_tunnel and os.environ.get("GITHUB_REF_NAME") ==
                              "wbs/CB-windows-network-proof" and
                              os.environ.get("ETD_WINDOWS_BATCH_B_CASE") in ("acl", "wireguard", "dns"))
            if fixture_tunnel and not batch_b_tunnel:
                # The foreign IPv6 tunnel alone changes MpsSvc Quarantine
                # even 180 s after its removal (45863459869). The full
                # before-network -> after-purge comparison already covers
                # this group with the tunnel present. Compare uninstall
                # from its new, post-fixture baseline too. The clean-install
                # job checks every group across the entire install lifetime.
                group = "wfp-group/fwpm_provider_mpssvc_wf/fwpm_sublayer_mpssvc_quarantine"
                key = ("firewall", group)
                teardown = self.inventory()
                for prior, current, name in ((before.rows, teardown.rows, key),
                                             (before.policy_filters, teardown.policy_filters, group)):
                    if name in current:
                        prior[name] = current[name]
                    else:
                        prior.pop(name, None)
            # Inventory the result even when a failed uninstall retains files.
            result = self.uninstall() if uninstall is None else uninstall()
            if not result.returncode:
                eventually("uninstall journal closed",
                           lambda: self.call(self.installer, "uninstall", "--status"),
                           lambda status: status.startswith("No maintenance journal:"))
                if self.retained_drivers:
                    assert_driver_notice(result.stdout, self.retained_drivers)
                if self.preexisting_drivers:
                    assert_driver_notice(result.stdout, self.preexisting_drivers, recorded=self.recorded_driver_images)
                if (self.state / "ledger.sqlite3").exists():
                    assert all(r["state"] == "reclaimed" for r in self.effects()), "open ledger effects after uninstall"
            after = self.inventory()
            assert_exited(self.workers_seen, timeout=15)
            delta = before.delta(after) - managed_service_changes(before, after)
            delta -= runner_noise(before, after) | tun_created(before, after)
            delta -= adapter_defaults(before, after, self.adapter_indices)
            delta -= system_policy_changes(before, after, "uninstalled", fixture_tunnel=batch_b_tunnel)
            if sys.platform == "darwin":
                delta -= empty_pf_namespace(before, after)
            for name in self.retained_drivers:
                key = ("service", name)
                if key not in before.rows and after.rows.get(key) == self.retained_drivers[name]:
                    delta.discard(key)
            files = [str(p) for p in (self.cores, self.host) if p.exists()]
            if delta or files:
                objects = [*sorted(delta), *(("installed-file", path) for path in files)]
                raise UninstallInventoryMismatch(
                    f"uninstall exit={result.returncode} inventory class/name={json.dumps(objects)}"
                )
            assert result.returncode == 0, f"service uninstall exited {result.returncode}"

    @staticmethod
    def call(*args):
        result = command(*args, check=False)
        if result.returncode:
            raise RuntimeError(f"{Path(args[0]).name} {args[1]} exited {result.returncode}: "
                               f"{result.stderr.strip()}")
        return result.stdout

    def ctl(self, *args):
        return json.loads(self.call(self.client, "--json", *args))

    def apply(self, spec, instance, request, revision, check=True):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            args = [self.client, "--json", "apply", "--start", "-f", path,
                    "--instance", instance, "--request-id", request, "--expected-revision", revision]
            if check:
                return json.loads(self.call(*args))
            return command(*args, check=False)

    def effects(self):
        # A fresh read transaction, never a second ledger writer.
        uri = (self.state / "ledger.sqlite3").as_uri() + "?mode=ro"
        db = sqlite3.connect(uri, uri=True)
        try:
            return [json.loads(row[0]) for row in db.execute("SELECT payload FROM effects")]
        finally:
            db.close()

    def receipt(self, tag):
        uri = (self.state / "ledger.sqlite3").as_uri() + "?mode=ro"
        db = sqlite3.connect(uri, uri=True)
        try:
            row = db.execute("SELECT payload FROM requests WHERE id = ?", (tag,)).fetchone()
            return json.loads(row[0])["receipt"] if row else None
        finally:
            db.close()

    def view(self, instance):
        result = command(self.client, "--json", "--timeout", "2", "status", check=False)
        if result.returncode == 3:
            return {}
        if result.returncode:
            raise RuntimeError(result.stderr)
        body = json.loads(result.stdout)
        return next((row["status"] or {} for row in body["instances"]
                     if row["instance_id"] == instance), {})

    def ready(self, instance, after=0):
        def ready_or_failed(status):
            if status.get("state") in ("quarantined", "gave_up", "cut_unconfirmed"):
                raise AssertionError(f"recovery stopped: {status}")
            return status.get("state") in ("ready_basic", "ready_full") and status["epoch"] > after
        try:
            return eventually("new ready generation", lambda: self.view(instance), ready_or_failed,
                              timeout=240 if os.name == "nt" else 75)
        except AssertionError:
            self.report_effects(instance)
            logs = command(self.client, "--json", "logs", instance, "--tail", "100", check=False)
            for line in logs.stdout.splitlines():
                entry = json.loads(line)
                text = entry.get("text", "")
                if (re.search(r"error|fail|denied|invalid|panic|not found|unsupported", text, re.I)
                        and not re.search(r"secret|password|token|key[ =]|g2-log-probe", text, re.I)):
                    print(f"{entry.get('source')}: {text[:500]}")
            raise

    def inventory(self, extra=(), other_run_dirs=()):
        return capture(self.runtime, [self.host, self.cores, *extra], other_run_dirs)

    def stop(self):
        if os.name == "nt":
            self.report_windows_state("before explicit STOP")
            offsets = {p: p.stat().st_size for p in self.state.glob("host.log*")}
            try:
                self.call("sc.exe", "stop", "easytier-desk-host")
                eventually("SCM stopped", lambda: output("sc.exe", "query", "easytier-desk-host"),
                           lambda text: "STOPPED" in text)
            finally:
                self.report_windows_state("after explicit STOP")
                self.report_stop_logs(offsets)
        elif sys.platform == "darwin":
            self.call("launchctl", "bootout", "system/easytier-desk-host")
        else:
            self.call("systemctl", "stop", "easytier-desk-host.service")

    def start(self):
        if os.name == "nt":
            self.call("sc.exe", "start", "easytier-desk-host")
        elif sys.platform == "darwin":
            self.call("launchctl", "bootstrap", "system",
                      "/Library/LaunchDaemons/easytier-desk-host.plist")
        else:
            self.call("systemctl", "start", "easytier-desk-host.service")

    def crash_installed(self, image):
        if image not in (self.host, self.core):
            raise ValueError("expected an installed test image")
        # psutil pins process creation time in kill() and checks PID reuse.
        import psutil
        matches = []
        for proc in psutil.process_iter(["pid", "exe"], ad_value=None):
            exe = proc.info["exe"]
            if exe and Path(exe) == image:
                matches.append(proc)
        assert len(matches) == 1, f"expected one process running {image}, found {len(matches)}"
        target = matches[0]
        target.kill()
        target.wait(15)
        if image == self.host and os.name == "nt":
            eventually("SCM stopped", lambda: output("sc.exe", "query", "easytier-desk-host"),
                       lambda text: "STOPPED" in text)
            self.start()
        return target.pid


class Desktop:
    def __init__(self, instance, request, revision, directory):
        self.env = dict(os.environ, ETD_G2_INSTANCE=instance, ETD_G2_REQUEST=request,
                        ETD_G2_REVISION=revision)
        self.directory = Path(directory)

    def args(self, action):
        path = self.directory / action
        path.unlink(missing_ok=True)
        return ([os.environ["ETD_G2_TEST_IMAGE"], "--exact", "desktop::peer", "--nocapture"],
                dict(self.env, ETD_G2_DESKTOP=action, ETD_G2_REPLY=str(path)), path)

    @contextmanager
    def connected(self, action):
        args, env, path = self.args(action)
        proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            if action == "hold":
                eventually("desktop handshake", path.exists, bool)
            yield
            assert proc.poll() is None, "desktop exited before the simulated UI crash"
        finally:
            proc.kill()
            proc.wait(timeout=10)

    def read(self, action):
        args, env, path = self.args(action)
        result = command(*args, env=env, check=False)
        if result.returncode:
            raise AssertionError(f"desktop {action} failed: {result.stderr}")
        return json.loads(path.read_bytes())
