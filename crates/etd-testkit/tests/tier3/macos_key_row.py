"""Qualify the launchd topology with plain peers before creating fixture keys."""
import os
import subprocess
import sys
import time

from batch_a_key_baseline import run as installed_control
from batch_a_keys import ProofFailure, ServiceLog, run as key_row
from service import Service, require_runner

def wait_for_next_log_second():
    # log show --start uses whole seconds. Exclude the entire second in
    # which the key-free scan ended, even if sleep returns early.
    second_ns = 1_000_000_000
    cutoff = (time.time_ns() // second_ns + 1) * second_ns
    remaining = cutoff - time.time_ns()
    while remaining > 0:
        time.sleep(remaining / second_ns)
        remaining = cutoff - time.time_ns()


def measure_keyless_log(log):
    # Hold the workload in each state to distinguish visibility at entry and
    # after a settling interval. All queries start before this plain install.
    samples = []

    def sample(phase):
        for delay in (0, 30):
            if delay:
                time.sleep(delay)
            counts, _, _ = log.read_counts(())
            samples.append((phase, delay, counts))

    try:
        installed_control(sample_log=sample)
    finally:
        for phase, delay, (host, core, launchd, helpers) in samples:
            print(f"keyless-log {phase} delay={delay} cumulative host={host} kernel={core} "
                  f"launchd={launchd} helpers={helpers}", flush=True)


if __name__ == "__main__":
    require_runner()
    assert sys.platform == "darwin" and os.environ.get("GITHUB_REF_NAME") == "wbs/CA-macos-key-proof"
    row = sys.argv[1]
    assert row in ("own_keys", "credential", "managed_credentials", "keyless_log")
    try:
        native = subprocess.run([os.environ["ETD_G2_NATIVE_PEER_FIXTURE"], "--ignored", "--exact",
                                 "qualify_plain_native_peer_fixture", "--nocapture"], capture_output=True, timeout=180)
        if native.returncode:
            raise SystemExit("native loopback qualification failed; key cell skipped")
        print("native loopback mutual Nodes verified", flush=True)
        baseline_log = ServiceLog(Service())
        if row == "keyless_log":
            measure_keyless_log(baseline_log)
            sys.exit(0)
        installed_control()
        print("installed plain loopback peering and cleanup verified", flush=True)
        # Qualify the OS log source on the completed plain install first.
        # The key row constructs a fresh time window after this control.
        try:
            baseline_log.scan((), "key-free")
        except ProofFailure as error:
            raise SystemExit(f"key-free unified-log qualification failed: {error}") from None
        _, host, core, launchd, helpers, _ = baseline_log.samples[-1]
        print(f"key-free unified-log host={host} kernel={core} launchd={launchd} helpers={helpers}", flush=True)
        wait_for_next_log_second()
        key_row(row, "service")
    except Exception:
        raise SystemExit("macOS key cell failed; details suppressed") from None
