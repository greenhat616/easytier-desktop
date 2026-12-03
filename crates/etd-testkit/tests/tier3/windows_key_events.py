"""Counts-only Windows Event Log checks for disposable System-service proof runs."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from threading import Timer
import time
import uuid
from xml.etree import ElementTree

from service import require_runner

NO_WINDOW = 0x08000000
SOURCES = {"Application": "ETDProofApplication", "System": "ETDProofSystem"}


class EventWindow:
    def __init__(self):
        require_runner()
        self.start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.channels = set(SOURCES)
        self.canaries = {name: set() for name in SOURCES}

    def mark(self):
        for log, provider in SOURCES.items():
            marker = f"etd-proof-{uuid.uuid4()}"
            result = subprocess.run(["eventcreate.exe", "/L", log, "/SO", provider, "/ID", "147",
                                     "/T", "INFORMATION", "/D", marker],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=30, creationflags=NO_WINDOW)
            if result.returncode:
                raise RuntimeError("event canary write failed")
            self.canaries[log].add(marker)

    def read(self, patterns):
        path = Path(__file__).with_name("windows_key_events.ps1")
        with subprocess.Popen(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(path),
                               self.start, json.dumps(sorted(self.channels))],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, creationflags=NO_WINDOW) as proc:
            timer = Timer(180, proc.kill)
            timer.start()
            counts, sizes = Counter(), Counter()
            seen = {log: set() for log in SOURCES}
            channels = set()
            scm = 0
            try:
                for raw in proc.stdout:
                    event = json.loads(raw)
                    name = event["channel"]
                    if "xml" not in event:
                        channels.add(name)
                        continue
                    xml = event["xml"]
                    values = [s for s in ElementTree.fromstring(xml).itertext() if s]
                    payloads = [xml.encode(), (event["message"] or "").encode(), *(s.encode() for s in values)]
                    if any(marker in data for marker in patterns for data in payloads):
                        raise AssertionError("fixture marker in Windows Event Log")
                    counts[name] += 1
                    sizes[name] += len(payloads[0])
                    if name in SOURCES and event["provider"] == SOURCES[name] and event["id"] == 147:
                        seen[name].update(self.canaries[name].intersection(values))
                    if (name == "System" and event["provider"] == "Service Control Manager"
                            and any(s.casefold() in ("easytier-desk-host", "easytier desktop host") for s in values)):
                        scm += 1
                if proc.wait() or not self.channels <= channels:
                    raise RuntimeError("incomplete Windows event window")
            finally:
                timer.cancel()
                if proc.poll() is None:
                    proc.kill()
        self.channels.update(channels)
        return counts, sizes, seen, scm

    def verify(self, phase, patterns=()):
        deadline = time.monotonic() + 45
        while True:
            counts, sizes, seen, scm = self.read(patterns)
            if all(counts[name] and seen[name] == self.canaries[name] for name in SOURCES) and scm:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"event visibility control failed: Application={len(seen['Application'])} "
                                   f"System={len(seen['System'])} SCM={scm}")
            time.sleep(2)
        for name in sorted(self.channels):
            print(f"Windows Event Log {phase} channel={name} records={counts[name]} xml-bytes={sizes[name]} "
                  f"canaries={len(seen.get(name, ()))} hits=0", flush=True)
        print(f"Windows Event Log {phase} service-control-manager={scm}", flush=True)
