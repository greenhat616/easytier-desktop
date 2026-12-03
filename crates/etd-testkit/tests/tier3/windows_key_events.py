"""Counts-only Windows Event Log checks on the hosted proof runner."""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from service import require_runner

NO_WINDOW = 0x08000000
SOURCES = {"Application": "ETDProofApplication", "System": "ETDProofSystem"}


class EventFailure(RuntimeError):
    """Fixed diagnostics, registered channel names and aggregate counts only."""


def timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class EventWindow:
    def __init__(self):
        require_runner()
        if os.name != "nt" or os.environ.get("GITHUB_REF_NAME") != "wbs/CA-windows-key-proof":
            raise EventFailure("unexpected event proof target")
        self.pwsh = Path(os.environ["ETD_PROOF_PWSH"])
        if not self.pwsh.is_absolute() or not self.pwsh.is_file():
            raise EventFailure("runner PowerShell executable missing")
        self.start = timestamp()
        self.channels = set(SOURCES)
        self.canaries = {name: set() for name in SOURCES}
        self.pre_uninstall = {}

    def mark(self):
        for log, provider in SOURCES.items():
            marker = f"etd-proof-{uuid.uuid4()}"
            # Use the same verified shell as the reader. Some runner images do
            # not have the legacy eventcreate utility on the test process PATH.
            script = (
                "$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd() | ConvertFrom-Json; "
                "if (![Diagnostics.EventLog]::SourceExists($p.source)) { "
                "[Diagnostics.EventLog]::CreateEventSource($p.source,$p.log) }; "
                "if ([Diagnostics.EventLog]::LogNameFromSourceName($p.source,'.') -ne $p.log) {exit 3}; "
                "[Diagnostics.EventLog]::WriteEntry($p.source,$p.probe,"
                "[Diagnostics.EventLogEntryType]::Information,147)"
            )
            result = subprocess.run([self.pwsh, "-NoProfile", "-NonInteractive", "-Command", script],
                                    input=json.dumps(dict(source=provider, log=log, probe=marker)).encode(),
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=30, creationflags=NO_WINDOW)
            if result.returncode:
                raise EventFailure(f"probe write failed in {log}")
            self.canaries[log].add(marker)

    def read(self, patterns, *, full=False, sentinel=False):
        script = Path(__file__).with_name("windows_key_events.ps1")
        # Windows event binary properties may store textual values as UTF-16LE.
        binary_patterns = set(patterns)
        for value in patterns:
            try:
                binary_patterns.add(value.decode("utf-8").encode("utf-16le"))
            except UnicodeDecodeError:
                pass
        payload = dict(start=self.start, end=timestamp(), channels=sorted(self.channels),
                       probes=sorted(set.union(*self.canaries.values())), sentinel=sentinel,
                       patterns=[base64.b64encode(p).decode("ascii") for p in patterns],
                       binaryPatterns=[base64.b64encode(p).decode("ascii") for p in binary_patterns])
        proc = subprocess.run([self.pwsh, "-NoProfile", "-NonInteractive", "-File", str(script),
                               "full" if full else "required"], input=json.dumps(payload).encode(),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              creationflags=NO_WINDOW, timeout=600 if full else 180)
        if proc.returncode == 2:
            raise EventFailure("unexpected event proof target")
        if proc.returncode:
            raise EventFailure("Windows event enumeration failed")
        summaries = [json.loads(line) for line in proc.stdout.splitlines()]
        if not summaries or summaries.pop() != {"complete": True}:
            raise EventFailure("incomplete Windows event enumeration")
        rows = {r["channel"]: r for r in summaries}
        if len(rows) != len(summaries) or not self.channels <= rows.keys():
            raise EventFailure("missing or repeated channel summary")
        self.channels.update(name for name, row in rows.items() if row["required"])
        return rows

    def require_visible(self, rows):
        unreadable = sorted(name for name in self.channels if rows[name]["state"] != "read")
        if unreadable:
            raise EventFailure(f"required unreadable channels {json.dumps(unreadable)}")
        return (all(rows[name]["records"] > 0 and set(rows[name]["probes"]) == probes
                    for name, probes in self.canaries.items()) and rows["System"]["scm"] > 0)

    def qualify_scanner(self):
        # These UUIDs are public test messages. Exercise the actual leak matcher
        # on both raw event XML and formatted messages before creating any keys.
        self.mark()
        raw_probe = f"etd-raw-{uuid.uuid4()}"
        # Only this public control appears in event data, never a key marker.
        result = subprocess.run([self.pwsh, "-NoProfile", "-NonInteractive", "-Command",
                                 "$b=[Text.Encoding]::Unicode.GetBytes([Console]::In.ReadToEnd()); "
                                 "[Diagnostics.EventLog]::WriteEntry('ETDProofApplication','Binary control',"
                                 "[Diagnostics.EventLogEntryType]::Information,148,0,$b)"],
                                input=raw_probe.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, creationflags=NO_WINDOW)
        if result.returncode:
            raise EventFailure("public binary probe write failed")
        markers = [raw_probe.encode(), *(p.encode() for probes in self.canaries.values() for p in probes)]
        deadline = time.monotonic() + 45
        while True:
            rows = self.read(markers, sentinel=True)
            if (self.require_visible(rows) and rows["Application"]["sentinelBinary"] > 0
                    and all(rows[name]["hits"] > 0 and rows[name]["sentinelXml"] > 0
                            and rows[name]["sentinelMessage"] > 0 for name in SOURCES)):
                return
            if time.monotonic() >= deadline:
                raise EventFailure("public scanner controls missing: " + ", ".join(
                    f"{name} records={rows[name]['records']} own-probes={len(rows[name]['probes'])} "
                    f"xml={rows[name]['sentinelXml']} formatted={rows[name]['sentinelMessage']} "
                    f"binary={rows[name]['sentinelBinary']} scm={rows[name]['scm']}" for name in SOURCES))
            time.sleep(2)

    def verify(self, phase, patterns=(), *, before_uninstall=False, full=False):
        deadline = time.monotonic() + 45
        while True:
            rows = self.read(patterns, full=full)
            for name, row in rows.items():
                if row["hits"]:
                    raise EventFailure(f"event marker in channel {name}: {int(row['hits'])} records")
            if self.require_visible(rows):
                break
            if time.monotonic() >= deadline:
                raise EventFailure(f"event controls missing Application={len(rows['Application']['probes'])} "
                                   f"System={len(rows['System']['probes'])} SCM={rows['System']['scm']}")
            time.sleep(2)
        if before_uninstall:
            self.pre_uninstall = {name: rows[name]["records"] for name in self.channels}
        if full:
            if not self.pre_uninstall:
                raise EventFailure("missing pre-uninstall sample")
            for name, previous in self.pre_uninstall.items():
                if rows[name]["records"] < previous:
                    raise EventFailure(f"required channel lost records after pre-uninstall sample: {name}")
        for name in sorted(self.channels):
            row = rows[name]
            print(f"Windows Event Log {phase} channel={name} records={row['records']} "
                  f"xml-bytes={row['bytes']} canaries={len(set(row['probes']))} "
                  f"unformatted={row['unformatted']} hits=0", flush=True)
        if full:
            security = rows.get("Security")
            security_state = security["state"] if security else "not-enabled-or-absent"
            print(f"Windows Event Log {phase} Security state={security_state} "
                  f"records={security['records'] if security else 0}", flush=True)
            unreadable = sorted(name for name, row in rows.items() if row["state"] != "read")
            print(f"Windows Event Log {phase} channels-read={len(rows) - len(unreadable)} "
                  f"nonempty={sum(r['records'] > 0 for r in rows.values())} "
                  f"records={sum(r['records'] for r in rows.values())} "
                  f"xml-bytes={sum(r['bytes'] for r in rows.values())} "
                  f"unformatted={sum(r['unformatted'] for r in rows.values())} "
                  f"unreadable={json.dumps(unreadable)} hits=0", flush=True)
        print(f"Windows Event Log {phase} service-control-manager={rows['System']['scm']}", flush=True)
