"""Inspect only the product images used by this hosted fixture in Windows crash storage."""
import io
import os
from pathlib import Path
import re
import stat
import winreg

from service import require_runner
from windows_key_checks import ProofFailure

IMAGES = ("etd-host.exe", "easytier-core.exe", "etd-ctl.exe")
LOCAL_DUMPS = r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"


def entries(directory):
    try:
        with os.scandir(directory) as listing:
            return list(listing)
    except FileNotFoundError:
        return []


def regular(entry):
    info = entry.stat(follow_symlinks=False)
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError("linked crash artifact")
    return info


def local_app_folders():
    system_profile = Path(os.environ["SystemRoot"]) / "System32/config/systemprofile"
    return Path(os.environ["LOCALAPPDATA"]), system_profile / "AppData/Local"


def dump_locations():
    local_app = local_app_folders()
    locations = {local / "CrashDumps" for local in local_app}
    for image in ("", *IMAGES):
        path = LOCAL_DUMPS + ("\\" + image if image else "")
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value, kind = winreg.QueryValueEx(key, "DumpFolder")
        except FileNotFoundError:
            continue
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            raise RuntimeError("unrecognized dump folder configuration")
        for local in local_app:
            # Expand in both the interactive runner's and LocalSystem's profiles.
            expanded = re.sub(r"%localappdata%", lambda _: str(local), value, flags=re.I)
            expanded = re.sub(r"%userprofile%", lambda _: str(local.parent.parent), expanded, flags=re.I)
            expanded = re.sub(r"%appdata%", lambda _: str(local.parent / "Roaming"), expanded, flags=re.I)
            if local == local_app[1]:
                expanded = re.sub(r"%(temp|tmp)%", lambda _: str(Path(os.environ["SystemRoot"]) / "Temp"),
                                  expanded, flags=re.I)
            target = Path(os.path.expandvars(expanded))
            if not target.is_absolute() or target.drive.startswith("\\\\") or "%" in str(target):
                raise RuntimeError("unsupported dump folder")
            locations.add(target)
    return locations


def is_product_report(folder):
    if folder.is_junction() or folder.is_symlink():
        raise RuntimeError("linked WER report directory")
    if any(re.search(r"(?:^|_)" + re.escape(image) + r"(?:_|$)", folder.name, re.I) for image in IMAGES):
        return True
    # WER may bucket reports under truncated or generic names. Read only
    # the application identity from report metadata before selecting files.
    metadata = folder / "Report.wer"
    if metadata.is_symlink() or metadata.is_junction():
        raise RuntimeError("linked WER report metadata")
    try:
        with metadata.open("rb") as source:
            signature = source.read(2)
            source.seek(0)
            encoding = "utf-16" if signature in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            with io.TextIOWrapper(source, encoding=encoding, errors="replace") as lines:
                for line in lines:
                    field, _, value = line.rstrip().partition("=")
                    if field.casefold() in ("apppath", "nsappname", "originalfilename", "appname"):
                        if Path(value.strip('"')).name.casefold() in IMAGES:
                            return True
    except FileNotFoundError:
        pass
    return False


def inventory():
    found = {}
    def note(entry, kind):
        info = regular(entry)
        if stat.S_ISREG(info.st_mode):
            found[Path(entry.path)] = (kind, info.st_ino, info.st_mtime_ns, info.st_size)
    def report_files(folder):
        for entry in entries(folder):
            if stat.S_ISDIR(regular(entry).st_mode):
                report_files(entry.path)
            else:
                note(entry, "dump" if entry.name.casefold().endswith((".dmp", ".mdmp", ".hdmp")) else "report-file")
    for base in {Path(os.environ["ProgramData"]), *local_app_folders()}:
        root = base / "Microsoft/Windows/WER"
        for store in ("ReportQueue", "ReportArchive"):
            for entry in entries(root / store):
                if entry.is_dir(follow_symlinks=False) and is_product_report(Path(entry.path)):
                    info = regular(entry)
                    found[Path(entry.path)] = ("report", info.st_ino, info.st_mtime_ns, 0)
                    report_files(entry.path)
    for folder in dump_locations():
        for entry in entries(folder):
            name = entry.name.casefold()
            if name.endswith(".dmp") and name.startswith(tuple(image + "." for image in IMAGES)):
                note(entry, "dump")
    return found


class CrashWindow:
    def __init__(self):
        require_runner()
        if os.environ.get("GITHUB_REF_NAME") != "wbs/CA-windows-key-proof":
            raise RuntimeError("unexpected crash proof target")
        self.before = inventory()
        self.observed_artifact = False

    def check(self, markers, phase):
        patterns = set(markers)
        for marker in markers:
            try:
                patterns.add(marker.decode("utf-8").encode("utf-16le"))
            except UnicodeDecodeError:
                pass
        overlap = max(map(len, patterns)) - 1
        reports = dumps = files = size = hits = 0
        for path, stamp in inventory().items():
            if self.before.get(path) == stamp:
                continue
            self.observed_artifact = True
            if stamp[0] == "report":
                reports += 1
                continue
            dumps += int(stamp[0] == "dump")
            files += 1
            with path.open("rb") as artifact:
                tail = b""
                while chunk := artifact.read(1024 * 1024):
                    body = tail + chunk
                    hits += int(any(p in body for p in patterns))
                    size += len(chunk)
                    tail = body[-overlap:] if overlap else b""
        print(f"Windows WER {phase} new-or-changed-reports={reports} dumps={dumps} "
              f"scanned-files={files} bytes={size} matching-chunks={hits}", flush=True)
        if self.observed_artifact:
            raise ProofFailure("product crash artifacts present")
