#!/usr/bin/env python3
"""
Eli MultiRepair v1.0.0 — super-automatic multi-repair diagnostic tool.

Single-file, Python 3 standard library only. No pip installs needed.

What it does
------------
Point it at a folder, file, drive, or device path. It scans (bounded),
diagnoses, and reports. Dry-run is the DEFAULT: nothing is changed unless
you pass --fix, and even then only safe, non-destructive, reversible
fixes are applied, each recorded in an undo log with a backup directory.

Honest limits
-------------
* It cannot bypass device locks, activation, passwords, or encryption.
* It never restores, erases, formats, or deletes anything.
* It cannot repair physically failing disks — disk checks are read-only.
* It cannot magically recreate missing proprietary files. It can only
  fetch files you explicitly list in your own manifest / URL, or point
  you at official runtime download pages.
* Corrupt-file detection is header/format heuristics, not proof.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import time
import traceback
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Known official runtime pages. We only *link* to these in reports.
# We never auto-download or run installers from them.
# ---------------------------------------------------------------------------
OFFICIAL_RUNTIMES = {
    "python":  ("Python", "https://www.python.org/downloads/"),
    "node":    ("Node.js", "https://nodejs.org/en/download"),
    "java":    ("Java (Temurin)", "https://adoptium.net/temurin/releases/"),
    "dotnet":  (".NET", "https://dotnet.microsoft.com/en-us/download"),
    "vcredist": ("Microsoft Visual C++ Redistributable",
                 "https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist"),
    "directx": ("DirectX End-User Runtime",
                "https://www.microsoft.com/en-us/download/details.aspx?id=35"),
    "git":     ("Git", "https://git-scm.com/downloads"),
    "ffmpeg":  ("FFmpeg", "https://ffmpeg.org/download.html"),
}

# Extensions that should never legitimately be zero bytes.
NONEMPTY_EXTS = {".exe", ".dll", ".dylib", ".so", ".json", ".plist",
                 ".png", ".jpg", ".jpeg", ".gif", ".zip", ".pdf",
                 ".mp3", ".mp4", ".wav", ".bin", ".dat", ".sys", ".ocx"}
EXECUTABLE_EXTS = {".sh", ".command", ".bash", ".zsh", ".py", ".pl", ".rb"}
LOG_EXTS = {".log", ".crash", ".ips"}
LOG_NAME_HINTS = ("error", "crash", "stderr", "traceback", "exception")
ERROR_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\)"), "python-traceback"),
    (re.compile(r"(ModuleNotFoundError|ImportError):?\s*(\S*)"), "missing-python-module"),
    (re.compile(r"(DLL|dylib|shared library).{0,40}(not found|missing|failed to load)", re.I), "missing-library"),
    (re.compile(r"0xc000007b", re.I), "windows-bad-image-0xc000007b"),
    (re.compile(r"(command not found|is not recognized as an internal|No such file or directory)"), "missing-command-or-file"),
    (re.compile(r"(Permission denied|Access is denied|Operation not permitted)"), "permission-denied"),
    (re.compile(r"(Segmentation fault|SIGSEGV|EXC_BAD_ACCESS)"), "crash-segfault"),
    (re.compile(r"\b(FATAL|ERROR|Exception|failed)\b", re.I), "generic-error"),
]

# Self-fix lookup: our own errors -> plain-English cause + suggested remedy.
KNOWN_ERRORS = {
    "PermissionError": "No permission for that path. Re-run from a folder you own, "
                       "or (macOS) grant Full Disk Access to Terminal in System Settings > Privacy.",
    "FileNotFoundError": "Path vanished or was mistyped. Check the path still exists and retry.",
    "NotADirectoryError": "A file was given where a folder was expected (or vice versa).",
    "IsADirectoryError": "A folder was given where a file was expected.",
    "JSONDecodeError": "A JSON file is malformed/truncated. It is reported, never silently rewritten.",
    "InvalidFileException": "A plist file is malformed/truncated. It is reported, never silently rewritten.",
    "URLError": "Download failed (network/DNS/TLS). Check connection and the exact URL you supplied.",
    "TimeoutExpired": "A read-only system probe timed out; that probe is skipped, the scan continues.",
    "OSError": "OS-level error (disk full, locked file, too many open files...). See detail; retry once is automatic.",
}


@dataclass
class Issue:
    category: str            # corrupt|missing|permission|symlink|quarantine|runtime|log|disk|device|app
    severity: str            # info|warning|error
    path: str
    detail: str
    fixable: bool = False
    fix_action: str = ""     # chmod+x|fix-perms|remove-quarantine|create-dir|quarantine-file|fetch
    extra: dict = field(default_factory=dict)


@dataclass
class Report:
    tool: str = "Eli MultiRepair"
    version: str = VERSION
    started: str = ""
    finished: str = ""
    target: str = ""
    mode: str = "dry-run"
    platform: str = ""
    scanned_files: int = 0
    scanned_dirs: int = 0
    truncated_scan: bool = False
    issues: list = field(default_factory=list)
    fixes_applied: list = field(default_factory=list)
    fixes_skipped: list = field(default_factory=list)
    runtimes: dict = field(default_factory=dict)
    disk: dict = field(default_factory=dict)
    devices: dict = field(default_factory=dict)
    self_errors: list = field(default_factory=list)
    notes: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Self-fix: log our own errors, look them up, retry once.
# ---------------------------------------------------------------------------
def describe_error(exc: BaseException) -> dict:
    name = type(exc).__name__
    return {"error": name, "detail": str(exc),
            "known_fix": KNOWN_ERRORS.get(name, "Unknown error — see traceback in report."),
            "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-2000:]}


def safe_call(report: Report, label: str, fn, *args, **kwargs):
    """Run fn; on failure log it and retry exactly once. Returns None on 2nd failure."""
    for attempt in (1, 2):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - self-fix wrapper by design
            entry = describe_error(exc)
            entry.update({"where": label, "attempt": attempt})
            report.self_errors.append(entry)
            if attempt == 2:
                return None
            time.sleep(0.05)
    return None


def run_probe(cmd: list[str], timeout: int = 15) -> dict:
    """Read-only external probe. Never raises."""
    exe = shutil.which(cmd[0])
    if not exe:
        return {"available": False, "command": cmd[0], "output": ""}
    try:
        p = subprocess.run([exe] + cmd[1:], capture_output=True, text=True, timeout=timeout)
        return {"available": True, "command": " ".join(cmd), "returncode": p.returncode,
                "output": (p.stdout or p.stderr or "")[:4000]}
    except Exception as exc:  # noqa: BLE001
        return {"available": True, "command": " ".join(cmd), "error": describe_error(exc), "output": ""}


# ---------------------------------------------------------------------------
# Header / format checks
# ---------------------------------------------------------------------------
def check_pe_header(data: bytes) -> str | None:
    """Return problem string for a Windows PE (.exe/.dll), or None if plausible."""
    if len(data) < 64:
        return f"truncated: only {len(data)} bytes, PE header needs at least 64"
    if data[:2] != b"MZ":
        return "missing MZ signature — not a valid Windows executable/DLL (or corrupt)"
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off <= 0 or pe_off + 4 > len(data):
        return f"truncated: PE header offset {pe_off} beyond end of file ({len(data)} bytes)"
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return "missing PE signature at declared offset — corrupt or not a real PE file"
    return None


MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}


def check_macho_header(data: bytes) -> str | None:
    if len(data) < 4:
        return f"truncated: only {len(data)} bytes"
    if data[:4] not in MACHO_MAGICS:
        return "missing Mach-O magic — not a valid macOS binary (or corrupt)"
    return None


def check_file_content(path: Path, size: int) -> list[Issue]:
    issues: list[Issue] = []
    ext = path.suffix.lower()
    if size == 0:
        if ext in NONEMPTY_EXTS:
            issues.append(Issue("corrupt", "error", str(path),
                                "zero-byte file where content is expected",
                                fixable=True, fix_action="quarantine-file"))
        else:
            issues.append(Issue("corrupt", "warning", str(path), "zero-byte file (may be intentional)"))
        return issues
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError as exc:
        issues.append(Issue("permission", "error", str(path), f"unreadable: {exc}",
                            fixable=True, fix_action="fix-perms"))
        return issues

    if ext in (".exe", ".dll", ".sys", ".ocx"):
        # Need the PE offset region; re-read a bit more if the file is bigger.
        problem = check_pe_header(head if size <= 8192 else head)
        # If PE offset points past our 8K window but inside the file, verify properly.
        if problem and "beyond end of file" in problem and size > 8192:
            try:
                with open(path, "rb") as fh:
                    fh.seek(int.from_bytes(head[0x3C:0x40], "little"))
                    sig = fh.read(4)
                problem = None if sig == b"PE\x00\x00" else "missing PE signature — corrupt"
            except OSError:
                pass
        if problem:
            issues.append(Issue("corrupt", "error", str(path), problem,
                                fixable=True, fix_action="quarantine-file"))
    elif ext in (".dylib",) or (ext == "" and head[:4] in MACHO_MAGICS):
        problem = check_macho_header(head)
        if problem:
            issues.append(Issue("corrupt", "error", str(path), problem,
                                fixable=True, fix_action="quarantine-file"))
    elif ext == ".json":
        try:
            json.loads(path.read_text(encoding="utf-8", errors="strict"))
        except Exception as exc:  # noqa: BLE001
            issues.append(Issue("corrupt", "error", str(path), f"invalid JSON: {exc}",
                                fixable=True, fix_action="quarantine-file"))
    elif ext == ".plist":
        try:
            with open(path, "rb") as fh:
                plistlib.load(fh)
        except Exception as exc:  # noqa: BLE001
            issues.append(Issue("corrupt", "error", str(path), f"invalid plist: {exc}",
                                fixable=True, fix_action="quarantine-file"))
    elif ext in (".png",) and not head.startswith(b"\x89PNG"):
        issues.append(Issue("corrupt", "warning", str(path), "missing PNG signature"))
    elif ext in (".jpg", ".jpeg") and not head.startswith(b"\xff\xd8"):
        issues.append(Issue("corrupt", "warning", str(path), "missing JPEG signature"))
    elif ext == ".zip" and not head.startswith(b"PK"):
        issues.append(Issue("corrupt", "warning", str(path), "missing ZIP (PK) signature"))
    elif ext == ".pdf" and not head.startswith(b"%PDF"):
        issues.append(Issue("corrupt", "warning", str(path), "missing PDF signature"))

    # Shebang pointing at a missing interpreter = missing runtime dependency.
    if head.startswith(b"#!"):
        first = head.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
        interp = first[2:].strip().split()
        if interp:
            target = interp[-1] if os.path.basename(interp[0]) == "env" and len(interp) > 1 else interp[0]
            found = shutil.which(target) if "/" not in target else (target if os.path.exists(target) else None)
            if not found:
                issues.append(Issue("runtime", "warning", str(path),
                                    f"shebang interpreter not found: {target}"))
    return issues


def check_app_bundle(path: Path) -> list[Issue]:
    """macOS .app bundle structure check."""
    issues = []
    contents = path / "Contents"
    if not contents.is_dir():
        issues.append(Issue("app", "error", str(path), ".app bundle missing Contents/ directory",
                            fixable=True, fix_action="create-dir",
                            extra={"create": str(contents)}))
        return issues
    plist = contents / "Info.plist"
    if not plist.exists():
        issues.append(Issue("app", "error", str(path), ".app bundle missing Contents/Info.plist"))
    else:
        issues += check_file_content(plist, plist.stat().st_size)
        try:
            with open(plist, "rb") as fh:
                info = plistlib.load(fh)
            exe_name = info.get("CFBundleExecutable")
            if exe_name:
                exe = contents / "MacOS" / str(exe_name)
                if not exe.exists():
                    issues.append(Issue("app", "error", str(exe),
                                        "CFBundleExecutable named in Info.plist is missing"))
                elif os.name == "posix" and not os.access(exe, os.X_OK):
                    issues.append(Issue("permission", "error", str(exe),
                                        "app executable is not marked executable (+x)",
                                        fixable=True, fix_action="chmod+x"))
        except Exception:
            pass  # invalid plist already reported above
    if not (contents / "MacOS").is_dir():
        issues.append(Issue("app", "warning", str(path), ".app bundle missing Contents/MacOS/ directory",
                            fixable=True, fix_action="create-dir",
                            extra={"create": str(contents / "MacOS")}))
    return issues


def quarantine_xattr(path: Path) -> str | None:
    """Return com.apple.quarantine value if present (macOS), else None."""
    if sys.platform != "darwin":
        return None
    try:
        if hasattr(os, "listxattr") and "com.apple.quarantine" in os.listxattr(path):  # type: ignore[attr-defined]
            return os.getxattr(path, "com.apple.quarantine").decode("utf-8", "replace")  # type: ignore[attr-defined]
    except OSError:
        pass
    # Fallback to the xattr CLI (some Python builds lack listxattr on macOS).
    probe = run_probe(["xattr", "-p", "com.apple.quarantine", str(path)], timeout=5)
    if probe.get("available") and probe.get("returncode") == 0 and probe.get("output", "").strip():
        return probe["output"].strip()
    return None


def scan_log_file(path: Path, max_bytes: int = 262144) -> list[Issue]:
    issues, seen = [], set()
    try:
        text = path.read_bytes()[:max_bytes].decode("utf-8", "replace")
    except OSError:
        return issues
    for line in text.splitlines():
        for pattern, kind in ERROR_PATTERNS:
            if kind in seen:
                continue
            m = pattern.search(line)
            if m:
                seen.add(kind)
                issues.append(Issue("log", "warning", str(path),
                                    f"[{kind}] {line.strip()[:200]}"))
    return issues


# ---------------------------------------------------------------------------
# Runtime / dependency heuristics
# ---------------------------------------------------------------------------
def check_runtimes(target: Path) -> tuple[dict, list[Issue]]:
    found, issues = {}, []
    for key, cmd in [("python", "python3"), ("node", "node"), ("java", "java"),
                     ("dotnet", "dotnet"), ("git", "git"), ("ffmpeg", "ffmpeg")]:
        found[key] = shutil.which(cmd) or shutil.which(key) or None
    # Heuristics from files present in the target.
    hints = []
    if target.is_dir():
        names = {p.name.lower() for p in list(target.iterdir())[:500]} if target.exists() else set()
        if "package.json" in names:
            hints.append("node")
        if names & {"requirements.txt", "pyproject.toml", "setup.py", "pipfile"}:
            hints.append("python")
        if any(n.endswith((".csproj", ".sln")) for n in names):
            hints.append("dotnet")
        if any(n.endswith((".jar", ".war")) for n in names) or "pom.xml" in names:
            hints.append("java")
        if any(n.endswith((".exe", ".dll")) for n in names) and sys.platform.startswith("win"):
            hints.append("vcredist")
    for key in sorted(set(hints)):
        if key in found and not found[key]:
            name, url = OFFICIAL_RUNTIMES[key]
            issues.append(Issue("runtime", "warning", str(target),
                                f"project hints it needs {name}, which was not found on PATH. "
                                f"Official download: {url}"))
        elif key == "vcredist":
            name, url = OFFICIAL_RUNTIMES[key]
            issues.append(Issue("runtime", "info", str(target),
                                f"Windows binaries present — if you see missing-DLL errors, "
                                f"install {name}: {url}"))
    return found, issues


# ---------------------------------------------------------------------------
# Disk + device probes (read-only, honest limits)
# ---------------------------------------------------------------------------
def check_disk(target: Path) -> dict:
    result: dict = {"read_only": True,
                    "note": "Read-only health info only. This tool never formats, "
                            "repairs filesystems, or writes to disks."}
    try:
        usage = shutil.disk_usage(str(target if target.exists() else Path.cwd()))
        result["space"] = {"total_gb": round(usage.total / 1e9, 2),
                           "free_gb": round(usage.free / 1e9, 2),
                           "used_percent": round(100 * usage.used / max(usage.total, 1), 1)}
        if usage.free < 500 * 1024 * 1024:
            result["warning"] = "Less than 500 MB free — low space causes many 'corrupt file' symptoms."
    except OSError as exc:
        result["space_error"] = str(exc)
    if sys.platform == "darwin":
        result["diskutil"] = run_probe(["diskutil", "info", "/"])
    result["smartctl"] = run_probe(["smartctl", "-H", "/dev/disk0" if sys.platform == "darwin" else "/dev/sda"])
    if not result["smartctl"].get("available"):
        result["smartctl"]["note"] = "smartctl not installed — SMART health not checked (not guessed)."
    return result


def check_devices() -> dict:
    result: dict = {
        "read_only": True,
        "honest_limits": "Detection only. This tool cannot bypass a passcode, Face/Touch ID, "
                         "Activation Lock, or encryption, and it never restores or erases a device. "
                         "For a locked/broken iPhone use Apple Support / an Apple Store; "
                         "restore (which erases) is done by you in Finder/iTunes, never here.",
    }
    if sys.platform == "darwin":
        result["system_profiler_usb"] = run_probe(
            ["system_profiler", "SPUSBDataType"], timeout=20)
        out = result["system_profiler_usb"].get("output", "")
        result["iphone_seen_in_usb"] = bool(re.search(r"iPhone|iPad", out))
    result["idevice_id"] = run_probe(["idevice_id", "-l"], timeout=10)
    if not result["idevice_id"].get("available"):
        result["idevice_id"]["note"] = ("idevice_id (libimobiledevice) not installed — "
                                        "iPhone detection limited to USB listing where available.")
    elif result["idevice_id"].get("output", "").strip():
        result["iphone_detected"] = True
        result["device_ids"] = result["idevice_id"]["output"].strip().splitlines()
    return result


# ---------------------------------------------------------------------------
# Scanner (bounded, with progress)
# ---------------------------------------------------------------------------
def scan(target: Path, report: Report, max_files: int = 20000, max_depth: int = 12,
         progress: bool = True) -> list[Issue]:
    issues: list[Issue] = []
    if not target.exists() and not target.is_symlink():
        issues.append(Issue("missing", "error", str(target), "target path does not exist"))
        return issues

    def visit(path: Path, depth: int):
        if report.scanned_files + report.scanned_dirs >= max_files:
            report.truncated_scan = True
            return
        if progress and (report.scanned_files + report.scanned_dirs) % 500 == 0 \
                and (report.scanned_files + report.scanned_dirs) > 0:
            print(f"\r  scanning… {report.scanned_files} files, "
                  f"{report.scanned_dirs} folders, {len(issues)} issues so far",
                  end="", file=sys.stderr, flush=True)
        # Broken symlink (check before exists(), which follows links).
        if path.is_symlink() and not path.exists():
            issues.append(Issue("symlink", "warning", str(path),
                                f"broken symlink -> {os.readlink(path)}"))
            report.scanned_files += 1
            return
        if path.is_dir() and not path.is_symlink():
            report.scanned_dirs += 1
            if path.suffix.lower() == ".app":
                issues.extend(safe_call(report, f"app:{path}", check_app_bundle, path) or [])
            # Permission sanity on the directory itself.
            if os.name == "posix":
                mode = path.stat().st_mode
                if not (mode & stat.S_IRUSR):
                    issues.append(Issue("permission", "error", str(path),
                                        "folder is not readable by its owner",
                                        fixable=True, fix_action="fix-perms"))
            if depth >= max_depth:
                report.truncated_scan = True
                return
            try:
                children = sorted(path.iterdir(), key=lambda p: p.name.lower())
            except OSError as exc:
                issues.append(Issue("permission", "error", str(path), f"cannot list folder: {exc}",
                                    fixable=True, fix_action="fix-perms"))
                return
            for child in children:
                visit(child, depth + 1)
            return
        # Regular file.
        report.scanned_files += 1
        try:
            st = path.stat()
        except OSError as exc:
            issues.append(Issue("missing", "error", str(path), f"cannot stat file: {exc}"))
            return
        issues.extend(safe_call(report, f"content:{path}", check_file_content, path, st.st_size) or [])
        if os.name == "posix":
            mode = st.st_mode
            if path.suffix.lower() in EXECUTABLE_EXTS and not (mode & stat.S_IXUSR):
                issues.append(Issue("permission", "warning", str(path),
                                    "script is not marked executable (+x)",
                                    fixable=True, fix_action="chmod+x"))
            if not (mode & stat.S_IRUSR):
                issues.append(Issue("permission", "error", str(path),
                                    "file is not readable by its owner",
                                    fixable=True, fix_action="fix-perms"))
            if mode & stat.S_IWOTH:
                issues.append(Issue("permission", "warning", str(path),
                                    "file is world-writable (anyone can modify it)"))
        q = quarantine_xattr(path)
        if q:
            issues.append(Issue("quarantine", "warning", str(path),
                                f"macOS quarantine flag present ({q[:80]}) — "
                                "this can block launching. Removal only with --fix, "
                                "and only because you selected this path.",
                                fixable=True, fix_action="remove-quarantine",
                                extra={"quarantine_value": q}))
        if path.suffix.lower() in LOG_EXTS or any(h in path.name.lower() for h in LOG_NAME_HINTS) \
                and path.suffix.lower() in (".txt", ".log", ""):
            issues.extend(safe_call(report, f"log:{path}", scan_log_file, path) or [])

    visit(target, 0)
    if progress:
        print(f"\r  scan done: {report.scanned_files} files, {report.scanned_dirs} folders"
              + (" (bounded — limit hit, raise --max-files for more)" if report.truncated_scan else ""),
              file=sys.stderr)
    return issues


# ---------------------------------------------------------------------------
# Manifest / fetch (ONLY user-supplied sources)
# ---------------------------------------------------------------------------
def load_manifest(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    return data


def manifest_issues(target: Path, manifest: dict) -> list[Issue]:
    issues = []
    root = target if target.is_dir() else target.parent
    for rel in manifest.get("dirs", []):
        dest = (root / rel)
        if not dest.is_dir():
            issues.append(Issue("missing", "warning", str(dest),
                                "directory listed in your manifest is missing",
                                fixable=True, fix_action="create-dir",
                                extra={"create": str(dest)}))
    for entry in manifest.get("files", []):
        dest = root / entry["dest"]
        if not dest.exists():
            issues.append(Issue("missing", "error", str(dest),
                                f"file listed in your manifest is missing; "
                                f"source you supplied: {entry.get('url', '(none)')}",
                                fixable=bool(entry.get("url")), fix_action="fetch",
                                extra={"url": entry.get("url", ""),
                                       "sha256": entry.get("sha256", "")}))
    return issues


def safe_dest(root: Path, dest: Path) -> bool:
    try:
        return str(dest.resolve()).startswith(str(root.resolve()))
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Repair chain (safe fixes only, backup + undo log, never delete)
# ---------------------------------------------------------------------------
class Fixer:
    def __init__(self, report: Report, target: Path, apply: bool, backup_root: Path):
        self.report = report
        self.target = target
        self.apply = apply
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
        self.backup_dir = backup_root / f"backup-{stamp}"
        self.undo_log_path = backup_root / f"undo-{stamp}.json"
        self.undo_entries: list[dict] = []

    def _record(self, entry: dict):
        self.undo_entries.append(entry)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.undo_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.undo_log_path.write_text(json.dumps(
            {"tool": "Eli MultiRepair", "version": VERSION, "entries": self.undo_entries},
            indent=2), encoding="utf-8")

    def _backup_copy(self, path: Path):
        """Copy a file into the backup dir before touching it (best effort)."""
        try:
            if path.is_file() and path.stat().st_size <= 50 * 1024 * 1024:
                dest = self.backup_dir / (hashlib.sha1(str(path).encode()).hexdigest()[:12]
                                          + "-" + path.name)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
                return str(dest)
        except OSError:
            pass
        return ""

    def apply_issue(self, issue: Issue):
        action, path = issue.fix_action, Path(issue.path)
        label = f"{action}: {issue.path}"
        if not self.apply:
            self.report.fixes_skipped.append({"action": action, "path": issue.path,
                                              "reason": "dry-run (pass --fix to apply)"})
            return
        result = safe_call(self.report, label, self._do, issue)
        if result:
            self.report.fixes_applied.append({"action": action, "path": issue.path, "detail": result})
        else:
            self.report.fixes_skipped.append({"action": action, "path": issue.path,
                                              "reason": "failed after one retry — see self_errors"})

    def _do(self, issue: Issue) -> str:
        action, path = issue.fix_action, Path(issue.path)
        if action == "chmod+x":
            old = stat.S_IMODE(path.stat().st_mode)
            self._record({"action": action, "path": str(path), "old_mode": oct(old)})
            os.chmod(path, old | stat.S_IXUSR)
            return f"mode {oct(old)} -> {oct(old | stat.S_IXUSR)}"
        if action == "fix-perms":
            old = stat.S_IMODE(path.stat().st_mode)
            new = old | stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if path.is_dir() else 0)
            self._record({"action": action, "path": str(path), "old_mode": oct(old)})
            os.chmod(path, new)
            return f"mode {oct(old)} -> {oct(new)} (owner read/write restored)"
        if action == "remove-quarantine":
            # Only ever on the user-selected target tree, only with --fix.
            if sys.platform != "darwin":
                return "not macOS — nothing to do"
            old = issue.extra.get("quarantine_value", "")
            backup = self._backup_copy(path)
            self._record({"action": action, "path": str(path),
                          "old_quarantine": old, "backup": backup})
            if hasattr(os, "removexattr"):
                try:
                    os.removexattr(path, "com.apple.quarantine")  # type: ignore[attr-defined]
                    return "quarantine flag removed"
                except OSError:
                    pass
            probe = run_probe(["xattr", "-d", "com.apple.quarantine", str(path)], timeout=10)
            if probe.get("returncode") == 0:
                return "quarantine flag removed (via xattr)"
            raise OSError(f"xattr removal failed: {probe.get('output', '')[:200]}")
        if action == "create-dir":
            dest = Path(issue.extra.get("create", issue.path))
            if dest.exists():
                return "already exists"
            self._record({"action": action, "path": str(dest)})
            dest.mkdir(parents=True, exist_ok=False)
            return f"created directory {dest}"
        if action == "quarantine-file":
            # Rename, NEVER delete. Original bytes stay right there, renamed.
            if not path.exists():
                return "already gone"
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            dest = path.with_name(path.name + f".corrupt-{stamp}")
            n = 1
            while dest.exists():
                dest = path.with_name(path.name + f".corrupt-{stamp}-{n}")
                n += 1
            backup = self._backup_copy(path)
            self._record({"action": action, "path": str(path),
                          "renamed_to": str(dest), "backup": backup})
            path.rename(dest)
            return f"renamed corrupt file to {dest.name} (not deleted; undo restores the name)"
        if action == "fetch":
            url = issue.extra.get("url", "")
            if not url:
                raise ValueError("no user-supplied URL for this file — refusing to guess a source")
            root = self.target if self.target.is_dir() else self.target.parent
            if not safe_dest(root, path):
                raise ValueError("manifest destination escapes the target folder — refused")
            if path.exists():
                return "destination already exists — not overwriting"
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".part-multirepair")
            req = urllib.request.Request(url, headers={"User-Agent": f"EliMultiRepair/{VERSION}"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                shutil.copyfileobj(resp, out, length=262144)
            expected = (issue.extra.get("sha256") or "").lower()
            if expected:
                digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
                if digest != expected:
                    tmp.rename(path.with_name(path.name + ".badhash-multirepair"))
                    raise ValueError(f"SHA-256 mismatch (got {digest[:16]}…) — "
                                     "download kept aside, not installed")
            self._record({"action": action, "path": str(path), "url": url})
            tmp.rename(path)
            return f"fetched from your supplied URL ({url})"
        raise ValueError(f"unknown fix action: {action}")


def undo(undo_log: Path) -> list[str]:
    """Reverse recorded fixes. Still never deletes: fetched files are renamed aside."""
    data = json.loads(undo_log.read_text(encoding="utf-8"))
    results = []
    for entry in reversed(data.get("entries", [])):
        action, path = entry["action"], Path(entry["path"])
        try:
            if action in ("chmod+x", "fix-perms"):
                os.chmod(path, int(entry["old_mode"], 8))
                results.append(f"restored mode {entry['old_mode']} on {path}")
            elif action == "quarantine-file":
                Path(entry["renamed_to"]).rename(path)
                results.append(f"renamed {entry['renamed_to']} back to {path}")
            elif action == "remove-quarantine":
                if sys.platform == "darwin" and entry.get("old_quarantine"):
                    run_probe(["xattr", "-w", "com.apple.quarantine",
                               entry["old_quarantine"], str(path)], timeout=10)
                    results.append(f"restored quarantine flag on {path}")
                else:
                    results.append(f"quarantine undo not applicable for {path}")
            elif action == "create-dir":
                results.append(f"left created directory in place (never deletes): {path}")
            elif action == "fetch":
                aside = path.with_name(path.name + ".undone-multirepair")
                if path.exists():
                    path.rename(aside)
                results.append(f"moved fetched file aside to {aside.name} (not deleted)")
            else:
                results.append(f"unknown undo action {action} for {path} — skipped")
        except OSError as exc:
            results.append(f"FAILED undo {action} {path}: {exc}")
    return results


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
def write_reports(report: Report, report_dir: Path) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    json_path = report_dir / f"multirepair-report-{stamp}.json"
    text_path = report_dir / f"multirepair-report-{stamp}.txt"
    data = asdict(report)
    json_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")

    lines = [f"Eli MultiRepair v{VERSION} — {report.mode}",
             f"Target: {report.target}",
             f"Platform: {report.platform}",
             f"Scanned: {report.scanned_files} files, {report.scanned_dirs} folders"
             + (" (BOUNDED scan — limit hit)" if report.truncated_scan else ""),
             ""]
    by_sev = {"error": [], "warning": [], "info": []}
    for issue in report.issues:
        by_sev.get(issue["severity"], by_sev["info"]).append(issue)
    lines.append(f"Issues: {len(by_sev['error'])} errors, {len(by_sev['warning'])} warnings, "
                 f"{len(by_sev['info'])} info")
    for sev in ("error", "warning", "info"):
        for issue in by_sev[sev]:
            fix = f"  [fixable: {issue['fix_action']}]" if issue.get("fixable") else ""
            lines.append(f"  [{sev.upper()}] ({issue['category']}) {issue['path']}\n"
                         f"      {issue['detail']}{fix}")
    lines += ["", f"Fixes applied: {len(report.fixes_applied)}"]
    lines += [f"  + {f['action']}: {f['path']} — {f['detail']}" for f in report.fixes_applied]
    lines += [f"Fixes skipped: {len(report.fixes_skipped)}"]
    lines += [f"  - {f['action']}: {f['path']} ({f['reason']})" for f in report.fixes_skipped]
    lines += ["", "Runtimes found on PATH:"]
    lines += [f"  {k}: {v or 'NOT FOUND — official: ' + OFFICIAL_RUNTIMES[k][1]}"
              for k, v in report.runtimes.items() if k in OFFICIAL_RUNTIMES]
    lines += ["", "Disk (read-only):", "  " + json.dumps(report.disk, default=str)[:1500],
              "", "Devices (read-only):", "  " + report.devices.get("honest_limits", "")]
    if report.self_errors:
        lines += ["", f"Self-errors (logged + retried once): {len(report.self_errors)}"]
        lines += [f"  {e['where']}: {e['error']} — {e['known_fix']}" for e in report.self_errors]
    lines += ["", "Notes:"] + [f"  {n}" for n in report.notes]
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, text_path


# ---------------------------------------------------------------------------
# Target selection: arg -> GUI (if available) -> prompt
# ---------------------------------------------------------------------------
def pick_target(arg: str | None, use_gui: bool) -> Path:
    if arg:
        return Path(arg).expanduser()
    if use_gui:
        try:
            import tkinter
            from tkinter import filedialog
            root = tkinter.Tk()
            root.withdraw()
            chosen = filedialog.askdirectory(title="Eli MultiRepair — pick a folder to scan") \
                or filedialog.askopenfilename(title="…or pick a single file")
            root.destroy()
            if chosen:
                return Path(chosen)
        except Exception:
            print("GUI picker unavailable — falling back to text prompt.", file=sys.stderr)
    print("Eli MultiRepair — what should I scan?")
    print("  Enter a folder, file, drive, or device path (e.g. ~/Downloads, D:\\, /Volumes/Name).")
    entered = input("Path: ").strip().strip('"').strip("'")
    if not entered:
        entered = "."
    return Path(entered).expanduser()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="multirepair",
        description="Scan a folder/file/drive, diagnose problems, apply only safe fixes with --fix.")
    parser.add_argument("path", nargs="?", help="folder/file/drive/device path to scan")
    parser.add_argument("--fix", action="store_true",
                        help="apply safe non-destructive fixes (default is dry-run)")
    parser.add_argument("--gui", action="store_true", help="try a GUI folder picker if no path given")
    parser.add_argument("--max-files", type=int, default=20000, help="scan bound (default 20000)")
    parser.add_argument("--max-depth", type=int, default=12, help="scan depth bound (default 12)")
    parser.add_argument("--manifest", help="your JSON manifest of missing dirs/files to fetch")
    parser.add_argument("--fetch-url", help="single user-supplied URL to fetch a missing file from")
    parser.add_argument("--fetch-dest", help="destination (relative to target) for --fetch-url")
    parser.add_argument("--report-dir", default="multirepair-reports")
    parser.add_argument("--backup-dir", default="multirepair-backups")
    parser.add_argument("--no-disk", action="store_true", help="skip read-only disk probe")
    parser.add_argument("--no-devices", action="store_true", help="skip read-only device probe")
    parser.add_argument("--undo", help="undo log JSON from a previous --fix run, then exit")
    parser.add_argument("--version", action="version", version=f"Eli MultiRepair {VERSION}")
    args = parser.parse_args(argv)

    if args.undo:
        for line in undo(Path(args.undo).expanduser()):
            print(line)
        return 0

    report = Report(started=datetime.now().isoformat(timespec="seconds"),
                    mode="fix" if args.fix else "dry-run",
                    platform=f"{platform.system()} {platform.release()} ({platform.machine()}), "
                             f"Python {platform.python_version()}")
    report.notes += [
        "Dry-run is default; --fix applies only safe, reversible fixes. Nothing is ever deleted.",
        "Downloads happen ONLY from URLs you supplied (--manifest / --fetch-url). "
        "Official runtime pages are linked, never auto-installed.",
        "Disk/device checks are read-only. No bypass, no restore, no erase — ever.",
    ]
    try:
        target = pick_target(args.path, args.gui)
        report.target = str(target)
        print(f"Eli MultiRepair v{VERSION} — {report.mode} scan of {target}")
        issues = scan(target, report, max_files=args.max_files, max_depth=args.max_depth)
        runtimes, runtime_issues = check_runtimes(target)
        report.runtimes, issues = runtimes, issues + runtime_issues
        if args.manifest:
            manifest = safe_call(report, "manifest", load_manifest, Path(args.manifest).expanduser())
            if manifest:
                issues += manifest_issues(target, manifest)
        if args.fetch_url:
            if not args.fetch_dest:
                report.notes.append("--fetch-url given without --fetch-dest; nothing fetched.")
            else:
                root = target if target.is_dir() else target.parent
                dest = root / args.fetch_dest
                if dest.exists():
                    report.notes.append(f"--fetch-dest already exists, not overwriting: {dest}")
                else:
                    issues.append(Issue("missing", "error", str(dest),
                                        f"missing file; source you supplied: {args.fetch_url}",
                                        fixable=True, fix_action="fetch",
                                        extra={"url": args.fetch_url, "sha256": ""}))
        report.issues = [asdict(i) for i in issues]
        if not args.no_disk:
            report.disk = safe_call(report, "disk", check_disk, target) or {}
        if not args.no_devices:
            report.devices = safe_call(report, "devices", check_devices) or {}

        fixer = Fixer(report, target, apply=args.fix, backup_root=Path(args.backup_dir))
        for issue in issues:
            if issue.fixable:
                fixer.apply_issue(issue)
        if args.fix and fixer.undo_entries:
            report.notes.append(f"Undo log: {fixer.undo_log_path}  "
                                f"(run: python3 multirepair.py --undo {fixer.undo_log_path})")
            report.notes.append(f"Backups: {fixer.backup_dir}")
    except KeyboardInterrupt:
        report.self_errors.append({"where": "main", "error": "KeyboardInterrupt",
                                   "detail": "interrupted by user", "known_fix": "Re-run when ready."})
        print("\nInterrupted — writing partial report.", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - top-level self-fix/reporting
        report.self_errors.append({**describe_error(exc), "where": "main", "attempt": 1})
        print(f"Error: {exc}\nKnown fix: {KNOWN_ERRORS.get(type(exc).__name__, 'see report')}",
              file=sys.stderr)

    report.finished = datetime.now().isoformat(timespec="seconds")
    json_path, text_path = write_reports(report, Path(args.report_dir))
    errors = sum(1 for i in report.issues if i["severity"] == "error")
    warnings = sum(1 for i in report.issues if i["severity"] == "warning")
    print(f"Done. {errors} errors, {warnings} warnings, "
          f"{len(report.fixes_applied)} fixes applied, {len(report.fixes_skipped)} skipped"
          + (" (dry-run — re-run with --fix to apply safe fixes)" if not args.fix else ""))
    print(f"Reports:\n  {text_path}\n  {json_path}")
    return 1 if errors and not args.fix else 0


if __name__ == "__main__":
    raise SystemExit(main())
