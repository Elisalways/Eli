#!/usr/bin/env python3
"""PortKit v1.10.0 — Fix-My-Game: repair an already-downloaded game app
in place. No re-torrent, no Homebrew, no Xcode.

Fixes the v1.9.1 failures eli hit: app "cannot be opened" / Launch.command
"access privileges" (torrent stripped +x) and "Wine not installed"
(launcher demanded system Wine). This tool, on the Mac:
  1. finds the .app (arg, or newest PortKit app in Downloads/Incoming)
  2. restores +x on Contents/MacOS/*, strips quarantine
  3. installs the v1.10.0 self-contained launcher (backup kept)
  4. downloads pinned Wine (+ DXVK-macOS) INTO the app if not bundled
  5. launches it — first launch creates the prefix + installs redists
Log: ~/Library/Logs/PortKit-Repair.log
"""
import os, re, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import portkit
    LAUNCHER, WINE = portkit.LAUNCHER, portkit.WINE_RUNTIME
except Exception:
    LAUNCHER, WINE = None, {
        "version": "11.0_1", "filename": "wine-stable-11.0_1-osx64.tar.xz",
        "url": "https://github.com/Gcenx/macOS_Wine_builds/releases/download/11.0_1/wine-stable-11.0_1-osx64.tar.xz"}

LOG = Path.home() / "Library/Logs/PortKit-Repair.log"

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG, "a") as fh:
            fh.write(line + "\n")
    except Exception:
        pass

def find_app(arg=None):
    if arg:
        p = Path(arg).expanduser()
        if p.suffix == ".zip" and p.is_file():
            log(f"Unzipping {p.name} (zip keeps the executable permission)…")
            subprocess.run(["ditto", "-x", "-k", str(p), str(p.parent)], check=True)
            cand = p.with_suffix("")
            if cand.suffix == ".app" and cand.is_dir():
                return cand
        if p.is_dir() and (p / "Contents/Resources/config.sh").is_file():
            return p
        if p.is_dir():
            hits = [a for a in p.rglob("*.app")
                    if (a / "Contents/Resources/config.sh").is_file()]
            if hits:
                return max(hits, key=lambda a: a.stat().st_mtime)
        raise SystemExit(f"Not a PortKit game app: {p}")
    roots = [Path.home() / "Downloads/PortKit-Incoming", Path.home() / "Downloads",
             Path.home() / "Applications", Path("/Applications")]
    hits = []
    for r in roots:
        if r.is_dir():
            hits += [a for a in r.rglob("*.app")
                     if (a / "Contents/Resources/config.sh").is_file()]
    if not hits:
        raise SystemExit("No PortKit game app found in Downloads. "
                         "Drag the .app onto Fix-My-Game.command, or run: "
                         "python3 Fix-My-Game.py /path/to/Game.app")
    return max(hits, key=lambda a: a.stat().st_mtime)

def download(url, dest, label):
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    log(f"Downloading {label}… (one time, no Homebrew/Xcode)")
    r = subprocess.run(["curl", "-fL", "--progress-bar", "-o", str(part), url])
    if r.returncode != 0 or not part.is_file() or part.stat().st_size < 1024 * 1024:
        part.unlink(missing_ok=True)
        raise SystemExit(f"{label} download failed — check Wi-Fi and run Fix-My-Game again. Log: {LOG}")
    part.replace(dest)
    log(f"{label}: {dest.stat().st_size // 1024**2} MB saved inside the app.")

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    launch = "--no-launch" not in sys.argv
    app = find_app(args[0] if args else None)
    res = app / "Contents/Resources"
    macos = app / "Contents/MacOS"
    cfg = (res / "config.sh").read_text()
    m = re.search(r'APP_NAME="([^"]+)"', cfg)
    name = m.group(1) if m else app.stem
    log(f"Repairing {app} ({name}) — no re-download of the game needed.")

    # 1. executable bits + quarantine (the "cannot be opened" fix)
    for f in macos.iterdir():
        if f.is_file():
            f.chmod(0o755)
            log(f"chmod +x Contents/MacOS/{f.name}")
    if shutil.which("xattr"):
        subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(app)],
                       capture_output=True)

    # 2. self-contained launcher + config additions
    if LAUNCHER:
        for f in macos.iterdir():
            if f.is_file():
                backup = f.with_suffix(f.suffix + ".v191.bak") if f.suffix else \
                    f.parent / (f.name + ".v191.bak")
                if not backup.exists():
                    shutil.copy2(f, backup)
                f.write_text(LAUNCHER)
                f.chmod(0o755)
        log("Installed v1.10.0 bundled-Wine launcher (old one backed up .v191.bak).")
    if "WINE_URL=" not in cfg:
        with open(res / "config.sh", "a") as fh:
            fh.write(f'\nWINE_VERSION="{WINE["version"]}"\n'
                     f'WINE_TARBALL="{WINE["filename"]}"\n'
                     f'WINE_URL="{WINE["url"]}"\n')
        log("config.sh: pinned Wine runtime added.")

    # 3. Wine (+DXVK) inside the app
    rt = res / "runtime"; rt.mkdir(exist_ok=True)
    wine_tar = rt / WINE["filename"]
    if not (wine_tar.is_file() and wine_tar.stat().st_size > 50 * 1024**2):
        download(WINE["url"], wine_tar, f"Wine {WINE['version']} (Intel x86_64)")
    else:
        log("Wine already bundled inside the app.")
    if "DXVK=\"1\"" in cfg and not list(rt.glob("*dxvk*.tar.*")):
        try:
            import json, urllib.request
            req = urllib.request.Request(
                "https://api.github.com/repos/Gcenx/DXVK-macOS/releases/latest",
                headers={"User-Agent": "PortKit/1.10.0",
                         "Accept": "application/vnd.github+json"})
            rel = json.loads(urllib.request.urlopen(req, timeout=30).read())
            for a in rel.get("assets", []):
                if re.search(r"dxvk.*\.(tar\.gz|tar\.xz|tgz)$", a["name"], re.I) \
                        and "builtin" not in a["name"].lower():
                    download(a["browser_download_url"], rt / a["name"], "DXVK-macOS")
                    break
        except SystemExit:
            raise
        except Exception as e:
            log(f"DXVK fetch skipped ({e}) — WineD3D will be used, game still runs.")

    log("Repair done. First launch creates the Wine prefix + installs "
        "DirectX/redists automatically (watch for notifications).")
    log(f"Game log will be: ~/Library/Logs/{name}-portkit.log")
    if launch:
        log(f"Opening {name}.app…")
        subprocess.run(["open", str(app)])
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as e:
        log(f"PORTKIT REPAIR ERROR: {e}")
        raise SystemExit(1)
