#!/usr/bin/env python3
"""Forever Repairs — Windows to Mac Porting Kit v1.3.0
Analyze a Windows .exe/installer/source folder you own, pick a lawful
route for eli's Intel 2013 Mac Pro (native rebuild if source, else Wine;
Boot Camp fallback), and build a double-clickable macOS .app wrapper.
GPTK/D3DMetal is Apple Silicon only — NOT offered, it cannot run here.

No DRM bypass. No bundled Wine binaries — you install
those yourself from their official sources; the wrapper only calls them.
Usage:
  portkit.py analyze <path> [--json]
  portkit.py build <exe-or-folder> --name "My App" [--route wine]
                   [--profile profiles/game-dx11.json] [--out ~/Applications]
  portkit.py check            # what runtimes are installed on this Mac
  portkit.py checklist        # print the test checklist
"""
import argparse, json, os, plistlib, re, shutil, socket, struct, subprocess, sys, threading, time, uuid
from pathlib import Path

MACHINES = {0x8664: "x86_64 (64-bit Intel/AMD)", 0x14c: "x86 (32-bit)",
            0xaa64: "ARM64", 0x1c0: "ARM", 0x200: "IA64"}
MARKERS = [
    (rb"UnityPlayer\.dll|UnityEngine", "Unity"),
    (rb"UnrealEngine|UE4Game|UE5Game|\.uproject", "Unreal Engine"),
    (rb"electron|Electron Framework|app\.asar", "Electron"),
    (rb"Godot Engine|project\.godot", "Godot"),
    (rb"GameMaker|data\.win", "GameMaker"),
    (rb"RPG Maker|nw\.exe|package\.json.*chromium", "RPG Maker MV/MZ (NW.js)"),
    (rb"mscoree\.dll|_CorExeMain|\.NETFramework|System\.Windows\.Forms", ".NET"),
    (rb"Qt5|Qt6|qtbase", "Qt"),
    (rb"Nullsoft|NSIS", "NSIS installer"),
    (rb"Inno Setup", "Inno Setup installer"),
    (rb"d3d12\.dll|D3D12CreateDevice", "Direct3D 12"),
    (rb"d3d11\.dll|D3D11CreateDevice", "Direct3D 11"),
    (rb"d3d9\.dll|Direct3DCreate9", "Direct3D 9"),
    (rb"vulkan-1\.dll|vkCreateInstance", "Vulkan"),
    (rb"opengl32\.dll", "OpenGL"),
    (rb"XAudio2|xaudio2_|dsound\.dll", "DirectSound/XAudio"),
    (rb"steam_api(64)?\.dll", "Steamworks"),
]
STOP_MARKERS = [
    (rb"EasyAntiCheat|BattlEye|Vanguard|nProtect|GameGuard",
     "kernel anti-cheat — will not run under Wine; use Boot Camp/Windows PC"),
    (rb"denuvo|Denuvo", "Denuvo DRM — no bypass; run your licensed copy on Windows/Boot Camp"),
    (rb"fitgirl|repack|codex|rune|skidrow|keygen",
     "repack/crack marker — this kit is for apps/games you own legitimately"),
]

def parse_pe(data: bytes):
    """Minimal PE parser: machine, bitness, imported DLLs, subsystem."""
    out = {"is_pe": False}
    if len(data) < 0x40 or data[:2] != b"MZ":
        return out
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew+4] != b"PE\0\0":
        out.update(is_pe=False, note="MZ header but no PE signature (DOS/16-bit?)")
        return out
    coff = e_lfanew + 4
    machine, nsections = struct.unpack_from("<HH", data, coff)
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0] if opt + 2 <= len(data) else 0
    is64 = magic == 0x20B
    subsystem = None
    dd_base = opt + (112 if is64 else 96)
    if opt + (68 if is64 else 52) + 2 <= len(data):
        subsystem = struct.unpack_from("<H", data, opt + (68 if is64 else 52))[0]
    sections = []
    sec_off = opt + opt_size
    for i in range(nsections):
        o = sec_off + i * 40
        if o + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr))
    def rva2off(rva):
        for vaddr, vsize, raw_ptr in sections:
            if vaddr <= rva < vaddr + vsize:
                return raw_ptr + (rva - vaddr)
        return None
    imports = []
    if dd_base + 16 <= len(data):
        imp_rva, _ = struct.unpack_from("<II", data, dd_base + 8)  # import dir = index 1
        off = rva2off(imp_rva) if imp_rva else None
        guard = 0
        while off is not None and off + 20 <= len(data) and guard < 256:
            guard += 1
            fields = struct.unpack_from("<IIIII", data, off)
            if not any(fields):
                break
            name_off = rva2off(fields[3])
            if name_off is not None:
                end = data.find(b"\0", name_off)
                if end > name_off:
                    imports.append(data[name_off:end].decode("ascii", "replace"))
            off += 20
    out.update(is_pe=True, machine=hex(machine),
               arch=MACHINES.get(machine, "unknown " + hex(machine)),
               bits=64 if is64 else 32, subsystem={2: "GUI", 3: "console"}.get(subsystem, subsystem),
               imports=imports)
    return out

# Plain substring keywords (lowercase) — regexing 20 patterns over every
# DLL was ~80ms/file and made big folders look frozen; `in` on lowered
# bytes is C-speed and detects the same markers.
MARKER_KEYWORDS = [
    ((b"unityplayer.dll", b"unityengine"), "Unity"),
    ((b"unrealengine", b"ue4game", b"ue5game", b".uproject"), "Unreal Engine"),
    ((b"electron", b"app.asar"), "Electron"),
    ((b"godot engine", b"project.godot"), "Godot"),
    ((b"gamemaker", b"data.win"), "GameMaker"),
    ((b"rpg maker", b"nw.exe"), "RPG Maker MV/MZ (NW.js)"),
    ((b"mscoree.dll", b"_corexemain", b".netframework", b"system.windows.forms"), ".NET"),
    ((b"qt5", b"qt6", b"qtbase"), "Qt"),
    ((b"nullsoft", b"nsis"), "NSIS installer"),
    ((b"inno setup",), "Inno Setup installer"),
    ((b"d3d12.dll", b"d3d12createdevice"), "Direct3D 12"),
    ((b"d3d11.dll", b"d3d11createdevice"), "Direct3D 11"),
    ((b"d3d9.dll", b"direct3dcreate9"), "Direct3D 9"),
    ((b"vulkan-1.dll", b"vkcreateinstance"), "Vulkan"),
    ((b"opengl32.dll",), "OpenGL"),
    ((b"xaudio2", b"dsound.dll"), "DirectSound/XAudio"),
    ((b"steam_api",), "Steamworks"),
]
STOP_KEYWORDS = [
    ((b"easyanticheat", b"battlEye".lower(), b"vanguard", b"nprotect", b"gameguard"),
     "kernel anti-cheat — will not run under Wine; use Boot Camp/Windows PC"),
    ((b"denuvo",), "Denuvo DRM — no bypass; run your licensed copy on Windows/Boot Camp"),
    ((b"fitgirl", b"repack", b"codex", b"rune", b"skidrow", b"keygen"),
     "repack/crack marker — this kit is for apps/games you own legitimately"),
]

def scan_file(p: Path):
    # Head only (1 MiB): PE imports + engine/DirectX strings live up front.
    with open(p, "rb") as fh: data = fh.read(1024 * 1024)
    info = {"path": str(p), "name": p.name, "size": p.stat().st_size}
    info.update(parse_pe(data))
    hay = data.lower() + b" " + p.name.lower().encode()
    info["markers"] = [name for kws, name in MARKER_KEYWORDS if any(k in hay for k in kws)]
    info["stop"] = [msg for kws, msg in STOP_KEYWORDS if any(k in hay for k in kws)]
    if p.suffix.lower() == ".msi":
        info["markers"].append("MSI installer")
    return info

STAGES = ["Counting files", "Scanning binaries",
          "Detecting engine / DirectX", "Building routes"]
# No scan cap: EVERY file recursively is counted and read (head).

def _progress(progress, stage, done, total, current, t0):
    if not progress:
        return
    elapsed = max(time.time() - t0, 0.001)
    speed = done / elapsed if done else 0.0
    progress({"stage": stage, "stages": STAGES,
              "stage_index": STAGES.index(stage) if stage in STAGES else len(STAGES),
              "done": done, "total": total,
              "percent": round(100.0 * done / total, 1) if total else 0.0,
              "current": current, "elapsed_s": round(elapsed, 1),
              "speed_files_s": round(speed, 1),
              "eta_s": round((total - done) / speed, 1) if speed and total > done else 0.0})

def collect(target: Path, progress=None):
    """Count EVERY file recursively, then read every one (1 MiB head for
    PE/markers). Returns (files, main, stats) where stats verifies
    scanned == total_recursive and names any mismatch."""
    t0 = time.time()
    if target.is_file():
        _progress(progress, "Counting files", 1, 1, target.name, t0)
        _progress(progress, "Scanning binaries", 0, 1, target.name, t0)
        try:
            files, failed = [scan_file(target)], []
        except OSError as e:
            files, failed = [], [f"{target.name}: {e}"]
        _progress(progress, "Scanning binaries", 1, 1, target.name, t0)
        stats = {"total_recursive": 1, "files_scanned": len(files),
                 "files_failed": len(failed), "failed_files": failed,
                 "count_match": len(files) == 1}
        return files, target, stats
    _progress(progress, "Counting files", 0, 0, str(target), t0)
    found = []
    for p in sorted(target.rglob("*")):
        try:
            if p.is_file():
                found.append(p)
                if len(found) % 100 == 0:
                    _progress(progress, "Counting files", len(found), 0, p.name, t0)
        except OSError:
            pass
    total = len(found)
    _progress(progress, "Counting files", total, total, f"{total} files total", t0)
    files, failed = [], []
    for i, p in enumerate(found):
        if i % 10 == 0 or i == total - 1:
            _progress(progress, "Scanning binaries", i, total,
                      str(p.relative_to(target)), t0)
        try:
            files.append(scan_file(p))
        except OSError as e:
            failed.append(f"{p.relative_to(target)}: {e}")
    _progress(progress, "Scanning binaries", total, total,
              f"{len(files)}/{total} files read", t0)
    _progress(progress, "Detecting engine / DirectX", total, total, "", t0)
    exes = [f for f in files if f["name"].lower().endswith(".exe") and f.get("is_pe")]
    main = max(exes, key=lambda f: f["size"]) if exes else None
    stats = {"total_recursive": total, "files_scanned": len(files),
             "files_failed": len(failed), "failed_files": failed[:20],
             "count_match": len(files) + len(failed) == total and not failed}
    return files, main, stats

def routes_for(info, files):
    markers = set(info.get("markers", [])) if info else set()
    for f in files:
        markers.update(f.get("markers", []))
    stop = []
    for f in files:
        stop += f.get("stop", [])
    routes = []
    src = {"Unity", "Unreal Engine", "Godot", "GameMaker", "Qt", "Electron", ".NET"} & markers
    if src:
        routes.append(("native-rebuild",
            "BEST if you have source: " + "/".join(sorted(src)) +
            " can export a real macOS build (Unity/Unreal/Godot/GameMaker: Build Settings → macOS; "
            "Electron: electron-builder --mac; Qt: macdeployqt; .NET: publish osx-x64/osx-arm64). "
            "Native = fastest, no translation layer."))
    dx = [m for m in markers if m.startswith("Direct3D")]
    if stop:
        routes.append(("windows-only", "STOP: " + "; ".join(sorted(set(stop)))))
    routes.append(("wine",
        "Wine (free, THE route for the Intel 2013 Mac Pro): Gcenx macOS builds / "
        "Homebrew wine-stable, native x86_64. Great for older/2D apps and "
        + (", ".join(dx) if dx else "DirectX") +
        " via WineD3D; DXVK-macOS can help D3D11 (MoltenVK under it). "
        "GPTK/D3DMetal is Apple Silicon only — not offered, cannot run on this Mac."))
    routes.append(("vm-bootcamp",
        "Fallback: Boot Camp (Intel 2013 Mac Pro — real Windows, full speed). "
        "Use when anti-cheat/DRM/drivers block Wine."))
    return routes, sorted(markers), sorted(set(stop))

def analyze(target: Path, progress=None):
    t0 = time.time()
    files, main, stats = collect(target, progress)
    info = main if isinstance(main, dict) else (files[0] if files else {})
    _progress(progress, "Building routes", len(files), len(files), "", t0)
    routes, markers, stop = routes_for(info, files)
    if progress:
        progress({"stage": "Done", "stages": STAGES, "stage_index": len(STAGES),
                  "done": len(files), "total": len(files), "percent": 100.0,
                  "current": "", "elapsed_s": round(time.time() - t0, 1),
                  "speed_files_s": 0.0, "eta_s": 0.0})
    return {"target": str(target), "main": info, **stats,
            "markers": markers, "stop": stop,
            "routes": [{"route": r, "advice": a} for r, a in routes],
            "mac_notes": {
                "intel_2013_mac_pro": "Intel x86_64: Wine runs native, Boot Camp available; "
                    "Game Porting Toolkit/D3DMetal NOT available (Apple Silicon only, not offered). "
                    "FirePro D700 = OpenGL 4.1 / Metal via OpenCore-patched macOS; expect D3D9/older D3D11 titles best."}}

def check_runtimes():
    hit = None
    for p in ["wine64", "wine", "/Applications/Wine Stable.app",
              "/opt/homebrew/bin/wine64", "/usr/local/bin/wine64"]:
        if os.path.exists(p) or shutil.which(p):
            hit = shutil.which(p) or p
            break
    return {"wine": hit,
            "arch": subprocess.run(["uname", "-m"], capture_output=True, text=True).stdout.strip()
                    if sys.platform == "darwin" else "not-a-mac",
            "target": "Intel 2013 Mac Pro (x86_64) — Wine route only"}

LAUNCHER = r"""#!/bin/bash
# Forever Repairs wrapper — calls YOUR installed runtime, bundles nothing.
set -u
APP_DIR="$(cd "$(dirname "$0")/../Resources" && pwd)"
source "$APP_DIR/config.sh"
LOG="$HOME/Library/Logs/${APP_NAME}.log"
mkdir -p "$(dirname "$LOG")" "$PREFIX"
exec >>"$LOG" 2>&1
echo "=== $(date) $APP_NAME route=$ROUTE arch=$(uname -m) ==="
export WINEPREFIX="$PREFIX"
export WINEDEBUG="${WINEDEBUG:--all}"
[ "${DXVK:-0}" = "1" ] && export WINEDLLOVERRIDES="d3d11,d3d10core,dxgi=n,b"
[ -n "${MOLTENVK:-}" ] && export VK_ICD_FILENAMES="$MOLTENVK"
cd "$(dirname "$WIN_EXE")" 2>/dev/null || true
case "$ROUTE" in
  wine)
    WINE_BIN="$(command -v wine64 || command -v wine || echo /Applications/Wine\ Stable.app/Contents/Resources/wine/bin/wine64)"
    [ -x "$WINE_BIN" ] || { osascript -e 'display alert "Wine not installed" message "Install Wine (Gcenx build or brew install --cask wine-stable), then reopen this app."'; exit 1; }
    if [ ! -f "$PREFIX/.portkit-init" ]; then
      "$WINE_BIN" wineboot --init; touch "$PREFIX/.portkit-init"
      [ -n "${INSTALLER:-}" ] && "$WINE_BIN" "$INSTALLER" ${INSTALLER_ARGS:-}
    fi
    exec "$WINE_BIN" "$WIN_EXE" ${APP_ARGS:-} ;;
  *) osascript -e 'display alert "Unknown route" message "Edit Contents/Resources/config.sh"'; exit 1 ;;
esac
"""

def build(target: Path, name: str, route: str, profile: dict, out_dir: Path):
    files, main, _stats = collect(target)
    exe = None
    if target.is_file() and target.suffix.lower() in (".exe", ".msi"):
        exe = target
    elif isinstance(main, dict):
        exe = Path(main["path"])
    if exe is None:
        raise SystemExit("No .exe found in " + str(target) + " — point build at the app .exe or its folder.")
    app = out_dir / (name + ".app")
    macos, res = app / "Contents/MacOS", app / "Contents/Resources"
    macos.mkdir(parents=True, exist_ok=True); res.mkdir(parents=True, exist_ok=True)
    launcher = macos / name
    launcher.write_text(LAUNCHER); launcher.chmod(0o755)
    g, inp, fs = profile.get("graphics", {}), profile.get("input", {}), profile.get("files", {})
    cfg = [
        f'APP_NAME="{name}"', f'ROUTE="{route}"',
        f'WIN_EXE="{exe.resolve()}"',
        f'PREFIX="{fs.get("prefix", "$HOME/Library/Application Support/" + name + "/prefix")}"',
        f'BOTTLE="{fs.get("bottle", name)}"',
        f'DXVK="{1 if g.get("dxvk") else 0}"',
        f'MTL_HUD_ENABLED="{1 if g.get("metal_hud") else 0}"',
        f'APP_ARGS="{inp.get("args", "")}"',
        f'# graphics: {json.dumps(g)}', f'# input: {json.dumps(inp)}',
        '# First run installs/runs wineboot; logs: ~/Library/Logs/' + name + '.log',
    ]
    (res / "config.sh").write_text("\n".join(cfg) + "\n")
    (res / "profile.json").write_text(json.dumps(profile, indent=2))
    plist = {"CFBundleName": name, "CFBundleDisplayName": name,
             "CFBundleIdentifier": "com.foreverrepairs.port." +
                 re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
             "CFBundleVersion": "1.0", "CFBundleShortVersionString": "1.0",
             "CFBundleExecutable": name, "CFBundlePackageType": "APPL",
             "LSMinimumSystemVersion": "10.15",
             "NSHighResolutionCapable": True,
             "NSMicrophoneUsageDescription": name + " may use the microphone (via Wine).",
             "NSCameraUsageDescription": name + " may use the camera (via Wine)."}
    with open(app / "Contents/Info.plist", "wb") as fh:
        plistlib.dump(plist, fh)
    return app

CHECKLIST = """TEST CHECKLIST (tick each on the target Mac)
[ ] Wine installed (check: portkit.py check)
[ ] First launch: prefix/bottle created, installer (if any) completed
[ ] App window opens, correct resolution, Retina scaling sane
[ ] Graphics: menu + gameplay, no black screen; try DXVK on/off (profile)
[ ] Input: keyboard, mouse capture/release, gamepad if used
[ ] Audio: output device, no crackle; mic if needed
[ ] Files: save game/document, quit, relaunch, save still there
[ ] Quit cleanly (no hung wine processes: Activity Monitor)
[ ] Intel Mac Pro 2013 only: Wine native x86_64, D3D9/older D3D11 expectations; Boot Camp fallback noted. No GPTK (Apple Silicon only).
"""

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze"); a.add_argument("path"); a.add_argument("--json", action="store_true")
    b = sub.add_parser("build"); b.add_argument("path"); b.add_argument("--name", required=True)
    b.add_argument("--route", default="wine", choices=["wine"])
    b.add_argument("--profile"); b.add_argument("--out", default="~/Applications")
    sub.add_parser("check"); sub.add_parser("checklist")
    sv=sub.add_parser("serve"); sv.add_argument("--port",type=int,default=8791)
    sub.add_parser("update")
    args = ap.parse_args()
    if args.cmd == "analyze":
        spin = "|/-\\"; tick = [0]; seen_stage = [None]
        def show(ev):
            if ev["stage"] != seen_stage[0]:
                seen_stage[0] = ev["stage"]
                print(f"\n[{ev['stage_index'] + 1 if ev['stage'] != 'Done' else len(STAGES)}/{len(STAGES)}] {ev['stage']}",
                      file=sys.stderr)
            tick[0] += 1
            pct = ev["percent"]
            eta = f" ETA {ev['eta_s']:.0f}s" if ev.get("eta_s") else ""
            print(f"\r{spin[tick[0] % 4]} ⏳ {pct:5.1f}%  {ev['done']}/{ev['total'] or '?'} files"
                  f"  {ev.get('speed_files_s', 0):.1f}/s{eta}  {ev.get('current', '')[:60]:<60}",
                  end="", file=sys.stderr, flush=True)
            if ev["stage"] == "Done":
                print(file=sys.stderr)
        r = analyze(Path(args.path).expanduser(), progress=show)
        if args.json:
            print(json.dumps(r, indent=2)); return
        m = r["main"]
        print(f"Target: {r['target']}\nMain binary: {m.get('name')} · {m.get('arch','?')} · "
              f"{m.get('bits','?')}-bit · {m.get('subsystem','?')}")
        if m.get("imports"):
            print("Imports: " + ", ".join(m["imports"][:30]))
        print("Detected: " + (", ".join(r["markers"]) or "nothing specific"))
        for route in r["routes"]:
            print(f"\n[{route['route']}] {route['advice']}")
        print(f"\nFiles: scanned {r['files_scanned']} / {r['total_recursive']} total recursive"
              + (" ✅ counts match" if r["count_match"] else
                 f" ⚠️ MISMATCH — {r['files_failed']} unreadable: " + "; ".join(r["failed_files"])))
        print("Intel 2013 Mac Pro: " + r["mac_notes"]["intel_2013_mac_pro"])
    elif args.cmd == "build":
        profile = json.loads(Path(args.profile).read_text()) if args.profile else {}
        app = build(Path(args.path).expanduser(), args.name, args.route, profile,
                    Path(args.out).expanduser())
        print(f"Built {app}\nDouble-click it. First run sets up the prefix; "
              f"logs in ~/Library/Logs/{args.name}.log\nConfig: {app}/Contents/Resources/config.sh")
    elif args.cmd == "check":
        print(json.dumps(check_runtimes(), indent=2))
    elif args.cmd == "checklist":
        print(CHECKLIST)
    elif args.cmd == "serve":
        serve(args.port)
    elif args.cmd == "update":
        print(json.dumps(do_update(), indent=2))


# ---- standalone app server: Get Updates + sync (Windows & macOS) ----
VERSION = "1.3.0"
UPDATE_MANIFEST = ("https://raw.githubusercontent.com/Elisalways/Eli/main/"
                   "luthier-updates/porting-kit/manifest.json")
KIT_DIR = Path(__file__).resolve().parent

def _fetch(url):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "PortKit/" + VERSION})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()

def do_update(manifest_url=UPDATE_MANIFEST):
    """Content update in place: manifest -> files[] with sha256, verified.
    Returns dict with steps/progress; never replaces on hash mismatch."""
    import hashlib
    steps = []
    manifest = json.loads(_fetch(manifest_url))
    steps.append(f"manifest v{manifest.get('version')} fetched")
    if str(manifest.get("version")) == VERSION:
        return {"updated": False, "version": VERSION, "steps": steps,
                "message": "Already on latest v" + VERSION}
    for f in manifest.get("files", []):
        data = _fetch(f["url"])
        digest = hashlib.sha256(data).hexdigest()
        if f.get("sha256") and digest != f["sha256"]:
            raise ValueError(f"sha256 mismatch for {f['path']} — update aborted, nothing replaced for that file")
        dest = (KIT_DIR / f["path"]).resolve()
        if KIT_DIR not in dest.parents and dest != KIT_DIR:
            raise ValueError("unsafe path in manifest: " + f["path"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(data); tmp.replace(dest)
        steps.append(f"updated {f['path']} ({len(data)} B, sha256 ok)")
    return {"updated": True, "version": manifest.get("version"),
            "steps": steps, "notes": manifest.get("notes", ""),
            "message": "Updated to v" + str(manifest.get("version")) + " — reload the app window"}

ANALYZE_JOBS = {}

def set_dock_badge(label):
    """macOS Dock badge, best effort: PyObjC if present (badge shows on the
    running PortKit/Python icon). The in-app + window-title badge always works."""
    if sys.platform != "darwin":
        return "not-mac"
    try:
        from AppKit import NSApplication  # type: ignore
        NSApplication.sharedApplication().dockTile().setBadgeLabel_(label or None)
        return "dock-badge-set"
    except Exception:
        return "dock-badge-unavailable (in-app badge still shows)"

def _start_analyze_job(path):
    """Background analysis with live progress. Runs on its own thread, so
    Get Updates (separate request/thread) never interrupts it."""
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "state": "running", "progress": None, "result": None, "error": None}
    ANALYZE_JOBS[job_id] = job
    def run():
        try:
            job["result"] = analyze(Path(path).expanduser(),
                                    progress=lambda ev: job.__setitem__("progress", ev))
            job["state"] = "done"
        except Exception as e:
            job["error"] = str(e); job["state"] = "error"
    threading.Thread(target=run, daemon=True).start()
    return job_id

# ---- v1.3.0: LAN-first discovery, Bluetooth handshake aid, AirDrop-style offers ----
# Heavy bytes ALWAYS travel over LAN (fastest). Bluetooth is discovery /
# nearby-confirmation only: BLE from a stdlib Python app needs a native
# helper (bleak/CoreBluetooth/WinRT) and moves ~1-2 Mbps vs LAN's 100s.
DISCOVERY_PORT = 8792
PAIRING_CODE = str(100000 + int(uuid.uuid4().hex[:8], 16) % 900000)
OFFERS = {}
TRANSFERS = {}
PAIR_REQUESTS = {}
CONNECTION = {"state":"searching","peer":None,"since":time.time(),
              "searching_since":time.time(),"last_seen":0,"detail":"Looking for the other PortKit on your Wi-Fi…"}
_STATE_LOCK = threading.Lock()
def _state_file():
    return Path(os.environ.get("PORTKIT_STATE", str(KIT_DIR/".portkit-state.json")))
def _state():
    try: st=json.loads(_state_file().read_text())
    except Exception: st={}
    changed=False
    if not st.get("device_id"): st["device_id"]=uuid.uuid4().hex; changed=True
    if not st.get("secret"): st["secret"]=uuid.uuid4().hex+uuid.uuid4().hex; changed=True
    st.setdefault("peers",{})
    if changed: _save_state(st)
    return st
def _save_state(st):
    try:
        f=_state_file(); f.parent.mkdir(parents=True,exist_ok=True)
        tmp=f.with_suffix(".tmp"); tmp.write_text(json.dumps(st,indent=2)); tmp.replace(f)
    except Exception: pass
def _remember_peer(info, token):
    with _STATE_LOCK:
        st=_state(); did=str(info.get("device_id") or info.get("address") or "")
        if not did: return None
        peer={"device_id":did,"name":str(info.get("name") or "PortKit")[:80],
              "platform":str(info.get("platform") or "")[:40],
              "address":str(info.get("address") or ""),"ip":str(info.get("ip") or ""),
              "port":int(info.get("port") or 8791),"token":str(token or ""),
              "last_seen":time.time()}
        st["peers"][did]=peer; _save_state(st); return peer
def _known_peer(device_id):
    return _state().get("peers",{}).get(str(device_id or ""))
def _trusted(device_id, token):
    peer=_known_peer(device_id)
    return bool(peer and token and peer.get("token")==token)
def _queue_dir():
    d=Path(os.environ.get("PORTKIT_QUEUE", str(KIT_DIR/".portkit-queue")))
    d.mkdir(parents=True,exist_ok=True); return d
def _safe_rel(path):
    parts=[]
    for part in str(path or "").replace("\\","/").split("/"):
        part=part.strip()
        if part in ("",".",".."): continue
        parts.append(_safe_name(part))
    return "/".join(parts) or "file"
def _incoming_dir():
    return Path(os.environ.get("PORTKIT_INCOMING",
                str(Path.home() / "Downloads" / "PortKit-Incoming")))
def _lan_ip():
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.connect(("8.8.8.8", 80)); ip = sk.getsockname()[0]; sk.close()
        return ip
    except OSError:
        return "127.0.0.1"
def self_info(port=8791, include_code=False):
    info = {"app": "PortKit", "device_id": _state()["device_id"], "name": socket.gethostname(),
            "platform": sys.platform, "version": VERSION,
            "ip": _lan_ip(), "port": port,
            "address": f"{_lan_ip()}:{port}"}
    if include_code:
        info["pairing_code"] = PAIRING_CODE
    return info
def _safe_name(name):
    base = os.path.basename(str(name or "file")).strip()
    base = re.sub(r"[^A-Za-z0-9._ \-()]", "_", base).strip(". ")
    return base or "file"
def _fmt_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
def create_offer(body, sender_ip="", native_popup=True):
    files = []
    for f in (body.get("files") or []):
        rel = _safe_rel(f.get("path") or f.get("name"))
        files.append({"name": rel.rsplit("/",1)[-1], "path": rel,
                      "size": int(f.get("size") or 0)})
    size = sum(f["size"] for f in files)  # verified total, never trust claimed size
    offer = {"id": uuid.uuid4().hex[:12], "token": uuid.uuid4().hex,
             "state": "pending",
             "sender": str(body.get("sender") or sender_ip or "Unknown device")[:80],
             "sender_platform": str(body.get("platform") or "")[:40],
             "sender_ip": sender_ip,
             "package": _safe_name(body.get("package") or "PortKit package"),
             "size": size, "size_text": _fmt_size(size), "files": files,
             "created": time.time(), "expires": time.time() + 180,
             "received": {}, "device_id": str(body.get("device_id") or "")}
    if _trusted(body.get("device_id"), body.get("token")):
        offer["state"] = "accepted"; offer["auto_accepted"] = True  # remembered peer: zero clicks
    OFFERS[offer["id"]] = offer
    if offer["state"] == "pending" and native_popup and sys.platform == "darwin" and not os.environ.get("PORTKIT_NO_POPUP"):
        threading.Thread(target=_native_accept_popup, args=(offer,), daemon=True).start()
    return offer
def answer_offer(offer_id, accept):
    o = OFFERS.get(offer_id)
    if not o:
        return None
    if o["state"] == "pending":
        o["state"] = "accepted" if accept else "declined"
        o["answered"] = time.time()
    return o
def offer_public(o, with_token=False):
    out = {k: o[k] for k in ("id", "state", "sender", "sender_platform",
           "package", "size", "size_text", "files", "created")}
    out["file_count"]=len(o["files"]); out["auto_accepted"]=bool(o.get("auto_accepted"))
    if with_token:
        out["token"] = o["token"]
    return out
def _native_accept_popup(offer):
    """AirDrop-style macOS dialog even if the browser window is buried.
    The in-app popup races it; first answer wins (answer_offer is idempotent)."""
    msg = (f"{offer['sender']} wants to send “{offer['package']}” "
           f"({offer['size_text']}, {len(offer['files'])} file(s)) to this Mac via PortKit LAN.")
    script = ('display dialog ' + json.dumps(msg) +
              ' with title "PortKit — incoming package" '
              'buttons {"Decline", "Accept"} default button "Accept" giving up after 120')
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True,
                           text=True, timeout=130)
        if "Accept" in r.stdout:
            answer_offer(offer["id"], True)
        elif "Decline" in r.stdout:
            answer_offer(offer["id"], False)
    except Exception:
        pass
def _parse_bt_text(text):
    devices, seen = [], set()
    for line in (text or "").splitlines():
        line = line.strip(" \t-•")
        if not line or len(line) > 80:
            continue
        name = re.split(r"\s{2,}|\t|,|\(", line)[0].strip()
        if name and name.lower() not in seen and not name.endswith(":"):
            seen.add(name.lower()); devices.append({"name": name})
    return devices[:30]
def bluetooth_scan(timeout=6):
    """Best-effort Bluetooth nearby/paired listing with tools already on
    the machine. Honest limit: stdlib Python cannot advertise/scan BLE
    itself; bleak (if installed) is used, else OS tools list paired/
    connected devices. Either way it only confirms 'that device is near';
    the pairing code + LAN do the handshake and the heavy transfer."""
    note = ("Bluetooth = nearby discovery/confirmation only. Heavy transfer "
            "always goes over LAN (fastest). True BLE advertisement needs a "
            "native helper (bleak/CoreBluetooth/WinRT) — not bundled.")
    try:
        import bleak  # type: ignore
        import asyncio
        async def _scan():
            return await bleak.BleakScanner.discover(timeout=timeout)
        found = asyncio.run(_scan())
        return {"available": True, "tool": "bleak (BLE scan)", "note": note,
                "devices": [{"name": d.name or d.address, "address": d.address}
                            for d in found][:30]}
    except Exception:
        pass
    cmds = []
    if sys.platform == "darwin":
        if shutil.which("blueutil"):
            cmds.append((["blueutil", "--paired", "--format", "json"], "blueutil"))
        cmds.append((["system_profiler", "SPBluetoothDataType"], "system_profiler"))
    elif sys.platform.startswith("win"):
        cmds.append((["powershell", "-NoProfile", "-Command",
                      "Get-PnpDevice -Class Bluetooth | Select-Object -ExpandProperty FriendlyName"],
                     "PowerShell Get-PnpDevice"))
    elif shutil.which("bluetoothctl"):
        cmds.append((["bluetoothctl", "devices"], "bluetoothctl"))
    for cmd, tool in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 4)
            if r.returncode == 0 and r.stdout.strip():
                if tool == "blueutil":
                    devs = [{"name": d.get("name") or d.get("address", "?")}
                            for d in json.loads(r.stdout)]
                elif tool == "bluetoothctl":
                    devs = [{"name": ln.split(" ", 2)[2]} for ln in r.stdout.splitlines()
                            if ln.startswith("Device ") and len(ln.split(" ", 2)) == 3]
                else:
                    devs = _parse_bt_text(r.stdout)
                return {"available": True, "tool": tool, "note": note, "devices": devs}
        except Exception:
            continue
    return {"available": False, "tool": None, "note": note, "devices": [],
            "message": "No Bluetooth scan tool found on this machine — LAN discovery still works."}
def discover_peers(timeout=2.0, port=8791, sweep=True):
    """LAN auto-discovery: UDP broadcast (works Win+Mac, no setup) — the
    Bonjour/mDNS registration in _mdns_register makes us visible to
    Bonjour browsers too. Returns other PortKits on this network."""
    nonce = uuid.uuid4().hex[:8]
    peers, seen = [], set()
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sk.settimeout(0.3)
    msg = f"PORTKIT_DISCOVER/1 {nonce} {port}".encode()
    targets = {"255.255.255.255", "127.0.0.1"}
    ip = _lan_ip()
    if ip.count(".") == 3:
        targets.add(ip.rsplit(".", 1)[0] + ".255")
    try:
        for t in targets:
            try: sk.sendto(msg, (t, DISCOVERY_PORT))
            except OSError: pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sk.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                info = json.loads(data.decode())
            except Exception:
                continue
            if info.get("app") != "PortKit":
                continue
            if info.get("device_id") and info.get("device_id") == _state()["device_id"]:
                continue
            key = (addr[0], info.get("port"))
            if key in seen or (addr[0] == ip and info.get("port") == port):
                continue
            seen.add(key)
            info["ip"] = addr[0]
            info["address"] = f"{addr[0]}:{info.get('port', 8791)}"
            peers.append(info)
    finally:
        sk.close()
    if not peers and sweep:
        peers = _subnet_sweep(port, ip)  # broadcast blocked on some Wi-Fi
    return peers
def _subnet_candidates(ip):
    if ip.count(".") != 3:
        return []
    base = ip.rsplit(".", 1)[0]
    return [f"{base}.{i}" for i in range(1, 255) if f"{base}.{i}" != ip]
def _probe_peer(host, port=8791):
    import urllib.request
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/api/hello", timeout=0.6) as r:
            info = json.loads(r.read())
        if info.get("app") == "PortKit":
            info["ip"] = host
            info["address"] = f"{host}:{info.get('port', port)}"
            return info
    except Exception:
        return None
def _subnet_sweep(port, ip):
    from concurrent.futures import ThreadPoolExecutor
    cands = _subnet_candidates(ip)
    if not cands:
        return []
    with ThreadPoolExecutor(max_workers=64) as ex:
        found = list(ex.map(lambda h: _probe_peer(h, 8791) or (_probe_peer(h, port) if port != 8791 else None), cands))
    return [f for f in found if f and f["address"] != f"{ip}:{port}"]
def _discovery_responder(port):
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try: sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError: pass
        sk.bind(("", DISCOVERY_PORT))
    except OSError:
        return
    while True:
        try:
            data, addr = sk.recvfrom(4096)
            text = data.decode("utf-8", "replace")
            if text.startswith("PORTKIT_DISCOVER/1"):
                parts = text.split()
                info = self_info(port)
                info["nonce"] = parts[1] if len(parts) > 1 else ""
                sk.sendto(json.dumps(info).encode(), addr)
        except OSError:
            return
def _mdns_register(port):
    """Bonjour/mDNS advertisement, best effort with OS tools."""
    name = "PortKit " + socket.gethostname()
    cmd = None
    if shutil.which("dns-sd"):
        cmd = ["dns-sd", "-R", name, "_portkit._tcp", "local.", str(port)]
    elif shutil.which("avahi-publish-service"):
        cmd = ["avahi-publish-service", name, "_portkit._tcp", str(port)]
    if cmd:
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return cmd[0]
        except Exception:
            return None
    return None


def create_pair_request(body, sender_ip="", native_popup=True):
    did=str(body.get("device_id") or "")
    if not did: raise ValueError("device_id required")
    info=dict(body); info["ip"]=sender_ip
    info["address"]=f"{sender_ip}:{int(body.get('port') or 8791)}"
    known=_known_peer(did)
    if known:  # remembered: auto-reconnect, refresh address, no code, no clicks
        peer=_remember_peer(info, known.get("token") or body.get("token"))
        return {"id":"known","state":"accepted","peer":peer,
                "self":self_info(int(body.get("port") or 8791)),"token":known.get("token")}
    for r in PAIR_REQUESTS.values():
        if r["device_id"]==did and r["state"]=="pending": return r
    req={"id":uuid.uuid4().hex[:12],"token":uuid.uuid4().hex,"state":"pending",
         "device_id":did,"name":str(body.get("name") or "PortKit")[:80],
         "platform":str(body.get("platform") or "")[:40],"ip":sender_ip,
         "port":int(body.get("port") or 8791),"address":info["address"],
         "peer_token":str(body.get("token") or ""),"created":time.time()}
    PAIR_REQUESTS[req["id"]]=req
    if native_popup and sys.platform=="darwin" and not os.environ.get("PORTKIT_NO_POPUP"):
        threading.Thread(target=_native_pair_popup,args=(req,),daemon=True).start()
    return req
def answer_pair(req_id, accept):
    r=PAIR_REQUESTS.get(req_id)
    if not r: return None
    if r["state"]=="pending":
        r["state"]="accepted" if accept else "declined"
        if accept:
            _remember_peer(r, r.get("peer_token"))
            CONNECTION.update(state="connected",peer={k:r[k] for k in ("device_id","name","platform","address")},
                              last_seen=time.time(),detail="Connected — auto-sync on")
    return r
def pair_public(r):
    if not r: return None
    out={k:r.get(k) for k in ("id","state","device_id","name","platform","address","created")}
    if r.get("state")=="accepted":
        out["self"]=self_info(); out["token"]=_state()["secret"]
    return out
def _native_pair_popup(req):
    msg=(f"{req['name']} ({req['platform']}) wants to connect PortKit automatically. "
         "Accept once — after that both machines reconnect and sync with no setup.")
    script=('display dialog '+json.dumps(msg)+' with title "PortKit — connect automatically?" '
            'buttons {"Decline","Accept"} default button "Accept" giving up after 120')
    try:
        r=subprocess.run(["osascript","-e",script],capture_output=True,text=True,timeout=130)
        if "Accept" in r.stdout: answer_pair(req["id"],True)
        elif "Decline" in r.stdout: answer_pair(req["id"],False)
    except Exception: pass
def create_queue(body):
    files=[]
    for f in (body.get("files") or []):
        rel=_safe_rel(f.get("path") or f.get("name"))
        files.append({"path":rel,"name":rel.rsplit("/",1)[-1],"size":int(f.get("size") or 0)})
    if not files: raise ValueError("no files — pick the whole game folder")
    total=sum(f["size"] for f in files)
    if body.get("size") is not None and int(body["size"])!=total:
        raise ValueError(f"total mismatch: claimed {body['size']} vs files {total} — nothing queued")
    qid=uuid.uuid4().hex[:12]; d=_queue_dir()/qid; (d/"files").mkdir(parents=True,exist_ok=True)
    manifest={"id":qid,"package":_safe_name(body.get("package") or "Game"),
              "files":files,"file_count":len(files),"size":total,
              "size_text":_fmt_size(total),"state":"staging","created":time.time(),
              "uploaded":{},"detail":f"Staging whole folder: {len(files)} files · {_fmt_size(total)}"}
    (d/"manifest.json").write_text(json.dumps(manifest,indent=2))
    return manifest
def _load_queue(qid):
    d=_queue_dir()/_safe_name(qid); f=d/"manifest.json"
    return (d,json.loads(f.read_text())) if f.exists() else (d,None)
def _save_queue(d,m): (d/"manifest.json").write_text(json.dumps(m,indent=2))
def queue_list():
    out=[]
    for d in sorted(_queue_dir().iterdir()) if _queue_dir().exists() else []:
        f=d/"manifest.json"
        if f.exists():
            try: out.append(json.loads(f.read_text()))
            except Exception: pass
    return sorted(out,key=lambda m:-m.get("created",0))[:20]
def verify_queue(qid):
    d,m=_load_queue(qid)
    if not m: return None
    missing=[]; wrong=[]; got=0
    for f in m["files"]:
        p=d/"files"/Path(f["path"])
        if not p.exists(): missing.append(f["path"])
        elif p.stat().st_size!=f["size"]: wrong.append(f["path"])
        else: got+=f["size"]
    ok=not missing and not wrong and got==m["size"]
    m["verified"]=ok; m["verified_bytes"]=got
    m["state"]="ready" if ok else m.get("state","staging")
    m["detail"]=(f"✅ Whole folder verified: {m['file_count']} files · {_fmt_size(m['size'])} — counts and bytes match. "
                 "It sends itself when the other machine is connected." if ok else
                 f"⏳ Staging {len(m.get('uploaded',{}))}/{m['file_count']} files · missing {len(missing)} · wrong-size {len(wrong)}")
    _save_queue(d,m); return m
def _http_json(url, body=None, token="", timeout=8):
    import urllib.request
    data=json.dumps(body).encode() if body is not None else None
    req=urllib.request.Request(url,data=data,headers={"Content-Type":"application/json",
        "X-PortKit-Token":token or "","User-Agent":"PortKit/"+VERSION})
    with urllib.request.urlopen(req,timeout=timeout) as r: return json.loads(r.read() or b"{}")
def _send_queue_item(m, peer, port):
    import urllib.request, urllib.parse
    d,_=_load_queue(m["id"]); base=f"http://{peer['address']}"
    st=_state()
    offer=_http_json(base+"/api/offer",{"sender":socket.gethostname(),"platform":sys.platform,
        "package":m["package"],"size":m["size"],"files":m["files"],
        "device_id":st["device_id"],"token":st["secret"]},timeout=15)
    if offer.get("error"): raise ValueError(offer["error"])
    deadline=time.time()+180
    while offer.get("state")=="pending" and time.time()<deadline:
        time.sleep(2)
        offer=_http_json(base+f"/api/offer/status?id={offer['id']}&token={offer['token']}")
    if offer.get("state")!="accepted": raise ValueError("not accepted ("+str(offer.get("state"))+")")
    sent=0
    for f in m["files"]:
        p=d/"files"/Path(f["path"])
        url=base+f"/api/transfer/{offer['id']}?token={offer['token']}&name="+urllib.parse.quote(f["path"])
        req=urllib.request.Request(url,data=p.read_bytes(),method="POST",
            headers={"Content-Type":"application/octet-stream"})
        with urllib.request.urlopen(req,timeout=3600) as r: ack=json.loads(r.read() or b"{}")
        if ack.get("bytes")!=f["size"]:
            raise ValueError(f"byte mismatch {f['path']}: sent {f['size']} ack {ack.get('bytes')}")
        sent+=f["size"]
        m["detail"]=f"⏳ Sending whole folder — {100*sent/m['size'] if m['size'] else 100:.1f}% · {_fmt_size(sent)} / {_fmt_size(m['size'])} · {f['path']}"
        _save_queue(d,m)
    done=_http_json(base+"/api/offer/complete",{"id":offer["id"],"token":offer["token"]},timeout=30)
    if done.get("state")!="done": raise ValueError("receiver verification failed: "+json.dumps(done)[:300])
    m["state"]="done"; m["detail"]=f"✅ Sent whole folder: {m['file_count']} files · {_fmt_size(m['size'])} — receiver verified every file."
    _save_queue(d,m); return m
def _auto_connect(port, sync_file):
    """Zero-config: discover, pair once (one Accept), remember, reconnect,
    auto-sync, drain send queue. Eli only clicks Get Updates."""
    pending={}; last_sync=0; loops=0
    while True:
        loops+=1
        try:
            peers=discover_peers(timeout=1.2,port=port,sweep=(loops%6==1))
            if not peers:
                for rp in list(_state().get("peers",{}).values()):
                    if rp.get("address"):
                        host=rp["address"].rsplit(":",1)[0]
                        found=_probe_peer(host,int(rp.get("port") or 8791))
                        if found: peers.append(found)
            connected=None
            for peer in peers:
                did=peer.get("device_id"); known=_known_peer(did)
                if known:
                    _remember_peer(peer,known.get("token")); connected=_known_peer(did)
                elif did in pending:
                    pr=pending[did]
                    try:
                        s=_http_json(f"http://{peer['address']}/api/pair/status?id={pr['id']}&token={pr['token']}")
                        if s.get("state")=="accepted":
                            _remember_peer(peer,s.get("token")); connected=_known_peer(did); pending.pop(did,None)
                        elif s.get("state")=="declined": pending.pop(did,None)
                    except Exception: pass
                else:
                    try:
                        st=_state()
                        r=_http_json(f"http://{peer['address']}/api/pair/request",
                            {"device_id":st["device_id"],"name":socket.gethostname(),
                             "platform":sys.platform,"port":port,"token":st["secret"]},timeout=5)
                        if r.get("state")=="accepted":
                            _remember_peer(peer,r.get("token")); connected=_known_peer(did)
                        elif r.get("id"): pending[did]=r
                    except Exception: pass
            if connected:
                CONNECTION.update(state="connected",last_seen=time.time(),
                    peer={k:connected.get(k) for k in ("device_id","name","platform","address")},
                    detail=f"🟢 Connected to {connected.get('name')} — auto-sync + auto-send on, no setup")
                if time.time()-last_sync>30:
                    last_sync=time.time()
                    try:
                        base=f"http://{connected['address']}"; tok=_state()["secret"]
                        remote=_http_json(base+"/api/sync",token=tok,timeout=5)
                        local=json.loads(sync_file.read_text()) if sync_file.exists() else {}
                        if str(remote.get("syncedAt",""))>str(local.get("syncedAt","")):
                            sync_file.parent.mkdir(parents=True,exist_ok=True)
                            sync_file.write_text(json.dumps(remote,indent=2))
                        elif local:
                            _http_json(base+"/api/sync",local,token=tok,timeout=5)
                    except Exception: pass
                for m in queue_list():
                    if m.get("state")=="ready":
                        try: _send_queue_item(m,connected,port)
                        except Exception as e:
                            d,mm=_load_queue(m["id"])
                            if mm: mm["detail"]="⏳ Queued — will retry automatically: "+str(e); _save_queue(d,mm)
            else:
                state="pairing" if pending else "searching"
                if CONNECTION.get("state")=="connected": CONNECTION["searching_since"]=time.time()
                CONNECTION.update(state=state,peer=None,
                    detail=("🟡 Found the other machine — tap Accept once over there, then it connects itself forever."
                            if pending else "🟡 Looking for the other PortKit on your Wi-Fi… open PortKit there, nothing else to set up."))
        except Exception:
            pass
        time.sleep(4)
def connection_status():
    out=dict(CONNECTION); out["queue"]=queue_list()
    out["pair_requests"]=[pair_public(r) for r in PAIR_REQUESTS.values() if r["state"]=="pending"]
    out["peers_remembered"]=len(_state().get("peers",{}))
    out["firewall_hint"]=bool(out.get("state")=="searching" and
        time.time()-out.get("searching_since",time.time())>45)
    if out["firewall_hint"]:
        out["detail"]+=(" Still not found: same Wi-Fi? If Windows asked, allow Python/PortKit on Private networks; "
                        "on Mac allow incoming connections for PortKit/Python. That's the only setup that can block it.")
    return out


def serve(port=8791):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs
    sync_file = KIT_DIR / "sync" / "portkit-sync.json"
    threading.Thread(target=_discovery_responder, args=(port,), daemon=True).start()
    if not os.environ.get("PORTKIT_NO_AUTO"):
        threading.Thread(target=_auto_connect, args=(port, sync_file), daemon=True).start()
    mdns = _mdns_register(port)
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        @property
        def local(self):
            return self.client_address[0] in ("127.0.0.1", "::1")
        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,X-PortKit-Code")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        def _deny_remote(self):
            self._json({"error": "local only — open PortKit on that machine"}, 403)
        def _paired(self):
            if self.local or self.headers.get("X-PortKit-Code") == PAIRING_CODE: return True
            tok=self.headers.get("X-PortKit-Token") or ""
            return any(p.get("token")==tok and tok for p in _state().get("peers",{}).values())
        def do_GET(self):
            path = urlparse(self.path).path
            q = parse_qs(urlparse(self.path).query)
            if path in ("/", "/index.html"):
                if not self.local:
                    return self._deny_remote()
                data = (KIT_DIR / "app/index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            elif path == "/api/hello":  # discovery handshake, no secrets
                self._json(self_info(port))
            elif path == "/api/version":
                self._json({"version": VERSION, "platform": sys.platform,
                            "manifest": UPDATE_MANIFEST})
            elif path == "/api/self":
                if not self.local: return self._deny_remote()
                info = self_info(port, include_code=True)
                info["mdns"] = mdns or "unavailable (UDP LAN discovery still on)"
                info["incoming"] = str(_incoming_dir())
                self._json(info)
            elif path == "/api/discovery":
                if not self.local: return self._deny_remote()
                self._json({"self": self_info(port, include_code=True),
                            "peers": discover_peers(port=port),
                            "channel": "LAN (fastest) — UDP broadcast + Bonjour/mDNS advert"})
            elif path == "/api/connection":
                if not self.local: return self._deny_remote()
                self._json(connection_status())
            elif path == "/api/queue":
                if not self.local: return self._deny_remote()
                self._json({"queue": queue_list(), "connection": connection_status()})
            elif path == "/api/pair/status":
                r = PAIR_REQUESTS.get(q.get("id", [""])[0])
                if not r or q.get("token", [""])[0] != r["token"]:
                    return self._json({"error": "unknown pair request"}, 404)
                self._json(pair_public(r))
            elif path == "/api/bluetooth":
                if not self.local: return self._deny_remote()
                self._json(bluetooth_scan())
            elif path == "/api/offers":
                if not self.local: return self._deny_remote()
                now = time.time()
                for o in OFFERS.values():
                    if o["state"] == "pending" and now > o["expires"]:
                        o["state"] = "expired"
                self._json({"offers": [offer_public(o) for o in
                            sorted(OFFERS.values(), key=lambda x: -x["created"])[:10]],
                            "transfers": list(TRANSFERS.values())})
            elif path == "/api/offer/status":
                o = OFFERS.get(q.get("id", [""])[0])
                if not o or q.get("token", [""])[0] != o["token"]:
                    return self._json({"error": "unknown offer"}, 404)
                if o["state"] == "pending" and time.time() > o["expires"]:
                    o["state"] = "expired"
                self._json(offer_public(o))
            elif path == "/api/sync":
                if not self._paired():
                    return self._json({"error": "pairing code needed — read the 6-digit code in PortKit on the other machine"}, 401)
                self._json(json.loads(sync_file.read_text()) if sync_file.exists()
                           else {"profiles": {}, "settings": {}, "packages": []})
            elif path == "/api/check":
                if not self.local: return self._deny_remote()
                self._json(check_runtimes())
            elif path == "/api/analyze/status":
                if not self.local: return self._deny_remote()
                job = ANALYZE_JOBS.get(q.get("id", [""])[0])
                self._json(job or {"error": "unknown job"}, 200 if job else 404)
            else:
                self._json({"error": "not found"}, 404)
        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,X-PortKit-Code")
            self.end_headers()
        def do_POST(self):
            path = urlparse(self.path).path
            q = parse_qs(urlparse(self.path).query)
            if path.startswith("/api/transfer/"):
                return self._receive_transfer(path.rsplit("/", 1)[1], q)
            if path == "/api/queue/upload":
                return self._queue_upload(q)
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            try:
                if path == "/api/pair/request":
                    r = create_pair_request(body, sender_ip=self.client_address[0])
                    out = pair_public(r); out["token"] = r.get("token")
                    self._json(out)
                elif path == "/api/pair/answer":
                    if not self.local: return self._deny_remote()
                    r = answer_pair(body.get("id", ""), bool(body.get("accept")))
                    self._json(pair_public(r) if r else {"error": "unknown pair request"},
                               200 if r else 404)
                elif path == "/api/queue/create":
                    if not self.local: return self._deny_remote()
                    self._json(create_queue(body))
                elif path == "/api/offer":  # AirDrop-style: peer asks, Mac pops Accept/Decline
                    o = create_offer(body, sender_ip=self.client_address[0])
                    self._json(offer_public(o, with_token=True))
                elif path == "/api/offer/answer":
                    if not self.local: return self._deny_remote()
                    o = answer_offer(body.get("id", ""), bool(body.get("accept")))
                    self._json(offer_public(o) if o else {"error": "unknown offer"},
                               200 if o else 404)
                elif path == "/api/offer/complete":
                    o = OFFERS.get(body.get("id", ""))
                    if not o or body.get("token") != o["token"]:
                        return self._json({"error": "unknown offer"}, 404)
                    exp = {f["path"]: f["size"] for f in o["files"]}
                    got = o.get("received", {})
                    bad = [k for k, v in exp.items() if got.get(k) != v]
                    if bad or sum(got.values()) != o["size"]:
                        o["state"] = "incomplete"
                        return self._json({**offer_public(o), "error":
                            f"verification failed: {len(got)}/{len(exp)} files, "
                            f"{sum(got.values())}/{o['size']} bytes, bad/missing: {bad[:10]}"}, 409)
                    o["state"] = "done"
                    if o["id"] in TRANSFERS:
                        TRANSFERS[o["id"]].update(state="done", percent=100.0,
                            status=f"✅ Received {o['package']} ({o['size_text']}) → {_incoming_dir()}")
                    self._json(offer_public(o))
                elif path == "/api/sync":
                    if not self._paired():
                        return self._json({"error": "pairing code needed — read the 6-digit code in PortKit on the other machine"}, 401)
                    sync_file.parent.mkdir(parents=True, exist_ok=True)
                    body["syncedAt"] = __import__("datetime").datetime.now().isoformat()
                    body["fromPlatform"] = sys.platform
                    sync_file.write_text(json.dumps(body, indent=2))
                    self._json({"saved": True, "path": str(sync_file)})
                elif not self.local:
                    return self._deny_remote()
                elif path == "/api/update":
                    self._json(do_update(body.get("manifestUrl") or UPDATE_MANIFEST))
                elif path == "/api/badge":
                    self._json({"dock": set_dock_badge(body.get("label", ""))})
                elif path == "/api/analyze/start":
                    self._json({"job": _start_analyze_job(body["path"])})
                elif path == "/api/analyze":
                    self._json(analyze(Path(body["path"]).expanduser()))
                elif path == "/api/build":
                    profile = body.get("profile") or {}
                    app = build(Path(body["path"]).expanduser(), body["name"],
                                body.get("route", "wine"), profile,
                                Path(body.get("out", "~/Applications")).expanduser())
                    self._json({"built": str(app)})
                else:
                    self._json({"error": "not found"}, 404)
            except Exception as e:  # plain error to UI
                self._json({"error": str(e)}, 400)
        def _receive_transfer(self, offer_id, q):
            """Heavy LAN transfer: streamed to disk in chunks, status as
            text (% / MB / speed / ETA) — no visual bar anywhere."""
            o = OFFERS.get(offer_id)
            if not o or q.get("token", [""])[0] != o["token"]:
                return self._json({"error": "unknown offer"}, 404)
            if o["state"] not in ("accepted", "receiving"):
                return self._json({"error": "not accepted yet (state: " + o["state"] + ")"}, 403)
            name = _safe_rel(q.get("name", ["file"])[0])
            total = int(self.headers.get("Content-Length", 0))
            dest_dir = _incoming_dir() / o["package"]
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / Path(name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            o["state"] = "receiving"
            tr = TRANSFERS.setdefault(o["id"], {"id": o["id"], "package": o["package"],
                "sender": o["sender"], "done_bytes": 0, "total_bytes": o["size"],
                "started": time.time()})
            t0, got = time.time(), 0
            with open(dest, "wb") as fh:
                remaining = total
                while remaining > 0:
                    chunk = self.rfile.read(min(262144, remaining))
                    if not chunk:
                        break
                    fh.write(chunk); got += len(chunk); remaining -= len(chunk)
                    tr["done_bytes"] += len(chunk)
                    elapsed = max(time.time() - tr["started"], 0.001)
                    speed = tr["done_bytes"] / elapsed
                    pct = 100.0 * tr["done_bytes"] / tr["total_bytes"] if tr["total_bytes"] else 100.0
                    eta = (tr["total_bytes"] - tr["done_bytes"]) / speed if speed else 0
                    tr.update(file=name, percent=round(min(pct, 100.0), 1),
                        speed_text=_fmt_size(speed) + "/s", eta_s=round(eta),
                        state="receiving",
                        status=(f"⏳ Receiving {name} — {pct:.1f}% · "
                                f"{_fmt_size(tr['done_bytes'])} / {_fmt_size(tr['total_bytes'])} · "
                                f"{_fmt_size(speed)}/s · ETA {eta:.0f}s"))
            o.setdefault("received", {})[name] = got
            exp = next((f["size"] for f in o["files"] if f["path"] == name), None)
            self._json({"saved": str(dest), "bytes": got, "expected": exp,
                        "verified": exp == got,
                        "seconds": round(time.time() - t0, 2)},
                       200 if exp == got else 409)
        def _queue_upload(self, q):
            if not self.local: return self._deny_remote()
            d, m = _load_queue(q.get("id", [""])[0])
            if not m: return self._json({"error": "unknown queue item"}, 404)
            rel = _safe_rel(q.get("path", ["file"])[0])
            exp = next((f["size"] for f in m["files"] if f["path"] == rel), None)
            if exp is None: return self._json({"error": "file not in manifest: " + rel}, 400)
            total = int(self.headers.get("Content-Length", 0))
            dest = d / "files" / Path(rel); dest.parent.mkdir(parents=True, exist_ok=True)
            got = 0
            with open(dest, "wb") as fh:
                rem = total
                while rem > 0:
                    chunk = self.rfile.read(min(262144, rem))
                    if not chunk: break
                    fh.write(chunk); got += len(chunk); rem -= len(chunk)
            if got != exp:
                return self._json({"error": f"byte mismatch {rel}: got {got} expected {exp}"}, 409)
            m.setdefault("uploaded", {})[rel] = got; _save_queue(d, m)
            self._json(verify_queue(m["id"]))
    info = self_info(port, include_code=True)
    print(f"PortKit v{VERSION} app: http://127.0.0.1:{port}  (Ctrl-C to stop)")
    print(f"LAN (fastest, default): peers find this machine at {info['address']} "
          f"· pairing code {info['pairing_code']} · Bonjour/mDNS: {mdns or 'unavailable, UDP discovery on'}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()

if __name__ == "__main__":
    main()
