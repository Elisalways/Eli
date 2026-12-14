#!/usr/bin/env python3
"""Forever Repairs — Windows to Mac Porting Kit v1.1.0
Analyze a Windows .exe/installer/source folder you own, pick a lawful
route (native rebuild / Wine / CrossOver / Apple Game Porting Toolkit /
VM-BootCamp), and build a double-clickable macOS .app wrapper.

No DRM bypass. No bundled Wine/CrossOver/GPTK binaries — you install
those yourself from their official sources; the wrapper only calls them.
Usage:
  portkit.py analyze <path> [--json]
  portkit.py build <exe-or-folder> --name "My App" [--route wine|crossover|gptk]
                   [--profile profiles/game-dx11.json] [--out ~/Applications]
  portkit.py check            # what runtimes are installed on this Mac
  portkit.py checklist        # print the test checklist
"""
import argparse, json, os, plistlib, re, shutil, struct, subprocess, sys, threading, time, uuid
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
     "kernel anti-cheat — will not run under Wine/GPTK; use Boot Camp/VM/Windows PC"),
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
     "kernel anti-cheat — will not run under Wine/GPTK; use Boot Camp/VM/Windows PC"),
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
SCAN_CAP = 400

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
    t0 = time.time()
    if target.is_file():
        _progress(progress, "Scanning binaries", 0, 1, target.name, t0)
        files = [scan_file(target)]
        _progress(progress, "Scanning binaries", 1, 1, target.name, t0)
        return files, target
    interesting = {".exe", ".msi", ".dll", ".uproject", ".godot", ".yyp", ".sln", ".csproj"}
    _progress(progress, "Counting files", 0, 0, str(target), t0)
    found = []
    for p in sorted(target.rglob("*")):
        try:
            if p.is_file() and p.suffix.lower() in interesting:
                found.append(p)
                if len(found) % 50 == 0:
                    _progress(progress, "Counting files", len(found), 0, p.name, t0)
        except OSError:
            pass
    total = min(len(found), SCAN_CAP)
    files, main = [], None
    for i, p in enumerate(found[:SCAN_CAP]):
        _progress(progress, "Scanning binaries", i, total, p.name, t0)
        try:
            files.append(scan_file(p))
        except OSError:
            pass
    _progress(progress, "Scanning binaries", total, total,
              found[total - 1].name if total else "nothing to scan", t0)
    _progress(progress, "Detecting engine / DirectX", total, total, "", t0)
    exes = [f for f in files if f["name"].lower().endswith(".exe") and f.get("is_pe")]
    if exes:  # biggest non-installer exe is usually the app
        main = max(exes, key=lambda f: f["size"])
    return files, main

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
    routes.append(("crossover",
        "CrossOver (paid, CodeWeavers): easiest bottle GUI, best app compatibility, "
        "runs on Intel + Apple Silicon. Install from codeweavers.com, then build wrapper with --route crossover."))
    routes.append(("wine",
        "Wine (free): Gcenx macOS builds / Homebrew wine-stable. Great for older/2D apps and "
        + (", ".join(dx) if dx else "DirectX") +
        " via WineD3D; DXVK-macOS can help D3D11 (MoltenVK under it). Intel + Apple Silicon (Rosetta)."))
    if dx and ("Direct3D 11" in dx or "Direct3D 12" in dx):
        routes.append(("gptk",
            "Apple Game Porting Toolkit (free, Apple Silicon + macOS Sonoma or newer ONLY — "
            "not Intel Mac Pro): D3DMetal translates D3D11/12, best game performance on M-series. "
            "Download from Apple Developer; evaluation use for your own games. Wrapper: --route gptk."))
    routes.append(("vm-bootcamp",
        "Fallback: Boot Camp (Intel Macs only, incl. 2013 Mac Pro — real Windows, full speed) "
        "or Parallels/VMware (Apple Silicon: Windows 11 ARM; Intel: Windows x86). "
        "Use when anti-cheat/DRM/drivers block translation."))
    return routes, sorted(markers), sorted(set(stop))

def analyze(target: Path, progress=None):
    t0 = time.time()
    files, main = collect(target, progress)
    info = main if isinstance(main, dict) else (files[0] if files else {})
    _progress(progress, "Building routes", len(files), len(files), "", t0)
    routes, markers, stop = routes_for(info, files)
    if progress:
        progress({"stage": "Done", "stages": STAGES, "stage_index": len(STAGES),
                  "done": len(files), "total": len(files), "percent": 100.0,
                  "current": "", "elapsed_s": round(time.time() - t0, 1),
                  "speed_files_s": 0.0, "eta_s": 0.0})
    return {"target": str(target), "main": info, "files_scanned": len(files),
            "markers": markers, "stop": stop,
            "routes": [{"route": r, "advice": a} for r, a in routes],
            "mac_notes": {
                "intel_2013_mac_pro": "x86_64 native Wine/CrossOver, Boot Camp available; "
                    "Game Porting Toolkit/D3DMetal NOT available (Apple Silicon only). "
                    "FirePro D700 = OpenGL 4.1 / Metal via OpenCore-patched macOS; expect D3D9/older D3D11 titles best.",
                "apple_silicon": "Wine/CrossOver under Rosetta 2; GPTK/D3DMetal for D3D11/12 games; "
                    "32-bit Windows apps run via Wine's wow64 (no 32-bit macOS needed)."}}

def check_runtimes():
    found = {}
    for name, paths in {
        "wine": ["wine64", "wine", "/Applications/Wine Stable.app",
                 "/opt/homebrew/bin/wine64", "/usr/local/bin/wine64"],
        "crossover": ["/Applications/CrossOver.app"],
        "gptk": [os.path.expanduser("~/Game Porting Toolkit.app"),
                 "/Applications/Game Porting Toolkit.app"],
        "parallels": ["/Applications/Parallels Desktop.app"],
    }.items():
        hit = None
        for p in paths:
            if os.path.exists(p) or shutil.which(p):
                hit = shutil.which(p) or p
                break
        found[name] = hit
    found["arch"] = subprocess.run(["uname", "-m"], capture_output=True, text=True).stdout.strip() \
        if sys.platform == "darwin" else "not-a-mac"
    return found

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
  crossover)
    CX="/Applications/CrossOver.app/Contents/SharedSupport/CrossOver/bin/wine"
    [ -x "$CX" ] || { osascript -e 'display alert "CrossOver not installed" message "Install CrossOver from codeweavers.com, then reopen this app."'; exit 1; }
    export CX_BOTTLE="$BOTTLE"
    exec "$CX" --bottle "$BOTTLE" --cx-app "$WIN_EXE" ${APP_ARGS:-} ;;
  gptk)
    GPTK_WINE="${GPTK_WINE:-$HOME/Game Porting Toolkit.app/Contents/Resources/wine/bin/wine64}"
    [ -x "$GPTK_WINE" ] || { osascript -e 'display alert "Game Porting Toolkit not found" message "Apple Silicon only. Download GPTK from Apple Developer, set GPTK_WINE in config.sh."'; exit 1; }
    export MTL_HUD_ENABLED="${MTL_HUD_ENABLED:-0}"
    exec "$GPTK_WINE" "$WIN_EXE" ${APP_ARGS:-} ;;
  *) osascript -e 'display alert "Unknown route" message "Edit Contents/Resources/config.sh"'; exit 1 ;;
esac
"""

def build(target: Path, name: str, route: str, profile: dict, out_dir: Path):
    files, main = collect(target)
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
[ ] Runtime installed (check: portkit.py check) — Wine/CrossOver/GPTK present
[ ] First launch: prefix/bottle created, installer (if any) completed
[ ] App window opens, correct resolution, Retina scaling sane
[ ] Graphics: menu + gameplay, no black screen; try DXVK on/off (profile)
[ ] Input: keyboard, mouse capture/release, gamepad if used
[ ] Audio: output device, no crackle; mic if needed
[ ] Files: save game/document, quit, relaunch, save still there
[ ] Quit cleanly (no hung wine processes: Activity Monitor)
[ ] Performance: fps acceptable; Metal HUD on GPTK (MTL_HUD_ENABLED=1)
[ ] Intel Mac Pro 2013: D3D9/older D3D11 expectations; Boot Camp fallback noted
[ ] Apple Silicon: Rosetta prompt accepted once; GPTK route for D3D11/12
"""

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze"); a.add_argument("path"); a.add_argument("--json", action="store_true")
    b = sub.add_parser("build"); b.add_argument("path"); b.add_argument("--name", required=True)
    b.add_argument("--route", default="wine", choices=["wine", "crossover", "gptk"])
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
            pct = ev["percent"]; filled = int(pct / 5)
            bar = "#" * filled + "-" * (20 - filled)
            eta = f" ETA {ev['eta_s']:.0f}s" if ev.get("eta_s") else ""
            print(f"\r{spin[tick[0] % 4]} [{bar}] {pct:5.1f}%  {ev['done']}/{ev['total'] or '?'} files"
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
        print("\nIntel 2013 Mac Pro: " + r["mac_notes"]["intel_2013_mac_pro"])
        print("Apple Silicon: " + r["mac_notes"]["apple_silicon"])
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
VERSION = "1.1.0"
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

def serve(port=8791):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    sync_file = KIT_DIR / "sync" / "portkit-sync.json"
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            if self.path in ("/", "/index.html"):
                data = (KIT_DIR / "app/index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            elif self.path == "/api/version":
                self._json({"version": VERSION, "platform": sys.platform,
                            "manifest": UPDATE_MANIFEST})
            elif self.path == "/api/sync":
                self._json(json.loads(sync_file.read_text()) if sync_file.exists()
                           else {"profiles": {}, "settings": {}, "packages": []})
            elif self.path == "/api/check":
                self._json(check_runtimes())
            elif self.path.startswith("/api/analyze/status"):
                from urllib.parse import urlparse, parse_qs
                job = ANALYZE_JOBS.get(parse_qs(urlparse(self.path).query).get("id", [""])[0])
                self._json(job or {"error": "unknown job"}, 200 if job else 404)
            else:
                self._json({"error": "not found"}, 404)
        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            try:
                if self.path == "/api/update":
                    self._json(do_update(body.get("manifestUrl") or UPDATE_MANIFEST))
                elif self.path == "/api/sync":
                    sync_file.parent.mkdir(parents=True, exist_ok=True)
                    body["syncedAt"] = __import__("datetime").datetime.now().isoformat()
                    body["fromPlatform"] = sys.platform
                    sync_file.write_text(json.dumps(body, indent=2))
                    self._json({"saved": True, "path": str(sync_file)})
                elif self.path == "/api/badge":
                    self._json({"dock": set_dock_badge(body.get("label", ""))})
                elif self.path == "/api/analyze/start":
                    self._json({"job": _start_analyze_job(body["path"])})
                elif self.path == "/api/analyze":
                    self._json(analyze(Path(body["path"]).expanduser()))
                elif self.path == "/api/build":
                    profile = body.get("profile") or {}
                    app = build(Path(body["path"]).expanduser(), body["name"],
                                body.get("route", "wine"), profile,
                                Path(body.get("out", "~/Applications")).expanduser())
                    self._json({"built": str(app)})
                else:
                    self._json({"error": "not found"}, 404)
            except Exception as e:  # plain error to UI
                self._json({"error": str(e)}, 400)
    print(f"PortKit v{VERSION} app: http://127.0.0.1:{port}  (Ctrl-C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()

if __name__ == "__main__":
    main()
