#!/usr/bin/env python3
"""Forever Repairs — Windows to Mac Porting Kit v1.2.0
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
VERSION = "1.2.0"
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

# ---- v1.2.0: LAN-first discovery, Bluetooth handshake aid, AirDrop-style offers ----
# Heavy bytes ALWAYS travel over LAN (fastest). Bluetooth is discovery /
# nearby-confirmation only: BLE from a stdlib Python app needs a native
# helper (bleak/CoreBluetooth/WinRT) and moves ~1-2 Mbps vs LAN's 100s.
DISCOVERY_PORT = 8792
PAIRING_CODE = str(100000 + int(uuid.uuid4().hex[:8], 16) % 900000)
OFFERS = {}
TRANSFERS = {}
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
    info = {"app": "PortKit", "name": socket.gethostname(),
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
    files = [{"name": _safe_name(f.get("name")), "size": int(f.get("size") or 0)}
             for f in (body.get("files") or [])[:500]]
    size = int(body.get("size") or sum(f["size"] for f in files))
    offer = {"id": uuid.uuid4().hex[:12], "token": uuid.uuid4().hex,
             "state": "pending",
             "sender": str(body.get("sender") or sender_ip or "Unknown device")[:80],
             "sender_platform": str(body.get("platform") or "")[:40],
             "sender_ip": sender_ip,
             "package": _safe_name(body.get("package") or "PortKit package"),
             "size": size, "size_text": _fmt_size(size), "files": files,
             "created": time.time(), "expires": time.time() + 180}
    OFFERS[offer["id"]] = offer
    if native_popup and sys.platform == "darwin" and not os.environ.get("PORTKIT_NO_POPUP"):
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
def discover_peers(timeout=2.0, port=8791):
    """LAN auto-discovery: UDP broadcast (works Win+Mac, no setup) — the
    Bonjour/mDNS registration in _mdns_register makes us visible to
    Bonjour browsers too. Returns other PortKits on this network."""
    nonce = uuid.uuid4().hex[:8]
    peers, seen = [], set()
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sk.settimeout(0.3)
    msg = f"PORTKIT_DISCOVER/1 {nonce} {port}".encode()
    targets = {"255.255.255.255"}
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
            if info.get("app") != "PortKit" or info.get("nonce") == nonce:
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
    if not peers:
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
        found = list(ex.map(lambda h: _probe_peer(h, 8791), cands))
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


def serve(port=8791):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs
    sync_file = KIT_DIR / "sync" / "portkit-sync.json"
    threading.Thread(target=_discovery_responder, args=(port,), daemon=True).start()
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
            return self.local or self.headers.get("X-PortKit-Code") == PAIRING_CODE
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
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            try:
                if path == "/api/offer":  # AirDrop-style: peer asks, Mac pops Accept/Decline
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
            name = _safe_name(q.get("name", ["file"])[0])
            total = int(self.headers.get("Content-Length", 0))
            dest_dir = _incoming_dir() / o["package"]
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / name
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
            self._json({"saved": str(dest), "bytes": got, "seconds": round(time.time() - t0, 2)})
    info = self_info(port, include_code=True)
    print(f"PortKit v{VERSION} app: http://127.0.0.1:{port}  (Ctrl-C to stop)")
    print(f"LAN (fastest, default): peers find this machine at {info['address']} "
          f"· pairing code {info['pairing_code']} · Bonjour/mDNS: {mdns or 'unavailable, UDP discovery on'}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()

if __name__ == "__main__":
    main()
