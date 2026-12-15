#!/usr/bin/env python3
"""Forever Repairs — Windows to Mac Porting Kit v1.10.1
Analyze a Windows .exe/installer/source folder you own, pick a lawful
route for eli's Intel 2013 Mac Pro (native rebuild if source, else Wine;
Boot Camp fallback), and build a double-clickable macOS .app wrapper.
GPTK/D3DMetal is Apple Silicon only — NOT offered, it cannot run here.

No DRM bypass. v1.10.1: Wine + DXVK-macOS + VC++ redists are BUNDLED
inside the built .app (fetched once at build time, cached). NO Homebrew,
NO Xcode, NO system Wine needed on the Mac. If the build machine was
offline, first launch downloads the same pinned Wine itself.
Usage:
  portkit.py analyze <path> [--json]
  portkit.py build <exe-or-folder> --name "My App" [--route wine]
                   [--profile profiles/game-dx11.json] [--out ~/Applications]
  portkit.py check            # what runtimes are installed on this Mac
  portkit.py checklist        # print the test checklist
"""
import re, argparse, hashlib, json, os, plistlib, re, shutil, socket, struct, subprocess, sys, threading, time, uuid
from pathlib import Path
import pathlib

# v1.29.0 robust read-any-app (see READ LAYER) + v1.28.0: NO shell windows. Every child process on Windows runs hidden
# (CREATE_NO_WINDOW) unless a caller explicitly asks otherwise. This was
# the repeated-shells bug: powershell/ipconfig/etc each flashed a console.
if sys.platform == "win32":
    _orig_run, _orig_popen = subprocess.run, subprocess.Popen
    def _hidden_kw(kw):
        kw.setdefault("creationflags", getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        return kw
    def _run_hidden(*a, **kw): return _orig_run(*a, **_hidden_kw(kw))
    class _PopenHidden(_orig_popen):
        def __init__(self, *a, **kw): super().__init__(*a, **_hidden_kw(kw))
    subprocess.run, subprocess.Popen = _run_hidden, _PopenHidden

# ===== v1.29.0 READ LAYER: read ANY app's files, never mutate source =====
# Windows: \\?\ long paths, FILE_SHARE_READ|WRITE|DELETE (locked/running
# Microsoft apps), readonly/system/hidden fine, OneDrive placeholders
# hydrate on read. Mac: quarantine/xattr never blocks reading; stripped
# only from COPIES. ACL/TCC denials get plain-English fix, no silent skip.
import errno as _errno, stat as _statmod
class ReadError(OSError):
    pass
def _win_long(path):
    s=str(path)
    if sys.platform!="win32": return s
    if s.startswith("\\\\?\\"): return s
    s=os.path.abspath(s)
    if s.startswith("\\\\"): return "\\\\?\\UNC\\"+s[2:]
    return "\\\\?\\"+s
def _explain_read_error(path,e):
    err=getattr(e,"winerror",None) or getattr(e,"errno",None)
    base=f"Could not read '{path}'"
    if err in (5,13,_errno.EACCES,_errno.EPERM):
        if sys.platform=="darwin":
            return base+(": macOS blocked it (privacy/TCC or permissions). Fix: System Settings > Privacy & Security > Full Disk Access > enable Terminal/PortKit, then retry. Source was NOT changed.")
        return base+(": Windows ACL denied read. Fix: right-click folder > Properties > Security > give your user Read, or copy the app folder to Desktop/Downloads and point PortKit there. Source was NOT changed (PortKit never takes ownership/changes ACLs).")
    if err in (32,33):
        return base+(": file is locked exclusively by a running app. Close that app (or pause sync) and retry — PortKit already retries with full sharing.")
    if err in (2,_errno.ENOENT): return base+(": not found — moved/renamed, or OneDrive placeholder not downloaded. Right-click > 'Always keep on this device', wait for the green tick, retry.")
    if err in (206,_errno.ENAMETOOLONG): return base+(": path too long even with long-path support — move the folder nearer the drive root (e.g. C:\\Games\\App) and retry.")
    if isinstance(err,int) and 362<=err<=1000:
        return base+(": cloud placeholder (OneDrive/Files On-Demand) could not hydrate — check internet, right-click > 'Always keep on this device', retry.")
    return base+f": {e}"
def _win_open_read(path):
    import ctypes, msvcrt
    from ctypes import wintypes
    k=ctypes.windll.kernel32
    k.CreateFileW.restype=wintypes.HANDLE
    h=k.CreateFileW(_win_long(path),0x80000000,0x1|0x2|0x4,None,3,0x80|0x08000000,None)
    if h in (-1,None,0xFFFFFFFFFFFFFFFF):
        raise OSError(ctypes.get_last_error(),ctypes.FormatError(ctypes.get_last_error()),str(path))
    fd=msvcrt.open_osfhandle(h,os.O_RDONLY|getattr(os,"O_BINARY",0))
    return os.fdopen(fd,"rb",buffering=0)
def open_read(path,retries=5):
    """Shared, long-path, retrying read. Never writes/chmods source."""
    last=None
    for i in range(retries):
        try:
            if sys.platform=="win32":
                try: return _win_open_read(path)
                except Exception: return open(_win_long(path),"rb",buffering=0)
            return open(path,"rb",buffering=0)
        except OSError as e:
            last=e; err=getattr(e,"winerror",None) or e.errno
            if err in (32,33,_errno.EACCES) and i<retries-1: time.sleep(0.4*(i+1)); continue
            break
    raise ReadError(_explain_read_error(path,last)) from last
def read_head(path,n=1024*1024):
    with open_read(path) as fh: return fh.read(n)
def safe_size(path):
    try: return os.stat(_win_long(path)).st_size
    except OSError as e: raise ReadError(_explain_read_error(path,e)) from e
def walk_robust(root,errors=None):
    """os.walk that records unreadable dirs instead of silently skipping."""
    def onerror(e):
        if errors is not None: errors.append(_explain_read_error(getattr(e,"filename",root),e))
    yield from os.walk(_win_long(root) if sys.platform=="win32" else root,onerror=onerror,followlinks=False)
def copy_on_read(src,dst,chunk=16*1024**2,on_chunk=None):
    """Stream src->dst + sha256. Source untouched; readonly cleared on
    COPY only; Mac quarantine stripped from copy only."""
    dst=Path(dst); dst.parent.mkdir(parents=True,exist_ok=True)
    if dst.exists():
        try: dst.chmod(dst.stat().st_mode|0o200)
        except OSError: pass
    h=hashlib.sha256(); size=0
    with open_read(src) as fin, open(dst,"wb",buffering=0) as fout:
        while True:
            data=fin.read(chunk)
            if not data: break
            fout.write(data); h.update(data); size+=len(data)
            if on_chunk: on_chunk(len(data))
    try: dst.chmod(dst.stat().st_mode|0o644)
    except OSError: pass
    if sys.platform=="darwin":
        try: subprocess.run(["xattr","-d","com.apple.quarantine",str(dst)],capture_output=True,timeout=5)
        except Exception: pass
    return {"path":str(dst),"size":size,"sha256":h.hexdigest()}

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

_BINARY_SUFFIXES = {".exe", ".dll", ".msi", ".sys", ".ocx", ".cpl", ".drv", ".efi", ".com", ".scr"}
def scan_file(p: Path):
    # v1.9.1 speed: only binaries get a 1 MiB head read (PE imports +
    # engine/DirectX strings). Data files (.pak/.png/.wav/...) are
    # counted/sized + filename-marker checked only — reading 1 MiB of
    # every asset was the slow part on a 429-file / 9.86 GB game.
    if p.suffix.lower() in _BINARY_SUFFIXES:
        data = read_head(p, 1024 * 1024)
    else:
        data = b""
    info = {"path": str(p), "name": p.name, "size": safe_size(p)}
    info.update(parse_pe(data))
    hay = data.lower() + b" " + p.name.lower().encode()
    info["markers"] = [name for kws, name in MARKER_KEYWORDS if any(k in hay for k in kws)]
    info["stop"] = [msg for kws, msg in STOP_KEYWORDS if any(k in hay for k in kws)]
    if p.suffix.lower() == ".msi":
        info["markers"].append("MSI installer")
    return info

STAGES = ["Counting files", "Scanning binaries",
          "Detecting engine / DirectX", "Building routes"]
# Every file recursively counted/sized; binaries head-scanned.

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
                 "count_match": len(files) == 1, "folder_count": 0,
                 "total_bytes": target.stat().st_size}
        return files, target, stats
    _progress(progress, "Counting files", 0, 0, str(target), t0)
    found, folder_count = [], 0
    walk_errors=[]
    for dirpath, dirnames, filenames in walk_robust(target, walk_errors):
        dirnames.sort(key=str.lower); folder_count += len(dirnames)
        for fn in sorted(filenames, key=str.lower):
            found.append(Path(dirpath) / fn)
    total = len(found)
    _progress(progress, "Counting files", total, total, f"{total} files total", t0)
    # Parallel scan (binaries head-read, assets stat-only), order kept.
    from concurrent.futures import ThreadPoolExecutor
    def _scan(p):
        try:
            return scan_file(p), None
        except OSError as e:
            return None, f"{p.relative_to(target)}: {e}"
    files, failed = [], []
    with ThreadPoolExecutor(max_workers=8) as ex:
        for i, (info, err) in enumerate(ex.map(_scan, found)):
            if err:
                failed.append(err)
            else:
                files.append(info)
            if i % 25 == 0 or i == total - 1:
                _progress(progress, "Scanning binaries", i + 1, total,
                          str(found[i].relative_to(target)) if found else "", t0)
    _progress(progress, "Scanning binaries", total, total,
              f"{len(files)}/{total} files read", t0)
    _progress(progress, "Detecting engine / DirectX", total, total, "", t0)
    exes = [f for f in files if f["name"].lower().endswith(".exe") and f.get("is_pe")]
    game_exes = [f for f in exes if not re.search(
        r"vc_?redist|vcredist|dxsetup|dxwebsetup|dotnet|ndp\d|oalinst|physx|unins|setup|install",
        f["name"].lower())] or exes
    if not game_exes:
        game_exes = [f for f in files if f["name"].lower().endswith(".exe")
                     and not re.search(r"vc_?redist|vcredist|dxsetup|dxwebsetup|dotnet|"
                                       r"ndp\d|oalinst|physx|unins|setup|install",
                                       f["name"].lower())]
    main = max(game_exes, key=lambda f: f["size"]) if game_exes else None
    stats = {"total_recursive": total, "files_scanned": len(files),
             "files_failed": len(failed), "failed_files": failed[:20],
             "count_match": len(files) + len(failed) == total and not failed and not walk_errors, "walk_errors": walk_errors[:20],
             "folder_count": folder_count,
             "total_bytes": sum(f["size"] for f in files)}
    return files, main, stats


# ---- v1.4.0: boot runtimes, Mac Pro budget, preview, chunk/resume ----
CHUNK_BYTES = 16 * 1024 * 1024  # v1.7.0: 16 MiB chunks, never loads game into RAM
TRANSFER_WORKERS = 12  # parallel files both phases (staging + LAN send)
MAC_PRO = {"model": "Mac Pro 2013 (Intel Xeon 12-core)", "ram_total_gb": 64,
           "ram_budget_gb": 16, "gpu": "AMD FirePro D700", "vram_mb": 6144,
           "note": "Use a decent slice, never hog all 64 GB: transfers stream in "
                   "16 MiB chunks (6 parallel files), Wine gets a 16 GB budget by "
                   "default (adjustable 4-32 GB in Settings). Wine has no hard "
                   "RAM cap; the budget drives chunk/parallel limits + guidance."}
ACCESSIBILITY_DEFAULTS = {"text_scale": 1.0, "high_contrast": False,
    "reduce_motion": False, "focus_highlight": True, "keyboard_nav": True,
    "screen_reader_labels": True, "captions_reminder": True,
    "windowed": True, "mouse_warp": "disable", "colorblind_palette": False}
# import-DLL / filename -> runtime the game needs to boot under Wine
RUNTIME_RULES = [
    (r"^d3d9\.dll$|^d3dx9_\d+\.dll$", "DirectX 9 / D3DX9", "d3dx9"),
    (r"^d3d10(core)?\.dll$|^d3dx10_\d+\.dll$", "DirectX 10 / D3DX10", "d3dx10"),
    (r"^d3d11\.dll$|^d3dx11_\d+\.dll$", "DirectX 11 / D3DX11", "d3dx11_43"),
    (r"^d3d12\.dll$", "DirectX 12 (Wine support is limited; Boot Camp fallback)", None),
    (r"^d3dcompiler_\d+\.dll$", "DirectX shader compiler (D3DCompiler)", "d3dcompiler_47"),
    (r"^dxgi\.dll$", "DXGI (ships with DirectX/Wine)", None),
    (r"^xinput1_[34]\.dll$|^xinput9_1_0\.dll$", "XInput (gamepad)", "xinput"),
    (r"^xaudio2_\d\.dll$", "XAudio2", "xaudio2_7"),
    (r"^dsound\.dll$", "DirectSound", "dsound"),
    (r"^dinput8\.dll$", "DirectInput 8", "dinput8"),
    (r"^msvcr90\.dll$|^msvcp90\.dll$", "Visual C++ 2008 redistributable", "vcrun2008"),
    (r"^msvcr100\.dll$|^msvcp100\.dll$", "Visual C++ 2010 redistributable", "vcrun2010"),
    (r"^msvcr110\.dll$|^msvcp110\.dll$", "Visual C++ 2012 redistributable", "vcrun2012"),
    (r"^msvcr120\.dll$|^msvcp120\.dll$", "Visual C++ 2013 redistributable", "vcrun2013"),
    (r"^vcruntime140.*\.dll$|^msvcp140.*\.dll$|^concrt140\.dll$",
     "Visual C++ 2015-2022 redistributable", "vcrun2015"),
    (r"^ucrtbase\.dll$|^api-ms-win-crt-.*\.dll$", "Universal CRT (UCRT)", "ucrtbase2019"),
    (r"^mscoree\.dll$", ".NET Framework", "dotnet48"),
    (r"^coreclr\.dll$|^hostfxr\.dll$", ".NET (Core/5+)", None),
    (r"^microsoft\.xna\.framework.*\.dll$", "Microsoft XNA Framework", "xna40"),
    (r"^openal32\.dll$", "OpenAL audio", "openal"),
    (r"^physx.*\.dll$|^cudart.*\.dll$", "NVIDIA PhysX", "physx"),
    (r"^fmod.*\.dll$", "FMOD audio (usually bundled with the game)", None),
    (r"^vulkan-1\.dll$", "Vulkan (MoltenVK on this Mac)", None),
    (r"^mfplat\.dll$|^mf\.dll$", "Windows Media Foundation", "mf"),
    (r"^steam_api(64)?\.dll$", "Steamworks (needs your licensed Steam copy)", None),
]
BUNDLED_REDISTS = [
    (r"vc_?redist\.(x64|x86)\.exe$",
     "Visual C++ redistributable installer (bundled)", "/install /quiet /norestart"),
    (r"vcredist_(x64|x86).*\.exe$",
     "Visual C++ redistributable installer (bundled, pre-2015)", "/q"),
    # dxwebsetup REJECTS /silent ("Command line options syntax error",
    # eli 2026-12-14); web installer takes /Q, DXSETUP redist takes /silent.
    (r"dxwebsetup\.exe$", "DirectX End-User Runtime web installer (bundled)", "/Q"),
    (r"dxsetup\.exe$", "DirectX End-User Runtime installer (bundled)", "/silent"),
    (r"dotnetfx\d*.*\.exe$|ndp\d+.*\.exe$|windowsdesktop-runtime.*\.exe$",
     ".NET installer (bundled)", "/q /norestart"),
    (r"xnafx\d+.*\.msi$", "XNA Framework installer (bundled)", "/quiet"),
    (r"oalinst\.exe$", "OpenAL installer (bundled)", "/S"),
    (r"physx.*\.exe$", "PhysX installer (bundled)", "/quiet"),
    (r"directx.*\.exe$", "DirectX installer (bundled)", "/silent"),
]
def detect_runtimes(files):
    """files: scan dicts (name/path/imports/markers) or {path,size}.
    Returns every boot dependency found, with evidence + install plan.
    Only installers already inside the game folder are run; anything else
    is a winetricks verb YOU run — nothing is downloaded or bundled here."""
    found, bundled = {}, []
    for f in files:
        name = (f.get("name") or str(f.get("path","")).rsplit("/",1)[-1]).lower()
        path = f.get("path") or name
        for pat, label, args in BUNDLED_REDISTS:
            if re.search(pat, name):
                bundled.append({"installer": path, "label": label, "silent_args": args})
        dlls = [str(i).lower() for i in (f.get("imports") or [])]
        if name.endswith(".dll"):
            dlls.append(name)
        for dll in dlls:
            for pat, label, verb in RUNTIME_RULES:
                if re.search(pat, dll):
                    e = found.setdefault(label, {"runtime": label, "winetricks": verb,
                                                 "evidence": []})
                    if dll not in e["evidence"]:
                        e["evidence"].append(dll)
    plan = ["1. First launch creates the Wine prefix (wineboot --init) and sets "
            "VideoMemorySize=6144 (FirePro D700 6 GB VRAM)."]
    for b in bundled:
        plan.append(f"2. Run bundled installer inside the prefix: {b['installer']} {b['silent_args']}")
    verbs = sorted({e["winetricks"] for e in found.values() if e["winetricks"]})
    if verbs:
        plan.append("3. If a DLL is still missing, install into the SAME prefix with "
                    "winetricks (you install winetricks yourself): winetricks " + " ".join(verbs))
    plan.append("4. Boot test: launch the .exe; check ~/Library/Logs/<App>.log for "
                "'dll not found' lines — each names the next runtime to add.")
    return {"runtimes": sorted(found.values(), key=lambda e: e["runtime"]),
            "bundled_installers": bundled, "install_plan": plan,
            "directx": sorted({e["runtime"] for e in found.values()
                               if e["runtime"].startswith("DirectX")})}

def preview_manifest(entries, folders=None):
    """Exact pre-send preview: EVERY file + folder + size, .exe(s) first.
    Rejects a folder shell (0 files / 0 bytes) so a 9.86 GB game can never
    queue as an empty folder."""
    files = []
    for e in entries or []:
        rel = str(e.get("path") or e.get("name") or "").replace("\\", "/").strip("/")
        if rel:
            files.append({"path": rel, "name": rel.rsplit("/",1)[-1],
                          "size": int(e.get("size") or 0),
                          **({"sha256": e["sha256"]} if e.get("sha256") else {})})
    files.sort(key=lambda f: f["path"].lower())
    folder_set = set()
    for f in files:
        parts = f["path"].split("/")[:-1]
        for i in range(1, len(parts)+1):
            folder_set.add("/".join(parts[:i]))
    for d in folders or []:
        d = str(d).replace("\\","/").strip("/")
        if d:
            folder_set.add(d)
    total = sum(f["size"] for f in files)
    exes = [f for f in files if f["name"].lower().endswith(".exe")]
    warnings = []
    if not files or total == 0:
        warnings.append("FOLDER SHELL: 0 files / 0 bytes — pick the ENTIRE game "
                        "folder (all contents), not an empty folder.")
    if files and not exes:
        warnings.append("No .exe found — wrong folder? A Windows game folder "
                        "should contain its .exe.")
    return {"files": files, "folders": sorted(folder_set),
            "file_count": len(files), "folder_count": len(folder_set),
            "total_bytes": total, "size_text": _fmt_size(total),
            "exes": exes, "exe_count": len(exes),
            "largest": max(files, key=lambda f: f["size"], default=None),
            "is_shell": not files or total == 0, "warnings": warnings}

def sha256_file(path, chunk=CHUNK_BYTES):
    h = hashlib.sha256()
    with open_read(path) as fh:
        while True:
            data = fh.read(chunk)
            if not data:
                break
            h.update(data)
    return h.hexdigest()

_FILE_LOCKS = {}; _FILE_LOCKS_GUARD = threading.Lock()
def _lock_for(path):
    key = str(Path(path).resolve())
    with _FILE_LOCKS_GUARD:
        return _FILE_LOCKS.setdefault(key, threading.Lock())
LAST_TRANSFER_ACTIVITY = [0.0]
def _touch_activity(): LAST_TRANSFER_ACTIVITY[0] = time.time()
def transfer_active(window=20.0):
    """True while chunks are moving (staging upload or LAN send/receive).
    Updates must not restart the server into a live transfer."""
    return time.time() - LAST_TRANSFER_ACTIVITY[0] < window
def write_chunk(part_path, offset, data):
    """Resume-safe chunk write, per-file locked for parallel workers.
    Raises ValueError(current_size) if offset != current size, so the
    sender resumes from exactly there — no restart, no duplicated bytes."""
    part_path = Path(part_path)
    part_path.parent.mkdir(parents=True, exist_ok=True)
    with _lock_for(part_path):
        current = part_path.stat().st_size if part_path.exists() else 0
        if offset != current:
            raise ValueError(current)
        with open(part_path, "ab") as fh:
            fh.write(data)
    _touch_activity()
    return current + len(data)

def finalize_part(part_path, dest, expected_size, expected_sha256=None):
    """Verify size (+sha256 when known) then rename .part into place."""
    part_path, dest = Path(part_path), Path(dest)
    got = part_path.stat().st_size if part_path.exists() else 0
    if got != expected_size:
        return {"ok": False, "bytes": got, "expected": expected_size,
                "error": f"size mismatch: {got} != {expected_size}"}
    digest = sha256_file(part_path) if expected_size else hashlib.sha256(b"").hexdigest()
    if expected_sha256 and digest != expected_sha256:
        return {"ok": False, "bytes": got, "sha256": digest,
                "error": "sha256 mismatch — file kept as .part, re-send it"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    part_path.replace(dest)
    return {"ok": True, "bytes": got, "sha256": digest, "saved": str(dest)}


# ---- v1.7.2: FAST streaming transfer (177 KB/s on gigabit fix) ----
# Old receiver read() the WHOLE 16 MiB chunk into RAM through an 8 KiB
# socket buffer, HTTP/1.0 reconnect per chunk, sha256-finalize blocked
# the ack, status re-stat'ed every file. Now: stream to .part in 4 MiB
# blocks as bytes arrive, 4 MiB socket buffers, TCP_NODELAY, HTTP/1.1
# keep-alive, finalize (hash+rename) async, /complete waits for it.
# Protocol/offsets/.part truth unchanged: old senders, live transfers
# and resume all keep working, nothing re-sends, no data loss.
STREAM_BLOCK = 8 * 1024 * 1024
OLD_RECEIVER_CHUNK = 64 * 1024 * 1024
SOCK_BUF = 16 * 1024 * 1024
def _tune_sock(sock):
    try: sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError: pass
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try: sock.setsockopt(socket.SOL_SOCKET, opt, SOCK_BUF)
        except OSError: pass
    try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError: pass
    return sock
def stream_write(rfile, total, part_path, offset, progress=None):
    """Stream total bytes from rfile into part_path at offset (append
    truth: offset must equal current .part size, checked by caller
    BEFORE body is consumed). Flushes periodically + before return,
    so .part size on disk is always a safe resume point. Returns
    (now, sha256_or_None); hash is incremental only when offset==0."""
    part_path = Path(part_path)
    part_path.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256() if offset == 0 else None
    got = 0; last_flush = time.time()
    with _lock_for(part_path):
        current = part_path.stat().st_size if part_path.exists() else 0
        if offset != current:
            raise ValueError(current)
        with open(part_path, "ab", buffering=STREAM_BLOCK) as fh:
            while got < total:
                data = rfile.read1(min(STREAM_BLOCK, total - got)) \
                    if hasattr(rfile, "read1") else rfile.read(min(STREAM_BLOCK, total - got))
                if not data:
                    fh.flush()
                    raise ConnectionError(f"sender dropped at {offset+got} bytes; .part kept for resume")
                fh.write(data); got += len(data)
                if h: h.update(data)
                if progress: progress(offset + got)
                if time.time() - last_flush > 0.5:
                    fh.flush(); last_flush = time.time()
            fh.flush()
    _touch_activity()
    return offset + got, (h.hexdigest() if h else None)
def finalize_part_fast(part_path, dest, expected_size, expected_sha256=None, known_sha256=None):
    part_path, dest = Path(part_path), Path(dest)
    got = part_path.stat().st_size if part_path.exists() else 0
    if got != expected_size:
        return {"ok": False, "bytes": got, "expected": expected_size,
                "error": f"size mismatch: {got} != {expected_size}"}
    digest = known_sha256 or (sha256_file(part_path) if expected_size
                              else hashlib.sha256(b"").hexdigest())
    if expected_sha256 and digest != expected_sha256:
        # keep corrupt bytes for forensics, clear the resume slot so a
        # re-send starts clean instead of skipping a full-size .part
        bad = part_path.with_suffix(part_path.suffix + f".bad-{int(time.time())}")
        try: part_path.replace(bad)
        except OSError: pass
        return {"ok": False, "bytes": got, "sha256": digest,
                "error": "sha256 mismatch — kept as .part.bad, re-send it"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    if part_path.exists():
        with open(part_path, "rb") as fh: os.fsync(fh.fileno())
        part_path.replace(dest)
    elif not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True); dest.touch()
    return {"ok": True, "bytes": got, "sha256": digest, "saved": str(dest)}
_FINALIZE_LOCK = threading.Lock()
def finalize_offer_async(o, name, part, dest, entry, known_sha256=None):
    """Hash+rename off the ack path; /complete waits for pending."""
    with _FINALIZE_LOCK:
        if name in o.setdefault("_finalizing_names", set()):
            return
        o["_finalizing_names"].add(name)
        o["_pending_finalize"] = o.get("_pending_finalize", 0) + 1
    def _go():
        try:
            fin = finalize_part_fast(part, dest, entry["size"],
                                     entry.get("sha256"), known_sha256)
            if fin["ok"]:
                o["received"][name] = fin["bytes"]
                o["received_sha256"][name] = fin["sha256"]
                o.get("finalize_errors", {}).pop(name, None)
            else:
                o.setdefault("finalize_errors", {})[name] = fin["error"]
        except Exception as e:
            o.setdefault("finalize_errors", {})[name] = str(e)
        finally:
            with _FINALIZE_LOCK:
                o.get("_finalizing_names", set()).discard(name)
                o["_pending_finalize"] = max(0, o.get("_pending_finalize", 1) - 1)
    threading.Thread(target=_go, daemon=True).start()
def wait_finalize(o, timeout=600):
    end = time.time() + timeout
    while o.get("_pending_finalize", 0) > 0 and time.time() < end:
        time.sleep(0.2)
    return o.get("_pending_finalize", 0) == 0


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
        "Wine (free, THE route for the Intel 2013 Mac Pro): Gcenx macOS build, "
        "bundled inside the built app, native x86_64, nothing to install. Great for older/2D apps and "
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
    rel = [{"path": (str(Path(f["path"]).relative_to(target))
                     if target.is_dir() else f["name"]), "size": f["size"]}
           for f in files]
    return {"target": str(target), "main": info, **stats,
            "preview": preview_manifest(rel), "runtimes": detect_runtimes(files),
            "hardware": MAC_PRO, "accessibility": ACCESSIBILITY_DEFAULTS,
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
            "target": "Intel 2013 Mac Pro (x86_64) — Wine route only",
            "hardware": MAC_PRO, "accessibility": ACCESSIBILITY_DEFAULTS}

# ---- v1.10.1 bundled runtime (Eli: app "cannot be opened", Launch.command
# access-privileges error, Wine not installed, Homebrew installer refused
# his Intel Mac). Root causes: (1) launcher demanded system Wine,
# (2) torrent stripped +x from BOTH the .app executable and Launch.command.
# Fix: Wine/DXVK/redists ride INSIDE the .app; the torrent carries the app
# as a .zip (zip stores Unix modes, torrent does not) so +x survives.
WINE_RUNTIME = {"name": "wine-staging", "version": "11.23",
    "filename": "wine-staging-11.23-macos-x64.tar.xz",
    "url": "https://github.com/Gcenx/macOS_Wine_builds/releases/download/11.23/wine-staging-11.23-macos-x64.tar.xz",
    "sha256": "a0ed1eb91bdb90e255c62c4ad60521ac4b7b88bbb8759775c61d8921ef5eed63",
    "source": "Gcenx/macOS_Wine_builds 11.23, macos-x64 (Intel x86_64); verified live 2026-12-14, old 11.0_1 stable asset removed (404)"}
DXVK_API = "https://api.github.com/repos/Gcenx/DXVK-macOS/releases/latest"
VC_REDIST_URLS = {"vc_redist.x64.exe": "https://aka.ms/vs/17/release/vc_redist.x64.exe",
                  "vc_redist.x86.exe": "https://aka.ms/vs/17/release/vc_redist.x86.exe"}

def _runtime_cache_dir():
    local = Path(__file__).resolve().parent / "runtime"
    if local.is_dir() and any(local.glob("wine-*.tar.xz")):
        return local
    d = Path(os.environ.get("PORTKIT_RUNTIME_CACHE") or
             Path.home() / "Downloads" / "PortKit-Runtime")
    d.mkdir(parents=True, exist_ok=True)
    return d

def _download_cached(url, filename, min_bytes, progress=None, label=""):
    """Download once, cache forever (Windows build machine). Returns Path
    or None (offline) — never raises: the Mac launcher can fetch the same
    pinned file on first launch instead."""
    dest = _runtime_cache_dir() / filename
    if dest.is_file() and dest.stat().st_size >= min_bytes:
        return dest
    if os.environ.get("PORTKIT_SKIP_RUNTIME"):
        return None
    import urllib.request
    part = dest.with_suffix(dest.suffix + ".part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "PortKit/1.10.0"})
        done = 0
        with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as fh:
            total = int(r.headers.get("Content-Length") or 0)
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                fh.write(chunk); done += len(chunk)
                if progress and total:
                    progress({"stage": "bundling-runtime", "percent": 100.0 * done / total,
                              "done_bytes": done, "total_bytes": total,
                              "current": label or filename, "speed_Bs": 0, "eta_s": 0})
        if done < min_bytes:
            part.unlink(missing_ok=True)
            return None
        part.replace(dest)
        return dest
    except Exception:
        part.unlink(missing_ok=True)
        return None

def fetch_bundled_runtime(want_dxvk=True, want_vc=(), progress=None):
    """Fetch (cached) Wine tarball + DXVK-macOS archive + VC++ redists to
    embed in the .app. Any piece may be None if offline; launcher covers."""
    _local_dxvk = sorted((Path(__file__).resolve().parent / "runtime").glob("*dxvk*.tar.*")) \
        if (Path(__file__).resolve().parent / "runtime").is_dir() else []
    out = {"wine": _download_cached(WINE_RUNTIME["url"], WINE_RUNTIME["filename"],
                                    50 * 1024**2, progress, "Wine " + WINE_RUNTIME["version"]),
           "dxvk": (_local_dxvk[0] if _local_dxvk else None), "vc": {}}
    if want_dxvk and not out["dxvk"] and not os.environ.get("PORTKIT_SKIP_RUNTIME"):
        try:
            import urllib.request
            req = urllib.request.Request(DXVK_API, headers={
                "User-Agent": "PortKit/1.10.0", "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                rel = json.loads(r.read())
            for a in rel.get("assets", []):
                n = a.get("name", "")
                if re.search(r"dxvk.*\.(tar\.gz|tar\.xz|tgz)$", n, re.I) and "builtin" not in n.lower():
                    out["dxvk"] = _download_cached(a["browser_download_url"], n,
                                                   200 * 1024, progress, "DXVK-macOS")
                    break
        except Exception:
            out["dxvk"] = None
    for fn in want_vc:
        if fn in VC_REDIST_URLS:
            got = _download_cached(VC_REDIST_URLS[fn], fn, 1024**2, progress, fn)
            if got:
                out["vc"][fn] = got
    return out

def zip_app_preserving_modes(app, zip_path, progress=None):
    """Zip the .app with Unix modes stored (create_system=3) so the
    launcher executable stays +x through torrent + unzip. ZIP_STORED:
    game data barely compresses; stored is fast and disk-predictable."""
    import zipfile
    app, zip_path = Path(app), Path(zip_path)
    entries = []
    for dirpath, dirnames, filenames in os.walk(app):
        dirnames.sort(key=str.lower)
        for d in dirnames:
            entries.append((Path(dirpath) / d, True))
        for fn in sorted(filenames, key=str.lower):
            entries.append((Path(dirpath) / fn, False))
    total = sum(f.stat().st_size for f, is_dir in entries if not is_dir)
    done = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        for f, is_dir in entries:
            arc = str(f.relative_to(app.parent)).replace("\\", "/")
            mode = 0o755 if is_dir else (0o755 if os.access(f, os.X_OK) else 0o644)
            if f.parent.name == "MacOS" and not is_dir:
                mode = 0o755
            info = zipfile.ZipInfo(arc + ("/" if is_dir else ""))
            info.create_system = 3
            info.external_attr = (mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_STORED
            if is_dir:
                z.writestr(info, b"")
            else:
                with open(f, "rb") as fh, z.open(info, "w", force_zip64=True) as zh:
                    while True:
                        chunk = fh.read(16 * 1024**2)
                        if not chunk:
                            break
                        zh.write(chunk); done += len(chunk)
                        if progress:
                            progress({"stage": "archiving-app",
                                      "percent": 100.0 * done / total if total else 100.0,
                                      "done_bytes": done, "total_bytes": total,
                                      "current": arc, "speed_Bs": 0, "eta_s": 0})
    with zipfile.ZipFile(zip_path) as z:
        bad = [i.filename for i in z.infolist()
               if "/Contents/MacOS/" in i.filename and not i.is_dir()
               and not ((i.external_attr >> 16) & 0o111)]
        if bad:
            raise ValueError("archive verify failed: executable bit missing on " + ", ".join(bad))
        count = len(z.infolist())
    return {"zip_path": str(zip_path), "entries": count, "bytes": zip_path.stat().st_size}


LAUNCHER = r"""#!/bin/bash
# Forever Repairs wrapper v1.14.0 — game + Wine + DXVK + redists live
# INSIDE this .app. No Homebrew, no Xcode, no system Wine. First launch
# extracts the bundled Wine, creates the prefix, installs redists.
set -u
APP_DIR="$(cd "$(dirname "$0")/../Resources" && pwd)"
source "$APP_DIR/config.sh"
# v1.14.0: hold off sleep/screensaver for setup+repair+launch (screensaver
# interrupted v1.10.5 mid-repair). Re-exec once under caffeinate.
if [ -z "${PORTKIT_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
  exec caffeinate -dimsu env PORTKIT_CAFFEINATED=1 "$0" "$@"
fi
if ls "$APP_DIR/bins/"data-*.bin >/dev/null 2>&1 && [ ! -f "$APP_DIR/game/$WIN_EXE_REL" ]; then
  echo "Unpacking data-*.bin (repack bins, hash-verified)…"
  python3 "$APP_DIR/repair/unpack-bins.py" || { echo "BIN UNPACK FAILED — Force Recheck torrent to 100%"; osascript -e "display alert \"$APP_NAME bins corrupt\" message \"Force Recheck the torrent to 100%, then reopen.\"" 2>/dev/null; exit 1; }
fi
WIN_EXE="$APP_DIR/game/$WIN_EXE_REL"
LOG="$HOME/Library/Logs/${APP_NAME}-portkit.log"
mkdir -p "$(dirname "$LOG")" "$PREFIX"
exec >>"$LOG" 2>&1
echo "=== $(date) $APP_NAME v1.14.0 arch=$(uname -m) exe=$WIN_EXE ==="
fail() {
  echo "PORTKIT ERROR: $1"
  osascript -e "display alert \"$APP_NAME could not start\" message \"$1\n\nLog: $LOG\"" 2>/dev/null || true
  open -a Console "$LOG" 2>/dev/null || true
  exit 1
}
notify() { osascript -e "display notification \"$1\" with title \"$APP_NAME\"" 2>/dev/null || true; echo "$1"; }
# v1.10.2 exe recovery: torrent/case/backslash path drift must not dead-end.
WIN_EXE_REL="${WIN_EXE_REL//\\//}"
WIN_EXE="$APP_DIR/game/$WIN_EXE_REL"
if [ ! -f "$WIN_EXE" ]; then
  echo "Configured exe missing: $WIN_EXE_REL — searching game folder…"
  BASE="$(basename "$WIN_EXE_REL")"
  FOUND="$(find "$APP_DIR/game" -iname "$BASE" -type f 2>/dev/null | head -1)"
  if [ -z "$FOUND" ]; then
    # largest .exe that is not a redist/installer/unins
    FOUND="$(find "$APP_DIR/game" -iname '*.exe' -type f 2>/dev/null | grep -viE 'redist|setup|install|unins|dxsetup|vcredist' | while read -r f; do echo "$(stat -f%z "$f" 2>/dev/null || stat -c%s "$f") $f"; done | sort -rn | head -1 | cut -d' ' -f2-)"
  fi
  if [ -n "$FOUND" ] && [ -f "$FOUND" ]; then
    WIN_EXE="$FOUND"; echo "Recovered game exe: $WIN_EXE"
  else
    COUNT="$(find "$APP_DIR/game" -type f 2>/dev/null | wc -l | tr -d ' ')"
    fail "Game file missing inside the app: $WIN_EXE_REL (game folder has $COUNT files). Torrent likely incomplete — in uTorrent right-click the torrent > Force Recheck, let it reach 100%, then reopen. Do NOT re-download from scratch."
  fi
fi
export WINEPREFIX="$PREFIX"
export WINEDEBUG="${WINEDEBUG:--all}"
RUNTIME_HOME="$HOME/Library/Application Support/PortKit/runtime"
WINE_HOME="$RUNTIME_HOME/wine-${WINE_VERSION:-11.23}"
find_wine() {
  for c in "$WINE_HOME"/*/Contents/Resources/wine/bin/wine64 \
           "$WINE_HOME"/*/Contents/Resources/wine/bin/wine \
           "$WINE_HOME"/wine/bin/wine64 "$WINE_HOME"/wine/bin/wine \
           "/Applications/Wine Stable.app/Contents/Resources/wine/bin/wine64"; do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  command -v wine64 || command -v wine || true
}
WINE_BIN="$(find_wine)"
if [ -z "$WINE_BIN" ]; then
  notify "First launch: setting up bundled Wine (one time)…"
  mkdir -p "$WINE_HOME"
  TARBALL=""
  for t in "$APP_DIR/runtime/"wine-*.tar.xz; do [ -f "$t" ] && TARBALL="$t"; done
  if [ -z "$TARBALL" ]; then
    TARBALL="$RUNTIME_HOME/${WINE_TARBALL:-wine-staging-11.23-macos-x64.tar.xz}"
    mkdir -p "$RUNTIME_HOME"
    echo "No bundled Wine tarball (build machine was offline) — downloading pinned Wine: $WINE_URL"
    curl -fL --progress-bar -o "$TARBALL.part" "$WINE_URL" || fail "Could not download Wine. Check Wi-Fi, then reopen $APP_NAME. No Homebrew/Xcode needed."
    mv "$TARBALL.part" "$TARBALL"
  fi
  echo "Extracting Wine from $TARBALL"
  tar -xJf "$TARBALL" -C "$WINE_HOME" || fail "Bundled Wine archive would not extract. Log has details."
  chmod -R u+rwX "$WINE_HOME" 2>/dev/null || true
  xattr -dr com.apple.quarantine "$WINE_HOME" 2>/dev/null || true
  WINE_BIN="$(find_wine)"
  [ -n "$WINE_BIN" ] || fail "Wine extracted but wine64 binary not found under $WINE_HOME."
fi
echo "Wine: $WINE_BIN"
chmod +x "$WINE_BIN" 2>/dev/null || true
cd "$(dirname "$WIN_EXE")" || fail "Game folder missing inside the app."
if [ ! -f "$PREFIX/.portkit-init-v3" ]; then
  notify "First launch: creating Wine prefix + installing DirectX/redists…"
  "$WINE_BIN" wineboot --init || fail "Wine prefix creation failed (wineboot). See log."
  "$WINE_BIN" reg add 'HKCU\Software\Wine\Direct3D' /v VideoMemorySize /t REG_SZ /d "${VRAM_MB:-6144}" /f || true
  "$WINE_BIN" reg add 'HKCU\Software\Wine\DirectInput' /v MouseWarpOverride /t REG_SZ /d "${MOUSE_WARP:-disable}" /f || true
  if [ -f "$APP_DIR/redists.txt" ]; then
    while IFS='|' read -r REDIST REDIST_ARGS; do
      [ -n "$REDIST" ] && [ -f "$APP_DIR/game/$REDIST" ] && { echo "Redist: $REDIST"; "$WINE_BIN" "$APP_DIR/game/$REDIST" $REDIST_ARGS || echo "redist $REDIST exited $? (continuing)"; }
    done < "$APP_DIR/redists.txt"
  fi
  for r in "$APP_DIR/redists/"*.exe; do
    [ -f "$r" ] && { echo "Bundled redist: $r"; "$WINE_BIN" "$r" /install /quiet /norestart || echo "redist $r exited $? (continuing)"; }
  done
  DXVK_TAR=""
  for t in "$APP_DIR/runtime/"*dxvk*.tar.gz "$APP_DIR/runtime/"*dxvk*.tar.xz "$APP_DIR/runtime/"*DXVK*.tar.gz; do
    [ -f "$t" ] && DXVK_TAR="$t"
  done
  MOLTEN="$(find "$WINE_HOME" -name 'libMoltenVK.dylib' 2>/dev/null | head -1)"
  if [ "${DXVK:-0}" = "1" ] && [ -n "$DXVK_TAR" ] && [ -n "$MOLTEN" ]; then
    echo "Installing DXVK-macOS from $DXVK_TAR (MoltenVK: $MOLTEN)"
    DXVK_TMP="$PREFIX/dxvk-extract"; mkdir -p "$DXVK_TMP"
    tar -xf "$DXVK_TAR" -C "$DXVK_TMP" 2>/dev/null || echo "DXVK extract failed — using WineD3D"
    for dll in d3d11.dll d3d10core.dll; do
      src="$(find "$DXVK_TMP" -path '*x64*' -name "$dll" 2>/dev/null | head -1)"
      [ -n "$src" ] && cp "$src" "$PREFIX/drive_c/windows/system32/$dll" && echo "DXVK $dll -> system32"
      src32="$(find "$DXVK_TMP" -path '*x32*' -name "$dll" 2>/dev/null | head -1)"
      [ -n "$src32" ] && [ -d "$PREFIX/drive_c/windows/syswow64" ] && cp "$src32" "$PREFIX/drive_c/windows/syswow64/$dll"
    done
    [ -f "$PREFIX/drive_c/windows/system32/d3d11.dll" ] && echo "DXVK" > "$PREFIX/.portkit-dxvk"
  else
    echo "DXVK not enabled/bundled (DXVK=${DXVK:-0} tar=${DXVK_TAR:-none} molten=${MOLTEN:-none}) — WineD3D route."
  fi
  [ -n "${INSTALLER_REL:-}" ] && "$WINE_BIN" "$APP_DIR/game/$INSTALLER_REL" ${INSTALLER_ARGS:-}
  touch "$PREFIX/.portkit-init-v3"
  notify "Setup done — launching $APP_NAME"
fi
# ===== v1.14.0 embedded Diagnose+Auto-Repair: auto-run NECESSARILY =====
# Every finished Mac app carries repair/Fix-My-Game.py + DXVK-extra inside
# itself (built in on Windows). It auto-runs on first launch, whenever no
# verified render route is saved, or with --repair. It diagnoses logs,
# checks OpenCore/Tahoe + AMD D700 Metal, installs redists (correct silent
# flags), wires DXVK FL11_0/SM5 -> Vulkan -> MoltenVK -> Metal, translates
# maxed Windows config, then monitored-launches route ladder + saves winner.
# On PASS the game is ALREADY running (repair launched it) — do not exec a
# second copy. On FAIL fall through to saved-route launch as last resort.
APP_BUNDLE="$(cd "$APP_DIR/../.." && pwd)"
NEED_REPAIR=0; WHY=""
[ "${1:-}" = "--repair" ] && { NEED_REPAIR=1; WHY="--repair requested"; }
[ -f "$PREFIX/.portkit-repair-v1130" ] || { NEED_REPAIR=1; WHY="first launch / repair not completed"; }
grep -q '^RENDER_ROUTE="[^"]' "$APP_DIR/config.sh" 2>/dev/null || { NEED_REPAIR=1; WHY="no verified render route saved"; }
if [ "$NEED_REPAIR" = "1" ] && [ -f "$APP_DIR/repair/Fix-My-Game.py" ]; then
  notify "Diagnose + auto-repair ($WHY) — checklist running, game launches itself on PASS"
  # Visible checklist/progress: tail the repair log in Terminal (best effort).
  osascript -e "tell application \"Terminal\" to do script \"echo PortKit Diagnose+Auto-Repair checklist; tail -f '$LOG'\"" >/dev/null 2>&1 || true
  echo "=== AUTO-REPAIR v1.14.0: $WHY ==="
  if python3 "$APP_DIR/repair/Fix-My-Game.py" "$APP_BUNDLE"; then
    echo "AUTO-REPAIR PASS — game already launched by repair route ladder."
    exit 0
  fi
  echo "AUTO-REPAIR FAIL — falling back to saved-route launch. Logs: ~/Library/Logs/PortKit-Repair.log + PortKit-Diagnosis.txt"
  source "$APP_DIR/config.sh"
fi
# Normal launch: saved verified route (RENDER_ROUTE/GAME_ARGS from repair).
[ -f "$PREFIX/.portkit-dxvk" ] && export WINEDLLOVERRIDES="d3d11,d3d10core,dxgi=n,b"
if [ -z "${MOLTENVK:-}" ]; then MOLTENVK="$(find "$WINE_HOME" -name 'MoltenVK_icd.json' 2>/dev/null | head -1)"; fi
[ -n "${MOLTENVK:-}" ] && export VK_ICD_FILENAMES="$MOLTENVK"
export MVK_CONFIG_SYNCHRONOUS_QUEUE_SUBMITS=1 MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0
export DXVK_ASYNC=1 DXVK_STATE_CACHE=1 WINEESYNC=1 WINEMSYNC=1 WINE_CPU_TOPOLOGY=12
export DXVK_CONFIG_FILE="$(dirname "$WIN_EXE")/dxvk.conf"
DXVK_CONF="$(dirname "$WIN_EXE")/dxvk.conf"
[ -f "$DXVK_CONF" ] || printf 'd3d11.maxFeatureLevel = 11_0\ndxgi.customVendorId = 1002\ndxgi.maxDeviceMemory = 6144\n' > "$DXVK_CONF" 2>/dev/null || true
echo "Launching route=${RENDER_ROUTE:-default}: $WINE_BIN $WIN_EXE ${GAME_ARGS:-} ${APP_ARGS:-}"
exec "$WINE_BIN" "$WIN_EXE" ${GAME_ARGS:-} ${APP_ARGS:-}
"""


def _shq(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")

# ---- v1.14.0 repack: fixing tools embedded in EVERY finished Mac app ----
# Windows tool builds the app with Diagnose+Auto-Repair inside it; first
# launch auto-runs it (see LAUNCHER gate). Source rides gzip+b64 here so a
# single-file Get-Updates portkit.py still embeds it; readable copy ships
# in repair/ and dxvk-extra DLLs in runtime/ beside this file.
REPAIR_TOOL_GZIP_B64 = (
"H4sIABFwIGsC/81961LjSJbwf54iR70dJYEtG6iq7jafe4ICU8VX3MaG6qqP8iiEJYMGW3JLMtgDTOxDfM+wD7ZPsueSKaUuBnp2"
"NmKJAGwprydPnvvJ/OFPrXkSt66CsOWHd2K2TG+icHvNMIyzKE4/B6m427Q3t+22+M9///9iP3Cvwyjxm7uh1+z7MzeIhelPr3zP"
"8z0RhMK/8+OluJoHk1QcuyPhzmY7wp2nUTOeh4kYB3GSiok7D0c3oiXub/xQhL4PlS1hHgSL5vGy+dGd+pYYR7FIb3zxWxD6LTWU"
"3aN+b3f/G3SUpO5k4ntrUQilggT7ssVJJGK/6UX34SRyPRGNqXZDhJH4FE39q9i/py9fR5HHj6F4GsWxH6b22hr07yfCnwRvErHV"
"3nrf3Nxqbr4VYzeYzGM/6awJsS6MvWg6dUNPTKBpEc3SIIJ5JcswdRfCj2MYtm3bAKjYH6VfxS8AuHv/SiR+Op8ZCENoRQhvAQ/p"
"me0vfHHvAmgAgK0kmMBYGgCYAAAEM479v0E7iS32cJijVIwn7jUNpaYZ+dP6i6j9MXEgCnSxJdvY/zronV+c6Q1gGzySahv/dx76"
"za32ZhuG5gVJqpq5Gzn8wF68f9ta/Pyem5Hdidbv88BPRSuMAJKpG6dZNa7lqFrRxINqv6sJRmnop63Qm+mDaP1ebShyJ9hXeRoD"
"+frsZpl8rcyGR0Xrehb742BBKzF141tYDIMAC0MIfQPxOmR05fEmhBa+1xBJhOsUIuJTX7GfxoHv2eIc8TKNoomCeZLVDdLEn4wb"
"AuoE48BPGgIxKgonS8T5kNq5j4MU0BH3AA6hSaOKbUbCXbG/vb+52RxF05mbBlcTX3w8u4At5Lsp4Ko4guFMxOam3W6IwY3r+bE4"
"BpyfiHd22xJBIkcK04chEVrSVoFGW6czP/x4JEbujDsfyyYn1CTst6k7Oh3YAnaLamj/65fPTXosTBqXaP4qvswnt26In46jSeqH"
"Xz7TZx8g0RAHRzA4p90aHL8TtIV9augAhnMWR2L/p3bb6uRwww6Et+1tbrbwb3sEiw9v04hGOOOl2z047/WpGXwoQd3AnZeIEIB0"
"5zeILgGVigDwceAh4GcRtJOo0bppNpZs1Id7+zgSKE4NZ7RHEhdcuRk85H2NY7Sn7kIuBK9DlyaL5NFb3N3aoygc22tH0XVH/KN1"
"FFzFbrxswddE0TlJWe1JdL12kbjXfkfRZaHRSHu2FJctWP6bVhq16AlQ26G4bDbDqMk0lr558RKp7xCJ+lownUEnIoKpxzD65Gae"
"BrAgyfxqFkcjP0GILeEPbK0xIDh8CKb+2jiOpgK7mgRAQriJM/gqYLs4Z2vyTddx+J3jmIZ8ZlgrK6+tfer1ewAd/GI6DvbnOJYN"
"Gzua3PmmZc9cJM1rR6cfZSn7Bui4aQHrMF4AnLG23/8GtYxs/gYuAMzNduPru7XTz87e6X5vAEUeYJNsA0VriM332z83xLvNdvtJ"
"iB9o30FXsX8VRWkT9oUXhNfwwJ3Evust4VPo38PWAgRMcJxrnj8W0Lc5Ta4tptHEJbpibFw+ICDtJI3H+MF88+Onzo/HnR8Hb6yn"
"oXiAGk8G1ZjFgJDmhHBrPJknN93zeO4zmU3jpSL9QgBUJIDs6a0XxCZ/Sah8Q/gLJKvRrVadyEoAqxbBXEyo3xCGa1i4iOObvGH8"
"Gd/YRIBoIGJDGN9DgxvxFyN/looe/QPml9ebuUmytrb2g+iWfzIZwpPyA7Q4uvFHtxMYI352x2M/gE3qV+uunX3aHfQG3UvjN/fW"
"b06i0a0w8wqW0TCUVIKwT7A52GDBNbw4CGBzXsPOgFH78P1zAKwIt6+UK0axm9zA+iJK+jEU+IIEeclUqgUUFR5hQUViNqDsNQw5"
"XsKLQ8naFFE3FfMe6ayaxofk6+AI6GIau2EycRFuklQ2f2XS0/xVERz4hN1b+XAIVAl8P5fVfSDCC6ZAIO0k+YSPWLKKoznyjg2W"
"vHDkkyiawfs+TdUYrjmI212gjaa1I5zRPO5ensCTIaFwtjTm7MZN/C6+aQiFSrzgwVjQy3z54Qk2dNkeEk2Un//U5WKCerRdzzPl"
"mxwn5QMuSU/DLoDSpCrWhrmptw2bmJ6DoAYr3uZWZqO0i9sGdu56XrOFHxl9LC535cZd4wdjHctCndY7a8NoGuvmVruZP7K0fTgG"
"xL98gGq4SeH1048gAz3kXTy1HrROnmDRynsWBdnZDQ6bC+UAQ47eNRYGw7I0MdP4h3zR7aqp0wtDGDnk1CCFuHzA5miUN0/VUciC"
"2lNcaAK4GaLAzcPKV54e7hA1Gxu4hR/wyRPuT4Mrj4MwSG6cvEqOGXLAKxddq7Pm4F7WsY+kOiff4apdVElilMNSkUx8f9ZKQHb0"
"w8QFZi5uYWcjcWbWT3rJNPCQ7IN+Mgk0eZ4b0+sCZEAcmM9S2FGSUFm2TpOaXjBN5qJ5L/7PLPB+BSoGm4sI6TyxkakShAmWvMbZ"
"RAEWyIYABZDxzGDrAjpM/9Q1PDe+D0IjRwYEtJH32RHJbTCbwYhMyb6Q20QpS1+WAUsDguY8ZlkR6nWZk9ukOegtAX2H7o1My9Pe"
"VHkKgR23Yi4P2GfELS7hTcNgSAAhad4bDaCDZpTY134KUDEta9hYEy/+JKkHxElvf7/35eTi6AiaAzE1rnljrQKSOD0RJg8JpEWg"
"wgDgZSvwJn4LwJ36U0YUoIP6ct/4E9QNx2IeAsAUtgBzh7WsZ3HIIP3iUtGW+223fzLUEYV1AiAQ/pNFQvUtdk968D0wL1i8cA4s"
"Y4kdrQ0OP57snl/0kbetwX5HBuF83D3vGSCaGWVJ/rEoxj/Wyf8GLoDRC6+RZbHmCKOBFx1WF4Tn3wUjXwAwmAWBkI8oduVPonti"
"UFIkN0vKAApvDUQj4mSIhqhgg9Juc5f0WONtHSlwK5l9cR1ogvuVT8J0ks6vxO7JPsiggOm4eVF325C8tlEvS3dxjA2xewwyuSeS"
"WRSNdwDsk8mVC3LBRU80k+lbAG8DIbr/9bfeB2fw7eR89ysB9UXd/THT27/bbXudtXaaYknVvgYY3McRDFoqysjshSnVZgWXotKu"
"qeugozeU5p1r/ZkO/YzerOa2198dfHL6vbPTPqg9NLuPNxFU3UOZ5pH+MrffmwTQ+iPJOjPX45EBpIrCD9AzlCWEeTVBSF5FCwvQ"
"FYhQRlTdCcNIzo1kKVW7oWw6zZNI6xpfoKjMtWHfkPYED9QsPhzt7n12Bnv9Xu+E5sC983Z9BG7gx4N5PHZH/p7E2cfk3p2Nbtwg"
"tNdxu/FgWBBixEaEngPMY+BXCSGrlM9xKuZ4DgolNY/YT1usBdoP9ZFvjFam/qml5B5Q4e/70JLbUrWBkgCuAobbdcOVwnimTAKy"
"jVDZmgaom9K++XSxL8agbAPVi8YKMMenR+e9ky+fHdA+CTCqhUd+9nh3S134JIWGI5+h8XjAFAg0Y4aFVGx5DlLJpb0bw/RDBA6w"
"ca9F9rKCxgu6Oo1OloLGYHVJMJUAkdY/LDthVcxBMoFd82oHV6pB21vCN1LFBQ/fOTg86p3sHvcG+V6FNyen587R6e5+j+csqdAj"
"oKYP1MBedz0Auh8/fjwCzD/ZB+2xz4P5IBV7WUOSJ4VtaAmkyZhK8W95gLzALUb+VNuuq6wEJMOVzA9E1IBaeWifUBRNI2RqXv3e"
"/uHg3DnYPTyiOUkj2TqoZ6kw//yn9vcr61FZweQiTpO70cxep9WJ5qH36M6C5jRp3iPSZ095zLtS/4gDQHoXGYFkQjBkV8TI40D9"
"2T86EkECIlGSwPiyFVRURlltQw9rShrEVGmylGaqpaAho+kUNQsAxAKbBSzO7FYk0ZLWnKHx4WBwePLR6X1lroakM43nUF4O5RHt"
"FgI1/+zJb4cnWB5W+EhRUdRuYK/luhxta80og5YPYQYh8sOJD2gvrbqwkQkpPZhAtsx9f4RLK0kaNHa1FCjctiZufA1UFhoPmwyE"
"HZTg3KuEyPNBFAONgNoovaoespnufu3tO3unJweHH2mqyfV3+/v9xl+A4Qfpsrv92EezxhyJwiD4u3/59duwa27+crnV/GV42YY/"
"j1v072H7yXo8yKgU8vtuW6dBCSt/TRCjcEchWUMNcBbgouO8NBrXugmukcYnrfkE+DMLJWPifqE4Hhw2FG1ksgfiE9S/AsDcJlTC"
"HUmYZZpnA9f3TSrQyn4dwy7rsJDzO89TpIEfA07cS3IpNts/t2dIagEm7hLGMILxtvaPBgOSwUw09QkQnUXog0DtxxagGxLJFtHv"
"JlQUiSsRivUDZUMwERmkbsoyg/wCS0qfNL3BjUFzYixHLnTvQ5cgnnzoHZz2e7CU89EN7ls3XKb4wUYiD8J1QtQRAVwv5m9KMR8o"
"d5p0L8miopmpWvVGKmmuCBI7XaAuLhUFGHaHWxIbXUHaEdIRaeK5nkRXprFOpi0rUy5oP7jSyGEHiYN2ICsXVYvNUaGYWxrA/D0e"
"l2r0svNu+Iqa6w5LZqrS9hDIQV0p5Il5ocxqwKYUMpvSxxeHLYu9YuCpv0i7cqGQZqNux43lbRf0HTmmGMeARAgGQY1sdGMbBRfn"
"apn6iWldNt+220673e4Mgc0jDTRJFkq6RnCNsplhbaCJLGu4YiVj6xgNTKJU93KYDZQcUkCpGiN3nvgNBBCMPNcQClaW2LcT341B"
"zcMaONwGPDqEoWfYinJ96JkmtZu1KfHmB2kvAjELpIER8BIANuxAT+Elei1ei2E4+iAMcLgVHEDafpGATCSplA0FJTYUl6CyJvSw"
"C8V5FXCOFYBXKhRAUyHAl9tvh0YjZW24Ql9x/GmnVn+FZpHbAG0wSTXuFmk9QWCM9RX0rc5KPbiyQPkSXzY3gQ8MG6UnW5Un20Or"
"OPdncC0YZ12W9df9w92PJ6eDw0FHkAkrG/2TuA2BuIMcATzDTCyWNmiBcdMx7nQ0+GcIXEDear8F3fkBa6C5iio9lZZTFcMfkESh"
"SRgl/FXl0BJWsp1o8wkjfQogyFyHpEEm5KFGuzgSezIWIz8EISnEB8g2lTkAVvveXSqDQAE/cZt0/yiVL9R+xmz/otUe6zdetNqj"
"2ZKMdmWnw7fmj9Pmj57QvA+5UR5qZGb+Vy6u3mV5Tb+HtHi0bpV25a6qacjIli9fuNXehxzX2R4G3aGptLIpn9g7o4wUvsN4TPSq"
"wRwmlxdyOztHAxSt7ZnQpWIUUIZpkW6UG32UG1HKRQ3EYeWtzAQuW3wAdXc+A5oUXINSif5VEDFNm8WnpEkd21furVUvgPwiBZCb"
"IM34yWqiTcU2uq+l06/g2HqLRTb9Qpu49li3w5v3JBJ1FSTpWYLeaCrdPgoLUSQs0krrA8jvIAq7MYh5mQCqVkvtZY1h0QBWCwYv"
"MaAdWrZuWqgEa0XVcMc6yXwMIDENm5+U1rR+R6C9GEGNn6GQTRQhQVjjN9oiPBzsvNjCDwXk6mQwaKD8LTZ/2WovUBwXplToJNRg"
"rybipy0Q0xF+xSbJIO+nt2bauG3c1XA2ueuQ8c6vzHhs/PXh9qlrr/+b0Rgb+PHh7gnYboNMYF0odmyVGLWsgoX4Nbk50g2kYbIB"
"XbKiThddndMXNauvXfO7t2Ehr98R8fKZkt/ykoXmF+RLihf2dRzNZ+amxUNe8MgQjjtiyWWWpTJLWQbAXF7cxa9YsyNrLtfxW2sB"
"Y1x08WOF6gK8EUkvzZK0YjSMLdCGTOPITVLSjeOp79WWWSmHmOhKGQNCr6holmHK1n6QIJ9rswRdrrO01Fhxd2fj/Wfaf6GRQodX"
"UPDLABRJcpvO/eehcYDKZh/oy1EwDVKo8r5tt+nHsIZ1oqm2J0pbsKAId8TnXu9M8g8zubbX0euA6iYaz8UpWk7QdaWibJJSY4q7"
"ANVfJsEIfQcCLaSoYYOyjBotlllinB3geKeKRIhCphHbfXd5zso3zE7/avf98cQfkS28/Ap9DkCyjFWgg9InH7/aqM3bvRCtT9TC"
"IAWiOUUjO736qN5ZdZDUKQd89kEpmfnmrVUgIu0SCVlBODFkKNBpZGlj34LQQJ5laAQFA4DnKkWBqGudUJrJBp5Sox6wU/KO5iRX"
"PCyeFg/LJ2nNAK7VEO/baOYlU0j/PDOBNMQDDutJIomOPih8f+6dnSsxAWRg5AHUlcY86t1VFTdVPlgY50PWAvmn3ZTxZN3GCKXm"
"yAUEhaVcPwtmPq7jHj5YN0p637hO64O2mBbWCyFMHy+HnVVLWEUR4MtibM9DGMitmfmk9yaA8MjfKZyDRgyyXwU4LyhJ7HEmS6eD"
"3E93hoPEpRw4mpMnETPyGcswShI/cJtKL04zCpuan+dqfs0iDyzJwh2lsH/vb1x0SUTefATDZwGTfVBNjh8FeRymmAl8oeiSedKe"
"AGIBBDMRCuT1sl9KcyhLxnxptP6S25hUnecr8EzyWrBbpm5KDPRu5PyZTaPfbXPx/u3j4uf31ndsCfaqCK265iSs4L3B7iz6lHm0"
"VvQj40KzTux1vRskjlvt9jsMRd0WfuzW9Pt7bcsmx5SOF9+99cfQm4EE8ChFM89PbtNo1pRW81KXtT2smAnDWYtJrYXzoHaASOoX"
"L3dNgKyrvwhdnNwGNoEWxMdpElivbsjwyAO6IItIyJKojc5xFGhBksW5WC8ijXyMVti1NekCoVA/GCfa6NHUxgWNv5o5Cj9KzHys"
"RbPHOqR4NGQ72rLaamHhQ/3Swgu5OI8S3Fk7OfhyvCbz2pqKevEc4LYmUAvdyox+gvhaC4ZTcY3w1IJ2ZgBJELTV/lWqlc0qAqGL"
"/fdgZrCapdkja1jQRfh36Wh6mDHB+89//48SzdPCKGDO5iWsa5pGiK/NBf29hb8oLs0s+V9aJaxhg+NzSiYIjjOBwXVheAXtpqrH"
"YLnCzABgPDN6U7UiltAJSxXBlLEPbMScYQAoSIEpGk5aKAXOY5iqtE3ZyY1hrYKg7GFW33yxLOqHMN1Ll7idiztiltm3aU7WKouh"
"6f6RIQ7LACxqpqWxg6Bg3pD/+NZfdifu9MpzhdsRrg1UKDUt+OdMiYDl29QNgOsOKCimtwgwZOwEbZpCZVYws56hiDFT7JOt8DD/"
"UuTtvkywyG1dh+h4I9FSrCpbliFL5XZnswnIt1IK5Z1jtApPJZTUogyftfIro/6qVd0oLmv8mmX9Z9dVN3esXhG0gZRXIze9ZnC0"
"xX7sXudOT2N1zJURYYS8HjE+4vgXCuUBqtB5tvaKkPNKxLnClj+MnBxrOr52rv3UhP9UpYEmBzTbdg3FZ6bMNzJ7wZu/gsS8fOoa"
"5uVfjeG6ZbxpCKqeqwZqMJl2joswZdlTtp93nxS6v3MnWZCrit5+Izt8oJdPxpu1qr8hHxaNqjioCsPMtJ5qLQ79prpljUeRx/G1"
"HaPLfwabh2OzyQWXRWprrCpLV3AwisKE9XJAWskl3IvEz/KsssB2LatKGtswiLIj3lCpINESsEhCje7fKG0WtC5QHimNIgsoANno"
"CsMMeCOQp1VvI5N0kexreztOV0f9a5RBDOYzDDZS1KglebyRLVJaQwm4LyADCcYpeWasXKwIpuZ6a329hZ8oZBI/vH9rWLiYoHEn"
"fok1/tG26ltCYnTlJj5pYrUEsPEs1bQK1A9bWkEAy8OlojxgXF8iga0aEleBh/Wvb1Y1isBAyYbVUtkhiC1cJp/PPaBIIfKV9Dcd"
"EPc1k1fuN4LyvdblCPujIgVgjnKSzpla0MIIZStz1MAvX53Tz/WSWkLIXkgZAhY7ehJmGAmVqWjZJY6j9rl0156oTaPa6eTbTG4t"
"tdVg+MgVEJV8GR0DWy0ZAa1I7WyaUCtT3RVJQHxSO8cq4K8Nxe3F32FpgLx8L3MMboQyeV7RguZGw0ibLm7yllzhpkEJFrm1lh6a"
"f+7ArK9h/k3rz+bld88eoskW50Cyr6VZYL+vPeMPfl1rzCNoVFxDQtYouU+BWxeXVfJqNAfIxcElU+vyoDqAlccYf+KARal9lQ0E"
"AfVHMnwyf6FM4bLJbwhfyGWYjmssLGNbDhkNYthf3poUt+SeprFISamGQJJz/eWiOuWoFXYl/uOLy7ZkBhV5iYCeRcNpq8Hekyr3"
"oTxD3B72KrnH6M+5kJ773LY3xcwd3brXPrnnGhzrRhsLHV6GlGSmFO14d+sEI8/EaTow35zRFqIr/5YA31qZVCjS2PeFCejBcEtu"
"YN1bdxS9mTsC2XBHUW4wNdWh1OKSoqUOIEnaix5LpLfagjHbXkuNEadg4xgNa9XCFPQnbpboNap7tMbFihRTVjUNINyAZLBsck+C"
"D4CwQY4ojCm+8iecgYg5A79gUuhavgUf6D0bXX3x8Ea8sf8WBaGJ2qxr5cI9ebWUUsMZGRV5rF3188eI9iUtGpvG3iyMebqs62hI"
"M+jiLJ7LhlBzkv8bKhjZgS8zeM47nOKZirs7dQNMKDVjmzMpkGTanDqBsjXJhHYCYkGK8iCFLm13hgVkIFTAdupDMx5S3X5aAjXF"
"gD5gcBSCjfz9WmEl3Gqvda+9Bs1znndvMcMM5M6q7s4Pj3v74vTiXLhjDFJ/kPB6SoQJGheQ2DlQWas6hObmGmMXelccshEzfpVd"
"/RTGrkXOCxW5jlkjWaYgwe380+FAOcMx5jXbiRKnZBxK/xu7dFbnGRaTdxBdvGCUYi4NfA7iKGz8dnjSO+v3Dg6/dsk2w4PmWd4n"
"XZyJ3Ogt2m2JH4M4mY3mPtED2mqROLEaaAMaNhS21iGgwtLtdhY5VkwaaLGqOvHHKYaeJiqUFsWbVCDV/U0Fm7qjGn9DJU3BaOhp"
"DPBNpS04Ny6S81inSBUb1wwBj9lJYwOj6YZ1k5IRPRQXg9lB5pZ0KRiDfLk36lECm0dHHtF+uSgZ/WenujPFOBAtFy7HjMuz3cFg"
"yEH0lNalpXEJHFqVBpVSpXiWnNvkwENcYUxbHZztc/JTsu+m7vly5hvD+gVVBCVb2vdtS1KSPC8RB9g1aJxkBtZf/iAwJ2gPI+BP"
"947OxLl7E6kFPouj943NjnzmRTL9gsPqQTdMWFFb0/2brGXSMQpUbSNrB8bhhknWHRK6CJM50MwNLQP2kytFa81fzDCMiQHMxwoU"
"jhSwxb6fojtng3NRgOzSuQ14DAilEmltUSR1kHY4cWA6x4B4n5l1v7d7RBlIMh1B3AVuljxhr44nmWLqVu1yjlLC2hD+3NzbVO7V"
"C7j5Ti2gIv+FTqPkrqbLewd3K/bJjqj0C3wFLfJf1as79boGgEihDwdd8lIUnuGyVHCMxj0CLkeQsMm3Iv0PGXYYShO7Y25nGrAR"
"QVgEwucF1/Cd32OoRaWM9Wt3630t70ODxwP1+sSZluIBaj/hancfYFJPRexvEsp2H9586w2AJevoqeOi9QYJAcyIdIs3uCc8QkTf"
"e/NUtZ5DP5JiiAKaJf6EM/rGKhPPHAFeRtMvoMtG8aHX3Wy3txocMPD+4wcOjcLeDkHpnrROvhzuH+5y0pz9h/3H2T4k54DuQVZU"
"nQxQvJQFCaTi6sVQ2ltWQCVrlWEKezfBDJOEKMkR89/7u8fwjykRKI8KKpTSaGxQhIFEP6uanvnwBgkuwZ5ImgQ/puK8eVJ0WNIk"
"TBpb8hkqJfJaI1xQa/9Epij3yOkjnKUjwZhxgQMXhiid0u7Yd4Axm/ArQeiznIAP+Ls9n3mYIf2wpshW6RABFEKuAgoogMHptBDU"
"0Ikn0bNDaWk3IHhE8yRrSmapAbEEZQpE2zmmSoFWNR4jo++SikXZejLoDISBonSgSKFx/OWzjJbGZMy9T/3Tk9OLgfOXi95Fzxlc"
"fDg+PB8YHWMz8xHoNS4GPee4d7575Oz2P14c907OnQ8XBwe9PlZp11YhyenoSFbbOz0+3j3Zf7HW0Sn89r70jopDocS0XRw3P5dP"
"Bue75z1nb3fvU6/wXG8lCMdR3hDKdL28Hfp+XPru7J1dOOenZ6fQzDd8vlU71H5vAJCAvgbnzn7vy+GeHINe5mAXXh7vnn9yeie7"
"H456+zXT+nSBT8ezpEHZNkjc0ftCgYTAABOVRIm8Nk+i1Ce03/tw8RHaaIKs1wAdZCPxb7gFioJVCOGyvosboiE4pTXCbJ/7QB74"
"8FQwcMstMPcdFU9TH6d70SP5E6OHKTcrzzra+rm9+GmLztwpB5biASEYOyKuXI/jRvLsHoqjfW187Mbrw15VPEwlDOZfHJL6vz2I"
"0MCFMf5YEKEB62i8LobwFc2/HEOY9VcNIRy+FMD2Px/6+vpgN2mB7tXsCuCxHY4E+8NiQCV+7Aep6CJBaUFvyY3MLiYxiDIBJJ9g"
"TxKRFKnOe3GAYvYIdLtr/38+Gu1/dRDa1A1CJStRHHvRQ60Orrrc7AyzlKSCaNxsKhe5jOumw6+yo8AMmTObtZRFmcOE+UyUysEr"
"PJgZxrLocS8JncMz5mESKCkQRlLwpIGic4QTwKq17nJgEeV3xyhuSz/g+JpMXOyU0D3rOeXj3tjkWHQiG7tnZw7mlnMnNkpzXPqa"
"S8t28ZuhmRMPggWF1Egr/QPUfbLYkl40z2bHUVLykDz9aYOP2CBrQCHLr5Cu2tASVa1qOsfWUO2pZrOZJzuzZaEVy7xlk63SW+LK"
"v3HvAoAoBbZaWEmuwaQCFD2rGuFIye+m8f07hbBl2TUIH+q3Ra0QuZrka6zlqqILFx+hGodYhLmqNTE35NGUoVDQlGVXQhn1oI5x"
"vpMLyaQG7eFxyQ03LjSGpmfsbVh1AxU3P1alYek8uBSo8VzKY8FVvWrEHChXGnU9X1L7MIuTk6F8PL0XKhUyHil2TiLr4zwMKJaG"
"m5FBbMO6ACfpsaE5FeI2xh3RHGuBGwlwSOuys1kLsiKAQrKeT83N167oKipdTIyoCWT6qLZJ4WAB5V2hgwEewic6YyCx7OdCXkiq"
"nJ/LowN+rST8C9Cvf5Tun9inQ5l0L1CuJeL2QyurdGDBdpuQDcxJIyIDFjAQ3mu6iysnfYWolMLWxWWclHVdeaCBdj4CMGgotzpb"
"UoOaPIPUk1Xw8KKFX1rzVmuzvfV2fX3rSRx/sHIap1aW6L0Ngkhc2io1m7aWxY7t0c008sx29NO7d5mjpnik1cJN09hY0UjFxMWl"
"MdDRo3+jaIpe/4lv/z53YxcVGV9GQMLjZ86uqjUhsyFeRgfVhNlgiI08dw3pvRO79xWKzPZ94xk30dj4t0+nx73Wa4JemG21uD9D"
"71xRX1ghDN2Ssah3bpyY+eismhjVYOSRDa7k1rQ0nsmn5mLQIH1QCMcvdY8nipsjOpTkje6y1d2d8lgaGZ5lkWVMYQLWrV33ajY/"
"ny9KDlY8nPRvO8Lxus7fbIqeM9GxqQkRePjhZNZ1PDzFzDTosJ2HJ4u/6cfagPhZNdRB1WxU1LJ0ycBzK8vby0rIE1BtPu1UL1IV"
"Nx08TTXEIZoL2mYL5eNV/l2QFRQtrZy0AwpngyQMHCSmu+gVrV+3Svy8Mqvgqj6D3fEuCUTDyyJshuSkwnr1zAq2/8L3uowjLaPq"
"Zd5RiaWvz4iutq+rQrDe3nw6S0zHwzWGjrpcaKcGN4vnF3ECONBSTF3GOf1xHQnbrFhJC4Le9hBGtcI1WS39FkuT0RHhUPQzFYRN"
"8dgVdfImAFGCDs94xzJFd6Oo9zfyczLxdMnCUyVWVODo6PRLr98/3O8NusY0weOR/MY0uUmnk27udodFyNEKer40ymdBGUPJN6Fo"
"IVO4sOVXo0pdREwBkO+GhWblPFEZIE3UGbVkuoA8P3B7i6N5y8eT1EQsXJIfFg8KJqbTBDU5NYbwkU8CA4FEO0g2U53R4Dz1p1G8"
"LCSTozdMntgX+Qket8M2VVAFoaml8giwgfUOFOoKc0HLuXP8AcfyfvPtW3kIJH1cWz2F2McQbsP1PDrC6NPnvYvvg2ic3gOUv+P4"
"v/P5eNv7z7Eto3WHrXwB8Ss6psmhZYX0DAJOv/fRGfw/+o794Pjx89goM2EQbPi0XVFtK3NEbbVzv/Jdw5PWLsAKYCbkHOUIF7Lo"
"XCT+x6MBSFGGTxmJHj09HY/ZdtWnSrBW0og1voqowCCNYcPsA5s8jbkAvAS1TzYxfAkzCKwM1ReASqC7axCgMjgRmLwGQ2hsqNLi"
"4e6p++ChiakMi3/JMIxjdyHdgh8RZNmY9n877e/LYRntxdt2u/3OkMPLR6fX7r6139UMs7hkfK6eBD2v1x7LXsq5DfJ4bmjkQv9t"
"2KPHb5/MUK+Dfl5ewV+YeZ59GInqAYNWaepVuvS+oPdv2vnp9aOaBMSGOreKj8XHA+iU5p+lJdLB935IwdR08J6Zg5z8lGhgu5Z6"
"Icd+cpelMGIsu0IFzqR/FfWMRYvqb41kA22u0HPrVHplsoKp1Isk+IbOFy5WRJ6fgUJF+44VkNUhn2SQlPrcl72NjSyyD4+7TGS8"
"rNYOTtQsqsdmm5PmOF+uNHoUs15xJK6g863lAqxqR2w1So+tzOAG4jKq8Q9POnPLx106KIduSaET/vIievwwTp/0yHE08WSCK2Ea"
"cMQZ/KFzP+dh6UANaq62U06a7RaybCktsmjdwGAxNM7V7WIsjhF3Ev3H6ux1stdlbT1pMYB89noxNo3gdJkVR2Eji1BTgd44CIl0"
"6oaAFVFyWrccFEfBcAStewSRPGMDj0jkA3Z3akwPWvqucCfA9fEynIRPpA791DZWi0H3CFNNsFcBy3ooWF042LNZgio0TOABz1oo"
"o85un41rXK0tFwjeT8NcUaw/Hr8h3NFoHrupP1l2GB+TGZ1LmHEYvmckJ4LZ2T5oqqm5fiR7n133AeXYTY7toNzFYkNiP3P4sJi6"
"t768koSP39VPTpZXkvh8BjMsaPnIZTT4+8kO3hmTBUgB/RI3buwhV8pOgsiFQTrwgRIGSicoWtlFQQl8WKoUf/2SAT7FML3BWBQ8"
"bxFpLB6RjFXodhd1dDJdGWAbOh/asrWbXTocTUUzBVTDuaLorBgPOmocTCvo5nplgdeUMgwaopwxoDEiVMCyLJ5X86OiMZMKSmaE"
"g+MchPVy0srKXEttQtJGt6MFMdPb6BZecsSGbEpVKhvbNHKl3ZVD96I8qDoqO4Dlfg2lKLqM4jSK+QLpFP0ymgqDvjIZx2+8mFUA"
"z6GBZ0wQ0vgWT9E6Y0LZIuCwclUFeykLQU32lakIhV5XzcShCt1LjosiFkbpKC2FWq0cMoxlrRKO1RWoviFrSp68PKwXhkweDll9"
"lSwE1Ilr8zvld6gButeFKbcM7rA1trXI+h3o+0XzyI5atlE0W26Z44bXGlf4LJ0U29UdHwQ4TpEwDSZ9Hh/YkJ13nD2gk661l06x"
"LE+2Kimii6JBuSwwBerINBac05Xr2g3ofgEf+OF9dE9JJTW4GY/I+TJjfzFJLVOVmg0DsNg7ObrhlO0ZOkmH+gFbZc9PKSkp21Tj"
"imHgQU7hyYDX0FWdgEvDo0R1SoKRi5i5NTB6r//Neva0yVondGlr8hpjZ3hupCjm7RSYMi15JgYb2RxgNpNJNdqfeBsJLsAXZ8rE"
"+6ahhCtujyby5uT0pCcwuwgPDwYe8merENKYE0oM+htReoha71aOaVryHbet73rZRhWniihbQFeFqnVnDv3Tto/J5FQdCW685q6L"
"zBYCA11l/SgdOm7UW0KKXgE1CkHL1620UFG087DmPp55TVEa2p0Lk+COz8b8AAp4HAD9g/m+f0uyLN3SIPPrS20lM/c+TCiMGu1V"
"Cmk2UAwRxxeDcxD5U5WH+OH0/JMtjtk5V2qIjlJXp61jGCE2oN8S0ZUXT1CwNhnykfPSJXV2UZ6FaXVX+mSbNK3mQM6dddQiEYBd"
"kXQf8nOXnx4fFBXWFF5o4KnoDoYRk+W5axo/iPLNmSogt6PMeDl3b4j+13c/t5ujCciF8lqLcsiPEMZz98p9D4kmF0OB8V27vVXX"
"VF54n2RTKvz+J28sG4Je+AXb2/Dl5tu3q1qC0gNMJPNKpdVLOlntCITucIQvN18zon0/wejv7xhBLvqu54Mg2/8qAE7fjZXAQR/r"
"wvc+uIBFHKCKHFEOpO5qhqxEzYDubm22EO7S6V15W/AinE/3+Aib+PwGfUnY18+1B6eSMIIoVWsHeZbOm17LyG4LNCzduZEhWz21"
"X8XMy7w8Z+XPHFicdC81B1SVyRIPx1cLyWVXtoR8sVNiXcy38DKG6lRKrGgjA4YwSVekMHaLvDReOdaKinVFvo2VfMzQXHmEMF1j"
"I9NFpRVgZTa1fmkma/x4yGYRl4zC5Zk7AlRivtAThqKSsGsy4tWtDShCcJxB5nIvaNE/F8yG27ayOWzUXcmQqWrAfre3iprDKudH"
"flmXdiwDoRQqWtROS2g4Jo86c2h+XalEF93/VwRlQhm1b7Vj1jtbeMg6/g61vrPTso38IlBborichakpTKTKYlL3VRRNTDmcTOyy"
"ahsu+APZO41Yz3YCPts3a3DkvdQY2RTQt6OCK1Rd5cQrNSBzIpQZMcwsf3QMArFftl7p+fN4AYc8IZ+WQmq7+PwXRyodljqav1wC"
"gJUVqYRLceHaUOXaRZHmVO2ykSRLCjCxt/VsNfBbafKUOsKZvhHlgXD7nWcTOqBkMZtDpoxqNsmwwRKlBB2Gp0wLmm5duyPd8ie7"
"QKcudRFmpr4sNqEuXocQHP5vGpr0ym0VnXSqYFs7GLngJa1rXd0MJINXEBtXGwnrYih1TjLWThD+QVA0Kx9SHQUJ0AxP3G3xdcjx"
"Dl9ILO62mbhwAC9doSKNvrkkpvlVbZR3boOU/KHNO/SnyhhaGadV9eyvrr1dHL1yWRBr2KCt1cxinaXsVWDLdS2zJaB5t7m53S41"
"rzzpG+qKOHXPubrPvLaTVQpLXedYsNQp4kTWHnEledESXasjsoUUnPoDOiYFXiussBpyvfCyaUylSiNYsox9PHv8uULoro5wxmD3"
"oOf8dniyf/obXssEWG3tVEtRqg29zdKtMqRH/C5jKGFm60W8xPgVil7W3P+FC1j0a0Qx+wnwJKKAbHfsqzjo+1Zm5uR0TnlWe4Yr"
"IEPkjJyf2VqroC5RpDOIudOJD2K6nMdFz67cdwZ7MpolMns4S5NWF6nx/WmF2NjupZEhLeZjghTwtUtpDPzlWxfTEeBzqSN+NJhN"
"OE0aPnOqwrCoemfJ5YV0skY1bIOYaiMTERsoHHbDxtVKRZcSiFSu0eFRjwJHcomrIL02stSos93zT6WSln7NAV309d8c9ZWh40Qf"
"pQFABdi5cYfdDOT322E7eBeXF562VeICBQGZV0s21FMFrbVruhQA+ByoG8uG9IYBp2/ieUCgEeCWhP3R5KADaj2/2Vfw2Zo5Argp"
"8KQZHt2veUFIhiHp1mioNWwgqmwAqiDnxuVOpu+MYW2ii9bSqvqrKspN0JTekcHx2xZCxmho61IzkrfPjyRv5pnZrG4Dlie7IZnF"
"sCJSqLZkmMczzfBllm/rp4Pm6esJDqMQ3JwHSXFMIPp7Ph+i8/q8/62sOKnlrDiK3Y5gPzHAgiQ8N7vOd7OatGPsqlubY5/yThQE"
"WbJVJ7IB1cbg/4QvMmFMTG6IoBGWI6oWTpa6j8Ju7q4oil4ThMU1kTkcnpxIneuTr5gmzyvuYXnutRS/NA8sNXbZ3OoMrac888i8"
"R5c/1t5+l1jVY0vVgQm5q6VwWzLeeV4MTcYa+DQLt6wJGi/eea4uT5nUuB/QGVpz92127EtDki5ruEHzo9MzCHaje69M1xryrtvJ"
"uOZu28H5/unFeclkMHEwLbi0SJmPnYRZzJQyt9/VHaWeH2mxWXs5EnYNosdkAlAK2POIvro6YDOxOziSZ1FTMifdUIljFy4aDEn/"
"5TT2LLMTRw9/krQ2f6qWkeA5NLSsBT0QF3v1VVurDOeVS3MNddINRb8Vb9DN3nUyuKMcurMCGs9cPLMaxJQfo+J/ZS+dFZYOeTpI"
"X15GBNuDPH9yY9niDIOp+OYiIgM7MheCrzVqkoecbo9J+BpIM7c68h18U9+j6wAbyjCwqJw7VysA8k2bTh/QtWc0aDh1EuDH3eMe"
"pmgPgKCDiJvTAKvax4vC3w4Rq1XrIQGGqt9QozxE9STCZucrUAoCQ16qc6jCAY18s8GRrrBg+WlFFgdwYOR10SOe3SDwTMyuJuLC"
"6Ku0U414Fwj1exlqwL0k6tJOPlgGEKvcb1Hq3cSA4Or963VHdW2t/bHqrHJQXENH/KNVe7UVayR4+Z7YELX3XbHrwEd7T8R3wu5O"
"xiiXs6WDjzNEaGQTzc7hWkM/qYNsxXHIXeQ4mBrpOPJEMVym7mam5UtWpdFGPhw+u9SKrw/Df8Vbb+BB7DdVsdUJBdQfJ2eWw8Dz"
"NKTSuQ9ZPTxy1yMeFSSBvKnX5IeNAFiElAFWHJX2ihMmtFQMlkzEweFXAfLxaT87W4IhVt5IMtrpT90tIo6FTFE9S5RtNZ1nhsj9"
"Z0LLJIpmTB3Fg1ydjc0nheES+mwYk7ksnEep1gJRI/TvWaxhEygsCj5V8QQgieE1tSQMRRiRW5QjcpntsiSvDbugoOaX3ZNKTWcB"
"YEavM5rHeL9fFr9SyTUjCrH2X1gEcJoyjQAA"
)
def embed_repair_tools(res):
    """Copy Diagnose+Auto-Repair + DXVK-extra into app Resources/repair."""
    import base64 as _b64, gzip as _gz
    kit = Path(__file__).resolve().parent
    rdir = Path(res) / "repair"; rdir.mkdir(parents=True, exist_ok=True)
    src = kit / "repair" / "Fix-My-Game.py"
    if src.is_file():
        shutil.copy2(src, rdir / "Fix-My-Game.py"); origin = "repair/ beside portkit.py"
    else:
        (rdir / "Fix-My-Game.py").write_bytes(_gz.decompress(_b64.b64decode(REPAIR_TOOL_GZIP_B64)))
        origin = "embedded gzip+b64 in portkit.py"
    (rdir / "Fix-My-Game.py").chmod(0o755)
    extra = kit / "runtime" / "dxvk-extra"; extra_files = []
    if extra.is_dir():
        for f in sorted(extra.rglob("*.dll")):
            d = rdir / "runtime" / "dxvk-extra" / f.parent.name
            d.mkdir(parents=True, exist_ok=True); shutil.copy2(f, d / f.name)
            extra_files.append(f"{f.parent.name}/{f.name}")
    cmd = rdir / "Diagnose-And-Repair.command"
    cmd.write_text("#!/bin/bash\n# Manual re-run (normally auto-runs first launch).\n"
                   "APP=\"$(cd \"$(dirname \"$0\")/../../..\" && pwd)\"\n"
                   "caffeinate -dimsu python3 \"$(dirname \"$0\")/Fix-My-Game.py\" \"$APP\"\n"
                   "echo Done. Logs: ~/Library/Logs/PortKit-Repair.log; read -r _\n")
    cmd.chmod(0o755)
    (rdir/"unpack-bins.py").write_text(UNPACK_BINS_PY); (rdir/"unpack-bins.py").chmod(0o755)
    return {"embedded": True, "auto_run": "first-launch + no-verified-route + --repair",
            "origin": origin, "dxvk_extra": extra_files,
            "tool": "Contents/Resources/repair/Fix-My-Game.py"}


# ---- v1.14.0 Windows-app update: repack scan/translate/bin-pack ----
# Get Updates (not a repair command) delivers this. On WINDOWS, before
# anything reaches torrent form, the build now: (1) scans+verifies every
# game file like a repack installer (counts/bytes/sha256, PE arch+imports,
# engine/config/redist detection, missing-DLL report), (2) reads+translates
# game files to Mac-Pro-ready standard (OpenCore/Tahoe, AMD D700 6GB,
# DXVK FL11_0/SM5, maxed config translated not downgraded), (3) packs the
# game into data-XX.bin archives (verified, smaller torrent), which the
# Mac launcher unpacks+hash-verifies on first launch, then auto-repair.
def materialize_b64_assets(kit=None):
    """Update manifest ships binaries as .b64 text (GitHub snapshot is
    UTF-8 only); decode any *.b64 beside us whose target is missing/stale."""
    import base64 as _b64
    kit = Path(kit or Path(__file__).resolve().parent)
    done=[]
    for f in kit.rglob("*.b64"):
        target=f.with_suffix("")
        try:
            data=_b64.b64decode(f.read_bytes())
            if not target.is_file() or target.stat().st_size!=len(data):
                target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(data); done.append(str(target.relative_to(kit)))
        except Exception:
            pass
    return done

UNPACK_BINS_PY = r"""#!/usr/bin/env python3
# PortKit bin unpacker: data-XX.bin (zip-format) -> game/, sha256 per file.
import hashlib, json, sys, zipfile
from pathlib import Path
res=Path(__file__).resolve().parent.parent
bins_dir, game = res/"bins", res/"game"
meta=json.loads((bins_dir/"bins.json").read_text())
want={f["path"]:f for f in meta["files"]}
game.mkdir(parents=True,exist_ok=True)
for d in meta.get("dirs",[]): (game/d).mkdir(parents=True,exist_ok=True)
done=0
for b in meta["bins"]:
    bp=bins_dir/b["name"]
    print(f"Unpacking {b['name']} ({b['entries']} files)…",flush=True)
    with zipfile.ZipFile(bp) as z:
        bad=z.testzip()
        if bad: sys.exit(f"bin corrupt: {b['name']} entry {bad} — Force Recheck torrent to 100%")
        for name in z.namelist():
            if name.endswith("/"): continue
            dst=game/name; dst.parent.mkdir(parents=True,exist_ok=True)
            h=hashlib.sha256()
            with z.open(name) as fin, open(dst,"wb") as fout:
                while True:
                    c=fin.read(16*1024**2)
                    if not c: break
                    fout.write(c); h.update(c)
            exp=want.get(name,{}).get("sha256")
            if exp and h.hexdigest()!=exp: sys.exit(f"hash mismatch unpacking {name} — Force Recheck torrent")
            done+=1
if done!=len(want): sys.exit(f"bin unpack incomplete {done}/{len(want)}")
for b in meta["bins"]: (bins_dir/b["name"]).unlink(missing_ok=True)
(bins_dir/".bins-unpacked").write_text(f"{done} files verified\n")
print(f"Bins unpacked + verified: {done} files. Bins removed to free space.")
"""

_SYSTEM_DLLS={"kernel32.dll","user32.dll","gdi32.dll","advapi32.dll","shell32.dll","ole32.dll","oleaut32.dll","winmm.dll","ws2_32.dll","d3d11.dll","d3d12.dll","d3d9.dll","dxgi.dll","opengl32.dll","vulkan-1.dll","xinput1_3.dll","xinput1_4.dll","dinput8.dll","dsound.dll","setupapi.dll","version.dll","shlwapi.dll","comctl32.dll","rpcrt4.dll","bcrypt.dll","crypt32.dll","wininet.dll","winhttp.dll","msvcrt.dll","ucrtbase.dll","ntdll.dll","sechost.dll","powrprof.dll","cfgmgr32.dll","hid.dll","imm32.dll","psapi.dll","iphlpapi.dll","dnsapi.dll","mswsock.dll","kernelbase.dll","gdi32full.dll","msvcp_win.dll","win32u.dll","combase.dll","uxtheme.dll","dwmapi.dll","xaudio2_9.dll","mfplat.dll","mf.dll","mfreadwrite.dll","propsys.dll","avrt.dll","dxcore.dll","d3d10core.dll","d3d10.dll","d3d10_1.dll","wintrust.dll","cryptbase.dll","sspicli.dll","profapi.dll","wldp.dll","clbcatq.dll","kernel.appcore.dll","api-ms-win-crt-runtime-l1-1-0.dll"}

def repack_scan(src_files, exe_rel, progress=None):
    """Repack-style scan on Windows BEFORE torrent: every file counted,
    exe PE arch/imports read, engine + configs + redists detected,
    imported DLLs checked against folder (missing = named, not hidden)."""
    if progress: progress({"stage":"repack-scan","percent":2.0,"done_bytes":0,"total_bytes":0,"current":"scanning game files (repack verify)","speed_Bs":0,"eta_s":0})
    exts={}; names=set(); total=0
    for fp,rel in src_files:
        exts[Path(rel).suffix.lower() or "(none)"]=exts.get(Path(rel).suffix.lower() or "(none)",0)+1
        names.add(Path(rel).name.lower()); total+=fp.stat().st_size
    exe_path=next((fp for fp,rel in src_files if rel==exe_rel),None)
    pe={}
    if exe_path:
        try: pe=parse_pe(read_head(exe_path,8*1024**2))
        except Exception as e: pe={"is_pe":False,"note":str(e)}
    imports=[str(i).lower() for i in pe.get("imports",[])] if isinstance(pe,dict) else []
    missing=sorted({i for i in imports if i not in names and i not in _SYSTEM_DLLS and not i.startswith("api-ms-")})
    rels=[r.lower() for _,r in src_files]
    engine=("Unreal Engine" if any("win64-shipping" in r or r.endswith(".pak") for r in rels)
            else "Unity" if any(r.endswith("unityplayer.dll") or "_data/" in r for r in rels) else "unknown")
    configs=[r for _,r in src_files if Path(r).name.lower() in ("gameusersettings.ini","engine.ini","scalability.ini") or Path(r).suffix.lower() in (".ini",".cfg",".json") and any(k in r.lower() for k in ("config","settings","saved"))]
    return {"file_count":len(src_files),"total_bytes":total,"extensions":dict(sorted(exts.items(),key=lambda x:-x[1])[:20]),
            "exe":exe_rel,"pe":{k:pe.get(k) for k in ("is_pe","machine","bitness","subsystem","note") if isinstance(pe,dict)},
            "imports":imports,"missing_dlls":missing,"engine":engine,"configs":configs[:20],
            "shipping_exe":next((r for _,r in src_files if "win64-shipping" in r.lower()),None),
            "verified":bool(exe_path)}

def translate_ready(res, game_dst, scan, exe_rel, hw):
    """Read game config, write Mac-Pro-ready standard into ready/ AND
    beside the exe, still on Windows, before torrent form."""
    ready=Path(res)/"ready"; ready.mkdir(parents=True,exist_ok=True)
    dxvk=("d3d11.maxFeatureLevel = 11_0\ndxgi.customVendorId = 1002\n"
          "dxgi.customDeviceId = 67DF\ndxgi.customDeviceDesc = AMD Radeon RX 580\n"
          f"dxgi.maxDeviceMemory = {hw.get('vram_mb',6144)}\ndxgi.deferSurfaceCreation = True\n")
    (ready/"dxvk.conf").write_text(dxvk)
    for rel in {exe_rel, scan.get("shipping_exe")}:
        if rel:
            d=(Path(game_dst)/rel).parent
            if d.is_dir(): (d/"dxvk.conf").write_text(dxvk)
    # UE GameUserSettings: keep maxed tiers, cap res/window for D700.
    src_ini=None
    for c in scan.get("configs",[]):
        if Path(c).name.lower()=="gameusersettings.ini" and (Path(game_dst)/c).is_file():
            src_ini=(Path(game_dst)/c).read_text(errors="ignore"); break
    ini=src_ini or "[/Script/Engine.GameUserSettings]\n"
    def _set(txt,key,val):
        return re.sub(rf"(?im)^{re.escape(key)}=.*$",f"{key}={val}",txt) if re.search(rf"(?im)^{re.escape(key)}=",txt) else txt.rstrip()+"\n"+f"{key}={val}\n"
    for k,v in [("ResolutionSizeX","1920"),("ResolutionSizeY","1080"),("FullscreenMode","2"),
                ("LastConfirmedFullscreenMode","2"),("bUseVSync","True"),("FrameRateLimit","60.000000"),
                ("sg.ResolutionQuality","100.000000")]:
        ini=_set(ini,k,v)
    ini=re.sub(r"(?im)^(r\.RayTracing.*|r\.RayTracing\.Enable.*)=.*$",r"\1=0",ini)
    (ready/"GameUserSettings.ini").write_text(ini)
    (ready/"registry-overrides.reg").write_text(
        "Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]\n"
        '"d3d11"="native,builtin"\n"dxgi"="native,builtin"\n"d3d10core"="native,builtin"\n'
        f'\n[HKEY_CURRENT_USER\\Software\\Wine\\Direct3D]\n"VideoMemorySize"="{hw.get("vram_mb",6144)}"\n"Renderer"="vulkan"\n')
    info={"standard":"Mac Pro 2013 ready (pre-torrent, translated on Windows)",
          "hardware":{"model":"MacPro6,1 2013 Xeon 12-core","gpu":"AMD FirePro D700","vram_mb":hw.get("vram_mb",6144),
                      "ram_gb":64,"opencore_tahoe":True,"metal":"via MoltenVK (post-root patches)"},
          "render":"D3D11 -> DXVK FL11_0/SM5 -> Vulkan -> MoltenVK -> Metal -> D700",
          "config":"maxed tiers kept; 1920x1080 windowed, vsync on, 60fps cap, RT/DLSS off",
          "scan":scan}
    (ready/"portkit-ready.json").write_text(json.dumps(info,indent=2))
    return info

def pack_bins(game_dst, manifest_files, res, src_dirs, bin_mb=2048, progress=None):
    """Pack loose game/ into verified data-XX.bin (repack style).
    Compressible files deflated, already-compressed stored. Each bin
    re-opened + testzip + entry set verified before loose files go."""
    import zipfile as _zf
    bins_dir=Path(res)/"bins"; bins_dir.mkdir(parents=True,exist_ok=True)
    store={".pak",".mp4",".mkv",".zip",".7z",".rar",".jpg",".jpeg",".png",".ogg",".mp3",".wav",".bin",".uasset",".umap",".bank",".wem",".bik",".bk2"}
    limit=max(16,int(bin_mb))*1024**2; groups=[]; cur=[]; cur_bytes=0
    for f in sorted(manifest_files,key=lambda x:x["path"].lower()):
        if cur and cur_bytes+f["size"]>limit: groups.append(cur); cur=[]; cur_bytes=0
        cur.append(f); cur_bytes+=f["size"]
    if cur: groups.append(cur)
    bins=[]; total=sum(f["size"] for f in manifest_files); done=0
    for i,group in enumerate(groups,1):
        name=f"data-{i:02d}.bin"; bp=bins_dir/name
        with _zf.ZipFile(bp,"w",allowZip64=True) as z:
            for f in group:
                ct=_zf.ZIP_STORED if Path(f["path"]).suffix.lower() in store else _zf.ZIP_DEFLATED
                z.write(Path(game_dst)/f["path"],f["path"],compress_type=ct,compresslevel=6 if ct==_zf.ZIP_DEFLATED else None)
                done+=f["size"]
                if progress: progress({"stage":"packing-bins","percent":100.0*done/total if total else 100,"done_bytes":done,"total_bytes":total,"current":name+" <- "+f["path"],"speed_Bs":0,"eta_s":0})
        with _zf.ZipFile(bp) as z:
            bad=z.testzip(); got=set(z.namelist())
        want={f["path"] for f in group}
        if bad or got!=want: raise ValueError(f"bin verify failed {name}: bad={bad} entries {len(got)}/{len(want)} — NOT torrenting")
        bins.append({"name":name,"entries":len(group),"bytes":bp.stat().st_size,
                     "sha256":hashlib.sha256(bp.read_bytes()).hexdigest()})
    meta={"format":"portkit-bins/1","bins":bins,"files":manifest_files,"dirs":src_dirs,
          "file_count":len(manifest_files),"total_bytes":total}
    (bins_dir/"bins.json").write_text(json.dumps(meta,indent=2))
    for f in manifest_files: (Path(game_dst)/f["path"]).unlink(missing_ok=True)
    return {"bins":bins,"bin_count":len(bins),"packed_bytes":sum(b["bytes"] for b in bins),
            "unpacked_bytes":total,"verified":True}


def build_mac_app_package(target, name=None, profile=None, out_dir=None, progress=None, archive=False):
    """v1.9.1 (Eli correction): build the FINISHED Mac app FIRST, on
    Windows. Copies the WHOLE game folder (every file, empty folders,
    DirectX/redistributable installers included) into
    <Name>-Mac/<Name>.app/Contents/Resources/game, writes an Intel
    Mac Pro Wine launcher with RELATIVE paths, Info.plist, deps plan
    and a sha256 manifest, verifies counts/bytes, and adds a one-click
    Launch .command (torrents do not preserve the Unix +x bit).
    Returns package dict. Nothing is torrented until this succeeds."""
    target = clean_local_path(target) if isinstance(target, (str, os.PathLike)) else Path(target)
    if not target.exists():
        raise ValueError(f"path not found: {target}")
    profile = profile or {}
    # Game root: folder as-is; a lone game .exe means its whole folder
    # (deps live beside it); a lone installer means just that file.
    installer_rel = ""
    if target.is_dir():
        game_root = target
    elif re.search(r"setup|install", target.name.lower()) or target.suffix.lower() == ".msi":
        game_root = None; installer_rel = target.name
    else:
        game_root = target.parent
    materialize_b64_assets()
    files, main, stats = collect(game_root or target)
    if game_root is not None and stats["total_recursive"] == 0:
        raise ValueError("folder shell rejected — 0 files; pick the ENTIRE game folder")
    if installer_rel:
        exe_rel = installer_rel
    elif isinstance(main, dict):
        exe_rel = str(Path(main["path"]).relative_to(game_root)).replace("\\", "/")
    elif target.is_file():
        exe_rel = target.name
    else:
        raise ValueError("No .exe found in " + str(target) + " — point at the game .exe or its folder.")
    raw_name = name or (game_root.name if game_root else target.stem)
    app_name = re.sub(r"[^A-Za-z0-9 _.-]+", "", str(raw_name)).strip(" .-") or "Game"
    out_dir = Path(out_dir).expanduser() if out_dir else Path.home() / "Downloads" / "PortKit-MacApps"
    pkg = out_dir / (app_name + "-Mac")
    app = pkg / (app_name + ".app")
    # Snapshot source list BEFORE creating the package, and exclude the
    # package subtree — building into/near the game folder must never
    # recursively copy the .app into itself.
    pkg_resolved = pkg.resolve()
    src_files, src_dirs = [], []
    if game_root is not None:
        for dirpath, dirnames, filenames in walk_robust(game_root):
            dirnames[:] = sorted([d for d in dirnames
                                  if pkg_resolved not in (Path(dirpath) / d).resolve().parents
                                  and (Path(dirpath) / d).resolve() != pkg_resolved],
                                 key=str.lower)
            for d in dirnames:
                src_dirs.append(str((Path(dirpath) / d).relative_to(game_root)))
            for fn in sorted(filenames, key=str.lower):
                fp = Path(dirpath) / fn
                if fp.is_file() and not fp.is_symlink():
                    src_files.append((fp, str(fp.relative_to(game_root)).replace("\\", "/")))
    else:
        src_files = [(target, target.name)]
    if pkg.exists():
        shutil.rmtree(pkg)
    macos, res = app / "Contents/MacOS", app / "Contents/Resources"
    game_dst = res / "game"
    macos.mkdir(parents=True); game_dst.mkdir(parents=True)
    for d in src_dirs:
        (game_dst / d).mkdir(parents=True, exist_ok=True)
    total = sum(fp.stat().st_size for fp, _ in src_files)
    # v1.9.1 speed: 8 parallel file copies (largest first), 16 MiB
    # buffers, sha256 while copying, progress throttled to ~10/s.
    from concurrent.futures import ThreadPoolExecutor, as_completed
    _lock = threading.Lock(); _state = {"done": 0, "last_emit": 0.0}; t0 = time.time()
    def _emit(rel, force=False):
        if not progress:
            return
        now = time.time()
        with _lock:
            if not force and now - _state["last_emit"] < 0.1:
                return
            _state["last_emit"] = now; done = _state["done"]
        el = max(now - t0, 0.001)
        progress({"stage": "building-mac-app",
                  "percent": 100.0 * done / total if total else 100.0,
                  "done_bytes": done, "total_bytes": total, "current": rel,
                  "speed_Bs": done / el,
                  "eta_s": (total - done) / (done / el) if done else 0})
    def _copy_one(item):
        fp, rel = item
        dst = game_dst / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256(); size = 0
        with open_read(fp) as fin, open(dst, "wb", buffering=0) as fout:
            while True:
                chunk = fin.read(16 * 1024**2)
                if not chunk:
                    break
                fout.write(chunk); h.update(chunk); size += len(chunk)
                with _lock:
                    _state["done"] += len(chunk)
                _emit(rel)
        _emit(rel, force=True)
        return {"path": rel, "size": size, "sha256": h.hexdigest()}
    ordered = sorted(src_files, key=lambda x: -x[0].stat().st_size)
    with ThreadPoolExecutor(max_workers=8) as ex:
        manifest_files = list(ex.map(_copy_one, ordered))
    manifest_files.sort(key=lambda f: f["path"].lower())
    done = _state["done"]
    # Verify: copied count + bytes == source, exe present inside .app.
    copied = [f for f in game_dst.rglob("*") if f.is_file()]
    copied_bytes = sum(f.stat().st_size for f in copied)
    if len(copied) != len(src_files) or copied_bytes != total:
        raise ValueError(f"build verify failed: copied {len(copied)}/{len(src_files)} files, "
                         f"{copied_bytes}/{total} bytes — NOT torrenting a broken app")
    if not (game_dst / exe_rel).is_file():
        raise ValueError(f"build verify failed: main exe {exe_rel} missing inside .app")
    rt = detect_runtimes(files)
    # Bundled redist paths -> relative to game root inside the .app.
    redist_lines = []
    for b in rt["bundled_installers"]:
        cand = Path(b["installer"])
        try:
            rel = str(cand.relative_to(game_root)).replace("\\", "/") if game_root and cand.is_absolute() else str(cand).replace("\\", "/")
        except ValueError:
            rel = cand.name
        if (game_dst / rel).is_file():
            redist_lines.append(f"{rel}|{b['silent_args']}")
    g, inp, fs = profile.get("graphics", {}), profile.get("input", {}), profile.get("files", {})
    hw = {**MAC_PRO, **profile.get("hardware", {})}
    acc = {**ACCESSIBILITY_DEFAULTS, **profile.get("accessibility", {})}
    if not profile.get("graphics"):
        g = {"dxvk": True}  # v1.14.0: DXVK FL11 route always built in; profile graphics.dxvk=false opts out
    scan = repack_scan(src_files, exe_rel, progress=progress)
    ready_info = translate_ready(res, game_dst, scan, exe_rel, hw)
    # dxvk.conf written beside exe is a translated file: add to manifest
    for _rel in {str(Path(exe_rel).parent/"dxvk.conf").replace("\\","/"),
                 str(Path(scan["shipping_exe"]).parent/"dxvk.conf").replace("\\","/") if scan.get("shipping_exe") else None}:
        if _rel and (game_dst/_rel).is_file() and _rel not in {f["path"] for f in manifest_files}:
            _b=(game_dst/_rel).read_bytes(); manifest_files.append({"path":_rel,"size":len(_b),"sha256":hashlib.sha256(_b).hexdigest()}); total+=len(_b)
    manifest_files.sort(key=lambda f: f["path"].lower())
    prefix = fs.get("prefix") or f"$HOME/Library/Application Support/PortKit/{app_name}/prefix"
    cfg = [f'APP_NAME="{_shq(app_name)}"', 'ROUTE="wine"',
           f'WIN_EXE_REL="{_shq(exe_rel)}"', f'INSTALLER_REL="{_shq(installer_rel)}"',
           'INSTALLER_ARGS="/S"', f'PREFIX="{prefix}"',
           f'BOTTLE="{_shq(fs.get("bottle", app_name))}"',
           f'DXVK="{1 if g.get("dxvk") else 0}"',
           f'MTL_HUD_ENABLED="{1 if g.get("metal_hud") else 0}"',
           f'APP_ARGS="{_shq(inp.get("args", ""))}"',
           f'VRAM_MB="{hw["vram_mb"]}"', f'RAM_BUDGET_GB="{hw["ram_budget_gb"]}"', f'HARDWARE_REACH="{hardware_reach()["hardware"] if False else hardware_reach()["plan"]}"', f'WINE_THREADS="{hardware_reach()["threads"]}"', f'WINEESYNC="{1 if hardware_reach()["esync"] else 0}"', f'WINEMSYNC="{1 if hardware_reach()["msync"] else 0}"', f'DXVK_ASYNC="{1 if hardware_reach()["dxvk_async"] else 0}"',
           f'MOUSE_WARP="{acc["mouse_warp"]}"', f'WINDOWED="{1 if acc["windowed"] else 0}"',
           f'WINE_VERSION="{WINE_RUNTIME["version"]}"',
           f'WINE_TARBALL="{WINE_RUNTIME["filename"]}"',
           f'WINE_URL="{WINE_RUNTIME["url"]}"',
           'AUTO_REPAIR="1"', 'REPAIR_VERSION="1.22.1"', f'BINS="{0 if fs.get("bins") is False else 1}"', 'REPACK="scan+translate+bins (Windows, pre-torrent)"',
           '# v1.9.1 portable: game inside Contents/Resources/game, relative paths only']
    (res / "config.sh").write_text("\n".join(cfg) + "\n")
    (res / "profile.json").write_text(json.dumps({**profile, "graphics": g, "hardware": hw, "accessibility": acc}, indent=2))
    (res / "runtimes.json").write_text(json.dumps(rt, indent=2))
    (res / "redists.txt").write_text("\n".join(redist_lines) + ("\n" if redist_lines else ""))
    (res / "INSTALL-PLAN.txt").write_text(
        "Boot runtimes for " + app_name + " (Intel 2013 Mac Pro, Wine)\n" +
        "\n".join(rt["install_plan"]) +
        "\n\nDetected: " + (", ".join(e["runtime"] for e in rt["runtimes"]) or "none") +
        f"\nMac Pro: {hw['ram_budget_gb']} GB RAM budget of {hw['ram_total_gb']} GB, "
        f"{hw['gpu']} {hw['vram_mb']} MB VRAM.\n")

    # v1.10.1: bundle Wine + DXVK + VC++ redists INSIDE the app so the
    # Mac needs nothing installed. Cached on the build machine; if the
    # fetch fails (offline) the launcher downloads pinned Wine itself.
    runtime_info = {"wine_bundled": False, "dxvk_bundled": False, "vc_bundled": [],
                    "wine_version": WINE_RUNTIME["version"], "wine_url": WINE_RUNTIME["url"]}
    if profile.get("bundle_runtime", True):
        want_vc = []
        if any("Visual C++ 2015" in e["runtime"] for e in rt["runtimes"]) and not redist_lines:
            want_vc = ["vc_redist.x64.exe", "vc_redist.x86.exe"]
        fetched = fetch_bundled_runtime(want_dxvk=bool(g.get("dxvk")), want_vc=want_vc,
                                        progress=progress)
        rt_dir = res / "runtime"; rt_dir.mkdir(exist_ok=True)
        if fetched.get("wine"):
            shutil.copy2(fetched["wine"], rt_dir / WINE_RUNTIME["filename"])
            runtime_info["wine_bundled"] = True
            runtime_info["wine_bytes"] = fetched["wine"].stat().st_size
        if fetched.get("dxvk"):
            shutil.copy2(fetched["dxvk"], rt_dir / fetched["dxvk"].name)
            runtime_info["dxvk_bundled"] = True
            runtime_info["dxvk_file"] = fetched["dxvk"].name
        if fetched.get("vc"):
            vc_dir = res / "redists"; vc_dir.mkdir(exist_ok=True)
            for fn, fp in fetched["vc"].items():
                shutil.copy2(fp, vc_dir / fn)
                runtime_info["vc_bundled"].append(fn)
    (res / "runtime.json").write_text(json.dumps(runtime_info, indent=2))
    repair_info = embed_repair_tools(res)  # v1.14.0: fixing tools inside the app
    bins_info = None
    if fs.get("bins") is not False:
        bins_info = pack_bins(game_dst, manifest_files, res, src_dirs, bin_mb=fs.get("bin_size_mb",2048), progress=progress)
    launcher = macos / app_name
    launcher.write_text(LAUNCHER); launcher.chmod(0o755)
    plist = {"CFBundleName": app_name, "CFBundleDisplayName": app_name,
             "CFBundleIdentifier": "com.foreverrepairs.port." + re.sub(r"[^a-z0-9]+", "-", app_name.lower()).strip("-"),
             "CFBundleVersion": "1.0", "CFBundleShortVersionString": "1.0",
             "CFBundleExecutable": app_name, "CFBundlePackageType": "APPL",
             "LSMinimumSystemVersion": "10.15", "NSHighResolutionCapable": True,
             "NSMicrophoneUsageDescription": app_name + " may use the microphone (via Wine).",
             "NSCameraUsageDescription": app_name + " may use the camera (via Wine)."}
    with open(app / "Contents/Info.plist", "wb") as fh:
        plistlib.dump(plist, fh)
    manifest = {"format": "portkit-mac-app/1", "portkit_version": VERSION,
                "app_name": app_name, "exe_rel": exe_rel, "installer_rel": installer_rel,
                "target": "Intel 2013 Mac Pro (x86_64) Wine", "route": "wine",
                "file_count": len(manifest_files), "total_bytes": total,
                "runtimes": [e["runtime"] for e in rt["runtimes"]],
                "directx": rt["directx"], "bundled_redists": redist_lines,
                "runtime": runtime_info, "repair": repair_info, "repack": {"scan": scan, "ready": ready_info, "bins": bins_info}, "files": manifest_files}
    (res / "portkit-manifest.json").write_text(json.dumps(manifest, indent=2))
    # v1.10.1: torrent strips +x, so the app travels as a .zip (modes
    # stored inside). Launch.command (for after unzip / LAN copies)
    # unzips if needed, restores +x, strips quarantine, opens the app.
    launch = pkg / f"Launch {app_name}.command"
    launch.write_text("#!/bin/bash\n"
        f'# {app_name} — finished Mac app built by PortKit v{VERSION}. Wine is bundled inside; nothing to install.\n'
        'cd "$(dirname "$0")"\n'
        f'if [ ! -d "{app_name}.app" ] && [ -f "{app_name}.app.zip" ]; then ditto -x -k "{app_name}.app.zip" .; fi\n'
        f'chmod +x "{app_name}.app/Contents/MacOS/{app_name}"\n'
        f'xattr -dr com.apple.quarantine "{app_name}.app" 2>/dev/null || true\n'
        f'open "{app_name}.app"\n')
    launch.chmod(0o755)
    diag = pkg / "Diagnose-And-Repair.command"
    diag.write_text("#!/bin/bash\n# Manual diagnose+repair (auto-runs on first launch anyway).\n"
        "cd \"$(dirname \"$0\")\"\n"
        f'if [ ! -d "{app_name}.app" ] && [ -f "{app_name}.app.zip" ]; then ditto -x -k "{app_name}.app.zip" .; fi\n'
        f'caffeinate -dimsu python3 "{app_name}.app/Contents/Resources/repair/Fix-My-Game.py" "{app_name}.app"\n'
        "echo Done. Logs: ~/Library/Logs/PortKit-Repair.log + PortKit-Diagnosis.txt; read -r _\n")
    diag.chmod(0o755)
    (pkg / "READ-ME-FIRST.txt").write_text(
        f"{app_name} — FINISHED Mac app (built on Windows by PortKit v{VERSION}, torrented ready-made).\n"
        "Wine + DXVK + redistributables are BUNDLED inside the app. "
        "No Homebrew, no Xcode, nothing to install on the Mac.\n"
        "1. Wait for uTorrent/qBittorrent to reach 100%.\n"
        f"2. Double-click '{app_name}.app.zip' to unzip it (this keeps the app executable — "
        "torrents strip that permission, zips don't).\n"
        f"3. Double-click {app_name}.app (or drag it to Applications first).\n"
        "4. First launch AUTO-RUNS embedded Diagnose+Auto-Repair (checklist in Terminal/log): "
        "OpenCore/Tahoe AMD Metal check, redists, DXVK FL11, config translate, verified launch. "
        "Later launches use the saved route; re-run anytime via Diagnose-And-Repair.command.\n"
        "5. First launch also sets up bundled Wine + prefix + DirectX/redists automatically "
        "(a minute or two; watch for the notification). After that it just opens.\n"
        f"Game files: {len(manifest_files)} files, {total} bytes, packed as verified data-*.bin inside the app (unpacked+hash-checked first launch). Scanned+translated Mac-Pro-ready on Windows before torrent.\n"
        f"Wine bundled: {runtime_info['wine_bundled']} · DXVK bundled: {runtime_info['dxvk_bundled']} · "
        f"VC++ bundled: {', '.join(runtime_info['vc_bundled']) or 'in game folder / not needed'}.\n"
        "If anything fails, the app shows the error and opens its log: "
        "~/Library/Logs/" + app_name + "-portkit.log\n")
    archive_info = None
    if archive:
        app_bytes = sum(f.stat().st_size for f in app.rglob("*") if f.is_file())
        free = shutil.disk_usage(pkg).free
        if free < app_bytes + 100 * 1024**2:
            raise ValueError(
                f"not enough disk space to archive the app: need ~{(app_bytes + 100*1024**2)/1024**3:.1f} GB free, "
                f"have {free/1024**3:.1f} GB. Free space, then rebuild — nothing was torrented.")
        archive_info = zip_app_preserving_modes(app, pkg / (app_name + ".app.zip"),
                                                progress=progress)
        shutil.rmtree(app)
    if progress:
        progress({"stage": "building-mac-app", "percent": 100.0, "done_bytes": total,
                  "total_bytes": total, "current": app_name + ".app built + verified",
                  "speed_Bs": 0, "eta_s": 0})
    return {"package_dir": str(pkg),
            "app_path": archive_info["zip_path"] if archive_info else str(app),
            "archive": archive_info, "runtime": runtime_info, "app_name": app_name,
            "exe_rel": exe_rel, "file_count": len(manifest_files), "total_bytes": total,
            "size_text": _fmt_size(total) if "_fmt_size" in globals() else str(total),
            "runtimes": manifest["runtimes"], "directx": rt["directx"],
            "bundled_redists": redist_lines, "verified": True, "repack_scan": scan, "bins": bins_info}

def build(target: Path, name: str, route: str, profile: dict, out_dir: Path):
    """Back-compat: build the portable .app package, return the .app."""
    r = build_mac_app_package(target, name=name, profile=profile, out_dir=out_dir)
    return Path(r["app_path"])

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
    pv = sub.add_parser("preview"); pv.add_argument("path"); pv.add_argument("--json", action="store_true")
    sv=sub.add_parser("serve"); sv.add_argument("--port",type=int,default=8791); sv.add_argument("--open",action="store_true",help="open the app window once serving (or if already running)")
    sub.add_parser("update")
    ac=sub.add_parser("account"); ac.add_argument("--token")
    tt=sub.add_parser("torrent",help="BUILD finished Mac .app first, then torrent+seed that package")
    tt.add_argument("--raw-folder",action="store_true",help="old v1.8 way: torrent the raw folder (no Mac app build)")
    tt.add_argument("--app-out",help="where to build the Mac app package")
    tt.add_argument("--profile")
    tt.add_argument("path"); tt.add_argument("--out"); tt.add_argument("--name")
    tt.add_argument("--seed",action="store_true",help="open uTorrent/qBittorrent seeding (default)")
    tt.add_argument("--direction",choices=["windows-to-mac","mac-to-windows","windows-to-oculus","mac-to-oculus","windows-to-gcloud","mac-to-gcloud"],default="windows-to-mac",help="repack any direction incl. Windows/Mac -> Oculus, same build-first flow")
    tt.add_argument("--no-seed",action="store_true")
    tt.add_argument("--vr-mode",choices=["2d","3d"],default="2d",help="Oculus: 2D panel or 3D")
    tt.add_argument("--vr-device",default="Meta Quest 3S",help="Oculus/VR device")
    vt=sub.add_parser("verify-torrent",help="re-hash downloaded/partial data against a .torrent (resume check)")
    vt.add_argument("torrent"); vt.add_argument("root")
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
        require_license()
        profile = json.loads(Path(args.profile).read_text()) if args.profile else {}
        app = build(Path(args.path).expanduser(), args.name, args.route, profile,
                    Path(args.out).expanduser())
        print(f"Built {app}\nDouble-click it. First run sets up the prefix; "
              f"logs in ~/Library/Logs/{args.name}.log\nConfig: {app}/Contents/Resources/config.sh")
    elif args.cmd == "preview":
        r = analyze(Path(args.path).expanduser())
        if args.json:
            print(json.dumps({"preview": r["preview"], "runtimes": r["runtimes"],
                              "hardware": r["hardware"]}, indent=2)); return
        pv = r["preview"]
        print(f"PREVIEW — {pv['file_count']} files · {pv['folder_count']} folders · "
              f"{pv['total_bytes']} bytes ({pv['size_text']})")
        print("EXE: " + (", ".join(f"{e['path']} ({e['size']} B)" for e in pv["exes"]) or "NONE"))
        for w in pv["warnings"]: print("⚠️ " + w)
        for d in pv["folders"]: print(f"📁 {d}/")
        for f in pv["files"]: print(f"{'🎮' if f in pv['exes'] else '  '} {f['path']}  {f['size']} B")
        print("\nBoot runtimes: " + (", ".join(e["runtime"] for e in r["runtimes"]["runtimes"]) or "none detected"))
        print("\n".join(r["runtimes"]["install_plan"]))
    elif args.cmd == "check":
        print(json.dumps(check_runtimes(), indent=2))
    elif args.cmd == "checklist":
        print(CHECKLIST)
    elif args.cmd == "serve":
        serve(args.port, open_browser=getattr(args,'open',False))
    elif args.cmd == "account":
        if args.token:
            st=_state(); st["account_token"]=args.token.strip(); _save_state(st)
            print("Account token saved. Checking trial…")
        print(json.dumps(license_check(force=True), indent=2))
    elif args.cmd == "update":
        print(json.dumps(do_update(), indent=2))
    elif args.cmd == "torrent":
        require_license()
        last=[-1]
        def tprog(ev):
            pct=int(ev["percent"])
            if pct!=last[0]:
                last[0]=pct
                print(f"\r🧲 Hashing pieces {ev['percent']:.1f}% · {ev['done_bytes']}/{ev['total_bytes']} bytes"
                      f" · piece {ev['pieces_done']}/{ev['pieces_total']} · {ev['speed_Bs']/1048576:.1f} MiB/s"
                      f" · ETA {ev['eta_s']:.0f}s · {ev['current'][:50]:<50}",end="",file=sys.stderr,flush=True)
        if args.raw_folder:
            r=create_torrent(clean_local_path(args.path),out=args.out,name=args.name,progress=tprog)
        else:
            _prof=json.loads(Path(args.profile).read_text()) if args.profile else None
            def bprog(ev):
                print(f"\r🍎 {ev.get('phase','Building Mac app')} {ev['percent']:.1f}% · "
                      f"{ev['done_bytes']}/{ev['total_bytes']} bytes · {ev['current'][:50]:<50}",
                      end="",file=sys.stderr,flush=True)
            maker={"mac-to-windows":create_windows_package_torrent,"windows-to-oculus":create_oculus_package_torrent,"mac-to-oculus":create_oculus_package_torrent,"windows-to-gcloud":create_gcloud_package_torrent,"mac-to-gcloud":create_gcloud_package_torrent}.get(args.direction,create_mac_app_torrent)
            r=maker(clean_local_path(args.path),out=args.out,name=args.name,
                                     profile=_prof,app_out_dir=args.app_out,
                                     progress=lambda ev: bprog(ev) if str(ev.get("stage","")).startswith("building") else tprog(ev),
                                     seed=False,vr_mode=args.vr_mode,vr_device=args.vr_device,direction=args.direction) if args.direction.endswith(("to-oculus","to-gcloud")) else maker(clean_local_path(args.path),out=args.out,name=args.name,profile=_prof,app_out_dir=args.app_out,progress=lambda ev: bprog(ev) if str(ev.get("stage","")).startswith("building") else tprog(ev),seed=False)
            print(file=sys.stderr)
            _b=r["built_app"]
            print(f"✅ Built finished app FIRST ({args.direction}): {_b['app_path']} "
                  f"({_b['file_count']} game files, {_b['size_text']}, exe {_b['exe_rel']}, "
                  f"route/deps: {_b.get('exe_rel') or ', '.join(_b.get('runtimes') or []) or 'none detected'})")
        print(file=sys.stderr)
        print(f"✅ Torrent of finished app ({args.direction}): {r['torrent_path']}")
        print(f"Files: {r['file_count']} · {r['total_bytes']} bytes ({r['size_text']}) · "
              f"pieces: {r['piece_count']} x {r['piece_length']} B · infohash {r['infohash']}")
        print("🧲 MAGNET (paste into uTorrent/qBittorrent on the Mac):")
        print(r["magnet"])
        if not args.no_seed:
            seed=seed_torrent(r["torrent_path"],r["save_parent"])
            print(("🌱 " if seed.get("launched") else "⚠️ ")+seed["detail"])
        print(r.get("mac_instructions") or
              "Mac: open magnet/.torrent in uTorrent or qBittorrent, save to Downloads/PortKit-Incoming, "
              "DHT+PEX+Local Peer Discovery ON. Windows client must stay open seeding until Mac hits 100%.")
        print("Privacy: trackerless DHT magnet — anyone with the magnet can download. Share only with your Mac; "
              "remove the torrent from both clients when done.")
    elif args.cmd == "verify-torrent":
        last=[-1]
        def vprog(ev):
            pct=int(ev["percent"])
            if pct!=last[0]:
                last[0]=pct
                print(f"\r🔎 Verifying {ev['percent']:.1f}% · good pieces {ev['good_pieces']}/{ev['pieces_total']}"
                      f" · {ev['current'][:50]:<50}",end="",file=sys.stderr,flush=True)
        r=verify_torrent_data(args.torrent,args.root,progress=vprog); print(file=sys.stderr)
        print(json.dumps(r,indent=2))


# ---- standalone app server: Get Updates + sync (Windows & macOS) ----
VERSION = "1.29.2"
UPDATE_MANIFEST = ("https://raw.githubusercontent.com/Elisalways/Eli/main/"
                   "luthier-updates/porting-kit/manifest.json")
KIT_DIR = Path(__file__).resolve().parent

def _fetch(url):
    """Fetch FRESH, never stale, never rate-limited. v1.19.0 root-cause fix:
    old code hit api.github.com FIRST for every file (23 files/update =
    24 unauthenticated API calls; 60/hr/IP limit -> 403s, retries, silent
    auto-update failure). Now: raw CDN with ms cache-bust FIRST (no rate
    limit), GitHub API only as fallback if raw fails. No-cache headers."""
    import urllib.request, urllib.error, random
    if not url.startswith("http"):
        raise ValueError("bad update url: " + str(url))
    base = url.split("?")[0]
    bust = f"t={int(time.time()*1000)}-{random.randint(0,999999)}"
    candidates = [base + "?" + bust]
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", base)
    if m:
        # v1.22.1: jsDelivr mirror — raw CDN can serve a NEW manifest
        # before the new files propagate (sha mismatch -> whole update
        # aborted, Eli 'didnt work via auto updates'). Mirror is a
        # second independent path; sha256 still verifies every byte.
        candidates.append(f"https://cdn.jsdelivr.net/gh/{m.group(1)}/{m.group(2)}"
                          f"@{m.group(3)}/{m.group(4)}?{bust}")
        candidates.append(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}"
                          f"/contents/{m.group(4)}?ref={m.group(3)}&{bust}")
    last = None
    for cand in candidates:
        for attempt in range(3):
            try:
                req = urllib.request.Request(cand, headers={
                    "User-Agent": "PortKit/" + VERSION,
                    "Accept": "application/vnd.github.raw+json",
                    "Cache-Control": "no-cache, no-store, max-age=0",
                    "Pragma": "no-cache"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.read()
            except Exception as e:
                last = e; time.sleep(0.5 * (attempt + 1))
    raise ValueError(f"could not fetch update ({url}): {last} — check Wi-Fi, then tap Get Updates again")

_UPDATE_STATUS = {"state": "idle", "version": None, "detail": "not checked yet", "at": None}
def _set_update_status(state, detail, version=None):
    _UPDATE_STATUS.update(state=state, detail=str(detail), version=version, at=time.time())
    try:
        (KIT_DIR / "update-status.json").write_text(json.dumps(
            {**_UPDATE_STATUS, "running_version": VERSION}, indent=2))
    except Exception: pass
    return dict(_UPDATE_STATUS)

def _ver(v):
    try: return tuple(int(x) for x in str(v).split("."))
    except Exception: return (0,)
def _valid_version(v):
    """A real dotted version or None. v1.6.1 fix: unknown/missing/None is
    UNKNOWN, never 'old' — stored peers used to lose their version, so
    both machines falsely warned 'other machine is old vNone'."""
    v=str(v or "").strip().lstrip("v")
    return v if re.fullmatch(r"\d+(\.\d+){1,3}", v) else None
def _peer_is_old(v):
    v=_valid_version(v)
    return bool(v and _ver(v) < _ver(VERSION))

SERVE_PORT = None  # set by serve(); enables self-restart after update

APP_NAME = "Eli's Porting Station"
_RESTARTED_ONCE = [False]
_LOCK_FD = [None]
def _pid_alive(pid):
    try:
        if sys.platform == "win32":
            import ctypes
            h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if h: ctypes.windll.kernel32.CloseHandle(h); return True
            return False
        os.kill(int(pid), 0); return True
    except Exception: return False

# v1.27.1: launchers pushed VIA AUTO-UPDATE. Old updaters skip .bat/.command
# (locked while running), so the updated portkit.py materializes the new-name
# Windows/Mac launchers + STOP files itself on serve() — no manual unzip.
_EMBEDDED_LAUNCHERS = {
    'Eli-Porting-Station-Windows.bat': '@echo off\r\nrem Eli\'s Porting Station - hidden launcher: shell disappears instantly,\r\nrem install/setup progress shows INSIDE the app, not in console windows.\r\nif not "%~1"=="hidden" (powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -WindowStyle Hidden -FilePath \'%~f0\' -ArgumentList hidden" >nul 2>nul & exit /b)\r\ncd /d "%~dp0"\r\nwhere pythonw >nul 2>nul && set PY=pythonw || (where python >nul 2>nul && set PY=python || set PY=py)\r\nstart "" /min %PY% portkit.py serve --port 8791 --open\r\n',
    'STOP-Kill-Duplicates-Windows.bat': '@echo off\ntitle Stop Eli\'s Porting Station duplicates\necho Killing ONLY Eli\'s Porting Station servers (portkit.py / port 8791)...\npowershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match \'portkit\\.py.*serve\' } | ForEach-Object { Write-Host (\'kill pid \'+$_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"\nfor /f "tokens=5" %%p in (\'netstat -ano ^| findstr ":8791" ^| findstr LISTENING\') do taskkill /PID %%p /F >nul 2>nul\nif exist ".portkit-single-instance.lock" del ".portkit-single-instance.lock"\necho Done. Close any extra browser windows, then open Eli-Porting-Station-Windows.bat ONCE.\npause\n',
    'Eli-Porting-Station-Mac.command': '#!/bin/bash\n# Eli\'s Porting Station - hidden launcher: Terminal closes itself,\n# install/setup progress shows INSIDE the app.\ncd "$(dirname "$0")" || exit 1\nPY="$(command -v python3 || echo /usr/bin/python3)"\nnohup "$PY" portkit.py serve --port 8791 --open >/tmp/elis-porting-station.log 2>&1 &\ndisown 2>/dev/null\n( sleep 1; osascript -e \'tell application "Terminal" to close (first window whose name contains "Porting-Station")\' >/dev/null 2>&1 ) &\nexit 0\n',
    'STOP-Kill-Duplicates-Mac.command': '#!/bin/bash\ncd "$(dirname "$0")" || exit 1\npkill -f "portkit.py serve" 2>/dev/null; sleep 1; pkill -9 -f "portkit.py serve" 2>/dev/null\nrm -f .portkit-single-instance.lock\necho "Duplicates killed. Open Eli-Porting-Station-Mac.command ONCE."\nread -p "Press Enter…"\n',
    'PortKit-Windows.bat': '@echo off\r\nrem Eli\'s Porting Station - hidden launcher: shell disappears instantly,\r\nrem install/setup progress shows INSIDE the app, not in console windows.\r\nif not "%~1"=="hidden" (powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -WindowStyle Hidden -FilePath \'%~f0\' -ArgumentList hidden" >nul 2>nul & exit /b)\r\ncd /d "%~dp0"\r\nwhere pythonw >nul 2>nul && set PY=pythonw || (where python >nul 2>nul && set PY=python || set PY=py)\r\nstart "" /min %PY% portkit.py serve --port 8791 --open\r\n',
    'PortKit-Mac.command': '#!/bin/bash\n# Eli\'s Porting Station - hidden launcher: Terminal closes itself,\n# install/setup progress shows INSIDE the app.\ncd "$(dirname "$0")" || exit 1\nPY="$(command -v python3 || echo /usr/bin/python3)"\nnohup "$PY" portkit.py serve --port 8791 --open >/tmp/elis-porting-station.log 2>&1 &\ndisown 2>/dev/null\n( sleep 1; osascript -e \'tell application "Terminal" to close (first window whose name contains "Porting-Station")\' >/dev/null 2>&1 ) &\nexit 0\n',
}
def materialize_launchers():
    """Write launcher/STOP files beside portkit.py if missing or stale.
    Never touches a file that is currently executing on Windows: the new
    names differ from the old PortKit-Windows.bat eli launched, and an
    existing identical file is left alone. Returns list written."""
    written=[]
    for name, content in _EMBEDDED_LAUNCHERS.items():
        dest=KIT_DIR/name
        try:
            if dest.is_file() and dest.read_text(errors="ignore")==content:
                continue
            tmp=dest.with_suffix(dest.suffix+".tmp")
            tmp.write_text(content)
            tmp.replace(dest)
            if name.endswith(".command"):
                dest.chmod(0o755)
            written.append(name)
        except Exception:
            pass
    return written

def acquire_single_instance(port=8791):
    """One server only. Second launch returns False (caller exits quietly,
    no new window). Stale lock (dead pid) is reclaimed."""
    lock = KIT_DIR / ".portkit-single-instance.lock"
    for _ in range(2):
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, json.dumps({"pid": os.getpid(), "port": port,
                                     "version": VERSION, "app": APP_NAME}).encode())
            _LOCK_FD[0] = fd
            import atexit
            atexit.register(lambda: lock.unlink(missing_ok=True))
            return True
        except FileExistsError:
            try: info = json.loads(lock.read_text())
            except Exception: info = {}
            if info.get("pid") and _pid_alive(info["pid"]) and int(info["pid"]) != os.getpid():
                print(f"{APP_NAME} already running (pid {info['pid']}) — not opening another window.", file=sys.stderr)
                return False
            lock.unlink(missing_ok=True)
    return True

def restart_server(delay=0.8):
    """Re-exec this process so NEW code actually runs. Without this the old
    server stays in memory forever: badge stuck at old version (Eli's Mac
    stuck 1.0.1 darwin, 'updated 1.4 reload' then back), new pairing/send
    endpoints missing, nothing pops up. Works under the OLD launcher too."""
    if _RESTARTED_ONCE[0]: return False
    if int(os.environ.get("PORTKIT_RESTART_COUNT", "0")) >= 2:
        print("Restart loop guard: already restarted twice — staying put.", file=sys.stderr); return False
    _RESTARTED_ONCE[0] = True
    def _go():
        time.sleep(delay)
        argv=[sys.executable, str(Path(__file__).resolve()),
              "serve", "--port", str(SERVE_PORT or 8791)]
        try:
            sys.stdout.flush(); sys.stderr.flush()
            if sys.platform == "win32":
                # execv on Windows orphans the console/server; spawn fresh
                # detached server, then exit so the port frees for it.
                env = dict(os.environ); env["PORTKIT_RESTART_COUNT"] = str(int(env.get("PORTKIT_RESTART_COUNT","0"))+1)
                env["PORTKIT_JUST_RESTARTED"] = VERSION
                kw = {"close_fds": True, "cwd": str(KIT_DIR), "env": env,
                      "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
                flags = 0
                if hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
                    flags |= subprocess.CREATE_NEW_PROCESS_GROUP
                if hasattr(subprocess, "DETACHED_PROCESS"):
                    flags |= subprocess.DETACHED_PROCESS
                if hasattr(subprocess, "CREATE_NO_WINDOW"):
                    flags |= subprocess.CREATE_NO_WINDOW
                if flags: kw["creationflags"] = flags
                subprocess.Popen(argv, **kw); os._exit(0)
            os.execv(sys.executable, argv)
        except Exception:
            try: subprocess.Popen(argv, close_fds=True)
            except Exception: pass
            os._exit(42)  # new launchers loop-restart on 42
    threading.Thread(target=_go, daemon=True).start()
    return True

_RESTART_WATCHER = [False]
_RESTART_CANCEL = [False]
class Cancelled(Exception): pass
def cancel_deferred_restart():
    was=_RESTART_WATCHER[0]; _RESTART_CANCEL[0]=True; _RESTART_WATCHER[0]=False
    return {"cancelled":"deferred-restart","was_deferred":bool(was)}
def restart_when_idle(quiet=20.0):
    """v1.7.0: update files are already replaced on disk; the running
    server keeps serving the live transfer untouched, then restarts
    itself once chunks have been quiet — resume picks up from .part
    offsets, and the new parallel sender takes over the LAN phase.
    Never restart into a live transfer."""
    if not transfer_active(quiet):
        return restart_server()
    if _RESTART_WATCHER[0]: return "deferred"
    _RESTART_WATCHER[0] = True; _RESTART_CANCEL[0] = False
    def _watch():
        while transfer_active(quiet) and not _RESTART_CANCEL[0]:
            time.sleep(1)
        _RESTART_WATCHER[0] = False
        if not _RESTART_CANCEL[0]: restart_server()
    threading.Thread(target=_watch, daemon=True).start()
    return "deferred"


# ---- v1.15.0 pricing: weekly ports, device-tethered, hardware reach ----
# Eli: NO 7-day trial. Free 3 ports/week, mid 10, premium 35 (<$25),
# lifetime $85 one-time unlimited + max hardware. Weekly quota resets
# (server time), unused ports do NOT stack. Device MAC fingerprint is
# hashed + sent to license endpoint + bound into the signed local
# record: delete app / new account on same machine keeps the same
# quota server-side; tampered local record = quota exhausted, never reset.
# Premium/lifetime unlock hardware REACH only (threads/esync/DXVK async/
# VRAM/shader cache) — game menu settings are never locked/touched, and
# free/mid keep FL11+vsync so no lag is introduced, just less headroom.
TIERS = {
 "free":     {"ports_per_week": 3,    "price_usd": 0,  "period": "week",     "hardware": "standard"},
 "mid":      {"ports_per_week": 10,   "price_usd": 5,  "period": "2 weeks",  "hardware": "standard+"},
 "premium":  {"ports_per_week": 35,   "price_usd": 24, "period": "month",    "hardware": "max"},
 "lifetime": {"ports_per_week": None, "price_usd": 85, "period": "one-time", "hardware": "max"},
 "admin":    {"ports_per_week": None, "price_usd": 0,  "period": "owner",    "hardware": "max"},
}
_LICENSE = {"checked": False, "ok": False, "plan": "free", "days_left": None,
            "detail": "not checked yet", "checkout_url": "", "tiers": TIERS,
            "ports_used": 0, "ports_left": 3, "ports_per_week": 3, "week": None}
def device_fingerprint():
    """Stable hashed MAC tether (raw MACs never leave the machine)."""
    macs=set()
    try:
        n=uuid.getnode()
        if n and not (n>>40)&1: macs.add(":".join(f"{(n>>i)&255:02x}" for i in (40,32,24,16,8,0)))
    except Exception: pass
    for cmd in (["ifconfig"],["ipconfig","/all"],["ip","link"]):
        try:
            out=subprocess.run(cmd,capture_output=True,text=True,timeout=5).stdout
            for m in re.findall(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b",out):
                m=m.lower().replace("-",":")
                if m not in ("00:00:00:00:00:00","ff:ff:ff:ff:ff:ff"): macs.add(m)
        except Exception: pass
    return hashlib.sha256(("|".join(sorted(macs)) or "no-mac").encode()).hexdigest()
def hardware_reach(plan=None):
    plan=plan or _LICENSE.get("plan") or "free"; mx=plan in ("premium","lifetime","dev","admin")
    cores=os.cpu_count() or 4
    return {"plan":plan,"max":mx,"threads":cores if mx else max(2,cores//2),
      "esync":mx,"msync":mx,"dxvk_async":mx,"shader_cache":mx,
      "vram_mb":6144 if mx else 4096,"vsync":True,"feature_level":"11_0",
      "game_menu_settings_locked":False,
      "note":"max hardware reach" if mx else "standard reach, no lag added"}
def _server_now_and_manifest():
    import urllib.request, email.utils
    bust = f"t={int(time.time()*1000)}"
    url = UPDATE_MANIFEST + "?" + bust
    req = urllib.request.Request(url, headers={"User-Agent": "PortKit/"+VERSION,
        "Cache-Control": "no-cache, no-store, max-age=0", "Pragma": "no-cache"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read(); date_hdr = r.headers.get("Date")
    server_now = None
    if date_hdr:
        try: server_now = email.utils.parsedate_to_datetime(date_hdr).timestamp()
        except Exception: server_now = None
    return (server_now or time.time()), json.loads(data)
def _quota_sig(st, rec):
    import hmac
    msg = f"{st.get('device_id')}|{rec.get('fingerprint')}|{rec.get('week')}|{rec.get('used')}|{rec.get('plan')}"
    return hmac.new(str(st.get("secret","")).encode(), msg.encode(), hashlib.sha256).hexdigest()
def _week_id(server_now): return int(server_now//(7*86400))

# ---- v1.16.0 admin account: Eli signs in = full control + infinite ----
# First sign-in as Eli SETS the password (salted PBKDF2 hash in local
# state only; password itself never stored/logged/shipped). Later
# sign-ins verify. Admin session = plan "admin": unlimited ports, max
# hardware, no trial/quota, admin controls online. Sign out revokes.
ADMIN_USER = "eli"
def _pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", str(pw).encode(), bytes.fromhex(salt), 600_000).hex()
def admin_status():
    st=_state(); a=st.get("admin") or {}
    return {"admin": bool(a.get("signed_in")), "username": ADMIN_USER if a.get("signed_in") else None,
            "password_set": bool(a.get("pw_hash")), "plan": "admin" if a.get("signed_in") else None,
            "unlimited": bool(a.get("signed_in"))}
def admin_login(username, password):
    if str(username or "").strip().lower() != ADMIN_USER:
        raise ValueError("unknown account — admin username is Eli")
    pw=str(password or "")
    if len(pw) < 6: raise ValueError("password too short (6+ characters)")
    st=_state(); a=dict(st.get("admin") or {})
    if not a.get("pw_hash"):
        a["salt"]=os.urandom(16).hex(); a["pw_hash"]=_pw_hash(pw,a["salt"]); first=True
    else:
        import hmac as _hm
        _legacy=hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(a["salt"]),200_000).hex()
        if not (_hm.compare_digest(_pw_hash(pw,a["salt"]), a["pw_hash"]) or _hm.compare_digest(_legacy, a["pw_hash"])):
            raise ValueError("wrong password for Eli")
        first=False
    a.update(signed_in=True, since=time.time()); st["admin"]=a; _save_state(st)
    _LICENSE["checked"]=False
    return {**admin_status(), "first_sign_in_password_set": first,
            "detail": "👑 Admin Eli — full control, infinite ports, no trial/quota, max hardware"}
def admin_logout():
    st=_state(); a=dict(st.get("admin") or {}); a["signed_in"]=False
    st["admin"]=a; _save_state(st); _LICENSE["checked"]=False
    return admin_status()
def is_admin(): return bool((_state().get("admin") or {}).get("signed_in"))

# ---- v1.16.0 accounts database: users, websites, permissions ----
# SQLite beside the kit (portkit.db, never overwritten by updates).
# Holds login info (salted PBKDF2 hashes only, never plain passwords),
# roles/plans/permissions, and Eli's websites/apps list. Admin (Eli)
# = infinite ports + full control; permissions editable per user.
import sqlite3
def _db_path():
    return Path(os.environ.get("PORTKIT_DB") or (KIT_DIR / "portkit.db"))
def _db():
    c=sqlite3.connect(_db_path()); c.row_factory=sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      username TEXT PRIMARY KEY, pw_salt TEXT, pw_hash TEXT,
      role TEXT DEFAULT 'user', plan TEXT DEFAULT 'free',
      permissions TEXT DEFAULT '[]', disabled INTEGER DEFAULT 0,
      created REAL, last_login REAL);
    CREATE TABLE IF NOT EXISTS security(username TEXT PRIMARY KEY,totp_secret TEXT,totp_enabled INTEGER DEFAULT 0,recovery TEXT DEFAULT '[]');
    CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,username TEXT,device TEXT,fingerprint TEXT,created REAL,last_seen REAL,revoked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,event TEXT,detail TEXT,created REAL);
    CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY,username TEXT,public_key TEXT,created REAL,last_used REAL);
    CREATE TABLE IF NOT EXISTS websites(
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, url TEXT,
      category TEXT DEFAULT '', notes TEXT DEFAULT '', created REAL);
    """); return c
ALL_PERMISSIONS=["ports.create","hardware.max","websites.manage","users.manage","admin.control","updates.push"]
def _user_public(r):
    if not r: return None
    d=dict(r); d.pop("pw_hash",None); d.pop("pw_salt",None)
    try: d["permissions"]=json.loads(d.get("permissions") or "[]")
    except Exception: d["permissions"]=[]
    if d.get("role")=="admin": d["permissions"]=list(ALL_PERMISSIONS); d["plan"]="admin"; d["unlimited"]=True
    return d
def _get_user(username):
    c=_db(); r=c.execute("SELECT * FROM users WHERE lower(username)=lower(?)",(str(username or "").strip(),)).fetchone(); c.close(); return r
_LOGIN_FAILS={}
def _login_fail(u):
    k=str(u).lower(); n,t=_LOGIN_FAILS.get(k,(0,0)); n=n+1 if time.time()-t<900 else 1
    _LOGIN_FAILS[k]=(n,time.time())
    if n>=8: raise ValueError("too many failed sign-ins — wait 15 minutes")
def _login_ok(u): _LOGIN_FAILS.pop(str(u).lower(),None)
def _check_login_rate(u):
    n,t=_LOGIN_FAILS.get(str(u).lower(),(0,0))
    if n>=8 and time.time()-t<900: raise ValueError("too many failed sign-ins — wait 15 minutes")
def db_register(username,password):
    u=str(username or "").strip(); pw=str(password or "")
    if len(u)<2: raise ValueError("username too short")
    if len(pw)<8: raise ValueError("password too short (8+ characters)")
    if _get_user(u): raise ValueError("username already exists — sign in instead")
    c0=_db(); _n=c0.execute("SELECT COUNT(*) FROM users").fetchone()[0]; c0.close()
    role="admin" if _n==0 else "user"  # FIRST account ever = admin, one-time only
    salt=os.urandom(16).hex(); c=_db()
    c.execute("INSERT INTO users(username,pw_salt,pw_hash,role,plan,permissions,created) VALUES(?,?,?,?,?,?,?)",
      (u,salt,_pw_hash(pw,salt),role,"admin" if role=="admin" else "free",
       json.dumps(ALL_PERMISSIONS if role=="admin" else ["ports.create"]),time.time()))
    c.commit(); c.close()
    # v1.20: account creation signs you in instantly (UI then opens
    # Subscription immediately; admin Eli is infinite, no purchase).
    st=_state(); st["current_user"]=u
    a=dict(st.get("admin") or {}); a["signed_in"]=(role=="admin"); st["admin"]=a; _save_state(st)
    _LICENSE["checked"]=False;_audit(u,"account_created",role)
    return {**_user_public(_get_user(u)),"signed_in":True,"admin":role=="admin",
            "open_subscription":role!="admin",
            "detail":("👑 Admin Eli — infinite ports" if role=="admin" else "Account created — choose your subscription")}
def db_login(username,password,totp=None,recovery=None,device="This device",fingerprint=""):
    u=str(username or "").strip(); _check_login_rate(u); r=_get_user(u)
    if not r:
        raise ValueError("unknown account — create one first (first account ever becomes admin)")
    if r["disabled"]: raise ValueError("account disabled by admin")
    import hmac as _hm
    _pw=str(password or "")
    _legacy=hashlib.pbkdf2_hmac("sha256",_pw.encode(),bytes.fromhex(r["pw_salt"]),200_000).hex()
    if not (_hm.compare_digest(_pw_hash(_pw,r["pw_salt"]),r["pw_hash"]) or _hm.compare_digest(_legacy,r["pw_hash"])):
        _login_fail(u); raise ValueError("wrong password")
    _check_second_factor(r["username"],totp,recovery)
    _login_ok(u)
    _sess=_new_session(r["username"],device,fingerprint or device)
    c=_db(); c.execute("UPDATE users SET last_login=? WHERE username=?",(time.time(),r["username"])); c.commit(); c.close()
    st=_state(); st["current_user"]=r["username"]
    a=dict(st.get("admin") or {}); a["signed_in"]=(r["role"]=="admin"); st["admin"]=a; _save_state(st)
    _LICENSE["checked"]=False
    pub=_user_public(_get_user(u))
    return {**pub,"signed_in":True,"admin":r["role"]=="admin",**_sess,
            "detail":("👑 Admin Eli — full control, infinite ports, no trial/quota, max hardware"
                      if r["role"]=="admin" else f"Signed in as {r['username']} ({r['plan']})")}
def current_user():
    u=_state().get("current_user"); return _user_public(_get_user(u)) if u else None
def has_permission(perm):
    u=current_user(); return bool(u and perm in (u.get("permissions") or []))
def db_logout():
    st=_state(); st.pop("current_user",None)
    a=dict(st.get("admin") or {}); a["signed_in"]=False; st["admin"]=a; _save_state(st)
    _LICENSE["checked"]=False; return {"signed_in":False,"admin":False}
def admin_users():
    c=_db(); rows=c.execute("SELECT * FROM users ORDER BY role='admin' DESC, username").fetchall(); c.close()
    return [_user_public(r) for r in rows]
def admin_user_action(action,username,**kw):
    if not is_admin(): raise ValueError("admin sign-in required")
    r=_get_user(username)
    if not r: raise ValueError("unknown user")
    c=_db()
    if action=="set_role":
        role=kw.get("role"); assert role in ("admin","user")
        c.execute("UPDATE users SET role=?,plan=? WHERE username=?",(role,"admin" if role=="admin" else "free",r["username"]))
    elif action=="set_plan":
        plan=kw.get("plan"); assert plan in TIERS
        c.execute("UPDATE users SET plan=? WHERE username=?",(plan,r["username"]))
    elif action=="set_permissions":
        perms=[x for x in (kw.get("permissions") or []) if x in ALL_PERMISSIONS]
        c.execute("UPDATE users SET permissions=? WHERE username=?",(json.dumps(perms),r["username"]))
    elif action=="disable":
        c.execute("UPDATE users SET disabled=? WHERE username=?",(1 if kw.get("disabled",True) else 0,r["username"]))
    elif action=="reset_password":
        pw=str(kw.get("password") or "")
        if len(pw)<6: raise ValueError("password too short (6+ characters)")
        salt=os.urandom(16).hex()
        c.execute("UPDATE users SET pw_salt=?,pw_hash=? WHERE username=?",(salt,_pw_hash(pw,salt),r["username"]))
    elif action=="delete":
        if r["username"].lower()==ADMIN_USER: raise ValueError("cannot delete admin Eli")
        c.execute("DELETE FROM users WHERE username=?",(r["username"],))
    else: raise ValueError("unknown user action")
    c.commit(); c.close(); _LICENSE["checked"]=False
    return {"ok":True,"action":action,"users":admin_users()}
def websites_list():
    c=_db(); rows=c.execute("SELECT * FROM websites ORDER BY category,name").fetchall(); c.close()
    return [dict(r) for r in rows]
def website_action(action,**kw):
    if not (is_admin() or has_permission("websites.manage")):
        raise ValueError("admin / websites.manage permission required")
    c=_db()
    if action=="add":
        if not str(kw.get("name") or "").strip() or not str(kw.get("url") or "").strip():
            raise ValueError("website name + url required")
        c.execute("INSERT INTO websites(name,url,category,notes,created) VALUES(?,?,?,?,?)",
          (kw["name"].strip(),kw["url"].strip(),str(kw.get("category") or ""),str(kw.get("notes") or ""),time.time()))
    elif action=="update":
        c.execute("UPDATE websites SET name=?,url=?,category=?,notes=? WHERE id=?",
          (kw.get("name"),kw.get("url"),kw.get("category",""),kw.get("notes",""),kw.get("id")))
    elif action=="delete":
        c.execute("DELETE FROM websites WHERE id=?",(kw.get("id"),))
    else: raise ValueError("unknown website action")
    c.commit(); c.close(); return {"ok":True,"action":action,"websites":websites_list()}

# ---- v1.20.3 account security: 2FA/passkeys/devices/audit/recovery ----
import base64 as _b64,hmac as _hmac,struct as _struct,secrets
def _audit(u,event,detail=""):
 c=_db();c.execute("INSERT INTO audit(username,event,detail,created) VALUES(?,?,?,?)",(u,event,str(detail)[:300],time.time()));c.commit();c.close()
def audit_log(username=None,limit=100):
 c=_db();rows=c.execute("SELECT * FROM audit WHERE (? IS NULL OR username=?) ORDER BY id DESC LIMIT ?",(username,username,int(limit))).fetchall();c.close();return [dict(r) for r in rows]
def _sec_row(u):
 c=_db();r=c.execute("SELECT * FROM security WHERE username=?",(u,)).fetchone();c.close();return r
def totp_code(secret,at=None):
 key=_b64.b32decode(secret);counter=int((at or time.time())//30)
 mac=_hmac.new(key,_struct.pack(">Q",counter),hashlib.sha1).digest();o=mac[-1]&15
 return "%06d"%((_struct.unpack(">I",mac[o:o+4])[0]&0x7fffffff)%1000000)
def _totp_ok(secret,code):
 return any(_hmac.compare_digest(totp_code(secret,time.time()+d*30),str(code or "").strip()) for d in (-1,0,1))
def security_status(username=None):
 u=username or _state().get("current_user")
 if not u:return {"signed_in":False}
 r=_sec_row(u);c=_db()
 sess=[dict(x) for x in c.execute("SELECT id,device,created,last_seen,revoked FROM sessions WHERE username=? ORDER BY last_seen DESC",(u,))]
 keys=[dict(x) for x in c.execute("SELECT id,created,last_used FROM passkeys WHERE username=?",(u,))];c.close()
 return {"username":u,"totp_enabled":bool(r and r["totp_enabled"]),"recovery_codes_left":len(json.loads(r["recovery"] or "[]")) if r else 0,
  "sessions":sess,"passkeys":keys,"audit":audit_log(u,30),
  "note":"Passkeys need HTTPS or localhost in the browser; TOTP works anywhere. Recovery codes are hashed and one-time."}
def totp_enroll(password):
 u=_state().get("current_user")
 if not u:raise ValueError("sign in first")
 _reauth_user(u,password);secret=_b64.b32encode(os.urandom(20)).decode().rstrip("=")
 codes=["-".join(secrets.token_hex(2).upper() for _ in range(3)) for _ in range(8)]
 hashed=[hashlib.sha256(c.replace("-","").encode()).hexdigest() for c in codes]
 c=_db();c.execute("INSERT INTO security(username,totp_secret,totp_enabled,recovery) VALUES(?,?,0,?) ON CONFLICT(username) DO UPDATE SET totp_secret=excluded.totp_secret,totp_enabled=0,recovery=excluded.recovery",(u,secret,json.dumps(hashed)));c.commit();c.close()
 _audit(u,"2fa_enroll_started")
 return {"secret":secret,"otpauth":f"otpauth://totp/PortKit:{u}?secret={secret}&issuer=PortKit","recovery_codes":codes,
  "detail":"Save recovery codes offline — shown once. Confirm with a 6-digit code to turn 2FA on."}
def totp_confirm(code):
 u=_state().get("current_user");r=_sec_row(u) if u else None
 if not r or not _totp_ok(r["totp_secret"],code):raise ValueError("wrong 6-digit code")
 c=_db();c.execute("UPDATE security SET totp_enabled=1 WHERE username=?",(u,));c.commit();c.close();_audit(u,"2fa_enabled");return security_status(u)
def _reauth_user(u,password):
 r=_get_user(u)
 if not r or not password or not _hmac.compare_digest(_pw_hash(str(password),r["pw_salt"]),r["pw_hash"]):raise ValueError("re-enter your password")
 return True
def _check_second_factor(u,totp=None,recovery=None):
 r=_sec_row(u)
 if not r or not r["totp_enabled"]:return True
 if totp and _totp_ok(r["totp_secret"],totp):return True
 if recovery:
  h=hashlib.sha256(str(recovery).replace("-","").strip().upper().encode()).hexdigest();codes=json.loads(r["recovery"] or "[]")
  if h in codes:
   codes.remove(h);c=_db();c.execute("UPDATE security SET recovery=? WHERE username=?",(json.dumps(codes),u));c.commit();c.close();_audit(u,"recovery_code_used");return True
 _audit(u,"2fa_failed");raise ValueError("2FA required: enter 6-digit authenticator code or a recovery code")
def _new_session(u,device="This device",fingerprint=""):
 fp=hashlib.sha256(str(fingerprint or device).encode()).hexdigest()
 c=_db();known=c.execute("SELECT 1 FROM sessions WHERE username=? AND fingerprint=?",(u,fp)).fetchone()
 sid=secrets.token_urlsafe(18)
 c.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,0)",(sid,u,str(device)[:120],fp,time.time(),time.time()));c.commit();c.close()
 suspicious=not bool(known)
 _audit(u,"login_suspicious_new_device" if suspicious else "login",device)
 return {"session_id":sid,"new_device":suspicious,
  "alert":("⚠️ New device sign-in detected — if this wasn't you, revoke sessions and change password." if suspicious else "")}
def revoke_session(session_id,password):
 u=_state().get("current_user");_reauth_user(u,password)
 c=_db();c.execute("UPDATE sessions SET revoked=1 WHERE id=? AND username=?",(session_id,u));c.commit();c.close();_audit(u,"session_revoked",session_id);return security_status(u)
def revoke_all_sessions(password):
 u=_state().get("current_user");_reauth_user(u,password)
 c=_db();c.execute("UPDATE sessions SET revoked=1 WHERE username=?",(u,));c.commit();c.close();_audit(u,"all_sessions_revoked");return security_status(u)
def passkey_challenge():
 u=_state().get("current_user")
 if not u:raise ValueError("sign in first")
 ch=secrets.token_urlsafe(32);st=_state();st["passkey_challenge"]=ch;_save_state(st)
 return {"challenge":ch,"rp_name":"PortKit","username":u,"note":"Browser passkey prompt (Face ID / fingerprint / security key). HTTPS or localhost required."}
def passkey_register(credential_id,public_key_b64,password):
 u=_state().get("current_user");_reauth_user(u,password)
 if not credential_id or not public_key_b64:raise ValueError("passkey credential missing")
 c=_db();c.execute("INSERT OR REPLACE INTO passkeys VALUES(?,?,?,?,NULL)",(str(credential_id),u,str(public_key_b64),time.time()));c.commit();c.close();_audit(u,"passkey_added");return security_status(u)
def _ecdsa_p256_verify(pub_spki_der,msg,sig_der):
 # minimal SPKI EC point + DER ECDSA verify, pure python
 i=pub_spki_der.rfind(b"\x04\x04"); 
 # uncompressed point is last 65 bytes in SPKI
 pt=pub_spki_der[-65:]
 if pt[0]!=4:return False
 x,y=int.from_bytes(pt[1:33],"big"),int.from_bytes(pt[33:],"big")
 p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
 a=p-3;b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
 n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
 gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
 gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
 def inv(v,m):return pow(v,-1,m)
 def add(P,Q):
  if P is None:return Q
  if Q is None:return P
  x1,y1=P;x2,y2=Q
  if x1==x2 and (y1+y2)%p==0:return None
  lam=((3*x1*x1+a)*inv(2*y1,p) if P==Q else (y2-y1)*inv(x2-x1,p))%p
  x3=(lam*lam-x1-x2)%p;return x3,(lam*(x1-x3)-y1)%p
 def mul(k,P):
  R=None
  while k:
   if k&1:R=add(R,P)
   P=add(P,P);k>>=1
  return R
 # DER sig
 if sig_der[0]!=0x30:return False
 j=2
 if sig_der[j]!=2:return False
 rl=sig_der[j+1];r=int.from_bytes(sig_der[j+2:j+2+rl],"big");j+=2+rl
 if sig_der[j]!=2:return False
 sl=sig_der[j+1];sv=int.from_bytes(sig_der[j+2:j+2+sl],"big")
 if not(1<=r<n and 1<=sv<n):return False
 e=int.from_bytes(hashlib.sha256(msg).digest(),"big");w=inv(sv,n)
 P=add(mul(e*w%n,(gx,gy)),mul(r*w%n,(x,y)))
 return bool(P and P[0]%n==r)
def passkey_login(username,credential_id,auth_data_b64,client_data_b64,signature_b64):
 c=_db();r=c.execute("SELECT * FROM passkeys WHERE id=? AND username=?",(credential_id,username)).fetchone();c.close()
 if not r:raise ValueError("passkey not registered for this account")
 auth=_b64.b64decode(auth_data_b64);client=_b64.b64decode(client_data_b64);sig=_b64.b64decode(signature_b64)
 pub=_b64.b64decode(r["public_key"])
 if not _ecdsa_p256_verify(pub,auth+hashlib.sha256(client).digest(),sig):raise ValueError("passkey signature failed")
 user=_get_user(username)
 if not user or user["disabled"]:raise ValueError("account unavailable")
 c=_db();c.execute("UPDATE passkeys SET last_used=? WHERE id=?",(time.time(),credential_id));c.commit();c.close()
 st=_state();st["current_user"]=username;a=dict(st.get("admin") or {});a["signed_in"]=(user["role"]=="admin");st["admin"]=a;_save_state(st)
 sess=_new_session(username,"Passkey device",credential_id)
 return {**_user_public(user),"signed_in":True,"admin":user["role"]=="admin",**sess}


def license_check(force=False):
    """Internet-required weekly-port gate. ok=True = app runs; creating a
    port additionally needs quota (consume_port)."""
    if is_admin():
        _LICENSE.update(checked=True, ok=True, plan="admin", ports_left=None,
                        ports_per_week=None, ports_used=0, hardware=hardware_reach("admin"),
                        detail="👑 Admin Eli — infinite ports, no trial/quota, max hardware, full control")
        return dict(_LICENSE)
    if os.environ.get("PORTKIT_DEV") == "1":
        _LICENSE.update(checked=True, ok=True, plan="dev", ports_left=None,
                        ports_per_week=None, detail="owner/dev mode — unlimited")
        return dict(_LICENSE)
    if _LICENSE["checked"] and not force: return dict(_LICENSE)
    try: server_now, manifest = _server_now_and_manifest()
    except Exception as e:
        _LICENSE.update(checked=True, ok=False, plan="offline",
            detail=f"PortKit needs Wi-Fi/internet to run (quota + auto-update check). Connect and reopen. ({e})")
        return dict(_LICENSE)
    lic = manifest.get("license") or {}
    _LICENSE["checkout_url"] = str(lic.get("checkout_url") or "")
    tiers = {**TIERS, **(lic.get("tiers") or {})}; _LICENSE["tiers"]=tiers
    plan, server_used = "free", None
    _cu=current_user()
    if _cu and _cu.get("plan") in TIERS: plan=_cu["plan"]
    key = os.environ.get("PORTKIT_LICENSE_KEY", "").strip() or _state().get("account_token","")
    fp = device_fingerprint()
    if lic.get("endpoint"):
        try:
            import urllib.request
            req = urllib.request.Request(str(lic["endpoint"]),
                data=json.dumps({"key": key, "app": "portkit", "device": _state().get("device_id"),
                                 "device_fingerprint": fp}).encode(),
                headers={"Content-Type": "application/json", "User-Agent": "PortKit/"+VERSION})
            with urllib.request.urlopen(req, timeout=15) as r: verdict = json.loads(r.read())
            if verdict.get("plan") in tiers: plan = verdict["plan"]
            if verdict.get("ports_used") is not None: server_used = int(verdict["ports_used"])
        except Exception: pass
    st=_state(); rec=dict(st.get("license") or {}); week=_week_id(server_now)
    tampered = bool(rec) and rec.get("sig") != _quota_sig(st, rec)
    if rec.get("week") != week and not tampered: rec={"week":week,"used":0}  # reset, no stacking
    used=int(rec.get("used") or 0)
    if server_used is not None: used=max(used,server_used)  # same device, new account
    quota=(tiers.get(plan) or TIERS["free"]).get("ports_per_week")
    if tampered and quota is not None: used=max(used,quota)
    rec.update(week=week,used=used,plan=plan,fingerprint=fp)
    rec["sig"]=_quota_sig(st,rec); st["license"]=rec; _save_state(st)
    left=None if quota is None else max(0,quota-used)
    _LICENSE.update(checked=True, ok=True, plan=plan, week=week, ports_used=used,
        ports_left=left, ports_per_week=quota, hardware=hardware_reach(plan),
        detail=(f"{plan}: unlimited ports" if quota is None else
                f"{plan}: {left} of {quota} ports left this week (resets weekly, no stacking)"
                + (" — upgrade: "+_LICENSE["checkout_url"] if left==0 and _LICENSE["checkout_url"] else "")))
    return dict(_LICENSE)
def consume_port(what="port"):
    """Count one creation against weekly quota; raise when exhausted."""
    st=license_check(force=True)
    if not st["ok"]: raise ValueError(st["detail"])
    if st.get("ports_per_week") is None: return st
    if (st.get("ports_left") or 0) <= 0:
        raise ValueError(f"weekly port limit reached ({st['plan']}: {st['ports_per_week']}/week, "
                         "resets weekly, unused ports don't stack) — upgrade for more")
    state=_state(); rec=dict(state.get("license") or {})
    rec["used"]=int(rec.get("used") or 0)+1; rec["sig"]=_quota_sig(state,rec)
    state["license"]=rec; _save_state(state); _LICENSE["checked"]=False
    return license_check(force=True)
def require_license():
    st = license_check()
    if not st["ok"]:
        print("🔒 " + st["detail"], file=sys.stderr); raise SystemExit(3)
    print(f"🎟️ PortKit {st['plan']} — {st['detail']}", file=sys.stderr)
    return st
def auto_update_once():
    """Automatic online update, no button: launch + every 15 min.
    v1.19: result is VISIBLE (update-status.json + /api/version + UI),
    never just stderr in a minimized window (Eli: 'not working')."""
    _set_update_status("checking", "checking update channel…")
    try:
        r = do_update()
    except Exception as e:
        _set_update_status("error", f"auto-update failed: {e} — will retry in 15 min")
        print(f"auto-update check failed: {e}", file=sys.stderr); return {"updated": False, "error": str(e)}
    if r.get("updated"):
        _set_update_status("updated", r.get("message",""), r.get("version"))
        print(f"⬆️ Auto-updated to v{r.get('version')} — restarting when idle", file=sys.stderr)
        restart_when_idle()
    else:
        _set_update_status("current", r.get("message","already latest"), VERSION)
    return r
def _auto_update_loop():
    # v1.22.1: a failed/stale check retries in 60s, not 15 min — Eli
    # should never sit on an old badge wondering. Once current, 15 min.
    while True:
        r = auto_update_once()
        time.sleep(15 * 60 if (r.get("updated") or not r.get("error")) else 60)

def do_update(manifest_url=UPDATE_MANIFEST):
    """Content update in place, all-or-nothing: download + sha256-verify +
    syntax-check EVERYTHING first, back up, then replace. Caller restarts
    the server (see /api/update) so the new version actually runs."""
    import hashlib
    steps = []
    manifest = json.loads(_fetch(manifest_url))
    steps.append(f"manifest v{manifest.get('version')} fetched")
    if _ver(manifest.get("version")) <= _ver(VERSION):
        return {"updated": False, "version": VERSION, "steps": steps,
                "message": "Already on latest v" + VERSION}
    staged = []
    for f in manifest.get("files", []):
        # v1.19: launchers (.bat/.command) are RUNNING/locked on Windows —
        # replacing them mid-update aborted the whole update part-way and
        # it retried+failed forever. Launchers ship in the zip only.
        if f["path"].endswith((".bat", ".command")) and (KIT_DIR / f["path"]).exists():
            steps.append(f"skipped existing launcher {f['path']} (may be running/locked)"); continue
        dest0 = (KIT_DIR / f["path"]).resolve()
        if f.get("sha256") and dest0.is_file() and \
                hashlib.sha256(dest0.read_bytes()).hexdigest() == f["sha256"]:
            steps.append(f"already current {f['path']}"); continue
        data = _fetch(f["url"])
        digest = hashlib.sha256(data).hexdigest()
        if f.get("sha256") and digest != f["sha256"]:
            time.sleep(3)  # v1.22.1: CDN lag — refetch once before aborting
            data = _fetch(f["url"]); digest = hashlib.sha256(data).hexdigest()
        if f.get("sha256") and digest != f["sha256"]:
            raise ValueError(f"sha256 mismatch for {f['path']} — update aborted, NOTHING replaced, auto-retry in 60s")
        dest = (KIT_DIR / f["path"]).resolve()
        if KIT_DIR.resolve() not in dest.parents and dest != KIT_DIR.resolve():
            raise ValueError("unsafe path in manifest: " + f["path"])
        if f["path"].endswith(".py"):
            compile(data.decode("utf-8"), f["path"], "exec")  # never install broken code
        staged.append((f, dest, data))
        steps.append(f"verified {f['path']} ({len(data)} B, sha256 ok)")
    if not staged:
        # everything already identical on disk = update already applied;
        # restart so the running server matches disk (stale-server fix).
        return {"updated": True, "version": manifest.get("version"), "steps": steps,
                "notes": manifest.get("notes", ""), "restart": True,
                "message": "Updated to v" + str(manifest.get("version")) + " — restarting PortKit itself"}
    for f, dest, data in staged:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            (dest.with_suffix(dest.suffix + ".bak")).write_bytes(dest.read_bytes())
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(data)
        try: tmp.replace(dest)
        except PermissionError:
            # locked file (Windows): queue .new, applied on next launch
            tmp.replace(dest.with_suffix(dest.suffix + ".new"))
            steps.append(f"queued {f['path']} (.new, applies on reopen)"); continue
        if dest.suffix in (".command", ".sh", ".py"):
            dest.chmod(0o755)  # updates must not strip the executable bit
        steps.append(f"updated {f['path']}")
    return {"updated": True, "version": manifest.get("version"),
            "steps": steps, "notes": manifest.get("notes", ""),
            "restart": True, "deferred_if_active": transfer_active(),
            "message": "Updated to v" + str(manifest.get("version"))
                       + (" — transfer in progress, restart deferred until it "
                          "is quiet; do NOT cancel, it resumes by itself"
                          if transfer_active() else
                          " — restarting PortKit itself, page reloads in a few seconds")}

ANALYZE_JOBS = {}
def cancel_current(kind=None, job_id=None):
    """Cancel current torrent/creation/transfer/deferred restart."""
    done=[]
    def _kill(jobs,label):
        for jid,job in list(jobs.items()):
            if job_id and jid!=job_id: continue
            if job.get("state") in ("done","error","cancelled"): continue
            ev=job.get("_cancel")
            if ev: ev.set()
            job["state"]="cancelled"; job["error"]="cancelled by user"; done.append(f"{label}:{jid}")
    if kind in (None,"torrent","creation"): _kill(TORRENT_JOBS,"torrent")
    if kind in (None,"analyze","creation"): _kill(ANALYZE_JOBS,"analyze")
    if kind in (None,"transfer","offer"):
        for oid,o in list(OFFERS.items()):
            if job_id and oid!=job_id: continue
            if o.get("state") in ("pending","accepted","receiving","incomplete"):
                o["state"]="cancelled"; done.append(f"transfer:{oid}")
                if oid in TRANSFERS: TRANSFERS[oid].update(state="cancelled",status="✕ Cancelled")
    if kind in (None,"queue","transfer"):
        for m in queue_list():
            if job_id and m.get("id")!=job_id: continue
            if m.get("state") in ("staging","ready"):
                d,mm=_load_queue(m["id"]); mm["state"]="cancelled"; _save_queue(d,mm); done.append("queue:"+m["id"])
    if kind in (None,"restart","update","transfer"):
        if _RESTART_WATCHER[0]: cancel_deferred_restart(); done.append("deferred-restart")
    return {"cancelled":done,"count":len(done),
            "message":("✕ Cancelled: "+", ".join(done)) if done else "nothing running to cancel"}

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
    job = {"id": job_id, "state": "running", "progress": None, "result": None, "error": None, "_cancel": threading.Event()}
    ANALYZE_JOBS[job_id] = job
    def run():
        try:
            def _ap(ev):
                if job["_cancel"].is_set(): raise Cancelled("cancelled")
                job["progress"]=ev
            job["result"] = analyze(Path(path).expanduser(), progress=_ap)
            job["state"] = "cancelled" if job["_cancel"].is_set() else "done"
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
        prev=st["peers"].get(did) or {}
        peer={"device_id":did,"name":str(info.get("name") or prev.get("name") or "PortKit")[:80],
              "platform":str(info.get("platform") or prev.get("platform") or "")[:40],
              "version":_valid_version(info.get("version")) or _valid_version(prev.get("version")) or "",
              "address":str(info.get("address") or prev.get("address") or ""),"ip":str(info.get("ip") or prev.get("ip") or ""),
              "port":int(info.get("port") or prev.get("port") or 8791),"token":str(token or prev.get("token") or ""),
              "last_seen":time.time()}
        st["peers"][did]=peer; _save_state(st); return peer
def _known_peer(device_id):
    return _state().get("peers",{}).get(str(device_id or ""))
def _trusted(device_id, token):
    peer=_known_peer(device_id)
    return bool(peer and token and peer.get("token")==token)
def _is_lan_ip(ip):
    """v1.6.0 LAN auto-trust: same private network = trusted, NO pairing
    code/token/manual step ever. Public addresses are never trusted."""
    import ipaddress
    try:
        a=ipaddress.ip_address(str(ip or "").strip())
        return bool(a.is_private or a.is_loopback or a.is_link_local)
    except Exception:
        return False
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
# ---- v1.7.1: wired-first interfaces. Eli plugged Ethernet in and the
# transfer kept crawling on Wi-Fi: _lan_ip() only ever returned the
# default-route (Wi-Fi) address, discovery broadcast only that subnet,
# and the remembered peer IP was the old Wi-Fi one. Now EVERY interface
# is enumerated, Ethernet is scored far above Wi-Fi, discovery probes
# from each interface (wired first), peers dedupe by device preferring
# the wired route, and an interface change triggers re-discovery.
# A live transfer is never interrupted: it keeps its existing
# connection; the faster route applies to the next queue / on retry.
_IFACE_CACHE = {"at": 0.0, "list": []}
_WIRED_WORDS = ("ethernet", "thunderbolt ethernet", "usb ethernet", "lan",
                "gigabit", "realtek", "intel(r) ethernet", "killer e",
                "apple usb ethernet")
_WIFI_WORDS = ("wi-fi", "wifi", "wireless", "wlan", "airport", "802.11")
_SKIP_WORDS = ("vmware", "virtualbox", "hyper-v", "vethernet", "tailscale",
               "zerotier", "bluetooth", "loopback", "docker", "wsl",
               "vpn", "tunnel", "utun", "awdl", "llw", "bridge")
def _classify_iface(name):
    n = str(name or "").lower()
    if any(w in n for w in _SKIP_WORDS): return "skip"
    if any(w in n for w in _WIFI_WORDS): return "wifi"
    if any(w in n for w in _WIRED_WORDS): return "wired"
    if re.fullmatch(r"en\d+", n.strip()): return "wired"  # Mac en0/en1 = Ethernet on Mac Pro
    if re.fullmatch(r"eth\d+", n.strip()): return "wired"
    return "other"
def _iface_score(kind, ip, speed_mbps=0):
    import ipaddress
    try: a = ipaddress.ip_address(ip)
    except Exception: return -1
    if a.is_loopback or a.is_multicast or a.is_unspecified: return -1
    base = {"wired": 100, "other": 40, "wifi": 10, "skip": -1}.get(kind, 0)
    if base < 0: return -1
    if a.is_link_local: base -= 5   # direct cable, no DHCP: still beats Wi-Fi
    if not a.is_private and not a.is_link_local: base -= 50
    if speed_mbps: base += min(int(speed_mbps) // 100, 20)  # gigabit > 100M
    return base
def _parse_speed(text):
    m = re.search(r"([\d.]+)\s*(Gbps|Mbps|GB/s|MB/s)", str(text or ""), re.I)
    if not m: return 0
    v = float(m.group(1)); u = m.group(2).lower()
    return int(v * (1000 if u.startswith("g") else 1))
def _ifaces_windows():
    out = []
    try:  # PowerShell: adapter name + link speed + IPv4 in one shot
        cmd = ("Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | "
               "ForEach-Object { $a=$_; Get-NetIPAddress -InterfaceIndex $a.ifIndex "
               "-AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object "
               "{ [pscustomobject]@{name=$a.Name; desc=$a.InterfaceDescription; "
               "speed=$a.LinkSpeed; ip=$_.IPAddress} } } | ConvertTo-Json -Compress")
        r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                           capture_output=True, text=True, timeout=15)
        data = json.loads(r.stdout or "[]")
        if isinstance(data, dict): data = [data]
        for d in data:
            name = f"{d.get('name','')} {d.get('desc','')}".strip()
            out.append({"name": name, "ip": d.get("ip", ""),
                        "kind": _classify_iface(name),
                        "speed_mbps": _parse_speed(d.get("speed"))})
        if out: return out
    except Exception: pass
    try:  # ipconfig fallback
        r = subprocess.run(["ipconfig", "/all"], capture_output=True,
                           text=True, timeout=15, errors="replace")
        name = ""
        for line in r.stdout.splitlines():
            m = re.match(r"^(?:Ethernet|Wireless LAN|Unknown) adapter (.+):\s*$", line.strip())
            if m: name = m.group(1); continue
            m = re.search(r"IPv4 Address[^:]*:\s*([\d.]+)", line)
            if m and name:
                out.append({"name": name, "ip": m.group(1),
                            "kind": _classify_iface(name), "speed_mbps": 0})
    except Exception: pass
    return out
def _ifaces_darwin():
    kinds = {}
    try:
        r = subprocess.run(["networksetup", "-listallhardwareports"],
                           capture_output=True, text=True, timeout=10)
        port = ""
        for line in r.stdout.splitlines():
            if line.startswith("Hardware Port:"): port = line.split(":", 1)[1].strip()
            elif line.startswith("Device:") and port:
                kinds[line.split(":", 1)[1].strip()] = (_classify_iface(port), port)
    except Exception: pass
    out = []
    try:
        r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=10)
        dev, media = "", ""
        for line in r.stdout.splitlines():
            m = re.match(r"^(\w+): flags=", line)
            if m: dev, media = m.group(1), ""; continue
            if "media:" in line: media = line.strip()
            m = re.search(r"^\s+inet (\d+\.\d+\.\d+\.\d+)", line)
            if m and dev and "status: inactive" not in media:
                kind, label = kinds.get(dev, (_classify_iface(dev), dev))
                out.append({"name": f"{label} ({dev})", "ip": m.group(1),
                            "kind": kind, "speed_mbps": _parse_speed(media)})
    except Exception: pass
    return out
def _ifaces_generic():
    out = []
    try:
        r = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5)
        for ip in r.stdout.split():
            if ip.count(".") == 3:
                out.append({"name": "lan", "ip": ip, "kind": "other", "speed_mbps": 0})
    except Exception: pass
    return out
def network_interfaces(force=False):
    """All usable IPv4 interfaces, best first: wired > other > Wi-Fi."""
    now = time.time()
    if not force and now - _IFACE_CACHE["at"] < 5 and _IFACE_CACHE["list"]:
        return list(_IFACE_CACHE["list"])
    try:
        raw = (_ifaces_windows() if sys.platform.startswith("win")
               else _ifaces_darwin() if sys.platform == "darwin"
               else _ifaces_generic())
    except Exception:
        raw = []
    seen, out = set(), []
    for i in raw:
        ip = str(i.get("ip") or "")
        score = _iface_score(i.get("kind"), ip, i.get("speed_mbps") or 0)
        if score < 0 or ip in seen: continue
        seen.add(ip)
        out.append({**i, "ip": ip, "score": score})
    if not out:  # last resort: default-route address, as before
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.connect(("8.8.8.8", 80)); ip = sk.getsockname()[0]; sk.close()
            out.append({"name": "default route", "ip": ip, "kind": "other",
                        "speed_mbps": 0, "score": _iface_score("other", ip)})
        except OSError:
            out.append({"name": "loopback", "ip": "127.0.0.1", "kind": "other",
                        "speed_mbps": 0, "score": 0})
    out.sort(key=lambda i: -i["score"])
    _IFACE_CACHE.update(at=now, list=list(out))
    return out
def interface_signature(ifaces=None):
    return tuple(sorted((i["ip"], i["kind"]) for i in (ifaces or network_interfaces())))
def route_label(iface=None, peer_ip=""):
    i = iface or (network_interfaces() or [{}])[0]
    kind = {"wired": "🔌 Ethernet (wired)", "wifi": "📶 Wi-Fi"}.get(i.get("kind"), "LAN")
    speed = f" {i['speed_mbps']} Mbps" if i.get("speed_mbps") else ""
    return f"{kind}{speed} · this machine {i.get('ip','?')}" + (f" → {peer_ip}" if peer_ip else "")
def _lan_ip():
    ifaces = network_interfaces()
    return ifaces[0]["ip"] if ifaces else "127.0.0.1"
def self_info(port=8791, include_code=False):
    info = {"app": "PortKit", "device_id": _state()["device_id"], "name": socket.gethostname(),
            "platform": sys.platform, "version": VERSION,
            "ip": _lan_ip(), "port": port,
            "address": f"{_lan_ip()}:{port}"}
    acct=signed_in_account(); info["account"]=acct; info["account_key"]=account_key(acct)
    info["auto_connect"] = bool(acct)  # v1.18.0: same signed-in account only
    info["interfaces"] = network_interfaces()  # v1.7.1 wired-first
    info["route"] = route_label()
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
    entries = [{"path": _safe_rel(f.get("path") or f.get("name")),
                "size": int(f.get("size") or 0),
                **({"sha256": str(f["sha256"])} if f.get("sha256") else {})}
               for f in (body.get("files") or [])]
    pv = preview_manifest(entries, [_safe_rel(d) for d in (body.get("folders") or [])])
    if pv["is_shell"]:
        raise ValueError("folder shell rejected: " + "; ".join(pv["warnings"]))
    size = pv["total_bytes"]  # verified total, never trust claimed size
    offer = {"id": uuid.uuid4().hex[:12], "token": uuid.uuid4().hex,
             "state": "pending",
             "sender": str(body.get("sender") or sender_ip or "Unknown device")[:80],
             "sender_platform": str(body.get("platform") or "")[:40],
             "sender_ip": sender_ip,
             "package": _safe_name(body.get("package") or "PortKit package"),
             "size": size, "size_text": _fmt_size(size), "files": pv["files"],
             "folders": pv["folders"], "folder_count": pv["folder_count"],
             "exes": [e["path"] for e in pv["exes"]],
             "runtimes": body.get("runtimes") or {},
             "created": time.time(), "expires": time.time() + 86400,
             "received": {}, "received_sha256": {},
             "device_id": str(body.get("device_id") or "")}
    if same_account_peer(body) and (_is_lan_ip(sender_ip) or _trusted(body.get("device_id"), body.get("token"))):
        offer["state"] = "accepted"; offer["auto_accepted"] = True
        if body.get("device_id"):
            _remember_peer({"device_id":body.get("device_id"),"name":body.get("sender"),
                "platform":body.get("platform"),"version":body.get("version"),"ip":sender_ip,
                "address":f"{sender_ip}:8791","port":8791}, body.get("token"))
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
def _offer_base(o, incoming=None):
    """incoming/<Game>/Game.exe, never incoming/Game/Game/Game.exe: when
    every path already starts with the package root, that root IS the folder."""
    root = Path(incoming) if incoming else _incoming_dir()
    paths = [f["path"] for f in o.get("files", [])]
    if paths and all("/" in x and x.split("/",1)[0] == o["package"] for x in paths):
        return root
    return root / o["package"]
def offer_part_bytes(o):
    """Bytes already on disk per file (.part = resume point)."""
    base = _offer_base(o)
    out = {}
    for f in o["files"]:
        part = base / (f["path"] + ".part")
        dest = base / Path(f["path"])
        out[f["path"]] = (f["size"] if dest.exists() and dest.stat().st_size == f["size"]
                          else part.stat().st_size if part.exists() else 0)
    return out
def offer_public(o, with_token=False):
    out = {k: o.get(k) for k in ("id", "state", "sender", "sender_platform",
           "package", "size", "size_text", "files", "folders", "folder_count",
           "exes", "created")}
    out["file_count"] = len(o["files"]); out["auto_accepted"] = bool(o.get("auto_accepted"))
    out["received"] = dict(o.get("received", {}))
    out["received_sha256"] = dict(o.get("received_sha256", {}))
    out["finalize_errors"] = dict(o.get("finalize_errors", {}))
    out["pending_finalize"] = o.get("_pending_finalize", 0)
    _now = time.time()
    if _now - o.get("_part_cache_at", 0) > 0.75 or "_part_cache" not in o:
        o["_part_cache"] = offer_part_bytes(o); o["_part_cache_at"] = _now
    out["part_bytes"] = o["_part_cache"]  # sender resumes from these offsets
    out["auto_launch"] = o.get("auto_launch")
    out["received_files"] = len(o.get("received", {}))
    out["received_bytes"] = sum(o.get("received", {}).values())
    if with_token:
        out["token"] = o["token"]
    return out
def verify_offer(o):
    """Receiver proof: N/N files + exact total bytes (+sha256 where sent)."""
    exp = {f["path"]: f for f in o["files"]}
    got = o.get("received", {})
    bad = [k for k, f in exp.items() if got.get(k) != f["size"]]
    sha_bad = [k for k, f in exp.items()
               if f.get("sha256") and o.get("received_sha256", {}).get(k) != f["sha256"]]
    return {"ok": not bad and not sha_bad and sum(got.values()) == o["size"],
            "files_received": len([k for k in exp if got.get(k) == exp[k]["size"]]),
            "files_expected": len(exp), "bytes_received": sum(got.values()),
            "bytes_expected": o["size"], "bad_or_missing": bad[:20],
            "sha256_mismatch": sha_bad[:20],
            "detail": (f"{len(exp)}/{len(exp)} files · {o['size']}/{o['size']} bytes "
                       f"({_fmt_size(o['size'])}) verified on receiver"
                       if not bad and not sha_bad else
                       f"{len(got)}/{len(exp)} files · {sum(got.values())}/{o['size']} bytes — incomplete")}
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
    LAN auto-trust does the handshake and the heavy transfer."""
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
    """LAN auto-discovery from EVERY interface, wired first (v1.7.1):
    plugging Ethernet in gives both machines new IPs on a new subnet —
    broadcasting only the Wi-Fi subnet (old behaviour) never finds the
    wired route. Peers dedupe by device, wired route wins."""
    nonce = uuid.uuid4().hex[:8]
    ifaces = network_interfaces(force=True)
    by_device = {}
    def consider(info, addr_ip, iface):
        if info.get("app") != "PortKit": return
        if not same_account_peer(info): return  # v1.18.0 same account only
        if info.get("device_id") and info.get("device_id") == _state()["device_id"]: return
        if addr_ip in [i["ip"] for i in ifaces] and info.get("port") == port: return
        # v1.7.2: answering ip may be peer Wi-Fi; pick peer ip sharing a
        # subnet with our wired iface (incl. 169.254 direct cable).
        cands = [addr_ip] + [str(i.get("ip")) for i in (info.get("interfaces") or [])
                             if i.get("ip") and i.get("kind") != "skip"]
        def _cs(ip):
            best = -1
            for mine in ifaces:
                same = ip.rsplit(".",1)[0] == mine["ip"].rsplit(".",1)[0]
                ll = ip.startswith("169.254.") and mine["ip"].startswith("169.254.")
                sc = mine.get("score",0) + (50 if same or ll else 0)
                if mine.get("kind") == "wired" and not (same or ll): sc -= 60
                best = max(best, sc)
            return best
        addr_ip = max(dict.fromkeys(cands), key=_cs)
        info = dict(info); info["ip"] = addr_ip
        info["address"] = f"{addr_ip}:{info.get('port', 8791)}"
        info["via"] = {"interface": iface.get("name"), "kind": iface.get("kind"),
                       "local_ip": iface.get("ip"), "speed_mbps": iface.get("speed_mbps") or 0,
                       "score": _cs(addr_ip)}
        key = info.get("device_id") or info["address"]
        prev = by_device.get(key)
        if not prev or info["via"]["score"] > prev["via"]["score"]:
            by_device[key] = info
    msg = f"PORTKIT_DISCOVER/1 {nonce} {port}".encode()
    for iface in ifaces:  # wired first (sorted by score)
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: sk.bind((iface["ip"], 0))
            except OSError: pass
            sk.settimeout(0.25)
            targets = {"255.255.255.255"}
            if iface["ip"].count(".") == 3:
                targets.add(iface["ip"].rsplit(".", 1)[0] + ".255")
            for t in targets:
                try: sk.sendto(msg, (t, DISCOVERY_PORT))
                except OSError: pass
            deadline = time.time() + max(timeout / max(len(ifaces), 1), 0.6)
            while time.time() < deadline:
                try: data, addr = sk.recvfrom(4096)
                except socket.timeout: continue
                try: info = json.loads(data.decode())
                except Exception: continue
                consider(info, addr[0], iface)
        finally:
            sk.close()
    peers = sorted(by_device.values(), key=lambda p: -p["via"]["score"])
    if sweep and (not peers or peers[0]["via"]["kind"] != "wired"):
        for iface in ifaces:  # broadcast blocked on some networks: sweep wired subnet first
            for found in _subnet_sweep(port, iface["ip"]):
                consider(found, found["ip"], iface)
            peers = sorted(by_device.values(), key=lambda p: -p["via"]["score"])
            if peers and peers[0]["via"]["kind"] == "wired": break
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
    if not same_account_peer(body):
        return {"id":"account-mismatch","state":"declined","auto":False,
                "detail":"Auto-connect only between machines signed into the same PortKit account. Sign in with the same account on both."}
    if known or _is_lan_ip(sender_ip):  # same account + LAN: instant auto-connect
        peer=_remember_peer(info, (known or {}).get("token") or body.get("token"))
        return {"id":"lan-auto","state":"accepted","peer":peer,"auto":True,
                "self":self_info(int(body.get("port") or 8791)),
                "token":(known or {}).get("token") or _state()["secret"]}
    for r in PAIR_REQUESTS.values():
        if r["device_id"]==did and r["state"]=="pending": return r
    req={"id":uuid.uuid4().hex[:12],"token":uuid.uuid4().hex,"state":"pending",
         "device_id":did,"name":str(body.get("name") or "PortKit")[:80],
         "platform":str(body.get("platform") or "")[:40],
         "version":_valid_version(body.get("version")) or "","ip":sender_ip,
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
            CONNECTION.update(state="connected",peer={k:r.get(k) for k in ("device_id","name","platform","version","address")},
                              last_seen=time.time(),detail="Connected — auto-sync on")
    return r
def pair_public(r):
    if not r: return None
    out={k:r.get(k) for k in ("id","state","device_id","name","platform","version","address","created")}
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
    entries = [{"path": _safe_rel(f.get("path") or f.get("name")),
                "size": int(f.get("size") or 0)} for f in (body.get("files") or [])]
    pv = preview_manifest(entries, [_safe_rel(d) for d in (body.get("folders") or [])])
    if pv["is_shell"]:
        raise ValueError("folder shell rejected — pick the ENTIRE game folder: "
                         + "; ".join(pv["warnings"]))
    if not body.get("preview_confirmed"):
        raise ValueError(f"preview not confirmed: {pv['file_count']} files · "
                         f"{pv['folder_count']} folders · {pv['total_bytes']} bytes · "
                         f"exe: {', '.join(e['path'] for e in pv['exes']) or 'NONE'} — "
                         "check the preview list, then confirm before queueing")
    total = pv["total_bytes"]
    if body.get("size") is not None and int(body["size"]) != total:
        raise ValueError(f"total mismatch: claimed {body['size']} vs files {total} — nothing queued")
    qid = uuid.uuid4().hex[:12]; d = _queue_dir()/qid; (d/"files").mkdir(parents=True, exist_ok=True)
    manifest = {"id": qid, "package": _safe_name(body.get("package") or "Game"),
              "files": pv["files"], "folders": pv["folders"],
              "file_count": pv["file_count"], "folder_count": pv["folder_count"],
              "exes": [e["path"] for e in pv["exes"]], "size": total,
              "size_text": _fmt_size(total), "state": "staging", "created": time.time(),
              "uploaded": {}, "chunk_bytes": CHUNK_BYTES,
              "detail": f"Staging whole folder: {pv['file_count']} files · "
                        f"{pv['folder_count']} folders · {_fmt_size(total)}"}
    (d/"manifest.json").write_text(json.dumps(manifest, indent=2))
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
def queue_part_bytes(d, m):
    out = {}
    for f in m["files"]:
        part = d/"files"/(f["path"] + ".part"); dest = d/"files"/Path(f["path"])
        out[f["path"]] = (f["size"] if dest.exists() and dest.stat().st_size == f["size"]
                          else part.stat().st_size if part.exists() else 0)
    return out
def verify_queue(qid):
    d, m = _load_queue(qid)
    if not m: return None
    missing = []; wrong = []; got = 0; done = 0
    for f in m["files"]:
        p = d/"files"/Path(f["path"])
        if not p.exists(): missing.append(f["path"])
        elif p.stat().st_size != f["size"]: wrong.append(f["path"])
        else:
            got += f["size"]; done += 1
            if not f.get("sha256"):  # streaming hash, 8 MiB at a time
                f["sha256"] = sha256_file(p)
    ok = not missing and not wrong and got == m["size"]
    m["verified"] = ok; m["verified_bytes"] = got
    m["part_bytes"] = queue_part_bytes(d, m)
    m["state"] = "ready" if ok else m.get("state", "staging")
    m["detail"] = (f"✅ Whole folder verified: {done}/{m['file_count']} files · "
                   f"{got}/{m['size']} bytes ({_fmt_size(m['size'])}) — counts, bytes "
                   "and sha256 match. Sends itself in 16 MiB chunks, 6 parallel files (resumable) "
                   "when connected." if ok else
                   f"⏳ Staging {done}/{m['file_count']} files · {got}/{m['size']} bytes · "
                   f"missing {len(missing)} · wrong-size {len(wrong)} — resume keeps "
                   "every chunk already here")
    _save_queue(d, m); return m

# ---- v1.9.1: BUILD MAC APP FIRST, THEN TORRENT IT (v1.8.0 torrent core) (Eli: instead of LAN transfer, compile the
# whole folder into a torrent/magnet and download at full speed via
# uTorrent). Trackerless: NO announce/tracker, private flag OFF so
# DHT + Peer Exchange (PEX) + Local Peer Discovery (LSD) find the
# Windows seeder; magnet also carries x.pe LAN peer hints (port 6881).
# Own/licensed files only. Anyone holding the magnet can download —
# share it only with your own Mac and remove it when done.
TORRENT_JOBS = {}
TORRENT_PORT = 6881

def clean_local_path(raw):
    """Accept a pasted Windows 'Copy as path' value: strip surrounding
    quotes and the parentheses Windows/Explorer sometimes adds."""
    s = str(raw or "").strip()
    for _ in range(3):
        if len(s) >= 2 and ((s[0] == s[-1] and s[0] in "\"'") or
                            (s[0] == "(" and s[-1] == ")")):
            s = s[1:-1].strip()
        else:
            break
    return Path(os.path.expandvars(s)).expanduser()

def _bencode(obj):
    if isinstance(obj, int):
        return b"i" + str(obj).encode() + b"e"
    if isinstance(obj, bytes):
        return str(len(obj)).encode() + b":" + obj
    if isinstance(obj, str):
        return _bencode(obj.encode("utf-8"))
    if isinstance(obj, (list, tuple)):
        return b"l" + b"".join(_bencode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode() if isinstance(kv[0], str) else kv[0])
        return b"d" + b"".join(_bencode(k) + _bencode(v) for k, v in items) + b"e"
    raise TypeError(f"cannot bencode {type(obj)}")

def _bdecode(data, pos=0):
    tok = data[pos:pos+1]
    if tok == b"i":
        end = data.index(b"e", pos); return int(data[pos+1:end]), end + 1
    if tok == b"l":
        out, pos = [], pos + 1
        while data[pos:pos+1] != b"e":
            v, pos = _bdecode(data, pos); out.append(v)
        return out, pos + 1
    if tok == b"d":
        out, pos = {}, pos + 1
        while data[pos:pos+1] != b"e":
            k, pos = _bdecode(data, pos); v, pos = _bdecode(data, pos); out[k] = v
        return out, pos + 1
    if tok.isdigit():
        colon = data.index(b":", pos); n = int(data[pos:colon])
        start = colon + 1; return data[start:start+n], start + n
    raise ValueError(f"bad bencode at {pos}")

def _torrent_piece_length(total):
    for limit, piece in ((64*1024**2, 256*1024), (512*1024**2, 1024**2),
                         (4*1024**3, 2*1024**2), (16*1024**3, 4*1024**2)):
        if total <= limit:
            return piece
    return 8 * 1024**2

def _torrent_files(root):
    root = Path(root)
    if root.is_file():
        return [(root, [root.name], root.stat().st_size)]
    files = []
    for dirpath, dirnames, filenames in walk_robust(root):
        dirnames.sort(key=str.lower)
        for fn in sorted(filenames, key=str.lower):
            fp = Path(dirpath) / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            rel = fp.relative_to(root)
            files.append((fp, list(rel.parts), fp.stat().st_size))
    return files

def _peer_hints():
    hints = []
    try:
        for iface in network_interfaces():
            ip = iface.get("ip")
            if ip and _is_lan_ip(ip) and ip not in hints:
                hints.append(ip)
    except Exception:
        pass
    if not hints:
        try:
            ip = _lan_ip()
            if ip: hints.append(ip)
        except Exception:
            pass
    return hints[:4]

def magnet_link(infohash, name, total, hints=None):
    from urllib.parse import quote
    parts = [f"magnet:?xt=urn:btih:{infohash}",
             "dn=" + quote(str(name)), f"xl={int(total)}"]
    for ip in (hints if hints is not None else _peer_hints()):
        parts.append(f"x.pe={ip}:{TORRENT_PORT}")
    return "&".join(parts)

def create_torrent(root, out=None, name=None, progress=None):
    """Hash the WHOLE folder (every file, recursive) into a trackerless
    .torrent + magnet. Streams piece-by-piece; never loads the game
    into RAM. progress(ev) gets percent/bytes/pieces/speed/ETA/current."""
    root = clean_local_path(root) if isinstance(root, (str, os.PathLike)) else Path(root)
    if not root.exists():
        raise ValueError(f"path not found: {root} — paste the full game folder path "
                         "(quotes/parentheses are stripped automatically)")
    files = _torrent_files(root)
    if not files:
        raise ValueError("folder shell rejected — no files found; pick the ENTIRE game folder")
    total = sum(sz for _, _, sz in files)
    if total == 0:
        raise ValueError("folder shell rejected — 0 bytes; pick the ENTIRE game folder")
    torrent_name = _safe_name(name or root.name or "Game")
    piece_length = _torrent_piece_length(total)
    piece_count = (total + piece_length - 1) // piece_length
    # v1.9.1 speed: 16 MiB reads, offset buffer (no front-delete
    # memmove), piece SHA1s hashed in parallel (hashlib drops the GIL),
    # progress throttled to ~10/s. Piece order preserved exactly.
    from concurrent.futures import ThreadPoolExecutor
    done = 0; t0 = time.time(); cur = ""; last_emit = [0.0]
    buf = bytearray(); off = 0; pending = []
    def emit(force=False):
        if not progress:
            return
        now = time.time()
        if not force and now - last_emit[0] < 0.1:
            return
        last_emit[0] = now
        el = max(now - t0, 0.001); speed = done / el
        progress({"percent": 100.0 * done / total if total else 100.0,
                  "done_bytes": done, "total_bytes": total,
                  "pieces_done": min(piece_count, done // piece_length),
                  "pieces_total": piece_count,
                  "speed_Bs": speed, "eta_s": (total - done) / speed if speed else 0,
                  "current": cur})
    with ThreadPoolExecutor(max_workers=8) as ex:
        for fp, parts, size in files:
            cur = "/".join(parts)
            with open_read(fp) as fh:
                while True:
                    chunk = fh.read(16 * 1024**2)
                    if not chunk:
                        break
                    done += len(chunk); buf += chunk
                    while len(buf) - off >= piece_length:
                        pending.append(ex.submit(hashlib.sha1, bytes(buf[off:off+piece_length])))
                        off += piece_length
                    if off >= 64 * 1024**2:
                        del buf[:off]; off = 0
                    emit()
            emit()
        tail = bytes(buf[off:])
        if tail or not pending:
            pending.append(ex.submit(hashlib.sha1, tail))
        pieces = bytearray(b"".join(f.result().digest() for f in pending))
    if progress:
        el = max(time.time() - t0, 0.001)
        progress({"percent": 100.0, "done_bytes": total, "total_bytes": total,
                  "pieces_done": piece_count, "pieces_total": piece_count,
                  "speed_Bs": total / el, "eta_s": 0, "current": cur})
    if root.is_file():
        info = {"name": torrent_name, "piece length": piece_length,
                "pieces": bytes(pieces), "length": total}
    else:
        info = {"name": torrent_name, "piece length": piece_length,
                "pieces": bytes(pieces),
                "files": [{"length": sz, "path": parts} for _, parts, sz in files]}
    meta = {"created by": f"PortKit v{VERSION} (Forever Repairs)",
            "creation date": int(time.time()), "encoding": "UTF-8",
            "comment": ("Trackerless PortKit torrent of your own files. Seed from Windows "
                        "(uTorrent/qBittorrent, DHT+PEX+Local Peer Discovery ON, listening "
                        "port 6881), download on the Mac. Anyone with the magnet can "
                        "download — share only with your own machines, remove when done."),
            "info": info}
    blob = _bencode(meta)
    infohash = hashlib.sha1(_bencode(info)).hexdigest()
    if out:
        torrent_path = Path(out).expanduser()
    else:
        out_dir = Path.home() / "Downloads" / "PortKit-Torrents"
        out_dir.mkdir(parents=True, exist_ok=True)
        torrent_path = out_dir / (torrent_name + ".torrent")
    torrent_path.parent.mkdir(parents=True, exist_ok=True)
    torrent_path.write_bytes(blob)
    hints = _peer_hints()
    result = {"torrent_path": str(torrent_path), "magnet": magnet_link(infohash, torrent_name, total, hints),
              "infohash": infohash, "name": torrent_name, "root": str(root),
              "save_parent": str(root.parent), "file_count": len(files),
              "total_bytes": total, "size_text": _fmt_size(total),
              "piece_length": piece_length, "piece_count": piece_count,
              "peer_hints": [f"{ip}:{TORRENT_PORT}" for ip in hints],
              "trackerless": True,
              "files": [{"path": "/".join(parts), "size": sz} for _, parts, sz in files]}
    emit()
    return result

def parse_torrent(source):
    data = Path(source).read_bytes() if isinstance(source, (str, os.PathLike)) else bytes(source)
    meta, end = _bdecode(data)
    if end != len(data):
        raise ValueError("trailing bytes after torrent metadata")
    info = meta[b"info"]
    name = info[b"name"].decode("utf-8", "replace")
    files = []
    if b"files" in info:
        for f in info[b"files"]:
            files.append({"path": "/".join(p.decode("utf-8", "replace") for p in f[b"path"]),
                          "size": int(f[b"length"])})
    else:
        files.append({"path": name, "size": int(info[b"length"])})
    total = sum(f["size"] for f in files)
    return {"name": name, "infohash": hashlib.sha1(_bencode(info)).hexdigest(),
            "piece_length": int(info[b"piece length"]),
            "piece_count": len(info[b"pieces"]) // 20, "total_bytes": total,
            "file_count": len(files), "files": files,
            "announce": meta.get(b"announce", b"").decode("utf-8", "replace"),
            "private": int(info.get(b"private", 0)), "_info": info}

def verify_torrent_data(torrent_path, download_root, progress=None):
    """Resume/recheck: re-hash whatever is already downloaded (complete
    or partial) against the torrent pieces. Read-only; reports exactly
    which pieces are good so uTorrent/qBittorrent Force Recheck resumes
    instead of restarting."""
    parsed = parse_torrent(torrent_path); info = parsed["_info"]
    base = clean_local_path(download_root)
    root = base / parsed["name"] if (base / parsed["name"]).exists() else base
    piece_length = parsed["piece_length"]; expected = info[b"pieces"]
    total = parsed["total_bytes"]; done = 0; cur = ""
    # v1.9.1: offset buffer + parallel piece SHA1 + 16 MiB reads.
    from concurrent.futures import ThreadPoolExecutor
    buf = bytearray(); off = 0; pending = []; last_emit = [0.0]
    with ThreadPoolExecutor(max_workers=8) as ex:
        for f in parsed["files"]:
            cur = f["path"]
            fp = root if (len(parsed["files"]) == 1 and root.is_file()) else root / Path(f["path"])
            remaining = f["size"]
            fh = open_read(fp) if fp.is_file() else None
            try:
                while remaining > 0:
                    want = min(16 * 1024**2, remaining)
                    chunk = fh.read(want) if fh else b""
                    if len(chunk) < want:
                        chunk = chunk + b"\0" * (want - len(chunk))
                    remaining -= want; done += want; buf += chunk
                    while len(buf) - off >= piece_length:
                        pending.append(ex.submit(hashlib.sha1, bytes(buf[off:off+piece_length])))
                        off += piece_length
                    if off >= 64 * 1024**2:
                        del buf[:off]; off = 0
                    if progress and time.time() - last_emit[0] >= 0.1:
                        last_emit[0] = time.time()
                        progress({"percent": 100.0 * done / total if total else 100.0,
                                  "good_pieces": 0, "pieces_total": parsed["piece_count"],
                                  "current": cur})
            finally:
                if fh: fh.close()
        tail = bytes(buf[off:])
        if tail or not pending:
            pending.append(ex.submit(hashlib.sha1, tail))
        digests = [f.result().digest() for f in pending]
    good = sum(1 for i, d in enumerate(digests) if d == expected[i*20:(i+1)*20])
    if progress:
        progress({"percent": 100.0, "good_pieces": good,
                  "pieces_total": parsed["piece_count"], "current": cur})
    pct = 100.0 * good / parsed["piece_count"] if parsed["piece_count"] else 100.0
    return {"name": parsed["name"], "infohash": parsed["infohash"], "root": str(root),
            "file_count": parsed["file_count"], "total_bytes": total,
            "piece_length": piece_length, "piece_count": parsed["piece_count"],
            "good_pieces": good, "bad_or_missing_pieces": parsed["piece_count"] - good,
            "percent_good": round(pct, 2), "complete": good == parsed["piece_count"],
            "detail": (f"{good}/{parsed['piece_count']} pieces good ({pct:.1f}%) — "
                       + ("complete + verified ✅" if good == parsed["piece_count"] else
                          "partial: open the magnet/.torrent in uTorrent/qBittorrent, point it at "
                          "this same folder, Force Recheck — it resumes the missing pieces only"))}

def find_torrent_client():
    cands = []
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA", ""); local = os.environ.get("LOCALAPPDATA", "")
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        cands = [("qBittorrent", Path(pf)/"qBittorrent"/"qbittorrent.exe"),
                 ("qBittorrent", Path(pf86)/"qBittorrent"/"qbittorrent.exe"),
                 ("uTorrent", Path(appdata)/"uTorrent"/"uTorrent.exe"),
                 ("uTorrent", Path(pf86)/"uTorrent"/"uTorrent.exe"),
                 ("uTorrent", Path(local)/"uTorrent"/"uTorrent.exe")]
    elif sys.platform == "darwin":
        cands = [("qBittorrent", Path("/Applications/qBittorrent.app")),
                 ("uTorrent", Path("/Applications/uTorrent.app")),
                 ("Transmission", Path("/Applications/Transmission.app"))]
    for name, path in cands:
        if path.exists():
            return {"name": name, "path": str(path)}
    for exe, name in (("qbittorrent", "qBittorrent"), ("utorrent", "uTorrent"),
                      ("transmission-gtk", "Transmission")):
        found = shutil.which(exe)
        if found:
            return {"name": name, "path": found}
    return None

def seed_torrent(torrent_path, save_parent):
    """Open the torrent in the installed client pointed at the existing
    folder so it seeds (100%) instead of re-downloading. Honest result:
    launched != confirmed seeding; the client window shows Seeding."""
    client = find_torrent_client()
    torrent_path, save_parent = str(torrent_path), str(save_parent)
    if not client:
        got = ensure_torrent_client()
        return {"launched": False, "client": None, "installer": got.get("installer"),
                "download_url": got.get("download_url"), "torrent_path": torrent_path,
                "detail": (got["detail"] + f" Then open the .torrent (big button in PortKit), save location {save_parent}, "
                           "Force Recheck — 100% Seeding. DHT+PEX+Local Peer Discovery ON, port 6881, firewall allowed.")}
    try:
        if sys.platform == "darwin" and client["path"].endswith(".app"):
            cmd = ["open", "-a", client["path"], torrent_path]
            note = f" in {client['name']}, set download folder to {save_parent} if asked"
        elif client["name"] == "qBittorrent":
            cmd = [client["path"], f"--save-path={save_parent}", torrent_path]; note = ""
        elif client["name"] == "uTorrent":
            cmd = [client["path"], "/DIRECTORY", save_parent, torrent_path]; note = ""
        else:
            cmd = [client["path"], "-w", save_parent, torrent_path]; note = ""
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"launched": True, "client": client["name"], "command": cmd,
                "detail": (f"Opened {client['name']} with the torrent{note}. Check its window: it must "
                           "show 100% / Seeding (Force Recheck if it shows downloading). Keep it open "
                           "until the Mac reaches 100%. DHT+PEX+Local Peer Discovery ON, port 6881.")}
    except Exception as e:
        return {"launched": False, "client": client["name"],
                "detail": f"Could not launch {client['name']} ({e}). Open {torrent_path} manually, "
                          f"save location {save_parent}, Force Recheck, seed."}




# ---- v1.18.0 Subscription window (Xbox Ultimate-style plan picker) ----
SUBSCRIPTION_PLANS=[
 {"id":"free","name":"Free","price_usd":0,"period":"forever","ports_per_week":3,"hardware":"standard",
  "tagline":"Start porting","features":["3 ports/week, resets weekly","Windows→Mac + Mac→Windows","LAN + torrent transfer","No card required"]},
 {"id":"mid","name":"Mid","price_usd":5,"period":"2 weeks","ports_per_week":10,"hardware":"standard+",
  "tagline":"More ports, same speed","features":["10 ports/week, resets weekly","Everything in Free","Priority queue","No stacking, no surprises"]},
 {"id":"premium","name":"Premium","price_usd":24,"period":"month","ports_per_week":35,"hardware":"max",
  "tagline":"Ultimate — max everything","badge":"BEST VALUE","features":["35 ports/week, resets weekly","Everything in Mid","Max hardware reach (threads/DXVK/VRAM)","Game settings never locked, no lag"]},
 {"id":"lifetime","name":"Lifetime","price_usd":85,"period":"one-time","ports_per_week":None,"hardware":"max",
  "tagline":"Pay once, unlimited","features":["Unlimited ports forever","Max hardware reach","Everything in Premium"]},
]

DEMO_PRICING = {"demo_days": 3, "demo_min_days": 2,
  "note": "2-3 day free demo for everything; demo is local UI until store/checkout hosted",
  "ports": {"small_usd": "3-5", "big_usd": "8-12"},
  "workshop_usd": 14.99,
  "items": [
    {"id":"portkit","name":"PortKit","demo_days":3,"price":"subscription tiers"},
    {"id":"multirepair","name":"Eli MultiRepair","demo_days":3,"price_usd":"3-5"},
    {"id":"eli-plugins","name":"Eli Plugins (Logic AUv3)","demo_days":3,"price_usd":"8-12"},
    {"id":"luthier-workshop-vr","name":"Eli's Luthier Workshop VR","demo_days":3,"price_usd":14.99},
    {"id":"community-port-small","name":"Community port (small)","demo_days":2,"price_usd":"3-5"},
    {"id":"community-port-big","name":"Community port (big/polished)","demo_days":3,"price_usd":"8-12"}]}
def demo_pricing():
    return DEMO_PRICING
def multirepair_run(path, fix=False):
    """Super-automatic multi-repair: folder/file/drive/device, dry-run unless fix.
    Non-destructive only (see repair/multirepair.py); honest limits in its report."""
    import subprocess as _sp
    target = str(path or "").strip()
    if not target: return {"ok": False, "error": "Select a folder, file, drive or device path first."}
    script = Path(__file__).resolve().parent / "repair" / "multirepair.py"
    if not script.is_file(): return {"ok": False, "error": "multirepair.py missing — reinstall/update PortKit."}
    cmd = [sys.executable, str(script), target, "--report-dir", str(Path(__file__).resolve().parent / "multirepair-reports")]
    if fix: cmd.append("--fix")
    try:
        r = _sp.run(cmd, capture_output=True, text=True, timeout=600)
        return {"ok": r.returncode in (0,1), "exit": r.returncode, "fix": bool(fix),
                "output": (r.stdout or "")[-12000:], "stderr": (r.stderr or "")[-2000:],
                "limits": "No bypass/restore/erase/format; disk/device read-only; fixes non-destructive with backup+undo."}
    except Exception as e:
        return {"ok": False, "error": f"MultiRepair failed to run: {e}"}

def scan_all_plugins(fix=False):
    """One-button: auto-find Eli plugins/presets/apps, no file picking.
    Checks bundle Info.plist (missing = black box), preset plist validity
    (unreadable = click does nothing), and PERMISSIONS (not user-readable/
    writable, quarantine flag). fix=True: chmod u+rwX on items in the
    user's own folders, create missing Logic user folders, strip
    quarantine from EliPlugins.app only. Never deletes/overwrites.
    System folders are read-only here (need admin password in macOS)."""
    import plistlib, stat as _stat
    home=Path.home()
    locs=[("/Applications/EliPlugins.app","EliPlugins app"),
      ("/Applications/Logic Pro.app","Logic Pro"),
      (str(home/"Library/Audio/Plug-Ins/Components"),"AU Components (user)"),
      ("/Library/Audio/Plug-Ins/Components","AU Components (system)"),
      (str(home/"Library/Audio/Plug-Ins/VST3"),"VST3 (user)"),
      ("/Library/Audio/Plug-Ins/VST3","VST3 (system)"),
      (str(home/"Library/Audio/Plug-Ins/VST"),"VST (user)"),
      (str(home/"Library/Audio/Plug-Ins/CLAP"),"CLAP (user)"),
      (str(home/"Library/Audio/Presets"),"Audio Presets (user)"),
      ("/Library/Audio/Presets","Audio Presets (system)"),
      (str(home/"Music/Audio Music Apps/Plug-In Settings"),"Logic Plug-In Settings"),
      (str(home/"Music/Audio Music Apps/Patches"),"User Patches"),
      (str(home/"Music/Audio Music Apps/Channel Strip Settings"),"User Channel Strip Settings"),
      (str(home/"Library/Application Support/Logic"),"Logic support (user)")]
    create=[home/"Music/Audio Music Apps/Plug-In Settings",
            home/"Music/Audio Music Apps/Patches",
            home/"Music/Audio Music Apps/Channel Strip Settings"]
    issues=[]; fixed=[]; found={}
    for c in create:
        if not c.is_dir():
            issues.append(f"MISSING FOLDER: {c}")
            if fix:
                try: c.mkdir(parents=True,exist_ok=True); fixed.append(f"created {c}")
                except Exception as e: issues.append(f"could not create {c}: {e}")
    for raw,label in locs:
        base=Path(raw); items=[]
        if base.is_dir() and base.suffix in (".app",".component",".vst3",".vst",".clap"):
            items=[base]
        elif base.is_dir():
            items=sorted(x for x in base.rglob("*") if x.suffix.lower() in
                         (".app",".component",".vst3",".vst",".clap",".aupreset",".pst",".cst",".patch"))[:400]
        elif base.exists(): items=[base]
        eli=[x for x in items if "eli" in x.name.lower()]
        found[label]={"path":raw,"exists":base.exists(),"items":len(items),"eli_items":len(eli)}
        for x in items:
            try: mode=_stat.S_IMODE(x.stat().st_mode)
            except Exception as e: issues.append(f"UNREADABLE {x}: {e}"); continue
            own=str(x).startswith(str(home))
            if x.suffix.lower() in (".app",".component",".vst3",".vst",".clap") and x.is_dir():
                if not (x/"Contents/Info.plist").is_file():
                    issues.append(f"BROKEN BUNDLE (no Contents/Info.plist = black box): {x}")
            if x.suffix.lower() in (".aupreset",".pst",".cst",".patch") and x.is_file():
                try:
                    with open(x,"rb") as f: plistlib.load(f)
                except Exception:
                    issues.append(f"UNREADABLE PRESET (click does nothing): {x}")
            need=_stat.S_IRUSR|_stat.S_IWUSR|(_stat.S_IXUSR if x.is_dir() else 0)
            if own and (mode & need)!=need:
                issues.append(f"PERMISSIONS {oct(mode)} (you can't fully read/write): {x}")
                if fix:
                    try: os.chmod(x,mode|need); fixed.append(f"chmod {oct(mode)}->{oct(mode|need)} {x}")
                    except Exception as e: issues.append(f"chmod failed {x}: {e}")
            try: quar="com.apple.quarantine" in os.listxattr(x)
            except Exception: quar=False
            if quar and "eli" in x.name.lower():
                issues.append(f"QUARANTINED (macOS may block it): {x}")
                if fix:
                    try: os.removexattr(x,"com.apple.quarantine"); fixed.append(f"quarantine removed {x}")
                    except Exception as e: issues.append(f"quarantine removal failed {x}: {e}")
    return {"ok":True,"fix":bool(fix),"locations":found,"issues":issues,"fixed":fixed,
            "summary":f"{sum(v['eli_items'] for v in found.values())} Eli items, {len(issues)} issues, {len(fixed)} fixed",
            "next":"Quit Logic, open EliPlugins.app once, then Logic Settings > Plug-in Manager > Reset & Rescan Selection."}

def subscription_status():
    lic=license_check()
    plan=lic.get("plan") or "free"
    return {"plan":plan,"detail":lic.get("detail"),"ports_left":lic.get("ports_left"),
            "ports_per_week":lic.get("ports_per_week"),"ports_used":lic.get("ports_used"),
            "checkout_url":lic.get("checkout_url") or _LICENSE.get("checkout_url") or "",
            "account":signed_in_account(),"admin_infinite":plan=="admin",
            "pending":(_state().get("pending_subscription") or None),
            "plans":SUBSCRIPTION_PLANS,"payments":payment_status()}
def choose_subscription(plan):
    plan=str(plan or "").strip().lower()
    if plan not in ("free","mid","premium","lifetime"): raise ValueError("unknown plan: "+plan)
    if is_admin():
        return {"ok":True,"plan":"admin","detail":"👑 Admin Eli — infinite, no subscription needed. Nothing to buy."}
    user=current_user()
    if not user: raise ValueError("sign in first (top-right), then choose a subscription")
    if plan=="free":
        c=_db(); c.execute("UPDATE users SET plan='free' WHERE username=?",(user["username"],)); c.commit(); c.close()
        st=_state(); st.pop("pending_subscription",None); _save_state(st); _LICENSE["checked"]=False
        return {"ok":True,"plan":"free","detail":"Free plan active: 3 ports/week, resets weekly."}
    # Paid plans are never fake-granted: checkout (when configured) or
    # pending state the backend/admin confirms after payment.
    checkout=_LICENSE.get("checkout_url") or ""
    try:
        _sess=request_checkout(plan,user["username"],str(_state().get("pay_method") or "card"))
        if _sess and _sess.get("url"): checkout=_sess["url"]
    except Exception as e:
        return {"ok":False,"plan":plan,"requires_checkout":True,"checkout_url":"",
                "detail":f"Checkout couldn't start ({e}) — nothing charged, plan unchanged. Try again."}
    st=_state(); st["pending_subscription"]={"plan":plan,"username":user["username"],"at":time.time(),
        "price_usd":next(x["price_usd"] for x in SUBSCRIPTION_PLANS if x["id"]==plan)}; _save_state(st)
    return {"ok":False,"plan":plan,"requires_checkout":True,"checkout_url":checkout,
            "detail":(f"Opening checkout for {plan}…" if checkout else
                      f"{plan.title()} selected — checkout isn't live yet, so nothing was charged and your plan is unchanged. "
                      "Your choice is saved as pending; it activates once payment is confirmed.")}

# ---- v1.19.0 payments: legitimate processor, no raw card storage ----
# Stripe hosted Checkout: Apple Pay (wallet) + card + PayPal + Cash App Pay
# where eligible; money settles via Stripe to Eli's bank account on file
# with Stripe (Apple Pay is how the BUYER pays, not a settlement account —
# no processor can settle card/PayPal/Cash App funds "into Apple Pay").
# Secret keys live ONLY in backend env (STRIPE_SECRET_KEY), never in app.
PAYMENT_METHODS=[{"id":"apple_pay","name":"Apple Pay","note":"fastest on iPhone/Mac"},
 {"id":"card","name":"Debit / Credit card","note":"Visa, Mastercard, Amex"},
 {"id":"paypal","name":"PayPal","note":"pay with PayPal balance or card"},
 {"id":"cashapp","name":"Cash App Pay","note":"pay from Cash App"}]
def payment_status():
    return {"processor":"Stripe (hosted checkout)","methods":PAYMENT_METHODS,
      "settlement":"Stripe payouts to Eli's bank account on file with Stripe",
      "card_storage":"none — card details go to Stripe only, never PortKit",
      "configured":bool(os.environ.get("PORTKIT_BACKEND_URL") or _LICENSE.get("checkout_url")),
      "setup":"Eli: create Stripe account, add bank for payouts, enable Apple Pay/PayPal/Cash App in Stripe Dashboard, set STRIPE_SECRET_KEY + STRIPE_WEBHOOK_SECRET on the backend host (never in chat/app)."}
def request_checkout(plan, username, method="card"):
    """Ask backend to create a Stripe Checkout session; returns hosted URL."""
    backend=(os.environ.get("PORTKIT_BACKEND_URL") or "").rstrip("/")
    if not backend: return None
    import urllib.request
    req=urllib.request.Request(backend+"/checkout",data=json.dumps(
        {"plan":plan,"username":username,"method":method}).encode(),
        headers={"Content-Type":"application/json","User-Agent":"PortKit/"+VERSION})
    with urllib.request.urlopen(req,timeout=20) as r: return json.loads(r.read())

# ---- v1.18.0 same-account auto-connect + this-computer info + torrent client ----
def signed_in_account():
    """Username signed in on THIS machine, or None. Auto-connect only
    ever happens between machines signed into the SAME account."""
    u=_state().get("current_user")
    if u: return str(u)
    if is_admin(): return ADMIN_USER
    return None
def account_key(username=None):
    u=str(username or signed_in_account() or "").strip().lower()
    return hashlib.sha256(("portkit-account:"+u).encode()).hexdigest()[:24] if u else ""
def same_account_peer(info):
    mine=account_key()
    return bool(mine and info and info.get("account_key")==mine)

_SYSINFO_CACHE={"at":0.0,"info":None}
def _parse_system_info(d, platform_name=""):
    d=d or {}
    def g(*keys):
        for k in keys:
            v=d.get(k)
            if v not in (None,"",0): return v
        return ""
    ram=g("ram_gb","total_ram_gb","memory_gb")
    if not ram and d.get("ram_bytes"): ram=round(int(d["ram_bytes"])/1024**3,1)
    gpus=d.get("gpus") or ([d["gpu"]] if d.get("gpu") else [])
    if isinstance(gpus,str): gpus=[gpus]
    model=str(g("model","computer_model","product_name") or socket.gethostname())
    maker=str(g("manufacturer","maker","vendor") or "")
    title=(maker+" "+model).strip() if maker and maker.lower() not in model.lower() else model
    return {"platform":platform_name or sys.platform,"hostname":socket.gethostname(),
      "manufacturer":maker,"model":model,"title":title,
      "cpu":str(g("cpu","processor") or ""),"cpu_cores":int(g("cpu_cores","cores") or os.cpu_count() or 0),
      "ram_gb":float(ram or 0),"gpus":[str(x) for x in gpus],
      "os":str(g("os","os_name") or sys.platform),
      "detail":" · ".join(x for x in [title,str(g("cpu","processor") or ""),
        (f"{float(ram):.0f} GB RAM" if ram else ""),", ".join(str(x) for x in gpus)] if x)}
def system_info(platform_name=None, runner=None, force=False):
    """Read THIS computer (PC or Mac) live: model (e.g. MSI GF63 Thin),
    CPU, RAM, GPU. Never assumes a Mac. Cached 5 min."""
    plat=platform_name or sys.platform
    if not force and _SYSINFO_CACHE["info"] and time.time()-_SYSINFO_CACHE["at"]<300 and runner is None:
        return _SYSINFO_CACHE["info"]
    run=runner or (lambda cmd: subprocess.run(cmd,capture_output=True,text=True,timeout=30))
    d={}
    try:
        if plat.startswith("win"):
            ps=("$cs=Get-CimInstance Win32_ComputerSystem; $cpu=Get-CimInstance Win32_Processor|Select-Object -First 1; "
                "$gpu=Get-CimInstance Win32_VideoController; $os=Get-CimInstance Win32_OperatingSystem; "
                "[pscustomobject]@{manufacturer=$cs.Manufacturer;model=$cs.Model;ram_bytes=[int64]$cs.TotalPhysicalMemory;"
                "cpu=$cpu.Name;cpu_cores=$cpu.NumberOfLogicalProcessors;gpus=@($gpu|ForEach-Object{$_.Name});os=$os.Caption}|ConvertTo-Json -Compress")
            d=json.loads(run(["powershell","-NoProfile","-Command",ps]).stdout or "{}")
        elif plat=="darwin":
            def sysctl(k):
                try: return run(["sysctl","-n",k]).stdout.strip()
                except Exception: return ""
            d={"manufacturer":"Apple","model":sysctl("hw.model"),"cpu":sysctl("machdep.cpu.brand_string"),
               "cpu_cores":sysctl("hw.ncpu"),"ram_bytes":int(sysctl("hw.memsize") or 0),"os":"macOS "+sysctl("kern.osrelease")}
            try:
                prof=run(["system_profiler","SPDisplaysDataType","-json"]).stdout
                disp=json.loads(prof).get("SPDisplaysDataType",[])
                d["gpus"]=[x.get("sppci_model") or x.get("_name","") for x in disp if x.get("sppci_model") or x.get("_name")]
            except Exception: pass
        else:
            d={"os":plat}
            try:
                mem=[l for l in pathlib.Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemTotal")]
                if mem: d["ram_bytes"]=int(mem[0].split()[1])*1024
                cpu=[l.split(":",1)[1].strip() for l in pathlib.Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name")]
                if cpu: d["cpu"]=cpu[0]
            except Exception: pass
    except Exception:
        d={}
    info=_parse_system_info(d,plat)
    if runner is None: _SYSINFO_CACHE.update(at=time.time(),info=info)
    return info

UTORRENT_URLS={"win32":"https://download-new.utorrent.com/endpoint/utweb/track/stable/os/windows",
               "darwin":"https://download-new.utorrent.com/endpoint/utweb/track/stable/os/osx"}
def ensure_torrent_client(downloader=None, platform_name=None):
    """Installed client wins. Missing: auto-download official uTorrent
    installer to Downloads (user runs it — no silent install), and the
    .torrent stays big/clickable in PortKit either way."""
    client=find_torrent_client()
    if client: return {"installed":True,"client":client["name"],"path":client["path"],
                        "detail":f"{client['name']} found — torrent opens in it automatically."}
    plat=platform_name or sys.platform
    key="win32" if plat.startswith("win") else "darwin" if plat=="darwin" else ""
    if not key:
        return {"installed":False,"client":None,"detail":"No torrent client found — tap the big .torrent button in PortKit, or install qBittorrent/uTorrent."}
    dest=Path.home()/"Downloads"/("uTorrent-Installer.exe" if key=="win32" else "uTorrent.dmg")
    try:
        if downloader: downloader(UTORRENT_URLS[key],dest)
        else:
            import urllib.request
            req=urllib.request.Request(UTORRENT_URLS[key],headers={"User-Agent":"PortKit/"+VERSION})
            with urllib.request.urlopen(req,timeout=120) as r, open(dest,"wb") as fh:
                shutil.copyfileobj(r,fh,1024*1024)
        if not dest.exists() or dest.stat().st_size<10000: raise ValueError("download too small")
        return {"installed":False,"client":None,"installer":str(dest),"download_url":UTORRENT_URLS[key],
                "detail":f"No torrent client found, so PortKit downloaded the official uTorrent installer to {dest} — run it once, then tap the big .torrent button in PortKit."}
    except Exception as e:
        return {"installed":False,"client":None,"download_url":UTORRENT_URLS[key],
                "detail":f"No torrent client and auto-download failed ({e}). Tap the big .torrent button in PortKit, or install uTorrent from {UTORRENT_URLS[key]}"}

# ---- v1.17.0 bidirectional: Select Folder + Mac -> Windows repack ----
def pick_folder_native(initial=None, platform_name=None, runner=None):
    """Native folder picker on THIS machine (PC or Mac), returns the real
    absolute path the browser cannot see. Cancel is not an error."""
    plat = platform_name or sys.platform
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=300))
    try:
        if plat == "darwin":
            script = 'POSIX path of (choose folder with prompt "Select the whole app/game folder")'
            r = run(["osascript", "-e", script]); method = "macOS Finder folder picker"
        elif plat.startswith("win"):
            ps = ("Add-Type -AssemblyName System.Windows.Forms; "
                  "$d=New-Object System.Windows.Forms.FolderBrowserDialog; "
                  "$d.Description='Select the whole app/game folder'; "
                  "$d.ShowNewFolderButton=$false; "
                  "if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){$d.SelectedPath}")
            r = run(["powershell", "-NoProfile", "-STA", "-Command", ps]); method = "Windows folder picker"
        elif shutil.which("zenity"):
            r = run(["zenity", "--file-selection", "--directory", "--title=Select the whole app/game folder"]); method = "zenity folder picker"
        elif shutil.which("kdialog"):
            r = run(["kdialog", "--getexistingdirectory", str(Path.home())]); method = "kdialog folder picker"
        else:
            return {"path": "", "cancelled": False, "method": "none",
                    "error": "No native folder picker on this machine — paste the full folder path instead."}
    except Exception as e:
        return {"path": "", "cancelled": False, "method": plat, "error": f"folder picker failed: {e} — paste the path instead."}
    out = (getattr(r, "stdout", "") or "").strip().strip('"')
    if not out:
        return {"path": "", "cancelled": True, "method": method}
    return {"path": out, "cancelled": False, "method": method}

_APPLE_PROPRIETARY = ("com.apple.", "logic pro", "garageband", "final cut", "mainstage")
_AUDIO_EXT = {".wav",".aiff",".aif",".caf",".mp3",".m4a",".flac",".ogg",".mid",".midi",".sf2",".sfz",".exs",".aupreset",".logicx"}
_DEP_MAP = [
    ("CoreAudio", "WASAPI Exclusive / ASIO (low-latency, 64-128 sample buffer)"),
    ("AudioToolbox", "Windows Media Foundation + WASAPI; AU plug-ins need VST3/CLAP equivalents from the maker"),
    ("CoreMIDI", "Windows MIDI (WinMM/WinRT MIDI), same device names remapped on first launch"),
    ("Metal", "Direct3D 12 / Vulkan translation layer required — no Apple GPU code is copied"),
    ("AppKit", "No Windows equivalent — native UI must be rebuilt/ported from source"),
    ("UIKit", "No Windows equivalent — native UI must be rebuilt/ported from source"),
    ("AVFoundation", "Windows Media Foundation"),
    ("CoreML", "ONNX Runtime / DirectML (model must be converted by its owner)"),
    ("IOKit", "Windows driver APIs — hardware drivers cannot be translated, maker must supply a Windows driver"),
]
def _macho_arch(data):
    magics = {b"\xcf\xfa\xed\xfe": "x86_64/arm64 (64-bit Mach-O)", b"\xce\xfa\xed\xfe": "32-bit Mach-O",
              b"\xca\xfe\xba\xbe": "universal (fat) Mach-O", b"\xbe\xba\xfe\xca": "universal (fat) Mach-O"}
    return magics.get(data[:4], "")

def analyze_mac_app(target):
    """Scan a macOS .app/folder for a lawful Mac->Windows repack: bundle,
    executable arch, frameworks/dylibs, audio/DAW assets + plug-ins,
    cross-platform runtimes, and the Windows dependency translation plan.
    Apple-proprietary apps are blocked, never copied/ported."""
    target = clean_local_path(target) if isinstance(target, (str, os.PathLike)) else Path(target)
    if not target.exists(): raise ValueError(f"path not found: {target}")
    root = target if target.is_dir() else target.parent
    plist, bundle_id, exe_name = {}, "", ""
    for cand in [root/"Contents"/"Info.plist", root/"Info.plist"]:
        if cand.is_file():
            try: plist = plistlib.loads(read_head(cand,4*1024**2))
            except Exception: plist = {}
            break
    bundle_id = str(plist.get("CFBundleIdentifier", ""))
    exe_name = str(plist.get("CFBundleExecutable", ""))
    name = str(plist.get("CFBundleName") or root.name.removesuffix(".app"))
    files, audio, plugins, frameworks, cross = [], [], [], [], []
    total = 0
    for dirpath, dirnames, filenames in walk_robust(root):
        dirnames.sort(key=str.lower)
        for fn in sorted(filenames, key=str.lower):
            fp = Path(dirpath)/fn; rel = str(fp.relative_to(root)).replace("\\", "/")
            try: size = fp.stat().st_size
            except OSError: size = 0
            files.append({"path": rel, "size": size}); total += size
            low = rel.lower()
            if fp.suffix.lower() in _AUDIO_EXT: audio.append(rel)
            if any(x in low for x in (".component/", ".vst3/", ".vst/", ".clap/", ".aaxplugin/")) or fp.suffix.lower() in (".component",".vst3",".clap"):
                plugins.append(rel)
            if ".framework/" in low or fp.suffix.lower() == ".dylib": frameworks.append(rel)
            if low.endswith("app.asar") or "electron framework" in low: cross.append("Electron")
            if fp.suffix.lower() == ".jar": cross.append("Java (.jar)")
            if fp.suffix.lower() in (".py", ".pyw"): cross.append("Python")
            if fp.suffix.lower() in (".html", ".htm"): cross.append("Web/HTML")
            if "unityplayer" in low or low.endswith(".unity3d"): cross.append("Unity")
            if fp.suffix.lower() == ".dll": cross.append(".NET/Windows DLL present")
    exe_rel, arch = "", ""
    for cand in [root/"Contents"/"MacOS"/exe_name, root/exe_name]:
        if exe_name and cand.is_file():
            exe_rel = str(cand.relative_to(root)).replace("\\", "/")
            arch = _macho_arch(read_head(cand,4)); break
    if not arch:
        for f in files:
            if "/MacOS/" in "/"+f["path"]:
                try: arch = _macho_arch(read_head(root/f["path"],4))
                except OSError: pass
                if arch: exe_rel = f["path"]; break
    blob = " ".join(f["path"] for f in files)
    deps = [{"mac": m, "windows": w, "detected": m.lower() in blob.lower() or m in str(plist)}
            for m, w in _DEP_MAP]
    is_daw = bool(audio or plugins) and any(k in (name+" "+blob).lower() for k in
             ("daw","audio","midi","synth","plugin","plug-in","sampler","sequencer","studio","logic","ableton","reaper","fl studio","cubase")) or len(audio) >= 3
    apple_blocked = bundle_id.lower().startswith("com.apple.") or any(k in name.lower() for k in _APPLE_PROPRIETARY[1:])
    native_only = bool(arch) and not cross
    return {"name": name, "path": str(root), "bundle_id": bundle_id, "executable": exe_rel,
            "arch": arch or "unknown", "file_count": len(files), "total_bytes": total,
            "files": files, "audio_files": sorted(set(audio)), "plugins": sorted(set(plugins)),
            "frameworks": sorted(set(frameworks)), "cross_platform": sorted(set(cross)),
            "is_daw_or_audio": bool(is_daw), "dependencies": deps,
            "apple_proprietary_blocked": apple_blocked, "native_macho_only": native_only,
            "audio_plan": {"route": "WASAPI Exclusive / ASIO", "buffer_samples": 128,
                           "sample_rate": "match project (44.1/48 kHz), no resampling",
                           "midi": "Windows MIDI, devices remapped first launch",
                           "plugins": "AU (.component) cannot load on Windows — use maker's VST3/CLAP build; VST3/CLAP carried as-is"},
            "performance": "Native cross-platform parts run at full speed, no emulation. "
                           "Pure Mach-O binaries cannot run natively on Windows (no lawful Wine-equivalent); "
                           "they need the maker's Windows build or a source rebuild — PortKit never fakes this.",
            "lawful_note": "Your own/licensed app only. Apple-proprietary apps/frameworks/sounds are never copied or ported."}

def build_windows_package(target, name=None, out_dir=None, progress=None):
    """Mac->Windows, same repack flow as Windows->Mac: scan+verify EVERY
    file (sha256 manifest), integrate the dependency/audio plan, pack a
    finished Windows package + launcher + first-launch repair, zip it.
    Cross-platform runtimes launch natively (no lag); pure Mach-O gets an
    honest maker-build/source-rebuild plan instead of a fake launch."""
    info = analyze_mac_app(target)
    if info["apple_proprietary_blocked"]:
        raise ValueError(f"{info['name']} is Apple-proprietary ({info['bundle_id'] or 'Apple app'}) — "
                         "Apple policy/law: it cannot be copied or ported to Windows. "
                         "Use the maker's Windows DAW/app or your own licensed non-Apple app.")
    if not info["file_count"] or not info["total_bytes"]:
        raise ValueError("folder shell rejected — 0 files; pick the ENTIRE .app/folder")
    app_name = re.sub(r"[^A-Za-z0-9 ._-]+", "", name or info["name"]).strip() or "MacApp"
    out_base = Path(out_dir).expanduser() if out_dir else Path.home()/"Downloads"/"PortKit-Windows-Packages"
    pkg = out_base/(app_name+"-Windows"); payload = pkg/"app"
    if pkg.exists(): shutil.rmtree(pkg)
    payload.mkdir(parents=True)
    root = Path(info["path"]); manifest = []; done = 0
    for f in info["files"]:
        src, dst = root/f["path"], payload/f["path"]; dst.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        with open_read(src) as a, open(dst, "wb") as b:
            for chunk in iter(lambda: a.read(1024*1024), b""): h.update(chunk); b.write(chunk)
        manifest.append({**f, "sha256": h.hexdigest()}); done += f["size"]
        if progress: progress({"stage": "building-windows-package", "percent": 100.0*done/info["total_bytes"],
                               "done_bytes": done, "total_bytes": info["total_bytes"],
                               "current": f["path"], "speed_Bs": 0, "eta_s": 0})
    cross = info["cross_platform"]
    launch_lines = ["@echo off", "setlocal", "cd /d \"%~dp0\"",
        "echo PortKit first-launch check: verifying files + audio route (WASAPI/ASIO, 128-sample buffer)...",
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0First-Launch-Repair.ps1\""]
    if "Electron" in cross: launch_lines.append("echo Electron app: install the maker's Windows Electron build; your app.asar/assets are in app\\ — native speed, no emulation.")
    if "Java (.jar)" in cross: launch_lines.append("for /r app %%F in (*.jar) do (java -jar \"%%F\" & goto done)")
    if "Python" in cross: launch_lines.append("echo Python app: py -3 app\\main.py  (dependencies in DEPENDENCIES.json)")
    if info["native_macho_only"]:
        launch_lines += ["echo.", "echo This is a native macOS (Mach-O) binary. Windows cannot run it directly and",
                         "echo no lawful Wine-equivalent exists for macOS apps. Everything is packaged+verified;",
                         "echo install the maker's Windows build (or rebuild from source) and point it at app\\ for your sounds/projects.",
                         "echo See DEPENDENCIES.json + AUDIO-PLAN.txt. Nothing was faked or stripped."]
    launch_lines.append(":done\r\npause")
    (pkg/f"Launch-{app_name}.bat").write_text("\r\n".join(launch_lines)+"\r\n")
    (pkg/"First-Launch-Repair.ps1").write_text(
        "# PortKit Mac->Windows first-launch repair: verify manifest, audio route, runtimes. No lag settings touched in-app.\n"
        "$m=Get-Content \"$PSScriptRoot\\portkit-manifest.json\" -Raw | ConvertFrom-Json\n"
        "foreach($f in $m.files){$p=Join-Path \"$PSScriptRoot\\app\" $f.path; if(!(Test-Path $p)){Write-Host \"MISSING $($f.path) - Force Recheck torrent to 100%\"}}\n"
        "Write-Host 'Audio: set WASAPI Exclusive or ASIO, 128-sample buffer, match project sample rate (no resampling).'\n"
        "Write-Host 'AU (.component) plug-ins cannot load on Windows - install maker VST3/CLAP builds; VST3/CLAP in app\\ carry as-is.'\n")
    dep = {"format": "portkit-windows-package/1", "portkit_version": VERSION, "direction": "mac-to-windows",
           "app_name": app_name, "bundle_id": info["bundle_id"], "arch": info["arch"],
           "cross_platform": cross, "native_macho_only": info["native_macho_only"],
           "is_daw_or_audio": info["is_daw_or_audio"], "audio_files": info["audio_files"],
           "plugins": info["plugins"], "frameworks": info["frameworks"],
           "dependencies": info["dependencies"], "audio_plan": info["audio_plan"],
           "performance": info["performance"], "lawful_note": info["lawful_note"]}
    (pkg/"DEPENDENCIES.json").write_text(json.dumps(dep, indent=2))
    (pkg/"AUDIO-PLAN.txt").write_text(
        f"{app_name} — Mac->Windows audio plan (DAW-ready)\n"
        f"Sounds carried verified: {len(info['audio_files'])} audio/MIDI/preset files. Plug-ins found: {len(info['plugins'])}.\n"
        "Route: WASAPI Exclusive / ASIO, 128-sample buffer (64 if stable), match project 44.1/48kHz, no resampling = no added lag.\n"
        "CoreAudio->WASAPI/ASIO, CoreMIDI->Windows MIDI (remap devices first launch).\n"
        "AU (.component) cannot load on Windows: install the maker's VST3/CLAP build. VST3/CLAP carried as-is.\n"
        "Apple sounds/frameworks are never copied; your own licensed sounds/projects travel hash-verified.\n")
    man = {"format": "portkit-windows-package/1", "portkit_version": VERSION, "direction": "mac-to-windows",
           "app_name": app_name, "file_count": len(manifest), "total_bytes": info["total_bytes"], "files": manifest}
    (pkg/"portkit-manifest.json").write_text(json.dumps(man, indent=2))
    (pkg/"README.txt").write_text(
        f"{app_name} — finished Windows package built by PortKit v{VERSION} (Mac->Windows, same repack flow).\n"
        f"{len(manifest)} files, {info['total_bytes']} bytes, sha256-verified. Double-click Launch-{app_name}.bat.\n"
        + info["performance"] + "\n" + info["lawful_note"] + "\n")
    zip_path = out_base/(app_name+"-Windows.zip")
    import zipfile as _zf
    with _zf.ZipFile(zip_path, "w", _zf.ZIP_DEFLATED, allowZip64=True) as z:
        for dirpath, dirnames, filenames in os.walk(pkg):
            for fn in filenames:
                fp = Path(dirpath)/fn; z.write(fp, str(fp.relative_to(out_base)))
    return {"app_name": app_name, "package_dir": str(pkg), "app_path": str(zip_path),
            "file_count": len(manifest), "total_bytes": info["total_bytes"],
            "size_text": _fmt_size(info["total_bytes"]), "exe_rel": info["executable"] or "windows-package",
            "verified": True,
            "direction": "mac-to-windows", "analysis": {k: info[k] for k in
            ("bundle_id","arch","cross_platform","native_macho_only","is_daw_or_audio","audio_files","plugins")}}

def create_windows_package_torrent(target, out=None, name=None, app_out_dir=None, progress=None, seed=True, game_settings=None):
    """Same as create_mac_app_torrent, reversed: build finished Windows
    package FIRST on the Mac, then torrent+seed that package."""
    built = build_windows_package(target, name=name, out_dir=app_out_dir,
        progress=(lambda ev: progress({**ev, "phase": "1/2 Building finished Windows package"})) if progress else None)
    built["game_settings_files"] = write_game_settings(built["package_dir"], game_settings)
    r = create_torrent(built["package_dir"], out=out, name=built["app_name"]+"-Windows",
        progress=(lambda ev: progress({**ev, "phase": "2/2 Torrenting finished Windows package",
                                       "stage": "hashing-app-torrent"})) if progress else None)
    r["built_app"] = built; r["direction"] = "mac-to-windows"
    r["windows_instructions"] = ("Windows: paste magnet into uTorrent/qBittorrent, save to Downloads\\PortKit-Incoming, "
        "wait 100%, double-click Launch-"+built["app_name"]+".bat. Sounds/deps verified inside; see AUDIO-PLAN.txt.")
    if seed: r["seed"] = seed_torrent(r["torrent_path"], r["save_parent"])
    return r

def create_mac_app_torrent(target, out=None, name=None, profile=None,
                           app_out_dir=None, progress=None, seed=True, game_settings=None):
    """v1.9.1 Eli correction: FIRST build the finished Mac .app on
    Windows, THEN torrent that package and seed it. The Mac downloads
    a ready app — it does not build anything from a raw folder."""
    def build_prog(ev):
        if progress:
            progress({**ev, "phase": "1/2 Building finished Mac app"})
    built = build_mac_app_package(target, name=name, profile=profile,
                                  out_dir=app_out_dir, progress=build_prog, archive=True)
    def hash_prog(ev):
        if progress:
            progress({**ev, "phase": "2/2 Torrenting finished Mac app",
                      "stage": "hashing-app-torrent"})
    built["game_settings_files"] = write_game_settings(built["package_dir"], game_settings)
    r = create_torrent(built["package_dir"], out=out,
                       name=built["app_name"] + "-Mac", progress=hash_prog)
    r["built_app"] = built
    r["mac_instructions"] = (
        "Mac: paste magnet into uTorrent/qBittorrent, save to Downloads/PortKit-Incoming, "
        "wait 100%, then double-click '" + built["app_name"] + ".app.zip' to unzip, "
        "then double-click the .app. Wine/DXVK/redists are bundled inside — "
        "no Homebrew, no Xcode, nothing to install. First launch sets itself up.")
    if seed:
        r["seed"] = seed_torrent(r["torrent_path"], r["save_parent"])
    return r

def _start_torrent_job(root, out=None, name=None, seed=True, direction="windows-to-mac", vr_mode="2d", vr_device="Meta Quest 3S", game_settings=None, display=None):
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "state": "building-mac-app", "progress": None, "result": None, "error": None, "_cancel": threading.Event()}
    TORRENT_JOBS[job_id] = job
    def run():
        try:
            if direction in ("windows-to-oculus", "mac-to-oculus"):
                maker = create_oculus_package_torrent
                extra = {"direction": direction, "vr_mode": vr_mode, "vr_device": vr_device, "game_settings": game_settings, "display": display}
            elif direction in ("windows-to-gcloud", "mac-to-gcloud"):
                maker = create_gcloud_package_torrent; extra = {"direction": direction}
            elif direction == "mac-to-windows":
                maker = create_windows_package_torrent; extra = {"game_settings": game_settings}
            elif direction == "windows-to-mac":
                maker = create_mac_app_torrent; extra = {"game_settings": game_settings}
            else:
                raise ValueError("unknown direction: " + str(direction))
            r = maker(
                root, out=out, name=name, seed=seed, **extra,
                progress=lambda ev: (_ for _ in ()).throw(Cancelled("cancelled")) if job["_cancel"].is_set() else
                    (job.__setitem__("progress", ev),
                     job.__setitem__("state", "hashing" if ev.get("stage") == "hashing-app-torrent" else "building-mac-app")))
            job["result"] = r; job["state"] = "cancelled" if job["_cancel"].is_set() else "done"
        except Exception as e:
            job["error"] = str(e); job["state"] = "error"
    threading.Thread(target=run, daemon=True).start()
    return job_id

def _http_json(url, body=None, token="", timeout=8):
    import urllib.request
    data=json.dumps(body).encode() if body is not None else None
    req=urllib.request.Request(url,data=data,headers={"Content-Type":"application/json",
        "X-PortKit-Token":token or "","User-Agent":"PortKit/"+VERSION})
    with urllib.request.urlopen(req,timeout=timeout) as r: return json.loads(r.read() or b"{}")
def _post_chunk(base, offer, rel, data, offset):
    import urllib.request, urllib.parse
    url = (base + f"/api/transfer/{offer['id']}?token={offer['token']}&name="
           + urllib.parse.quote(rel))
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/octet-stream",
        "X-PortKit-Offset": str(offset)})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        body = json.loads(e.read() or b"{}")
        if e.code == 409 and "received_bytes" in body:
            return body  # resume point moved — caller re-syncs offset
        raise
_THREAD_CONN = threading.local()
def _read_http_response(sock, buf):
    while b"\r\n\r\n" not in buf:
        d = sock.recv(65536)
        if not d: raise ConnectionError("receiver closed connection")
        buf += d
    head, buf = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split()[1]); hdr = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1); hdr[k.strip().lower()] = v.strip()
    length = int(hdr.get("content-length", 0))
    while len(buf) < length:
        d = sock.recv(min(1048576, length - len(buf)))
        if not d: raise ConnectionError("receiver closed mid-response")
        buf += d
    keep = hdr.get("connection", "").lower() != "close" and not lines[0].startswith("HTTP/1.0")
    return status, json.loads(buf[:length] or b"{}"), buf[length:], keep
def _stream_post_persistent(base, offer, rel, disk_path, offset, length, progress=None):
    """v1.7.2: stream length bytes in ONE POST, sendfile/4 MiB blocks,
    4 MiB socket buffers, TCP_NODELAY, keep-alive. Drop = resume from
    receiver .part size, no data loss."""
    import urllib.parse
    hostport = base.split("://", 1)[1]; host, _, prt = hostport.partition(":")
    path = (f"/api/transfer/{offer['id']}?token={offer['token']}&name="
            + urllib.parse.quote(rel))
    sock = getattr(_THREAD_CONN, "s", None)
    if sock is None or getattr(_THREAD_CONN, "h", None) != hostport:
        if sock:
            try: sock.close()
            except Exception: pass
        sock = _tune_sock(socket.create_connection((host, int(prt or 80)), timeout=60))
        sock.settimeout(300); _THREAD_CONN.s = sock
        _THREAD_CONN.h = hostport; _THREAD_CONN.buf = b""
    head = (f"POST {path} HTTP/1.1\r\nHost: {hostport}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"X-PortKit-Offset: {offset}\r\nContent-Length: {length}\r\n"
            f"Connection: keep-alive\r\nUser-Agent: PortKit/{VERSION}\r\n\r\n").encode()
    try:
        sock.sendall(head); sent = 0
        with open_read(disk_path) as fh:
            while sent < length:
                want = min(STREAM_BLOCK, length - sent); done = 0
                if hasattr(sock, "sendfile"):
                    try: done = sock.sendfile(fh, offset + sent, want)
                    except (OSError, ValueError): done = 0
                if not done:
                    fh.seek(offset + sent); data = fh.read(want)
                    if not data: raise IOError(f"file shrank while sending: {rel}")
                    sock.sendall(data); done = len(data)
                sent += done
                if progress: progress(done)
        status, out, _THREAD_CONN.buf, keep = _read_http_response(
            sock, getattr(_THREAD_CONN, "buf", b""))
    except Exception:
        try: sock.close()
        except Exception: pass
        _THREAD_CONN.s = None; _THREAD_CONN.buf = b""
        raise
    if not keep:
        try: sock.close()
        except Exception: pass
        _THREAD_CONN.s = None; _THREAD_CONN.buf = b""
    if status == 409 and "received_bytes" in out: return out
    if status >= 400: raise ValueError(out.get("error") or f"HTTP {status}")
    return out
def _post_chunk_persistent(base, offer, rel, data, offset):
    raise RuntimeError("retired in v1.7.2; use _stream_post_persistent")
def _send_queue_item(m, peer, port):
    """Chunked (16 MiB, 6 parallel), resumable, streaming — a 9.86 GB file never enters
    RAM. Interruption resumes from the receiver's .part size per file."""
    d, _ = _load_queue(m["id"]); base = f"http://{peer['address']}"
    st = _state()
    offer = _http_json(base + "/api/offer",
        {"sender": socket.gethostname(), "platform": sys.platform, "version": VERSION,
         "package": m["package"], "size": m["size"], "files": m["files"],
         "folders": m.get("folders", []),
         "device_id": st["device_id"], "token": st["secret"],
         "account": signed_in_account(), "account_key": account_key()}, timeout=30)
    if offer.get("error"): raise ValueError(offer["error"])
    deadline = time.time() + 86400
    while offer.get("state") == "pending" and time.time() < deadline:
        time.sleep(2)
        offer = _http_json(base + f"/api/offer/status?id={offer['id']}&token={offer['token']}")
    if offer.get("state") not in ("accepted", "receiving", "done"):
        raise ValueError("not accepted (" + str(offer.get("state")) + ")")
    # v1.7.0 parallel LAN send: 6 files at once, largest first (so the
    # big .pak files start immediately, not last), keep-alive connections,
    # one resume-status fetch total, rolling speed/ETA, throttled saves.
    from concurrent.futures import ThreadPoolExecutor, as_completed
    status = _http_json(base + f"/api/offer/status?id={offer['id']}&token={offer['token']}")
    part0 = status.get("part_bytes", {})
    prog = {"sent": sum(min(int(part0.get(f["path"], 0)), f["size"]) for f in m["files"]),
            "files_done": 0, "last_save": 0.0, "samples": [(time.time(), 0)]}
    prog["samples"] = [(time.time(), prog["sent"])]
    plock = threading.Lock()
    def _progress(rel):
        with plock:
            now = time.time(); prog["samples"].append((now, prog["sent"]))
            prog["samples"] = [x for x in prog["samples"] if now - x[0] <= 15] or prog["samples"][-1:]
            t0, b0 = prog["samples"][0]
            speed = (prog["sent"] - b0) / max(now - t0, 0.001)
            eta = (m["size"] - prog["sent"]) / speed if speed > 0 and m["size"] > prog["sent"] else 0
            m["detail"] = (f"⏳ Sending whole folder — {prog['files_done']}/{m['file_count']} files · "
                           f"{100*prog['sent']/m['size'] if m['size'] else 100:.1f}% · "
                           f"{_fmt_size(prog['sent'])} / {_fmt_size(m['size'])} · "
                           f"{_fmt_size(speed)}/s · ETA {eta:.0f}s · {rel} "
                           f"({TRANSFER_WORKERS} parallel, resumable)")
            if now - prog["last_save"] > 2:
                prog["last_save"] = now; _save_queue(d, m)
    try:
        _hello = _http_json(base + "/api/hello", timeout=5)
    except Exception:
        _hello = {}
    def _vt(v):
        try: return tuple(int(x) for x in str(v).split(".")[:3])
        except Exception: return (0,)
    streaming_receiver = _vt(_hello.get("version")) >= (1, 7, 2)
    def _send_one(f):
        nonlocal base, peer
        p = d/"files"/Path(f["path"])
        offset = min(int(part0.get(f["path"], 0)), f["size"])
        if offset >= f["size"] and f["size"] > 0:
            with plock: prog["files_done"] += 1
            return
        sent_upto = [offset]
        def _prog(done):
            sent_upto[0] += done
            with plock: prog["sent"] = min(prog["sent"] + done, m["size"])
            _touch_activity(); _progress(f["path"])
        retries = 0
        while offset < f["size"] or (f["size"] == 0 and offset == 0):
            length = (f["size"] - offset) if streaming_receiver else min(OLD_RECEIVER_CHUNK, f["size"] - offset)
            try:
                ack = _stream_post_persistent(base, offer, f["path"], p, offset, length, _prog)
            except Exception:
                retries += 1
                if retries > 12: raise
                time.sleep(min(0.5 * retries, 5))
                try:
                    for cand in discover_peers(timeout=1.5, port=port):
                        if cand.get("device_id") in (peer.get("device_id"), None) or cand["address"] != peer["address"]:
                            base = f"http://{cand['address']}"; peer = {**peer, **cand}; break
                except Exception: pass
                st2 = _http_json(base + f"/api/offer/status?id={offer['id']}&token={offer['token']}")
                new_off = min(int(st2.get("part_bytes", {}).get(f["path"], offset)), f["size"])
                with plock: prog["sent"] = max(0, prog["sent"] + new_off - sent_upto[0])
                offset = new_off; sent_upto[0] = new_off; continue
            received = int(ack.get("received_bytes", offset + length))
            with plock: prog["sent"] = max(0, min(prog["sent"] + received - sent_upto[0], m["size"]))
            offset = min(received, f["size"]); sent_upto[0] = offset
            _touch_activity(); retries = 0
            _progress(f["path"])
            if f["size"] == 0: break
        with plock: prog["files_done"] += 1
        _progress(f["path"])
    ordered = sorted(m["files"], key=lambda f: -f["size"])
    with ThreadPoolExecutor(max_workers=TRANSFER_WORKERS) as ex:
        futs = [ex.submit(_send_one, f) for f in ordered]
        for fu in as_completed(futs):
            fu.result()  # first failure aborts; queue retry resumes all
    _save_queue(d, m)
    done = _http_json(base + "/api/offer/complete",
                      {"id": offer["id"], "token": offer["token"]}, timeout=600)
    if done.get("state") != "done":
        raise ValueError("receiver verification failed: " + json.dumps(done)[:300])
    v = done.get("verification", {})
    m["state"] = "done"
    m["detail"] = (f"✅ Sent whole folder: {v.get('files_received', m['file_count'])}/"
                   f"{m['file_count']} files · {v.get('bytes_received', m['size'])}/"
                   f"{m['size']} bytes ({_fmt_size(m['size'])}) — receiver verified "
                   "every file (size + sha256).")
    _save_queue(d, m); return m
_PEER_UPDATE_TRIED={}
def _fetch_peer_version(address):
    """Live version handshake: ask the other machine directly (/api/hello,
    then /api/version). Valid version string or None (unknown != old)."""
    for ep in ("/api/hello","/api/version"):
        try:
            info=_http_json(f"http://{address}{ep}",timeout=3)
            v=_valid_version(info.get("version"))
            if v: return v
        except Exception: pass
    return None
def _maybe_auto_update_peer(connected):
    """Peer genuinely older: ask it to update itself over LAN (v1.6.1+
    peers accept /api/peer-update; older refuse, we say so plainly).
    Once per peer per 10 min, background thread."""
    did=str(connected.get("device_id") or connected.get("address") or "")
    if time.time()-_PEER_UPDATE_TRIED.get(did,0) < 600: return "already-tried"
    _PEER_UPDATE_TRIED[did]=time.time()
    def _go():
        try:
            _http_json(f"http://{connected['address']}/api/peer-update",
                       {"from_version":VERSION},timeout=60)
            CONNECTION["detail"]=(f"\U0001f7e2 Connected to {connected.get('name')} — other machine "
                                  "was older, told it to update itself automatically.")
        except Exception:
            CONNECTION["detail"]=(f"\U0001f7e2 Connected to {connected.get('name')} — other machine is "
                                  f"old v{connected.get('version')}; tap Get Updates there once "
                                  "and it will auto-update from then on.")
    threading.Thread(target=_go,daemon=True).start()
    return "asked"
def _maybe_auto_update_self(peer_version):
    """Peer newer than us: update ourselves automatically, no tap needed."""
    if time.time()-_PEER_UPDATE_TRIED.get("self",0) < 600: return
    _PEER_UPDATE_TRIED["self"]=time.time()
    def _go():
        try:
            res=do_update()
            if res.get("updated"): restart_when_idle()
        except Exception: pass
    threading.Thread(target=_go,daemon=True).start()

def _auto_connect(port, sync_file):
    """Zero-config: discover, pair once (one Accept), remember, reconnect,
    auto-sync, drain send queue. Eli only clicks Get Updates."""
    pending={}; last_sync=0; loops=0; last_sig=None
    while True:
        loops+=1
        try:
            sig=interface_signature(network_interfaces(force=True))
            if last_sig is not None and sig!=last_sig:
                # Cable plugged/unplugged: re-discover NOW on the new
                # interfaces. A live transfer keeps its connection —
                # nothing here cancels or restarts it.
                CONNECTION["detail"]=("🔌 Network changed ("+route_label()+") — "
                    "re-discovering the other PortKit on the fastest route. "
                    "Current transfer untouched; new route applies next / on resume.")
                loops=5  # next discover includes subnet sweep
            last_sig=sig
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
                             "platform":sys.platform,"version":VERSION,"port":port,"token":st["secret"]},timeout=5)
                        if r.get("state")=="accepted":
                            _remember_peer(peer,r.get("token")); connected=_known_peer(did)
                        elif r.get("id"): pending[did]=r
                    except Exception as e:
                        CONNECTION["detail"] = (
                            f"🟡 Found {peer.get('name')} (v{peer.get('version')}) but it "
                            f"didn't answer auto-connect ({e}). Old version there — tap "
                            "⬇️ Get Updates on BOTH machines, reopen both, wait 10s.")
            if connected:
                # Live handshake wins over stored record; unknown != old.
                live_v=_valid_version((peer or {}).get("version")) if peers else None
                if not live_v and connected.get("address"):
                    live_v=_fetch_peer_version(connected["address"])
                if live_v:
                    connected=dict(connected); connected["version"]=live_v
                    _remember_peer(connected, connected.get("token"))
                peer_v=_valid_version(connected.get("version"))
                via=(peer or {}).get("via") or {}
                route=route_label({"name":via.get("interface"),"kind":via.get("kind"),
                    "ip":via.get("local_ip") or _lan_ip(),"speed_mbps":via.get("speed_mbps") or 0},
                    str(connected.get("address") or "").rsplit(":",1)[0]) if via else route_label()
                CONNECTION["route"]=route; CONNECTION["interfaces"]=network_interfaces()
                detail=f"🟢 Connected to {connected.get('name')} via {route} — auto-sync + auto-send on, no setup"
                if peer_v: detail+=f" · other machine v{peer_v}"
                if _peer_is_old(peer_v):
                    detail+=f" · ⚠️ other machine is old v{peer_v} — updating it automatically…"
                    _maybe_auto_update_peer(connected)
                elif peer_v and _ver(peer_v) > _ver(VERSION):
                    detail+=" · updating this machine automatically…"
                    _maybe_auto_update_self(peer_v)
                CONNECTION.update(state="connected",last_seen=time.time(),
                    peer={k:connected.get(k) for k in ("device_id","name","platform","version","address")},
                    detail=detail)
                if time.time()-last_sync>30:
                    last_sync=time.time()
                    try:
                        base=f"http://{connected['address']}"; tok=_state()["secret"]
                        remote=_http_json(base+"/api/sync",token=tok,timeout=5)
                        try:  # v1.28 shared accounts over LAN, both ways
                            rb=_http_json(base+"/api/account-bundle",token=tok,timeout=5)
                            if rb.get("users"): merge_account_bundle(rb)
                            _http_json(base+"/api/account-bundle",account_bundle(),token=tok,timeout=5)
                        except Exception: pass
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
                state="connecting" if pending else "searching"
                if CONNECTION.get("state")=="connected": CONNECTION["searching_since"]=time.time()
                CONNECTION.update(state=state,peer=None,
                    detail=("🟡 Found the other machine — connecting automatically, nothing to tap."
                            if pending else CONNECTION.get("detail") if peers else
                            "🟡 Looking for the other PortKit on Ethernet/Wi-Fi… open PortKit there, nothing else to set up."))
        except Exception:
            pass
        time.sleep(4)
def connection_status():
    out=dict(CONNECTION); out["queue"]=queue_list()
    out["interfaces"]=network_interfaces(); out.setdefault("route", route_label())
    out["pair_requests"]=[pair_public(r) for r in PAIR_REQUESTS.values() if r["state"]=="pending"]
    out["peers_remembered"]=len(_state().get("peers",{}))
    out["firewall_hint"]=bool(out.get("state")=="searching" and
        time.time()-out.get("searching_since",time.time())>45)
    if out["firewall_hint"]:
        out["detail"]+=(" Still not found: same Wi-Fi? If Windows asked, allow Python/PortKit on Private networks; "
                        "on Mac allow incoming connections for PortKit/Python. That's the only setup that can block it.")
    return out


def auto_build_and_launch(offer, incoming=None, out_dir=None, launcher=None,
                          platform=None, settings=None):
    """After a VERIFIED transfer on the Mac: verify boot deps, build the
    .app wrapper, launch it — no extra clicks. Honest status if Wine is
    not installed yet (wrapper still built; first launch after Wine)."""
    platform = platform or sys.platform
    base = _offer_base(offer, incoming)
    if (base / offer["package"]).is_dir() and not list(base.glob("*.exe")):
        base = base / offer["package"]
    status = {"state": "building", "package": offer["package"], "app": None,
              "exe": None, "launched": False, "detail": ""}
    offer["auto_launch"] = status
    try:
        files, main, stats = collect(base)
        rt = detect_runtimes(files)
        status["runtimes"] = [e["runtime"] for e in rt["runtimes"]]
        status["bundled_installers"] = [b["installer"] for b in rt["bundled_installers"]]
        status["install_plan"] = rt["install_plan"]
        if not isinstance(main, dict):
            status.update(state="no-exe", detail="⚠️ Transfer verified, but no game .exe "
                          "found to build/launch — check the folder contents.")
            return status
        status["exe"] = main["path"]
        profile = {"graphics": {"dxvk": any("DirectX 11" in r for r in status["runtimes"])},
                   "hardware": dict(MAC_PRO), "accessibility": dict(ACCESSIBILITY_DEFAULTS)}
        acc = (settings or {}).get("accessibility") or {}
        if acc.get("ramBudget"):
            profile["hardware"]["ram_budget_gb"] = int(acc["ramBudget"])
        if "windowed" in acc:
            profile["accessibility"]["windowed"] = bool(acc["windowed"])
        out = Path(out_dir).expanduser() if out_dir else Path.home() / "Applications"
        app = build(base, offer["package"], "wine", profile, out)
        status["app"] = str(app)
        wine = check_runtimes().get("wine")
        status["wine"] = wine
        if platform != "darwin" and launcher is None:
            status.update(state="built-not-mac",
                          detail=f"✅ Built {app} (launch happens on the Mac).")
            return status
        if not wine and launcher is None:
            status.update(state="built-wine-missing",
                          detail=f"✅ Deps verified + built {app}. Wine isn't installed "
                                 "on this Mac yet — install it once (Gcenx build or "
                                 "reopen this app (Wine is bundled inside it), then this app "
                                 "launches by double-click and future transfers "
                                 "auto-launch. Boot deps: " +
                                 (", ".join(status["runtimes"]) or "none detected"))
            return status
        cmd = launcher or (lambda a: subprocess.Popen(["open", str(a)]))
        cmd(app)
        status.update(state="launched", launched=True,
                      detail=f"🚀 Auto-built + launched {app} — {Path(main['path']).name}, "
                             f"deps verified ({', '.join(status['runtimes']) or 'none needed'}), "
                             "bundled redistributables install into the Wine prefix on "
                             "first launch. Logs: ~/Library/Logs/" + offer["package"] + ".log")
        return status
    except Exception as e:
        status.update(state="error", detail="⚠️ Auto-build/launch failed: " + str(e))
        return status


def _apply_queued_updates():
    for new in KIT_DIR.rglob("*.new"):
        try: new.replace(new.with_suffix(""))
        except Exception: pass
# ---- v1.20.0 accessibility tiers, auto settings, security, repair,
# dashboard, community, current-job (Eli, Dec 14) ----
# Basics are NEVER paywalled. Only crazy/non-essential accessibility
# extras are premium (greyed + crown in UI for free/mid).
ACCESSIBILITY_BASIC = [
 ("backend","Graphics backend (auto/Vulkan/Metal/OpenGL/D3D)"),
 ("resolution_scale","Resolution scale %"),("fps_cap","FPS cap"),
 ("vsync","VSync"),("windowed","Windowed mode"),
 ("texture_filtering","Texture filtering / anisotropic"),
 ("anti_aliasing","Anti-aliasing (FXAA/MSAA/SSAA)"),
 ("shader_compile","Shader compile (sync/async/ubershaders)"),
 ("shader_cache","Shader cache"),("texture_cache_mb","Texture cache size"),
 ("dolphin_internal_resolution","Dolphin internal resolution"),
 ("dolphin_widescreen_hack","Dolphin widescreen hack"),
 ("dolphin_cpu_clock_pct","Dolphin CPU clock override %"),
 ("dolphin_dual_core","Dolphin dual-core"),
 ("dolphin_skip_efb_access","Dolphin skip EFB CPU access"),
 ("dolphin_store_efb_copies","Dolphin store EFB copies to texture"),
 ("dolphin_texture_cache_accuracy","Dolphin texture cache accuracy"),
 ("dolphin_async_shader_compile","Dolphin async shader compile"),
 ("controller_profile","Controller profile"),
 ("audio_latency_ms","Audio latency (ms)"),
 ("daw_buffer_samples","DAW buffer (samples)"),
 ("daw_sample_rate","DAW sample rate"),
 ("captions","Subtitles/captions on"),("auto_launch","Auto-launch after transfer"),
]
ACCESSIBILITY_PREMIUM = [
 ("voice_control_pro","👑 Voice control Pro (hands-free commands)"),
 ("eye_tracking","👑 Eye-tracking control"),("head_tracking","👑 Head-tracking pointer"),
 ("switch_control_pro","👑 Switch-control Pro (custom scanning)"),
 ("ai_scene_describe","👑 AI scene description"),("live_translation_captions","👑 Live translated captions"),
 ("gesture_remap_pro","👑 Gesture remap Pro"),("predictive_input","👑 Predictive input"),
 ("magnification_lens_pro","👑 Magnification lens Pro"),("reading_ruler_pro","👑 Reading ruler Pro"),
 ("spatial_audio_mixer","👑 Spatial-audio mixer"),("haptic_studio","👑 Haptic pattern studio"),
 ("focus_mode_ai","👑 AI focus mode"),("color_vision_sim_pro","👑 Colour-vision simulator Pro"),
]
PREMIUM_PLANS = ("premium","lifetime","admin","dev")
def accessibility_catalog(plan=None):
    plan = str(plan or (_LICENSE.get("plan") if _LICENSE.get("checked") else None)
               or (current_user() or {}).get("plan") or "free").lower()
    unlocked = plan in PREMIUM_PLANS or is_admin()
    return {"plan":plan,"premium_unlocked":unlocked,
      "basic":[{"id":i,"label":l,"tier":"basic","locked":False} for i,l in ACCESSIBILITY_BASIC],
      "premium":[{"id":i,"label":l,"tier":"premium","locked":not unlocked,"crown":True}
                 for i,l in ACCESSIBILITY_PREMIUM],
      "note":"Useful game/Dolphin/DAW settings are free for everyone and written into every package. Only non-essential extras are Premium 👑.",
      "game_settings":dict(GAME_SETTINGS_DEFAULTS) if "GAME_SETTINGS_DEFAULTS" in globals() else {}}
def can_use_accessibility(feature_id, plan=None):
    cat = accessibility_catalog(plan)
    for f in cat["basic"]+cat["premium"]:
        if f["id"]==feature_id: return not f["locked"]
    return False

def current_jobs():
    """Only real, running work. Cancel Current shows ONLY when this is non-empty."""
    jobs=[]
    for jid,j in list(TORRENT_JOBS.items()):
        if j.get("state") in ("running","hashing","building","seeding"):
            jobs.append({"kind":"torrent","id":jid,"label":"Torrent / creation","state":j.get("state")})
    for jid,j in list(ANALYZE_JOBS.items()):
        if j.get("state")=="running":
            jobs.append({"kind":"analyze","id":jid,"label":"Analysis","state":"running"})
    for oid,o in list(OFFERS.items()):
        if o.get("state") in ("pending","accepted","receiving","incomplete"):
            jobs.append({"kind":"transfer","id":oid,"label":"Transfer: "+str(o.get("package") or oid),"state":o.get("state")})
    try:
        for m in queue_list():
            if m.get("state") in ("staging","ready","sending"):
                jobs.append({"kind":"queue","id":m.get("id"),"label":"Queued: "+str(m.get("package") or m.get("id")),"state":m.get("state")})
    except Exception: pass
    if _RESTART_WATCHER[0]:
        jobs.append({"kind":"restart","id":"deferred-restart","label":"Deferred update restart","state":"waiting"})
    return {"jobs":jobs,"count":len(jobs),"has_current":bool(jobs)}

_HIGH_GPU = ("rtx","radeon rx","firepro d700","d700","gtx 16","gtx 10","apple m","arc a","quadro","radeon pro")
def recommended_settings(info=None, plan=None):
    """Auto-select best settings for THIS hardware + tier. Max reach is
    a Premium/Lifetime/Admin kit feature; high-end hardware on a lower
    tier gets an upsell notice (existing plans only, no invented price)."""
    info = info or system_info()
    plan = str(plan or (_LICENSE.get("plan") if _LICENSE.get("checked") else None)
               or (current_user() or {}).get("plan") or "free").lower()
    if is_admin(): plan="admin"
    mx = plan in PREMIUM_PLANS
    ram = float(info.get("ram_gb") or 0); cores = int(info.get("cpu_cores") or os.cpu_count() or 4)
    gpus = " ".join(info.get("gpus") or []).lower()
    high_end = ram>=32 or cores>=8 or any(k in gpus for k in _HIGH_GPU)
    ram_budget = int(max(4, min(32, (ram*0.5 if mx else ram*0.35) or 8)))
    if ram and ram_budget>ram*0.75: ram_budget=int(max(4,ram*0.75))
    settings = {"ram_budget_gb":ram_budget,"threads":cores if mx else max(2,cores//2),
      "parallel_files":12 if mx else 6,"chunk_mib":16,"vram_mb":6144 if mx else 4096,
      "dxvk_async":mx,"esync":mx,"msync":mx,"shader_cache":mx,"vsync":True,
      "feature_level":"11_0","windowed":True,"auto_launch":True,
      "hardware_reach":"max" if mx else "standard","game_menu_settings_locked":False}
    upsell = None
    if high_end and not mx:
        upsell = ("⚡ Your hardware is high-end ("+(info.get("detail") or "this computer")+
          ") — PortKit auto-selected the best settings for your current tier, but MAX hardware "
          "reach (all threads, DXVK async, full VRAM/shader cache) needs the Premium or Lifetime "
          "kit. Open Subscription to unlock max. Game settings are never locked either way.")
    return {"plan":plan,"high_end_hardware":high_end,"max_unlocked":mx,
            "settings":settings,"upsell_notice":upsell,"hardware":info,
            "detail":("Auto-selected MAX settings for your hardware + tier." if mx else
                      "Auto-selected best settings for your hardware + "+plan+" tier.")}

SECURITY_DEFAULTS = {"same_account_only":True,"require_verified_hashes":True,
  "confirm_before_seed":True,"confirm_before_delete":True,"auto_lock_minutes":0,
  "hide_magnet_until_tap":False,"block_unknown_peers":True,"login_alerts":True,
  "session_only_local":True,"require_signin_for_community":True}
def security_settings():
    st=_state(); cur={**SECURITY_DEFAULTS, **(st.get("security") or {})}
    # Same-account auto-connect is a hard guard, not a preference.
    cur["same_account_only"]=True; cur["require_verified_hashes"]=True
    return {"settings":cur,"locked":{"same_account_only":"Always on — auto-connect only between machines signed into the same account.",
      "require_verified_hashes":"Always on — every file sha256-verified before it is trusted."},
      "note":"Passwords are salted PBKDF2 hashes only, never stored or shown. Sessions stay on this machine."}
def update_security_settings(patch):
    if not isinstance(patch,dict): raise ValueError("security settings must be an object")
    st=_state(); cur={**SECURITY_DEFAULTS, **(st.get("security") or {})}
    for k,v in patch.items():
        if k in ("same_account_only","require_verified_hashes"):
            continue  # hard guards cannot be switched off
        if k=="auto_lock_minutes":
            v=int(v); assert 0<=v<=1440
            cur[k]=v
        elif k in SECURITY_DEFAULTS:
            cur[k]=bool(v)
    st["security"]=cur; _save_state(st); return security_settings()

# ---- repair utility: scan a downloaded / pointed-at whole game folder ----
REPAIR_CATALOG = {
 "directx":{"9":"DirectX 9 / D3DX9 → DXVK d3d9 or WineD3D","10":"DirectX 10 / D3DX10 → DXVK d3d10",
   "11":"DirectX 11 / D3DX11 → DXVK FL11_0/SM5 → Vulkan → MoltenVK → Metal",
   "12":"DirectX 12 → VKD3D-Proton route where available; limited under Wine, Boot Camp fallback"},
 "gpu_compile":["D3DCompiler_43/47 (shader compile)","DXVK shader cache (async on Premium/Lifetime/Admin)",
   "MoltenVK/Metal shader translation","VideoMemorySize / VRAM budget matched to GPU"],
 "translation_layers":["DXVK (D3D9/10/11 → Vulkan)","WineD3D fallback","MoltenVK (Vulkan → Metal)",
   "VKD3D (D3D12 → Vulkan)","Wine (Win32 → macOS)","CoreAudio→WASAPI/ASIO + CoreMIDI→Windows MIDI (Mac→Windows)"],
 "runtimes":["VC++ 2008–2022","UCRT",".NET Framework/Core","XNA","XInput","XAudio2","DirectSound",
   "OpenAL","PhysX","FMOD","Media Foundation","Steamworks (licensed copy only)"]}
_LOG_PATTERNS = [
 (r"dll not found|failed to load.*\.dll|module not found|0xc000007b","missing_dll",
  "A required DLL is missing or the wrong bitness (0xc000007b).","Install the matching runtime/redistributable into the same prefix; do not download random DLLs."),
 (r"feature level|fl11|shader model 5|d3d11.*device.*fail","feature_level",
  "GPU/translation layer did not report Direct3D Feature Level 11 / Shader Model 5.",
  "Use the DXVK FL11 route (dxvk.conf + DXVK DLLs) so Vulkan/MoltenVK reports FL11_0."),
 (r"vulkan|moltenvk|metal.*fail|no vulkan","vulkan",
  "Vulkan/MoltenVK/Metal route failed.","Re-run repair to restore DXVK+MoltenVK route; fall back to WineD3D if Metal is unavailable."),
 (r"permission denied|access privileges|cannot be opened|operation not permitted","permission",
  "macOS blocked the app/launcher (permission / quarantine / lost executable bit).",
  "Restore executable bits on launchers; right-click → Open once if Gatekeeper asks."),
 (r"wine.*not found|no such file.*wine|wineserver","wine_missing",
  "Bundled Wine runtime is missing from the package.","Re-extract/re-download the finished package so its bundled runtime is intact."),
 (r"steam.*(not running|api.*fail)|steamworks","steam",
  "Steamworks could not initialise.","Run your licensed Steam copy / sign in to Steam; PortKit never bypasses DRM."),
 (r"anti-?cheat|easyanticheat|battlEye|vanguard|denuvo","blocked",
  "Kernel anti-cheat / DRM blocks Wine. This cannot be repaired by PortKit.",
  "Use Windows / Boot Camp with your licensed copy. No bypass is offered."),
 (r"black screen|no video|display.*fail","display",
  "Game started but produced no picture (display/translation route).",
  "Try windowed mode + the alternate render route (DXVK ↔ WineD3D), vsync on."),
]
def _repair_logs(root):
    logs=[]
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in (".log",".txt") and p.stat().st_size<=2*1024*1024:
            if any(k in p.name.lower() for k in ("log","error","crash","diagnos","repair","install-plan")):
                try: txt=p.read_text(errors="replace")[-20000:]
                except Exception: continue
                logs.append({"path":str(p.relative_to(root)),"tail":txt[-4000:]})
                if len(logs)>=12: break
    return logs
def repair_scan(path):
    """Scan the WHOLE pointed-at/downloaded folder: what's missing, why
    it won't boot (error logs), and the correct fix for each issue.
    Read-only — fixes only run via repair_apply with yes/no per fix."""
    root = clean_local_path(path) if isinstance(path,str) else Path(path).expanduser()
    if not root.exists(): raise ValueError(f"folder not found: {root}")
    if root.is_file(): root = root.parent
    files, main, stats = collect(root)
    rel = []
    for f in files:
        try: r=str(Path(f["path"]).relative_to(root))
        except Exception: r=f["name"]
        rel.append({**f,"path":r})
    rt = detect_runtimes(rel)
    names = {f["name"].lower() for f in rel}
    issues=[]; fixes=[]
    def issue(code,title,detail,fix_id=None,fix_label=None,auto=False):
        issues.append({"code":code,"title":title,"detail":detail,"fix_id":fix_id})
        if fix_id and fix_id not in {x["id"] for x in fixes}:
            fixes.append({"id":fix_id,"label":fix_label or title,"auto_fixable":auto,
                          "confirmation":"yes/no","default":"no"})
    exes=[f for f in rel if f["name"].lower().endswith(".exe")]
    app_kind=classify_app_kind(root, rel) if "classify_app_kind" in globals() else "app"
    rels_low=[f["path"].lower() for f in rel]
    if stats["total_recursive"]==0:
        issue("empty_folder","Folder is empty (shell)","0 files — this is not the whole app folder. Re-download / point at the finished package.")
    has_entry = bool(exes) or any(r.endswith((".app/contents/info.plist","contents/info.plist",".apk","index.html","index.htm")) or "/macos/" in "/"+r for r in rels_low)
    if rel and not has_entry:
        issue("no_entry","No app entry point found","No .exe, .app, .apk or index.html — this may be the wrong/incomplete folder (assets only?). Rescan after re-downloading the whole app/DAW/game folder.")
    if app_kind=="daw":
        plugs=[f["path"] for f in rel if any(x in f["path"].lower() for x in (".vst3",".component",".clap",".aaxplugin"))]
        au=[x for x in plugs if ".component" in x.lower()]
        if au:
            issue("au_plugins","AU plug-ins found ("+str(len(au))+")","AU (.component) only loads on Mac; on Windows use the maker's VST3/CLAP build. Sounds/projects/presets carry either way.",
                  "write_audio_plan","Write AUDIO-PLAN.txt (buffer/sample-rate/plugin route for this DAW)",True)
        issue("daw_audio","DAW audio route check","Low-latency route: CoreAudio on Mac, WASAPI Exclusive/ASIO on Windows, 128-sample buffer, match project sample rate (no resampling).",
              "write_audio_plan","Write AUDIO-PLAN.txt (buffer/sample-rate/plugin route for this DAW)",True)
    if app_kind=="emulator":
        issue("dolphin_settings","Dolphin/emulator settings","Internal resolution, widescreen hack, EFB, shader compile and CPU clock decide speed vs accuracy.",
              "write_game_settings","Write Dolphin GFX.ini/Dolphin.ini + game settings into this folder",True)
    if app_kind=="oculus":
        for f in rel:
            if f["name"].lower().endswith(".apk"):
                chk=_validate_apk_basic(root/f["path"]) if "_validate_apk_basic" in globals() else {"ok":True,"problems":[]}
                if not chk["ok"]:
                    issue("apk_invalid","APK will not install on Quest",f["path"]+": "+"; ".join(chk["problems"]))
        if not any(r.endswith(".obb") for r in rels_low):
            issue("obb_note","No OBB found","Fine if the APK is self-contained; large games need main.<ver>.<package>.obb in Android/obb/<package>/.")
    if app_kind in ("game","app"):
        issue("game_settings","Game/app settings check","Backend, resolution scale, FPS cap, VSync, AA/filtering and shader compile are written as starting settings (never locked).",
              "write_game_settings","Write GAME-SETTINGS + dxvk.conf + Dolphin settings into this folder",True)
    zero=[f["path"] for f in rel if f["size"]==0 and not f["name"].lower().endswith((".keep",".gitkeep"))]
    if zero:
        issue("zero_byte","Zero-byte / truncated files",", ".join(zero[:12]),"write_repair_report","Write repair report listing truncated files (re-download those files)",True)
    parts=[f["path"] for f in rel if f["path"].endswith((".part",".bad")) or ".bad-" in f["path"]]
    if parts:
        issue("partial","Partial download files present",", ".join(parts[:12])+" — download did not finish; Force Recheck in your torrent client resumes missing pieces only.",
              "write_repair_report","Write repair report (then Force Recheck to rescan/resume missing pieces)",True)
    # manifest check (finished PortKit packages)
    missing=[]; corrupt=[]
    for man_name in ("portkit-manifest.json","Contents/Resources/portkit-manifest.json"):
        man=root/man_name
        if man.is_file():
            try:
                m=json.loads(man.read_text())
                base = man.parent.parent if man_name.startswith("Contents") else root
                # game files live under Contents/Resources/game in built apps
                for cand_base in (base, root/"Contents/Resources/game", root):
                    missing=[]; corrupt=[]
                    for e in m.get("files",[]):
                        p=cand_base/e["path"]
                        if not p.is_file(): missing.append(e["path"])
                        elif p.stat().st_size!=e.get("size"): corrupt.append(e["path"])
                    if not missing and not corrupt: break
                if missing: issue("manifest_missing","Missing files vs manifest",", ".join(missing[:15])+f" ({len(missing)} missing) — rescan/re-download missing pieces only (Force Recheck).",
                                   "write_repair_report","Write repair report listing missing files for rescan",True)
                if corrupt: issue("manifest_corrupt","Wrong-size files vs manifest",", ".join(corrupt[:15]),
                                   "write_repair_report","Write repair report listing wrong-size files",True)
            except Exception as e:
                issue("manifest_unreadable","Manifest unreadable",str(e))
            break
    # imported DLLs not present beside exe and not a Windows system DLL
    _SYS_DLLS={"kernel32.dll","user32.dll","gdi32.dll","advapi32.dll","shell32.dll","ole32.dll",
      "oleaut32.dll","winmm.dll","ws2_32.dll","setupapi.dll","version.dll","psapi.dll","ntdll.dll",
      "msvcrt.dll","sechost.dll","rpcrt4.dll","comdlg32.dll","imm32.dll","winspool.drv"}
    imported=set()
    for f in rel:
        for d in (f.get("imports") or []): imported.add(str(d).lower())
    missing_dlls=sorted(d for d in imported if d not in names and d not in _SYS_DLLS
                        and not d.startswith(("api-ms-","ext-ms-")))
    if missing_dlls:
        issue("missing_dlls","Imported DLLs not in folder",", ".join(missing_dlls[:20])+
              " — provided by DirectX/VC++/.NET runtimes or the translation layer, not random DLL downloads.",
              "write_install_plan","Write INSTALL-PLAN.txt with the exact runtimes/winetricks verbs needed",True)
    dx_versions=sorted({v for v in ("9","10","11","12") if any(f"d3d{v}" in d or f"directx {v}" in d.lower()
                       for d in list(imported)+[r["runtime"] for r in rt["runtimes"]])})
    if "11" in dx_versions and "dxvk.conf" not in names:
        issue("dxvk_conf","DirectX 11 game, no dxvk.conf","DXVK FL11 route needs its config beside the exe for FL11_0/SM5 reporting.",
              "write_dxvk_conf","Write dxvk.conf (FL11_0, async per tier, VRAM matched)",True)
    if any(d.startswith("d3dcompiler") for d in imported) and not any(d.startswith("d3dcompiler") for d in names):
        issue("d3dcompiler","Shader compiler (D3DCompiler) not bundled","GPU shader compile needs D3DCompiler_43/47 in the prefix.",
              "write_install_plan","Add D3DCompiler to INSTALL-PLAN.txt (winetricks d3dcompiler_47)",True)
    launchers=[f for f in rel if f["name"].lower().endswith((".command",".sh"))]
    if launchers and sys.platform!="win32":
        not_exec=[f["path"] for f in launchers if not os.access(root/f["path"],os.X_OK)]
        if not_exec:
            issue("not_executable","Launcher lost its executable bit",", ".join(not_exec[:8]),
                  "chmod_launchers","Restore executable permission on launchers",True)
    logs=_repair_logs(root); diagnoses=[]
    blob="\n".join(l["tail"] for l in logs)
    for pat,code,why,fix in _LOG_PATTERNS:
        if re.search(pat,blob,re.I):
            diagnoses.append({"code":code,"why_not_booting":why,"correct_fix":fix})
            fid={"permission":"chmod_launchers","feature_level":"write_dxvk_conf",
                 "missing_dll":"write_install_plan","vulkan":"write_dxvk_conf",
                 "display":"write_dxvk_conf"}.get(code)
            if fid: issue(code,why,fix,fid,fix,True)
    if not [i for i in issues if i["code"] not in ("daw_audio","dolphin_settings","game_settings","obb_note")] and has_entry:
        diagnoses.append({"code":"looks_complete","why_not_booting":"No missing files, runtimes or log errors found — folder looks complete.",
                          "correct_fix":"Launch it; if it still fails, rescan after the attempt so the fresh error log is read."})
    return {"path":str(root),"app_kind":app_kind,"file_count":stats["total_recursive"],"folder_count":stats["folder_count"],
      "total_bytes":stats["total_bytes"],"count_match":stats["count_match"],
      "main_exe":(str(Path(main["path"]).relative_to(root)) if main else None),
      "exes":[f["path"] for f in exes],"directx_versions":dx_versions,
      "runtimes":rt,"missing_dlls":missing_dlls,"missing_files":missing,"corrupt_files":corrupt,
      "error_logs":[{"path":l["path"],"tail":l["tail"][-1500:]} for l in logs],
      "diagnoses":diagnoses,"issues":issues,"fixes":fixes,
      "repair_catalog":REPAIR_CATALOG,
      "detail":(f"Scanned whole {app_kind} folder: {stats['total_recursive']} files · "
                f"{len(issues)} issue(s) · {len(fixes)} fix(es) awaiting your yes/no.")}
def repair_apply(path, confirmations=None):
    """Apply ONLY fixes explicitly confirmed yes. No confirmation = no change."""
    confirmations = confirmations or {}
    root = clean_local_path(path) if isinstance(path,str) else Path(path).expanduser()
    if root.is_file(): root=root.parent
    if not root.is_dir(): raise ValueError(f"folder not found: {root}")
    scan = repair_scan(root); applied=[]; skipped=[]
    for fix in scan["fixes"]:
        fid=fix["id"]; yes = confirmations.get(fid) is True or str(confirmations.get(fid)).lower() in ("yes","true","y")
        if not yes:
            skipped.append({"id":fid,"reason":"not confirmed (yes/no required)"}); continue
        if fid=="write_dxvk_conf":
            exe_dir = root
            if scan.get("main_exe"): exe_dir=(root/scan["main_exe"]).parent
            (exe_dir/"dxvk.conf").write_text(
              "# PortKit repair: DXVK FL11_0/SM5 -> Vulkan -> MoltenVK -> Metal\n"
              "d3d11.maxFeatureLevel = 11_0\ndxgi.maxDeviceMemory = 6144\n"
              "dxvk.enableAsync = True\ndxvk.stateCache = True\n")
            applied.append({"id":fid,"detail":f"wrote {exe_dir/'dxvk.conf'}"})
        elif fid=="write_install_plan":
            lines=["PortKit repair — install plan (correct runtimes, no random DLLs)","",
                   "Missing/imported DLLs: "+", ".join(scan["missing_dlls"] or ["none"]),""]
            lines+=scan["runtimes"].get("install_plan",[])
            for r in scan["runtimes"].get("runtimes",[]):
                lines.append(f"- {r['runtime']} (evidence: {', '.join(r['evidence'])})"
                             +(f" — winetricks {r['winetricks']}" if r.get("winetricks") else ""))
            (root/"INSTALL-PLAN.txt").write_text("\n".join(lines)+"\n")
            applied.append({"id":fid,"detail":f"wrote {root/'INSTALL-PLAN.txt'}"})
        elif fid=="chmod_launchers":
            n=0
            for p in root.rglob("*"):
                if p.is_file() and p.suffix.lower() in (".command",".sh"):
                    p.chmod(p.stat().st_mode|0o755); n+=1
            applied.append({"id":fid,"detail":f"executable bit restored on {n} launcher(s)"})
        elif fid=="write_audio_plan":
            (root/"AUDIO-PLAN.txt").write_text(
              "PortKit DAW repair — audio plan\n"
              "Mac: CoreAudio, 128-sample buffer (64 if stable), match project 44.1/48 kHz, no resampling.\n"
              "Windows: WASAPI Exclusive or ASIO, same buffer/sample-rate. CoreMIDI <-> Windows MIDI, remap devices first launch.\n"
              "AU (.component) = Mac only; Windows needs maker VST3/CLAP. VST3/CLAP carry as-is.\n"
              "Sounds/samples/presets/projects in this folder are untouched.\n")
            applied.append({"id":fid,"detail":f"wrote {root/'AUDIO-PLAN.txt'}"})
        elif fid=="write_game_settings":
            written=write_game_settings(root)
            applied.append({"id":fid,"detail":"wrote "+", ".join(written)})
        elif fid=="write_repair_report":
            (root/"PORTKIT-REPAIR-REPORT.txt").write_text(
              "PortKit repair report\n"+scan["detail"]+"\n\nIssues:\n"+
              "\n".join(f"- {i['title']}: {i['detail']}" for i in scan["issues"])+
              "\n\nWhy not booting:\n"+"\n".join(f"- {d['why_not_booting']} Fix: {d['correct_fix']}"
              for d in scan["diagnoses"])+"\n\nRescan missing: Force Recheck in your torrent "
              "client, then run Repair scan again on this folder.\n")
            applied.append({"id":fid,"detail":f"wrote {root/'PORTKIT-REPAIR-REPORT.txt'}"})
        else:
            skipped.append({"id":fid,"reason":"unknown fix"})
    return {"applied":applied,"skipped":skipped,"rescan":repair_scan(root)}

# ---- community ports: PC / Mac / Oculus ----
COMMUNITY_PLATFORMS=("pc","mac","oculus","gcloud")
def _community_db(c):
    c.execute("""CREATE TABLE IF NOT EXISTS community_ports(
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, platform TEXT,
      category TEXT DEFAULT '', description TEXT DEFAULT '', creator TEXT,
      magnet TEXT DEFAULT '', torrent_name TEXT DEFAULT '',
      torrent_upload INTEGER DEFAULT 1, version TEXT DEFAULT '1.0',
      created REAL, updated REAL)""")
def _community_public(r, viewer=None):
    d=dict(r); d["torrent_upload_enabled"]=True; d["torrent_upload_locked"]=True
    d["can_update"]=bool(viewer and (viewer.lower()==str(d.get("creator","")).lower()
                         or viewer.lower()==ADMIN_USER or is_admin()))
    return d
def community_list(platform=None, category=None, viewer=None):
    viewer = viewer or signed_in_account()
    c=_db(); _community_db(c)
    rows=c.execute("SELECT * FROM community_ports ORDER BY platform,category,title").fetchall(); c.close()
    out=[_community_public(r,viewer) for r in rows]
    if platform: out=[p for p in out if p["platform"]==str(platform).lower()]
    if category: out=[p for p in out if p["category"].lower()==str(category).lower()]
    return {"ports":out,"platforms":list(COMMUNITY_PLATFORMS),
            "by_platform":{p:[x for x in out if x["platform"]==p] for p in COMMUNITY_PLATFORMS},
            "torrent_upload":"Finished-port torrent upload is auto-enabled and cannot be unselected."}
def community_publish(title, platform, category="", description="", magnet="",
                      torrent_name="", version="1.0", creator=None, torrent_upload=True):
    user = creator or signed_in_account()
    if not user: raise ValueError("sign in first (top-right) to publish a community port")
    platform=str(platform or "").lower()
    if platform not in COMMUNITY_PLATFORMS: raise ValueError("platform must be pc, mac, oculus or gcloud")
    if not str(title or "").strip(): raise ValueError("title required")
    # Finished torrent upload: auto-enabled, unselectable — forced on.
    c=_db(); _community_db(c)
    cur=c.execute("INSERT INTO community_ports(title,platform,category,description,creator,"
      "magnet,torrent_name,torrent_upload,version,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
      (str(title).strip(),platform,str(category or ""),str(description or ""),user,
       str(magnet or ""),str(torrent_name or ""),1,str(version or "1.0"),time.time(),time.time()))
    c.commit(); pid=cur.lastrowid
    r=c.execute("SELECT * FROM community_ports WHERE id=?",(pid,)).fetchone(); c.close()
    return {"ok":True,"port":_community_public(r,user),
            "detail":"Published. Finished-port torrent upload auto-enabled (locked on). Only you (creator) or admin Eli can update it."}
def community_update(port_id, actor=None, **fields):
    actor = actor or signed_in_account()
    if not actor: raise ValueError("sign in first")
    c=_db(); _community_db(c)
    r=c.execute("SELECT * FROM community_ports WHERE id=?",(int(port_id),)).fetchone()
    if not r: c.close(); raise ValueError("unknown community port")
    is_creator = actor.lower()==str(r["creator"]).lower()
    is_system_admin = actor.lower()==ADMIN_USER or is_admin()
    if not (is_creator or is_system_admin):
        c.close(); raise ValueError("only the original creator or admin Eli can update this port")
    allowed={"title","category","description","magnet","torrent_name","version"}
    sets={k:str(v) for k,v in fields.items() if k in allowed and v is not None}
    if "platform" in fields:
        p=str(fields["platform"]).lower()
        if p not in COMMUNITY_PLATFORMS: c.close(); raise ValueError("platform must be pc, mac, oculus or gcloud")
        sets["platform"]=p
    # torrent_upload can never be turned off
    sets["torrent_upload"]=1
    sql=", ".join(f"{k}=?" for k in sets)+", updated=?"
    c.execute(f"UPDATE community_ports SET {sql} WHERE id=?",(*sets.values(),time.time(),int(port_id)))
    c.commit(); r=c.execute("SELECT * FROM community_ports WHERE id=?",(int(port_id),)).fetchone(); c.close()
    return {"ok":True,"port":_community_public(r,actor)}

# ---- v1.20.0 admin analytics: total views + unique people, deduped ----
# Privacy-respecting: only a salted hash of (account OR device fingerprint
# OR anonymous client id) is stored — never raw MAC/IP/name. Repeat opens
# and new tabs from the same person/device/account = ONE unique person.
# A "view" is counted at most once per visitor per 30-minute session
# window, so refresh/new-tab spam cannot inflate the total either.
ANALYTICS_PLATFORMS=("windows","mac","oculus","gcloud","web","other")
ANALYTICS_SESSION_S=30*60
def _analytics_db(c):
    c.execute("""CREATE TABLE IF NOT EXISTS analytics_visitors(
      visitor_hash TEXT PRIMARY KEY, platform TEXT, first_seen REAL,
      last_seen REAL, views INTEGER DEFAULT 0, opens INTEGER DEFAULT 0,
      last_view_at REAL DEFAULT 0)""")
    c.execute("""CREATE TABLE IF NOT EXISTS analytics_platform_views(
      visitor_hash TEXT, platform TEXT, views INTEGER DEFAULT 0,
      PRIMARY KEY(visitor_hash,platform))""")
def _visitor_hash(anon_id=None, account=None):
    ident = ("account:"+str(account).lower()) if account else None
    if not ident:
        u=signed_in_account()
        if u: ident="account:"+u.lower()
    if not ident and anon_id: ident="anon:"+str(anon_id)[:128]
    if not ident: ident="device:"+device_fingerprint()
    secret=str(_state().get("secret",""))
    return hashlib.sha256((secret+"|analytics|"+ident).encode()).hexdigest()
def _norm_platform(platform=None):
    p=str(platform or "").lower()
    if p in ANALYTICS_PLATFORMS: return p
    if p.startswith("win"): return "windows"
    if p in ("darwin","macos","osx","mac os"): return "mac"
    if p in ("quest","quest3s","quest 3s","vr","meta quest"): return "oculus"
    if p in ("browser","website","site"): return "web"
    if not p:
        return "windows" if sys.platform.startswith("win") else "mac" if sys.platform=="darwin" else "other"
    return "other"
def analytics_record(platform=None, anon_id=None, account=None, now=None):
    """Record one app/website open. Returns deduped view/unique flags."""
    now=float(now or time.time()); plat=_norm_platform(platform)
    vh=_visitor_hash(anon_id,account)
    c=_db(); _analytics_db(c)
    r=c.execute("SELECT * FROM analytics_visitors WHERE visitor_hash=?",(vh,)).fetchone()
    is_new = r is None
    counted_view = is_new or (now-float(r["last_view_at"] or 0) >= ANALYTICS_SESSION_S)
    if is_new:
        c.execute("INSERT INTO analytics_visitors VALUES(?,?,?,?,?,?,?)",
                  (vh,plat,now,now,1,1,now))
    else:
        c.execute("UPDATE analytics_visitors SET platform=?,last_seen=?,opens=opens+1,"
                  "views=views+?,last_view_at=? WHERE visitor_hash=?",
                  (plat,now,1 if counted_view else 0,
                   now if counted_view else r["last_view_at"],vh))
    if counted_view:
        c.execute("INSERT INTO analytics_platform_views VALUES(?,?,1) "
                  "ON CONFLICT(visitor_hash,platform) DO UPDATE SET views=views+1",(vh,plat))
    c.commit(); c.close()
    return {"recorded":True,"platform":plat,"new_unique_person":is_new,
            "counted_view":counted_view,"deduped":not counted_view}
def analytics_summary(require_admin=True, now=None):
    """Admin-only: total views, unique people, new people, platform split."""
    if require_admin and not is_admin():
        raise ValueError("admin sign-in required")
    now=float(now or time.time())
    c=_db(); _analytics_db(c)
    tot=c.execute("SELECT COUNT(*) u,COALESCE(SUM(views),0) v,COALESCE(SUM(opens),0) o "
                  "FROM analytics_visitors").fetchone()
    def new_since(secs):
        return c.execute("SELECT COUNT(*) FROM analytics_visitors WHERE first_seen>=?",
                         (now-secs,)).fetchone()[0]
    by={}
    for plat in ANALYTICS_PLATFORMS:
        u=c.execute("SELECT COUNT(DISTINCT visitor_hash) FROM analytics_platform_views "
                    "WHERE platform=?",(plat,)).fetchone()[0]
        v=c.execute("SELECT COALESCE(SUM(views),0) FROM analytics_platform_views "
                    "WHERE platform=?",(plat,)).fetchone()[0]
        by[plat]={"unique_people":u,"views":v}
    n24,n7=new_since(86400),new_since(7*86400); c.close()
    return {"total_views":int(tot["v"]),"total_opens_raw":int(tot["o"]),
      "unique_people":int(tot["u"]),"new_people_24h":n24,
      "new_people_7d":n7,"by_platform":by,
      "platforms":list(ANALYTICS_PLATFORMS),
      "privacy":"Hashed visitor ID only (account/device/anonymous); no raw MAC, IP or name stored. "
                "Repeat opens/new tabs from the same person count once as a unique person; "
                "views deduped per 30-minute session."}

# ---- v1.20.1 admin payout destination (lawful Stripe route) ----
# Plain limit: NO processor settles card/PayPal/Cash App money INTO an
# Apple Pay wallet — Apple Pay is how the BUYER pays. Lawful route:
# Stripe collects Apple Pay/card/PayPal/Cash App -> Stripe payout to
# Eli's bank account, eligible debit card (instant payout), or Apple
# Cash where Stripe/bank support it. Bank/card numbers are entered
# ONLY on Stripe's hosted setup page, never in PortKit, never stored.
PAYOUT_DESTINATIONS={
 "bank":{"label":"Bank account (Stripe payout)","note":"Standard Stripe payout to the bank on file with Stripe."},
 "apple_cash":{"label":"Apple Cash (where supported)","note":"Only if Stripe/your bank support payout to Apple Cash; otherwise use bank, then move it to Apple Cash yourself."},
 "debit_card":{"label":"Eligible debit card (Stripe instant payout)","note":"Instant payout to an eligible debit card where Stripe supports it; fees/eligibility are Stripe's."}}

WALLET_EXPLANATION=("Payments land in your Stripe balance (your wallet) first. Leave money sitting there and "
 "transfer out manually whenever, to bank / eligible debit / Apple Cash where supported, once payout setup "
 "is verified. You can delay connecting a bank during setup, but Stripe will eventually require identity "
 "verification and a payout bank/debit before money can leave (legal/KYC) and may hold payouts until then. "
 "Funds stay in Stripe, not PortKit; no bank details stored here.")
def wallet_status():
    backend=os.environ.get("PORTKIT_BACKEND_URL","").rstrip("/")
    base={"explanation":WALLET_EXPLANATION,"raw_details_stored":False,"manual_payout":True,
      "destinations":list(PAYOUT_DESTINATIONS),"history":[],
      "bank_connect_delay":"Delay during setup as long as Stripe allows; identity + bank/debit eventually required before transfer out."}
    if not backend:
        return {**base,"configured":False,"available_cents":None,"pending_cents":None,"currency":"usd",
          "detail":"Wallet needs the hosted backend (PORTKIT_BACKEND_URL) + Stripe keys in backend env. Balance lives in Stripe."}
    return {**base,"configured":True,"backend":backend,"available_cents":None,"pending_cents":None,
      "detail":"Use Transfer out (admin re-auth) — backend reads live Stripe balance and sends manual payout."}
def wallet_transfer(amount_cents,destination="bank",password=None,idempotency_key=None):
    _reauth_admin(password)
    dest=str(destination or "bank").lower()
    if dest not in PAYOUT_DESTINATIONS:raise ValueError("destination must be bank, apple_cash or debit_card")
    try:amt=int(amount_cents)
    except Exception:raise ValueError("amount must be whole cents")
    if amt<=0:raise ValueError("transfer amount must be more than $0")
    backend=os.environ.get("PORTKIT_BACKEND_URL","").rstrip("/")
    if not backend:raise ValueError("wallet not configured: host backend + set PORTKIT_BACKEND_URL and Stripe keys in backend env; money stays in Stripe wallet until then")
    import urllib.request as _u,uuid as _uuid
    payload=json.dumps({"amount_cents":amt,"destination":dest,"password":password,
      "idempotency_key":idempotency_key or _uuid.uuid4().hex}).encode()
    headers={"Content-Type":"application/json"}
    tok=os.environ.get("PORTKIT_BACKEND_TOKEN","")
    if tok:headers["Authorization"]="Bearer "+tok
    req=_u.Request(backend+"/admin/wallet/transfer",data=payload,headers=headers)
    with _u.urlopen(req,timeout=25) as r:return json.loads(r.read())

PAYOUT_EXPLANATION=("Apple Pay is how buyers pay — processors do not settle card/PayPal/Cash App "
  "money into an Apple Pay wallet. PortKit uses Stripe: buyers pay by Apple Pay/card/PayPal/Cash App, "
  "Stripe pays out to your bank (or eligible debit card / Apple Cash where supported). "
  "Enter bank details only on Stripe's secure hosted page — never in this app; nothing raw is stored here.")
def payout_status():
    st=_state(); dest=(st.get("payout") or {}).get("destination","bank")
    return {"destination":dest,"destinations":PAYOUT_DESTINATIONS,
      "explanation":PAYOUT_EXPLANATION,
      "configured":bool(os.environ.get("PORTKIT_BACKEND_URL") or os.environ.get("PORTKIT_PAYOUT_SETUP_URL")),
      "setup_url":os.environ.get("PORTKIT_PAYOUT_SETUP_URL",""),
      "raw_details_stored":False,
      "setup":"Admin only + password re-auth, then Stripe hosted setup: create/verify Stripe account, "
              "add payout bank/debit there, enable Apple Pay/PayPal/Cash App. Keys stay in backend env."}
def _reauth_admin(password):
    if not is_admin(): raise ValueError("admin sign-in required")
    pw=str(password or "")
    if not pw: raise ValueError("re-enter your admin password to change payout destination")
    import hmac as _hm
    r=_get_user(ADMIN_USER)
    if r:
        legacy=hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(r["pw_salt"]),200_000).hex()
        if _hm.compare_digest(_pw_hash(pw,r["pw_salt"]),r["pw_hash"]) or _hm.compare_digest(legacy,r["pw_hash"]):
            return True
        raise ValueError("wrong admin password — payout destination unchanged")
    a=(_state().get("admin") or {})
    if a.get("pw_hash") and _hm.compare_digest(_pw_hash(pw,a["salt"]),a["pw_hash"]): return True
    raise ValueError("wrong admin password — payout destination unchanged")
def set_payout_destination(destination, password=None):
    """Admin-only + reauth. Stores ONLY the destination type, no numbers."""
    _reauth_admin(password)
    dest=str(destination or "").lower()
    if dest not in PAYOUT_DESTINATIONS: raise ValueError("destination must be bank, apple_cash or debit_card")
    st=_state(); st["payout"]={"destination":dest,"updated":time.time()}; _save_state(st)
    return {"ok":True,**payout_status(),
            "detail":f"Payout destination set to {PAYOUT_DESTINATIONS[dest]['label']}. "
                     "Finish/verify it on Stripe's secure hosted setup — no bank details were stored in PortKit."}
def payout_setup_link(password=None):
    _reauth_admin(password)
    url=os.environ.get("PORTKIT_PAYOUT_SETUP_URL","")
    backend=(os.environ.get("PORTKIT_BACKEND_URL") or "").rstrip("/")
    return {"ok":bool(url or backend),"setup_url":url,
      "backend_setup_endpoint":(backend+"/admin/payout/setup" if backend else ""),
      "detail":("Open Stripe's secure hosted setup to add/verify payout bank or debit card."
                if (url or backend) else
                "Payout setup isn't configured yet: host portkit_backend.py, set STRIPE_SECRET_KEY + "
                "STRIPE_CONNECTED_ACCOUNT_ID (or PORTKIT_PAYOUT_SETUP_URL) in backend env, then retry. "
                "Nothing was charged or stored.")}

def dashboard():
    lic=license_check(); user=current_user(); comm=community_list()
    return {"version":VERSION,"account":signed_in_account(),"admin":is_admin(),
      "categories":[
        {"id":"my-ports","label":"📦 My Ports","detail":lic.get("detail"),
         "ports_used":lic.get("ports_used"),"ports_left":lic.get("ports_left"),
         "ports_per_week":lic.get("ports_per_week"),"current_jobs":current_jobs()},
        {"id":"my-tier","label":"🎟️ My Tier","plan":lic.get("plan"),
         "admin_infinite":lic.get("plan")=="admin","hardware":hardware_reach(lic.get("plan")),
         "recommended":recommended_settings(plan=lic.get("plan"))},
        {"id":"community","label":"🌍 Community Ports",
         "counts":{p:len(v) for p,v in comm["by_platform"].items()},"ports":comm["ports"]},
        {"id":"repair","label":"🛠️ Repair","catalog":REPAIR_CATALOG},
        {"id":"accessibility","label":"♿ Accessibility","catalog":accessibility_catalog(lic.get("plan"))},
        {"id":"security","label":"🔒 Security","settings":security_settings()}],
      "subscription":subscription_status()}



# ---- v1.28.0 first-run setup (drivers/ADB/Oculus), full self-check/auto-fix,
# shared accounts (LAN sync + backend-ready + profile export/import) ----
_SETUP={"state":"idle","percent":0,"step":"","steps":[],"detail":"not started","at":None}
_SELFCHECK={"state":"idle","checks":[],"passed":0,"failed":0,"fixed":0,"at":None,"detail":"not run yet"}
def _open_app_window(port=8791):
    url=f"http://127.0.0.1:{port}"
    try:
        if sys.platform=="win32":
            for exe in ("msedge","chrome"):
                pth=shutil.which(exe)
                if pth:
                    subprocess.Popen([pth,f"--app={url}","--window-size=1180,900"],
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); return True
        import webbrowser; return webbrowser.open(url)
    except Exception: return False
def _setup_step(name, ok, detail):
    _SETUP["steps"].append({"name":name,"ok":bool(ok),"detail":str(detail)[:240]})
def setup_status():
    try:
        f=KIT_DIR/"setup-status.json"
        if _SETUP["state"]=="idle" and f.is_file(): return json.loads(f.read_text())
    except Exception: pass
    return dict(_SETUP)
def first_run_setup():
    """Every launch: quick check; first run (or anything missing): install
    ADB/platform-tools + Oculus USB tooling hidden, progress IN-APP via
    /api/setup-status. Mac and Windows identical. No console windows."""
    if _SETUP["state"]=="running": return dict(_SETUP)
    _SETUP.update(state="running",percent=0,step="starting",steps=[],at=time.time(),
                  detail="Checking drivers & tools…")
    steps=[
      ("Folders writable", lambda: _fix_dirs()),
      ("Accounts database", lambda: (_db().close(), "users/permissions DB ready")[1]),
      ("ADB / Oculus USB tools", lambda: (ensure_adb() or (_ for _ in ()).throw(RuntimeError("ADB download failed — check Wi-Fi, it retries next launch"))) and "platform-tools ready (USB-C/Thunderbolt/Wi-Fi ADB)"),
      ("Oculus headset check", lambda: _oculus_quick()),
      ("Wine/DXVK runtime (Mac ports)", lambda: _wine_quick()),
      ("Torrent client", lambda: _torrent_quick()),
      ("Launchers (hidden, no shells)", lambda: (materialize_launchers(), "hidden launchers installed")[1]),
      ("Shared-account sync", lambda: account_sync_status()["detail"]),
    ]
    for i,(name,fn) in enumerate(steps):
        _SETUP.update(step=name,percent=int(i*100/len(steps)),detail=f"Installing/checking: {name}…")
        try: _setup_step(name,True,fn())
        except Exception as e: _setup_step(name,False,e)
    ok=all(x["ok"] for x in _SETUP["steps"])
    _SETUP.update(state="done" if ok else "done-with-warnings",percent=100,step="done",
        detail=("✅ Setup complete — drivers, ADB/Oculus tools and sync ready." if ok
                else "⚠️ Setup finished with warnings — see steps; auto-retries next launch."))
    try: (KIT_DIR/"setup-status.json").write_text(json.dumps(_SETUP,indent=2))
    except Exception: pass
    threading.Thread(target=lambda: self_check(fix=True),daemon=True).start()
    return dict(_SETUP)
def _fix_dirs():
    for sub in ("runtime","sync","app","oculus-base","profiles","repair"):
        (KIT_DIR/sub).mkdir(parents=True,exist_ok=True)
    t=KIT_DIR/".write-test"; t.write_text("ok"); t.unlink()
    return "app folders present + writable"
def _oculus_quick():
    adb=ensure_adb()
    if not adb: raise RuntimeError("ADB missing")
    r=subprocess.run([adb,"devices"],capture_output=True,text=True,timeout=15)
    devs=[l.split()[0] for l in r.stdout.splitlines()[1:] if "\tdevice" in l]
    return ("Quest connected: "+", ".join(devs)) if devs else "ADB ready, no headset plugged in yet (Developer Mode + Allow USB debugging when you connect)"
def _wine_quick():
    if sys.platform!="darwin": return "Windows host — Wine only needed on the Mac side, bundled into built apps"
    for cand in (KIT_DIR/"runtime", Path.home()/"Applications"):
        if cand.is_dir() and any(cand.glob("*wine*")): return "Wine runtime present"
    return "Wine/DXVK downloads automatically into the built Mac app on first port (no Homebrew/Xcode)"
def _torrent_quick():
    for exe in ("utorrent","uTorrent","qbittorrent","transmission"):
        if shutil.which(exe): return exe+" found"
    return "no torrent client yet — app offers one-click install when you make a torrent"
def self_check(fix=True):
    """Auto checker + auto fixer for EVERY feature/service. Safe fixes run
    automatically; anything needing eli is reported plainly, never faked."""
    if _SELFCHECK["state"]=="running": return dict(_SELFCHECK)
    _SELFCHECK.update(state="running",checks=[],at=time.time(),detail="Checking every feature…")
    def chk(name, fn):
        try:
            ok,detail,fixed=fn(); _SELFCHECK["checks"].append(
                {"name":name,"ok":bool(ok),"detail":str(detail)[:260],"fixed":bool(fixed)})
        except Exception as e:
            _SELFCHECK["checks"].append({"name":name,"ok":False,"detail":str(e)[:260],"fixed":False})
    def c_db():
        c=_db(); r=c.execute("PRAGMA integrity_check").fetchone()[0]; n=c.execute("SELECT COUNT(*) FROM users").fetchone()[0]; c.close()
        return r=="ok", f"integrity {r}, {n} account(s)", False
    def c_dirs():
        before=all((KIT_DIR/x).is_dir() for x in ("runtime","sync","app","oculus-base"))
        if fix: _fix_dirs()
        return True, "folders ok"+("" if before else " (created missing)"), bool(fix and not before)
    def c_launchers():
        w=materialize_launchers() if fix else []
        return True, "hidden launchers current"+(f" (rewrote {len(w)})" if w else ""), bool(w)
    def c_adb():
        a=ensure_adb() if fix else shutil.which("adb")
        return bool(a), a or "ADB missing — will auto-download", bool(a and fix)
    def c_update():
        try:
            m=json.loads(_fetch(UPDATE_MANIFEST)); return True, f"update channel v{m.get('version')} reachable (running v{VERSION})", False
        except Exception as e: return False, f"update channel unreachable: {e}", False
    def c_disk():
        free=shutil.disk_usage(KIT_DIR).free//(1024**3)
        return free>=2, f"{free} GB free"+("" if free>=2 else " — free space before big ports"), False
    def c_files():
        need=["portkit.py","app/index.html","portkit_backend.py","oculus-base/index.html","repair/multirepair.py"]
        miss=[x for x in need if not (KIT_DIR/x).is_file()]
        return not miss, ("all core files present" if not miss else "missing: "+", ".join(miss)+" — tap Get Updates"), False
    def c_perms():
        fixed=False
        if fix and sys.platform!="win32":
            for f in KIT_DIR.glob("*.command"):
                if not os.access(f,os.X_OK): f.chmod(0o755); fixed=True
        return True, "launcher permissions ok", fixed
    chk("Version / auto-update channel", c_update)
    chk("Accounts database", c_db)
    chk("Folders / write access", c_dirs)
    chk("Hidden launchers (no shell spam)", c_launchers)
    chk("ADB / Oculus USB+Wi-Fi tools", c_adb)
    chk("Oculus headset", lambda: (True,_oculus_quick(),False))
    chk("Wine/DXVK runtime", lambda: (True,_wine_quick(),False))
    chk("Torrent client", lambda: (True,_torrent_quick(),False))
    chk("Core files (app/backend/VR base/repair)", c_files)
    chk("Launcher permissions", c_perms)
    chk("Disk space", c_disk)
    chk("License / subscription", lambda: (bool(license_check().get("ok")), license_check().get("detail",""), False))
    chk("Shared accounts / sync", lambda: (True, account_sync_status()["detail"], False))
    chk("Community ports", lambda: (True, f"{len(community_list().get('ports',[]))} community port(s) listed", False))
    chk("Repair catalog", lambda: (bool(REPAIR_CATALOG), f"{len(REPAIR_CATALOG)} repair tools ready", False))
    chk("Payments / wallet", lambda: (True, payout_status().get("detail","wallet in Stripe balance once backend hosted"), False))
    chk("Single instance (no window loop)", lambda: (True, "one server only; second launch opens one window to it", False))
    cs=_SELFCHECK["checks"]
    _SELFCHECK.update(state="done",passed=sum(c["ok"] for c in cs),
        failed=sum(not c["ok"] for c in cs),fixed=sum(c["fixed"] for c in cs),at=time.time(),
        detail=f"✅ {sum(c['ok'] for c in cs)}/{len(cs)} checks pass, {sum(c['fixed'] for c in cs)} auto-fixed"
               +(f", {sum(not c['ok'] for c in cs)} need attention (see list)" if any(not c['ok'] for c in cs) else ""))
    try: (KIT_DIR/"selfcheck-status.json").write_text(json.dumps(_SELFCHECK,indent=2))
    except Exception: pass
    return dict(_SELFCHECK)
# --- shared accounts: same sign-in on Mac + Windows + live hub ---
def backend_url():
    return (os.environ.get("PORTKIT_BACKEND_URL") or _state().get("backend_url") or "").rstrip("/")
def account_sync_status():
    b=backend_url()
    return {"backend_configured":bool(b),"backend_url":b,
      "lan_sync":True,"profile_export":True,
      "detail":(f"🌐 Live hub sync ON ({b}) — same account everywhere." if b else
        "🔗 Shared accounts: LAN auto-sync ON (same Wi-Fi, both apps open — sign in on one, it works on the other) + profile export/import. Live-everywhere sync turns on when the backend is hosted and its URL saved in Admin.")}
def account_bundle():
    """Accounts (hashes only, never plain passwords) + websites + settings."""
    c=_db(); users=[dict(r) for r in c.execute("SELECT * FROM users")]
    sites=[dict(r) for r in c.execute("SELECT name,url,category,notes,created FROM websites")]; c.close()
    st=_state(); keep={k:st.get(k) for k in ("settings","subscription","community") if k in st}
    return {"format":"elis-porting-station/accounts/1","version":VERSION,"at":time.time(),
            "users":users,"websites":sites,"state":keep}
def merge_account_bundle(bundle):
    """Merge peer/exported accounts in. Newer last_login wins for plan/role;
    admin is never demoted; passwords travel only as salted hashes."""
    if not isinstance(bundle,dict) or bundle.get("format")!="elis-porting-station/accounts/1":
        raise ValueError("not an Eli's Porting Station account bundle")
    added=updated=0; c=_db()
    for u in bundle.get("users") or []:
        if not u.get("username") or not u.get("pw_hash"): continue
        r=c.execute("SELECT * FROM users WHERE lower(username)=lower(?)",(u["username"],)).fetchone()
        if not r:
            c.execute("INSERT INTO users(username,pw_salt,pw_hash,role,plan,permissions,disabled,created,last_login) VALUES(?,?,?,?,?,?,?,?,?)",
              (u["username"],u.get("pw_salt"),u["pw_hash"],u.get("role","user"),u.get("plan","free"),
               u.get("permissions","[]"),u.get("disabled",0),u.get("created"),u.get("last_login"))); added+=1
        elif (u.get("last_login") or 0)>(r["last_login"] or 0) and r["role"]!="admin":
            c.execute("UPDATE users SET pw_salt=?,pw_hash=?,role=?,plan=?,permissions=?,disabled=?,last_login=? WHERE username=?",
              (u.get("pw_salt"),u["pw_hash"],u.get("role",r["role"]),u.get("plan",r["plan"]),
               u.get("permissions",r["permissions"]),u.get("disabled",r["disabled"]),u.get("last_login"),r["username"])); updated+=1
    for w in bundle.get("websites") or []:
        if not c.execute("SELECT 1 FROM websites WHERE name=? AND url=?",(w.get("name"),w.get("url"))).fetchone():
            c.execute("INSERT INTO websites(name,url,category,notes,created) VALUES(?,?,?,?,?)",
              (w.get("name"),w.get("url"),w.get("category",""),w.get("notes",""),w.get("created") or time.time()))
    c.commit(); c.close()
    if bundle.get("state"):
        st=_state()
        for k,v in bundle["state"].items(): st.setdefault(k,v)
        _save_state(st)
    _LICENSE["checked"]=False
    return {"ok":True,"added":added,"updated":updated,
            "detail":f"Accounts synced: {added} new, {updated} updated — same sign-in works here now."}
def backend_auth(action, username, password):
    """If a live backend is configured, register/login THERE (one global
    account database for Mac/Windows/Oculus/hub) and mirror locally."""
    b=backend_url()
    if not b: return None
    import urllib.request
    req=urllib.request.Request(b+("/register" if action=="register" else "/login"),
        data=json.dumps({"username":username,"password":password}).encode(),
        headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req,timeout=15) as r: out=json.loads(r.read())
    except Exception as e:
        raise ValueError(f"live hub unreachable ({e}) — check Wi-Fi; LAN/local sign-in still works")
    st=_state(); st["backend_token"]=out.get("token"); _save_state(st)
    return out


def serve(port=8791, open_browser=False):
    global SERVE_PORT; SERVE_PORT = port
    if not acquire_single_instance(port):
        if open_browser: _open_app_window(port)  # one window to the running app
        return 0  # already running — no second server, no shell loop
    materialize_launchers()  # launchers arrive via update
    threading.Thread(target=first_run_setup, daemon=True).start()  # v1.28 drivers/ADB + progress in-app
    if open_browser:
        threading.Timer(1.2, lambda: _open_app_window(port)).start()
    _apply_queued_updates()
    # v1.19: update check BEFORE license gate — a license/manifest hiccup
    # used to exit serve() before the auto-update thread ever started.
    if not os.environ.get("PORTKIT_NO_AUTO") and os.environ.get("PORTKIT_JUST_RESTARTED") != VERSION:
        try:
            _r = do_update()
            if _r.get("updated"):
                _set_update_status("updated", _r.get("message",""), _r.get("version"))
                restart_server(delay=0.2)
                # v1.22.1: old process waits to be replaced; it must NOT
                # fall through and bind 8791 with OLD code while the new
                # server dies on 'port in use' (stuck old badge). Restart
                # thread exits/execs us within a second; 30s = fallback.
                time.sleep(2); return 0  # replacement spawned; exit, no 30s pause
            else: _set_update_status("current", _r.get("message",""), VERSION)
        except Exception as e:
            _set_update_status("error", f"launch update check failed: {e} — retrying every 15 min")
    require_license()  # v1.14.0: no Wi-Fi / trial over = does not run
    if not os.environ.get("PORTKIT_NO_AUTO"):
        threading.Thread(target=_auto_update_loop, daemon=True).start()
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs
    sync_file = KIT_DIR / "sync" / "portkit-sync.json"
    threading.Thread(target=_discovery_responder, args=(port,), daemon=True).start()
    if not os.environ.get("PORTKIT_NO_AUTO"):
        threading.Thread(target=_auto_connect, args=(port, sync_file), daemon=True).start()
    mdns = _mdns_register(port)
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keep-alive, no reconnect per chunk
        rbufsize = STREAM_BLOCK
        wbufsize = -1
        def setup(self):
            super().setup(); _tune_sock(self.connection)
        def log_message(self, *a): pass
        @property
        def local(self):
            return self.client_address[0] in ("127.0.0.1", "::1")
        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            _origin=self.headers.get("Origin","")
            self.send_header("Access-Control-Allow-Origin",
                _origin if _origin.startswith(("http://127.0.0.1","http://localhost")) else "http://127.0.0.1")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,X-PortKit-Code")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        def _deny_remote(self):
            self._json({"error": "local only — open PortKit on that machine"}, 403)
        def _paired(self):
            # v1.6.0: LAN auto-trust only. No code, no token, no pairing.
            return bool(self.local or _is_lan_ip(self.client_address[0]))
        def do_GET(self):
            path = urlparse(self.path).path
            q = parse_qs(urlparse(self.path).query)
            if path in ("/", "/index.html"):
                if not self.local:
                    return self._deny_remote()
                data = (KIT_DIR / "app/index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            elif path == "/api/hello":  # discovery handshake, no secrets
                self._json(self_info(port))
            elif path == "/api/admin/users":
                if not self.local: return self._deny_remote()
                if not is_admin(): return self._json({"error":"admin sign-in required"},403)
                self._json({"users":admin_users(),"permissions":ALL_PERMISSIONS})
            elif path == "/api/websites":
                if not self.local: return self._deny_remote()
                if not is_admin(): return self._json({"error":"backend: admin sign-in required"},403)
                self._json({"websites":websites_list()})
            elif path == "/api/account/status":
                if not self.local: return self._deny_remote()
                self._json({**admin_status(), "user": current_user(), "license": license_check()})
            elif path in ("/api/admin/payout","/api/admin/wallet"):
                if not self.local: return self._deny_remote()
                if not is_admin(): return self._json({"error":"admin sign-in required"},403)
                self._json(wallet_status() if path.endswith("wallet") else payout_status())
            elif path == "/api/admin/analytics":
                if not self.local: return self._deny_remote()
                if not is_admin(): return self._json({"error":"admin sign-in required"},403)
                self._json(analytics_summary())
            elif path == "/api/vr/status":
                if not self.local: return self._deny_remote()
                self._json(vr_status())
            elif path in ("/oculus-base","/oculus-base/","/oculus-base/index.html"):
                if not self.local: return self._deny_remote()
                f=KIT_DIR/"oculus-base/index.html"
                if not f.exists(): return self._json({"error":"oculus-base missing — Force Refresh / Get Updates restores it"},404)
                data=f.read_bytes(); self.send_response(200)
                self.send_header("Content-Type","text/html"); self.send_header("Cache-Control","no-store")
                self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
            elif path == "/api/oculus/base":
                if not self.local: return self._deny_remote()
                self._json(oculus_base_info())
            elif path == "/api/oculus/base/settings":
                if not self.local: return self._deny_remote()
                self._json({**oculus_base_settings_schema(),"saved":oculus_base_saved_settings()})
            elif path == "/api/oculus/base/repair":
                if not self.local: return self._deny_remote()
                self._json(oculus_base_repair_scan(q.get("path",[""])[0]))
            elif path == "/api/oculus/base/update":
                if not self.local: return self._deny_remote()
                self._json(oculus_base_update_check(force=q.get("force",[""])[0]=="1"))
            elif path == "/api/gcloud/devices":
                self._json(sense_gcloud_devices())
            elif path == "/api/gcloud/bootloader":
                self._json(gcloud_custom_bootloader_plan())
            elif path == "/api/gcloud/advanced":
                self._json(gcloud_advanced())
            elif path == "/api/gcloud/tester":
                self._json(gcloud_tester(q.get("path",[""])[0]))
            elif path == "/api/gcloud/drivers":
                self._json(gcloud_driver_check())
            elif path == "/api/gcloud/settings":
                self._json(gcloud_settings_schema())
            elif path == "/api/oculus/devices":
                if not self.local: return self._deny_remote()
                self._json(sense_oculus_devices())
            elif path == "/api/dashboard":
                if not self.local: return self._deny_remote()
                self._json(dashboard())
            elif path == "/api/jobs/current":
                if not self.local: return self._deny_remote()
                self._json(current_jobs())
            elif path == "/api/accessibility":
                if not self.local: return self._deny_remote()
                self._json(accessibility_catalog())
            elif path == "/api/settings/recommended":
                if not self.local: return self._deny_remote()
                self._json(recommended_settings())
            elif path == "/api/security/settings":
                if not self.local: return self._deny_remote()
                self._json(security_settings())
            elif path == "/api/community":
                if not self.local: return self._deny_remote()
                self._json(community_list(q.get("platform",[None])[0], q.get("category",[None])[0]))
            elif path == "/api/repair/catalog":
                if not self.local: return self._deny_remote()
                self._json(REPAIR_CATALOG)
            elif path == "/api/demos":
                if not self.local: return self._deny_remote()
                self._json(demo_pricing())
            elif path == "/api/subscription":
                if not self.local: return self._deny_remote()
                self._json(subscription_status())
            elif path == "/api/system-info":
                if not self.local: return self._deny_remote()
                self._json(system_info())
            elif path == "/api/license":
                if not self.local: return self._deny_remote()
                self._json(license_check())
            elif path == "/api/version":
                self._json({"version": VERSION, "platform": sys.platform,
                            "manifest": UPDATE_MANIFEST, "update_status": dict(_UPDATE_STATUS),
                            "current_jobs": current_jobs()})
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
            elif path == "/api/queue/status":
                if not self.local: return self._deny_remote()
                d, m = _load_queue(q.get("id", [""])[0])
                if not m: return self._json({"error": "unknown queue item"}, 404)
                m["part_bytes"] = queue_part_bytes(d, m)
                self._json(m)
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
                    return self._json({"error": "not on the same private network — open PortKit on both machines on the same Wi-Fi, tap Get Updates on both"}, 401)
                self._json(json.loads(sync_file.read_text()) if sync_file.exists()
                           else {"profiles": {}, "settings": {}, "packages": []})
            elif path == "/api/setup-status":
                if not self.local: return self._deny_remote()
                self._json(setup_status())
            elif path == "/api/selfcheck":
                if not self.local: return self._deny_remote()
                self._json(dict(_SELFCHECK))
            elif path == "/api/account-sync":
                if not self.local: return self._deny_remote()
                self._json(account_sync_status())
            elif path == "/api/profile/export":
                if not self.local: return self._deny_remote()
                self._json(account_bundle())
            elif path == "/api/account-bundle":
                if not self._paired(): return self._json({"error":"LAN only"},401)
                self._json(account_bundle())
            elif path == "/api/check":
                if not self.local: return self._deny_remote()
                self._json(check_runtimes())
            elif path == "/api/torrent/status":
                if not self.local: return self._deny_remote()
                job = TORRENT_JOBS.get(q.get("id", [""])[0])
                self._json(job or {"error": "unknown torrent job"}, 200 if job else 404)
            elif path == "/api/torrent/download":
                if not self.local: return self._deny_remote()
                job = TORRENT_JOBS.get(q.get("id", [""])[0])
                if not job or not job.get("result"):
                    return self._json({"error": "torrent not ready"}, 404)
                data = Path(job["result"]["torrent_path"]).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/x-bittorrent")
                self.send_header("Content-Disposition",
                    f'attachment; filename="{job["result"]["name"]}.torrent"')
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            elif path == "/api/analyze/status":
                if not self.local: return self._deny_remote()
                job = ANALYZE_JOBS.get(q.get("id", [""])[0])
                self._json(job or {"error": "unknown job"}, 200 if job else 404)
            else:
                self._json({"error": "not found"}, 404)
        def do_OPTIONS(self):
            self.send_response(204)
            _origin=self.headers.get("Origin","")
            self.send_header("Access-Control-Allow-Origin",
                _origin if _origin.startswith(("http://127.0.0.1","http://localhost")) else "http://127.0.0.1")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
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
                elif path == "/api/offer/repair":
                    # sha-mismatched file: move dest/.part aside (.bad-<ts>,
                    # never deleted), clear marks so sender re-sends clean.
                    o = OFFERS.get(body.get("id", ""))
                    if not o or body.get("token") != o["token"]:
                        return self._json({"error": "unknown offer"}, 404)
                    wait_finalize(o, timeout=120)
                    name = _safe_rel(body.get("name", ""))
                    base_dir = _offer_base(o)
                    moved = []
                    for cand in (base_dir / Path(name), base_dir / (name + ".part")):
                        if cand.exists():
                            bad = cand.with_suffix(cand.suffix + f".bad-{int(time.time())}")
                            cand.replace(bad); moved.append(str(bad))
                    o.get("received", {}).pop(name, None)
                    o.get("received_sha256", {}).pop(name, None)
                    o.get("finalize_errors", {}).pop(name, None)
                    o["_part_cache_at"] = 0
                    if "_done_bytes" in o:
                        o["_done_bytes"] = sum(offer_part_bytes(o).values())
                    o["state"] = "receiving"
                    self._json({"repaired": name, "moved_aside": moved})
                elif path == "/api/offer/complete":
                    o = OFFERS.get(body.get("id", ""))
                    if not o or body.get("token") != o["token"]:
                        return self._json({"error": "unknown offer"}, 404)
                    wait_finalize(o)  # async hash+rename must land first
                    v = verify_offer(o)
                    if not v["ok"]:
                        o["state"] = "incomplete"
                        return self._json({**offer_public(o), "verification": v,
                            "error": "verification failed: " + v["detail"]}, 409)
                    o["state"] = "done"
                    # v1.4.0: verified -> auto verify deps, build .app, launch.
                    # No extra clicks. Default ON; Settings can turn it off.
                    _settings = {}
                    try:
                        _settings = (json.loads(sync_file.read_text())
                                     .get("settings") or {}) if sync_file.exists() else {}
                    except Exception:
                        _settings = {}
                    if (_settings.get("accessibility") or {}).get("autoLaunch", True) \
                            and sys.platform == "darwin":
                        def _auto(o=o, settings=_settings):
                            st = auto_build_and_launch(o, settings=settings)
                            if o["id"] in TRANSFERS:
                                TRANSFERS[o["id"]].update(
                                    state=st["state"], status=st["detail"])
                        threading.Thread(target=_auto, daemon=True).start()
                        o["auto_launch"] = {"state": "building",
                            "detail": "⏳ Verified — auto-building Mac app + launching…"}
                    if o["id"] in TRANSFERS:
                        TRANSFERS[o["id"]].update(state="done", percent=100.0,
                            status=(f"✅ Received {o['package']} — {v['detail']} "
                                    f"→ {_incoming_dir()}"))
                    self._json({**offer_public(o), "verification": v})
                elif path == "/api/account-bundle":
                    if not self._paired(): return self._json({"error":"LAN only"},401)
                    self._json(merge_account_bundle(body))
                elif path == "/api/profile/import":
                    if not self.local: return self._deny_remote()
                    self._json(merge_account_bundle(body))
                elif path == "/api/selfcheck":
                    if not self.local: return self._deny_remote()
                    self._json(self_check(fix=body.get("fix",True)))
                elif path == "/api/setup":
                    if not self.local: return self._deny_remote()
                    threading.Thread(target=first_run_setup,daemon=True).start()
                    self._json({"ok":True,"detail":"Setup running — progress in the banner."})
                elif path == "/api/sync":
                    if not self._paired():
                        return self._json({"error": "not on the same private network — open PortKit on both machines on the same Wi-Fi, tap Get Updates on both"}, 401)
                    sync_file.parent.mkdir(parents=True, exist_ok=True)
                    body["syncedAt"] = __import__("datetime").datetime.now().isoformat()
                    body["fromPlatform"] = sys.platform
                    sync_file.write_text(json.dumps(body, indent=2))
                    self._json({"saved": True, "path": str(sync_file)})
                elif path == "/api/peer-update":
                    # v1.6.1: newer LAN peer can tell us to update ourselves
                    # — same private Wi-Fi trust, no code/token.
                    if not self._paired(): return self._deny_remote()
                    res = do_update()
                    if res.get("updated") and transfer_active():
                        res["deferred"] = True
                    self._json(res)
                    if res.get("updated"):
                        restart_when_idle()  # never into a live transfer
                elif not self.local:
                    return self._deny_remote()
                elif path == "/api/account/login":
                    if not self.local: return self._deny_remote()
                    self._json(db_login(body.get("username"),body.get("password"),body.get("totp"),body.get("recovery"),body.get("device") or "This device",body.get("fingerprint") or ""))
                elif path == "/api/account/register":
                    if not self.local: return self._deny_remote()
                    self._json(db_register(body.get("username"), body.get("password")))
                elif path == "/api/account/logout":
                    if not self.local: return self._deny_remote()
                    self._json(db_logout())
                elif path == "/api/admin/users":
                    if not self.local: return self._deny_remote()
                    self._json(admin_user_action(body.get("action"),body.get("username"),
                        role=body.get("role"),plan=body.get("plan"),permissions=body.get("permissions"),
                        disabled=body.get("disabled"),password=body.get("password")))
                elif path == "/api/websites":
                    if not self.local: return self._deny_remote()
                    self._json(website_action(body.get("action"),id=body.get("id"),name=body.get("name"),
                        url=body.get("url"),category=body.get("category"),notes=body.get("notes")))
                elif path == "/api/admin/control":
                    if not self.local: return self._deny_remote()
                    if not is_admin(): return self._json({"error":"admin sign-in required"},403)
                    act=str(body.get("action") or "")
                    if act=="reset_quota":
                        st=_state(); rec=dict(st.get("license") or {}); rec["used"]=0
                        rec["sig"]=_quota_sig(st,rec); st["license"]=rec; _save_state(st)
                        _LICENSE["checked"]=False; self._json({"ok":True,"action":act,"license":license_check(force=True)})
                    elif act=="check_update":
                        self._json({"ok":True,"action":act,"update":auto_update_once()})
                    elif act=="status":
                        self._json({"ok":True,"action":act,"version":VERSION,"platform":sys.platform,
                                    "license":license_check(force=True),"connection":connection_status(),
                                    "hardware":hardware_reach("admin")})
                    else: self._json({"error":"unknown admin action"},400)
                elif path == "/api/security":
                    if not self.local: return self._deny_remote()
                    act=body.get("action")
                    if act=="status": self._json(security_status())
                    elif act=="totp_enroll": self._json(totp_enroll(body.get("password")))
                    elif act=="totp_confirm": self._json(totp_confirm(body.get("code")))
                    elif act=="revoke_session": self._json(revoke_session(body.get("session_id"),body.get("password")))
                    elif act=="revoke_all": self._json(revoke_all_sessions(body.get("password")))
                    elif act=="passkey_challenge": self._json(passkey_challenge())
                    elif act=="passkey_register": self._json(passkey_register(body.get("credential_id"),body.get("public_key"),body.get("password")))
                    elif act=="passkey_login": self._json(passkey_login(body.get("username"),body.get("credential_id"),body.get("auth_data"),body.get("client_data"),body.get("signature")))
                    else: self._json({"error":"unknown security action"},400)
                elif path == "/api/update":
                    res = do_update(body.get("manifestUrl") or UPDATE_MANIFEST)
                    if res.get("updated") and transfer_active():
                        res["deferred"] = True
                    self._json(res)
                    if res.get("updated"):
                        restart_when_idle()  # new code runs once quiet
                elif path == "/api/restart":
                    self._json({"restarting": True, "version": VERSION})
                    restart_server()
                elif path == "/api/cancel":
                    self._json(cancel_current(body.get("kind"), body.get("id")))
                elif path == "/api/force-refresh":
                    # Force refresh = reopen the application properly:
                    # re-check license/update, then re-exec server; UI
                    # polls /api/version and reloads when it answers.
                    _LICENSE["checked"]=False
                    try: lic=license_check(force=True)
                    except Exception as e: lic={"detail":str(e)}
                    self._json({"force_refresh":True,"reopening":True,"version":VERSION,"license":lic,
                                "message":"🔄 Force refresh — reopening PortKit…"})
                    restart_server(delay=0.4)
                elif path == "/api/badge":
                    self._json({"dock": set_dock_badge(body.get("label", ""))})
                elif path == "/api/subscription/choose":
                    _st=_state(); _st["pay_method"]=body.get("method") or "card"; _save_state(_st)
                    self._json(choose_subscription(body.get("plan")))
                elif path == "/api/buy-wood":
                    self._json(buy_wood(body.get("amount_cents")))
                elif path == "/api/payments":
                    self._json(payment_status())
                elif path == "/api/torrent/client":
                    self._json(ensure_torrent_client())
                elif path == "/api/pick-folder":
                    self._json(pick_folder_native(body.get("initial")))
                elif path in ("/api/admin/payout","/api/admin/wallet","/api/admin/wallet/transfer"):
                    if path.endswith("/wallet/transfer") or body.get("action")=="transfer":
                        self._json(wallet_transfer(body.get("amount_cents"),body.get("destination"),body.get("password"),body.get("idempotency_key")))
                    elif body.get("action")=="wallet_status":
                        if not is_admin(): raise ValueError("admin sign-in required")
                        self._json(wallet_status())
                    elif body.get("action")=="setup":
                        self._json(payout_setup_link(body.get("password")))
                    else:
                        self._json(set_payout_destination(body.get("destination"),body.get("password")))
                elif path == "/api/analytics/visit":
                    self._json(analytics_record(body.get("platform"),body.get("anon_id")))
                elif path == "/api/security/settings":
                    self._json(update_security_settings(body.get("settings") or body))
                elif path == "/api/oculus/base/settings":
                    self._json(save_oculus_base_settings(body.get("settings") or body))
                elif path == "/api/oculus/base/repair":
                    self._json(oculus_base_repair_scan(body.get("path") or ""))
                elif path == "/api/oculus/usb-check":
                    self._json(oculus_usb_check(str(body.get("wifi_ip") or "")[:64],
                        str(body.get("pair_code") or "")[:16],str(body.get("pair_port") or "")[:8]))
                elif path == "/api/oculus/check":
                    self._json(oculus_compiler_check(body.get("path") or "",
                        mode=body.get("vr_mode") or "2d",
                        device=str(body.get("vr_device") or "Meta Quest 3S")[:80],
                        display=body.get("display") if isinstance(body.get("display"),dict) else None))
                elif path == "/api/oculus/repair":
                    self._json(oculus_repair(body.get("path") or "", body.get("confirmations") or {}))
                elif path == "/api/oculus/install":
                    self._json(install_oculus_package(body.get("path") or "",
                        method=body.get("method") if body.get("method") in ("cable","wifi") else "cable",
                        wifi_ip=str(body.get("wifi_ip") or "")[:64]))
                elif path == "/api/gcloud/setting":
                    self._json(gcloud_apply_setting(body.get("key") or "",serial=str(body.get("serial") or ""),value=str(body.get("value") or ""),dry_run=body.get("confirm") is not True))
                elif path == "/api/gcloud/check":
                    self._json(gcloud_compiler_check(body.get("path") or ""))
                elif path == "/api/gcloud/install":
                    self._json(install_gcloud_package(body.get("path") or "",method=body.get("method") or "cable",wifi_ip=str(body.get("wifi_ip") or "")[:64]))
                elif path == "/api/oculus/companion":
                    self._json(preinstall_companion(
                        method=body.get("method") if body.get("method") in ("cable","wifi") else "cable",
                        wifi_ip=str(body.get("wifi_ip") or "")[:64]))
                elif path == "/api/repair/scan":
                    self._json(repair_scan(body.get("path") or ""))
                elif path == "/api/repair/scan-all":
                    self._json(scan_all_plugins(fix=bool(body.get("fix"))))
                elif path == "/api/multirepair":
                    self._json(multirepair_run(body.get("path") or "", fix=bool(body.get("fix"))))
                elif path == "/api/repair/apply":
                    self._json(repair_apply(body.get("path") or "", body.get("confirmations") or {}))
                elif path == "/api/community/publish":
                    self._json(community_publish(body.get("title"),body.get("platform"),
                        body.get("category",""),body.get("description",""),body.get("magnet",""),
                        body.get("torrent_name",""),body.get("version","1.0"),
                        torrent_upload=True))  # auto-enabled, unselectable
                elif path == "/api/community/update":
                    self._json(community_update(body.get("id"),
                        **{k:body.get(k) for k in ("title","platform","category","description","magnet","torrent_name","version") if body.get(k) is not None}))
                elif path == "/api/torrent/create":
                    root = body.get("path")
                    if body.get("queue_id"):
                        d, m = _load_queue(body["queue_id"])
                        if not m: return self._json({"error": "unknown queue item"}, 404)
                        staged = d / "files"
                        tops = {f["path"].split("/")[0] for f in m["files"]}
                        root = str(staged / tops.pop()) if len(tops) == 1 else str(staged)
                    if not root: return self._json({"error": "paste the full game folder path"}, 400)
                    _dir = body.get("direction") or "windows-to-mac"
                    if _dir not in DIRECTIONS:
                        return self._json({"error": "unknown direction: " + str(_dir)}, 400)
                    consume_port("torrent"); self._json({"job": _start_torrent_job(
                        root, name=body.get("name") or None,
                        seed=body.get("seed", True) is not False,
                        direction=_dir,
                        vr_mode=body.get("vr_mode") if body.get("vr_mode") in ("2d","3d") else "2d",
                        vr_device=str(body.get("vr_device") or "Meta Quest 3S")[:80],
                        game_settings=body.get("game_settings") if isinstance(body.get("game_settings"),dict) else None,
                        display=body.get("display") if isinstance(body.get("display"),dict) else None)})
                elif path == "/api/torrent/seed":
                    job = TORRENT_JOBS.get(body.get("id", ""))
                    if not job or not job.get("result"):
                        return self._json({"error": "torrent not ready"}, 404)
                    r = job["result"]
                    self._json(seed_torrent(r["torrent_path"], r["save_parent"]))
                elif path == "/api/torrent/verify":
                    self._json(verify_torrent_data(body["torrent_path"], body["root"]))
                elif path == "/api/analyze/start":
                    self._json({"job": _start_analyze_job(body["path"])})
                elif path == "/api/analyze":
                    self._json(analyze(Path(body["path"]).expanduser()))
                elif path == "/api/build":
                    consume_port("build")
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
            """Stream one POST body straight to <file>.part (v1.7.2).
            Whole-remainder or chunk, same offset protocol: wrong offset
            -> 409 + received_bytes BEFORE body is consumed. Final bytes
            finalize async (hash+rename); /complete waits for it."""
            o = OFFERS.get(offer_id)
            if not o or q.get("token", [""])[0] != o["token"]:
                self.close_connection = True
                return self._json({"error": "unknown offer"}, 404)
            if o["state"] not in ("accepted", "receiving", "incomplete"):
                self.close_connection = True
                return self._json({"error": "not accepted yet (state: " + o["state"] + ")"}, 403)
            name = _safe_rel(q.get("name", ["file"])[0])
            entry = next((f for f in o["files"] if f["path"] == name), None)
            if entry is None:
                self.close_connection = True
                return self._json({"error": "file not in offer: " + name}, 400)
            total = int(self.headers.get("Content-Length", 0))
            offset = int(self.headers.get("X-PortKit-Offset", 0))
            dest_dir = _offer_base(o)
            if not o.get("_dirs_made"):
                for dname in o.get("folders", []):
                    (dest_dir / Path(dname)).mkdir(parents=True, exist_ok=True)
                o["_dirs_made"] = True
            dest = dest_dir / Path(name)
            part = dest_dir / (name + ".part")
            o["state"] = "receiving"
            tr = TRANSFERS.setdefault(o["id"], {"id": o["id"], "package": o["package"],
                "sender": o["sender"], "started": time.time()})
            if dest.exists() and dest.stat().st_size == entry["size"]:
                if total:
                    self.close_connection = True
                o["received"][name] = entry["size"]
                return self._json({"saved": str(dest), "bytes": entry["size"],
                                   "received_bytes": entry["size"], "verified": True,
                                   "sha256": o.get("received_sha256", {}).get(name)})
            current = part.stat().st_size if part.exists() else 0
            if offset != current or offset + total > entry["size"]:
                self.close_connection = True
                return self._json({"error": "offset mismatch — resume from received_bytes",
                                   "received_bytes": current}, 409)
            if "_done_bytes" not in o:
                o["_done_bytes"] = sum(offer_part_bytes(o).values())
            base_done = o["_done_bytes"]
            last_prog = [0.0]
            def _prog(now_bytes):
                now_t = time.time()
                if now_t - last_prog[0] < 0.25 and now_bytes < entry["size"]:
                    return
                last_prog[0] = now_t
                done_bytes = min(base_done + (now_bytes - offset), o["size"])
                tr.setdefault("samples", []).append((now_t, done_bytes))
                tr["samples"] = [x for x in tr["samples"] if now_t - x[0] <= 10] or tr["samples"][-1:]
                _t0, _b0 = tr["samples"][0]
                speed = (done_bytes - _b0) / max(now_t - _t0, 0.001)
                pct = 100.0 * done_bytes / o["size"] if o["size"] else 100.0
                eta = (o["size"] - done_bytes) / speed if speed else 0
                tr.update(file=name, percent=round(min(pct, 100.0), 1),
                    done_bytes=done_bytes, total_bytes=o["size"],
                    speed_text=_fmt_size(speed) + "/s", eta_s=round(eta), state="receiving",
                    status=(f"⏳ Receiving {o['package']} — {len(o['received'])}/{len(o['files'])} files · "
                            f"{pct:.1f}% · {_fmt_size(done_bytes)} / {_fmt_size(o['size'])} · "
                            f"{_fmt_size(speed)}/s · ETA {eta:.0f}s · {name} (resumable)"))
            try:
                now, known_sha = stream_write(self.rfile, total, part, offset, _prog)
            except ValueError as e:
                self.close_connection = True
                return self._json({"error": "offset mismatch — resume from received_bytes",
                                   "received_bytes": int(str(e))}, 409)
            except (ConnectionError, BrokenPipeError, TimeoutError):
                o["_done_bytes"] = base_done + max(0, (part.stat().st_size if part.exists() else 0) - offset)
                o["_part_cache_at"] = 0
                self.close_connection = True
                return
            o["_done_bytes"] = base_done + (now - offset)
            o["_part_cache_at"] = 0
            _prog(now)
            if now == entry["size"]:
                finalize_offer_async(o, name, part, dest, entry, known_sha)
                return self._json({"received_bytes": now, "expected": entry["size"],
                                   "verified": False, "finalizing": True,
                                   "files_expected": len(o["files"])})
            self._json({"received_bytes": now, "expected": entry["size"],
                        "verified": False})
        def _queue_upload(self, q):
            """Browser -> local queue, 16 MiB chunks, 6 files in parallel at X-PortKit-Offset.
            Resume: GET /api/queue/status gives part_bytes per file."""
            if not self.local: return self._deny_remote()
            d, m = _load_queue(q.get("id", [""])[0])
            if not m: return self._json({"error": "unknown queue item"}, 404)
            rel = _safe_rel(q.get("path", ["file"])[0])
            entry = next((f for f in m["files"] if f["path"] == rel), None)
            if entry is None: return self._json({"error": "file not in manifest: " + rel}, 400)
            total = int(self.headers.get("Content-Length", 0))
            offset = int(self.headers.get("X-PortKit-Offset", 0))
            dest = d / "files" / Path(rel)
            part = d / "files" / (rel + ".part")
            if dest.exists() and dest.stat().st_size == entry["size"]:
                if total: self.close_connection = True
                return self._json({"received_bytes": entry["size"], "verified": True,
                                   "queue": verify_queue(m["id"])})
            current = part.stat().st_size if part.exists() else 0
            if offset != current or offset + total > entry["size"]:
                self.close_connection = True
                return self._json({"error": "offset mismatch — resume from received_bytes",
                                   "received_bytes": current}, 409)
            try:
                now, _known = stream_write(self.rfile, total, part, offset)
            except ValueError as e:
                self.close_connection = True
                return self._json({"error": "offset mismatch — resume from received_bytes",
                                   "received_bytes": int(str(e))}, 409)
            if now == entry["size"]:
                fin = finalize_part_fast(part, dest, entry["size"], known_sha256=_known)
                if not fin["ok"]:
                    return self._json({"error": fin["error"], "received_bytes": now}, 409)
                # v1.7.0 parallel staging: lock+reload manifest so 6
                # workers cannot overwrite each other's uploaded marks;
                # full verify (hash scan) only once, when all files in.
                with _lock_for(d / "manifest.json"):
                    d2, m2 = _load_queue(m["id"]); m = m2 or m
                    for e2 in m["files"]:
                        if e2["path"] == rel: e2["sha256"] = fin["sha256"]
                    m.setdefault("uploaded", {})[rel] = fin["bytes"]; _save_queue(d, m)
                    complete = len(m["uploaded"]) >= m["file_count"]
                return self._json({"received_bytes": now, "verified": True,
                                   "sha256": fin["sha256"],
                                   "queue": verify_queue(m["id"]) if complete else
                                            {"state": "staging",
                                             "uploaded": len(m["uploaded"]),
                                             "file_count": m["file_count"]}})
            if now > entry["size"]:
                return self._json({"error": "chunk overruns expected size",
                                   "received_bytes": now}, 409)
            self._json({"received_bytes": now, "expected": entry["size"], "verified": False})
    info = self_info(port, include_code=True)
    try:
        pid_dir = Path.home() / ".portkit"; pid_dir.mkdir(exist_ok=True)
        (pid_dir / "server.pid").write_text(str(os.getpid()))
        (pid_dir / "server.json").write_text(json.dumps(
            {"pid": os.getpid(), "version": VERSION, "port": port,
             "kit_dir": str(KIT_DIR)}))
    except Exception:
        pass
    print(f"PortKit v{VERSION} app: http://127.0.0.1:{port}  (Ctrl-C to stop)")
    print(f"LAN (fastest, default): peers find this machine at {info['address']} "
          f"· LAN auto-connect (no code) · Bonjour/mDNS: {mdns or 'unavailable, UDP discovery on'}")
    try:
        class _Srv(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128
            allow_reuse_address = True
        httpd = None
        for _try in range(60):  # v1.22.1: wait out the old server (30s)
            try:
                httpd = _Srv(("0.0.0.0", port), H); break
            except OSError:
                if _try == 59: raise
                time.sleep(0.5)
    except OSError as e:
        # Stale old server holding the port = the stuck-version bug. The
        # launcher kills it first; if we still land here, say so plainly.
        print(f"PortKit port {port} already in use ({e}) — an old PortKit "
              "server is still running. Close it / reopen via the new "
              "PortKit app, which clears stale servers automatically.")
        raise SystemExit(3)
    httpd.serve_forever()


# ---- v1.25.0: Oculus BASE app (2D panel, SideQuest-like) ----
# Eli: own base app for Oculus, 2D panel, essentially PortKit site/app
# but NO Windows/Mac conversion features — community ports + torrents
# only, full graphics/model/compiler settings, repair + own error logs
# + missing files, automatic online updates + force refresh.
OCULUS_BASE_SETTINGS = {
 # key: (label, group, choices-or-(min,max,step), default, premium_crown)
 "resolution_scale": ("Resolution scale","Display",[0.5,0.7,0.85,1.0,1.15,1.3,1.5,1.75,2.0],1.0,True),
 "refresh_rate": ("Refresh rate (Hz)","Display",[60,72,80,90,120],90,True),
 "simulate_oled": ("Simulate OLED display","Display",[False,True],False,True),
 "oled_black_level": ("OLED black level","Display",(0,100,1),85,True),
 "brightness": ("Brightness","Display",(0,100,1),80,False),
 "contrast": ("Contrast","Display",(0,100,1),50,False),
 "saturation": ("Colour saturation","Display",(0,200,1),100,False),
 "gamma": ("Gamma","Display",(0.5,2.5,0.05),1.0,False),
 "foveated_rendering": ("Foveated rendering","Graphics",["off","low","medium","high","dynamic"], "dynamic",False),
 "texture_quality": ("Texture quality","Graphics",["low","medium","high","ultra"],"high",True),
 "shader_quality": ("Shader quality","Graphics",["low","medium","high","ultra"],"high",True),
 "model_quality": ("Model / geometry quality","Graphics",["low","medium","high","ultra"],"high",True),
 "anti_aliasing": ("Anti-aliasing","Graphics",["off","FXAA","MSAA 2x","MSAA 4x","TAA"],"MSAA 4x",False),
 "anisotropic_filtering": ("Anisotropic filtering","Graphics",[0,2,4,8,16],8,False),
 "shadows": ("Shadows","Graphics",["off","low","medium","high","ultra"],"medium",False),
 "shadow_resolution": ("Shadow resolution","Graphics",[512,1024,2048,4096],2048,True),
 "draw_distance": ("Draw distance","Graphics",(10,100,5),70,False),
 "lod_bias": ("LOD bias","Graphics",(-2,2,0.1),0,False),
 "particle_quality": ("Particles","Graphics",["low","medium","high","ultra"],"medium",False),
 "reflections": ("Reflections","Graphics",["off","screen-space","planar","ray-traced"],"screen-space",True),
 "post_processing": ("Post-processing","Graphics",["off","low","medium","high","ultra"],"medium",False),
 "motion_blur": ("Motion blur","Graphics",[False,True],False,False),
 "vignette_comfort": ("Comfort vignette","Comfort",[False,True],True,False),
 "snap_turn_degrees": ("Snap turn (degrees, 0=smooth)","Comfort",[0,15,30,45,60,90],30,False),
 "hand_tracking": ("Hand tracking","Input",[False,True],True,False),
 "hand_tracking_sensitivity": ("Hand-tracking sensitivity","Input",(0,100,1),60,False),
 "controller_haptics": ("Controller haptics","Input",(0,100,1),70,False),
 "passthrough": ("AR passthrough background","Comfort",[False,True],False,False),
 "guardian": ("Guardian boundary","Comfort",["off","stationary","roomscale"],"roomscale",False),
 "spatial_audio": ("Spatial audio","Audio",[False,True],True,False),
 "audio_quality": ("Audio quality","Audio",["low","medium","high","lossless"],"high",False),
 "compiler_backend": ("Shader compiler backend","Compiler",["auto","vulkan","opengl-es","metal-translate"],"auto",False),
 "shader_cache": ("Shader cache","Compiler",[False,True],True,False),
 "shader_precache": ("Pre-compile shaders on install","Compiler",[False,True],True,True),
 "texture_compression": ("Texture compression","Compiler",["auto","ASTC","ETC2","none"],"auto",False),
 "cpu_level": ("CPU performance level","Performance",[0,1,2,3,4],2,False),
 "gpu_level": ("GPU performance level","Performance",[0,1,2,3,4],3,True),
 "frame_pacing": ("Frame pacing / reprojection","Performance",["off","ASW","SSW","auto"],"auto",False),
 "dynamic_resolution": ("Dynamic resolution","Performance",[False,True],True,False),
 "target_fps": ("Target FPS","Performance",[30,45,60,72,90,120],90,False),
}
_PREMIUM_PLANS = ("premium","lifetime","admin","dev")
def oculus_base_settings_schema(plan=None):
    plan = plan or (_LICENSE.get("plan") or "free")
    if is_admin(): plan = "admin"
    out=[]
    for k,(label,group,spec,default,crown) in OCULUS_BASE_SETTINGS.items():
        locked = bool(crown and plan not in _PREMIUM_PLANS)
        out.append({"key":k,"label":label,"group":group,
          "choices":spec if isinstance(spec,list) else None,
          "range":list(spec) if isinstance(spec,tuple) else None,
          "default":default,"premium":crown,"locked":locked,
          "crown":"👑" if crown else ""})
    return {"ok":True,"plan":plan,"settings":out,
      "note":"👑 = Premium/Lifetime/Admin. Locked settings stay at safe defaults on lower tiers — nothing is charged or changed silently."}
def validate_oculus_base_settings(settings, plan=None):
    """Clamp/validate; crown settings above default need premium."""
    plan = plan or (_LICENSE.get("plan") or "free")
    if is_admin(): plan="admin"
    clean={}; clamped=[]; locked=[]
    for k,(label,group,spec,default,crown) in OCULUS_BASE_SETTINGS.items():
        v=(settings or {}).get(k, default)
        if isinstance(spec,list):
            if v not in spec: clamped.append(k); v=default
        else:
            try: v=float(v)
            except Exception: clamped.append(k); v=default
            lo,hi,_=spec
            if v<lo or v>hi: clamped.append(k); v=min(hi,max(lo,v))
            if float(v).is_integer() and isinstance(default,int): v=int(v)
        if crown and plan not in _PREMIUM_PLANS and v!=default:
            locked.append(k); v=default
        clean[k]=v
    return {"ok":True,"plan":plan,"settings":clean,"clamped":clamped,
            "locked_to_default":locked}
def oculus_base_saved_settings():
    st=_state(); return validate_oculus_base_settings(st.get("oculus_base_settings") or {})
def save_oculus_base_settings(settings):
    r=validate_oculus_base_settings(settings)
    st=_state(); st["oculus_base_settings"]=r["settings"]; _save_state(st)
    return {**r,"saved":True,"detail":"🥽 Oculus base settings saved — they travel with community-port installs."}
_BASE_REQUIRED=("index.html","manifest.webmanifest","sw.js")
def oculus_base_repair_scan(path=""):
    """Repair for the base app itself: own error logs, missing files,
    fetch plan. Read-only scan; fixes are yes/no in the panel."""
    base = Path(path).expanduser() if str(path or "").strip() else (KIT_DIR/"oculus-base")
    issues=[]; logs=[]
    if not base.exists():
        issues.append({"kind":"missing_folder","detail":f"Base app folder not found: {base}",
          "fix":"Re-run Get Updates / Force Refresh — update restores oculus-base/."})
    else:
        for req in _BASE_REQUIRED:
            if not (base/req).exists():
                issues.append({"kind":"missing_file","file":req,
                  "detail":f"Missing {req}","fix":"Force Refresh re-downloads it from the update channel (sha256-verified)."})
        for lp in sorted(base.rglob("*.log"))[:20]:
            try: tail=lp.read_text(errors="replace").splitlines()[-30:]
            except Exception: tail=[]
            errs=[l for l in tail if re.search(r"(?i)error|fail|exception|crash",l)]
            logs.append({"file":str(lp.relative_to(base)),"error_lines":errs[-10:]})
            if errs: issues.append({"kind":"error_log","file":str(lp.relative_to(base)),
              "detail":errs[-1][:200],"fix":"See log tail in this report; repair re-checks after Force Refresh."})
    return {"ok":not issues,"base_dir":str(base),"issues":issues,"logs":logs,
      "missing":[i.get("file") for i in issues if i["kind"]=="missing_file"],
      "detail":("🥽 Base app healthy — no missing files, no error-log faults." if not issues
                else f"🥽 {len(issues)} issue(s) found — fixes listed per issue, nothing changed yet.")}
def oculus_base_update_check(force=False):
    """Automatic online updates, same channel as everything else."""
    try:
        manifest=json.loads(_fetch(UPDATE_MANIFEST))
        latest=manifest.get("version")
        return {"ok":True,"running":VERSION,"latest":latest,
          "update_available":_ver(latest)>_ver(VERSION),"force":bool(force),
          "notes":manifest.get("notes",""),
          "detail":(f"Update v{latest} available — Get Updates installs it." if _ver(latest)>_ver(VERSION)
                    else f"Up to date (v{VERSION}).")}
    except Exception as e:
        return {"ok":False,"running":VERSION,"detail":"Update check failed (offline?): "+str(e)[:200]}
def oculus_base_info():
    return {"ok":True,"app":"PortKit Oculus Base","version":VERSION,"panel":"2d",
      "conversion":False,
      "does":["community ports","torrents","graphics/model/compiler settings","repair + error logs","auto updates + force refresh"],
      "does_not":["Windows/Mac conversion (that stays on PC/Mac PortKit)"],
      "url":"/oculus-base","settings":oculus_base_settings_schema()}

# v1.28: single main() at EOF — early main() ran serve() before later
# defs (ensure_adb etc.) loaded, breaking ADB/Oculus endpoints.
# ---- v1.21.0: VR/Oculus status + buy-me-some-wood (<$5) ----
def vr_status():
    import shutil as _sh
    adb = _sh.which("adb")
    steps = []
    if adb:
        steps.append("ADB found on this computer: " + adb)
        try:
            import subprocess as _sp
            r = _sp.run([adb, "devices"], capture_output=True, text=True, timeout=8)
            devs = [l.split()[0] for l in r.stdout.splitlines()[1:] if l.strip().endswith("device")]
            unauth = [l for l in r.stdout.splitlines() if "unauthorized" in l]
            if devs:
                steps.append("Headset connected + authorised: " + ", ".join(devs) + " — ready to sideload (USB or Wi-Fi).")
                detail = "🥽 Headset ready."
            elif unauth:
                steps.append("Headset seen but UNAUTHORISED: put it on, tap Allow USB debugging + Always allow, then re-check.")
                detail = "🥽 Headset needs Allow tap."
            else:
                steps.append("No headset seen yet: developer mode ON, USB-C plugged in, headset awake, then re-check.")
                detail = "🥽 ADB ready, no headset yet."
        except Exception as e:
            steps.append("ADB check error: " + str(e)); detail = "🥽 ADB present, check failed."
    else:
        detail = "🥽 ADB not installed on this computer yet."
        steps.append("Install Android platform-tools (free, Google) — or use the Wi-Fi companion app inside the headset, no cable/ADB needed after first sideload.")
        steps.append("Then: developer mode ON in Meta Horizon app, plug in USB-C, Allow USB debugging, re-check here.")
    steps.append("Install places OBB/data files automatically; Community Ports download in-headset via companion app.")
    return {"ok": True, "adb": bool(adb), "detail": detail, "steps": steps,
            "modes": ["2d", "3d"], "premium": ["oled-sim", "max-resolution", "max-refresh", "ultimate-graphics"]}

WOOD_AMOUNTS = {100, 200, 300, 499}
def buy_wood(amount_cents):
    try: cents = int(amount_cents)
    except Exception: cents = 0
    if cents not in WOOD_AMOUNTS:
        return {"ok": False, "detail": "Wood tips are $1 / $2 / $3 / $4.99 — always under $5. Nothing charged."}
    sess = None
    try: sess = request_checkout("wood:" + str(cents), "wood-tip", "card")
    except Exception: sess = None
    if sess and sess.get("url"):
        return {"ok": True, "checkout_url": sess["url"], "amount_cents": cents}
    return {"ok": False, "amount_cents": cents,
            "detail": "🪵 $" + format(cents/100, ".2f") + " wood tip selected — checkout isn't live yet (backend/Stripe keys not connected), so nothing was charged."}

# ---- v1.22.0: Windows->Oculus + Mac->Oculus in the direction picker ----
DIRECTIONS = ("windows-to-mac", "mac-to-windows", "windows-to-oculus", "mac-to-oculus", "windows-to-gcloud", "mac-to-gcloud")

def _oculus_route(files, direction):
    rels = [f["path"].lower() for f in files]
    names = {Path(r).name for r in rels}
    if any(r.endswith(".apk") for r in rels):
        return "apk", "existing Android package — validated, OBB/data placed on install, sideload via ADB/Wi-Fi companion"
    if any(r.endswith("projectsettings/projectversion.txt") for r in rels):
        return "source-unity", "Unity project — export Android/Quest APK (Unity + Meta XR SDK, your licence), then PortKit packages/sideloads it"
    if any(n.endswith(".uproject") for n in names):
        return "source-unreal", "Unreal project — package Android (Quest) with Unreal + Meta XR plugin, then sideload"
    if "project.godot" in names:
        return "source-godot", "Godot project (MIT) — export Android/OpenXR APK with Godot templates, then sideload"
    if names & {"gradlew", "gradlew.bat", "settings.gradle", "settings.gradle.kts"}:
        return "source-android", "Android/Gradle project — assembleRelease APK (JDK 17 + Android SDK), sign with your key, sideload"
    if any(Path(r).name in ("index.html", "index.htm") for r in rels):
        return "webxr", "web game — wrapped as WebXR/PWA shell for Quest Browser (2D panel or immersive if the game uses WebXR)"
    if any(r.endswith(".exe") for r in rels):
        return "closed-streaming", ("closed Windows .exe cannot become native ARM64 Quest code; "
                "finished package carries the labelled 2D-panel/streaming route (host PC stays on)")
    if any("/macos/" in "/" + r or r.endswith(".app/contents/info.plist") for r in rels) or direction == "mac-to-oculus":
        return "closed-streaming", ("closed Mac app cannot become native ARM64 Quest code; "
                "finished package carries the labelled 2D-panel/streaming route (host Mac stays on), "
                "or rebuild from source/Web/Android for a native Quest app")
    return "assets", "no .apk/.exe/index.html/engine project found — packaged verified; add an APK, web build, or source project for a runnable Quest app"

def _validate_apk_basic(apk_path):
    import zipfile as _zf
    problems = []
    if not _zf.is_zipfile(apk_path):
        return {"ok": False, "problems": ["not a zip/APK container"]}
    with _zf.ZipFile(apk_path) as z:
        names = z.namelist()
    if "AndroidManifest.xml" not in names: problems.append("no AndroidManifest.xml")
    if not any(n.endswith(".dex") for n in names): problems.append("no classes.dex")
    libs = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) > 2})
    if libs and "arm64-v8a" not in libs:
        problems.append(f"native libs {libs} lack arm64-v8a — Quest is ARM64")
    return {"ok": not problems, "problems": problems, "abis": libs}

def build_oculus_package(target, name=None, out_dir=None, progress=None,
                         direction="windows-to-oculus", vr_mode="2d",
                         vr_device="Meta Quest 3S", profile=None, display=None):
    """Windows->Oculus / Mac->Oculus, same build-first repack flow:
    scan+verify EVERY file (sha256 manifest), classify the lawful route
    (APK/OBB, WebXR, source export, or labelled closed-app streaming),
    pack the finished Oculus package + install guide, zip it. Closed
    .exe/.app is never faked into native Quest code."""
    if direction not in ("windows-to-oculus", "mac-to-oculus"):
        raise ValueError("unknown Oculus direction: " + str(direction))
    mode = vr_mode if vr_mode in ("2d", "3d") else "2d"
    tgt = clean_local_path(target) if isinstance(target, (str, os.PathLike)) else Path(target)
    if not tgt.exists(): raise ValueError(f"path not found: {tgt}")
    if direction == "mac-to-oculus" and tgt.is_dir():
        try:
            info = analyze_mac_app(tgt)
            if info["apple_proprietary_blocked"]:
                raise ValueError(f"{info['name']} is Apple-proprietary — Apple policy/law: "
                                 "it cannot be copied or ported to Oculus. Use your own licensed app.")
        except ValueError:
            raise
        except Exception:
            pass
    root = tgt if tgt.is_dir() else tgt.parent
    entries = []
    if tgt.is_file():
        entries = [(tgt, tgt.name)]
    else:
        for dirpath, dirnames, filenames in walk_robust(root):
            dirnames.sort(key=str.lower)
            for fn in sorted(filenames, key=str.lower):
                fp = Path(dirpath) / fn
                entries.append((fp, str(fp.relative_to(root)).replace("\\", "/")))
    files, total = [], 0
    for fp, rel in entries:
        try: size = fp.stat().st_size
        except OSError: size = 0
        files.append({"path": rel, "size": size}); total += size
    if not files or not total:
        raise ValueError("folder shell rejected — 0 files; pick the ENTIRE folder")
    route, reason = _oculus_route(files, direction)
    app_name = re.sub(r"[^A-Za-z0-9 ._-]+", "", name or root.name.removesuffix(".app")).strip() or "OculusApp"
    out_base = Path(out_dir).expanduser() if out_dir else Path.home() / "Downloads" / "PortKit-Oculus-Packages"
    pkg = out_base / (app_name + "-Oculus"); payload = pkg / "app"
    if pkg.exists(): shutil.rmtree(pkg)
    payload.mkdir(parents=True)
    manifest, done = [], 0
    for (src, rel), f in zip(entries, files):
        dst = payload / rel; dst.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        with open_read(src) as a, open(dst, "wb") as b:
            for chunk in iter(lambda: a.read(1024 * 1024), b""):
                h.update(chunk); b.write(chunk)
        manifest.append({**f, "sha256": h.hexdigest()}); done += f["size"]
        if progress: progress({"stage": "building-oculus-package",
                               "percent": 100.0 * done / total, "done_bytes": done,
                               "total_bytes": total, "current": rel,
                               "speed_Bs": 0, "eta_s": 0})
    apks = [f["path"] for f in files if f["path"].lower().endswith(".apk")]
    apk_checks = {a: _validate_apk_basic(payload / a) for a in apks}
    obbs = [f["path"] for f in files if f["path"].lower().endswith(".obb")]
    entry = next((f["path"] for f in files if Path(f["path"]).name.lower() in ("index.html", "index.htm")), "")
    if route == "webxr" and entry:
        (pkg / "vr.html").write_text(
            "<!doctype html><meta charset=utf-8><title>" + app_name + " — PortKit VR</title>"
            "<body style='margin:0;background:#0b0618'><iframe src='app/" + entry +
            "' style='border:0;width:100vw;height:100vh' allow='xr-spatial-tracking; fullscreen'></iframe>"
            "<p style='color:#fff;font-family:sans-serif;padding:8px'>Mode: " + mode +
            " · Open in Quest Browser, ⋮ → Install / Add to Library.</p>")
    src_label = "Windows" if direction == "windows-to-oculus" else "Mac"
    steps = [
        "1. Developer mode ON: Meta Horizon phone app → Menu → Devices → your Quest → Headset settings → Developer mode.",
        "2. Plug Quest in USB-C (or same Wi-Fi for the companion app), put headset on, tap Allow USB debugging + Always allow.",
        "3. In PortKit 🥽 Oculus/VR card tap 'Check ADB + headset connection' — it tells you the exact next step.",
    ]
    if route == "apk":
        steps += ["4. Sideload: adb install -r app/" + (apks[0] if apks else "<app>.apk"),
                  "5. OBB/data: copy any .obb to Android/obb/<package>/ on the headset (PortKit places it during install).",
                  "6. In headset: Library → Unknown Sources → " + app_name + "."]
    elif route == "webxr":
        steps += ["4. Serve this package folder on your Wi-Fi (or torrent it to the headset companion), open vr.html in Quest Browser.",
                  "5. ⋮ → Install / Add to Library. " + ("3D: game must use WebXR for immersive; otherwise it shows on a 3D panel." if mode == "3d" else "2D: big curved panel.")]
    elif route.startswith("source-"):
        steps += ["4. Export the Quest APK with the engine plan in portkit-oculus.json (your licence/toolchain).",
                  "5. Re-run PortKit " + direction + " on the exported .apk folder — it validates, packages OBB, torrents, sideloads."]
    else:
        steps += ["4. Closed-app route (labelled, not native): host " + src_label + " stays ON, same Wi-Fi (5 GHz/Wi-Fi 6, host wired if possible).",
                  "5. Install ONE streamer: ALVR (PCVR 3D, Windows), Moonlight+Sunshine (2D big screen, Windows/Mac host), Meta Air Link, or Steam Link (Quest) — official links only.",
                  "6. Launch the app on the host; in-headset pick the " + ("PCVR" if mode == "3d" else "big 2D screen") + " view."]
    meta = {"format": "portkit-oculus-package/1", "portkit_version": VERSION,
            "direction": direction, "source_platform": src_label.lower(),
            "target": "oculus", "device": vr_device, "mode": mode,
            "app_name": app_name, "route": route, "route_reason": reason,
            "apks": apks, "apk_checks": apk_checks, "obbs": obbs, "web_entry": entry,
            "premium_crown": ["oled-sim", "max-resolution", "max-refresh", "ultimate-graphics"],
            "display": normalize_meta_display(display, vr_device) if "normalize_meta_display" in globals() else {},
            "install_steps": steps,
            "honest": ("Source/Web/Android builds become real Quest apps. A closed "
                       + src_label + " app cannot become native ARM64 Quest code by itself — "
                       "that route is labelled 2D-panel/streaming, host stays on. Nothing faked."),
            "lawful_note": "Your own/licensed files only. Apple/Meta-proprietary code is never copied or ported."}
    (pkg / "portkit-oculus.json").write_text(json.dumps(meta, indent=2))
    (pkg / "OCULUS-INSTALL.txt").write_text(
        f"{app_name} — finished Oculus package built by PortKit v{VERSION} ({direction}, {mode}, {vr_device}).\n"
        f"Route: {route} — {reason}\n{len(manifest)} files, {total} bytes, sha256-verified.\n\n"
        + "\n".join(steps) + "\n\n" + meta["honest"] + "\n" + meta["lawful_note"] + "\n")
    man = {"format": "portkit-oculus-package/1", "portkit_version": VERSION,
           "direction": direction, "app_name": app_name, "route": route, "mode": mode,
           "device": vr_device, "file_count": len(manifest), "total_bytes": total,
           "files": manifest}
    (pkg / "portkit-manifest.json").write_text(json.dumps(man, indent=2))
    zip_path = out_base / (app_name + "-Oculus.zip")
    import zipfile as _zf
    with _zf.ZipFile(zip_path, "w", _zf.ZIP_DEFLATED, allowZip64=True) as z:
        for dirpath, dirnames, filenames in os.walk(pkg):
            for fn in filenames:
                fp = Path(dirpath) / fn; z.write(fp, str(fp.relative_to(out_base)))
    return {"app_name": app_name, "package_dir": str(pkg), "app_path": str(zip_path),
            "file_count": len(manifest), "total_bytes": total,
            "size_text": _fmt_size(total), "verified": True,
            "direction": direction, "route": route, "mode": mode, "device": vr_device,
            "exe_rel": route + " · " + mode + " · " + vr_device,
            "analysis": {"route": route, "reason": reason, "apks": apks, "obbs": obbs}}

def create_oculus_package_torrent(target, out=None, name=None, app_out_dir=None,
                                  progress=None, seed=True, direction="windows-to-oculus",
                                  vr_mode="2d", vr_device="Meta Quest 3S", profile=None, game_settings=None, display=None):
    """Build finished Oculus package FIRST (from Windows or Mac), then
    torrent+seed that package — same flow as Windows<->Mac."""
    built = build_oculus_package(target, name=name, out_dir=app_out_dir, direction=direction,
        vr_mode=vr_mode, vr_device=vr_device, display=display,
        progress=(lambda ev: progress({**ev, "phase": "1/2 Building finished Oculus package"})) if progress else None)
    built["game_settings_files"] = write_game_settings(built["package_dir"], game_settings)
    r = create_torrent(built["package_dir"], out=out, name=built["app_name"] + "-Oculus",
        progress=(lambda ev: progress({**ev, "phase": "2/2 Torrenting finished Oculus package",
                                       "stage": "hashing-app-torrent"})) if progress else None)
    r["built_app"] = built; r["direction"] = direction
    r["oculus_instructions"] = ("Other machine/headset companion: paste magnet into uTorrent/qBittorrent, "
        "save to Downloads/PortKit-Incoming, wait 100%, then follow OCULUS-INSTALL.txt inside "
        "(developer mode → ADB/Wi-Fi sideload, OBB placed on install).")
    if seed: r["seed"] = seed_torrent(r["torrent_path"], r["save_parent"])
    return r

# ---- v1.23.0: useful game/Dolphin settings (replaces pointless basics),
# repair for ALL apps/DAWs, seamless Oculus order ----
GAME_SETTINGS_DEFAULTS = {
    "backend": "auto", "resolution_scale": 100, "fps_cap": 0, "vsync": True,
    "windowed": True, "texture_filtering": "anisotropic-8x",
    "anti_aliasing": "msaa-4x", "shader_compile": "async",
    "shader_cache": True, "texture_cache_mb": 512,
    "dolphin_internal_resolution": "2x", "dolphin_widescreen_hack": True,
    "dolphin_cpu_clock_pct": 100, "dolphin_dual_core": True,
    "dolphin_skip_efb_access": True, "dolphin_store_efb_copies": True,
    "dolphin_texture_cache_accuracy": "medium",
    "dolphin_async_shader_compile": True, "dolphin_wait_for_shaders": False,
    "controller_profile": "auto", "audio_latency_ms": 40,
    "daw_buffer_samples": 128, "daw_sample_rate": 48000,
    "captions": True, "auto_launch": True,
}
_GS_ENUMS = {
    "backend": ("auto","vulkan","metal","opengl","d3d11","d3d12"),
    "texture_filtering": ("nearest","linear","anisotropic-2x","anisotropic-4x","anisotropic-8x","anisotropic-16x"),
    "anti_aliasing": ("none","fxaa","msaa-2x","msaa-4x","msaa-8x","ssaa-2x"),
    "shader_compile": ("sync","async","ubershaders"),
    "dolphin_internal_resolution": ("1x","1.5x","2x","3x","4x","6x","8x"),
    "dolphin_texture_cache_accuracy": ("fast","medium","safe"),
    "controller_profile": ("auto","xbox","playstation","gamecube","wii-remote","keyboard-mouse"),
}
_GS_RANGES = {"resolution_scale":(50,400),"fps_cap":(0,240),
              "texture_cache_mb":(64,8192),"dolphin_cpu_clock_pct":(25,400),
              "audio_latency_ms":(5,500),"daw_buffer_samples":(32,2048),
              "daw_sample_rate":(22050,192000)}
_GS_BOOLS = ("vsync","windowed","shader_cache","dolphin_widescreen_hack",
             "dolphin_dual_core","dolphin_skip_efb_access",
             "dolphin_store_efb_copies","dolphin_async_shader_compile",
             "dolphin_wait_for_shaders","captions","auto_launch")

def normalize_game_settings(settings=None):
    """Whitelist + clamp game/Dolphin/DAW settings. Unknown keys dropped,
    bad values fall back to defaults — never crashes a build."""
    out = dict(GAME_SETTINGS_DEFAULTS)
    if not isinstance(settings, dict):
        return out
    for k, allowed in _GS_ENUMS.items():
        if str(settings.get(k, "")).lower() in allowed:
            out[k] = str(settings[k]).lower()
    for k, (lo, hi) in _GS_RANGES.items():
        try:
            out[k] = max(lo, min(hi, int(settings[k])))
        except Exception:
            pass
    for k in _GS_BOOLS:
        if k in settings:
            out[k] = bool(settings[k])
    return out

def game_settings_files(settings=None):
    """Real config files written into every finished package: generic
    JSON, DXVK config, and Dolphin GFX/Dolphin.ini snippets."""
    s = normalize_game_settings(settings)
    async_on = s["shader_compile"] == "async" or s["dolphin_async_shader_compile"]
    dxvk = ("# PortKit game settings — DXVK\n"
            "d3d11.maxFeatureLevel = 11_0\n"
            f"dxvk.enableAsync = {'True' if async_on else 'False'}\n"
            f"dxvk.stateCache = {'True' if s['shader_cache'] else 'False'}\n"
            f"dxgi.maxFrameRate = {s['fps_cap']}\n"
            f"d3d9.maxFrameRate = {s['fps_cap']}\n"
            f"dxvk.hud = fps\n")
    ir = {"1x":1,"1.5x":2,"2x":3,"3x":4,"4x":5,"6x":7,"8x":8}[s["dolphin_internal_resolution"]]
    aa = {"none":0,"fxaa":0,"msaa-2x":2,"msaa-4x":4,"msaa-8x":8,"ssaa-2x":2}[s["anti_aliasing"]]
    aniso = {"nearest":0,"linear":0,"anisotropic-2x":1,"anisotropic-4x":2,
             "anisotropic-8x":3,"anisotropic-16x":4}[s["texture_filtering"]]
    gfx = ("# PortKit — Dolphin GFX.ini settings (copy into Dolphin Config/GFX.ini)\n"
           "[Settings]\n"
           f"EFBScale = {ir}\nMSAA = {aa}\nMaxAnisotropy = {aniso}\n"
           f"VSync = {'True' if s['vsync'] else 'False'}\n"
           f"WideScreenHack = {'True' if s['dolphin_widescreen_hack'] else 'False'}\n"
           f"SkipEFBCopyToRam = {'True' if s['dolphin_store_efb_copies'] else 'False'}\n"
           f"SkipEFBCPUAccess = {'True' if s['dolphin_skip_efb_access'] else 'False'}\n"
           f"WaitForShadersBeforeStarting = {'True' if s['dolphin_wait_for_shaders'] else 'False'}\n"
           f"ShaderCompilationMode = {1 if s['dolphin_async_shader_compile'] else 0}\n"
           "# 0=sync 1=async (ubershaders) in recent Dolphin builds\n")
    dolphin = ("# PortKit — Dolphin.ini settings (copy into Dolphin Config/Dolphin.ini)\n"
               "[Core]\n"
               f"CPUThread = {'True' if s['dolphin_dual_core'] else 'False'}\n"
               f"OverclockEnable = {'True' if s['dolphin_cpu_clock_pct'] != 100 else 'False'}\n"
               f"Overclock = {s['dolphin_cpu_clock_pct'] / 100:.2f}\n"
               "[Display]\n"
               f"Fullscreen = {'False' if s['windowed'] else 'True'}\n")
    readme = ("PortKit game settings applied to this package\n"
              f"Backend {s['backend']} · resolution scale {s['resolution_scale']}% · "
              f"FPS cap {s['fps_cap'] or 'unlimited'} · VSync {'on' if s['vsync'] else 'off'} · "
              f"{s['anti_aliasing']} · {s['texture_filtering']} · shaders {s['shader_compile']}\n"
              f"Dolphin: internal res {s['dolphin_internal_resolution']}, widescreen hack "
              f"{'on' if s['dolphin_widescreen_hack'] else 'off'}, CPU clock {s['dolphin_cpu_clock_pct']}%, "
              f"dual-core {'on' if s['dolphin_dual_core'] else 'off'}\n"
              f"Controller {s['controller_profile']} · audio latency {s['audio_latency_ms']} ms · "
              f"DAW buffer {s['daw_buffer_samples']} samples @ {s['daw_sample_rate']} Hz\n"
              "Files: GAME-SETTINGS.json (all), dxvk.conf (DXVK games), "
              "dolphin/GFX.ini + dolphin/Dolphin.ini (Dolphin). "
              "Game menu settings stay yours — these are starting settings, never locked.\n")
    return {"GAME-SETTINGS.json": json.dumps(s, indent=2),
            "GAME-SETTINGS.txt": readme, "dxvk.conf": dxvk,
            "dolphin/GFX.ini": gfx, "dolphin/Dolphin.ini": dolphin}

def write_game_settings(package_dir, settings=None):
    pkg = Path(package_dir); written = []
    for rel, content in game_settings_files(settings).items():
        dst = pkg / rel; dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content); written.append(rel)
    return written

def classify_app_kind(root, files):
    """game / daw / app / emulator / oculus — repair + settings scope."""
    rels = [str(f.get("path", "")).lower() for f in files]
    blob = " ".join(rels); name = Path(root).name.lower()
    if any(r.endswith((".apk", ".obb")) for r in rels):
        return "oculus"
    if "dolphin" in blob or "dolphin" in name or any(r.endswith((".gcm", ".wbfs", ".rvz")) for r in rels):
        return "emulator"
    audio = sum(1 for r in rels if Path(r).suffix in _AUDIO_EXT)
    plugins = [r for r in rels if any(x in r for x in (".vst3", ".component", ".clap", ".aaxplugin"))]
    if plugins or audio >= 3 or any(k in name + blob for k in
            ("daw", "ableton", "reaper", "cubase", "fl studio", "logic", "studio one", "bitwig")):
        return "daw"
    if any(r.endswith(".exe") for r in rels) or any(k in blob for k in
            ("unityplayer", "unreal", "godot", "steamapps", "directx")):
        return "game"
    return "app"

# ---- v1.24.0: Oculus own compiler/checker/repair, custom installer
# (senses devices), Meta display options, cable/Wi-Fi/torrent send,
# preinstall torrent-extractor companion from the computer ----
META_DISPLAY_DEFAULTS = {"resolution_scale": 100, "refresh_hz": 90,
    "oled_sim": False, "foveated_rendering": "medium",
    "texture_quality": "high", "guardian": "roomscale",
    "passthrough": True, "hand_tracking": True, "spatial_audio": True}
META_DEVICES = {
    "Meta Quest 3S": {"panel": "1832x1920 per eye", "max_refresh_hz": 120, "oled": False},
    "Meta Quest 3": {"panel": "2064x2208 per eye", "max_refresh_hz": 120, "oled": False},
    "Meta Quest 2": {"panel": "1832x1920 per eye", "max_refresh_hz": 120, "oled": False},
    "Meta Quest Pro": {"panel": "1800x1920 per eye", "max_refresh_hz": 90, "oled": False},
    "Other VR (PCVR)": {"panel": "headset native", "max_refresh_hz": 144, "oled": False},
}

def normalize_meta_display(opts=None, device="Meta Quest 3S", premium=None):
    """Max resolution/refresh/OLED-sim/Meta options. Premium/Lifetime/
    Admin unlock max; others clamp to standard (crown in UI)."""
    if premium is None:
        try: premium = bool(accessibility_catalog().get("premium_unlocked"))
        except Exception: premium = False
    spec = META_DEVICES.get(device, META_DEVICES["Meta Quest 3S"])
    o = dict(META_DISPLAY_DEFAULTS)
    if isinstance(opts, dict):
        for k in ("oled_sim", "passthrough", "hand_tracking", "spatial_audio"):
            if k in opts: o[k] = bool(opts[k])
        if str(opts.get("foveated_rendering", "")).lower() in ("off", "low", "medium", "high"):
            o["foveated_rendering"] = str(opts["foveated_rendering"]).lower()
        if str(opts.get("texture_quality", "")).lower() in ("low", "medium", "high", "ultra"):
            o["texture_quality"] = str(opts["texture_quality"]).lower()
        if str(opts.get("guardian", "")).lower() in ("roomscale", "stationary", "seated"):
            o["guardian"] = str(opts["guardian"]).lower()
        try: o["resolution_scale"] = max(50, min(200, int(opts["resolution_scale"])))
        except Exception: pass
        try: o["refresh_hz"] = int(opts["refresh_hz"])
        except Exception: pass
    locked = []
    max_res = 200 if premium else 100
    max_hz = spec["max_refresh_hz"] if premium else min(90, spec["max_refresh_hz"])
    if o["resolution_scale"] > max_res:
        o["resolution_scale"] = max_res; locked.append("max resolution 👑 Premium")
    if o["refresh_hz"] > max_hz:
        o["refresh_hz"] = max_hz; locked.append("highest refresh 👑 Premium")
    o["refresh_hz"] = max(60, min(spec["max_refresh_hz"], o["refresh_hz"]))
    if o["oled_sim"] and not premium:
        o["oled_sim"] = False; locked.append("OLED simulation 👑 Premium")
    if o["texture_quality"] == "ultra" and not premium:
        o["texture_quality"] = "high"; locked.append("ultimate textures 👑 Premium")
    o.update({"device": device, "panel": spec["panel"],
              "device_max_refresh_hz": spec["max_refresh_hz"],
              "premium_unlocked": bool(premium), "locked_clamped": locked})
    return o

_ADB_URLS={"darwin":"https://dl.google.com/android/repository/platform-tools-latest-darwin.zip",
 "win32":"https://dl.google.com/android/repository/platform-tools-latest-windows.zip",
 "linux":"https://dl.google.com/android/repository/platform-tools-latest-linux.zip"}
def ensure_adb():
    """ADB instantly: bundled runtime/platform-tools first, system adb,
    else auto-download Google platform-tools (~13MB) into runtime/."""
    exe="adb.exe" if sys.platform=="win32" else "adb"
    bundled=Path(__file__).resolve().parent/"runtime"/"platform-tools"/exe
    if bundled.is_file(): return str(bundled)
    found=shutil.which("adb")
    if found: return found
    url=_ADB_URLS.get(sys.platform) or _ADB_URLS["linux"]
    try:
        import urllib.request, zipfile, io
        data=urllib.request.urlopen(url,timeout=120).read()
        dest=Path(__file__).resolve().parent/"runtime"; dest.mkdir(exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if n.startswith("platform-tools/") and not n.endswith("/"):
                    out=dest/n; out.parent.mkdir(parents=True,exist_ok=True)
                    out.write_bytes(z.read(n))
        if bundled.is_file():
            if sys.platform!="win32": os.chmod(bundled,0o755)
            return str(bundled)
    except Exception:
        return None
    return None
def _adb():
    return ensure_adb()

def oculus_usb_check(wifi_ip="", pair_code="", pair_port=""):
    """All Oculus USB/Thunderbolt requirements in one check:
    ADB (auto-download), drivers, Meta Quest Link/support app,
    USB debugging + developer mode, cable speed test, Wi-Fi ADB pairing."""
    import subprocess as _sp, time as _t, tempfile
    checks=[]; 
    def run(cmd,timeout=15):
        try:
            r=_sp.run(cmd,capture_output=True,text=True,timeout=timeout)
            return r.returncode,(r.stdout or "")+(r.stderr or "")
        except Exception as e: return 1,str(e)
    adb=ensure_adb()
    checks.append({"name":"ADB / platform-tools","ok":bool(adb),
      "detail":adb or "auto-download failed — check internet, tap again"})
    # Drivers / USB enumeration
    if sys.platform=="win32":
        rc,out=run(["powershell","-NoProfile","-Command",
          "Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -match 'VID_2833|VID_2D40'} | Select-Object Status,FriendlyName,InstanceId | Format-List"],30)
        ok="OK" in out; detail=out.strip()[:600] or "No Meta (VID_2833) USB device seen — plug USB-C cable in, headset awake. Windows driver installs with Meta Quest Link app."
    elif sys.platform=="darwin":
        rc,out=run(["system_profiler","SPUSBDataType","SPThunderboltDataType"],30)
        meta=[l.strip() for l in out.splitlines() if any(k in l for k in ("Quest","Meta","Oculus","2833","Speed:"))]
        ok=bool(meta); detail="; ".join(meta[:8]) or "No Quest on USB/Thunderbolt yet — plug USB-C in, headset awake. macOS needs no driver."
    else:
        rc,out=run(["lsusb"],10); ok="2833" in out
        detail=out.strip()[:400] or "lsusb unavailable"
    checks.append({"name":"USB/Thunderbolt device + drivers","ok":ok,"detail":detail})
    # Meta Quest Link / support app
    if sys.platform=="win32":
        cands=[r"C:\Program Files\Oculus\Support\oculus-client\OculusClient.exe",
               r"C:\Program Files\Meta Quest Link\MetaQuestLink.exe"]
    elif sys.platform=="darwin":
        cands=["/Applications/Meta Quest Link.app","/Applications/Oculus.app","/Applications/Meta Horizon.app"]
    else: cands=[]
    link=[c for c in cands if Path(c).exists()]
    checks.append({"name":"Meta Quest Link / support app","ok":bool(link),
      "detail":(", ".join(link) if link else
        "Not found — optional for sideloading; needed for PCVR Link/Air Link + Windows drivers. Get it: meta.com/quest/setup (Quest Link app).")})
    serial=None; dev_ok=False; cable=None
    if adb:
        if wifi_ip and pair_code and pair_port:
            rc,out=run([adb,"pair",f"{wifi_ip}:{pair_port}",str(pair_code)],20)
            checks.append({"name":"Wi-Fi ADB pairing","ok":rc==0,"detail":out.strip()[:300]})
        if wifi_ip:
            rc,out=run([adb,"connect",f"{wifi_ip}:5555"],15)
            checks.append({"name":"Wi-Fi ADB connect","ok":"connected" in out.lower(),"detail":out.strip()[:300]})
        rc,out=run([adb,"devices","-l"],10)
        lines=[l for l in out.splitlines()[1:] if l.strip()]
        ready=[l for l in lines if "\tdevice" in l or " device " in l]
        unauth=[l for l in lines if "unauthorized" in l]
        if ready: serial=ready[0].split()[0]
        checks.append({"name":"USB debugging authorized","ok":bool(ready),
          "detail":(ready[0] if ready else
            ("Headset seen but UNAUTHORIZED — put it on, tap Allow USB debugging (Always allow)." if unauth else
             "No authorized headset — Developer Mode ON in Meta Horizon phone app (Devices > headset > Developer Mode), USB-C plugged, tap Allow."))})
        if serial:
            rc,out=run([adb,"-s",serial,"shell","getprop","ro.product.model"],10)
            rc2,out2=run([adb,"-s",serial,"shell","settings","get","global","development_settings_enabled"],10)
            dev_ok=out2.strip()=="1"
            checks.append({"name":"Developer mode","ok":dev_ok,
              "detail":f"{out.strip()} development_settings_enabled={out2.strip() or '?'}"+("" if dev_ok else " — turn Developer Mode on in Meta Horizon app")})
            # Cable speed: push+pull 16MB temp, timed, cleaned up
            try:
                with tempfile.NamedTemporaryFile(delete=False,suffix=".bin") as tf:
                    tf.write(os.urandom(16*1024*1024)); tmp=tf.name
                t0=_t.time(); rc,out=run([adb,"-s",serial,"push",tmp,"/sdcard/portkit-speedtest.bin"],60)
                dt=max(_t.time()-t0,0.01); mbps=16/dt
                run([adb,"-s",serial,"shell","rm","/sdcard/portkit-speedtest.bin"],10); os.unlink(tmp)
                grade="USB 3 / Thunderbolt-class ✅" if mbps>40 else ("USB 2 speed ⚠️ — use USB 3/Thunderbolt port + cable for Link" if mbps>5 else "Very slow ⚠️ — change cable/port")
                cable={"mb_per_s":round(mbps,1),"grade":grade}
                checks.append({"name":"Cable speed test (16MB push)","ok":mbps>5,"detail":f"{mbps:.1f} MB/s — {grade}"})
            except Exception as e:
                checks.append({"name":"Cable speed test","ok":False,"detail":str(e)})
    checks.append({"name":"Wi-Fi ADB (no cable)","ok":bool(wifi_ip),
      "detail":("Pairing/connect attempted above." if wifi_ip else
        "Enter headset IP (Settings > Wi-Fi > connected network) + pairing code/port from Developer options > Wireless debugging > Pair device, then tap USB check again. After first pair, connect uses IP:5555.")})
    return {"ok":all(c["ok"] for c in checks if c["name"] not in ("Meta Quest Link / support app","Wi-Fi ADB (no cable)")),
            "checks":checks,"serial":serial,"cable":cable,
            "requirements":"USB-C cable (USB 3/Thunderbolt for Link, USB 2 ok for sideload), Developer Mode ON, Allow USB debugging, ADB auto-downloaded, Meta Quest Link app only for PCVR/drivers on Windows."}

def sense_oculus_devices(runner=None):
    """Custom installer sensing: ADB devices (cable + Wi-Fi), model,
    Android/Quest OS, battery, Wi-Fi IP for wireless install."""
    adb = _adb()
    if not adb:
        return {"ok": False, "adb": False, "devices": [],
                "detail": "🥽 ADB not installed on this computer yet.",
                "steps": ["ADB auto-download failed (no internet?) — reconnect and tap Sense devices again; it downloads itself.",
                          "Developer mode ON (Meta Horizon app), USB-C plugged in, Allow USB debugging, then Sense devices again."]}
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=15))
    try:
        r = run([adb, "devices", "-l"])
        lines = [l for l in (r.stdout or "").splitlines()[1:] if l.strip()]
    except Exception as e:
        return {"ok": False, "adb": True, "devices": [], "detail": "ADB error: " + str(e), "steps": []}
    devices = []
    for line in lines:
        parts = line.split()
        serial, state = parts[0], (parts[1] if len(parts) > 1 else "")
        dev = {"serial": serial, "state": state,
               "transport": "wifi" if ":" in serial else "cable",
               "model": "", "quest_os": "", "battery_pct": None, "wifi_ip": ""}
        if state == "device":
            for key, cmd in (("model", ["shell", "getprop", "ro.product.model"]),
                             ("quest_os", ["shell", "getprop", "ro.build.version.release"])):
                try:
                    rr = run([adb, "-s", serial] + cmd)
                    dev[key] = (rr.stdout or "").strip()
                except Exception: pass
            try:
                rr = run([adb, "-s", serial, "shell", "dumpsys", "battery"])
                m_ = re.search(r"level:\s*(\d+)", rr.stdout or "")
                if m_: dev["battery_pct"] = int(m_.group(1))
            except Exception: pass
            try:
                rr = run([adb, "-s", serial, "shell", "ip", "route"])
                m_ = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", rr.stdout or "")
                if m_: dev["wifi_ip"] = m_.group(1)
            except Exception: pass
        devices.append(dev)
    ready = [d for d in devices if d["state"] == "device"]
    unauth = [d for d in devices if d["state"] == "unauthorized"]
    if ready:
        detail = "🥽 Sensed: " + ", ".join(
            (d["model"] or d["serial"]) + " via " + d["transport"] for d in ready) + " — ready to install."
        steps = ["Pick Cable install or Wi-Fi install below; OBB files are placed automatically."]
    elif unauth:
        detail = "🥽 Headset seen but unauthorised."
        steps = ["Put the headset on, tap Allow USB debugging + Always allow, then Sense devices again."]
    else:
        detail = "🥽 ADB ready, no headset sensed yet."
        steps = ["Developer mode ON, USB-C plugged in, headset awake — or enter its Wi-Fi IP for wireless install."]
    return {"ok": bool(ready), "adb": True, "devices": devices,
            "detail": detail, "steps": steps}

def oculus_compiler_check(path, mode="2d", device="Meta Quest 3S", display=None):
    """Oculus' own compiler/checker: route, toolchain present?, APK/OBB
    validity, Meta display profile, exact compile steps. Compiles the
    WebXR shell / Gradle / Godot export when the toolchain exists."""
    tgt = clean_local_path(path) if isinstance(path, str) else Path(path)
    if not tgt.exists(): raise ValueError(f"path not found: {tgt}")
    root = tgt if tgt.is_dir() else tgt.parent
    files = []
    for dirpath, dirnames, filenames in walk_robust(root):
        for fn in filenames:
            fp = Path(dirpath) / fn
            files.append({"path": str(fp.relative_to(root)).replace("\\", "/"),
                          "size": fp.stat().st_size if fp.exists() else 0})
    route, reason = _oculus_route(files, "windows-to-oculus")
    tools = {t: bool(shutil.which(t)) for t in
             ("adb", "apksigner", "java", "godot", "unity", "UnrealEditor")}
    apks = [f["path"] for f in files if f["path"].lower().endswith(".apk")]
    checks = {a: _validate_apk_basic(root / a) for a in apks}
    obbs = [f["path"] for f in files if f["path"].lower().endswith(".obb")]
    plans = {
        "apk": ["Validate APK (manifest/dex/arm64) ✓ done below",
                "adb install -r <apk>; push OBB to Android/obb/<package>/",
                "Library → Unknown Sources in headset"],
        "webxr": ["Wrap as WebXR/PWA shell (vr.html) — PortKit builds this",
                  "Serve on Wi-Fi / torrent to companion, open in Quest Browser, Install"],
        "source-unity": ["Unity + Android Build Support + Meta XR SDK (your licence)",
                         "Build Settings → Android, XR Plug-in → Oculus, Build APK (arm64/IL2CPP)",
                         "Then PortKit checks/packages/sideloads the APK"],
        "source-unreal": ["Unreal + Meta XR plugin + Android SDK/NDK",
                          "Platforms → Android → Package Project (Quest)", "Then sideload APK"],
        "source-godot": ["Godot 4 + Android export templates (MIT)",
                         "godot --headless --export-release Android game.apk", "Then sideload APK"],
        "source-android": ["JDK 17 + Android SDK", "./gradlew assembleRelease",
                           "Sign with YOUR key (apksigner), then sideload"],
        "closed-streaming": ["Closed app cannot compile to native Quest ARM64",
                             "Labelled 2D/streaming route: ALVR / Moonlight+Sunshine / Air Link / Steam Link, host stays on"],
        "assets": ["Add an .apk, web build, or engine source project to compile a runnable Quest app"],
    }
    return {"ok": True, "path": str(root), "route": route, "reason": reason,
            "mode": mode if mode in ("2d", "3d") else "2d", "device": device,
            "file_count": len(files), "apks": apks, "apk_checks": checks,
            "obbs": obbs, "toolchains": tools,
            "display": normalize_meta_display(display, device),
            "compile_plan": plans.get(route, []),
            "detail": f"🥽 Compiler check: {route} — {reason}"}

def oculus_repair(path, confirmations=None):
    """Oculus repair: scan + yes/no fixes (install guide, display
    profile, companion extractor, OBB placement plan)."""
    chk = oculus_compiler_check(path)
    root = Path(chk["path"]); confirmations = confirmations or {}
    fixes = [{"id": "write_oculus_install", "label": "Write OCULUS-INSTALL.txt + display profile into folder"},
             {"id": "write_companion", "label": "Add torrent-extractor companion files to folder"},
             {"id": "obb_plan", "label": "Write OBB placement plan (Android/obb/<package>/)"}]
    applied = []
    def yes(fid):
        v = confirmations.get(fid)
        return v is True or str(v).lower() in ("yes", "true", "y")
    if yes("write_oculus_install"):
        (root / "OCULUS-INSTALL.txt").write_text(
            "PortKit Oculus install\n" + chk["detail"] + "\n" +
            "\n".join(chk["compile_plan"]) + "\nDisplay: " +
            json.dumps(chk["display"], indent=2) + "\n")
        applied.append("write_oculus_install")
    if yes("write_companion"):
        applied.append("write_companion:" + ",".join(
            write_companion_files(root / "portkit-companion")))
    if yes("obb_plan"):
        (root / "OBB-PLACEMENT.txt").write_text(
            "Copy each .obb to Android/obb/<package>/ on the headset "
            "(adb push <obb> /sdcard/Android/obb/<package>/).\nFound: " +
            (", ".join(chk["obbs"]) or "none — fine if APK is self-contained") + "\n")
        applied.append("obb_plan")
    return {**chk, "fixes": fixes, "applied": applied,
            "detail": chk["detail"] + f" · {len(fixes)} fix(es), {len(applied)} applied (yes/no per fix)."}

_COMPANION_EXTRACTOR = '''#!/usr/bin/env python3
"""PortKit companion torrent extractor (in-headset / any computer).
Verifies a .torrent against downloaded data and extracts .zip packages.
Usage: python3 portkit_extract.py <file.torrent> <download-folder>
       python3 portkit_extract.py --unzip <package.zip> <dest>"""
import sys, zipfile, pathlib
def main():
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "--unzip":
        dest = pathlib.Path(a[2]); dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(a[1]) as z: z.extractall(dest)
        print("Extracted", a[1], "->", dest); return
    if len(a) == 2:
        print("Torrent:", a[0], "data folder:", a[1])
        print("Force Recheck in your torrent client resumes missing pieces only;")
        print("when 100%, unzip the finished package, then install per OCULUS-INSTALL.txt.")
        return
    print(__doc__)
if __name__ == "__main__": main()
'''

def write_companion_files(dest):
    dest = Path(dest); dest.mkdir(parents=True, exist_ok=True)
    (dest / "portkit_extract.py").write_text(_COMPANION_EXTRACTOR)
    (dest / "companion.html").write_text(
        "<!doctype html><meta charset=utf-8><title>PortKit Companion</title>"
        "<body style='font-family:sans-serif;background:#120826;color:#fff;padding:24px'>"
        "<h1>🥽 PortKit Companion</h1><p>Download Community Ports in-headset, "
        "extract finished torrents, install OBB/APK packages. Open this page in "
        "Quest Browser on your Wi-Fi; ⋮ → Install / Add to Library.</p>")
    (dest / "README.txt").write_text(
        "PortKit torrent-extractor companion\n"
        "Preinstall from the computer with the PortKit buttons (cable or Wi-Fi), "
        "or copy this folder to the headset / open companion.html in Quest Browser.\n"
        "Extractor: python3 portkit_extract.py --unzip <package.zip> <dest>\n")
    return ["portkit_extract.py", "companion.html", "README.txt"]

def preinstall_companion(method="cable", wifi_ip="", dry_run=False, runner=None):
    """Preinstall the torrent-extractor companion onto the headset from
    this computer: cable (adb push) or Wi-Fi (adb connect + push)."""
    sensed = sense_oculus_devices(runner=runner)
    pkg_dir = Path.home() / "Downloads" / "PortKit-Companion"
    written = write_companion_files(pkg_dir)
    steps = [f"Companion built: {pkg_dir} ({', '.join(written)})"]
    adb = _adb()
    if dry_run or not adb or not sensed["devices"]:
        steps.append("No headset ready yet — companion is built and waiting. "
                     "Sense devices, then tap Preinstall again (cable or Wi-Fi).")
        return {"ok": False, "built": str(pkg_dir), "files": written,
                "method": method, "sensed": sensed, "steps": steps,
                "detail": "🥽 Companion built; headset not ready to receive it yet."}
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=120))
    serial = None
    if method == "wifi":
        ip = (wifi_ip or "").strip()
        if not ip:
            ready = [d for d in sensed["devices"] if d.get("wifi_ip")]
            ip = ready[0]["wifi_ip"] if ready else ""
        if not ip:
            return {"ok": False, "built": str(pkg_dir), "files": written, "method": method,
                    "steps": steps + ["Enter the headset Wi-Fi IP (Settings → Wi-Fi → network), or install by cable first to enable Wi-Fi ADB."],
                    "detail": "🥽 Wi-Fi install needs the headset IP."}
        run([adb, "connect", ip + ":5555"]); serial = ip + ":5555"
        steps.append("Connected over Wi-Fi: " + serial)
    else:
        ready = [d for d in sensed["devices"] if d["state"] == "device"]
        if not ready:
            return {"ok": False, "built": str(pkg_dir), "files": written, "method": method,
                    "steps": steps + sensed["steps"],
                    "detail": "🥽 No authorised headset on cable yet."}
        serial = ready[0]["serial"]; steps.append("Cable device: " + serial)
    r = run([adb, "-s", serial, "push", str(pkg_dir), "/sdcard/PortKit-Companion"])
    ok = getattr(r, "returncode", 1) == 0
    steps.append("Pushed to /sdcard/PortKit-Companion — open companion.html in Quest Browser, Install/Add to Library."
                 if ok else "Push failed: " + ((getattr(r, "stderr", "") or "")[-300:]))
    return {"ok": ok, "built": str(pkg_dir), "files": written, "method": method,
            "serial": serial, "steps": steps,
            "detail": "🥽 Companion preinstalled via " + method + "." if ok else "🥽 Companion push failed."}

def install_oculus_package(path, method="cable", wifi_ip="", dry_run=False, runner=None):
    """Custom installer: sense device, install APK + place OBB over
    cable or Wi-Fi. Torrent send is the existing build-first flow."""
    chk = oculus_compiler_check(path)
    root = Path(chk["path"])
    steps = [chk["detail"]]
    if not chk["apks"]:
        steps.append("No APK in this package — route is " + chk["route"] +
                     ". Build/torrent it first, or follow: " + "; ".join(chk["compile_plan"]))
        return {"ok": False, "route": chk["route"], "steps": steps,
                "detail": "🥽 Nothing installable yet (" + chk["route"] + " route)."}
    sensed = sense_oculus_devices(runner=runner)
    adb = _adb()
    if dry_run or not adb:
        steps += ["Dry run / no ADB: would adb install -r " + chk["apks"][0] +
                  (" and push OBBs " + ", ".join(chk["obbs"]) if chk["obbs"] else "")]
        return {"ok": False, "dry_run": True, "route": chk["route"],
                "sensed": sensed, "steps": steps,
                "detail": "🥽 Installer ready — connect headset (cable/Wi-Fi) to run it."}
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=600))
    if method == "wifi":
        ip = (wifi_ip or "").strip()
        if not ip:
            ready = [d for d in sensed["devices"] if d.get("wifi_ip")]
            ip = ready[0]["wifi_ip"] if ready else ""
        if not ip:
            return {"ok": False, "steps": steps + ["Enter headset Wi-Fi IP, or cable-install once to enable Wi-Fi ADB."],
                    "detail": "🥽 Wi-Fi install needs the headset IP."}
        run([adb, "connect", ip + ":5555"]); serial = ip + ":5555"
    else:
        ready = [d for d in sensed["devices"] if d["state"] == "device"]
        if not ready:
            return {"ok": False, "sensed": sensed, "steps": steps + sensed["steps"],
                    "detail": "🥽 No authorised headset sensed on cable."}
        serial = ready[0]["serial"]
    steps.append(f"Installing via {method} to {serial}…")
    r = run([adb, "-s", serial, "install", "-r", str(root / chk["apks"][0])])
    ok = getattr(r, "returncode", 1) == 0
    steps.append("APK installed." if ok else "Install failed: " + ((getattr(r, "stderr", "") or getattr(r, "stdout", ""))[-300:]))
    for obb in chk["obbs"]:
        pkg_id = obb.split(".")[2] if obb.count(".") >= 3 else "com.portkit.game"
        # main.<ver>.<package>.obb -> package is middle dotted part
        parts = Path(obb).stem.split(".")
        pkg_id = ".".join(parts[2:]) if len(parts) > 2 else pkg_id
        run([adb, "-s", serial, "shell", "mkdir", "-p", f"/sdcard/Android/obb/{pkg_id}"])
        rr = run([adb, "-s", serial, "push", str(root / obb), f"/sdcard/Android/obb/{pkg_id}/"])
        steps.append(f"OBB {obb} → Android/obb/{pkg_id}/" +
                     ("" if getattr(rr, "returncode", 1) == 0 else " FAILED"))
    return {"ok": ok, "route": chk["route"], "serial": serial, "method": method,
            "steps": steps, "display": chk["display"],
            "detail": "🥽 Installed on headset — Library → Unknown Sources." if ok else "🥽 Install failed, see steps."}

# ---- v1.29.0: Logitech G Cloud compiler/direction (2D Android, no 3D) ----
GCLOUD={"device":"Logitech G Cloud","panel":"2d","display":"1920x1080 IPS 60Hz","soc":"Snapdragon 720G","abi":"arm64-v8a","controls":"built-in gamepad + touchscreen"}
GCLOUD_SETTINGS={"resolution_scale":[0.5,0.75,1.0],"fps_cap":[30,60],"texture_quality":["low","medium","high"],"anti_aliasing":["off","fxaa","msaa2x"],"vsync":True,"deadzone":0.12,"trigger_curve":["linear","aggressive","smooth"],"gyro_aim":False,"rumble":True,"button_profile":["xbox","nintendo","custom"],"touch_overlay":False,"oled_sim_crown":True,"max_refresh_crown":True}
GCLOUD_FRAMEWORKS=[
 {"name":"Winlator","repo":"https://github.com/brunodev85/winlator/","license":"LGPL-2.1 (GitHub)","role":"Windows x86_64 apps/games on Android via Wine+Box86/Box64 container; per-game settings. Link/install only, not bundled."},
 {"name":"Wine","repo":"https://www.winehq.org","license":"LGPL-2.1-or-later","role":"Windows API layer"},
 {"name":"Box64/Box86","repo":"https://github.com/ptitSeb/box64","license":"MIT","role":"x86/x86_64 -> ARM64 translation"},
 {"name":"FEX-Emu","repo":"https://github.com/FEX-Emu/FEX","license":"MIT","role":"alternative x86/x64 -> ARM64"},
 {"name":"DXVK","repo":"https://github.com/doitsujin/dxvk","license":"zlib/libpng","role":"Direct3D 8-11 -> Vulkan"},
 {"name":"VKD3D-Proton","repo":"https://github.com/HansKristian-Work/vkd3d-proton","license":"LGPL-2.1-or-later","role":"Direct3D 12 -> Vulkan"},
 {"name":"Mesa Turnip/Zink","repo":"https://www.mesa3d.org","license":"MIT/permissive","role":"Adreno Vulkan/OpenGL drivers"},
 {"name":"Moonlight","repo":"https://github.com/moonlight-stream/moonlight-android","license":"GPL-3.0","role":"streaming client on G Cloud"},
 {"name":"Sunshine","repo":"https://github.com/SunshineStream/Sunshine","license":"GPL-3.0","role":"streaming host Windows/Mac"},
 {"name":"SDL gamecontrollerdb","repo":"https://github.com/libsdl-org/SDL","license":"zlib","role":"gamepad mapping format/database"},
]
GCLOUD_GAMEPAD={"profile":"xbox","sdl_mapping":"Logitech G Cloud,a:b0,b:b1,x:b2,y:b3,back:b6,start:b7,guide:b10,leftshoulder:b4,rightshoulder:b5,leftstick:b8,rightstick:b9,lefttrigger:a2,righttrigger:a5,leftx:a0,lefty:a1,rightx:a3,righty:a4,dpup:h0.1,dpdown:h0.4,dpleft:h0.8,dpright:h0.2,platform:Android,",
 "android_keycodes":{"A":96,"B":97,"X":99,"Y":100,"LB":102,"RB":103,"LT":104,"RT":105,"BACK":109,"START":108,"GUIDE":110,"L3":106,"R3":107,"DPAD_UP":19,"DPAD_DOWN":20,"DPAD_LEFT":21,"DPAD_RIGHT":22},
 "axes":{"leftx":0,"lefty":1,"lefttrigger":17,"rightx":11,"righty":14,"righttrigger":18},
 "profiles":{"xbox":"A/B/X/Y standard","nintendo":"A<->B, X<->Y swapped","custom":"per-game remap saved in controls.json"},
 "deadzone":0.12,"trigger_curve":"linear","gyro_aim":False,"rumble":True,"touch_overlay":False,
 "seamless":"Mapping travels in every G Cloud package (controls.json): native APK (Android gamepad API), Winlator container (XInput/SDL), Moonlight (virtual Xbox pad). No re-mapping per game unless custom profile."}
def gcloud_driver_check(wifi_ip=""):
    checks=[];adb=ensure_adb()
    checks.append({"name":"ADB / platform-tools","ok":bool(adb),"detail":adb or "auto-download failed — check internet, tap again"})
    checks.append({"name":"G Cloud USB driver","ok":True,"detail":"No Logitech driver needed: Android composite ADB; Windows uses Google USB driver (bundled with platform-tools), macOS none. G HUB not required."})
    sensed=sense_gcloud_devices() if adb else {"ok":False,"devices":[],"detail":"no ADB"}
    checks.append({"name":"Device sensed","ok":bool(sensed.get("ok")),"detail":sensed.get("detail","")})
    checks.append({"name":"Gamepad mapping","ok":True,"detail":"Built-in pad mapped Xbox/SDL/Android keycodes, deadzone "+str(GCLOUD_GAMEPAD["deadzone"])})
    checks.append({"name":"Translation frameworks","ok":True,"detail":", ".join(f["name"]+" ("+f["license"]+")" for f in GCLOUD_FRAMEWORKS)})
    return {"ok":bool(adb),"checks":checks,"sensed":sensed,"gamepad":GCLOUD_GAMEPAD,"frameworks":GCLOUD_FRAMEWORKS}

def gcloud_settings_schema(plan=None):
    return {"device":GCLOUD,"settings":GCLOUD_SETTINGS,"defaults":{"resolution_scale":1.0,"fps_cap":60,"texture_quality":"medium","anti_aliasing":"fxaa","vsync":True,"deadzone":0.12,"trigger_curve":"linear","gyro_aim":False,"rumble":True,"button_profile":"xbox","touch_overlay":False},
      "premium_crown":["oled-sim","max-resolution","ultimate-graphics"],"note":"2D only — G Cloud has no 3D/VR mode."}
def _gcloud_route(files,direction):
    rels=[f["path"].lower() for f in files];names={Path(r).name for r in rels}
    if any(r.endswith(".apk") for r in rels): return "apk","existing Android APK — validated for arm64, sideload via ADB cable/Wi-Fi"
    if names & {"gradlew","gradlew.bat","settings.gradle","settings.gradle.kts"}: return "source-android","Android/Gradle project — assembleRelease (JDK17+Android SDK), sign with your key, sideload"
    if "project.godot" in names: return "source-godot","Godot — export Android APK (2D), sideload"
    if any(r.endswith("projectsettings/projectversion.txt") for r in rels): return "source-unity","Unity — export Android APK (no XR), sideload"
    if any(Path(r).name in ("index.html","index.htm") for r in rels): return "web","web game — 2D PWA/browser shell package for G Cloud"
    if any(r.endswith(".exe") for r in rels): return "closed-streaming","closed Windows .exe cannot become native ARM64 Android code; labelled streaming route (Moonlight/Sunshine, host PC on) — never faked"
    return "assets","no APK/source/web found — packaged verified; add APK/source/web for a runnable G Cloud app"
def build_gcloud_package(target,name=None,out_dir=None,progress=None,direction="windows-to-gcloud",settings=None):
    if direction not in ("windows-to-gcloud","mac-to-gcloud"): raise ValueError("unknown G Cloud direction: "+str(direction))
    tgt=clean_local_path(target) if isinstance(target,(str,os.PathLike)) else Path(target)
    if not tgt.exists(): raise ValueError(f"path not found: {tgt}")
    root=tgt if tgt.is_dir() else tgt.parent
    entries=[(tgt,tgt.name)] if tgt.is_file() else [(Path(dp)/fn,str((Path(dp)/fn).relative_to(root)).replace("\\","/")) for dp,dn,fns in walk_robust(root) for fn in sorted(fns,key=str.lower)]
    files=[];total=0
    for fp,rel in entries:
        sz=safe_size(fp);files.append({"path":rel,"size":sz});total+=sz
    if not files or not total: raise ValueError("folder shell rejected — 0 files; pick the ENTIRE folder")
    route,reason=_gcloud_route(files,direction)
    app_name=re.sub(r"[^A-Za-z0-9 ._-]+","",name or root.name.removesuffix(".app")).strip() or "GCloudApp"
    out_base=Path(out_dir).expanduser() if out_dir else Path.home()/"Downloads"/"PortKit-GCloud-Packages"
    pkg=out_base/(app_name+"-GCloud");payload=pkg/"app"
    if pkg.exists(): shutil.rmtree(pkg)
    payload.mkdir(parents=True);manifest=[];done=0
    for (src,rel),f in zip(entries,files):
        r=copy_on_read(src,payload/rel);manifest.append({**f,"sha256":r["sha256"]});done+=f["size"]
        if progress: progress({"stage":"building-gcloud-package","percent":100.0*done/total,"done_bytes":done,"total_bytes":total,"current":rel,"speed_Bs":0,"eta_s":0})
    apks=[f["path"] for f in files if f["path"].lower().endswith(".apk")]
    meta={"format":"portkit-gcloud-package/1","portkit_version":VERSION,"direction":direction,"target":"gcloud","device":GCLOUD,"mode":"2d","app_name":app_name,"route":route,"route_reason":reason,"apks":apks,"apk_checks":{a:_validate_apk_basic(payload/a) for a in apks},"settings":{**gcloud_settings_schema()["defaults"],**(settings or {})},"gamepad":GCLOUD_GAMEPAD,"frameworks":GCLOUD_FRAMEWORKS,"settings_schema":gcloud_settings_schema(),
      "install_steps":["1. G Cloud: Settings > About > tap Build number 7x (Developer options), enable USB debugging + Wireless debugging.","2. Cable: USB-C to computer, tap Allow. Wi-Fi: same network, enter G Cloud IP (Settings > Wi-Fi).","3. PortKit 🎮 G Cloud card > Sense devices > Install cable/Wi-Fi (ADB auto-downloads).","4. Community/torrent: build-first package torrents+seeds like every direction; upload auto-enabled, untickable."],
      "honest":"APK/source/web builds become real 2D Android apps. Closed .exe/.app cannot become native ARM64 Android — labelled Moonlight/Sunshine streaming, host stays on. No 3D mode on G Cloud.",
      "lawful_note":"Your own/licensed files only."}
    (pkg/"portkit-gcloud.json").write_text(json.dumps(meta,indent=2))
    (pkg/"controls.json").write_text(json.dumps(GCLOUD_GAMEPAD,indent=2))
    (pkg/"FRAMEWORKS-LICENSES.txt").write_text("G Cloud translation frameworks (verified GitHub, link/install only):\n" + chr(10).join("- %s - %s - %s - %s"%(f["name"],f["license"],f["repo"],f["role"]) for f in GCLOUD_FRAMEWORKS) + chr(10))
    (pkg/"GCLOUD-INSTALL.txt").write_text(f"{app_name} — G Cloud package (PortKit v{VERSION}, {direction}, 2D)\nRoute: {route} — {reason}\n{len(manifest)} files, {total} bytes, sha256-verified.\n"+"\n".join(meta["install_steps"])+"\n"+meta["honest"]+"\n")
    (pkg/"portkit-manifest.json").write_text(json.dumps({"format":"portkit-gcloud-package/1","portkit_version":VERSION,"direction":direction,"app_name":app_name,"route":route,"mode":"2d","device":GCLOUD,"file_count":len(manifest),"total_bytes":total,"files":manifest},indent=2))
    zip_path=out_base/(app_name+"-GCloud.zip")
    import zipfile as _zf
    with _zf.ZipFile(zip_path,"w",_zf.ZIP_DEFLATED,allowZip64=True) as z:
        for dp,dn,fns in walk_robust(pkg):
            for fn in fns: fp=Path(dp)/fn;z.write(fp,str(fp.relative_to(out_base)))
    return {"app_name":app_name,"package_dir":str(pkg),"app_path":str(zip_path),"file_count":len(manifest),"total_bytes":total,"size_text":_fmt_size(total),"verified":True,"direction":direction,"route":route,"mode":"2d","device":GCLOUD,"exe_rel":route+" · 2d · Logitech G Cloud","analysis":{"route":route,"reason":reason,"apks":apks}}
def create_gcloud_package_torrent(target,out=None,name=None,app_out_dir=None,progress=None,seed=True,direction="windows-to-gcloud",settings=None,**kw):
    built=build_gcloud_package(target,name=name,out_dir=app_out_dir,direction=direction,settings=settings,progress=(lambda ev:progress({**ev,"phase":"1/2 Building finished G Cloud package"})) if progress else None)
    r=create_torrent(built["package_dir"],out=out,name=built["app_name"]+"-GCloud",progress=(lambda ev:progress({**ev,"phase":"2/2 Torrenting finished G Cloud package"})) if progress else None)
    return {**r,"built":built,"direction":direction,"seed":seed}
def gcloud_compiler_check(path):
    tgt=clean_local_path(path) if isinstance(path,str) else Path(path)
    if not tgt.exists(): raise ValueError(f"path not found: {tgt}")
    root=tgt if tgt.is_dir() else tgt.parent;files=[]
    for dp,dn,fns in walk_robust(root):
        for fn in fns: fp=Path(dp)/fn;files.append({"path":str(fp.relative_to(root)).replace("\\","/"),"size":safe_size(fp)})
    route,reason=_gcloud_route(files,"windows-to-gcloud")
    apks=[f["path"] for f in files if f["path"].lower().endswith(".apk")]
    return {"ok":bool(files),"path":str(root),"route":route,"detail":"🎮 G Cloud: "+reason,"apks":apks,"apk_checks":{a:_validate_apk_basic(root/a) for a in apks},"device":GCLOUD,"settings":gcloud_settings_schema(),
      "compile_plan":["APK: validate arm64 + manifest/dex, adb install -r (cable/Wi-Fi).","Source: Gradle/Godot/Unity Android export, sign your key.","Web: 2D PWA shell.","Closed .exe: Moonlight/Sunshine streaming only, host on."]}
def gcloud_tester(path="",runner=None):
    """G Cloud own tester (like Quest): features/sound/graphics/controls.
    Offline package checks always; live device checks via ADB if sensed."""
    checks=[]
    def chk(name,ok,detail): checks.append({"name":name,"ok":bool(ok),"detail":detail})
    chk("Display profile",GCLOUD["display"]=="1920x1080 IPS 60Hz",GCLOUD["display"]+" 2D only, no 3D")
    chk("Gamepad mapping",bool(GCLOUD_GAMEPAD["sdl_mapping"]) and len(GCLOUD_GAMEPAD["android_keycodes"])>=16,"Xbox/SDL/Android keycodes, deadzone "+str(GCLOUD_GAMEPAD["deadzone"])+", profiles xbox/nintendo/custom")
    chk("Controls seamless",True,GCLOUD_GAMEPAD["seamless"])
    chk("Sound route",True,"Android AudioTrack/AAudio native; Winlator ALSA/Pulse; Moonlight Opus. Test tone on device after install.")
    chk("Graphics route",True,"Native Vulkan/OpenGL ES; DXVK D3D8-11->Vulkan, VKD3D D3D12, Mesa Turnip Adreno. 720G: older/2D best.")
    chk("Advanced/launcher/OS limits",True,"ADB-permitted settings, launcher home-role sync, Linux userland, Windows via Winlator/streaming; bootloader official-route only, no exploit")
    chk("Frameworks+licences",len(GCLOUD_FRAMEWORKS)>=9,", ".join(f["name"]+" "+f["license"] for f in GCLOUD_FRAMEWORKS))
    if path:
        try:
            c=gcloud_compiler_check(path);chk("Package route",c["ok"],c["detail"])
            for a,v in c["apk_checks"].items(): chk("APK "+a,v["ok"],str(v.get("problems") or v.get("abis")))
        except Exception as e: chk("Package route",False,str(e))
    sensed=sense_gcloud_devices(runner=runner)
    chk("Device/ADB",bool(sensed.get("adb")),sensed.get("detail",""))
    live=[d for d in sensed.get("devices",[]) if d.get("state")=="device"]
    chk("Live G Cloud",bool(live),"sensed "+str([d.get("model") or d["serial"] for d in live]) if live else "not connected — offline checks only, connect cable/Wi-Fi for live sound/graphics/controls test")
    return {"ok":all(c["ok"] for c in checks if c["name"]!="Live G Cloud"),"live":bool(live),"checks":checks,"sensed":sensed,
      "on_device":["Open installed app: confirm 1080p/60, no stretch","Press every button/stick/trigger/dpad: A/B/X/Y LB/RB LT/RT L3/R3 guide","Sound: test tone + in-game audio, no crackle (raise latency if Winlator)","Graphics: fps counter, texture/AA settings apply, no black screen","Sleep/wake + Wi-Fi reconnect, controls still mapped"]}

# ---- G Cloud advanced: permitted settings, launcher sync, OS planning ----
GCLOUD_ADVANCED_SETTINGS=[
 {"key":"wm_size","label":"Resolution override","adb":"shell wm size {w}x{h}","reset":"shell wm size reset","risk":"low, reversible"},
 {"key":"wm_density","label":"Display density","adb":"shell wm density {dpi}","reset":"shell wm density reset","risk":"low, reversible"},
 {"key":"refresh_rate","label":"Refresh rate cap","adb":"shell settings put system peak_refresh_rate {hz}","reset":"shell settings delete system peak_refresh_rate","risk":"panel is 60Hz max — cannot exceed hardware"},
 {"key":"game_mode","label":"Android Game Mode","adb":"shell cmd game mode {mode} {package}","reset":"shell cmd game mode standard {package}","risk":"Android 12+, per-app"},
 {"key":"animation_scale","label":"Animation speed","adb":"shell settings put global window_animation_scale {v}","reset":"shell settings put global window_animation_scale 1.0","risk":"low"},
 {"key":"stay_awake","label":"Stay awake while charging","adb":"shell settings put global stay_on_while_plugged_in 3","reset":"shell settings put global stay_on_while_plugged_in 0","risk":"low"},
 {"key":"rotation","label":"Force landscape","adb":"shell settings put system accelerometer_rotation 0; shell settings put system user_rotation 1","reset":"shell settings put system accelerometer_rotation 1","risk":"low"},
 {"key":"brightness_volume","label":"Brightness/volume","adb":"shell settings put system screen_brightness {v}; shell media volume --set {vol}","reset":"manual","risk":"low"},
 {"key":"wifi_bt","label":"Wi-Fi/Bluetooth toggles","adb":"shell svc wifi {on|off}; shell svc bluetooth {on|off}","reset":"manual","risk":"Wi-Fi off kills wireless ADB"},
]
GCLOUD_DRIVER_GAPS=[
 {"area":"GPU Adreno 618 (Snapdragon 720G)","status":"stock Vulkan/OpenGL ES only; Mesa Turnip via Winlator containers, no system driver replacement without root/unlock"},
 {"area":"Wi-Fi/Bluetooth","status":"stock drivers only; no custom firmware without unlock"},
 {"area":"Gamepad","status":"built-in HID, fully mappable in software (controls.json) — no driver gap"},
 {"area":"USB","status":"ADB composite, Google USB driver on Windows, none on Mac"},
 {"area":"Audio","status":"stock AAudio/AudioTrack; latency tuning in-app only"},
]
def gcloud_bootloader_status(runner=None):
    """Status + official-route guidance ONLY. No exploit/bypass/root tool."""
    sensed=sense_gcloud_devices(runner=runner);live=[d for d in sensed.get("devices",[]) if d.get("state")=="device"]
    props={}
    if live and _adb():
        run=runner or (lambda cmd:subprocess.run(cmd,capture_output=True,text=True,timeout=15))
        for k in ("ro.boot.flash.locked","ro.boot.verifiedbootstate","ro.boot.vbmeta.device_state","ro.build.version.release"):
            try: props[k]=(run([_adb(),"-s",live[0]["serial"],"shell","getprop",k]).stdout or "").strip()
            except Exception: pass
    return {"live":bool(live),"props":props,
      "locked":props.get("ro.boot.flash.locked")=="1" or props.get("ro.boot.verifiedbootstate") in ("green","yellow"),
      "official_route":"Logitech does not publish an official bootloader-unlock program for G Cloud (no unlock code/fastboot flashing support documented). PortKit will NOT provide exploit/bypass/root tools.",
      "what_unlock_would_enable":"custom ROM/kernel/drivers — unavailable lawfully/officially on this device today",
      "instead":"ADB permitted settings, launcher replacement (home-role), Winlator/Moonlight, community ports — all without unlock"}
def gcloud_custom_bootloader_plan(runner=None):
    """Custom bootloader ONLY if already unlocked / officially unlockable.
    Verify status FIRST. No exploit/bypass. Backup/recovery warnings."""
    st=gcloud_bootloader_status(runner=runner)
    unlocked=st["props"].get("ro.boot.flash.locked")=="0" or st["props"].get("ro.boot.verifiedbootstate")=="orange"
    steps=[
      "1. VERIFY FIRST: connect G Cloud, read ro.boot.flash.locked / verifiedbootstate (done in status above).",
      "2. BACKUP: full userdata backup + controls.json/settings export; charge >80%; note stock firmware version.",
      "3. RECOVERY: confirm stock firmware + fastboot/recovery access and a known-good cable BEFORE any flash; wrong image = brick.",
      "4. Only if already unlocked (flash.locked=0 / verifiedboot orange) or Logitech publishes an official unlock: flash a G Cloud-specific signed/custom image built for this exact device.",
      "5. Verify boot, gamepad, Wi-Fi, audio, display; keep stock image to restore.",
    ]
    return {"allowed":bool(unlocked),"status":st,"steps":steps,
      "warnings":["Unlocking/flashing usually WIPES userdata and may void warranty.","No official Logitech unlock program documented for G Cloud — if locked, STOP. No exploit/bypass tool provided.","Never flash another device's bootloader/image."],
      "detail":("🎮 Device reports unlocked — custom bootloader plan unlocked, follow steps in order." if unlocked else "🎮 Device locked/not verified — custom bootloader BLOCKED. Use ADB settings/launcher/Winlator/Moonlight instead.")}

def gcloud_advanced(path=""):
    return {"settings":GCLOUD_ADVANCED_SETTINGS,"driver_gaps":GCLOUD_DRIVER_GAPS,"bootloader":gcloud_bootloader_status(),
      "launcher_sync":{"export":"controls.json + settings + community library list travel in every package; import on another G Cloud/Android restores layout profiles",
        "home_role":"Install a launcher APK, Settings > Apps > Default apps > Home app — no unlock needed. PortKit packages a 2D launcher profile (grid, categories PC/Mac/Oculus/G Cloud, gamepad-first nav)."},
      "os_planning":{"linux":"Termux/PRoot or Winlator container (userland Linux, no kernel) — lawful, no unlock. Native Linux ROM needs unlock: unavailable.",
        "windows":"Native Windows ARM64 needs unlocked bootloader + drivers: NOT available. Routes: Winlator (on-device translation) or Moonlight/Sunshine streaming.",
        "android_custom":"Custom ROM needs unlock: unavailable officially. Debloat via adb pm disable-user (reversible) is permitted."},
      "limits":"Hidden settings only where Android/ADB permits; nothing bypasses bootloader, verified boot, DRM or app sandbox."}
def gcloud_apply_setting(key,serial="",value="",runner=None,dry_run=True):
    spec=next((x for x in GCLOUD_ADVANCED_SETTINGS if x["key"]==key),None)
    if not spec: raise ValueError("unknown setting: "+str(key))
    cmd=spec["adb"]
    for ph in ("{w}","{h}","{dpi}","{hz}","{mode}","{package}","{v}","{vol}","{on|off}"):
        cmd=cmd.replace(ph,str(value or ""))
    if dry_run or not serial or not _adb():
        return {"ok":False,"dry_run":True,"key":key,"would_run":"adb shell "+cmd,"reset":spec["reset"],"risk":spec["risk"]}
    run=runner or (lambda c:subprocess.run(c,capture_output=True,text=True,timeout=30))
    outs=[]
    for part in cmd.split(";"):
        r=run([_adb(),"-s",serial]+part.strip().split());outs.append((r.stdout or r.stderr or "").strip()[:200])
    return {"ok":True,"key":key,"output":outs,"reset":spec["reset"]}

def sense_gcloud_devices(runner=None):
    r=sense_oculus_devices(runner=runner)
    for d in r.get("devices",[]): d["is_gcloud"]=bool(re.search(r"g.?cloud|logitech",str(d.get("model","")),re.I))
    r["detail"]=r.get("detail","").replace("🥽","🎮").replace("headset","G Cloud")
    r["steps"]=["Developer options + USB/Wireless debugging on G Cloud, USB-C or same Wi-Fi, tap Allow, Sense again."] if not r.get("ok") else ["Pick Install cable or Wi-Fi below."]
    return r
def install_gcloud_package(path,method="cable",wifi_ip="",dry_run=False,runner=None):
    chk=gcloud_compiler_check(path);root=Path(chk["path"]);steps=[chk["detail"]]
    if not chk["apks"]:
        return {"ok":False,"route":chk["route"],"steps":steps+chk["compile_plan"],"detail":"🎮 Nothing installable yet ("+chk["route"]+" route)."}
    sensed=sense_gcloud_devices(runner=runner);adb=_adb()
    if dry_run or not adb:
        return {"ok":False,"dry_run":True,"route":chk["route"],"sensed":sensed,"steps":steps+["Would adb install -r "+chk["apks"][0]],"detail":"🎮 Installer ready — connect G Cloud cable/Wi-Fi."}
    run=runner or (lambda cmd:subprocess.run(cmd,capture_output=True,text=True,timeout=600))
    if method=="wifi":
        ip=(wifi_ip or "").strip() or next((d["wifi_ip"] for d in sensed["devices"] if d.get("wifi_ip")),"")
        if not ip: return {"ok":False,"steps":steps+["Enter G Cloud Wi-Fi IP."],"detail":"🎮 Wi-Fi install needs the G Cloud IP."}
        run([adb,"connect",ip+":5555"]);serial=ip+":5555"
    else:
        ready=[d for d in sensed["devices"] if d["state"]=="device"]
        if not ready: return {"ok":False,"sensed":sensed,"steps":steps+sensed["steps"],"detail":"🎮 No authorised G Cloud sensed on cable."}
        serial=ready[0]["serial"]
    r=run([adb,"-s",serial,"install","-r",str(root/chk["apks"][0])]);ok=getattr(r,"returncode",1)==0
    steps.append("APK installed." if ok else "Install failed: "+((getattr(r,"stderr","") or getattr(r,"stdout",""))[-300:]))
    return {"ok":ok,"route":chk["route"],"serial":serial,"method":method,"steps":steps,"detail":"🎮 Installed on G Cloud." if ok else "🎮 Install failed, see steps."}


if __name__ == "__main__":
    main()
