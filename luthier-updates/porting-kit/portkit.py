#!/usr/bin/env python3
"""Forever Repairs — Windows to Mac Porting Kit v1.10.0
Analyze a Windows .exe/installer/source folder you own, pick a lawful
route for eli's Intel 2013 Mac Pro (native rebuild if source, else Wine;
Boot Camp fallback), and build a double-clickable macOS .app wrapper.
GPTK/D3DMetal is Apple Silicon only — NOT offered, it cannot run here.

No DRM bypass. v1.10.0: Wine + DXVK-macOS + VC++ redists are BUNDLED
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
        with open(p, "rb") as fh: data = fh.read(1024 * 1024)
    else:
        data = b""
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
    for dirpath, dirnames, filenames in os.walk(target):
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
             "count_match": len(files) + len(failed) == total and not failed,
             "folder_count": folder_count,
             "total_bytes": sum(f["size"] for f in files)}
    return files, main, stats


# ---- v1.4.0: boot runtimes, Mac Pro budget, preview, chunk/resume ----
CHUNK_BYTES = 16 * 1024 * 1024  # v1.7.0: 16 MiB chunks, never loads game into RAM
TRANSFER_WORKERS = 8  # parallel files both phases (staging + LAN send)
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
    (r"vc_?redist\.(x64|x86)\.exe$|vcredist_(x64|x86).*\.exe$",
     "Visual C++ redistributable installer (bundled)", "/install /quiet /norestart"),
    (r"dxsetup\.exe$|dxwebsetup\.exe$", "DirectX End-User Runtime installer (bundled)", "/silent"),
    (r"dotnetfx\d*.*\.exe$|ndp\d+.*\.exe$|windowsdesktop-runtime.*\.exe$",
     ".NET installer (bundled)", "/q /norestart"),
    (r"xnafx\d+.*\.msi$", "XNA Framework installer (bundled)", "/quiet"),
    (r"oalinst\.exe$", "OpenAL installer (bundled)", "/silent"),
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
    with open(path, "rb") as fh:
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
STREAM_BLOCK = 4 * 1024 * 1024
OLD_RECEIVER_CHUNK = 64 * 1024 * 1024
SOCK_BUF = 4 * 1024 * 1024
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

# ---- v1.10.0 bundled runtime (Eli: app "cannot be opened", Launch.command
# access-privileges error, Wine not installed, Homebrew installer refused
# his Intel Mac). Root causes: (1) launcher demanded system Wine,
# (2) torrent stripped +x from BOTH the .app executable and Launch.command.
# Fix: Wine/DXVK/redists ride INSIDE the .app; the torrent carries the app
# as a .zip (zip stores Unix modes, torrent does not) so +x survives.
WINE_RUNTIME = {"name": "wine-stable", "version": "11.0_1",
    "filename": "wine-stable-11.0_1-osx64.tar.xz",
    "url": "https://github.com/Gcenx/macOS_Wine_builds/releases/download/11.0_1/wine-stable-11.0_1-osx64.tar.xz",
    "source": "Gcenx/macOS_Wine_builds (official WineHQ macOS packages), x86_64"}
DXVK_API = "https://api.github.com/repos/Gcenx/DXVK-macOS/releases/latest"
VC_REDIST_URLS = {"vc_redist.x64.exe": "https://aka.ms/vs/17/release/vc_redist.x64.exe",
                  "vc_redist.x86.exe": "https://aka.ms/vs/17/release/vc_redist.x86.exe"}

def _runtime_cache_dir():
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
    out = {"wine": _download_cached(WINE_RUNTIME["url"], WINE_RUNTIME["filename"],
                                    50 * 1024**2, progress, "Wine " + WINE_RUNTIME["version"]),
           "dxvk": None, "vc": {}}
    if want_dxvk and not os.environ.get("PORTKIT_SKIP_RUNTIME"):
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
# Forever Repairs wrapper v1.10.0 — game + Wine + DXVK + redists live
# INSIDE this .app. No Homebrew, no Xcode, no system Wine. First launch
# extracts the bundled Wine, creates the prefix, installs redists.
set -u
APP_DIR="$(cd "$(dirname "$0")/../Resources" && pwd)"
source "$APP_DIR/config.sh"
WIN_EXE="$APP_DIR/game/$WIN_EXE_REL"
LOG="$HOME/Library/Logs/${APP_NAME}-portkit.log"
mkdir -p "$(dirname "$LOG")" "$PREFIX"
exec >>"$LOG" 2>&1
echo "=== $(date) $APP_NAME v1.10.0 arch=$(uname -m) exe=$WIN_EXE ==="
fail() {
  echo "PORTKIT ERROR: $1"
  osascript -e "display alert \"$APP_NAME could not start\" message \"$1\n\nLog: $LOG\"" 2>/dev/null || true
  open -a Console "$LOG" 2>/dev/null || true
  exit 1
}
notify() { osascript -e "display notification \"$1\" with title \"$APP_NAME\"" 2>/dev/null || true; echo "$1"; }
[ -f "$WIN_EXE" ] || fail "Game file missing inside the app: $WIN_EXE_REL. Re-download the app zip and unzip it again."
export WINEPREFIX="$PREFIX"
export WINEDEBUG="${WINEDEBUG:--all}"
RUNTIME_HOME="$HOME/Library/Application Support/PortKit/runtime"
WINE_HOME="$RUNTIME_HOME/wine-stable-${WINE_VERSION:-11.0_1}"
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
  for t in "$APP_DIR/runtime/"wine-stable-*.tar.xz; do [ -f "$t" ] && TARBALL="$t"; done
  if [ -z "$TARBALL" ]; then
    TARBALL="$RUNTIME_HOME/${WINE_TARBALL:-wine-stable-11.0_1-osx64.tar.xz}"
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
if [ ! -f "$PREFIX/.portkit-init-v2" ]; then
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
  touch "$PREFIX/.portkit-init-v2"
  notify "Setup done — launching $APP_NAME"
fi
[ -f "$PREFIX/.portkit-dxvk" ] && export WINEDLLOVERRIDES="d3d11,d3d10core=n,b"
[ -n "${MOLTENVK:-}" ] && export VK_ICD_FILENAMES="$MOLTENVK"
echo "Launching: $WINE_BIN $WIN_EXE ${APP_ARGS:-}"
exec "$WINE_BIN" "$WIN_EXE" ${APP_ARGS:-}
"""


def _shq(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")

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
        for dirpath, dirnames, filenames in os.walk(game_root):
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
        with open(fp, "rb", buffering=0) as fin, open(dst, "wb", buffering=0) as fout:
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
        g = {"dxvk": any("DirectX 11" in r for r in rt["directx"])}
    prefix = fs.get("prefix") or f"$HOME/Library/Application Support/PortKit/{app_name}/prefix"
    cfg = [f'APP_NAME="{_shq(app_name)}"', 'ROUTE="wine"',
           f'WIN_EXE_REL="{_shq(exe_rel)}"', f'INSTALLER_REL="{_shq(installer_rel)}"',
           'INSTALLER_ARGS="/S"', f'PREFIX="{prefix}"',
           f'BOTTLE="{_shq(fs.get("bottle", app_name))}"',
           f'DXVK="{1 if g.get("dxvk") else 0}"',
           f'MTL_HUD_ENABLED="{1 if g.get("metal_hud") else 0}"',
           f'APP_ARGS="{_shq(inp.get("args", ""))}"',
           f'VRAM_MB="{hw["vram_mb"]}"', f'RAM_BUDGET_GB="{hw["ram_budget_gb"]}"',
           f'MOUSE_WARP="{acc["mouse_warp"]}"', f'WINDOWED="{1 if acc["windowed"] else 0}"',
           f'WINE_VERSION="{WINE_RUNTIME["version"]}"',
           f'WINE_TARBALL="{WINE_RUNTIME["filename"]}"',
           f'WINE_URL="{WINE_RUNTIME["url"]}"',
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

    # v1.10.0: bundle Wine + DXVK + VC++ redists INSIDE the app so the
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
                "runtime": runtime_info, "files": manifest_files}
    (res / "portkit-manifest.json").write_text(json.dumps(manifest, indent=2))
    # v1.10.0: torrent strips +x, so the app travels as a .zip (modes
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
    (pkg / "READ-ME-FIRST.txt").write_text(
        f"{app_name} — FINISHED Mac app (built on Windows by PortKit v{VERSION}, torrented ready-made).\n"
        "Wine + DXVK + redistributables are BUNDLED inside the app. "
        "No Homebrew, no Xcode, nothing to install on the Mac.\n"
        "1. Wait for uTorrent/qBittorrent to reach 100%.\n"
        f"2. Double-click '{app_name}.app.zip' to unzip it (this keeps the app executable — "
        "torrents strip that permission, zips don't).\n"
        f"3. Double-click {app_name}.app (or drag it to Applications first).\n"
        "4. First launch sets up bundled Wine + prefix + DirectX/redists automatically "
        "(a minute or two; watch for the notification). After that it just opens.\n"
        f"Game files: {len(manifest_files)} files, {total} bytes, inside {app_name}.app/Contents/Resources/game.\n"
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
            "bundled_redists": redist_lines, "verified": True}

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
    sv=sub.add_parser("serve"); sv.add_argument("--port",type=int,default=8791)
    sub.add_parser("update")
    tt=sub.add_parser("torrent",help="BUILD finished Mac .app first, then torrent+seed that package")
    tt.add_argument("--raw-folder",action="store_true",help="old v1.8 way: torrent the raw folder (no Mac app build)")
    tt.add_argument("--app-out",help="where to build the Mac app package")
    tt.add_argument("--profile")
    tt.add_argument("path"); tt.add_argument("--out"); tt.add_argument("--name")
    tt.add_argument("--seed",action="store_true",help="open uTorrent/qBittorrent seeding (default)")
    tt.add_argument("--no-seed",action="store_true")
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
        serve(args.port)
    elif args.cmd == "update":
        print(json.dumps(do_update(), indent=2))
    elif args.cmd == "torrent":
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
            r=create_mac_app_torrent(clean_local_path(args.path),out=args.out,name=args.name,
                                     profile=_prof,app_out_dir=args.app_out,
                                     progress=lambda ev: bprog(ev) if ev.get("stage")=="building-mac-app" else tprog(ev),
                                     seed=False)
            print(file=sys.stderr)
            _b=r["built_app"]
            print(f"🍎 Built finished Mac app FIRST: {_b['app_path']} "
                  f"({_b['file_count']} game files, {_b['size_text']}, exe {_b['exe_rel']}, "
                  f"deps: {', '.join(_b['runtimes']) or 'none detected'})")
        print(file=sys.stderr)
        print(f"✅ Torrent of finished Mac app: {r['torrent_path']}")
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
VERSION = "1.10.0"
UPDATE_MANIFEST = ("https://raw.githubusercontent.com/Elisalways/Eli/main/"
                   "luthier-updates/porting-kit/manifest.json")
KIT_DIR = Path(__file__).resolve().parent

def _fetch(url):
    """Fetch FRESH, never stale. v1.5.1: raw.githubusercontent serves
    Cache-Control max-age=300, so a plain fetch can return the OLD
    manifest/files for 5 minutes (Eli: "update download serves too old").
    Fix: (1) GitHub API contents/raw first — bypasses the raw CDN,
    (2) millisecond+random cache-bust on every URL, (3) no-cache headers,
    (4) raw CDN bust URL as fallback. Manifest file URLs also carry
    ?v=<version> so even pre-1.5.1 clients fetch a distinct URL."""
    import urllib.request, urllib.error, random
    if not url.startswith("http"):
        raise ValueError("bad update url: " + str(url))
    base = url.split("?")[0]
    bust = f"t={int(time.time()*1000)}-{random.randint(0,999999)}"
    candidates = []
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", base)
    if m:
        candidates.append(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}"
                          f"/contents/{m.group(4)}?ref={m.group(3)}&{bust}")
    candidates.append(base + "?" + bust)
    last = None
    for cand in candidates:
        for attempt in range(2):
            try:
                req = urllib.request.Request(cand, headers={
                    "User-Agent": "PortKit/" + VERSION,
                    "Accept": "application/vnd.github.raw+json",
                    "Cache-Control": "no-cache, no-store, max-age=0",
                    "Pragma": "no-cache"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.read()
            except Exception as e:
                last = e; time.sleep(0.5 + attempt)
    raise ValueError(f"could not fetch update ({url}): {last} — check Wi-Fi, then tap Get Updates again")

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

def restart_server(delay=0.8):
    """Re-exec this process so NEW code actually runs. Without this the old
    server stays in memory forever: badge stuck at old version (Eli's Mac
    stuck 1.0.1 darwin, 'updated 1.4 reload' then back), new pairing/send
    endpoints missing, nothing pops up. Works under the OLD launcher too."""
    def _go():
        time.sleep(delay)
        try:
            os.execv(sys.executable,
                     [sys.executable, str(Path(__file__).resolve()),
                      "serve", "--port", str(SERVE_PORT or 8791)])
        except Exception:
            os._exit(42)  # new launchers loop-restart on 42
    threading.Thread(target=_go, daemon=True).start()
    return True

_RESTART_WATCHER = [False]
def restart_when_idle(quiet=20.0):
    """v1.7.0: update files are already replaced on disk; the running
    server keeps serving the live transfer untouched, then restarts
    itself once chunks have been quiet — resume picks up from .part
    offsets, and the new parallel sender takes over the LAN phase.
    Never restart into a live transfer."""
    if not transfer_active(quiet):
        return restart_server()
    if _RESTART_WATCHER[0]: return "deferred"
    _RESTART_WATCHER[0] = True
    def _watch():
        while transfer_active(quiet):
            time.sleep(3)
        restart_server()
    threading.Thread(target=_watch, daemon=True).start()
    return "deferred"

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
        data = _fetch(f["url"])
        digest = hashlib.sha256(data).hexdigest()
        if f.get("sha256") and digest != f["sha256"]:
            raise ValueError(f"sha256 mismatch for {f['path']} — update aborted, NOTHING replaced")
        dest = (KIT_DIR / f["path"]).resolve()
        if KIT_DIR.resolve() not in dest.parents and dest != KIT_DIR.resolve():
            raise ValueError("unsafe path in manifest: " + f["path"])
        if f["path"].endswith(".py"):
            compile(data.decode("utf-8"), f["path"], "exec")  # never install broken code
        staged.append((f, dest, data))
        steps.append(f"verified {f['path']} ({len(data)} B, sha256 ok)")
    if not staged:
        raise ValueError("update manifest has no files — nothing replaced, still v" + VERSION)
    for f, dest, data in staged:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            (dest.with_suffix(dest.suffix + ".bak")).write_bytes(dest.read_bytes())
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(data); tmp.replace(dest)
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
    info["auto_connect"] = True  # v1.6.0: LAN auto-trust, no code ever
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
    if _is_lan_ip(sender_ip) or _trusted(body.get("device_id"), body.get("token")):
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
    if known or _is_lan_ip(sender_ip):  # v1.6.0 LAN auto-trust: instant, no code/popup/manual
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
    for dirpath, dirnames, filenames in os.walk(root):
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
            with open(fp, "rb", buffering=0) as fh:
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
            fh = open(fp, "rb", buffering=0) if fp.is_file() else None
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
        return {"launched": False, "client": None,
                "detail": ("No uTorrent/qBittorrent found on this machine. Install qBittorrent "
                           "(qbittorrent.org) or uTorrent, open the .torrent, set save location to "
                           f"{save_parent} (the folder CONTAINING the game folder), Force Recheck — "
                           "it should show 100% Seeding. Enable DHT, Peer Exchange and Local Peer "
                           "Discovery; listening port 6881; allow it through the firewall.")}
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

def create_mac_app_torrent(target, out=None, name=None, profile=None,
                           app_out_dir=None, progress=None, seed=True):
    """v1.9.1 Eli correction: FIRST build the finished Mac .app on
    Windows, THEN torrent that package and seed it. The Mac downloads
    a ready app — it does not build anything from a raw folder."""
    def build_prog(ev):
        if progress:
            progress({**ev, "phase": "1/2 Building Mac app on Windows"})
    built = build_mac_app_package(target, name=name, profile=profile,
                                  out_dir=app_out_dir, progress=build_prog, archive=True)
    def hash_prog(ev):
        if progress:
            progress({**ev, "phase": "2/2 Hashing finished Mac app torrent",
                      "stage": "hashing-app-torrent"})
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

def _start_torrent_job(root, out=None, name=None, seed=True):
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "state": "building-mac-app", "progress": None, "result": None, "error": None}
    TORRENT_JOBS[job_id] = job
    def run():
        try:
            r = create_mac_app_torrent(
                root, out=out, name=name, seed=seed,
                progress=lambda ev: (job.__setitem__("progress", ev),
                                     job.__setitem__("state", "hashing" if ev.get("stage") == "hashing-app-torrent" else "building-mac-app")))
            job["result"] = r; job["state"] = "done"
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
        with open(disk_path, "rb") as fh:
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
         "device_id": st["device_id"], "token": st["secret"]}, timeout=30)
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


def serve(port=8791):
    global SERVE_PORT; SERVE_PORT = port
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
            self.send_header("Access-Control-Allow-Origin", "*")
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
                elif path == "/api/badge":
                    self._json({"dock": set_dock_badge(body.get("label", ""))})
                elif path == "/api/torrent/create":
                    root = body.get("path")
                    if body.get("queue_id"):
                        d, m = _load_queue(body["queue_id"])
                        if not m: return self._json({"error": "unknown queue item"}, 404)
                        staged = d / "files"
                        tops = {f["path"].split("/")[0] for f in m["files"]}
                        root = str(staged / tops.pop()) if len(tops) == 1 else str(staged)
                    if not root: return self._json({"error": "paste the full game folder path"}, 400)
                    self._json({"job": _start_torrent_job(
                        root, name=body.get("name") or None,
                        seed=body.get("seed", True) is not False)})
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
        httpd = _Srv(("0.0.0.0", port), H)
    except OSError as e:
        # Stale old server holding the port = the stuck-version bug. The
        # launcher kills it first; if we still land here, say so plainly.
        print(f"PortKit port {port} already in use ({e}) — an old PortKit "
              "server is still running. Close it / reopen via the new "
              "PortKit app, which clears stale servers automatically.")
        raise SystemExit(3)
    httpd.serve_forever()

if __name__ == "__main__":
    main()
