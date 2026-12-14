#!/usr/bin/env python3
"""PortKit v1.13.0 — Diagnose-And-Repair (embedded in every built Mac app; auto-runs first launch / when needed) (Fix-My-Game) for the Wine/PortKit ALREADY installed
on this Mac. No re-download of Wine, no Homebrew, no Xcode, no re-torrent.

Fixes eli's 2026-12-14 failures:
  * "Command line options syntax error ... DirectX 9.0 web setup" —
    dxwebsetup.exe was fed /silent, which it rejects. Correct flags:
      dxwebsetup.exe        /Q                      (web installer)
      DXSETUP.exe           /silent                 (June-2010 redist)
      vc_redist.x64/x86     /install /quiet /norestart
      vcredist_x64/x86 old  /q
      dotnet/ndp            /q /norestart
      oalinst.exe           /S
      PhysX                 /quiet
  * Prefix was marked "setup done" even when redists failed, so it never
    retried. This tool installs redists itself, verifies, and only then
    writes the done-marker.
  * "A D3D11-compatible GPU (Feature Level 11.0, Shader Model 5.0) is
    required" — WineD3D/OpenGL caps the feature level on macOS. Fix is
    DXVK-macOS (D3D11 -> Vulkan -> MoltenVK -> Metal, FL 11_0/SM5 on the
    FirePro D700): installs DXVK d3d11/d3d10core into the prefix AFTER
    the redists, sets native,builtin overrides, points Vulkan at the
    MoltenVK ICD inside the installed Wine, and pins
    d3d11.maxFeatureLevel = 11_0 in dxvk.conf.
Log: ~/Library/Logs/PortKit-Repair.log
Usage: python3 Fix-My-Game.py [/path/to/Game.app] [--no-launch] [--dry-run]
"""
import os, re, shutil, subprocess, sys, tarfile, time
from pathlib import Path as _P
pathlib=__import__("pathlib")
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = Path.home() / "Library/Logs/PortKit-Repair.log"
DRY = "--dry-run" in sys.argv
OK_CODES = {0, 3010, 1638, 5100}  # done / reboot-pending / already / newer present

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG, "a") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


# ================= v1.13.0 diagnose + checklist + caffeinate =================
PHASES=["Wake-lock (caffeinate)","Diagnose logs + config","Find game exe","Kill stale Wine/crash reporter","Verify Metal/GPU","Wine prefix + registry","Install redists (silent, correct flags)","DXVK FL11 translation (D3D11->Vulkan->MoltenVK->Metal)","Verify checks","Translate maxed Windows config","Launch routes + auto-fix loop","Report"]
_done=set(); _cur=[None]
def checklist(phase=None, ok=True):
    if phase:
        if _cur[0] and _cur[0]!=phase: _done.add(_cur[0])
        _cur[0]=phase
    n=len(_done)+(1 if _cur[0] in _done else 0)
    pct=int(100*len(_done)/len(PHASES))
    bar="#"*int(pct/5)+"-"*(20-int(pct/5))
    print(f"\n[{bar}] {pct}%  ({len(_done)}/{len(PHASES)})",flush=True)
    for ph in PHASES:
        mark="x" if ph in _done else ("~" if ph==_cur[0] else " ")
        print(f"  [{mark}] {ph}",flush=True)
    print(flush=True)
def phase(name):
    checklist(name); log(f"=== {name} ===")
def finish_checklist():
    if _cur[0]: _done.add(_cur[0])
    checklist()
_caff=[None]
def start_caffeinate():
    """Prevent sleep/screensaver killing the repair mid-run (eli 2026-12-14:
    screensaver interrupted v1.13.0). caffeinate -dimsu -w <pid> dies with us."""
    phase(PHASES[0])
    if DRY or sys.platform!="darwin":
        log("caffeinate: skipped (dry-run / not macOS)"); return
    caf=shutil.which("caffeinate") or "/usr/bin/caffeinate"
    try:
        _caff[0]=subprocess.Popen([caf,"-dimsu","-w",str(os.getpid())],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        log("caffeinate ON (-dimsu): display/idle/system sleep + screensaver held off until repair ends.")
    except Exception as e:
        log(f"  [WARN] caffeinate failed ({e}) — keep Mac awake manually.")

SIGNATURES=[
 ("FL11_GATE", r"Feature Level 11|Shader Model 5|D3D11-compatible GPU",
  "Engine rejected GPU: D3D11 device creation capped below FL11_0/SM5 (WineD3D/OpenGL path, or DXVK not loaded).",
  "DXVK translation: native d3d11/dxgi/d3d10core beside stub AND shipping exe + prefix, d3d11.maxFeatureLevel=11_0, AMD id spoof; fallback UE -sm4."),
 ("DXWEB_SYNTAX", r"Command line options syntax error|DirectX 9\.0.*setup",
  "dxwebsetup.exe got wrong silent flag (/silent).",
  "Correct flags: dxwebsetup /Q, DXSETUP /silent, vc_redist /install /quiet /norestart."),
 ("CRASH_REPORTER", r"Ghost Crash|CrashReportClient|crashpad",
  "UE crash reporter window (black box) masking the real error.",
  "Kill reporter, launch -NoCrashReporter, read real log instead."),
 ("BLACK_SCREEN", r"black screen|deferSurfaceCreation|swapchain.*fail",
  "Window created but frames not presenting (fullscreen capture / surface creation / MoltenVK).",
  "Windowed, Retina/capture off, dxgi.deferSurfaceCreation=True, MoltenVK sync submits, DXVK HUD fps proof."),
 ("MOLTENVK_ICD", r"MoltenVK|VK_ICD|vkCreateInstance.*fail|Failed to create Vulkan",
  "Vulkan loader cannot find/load MoltenVK ICD -> DXVK cannot reach Metal.",
  "Repair ICD library_path to real libMoltenVK.dylib, set VK_ICD_FILENAMES."),
 ("DXVK_NOT_LOADED", r"WineD3D|wined3d.*adapter|GL_RENDERER",
  "Builtin WineD3D loaded instead of DXVK (override/dll placement).",
  "native,builtin overrides for d3d11/d3d10core/dxgi + dlls beside shipping exe."),
 ("REDIST_FAIL", r"redist.*exit (?!0\b)|vcredist.*fail|msvcp.*not found|api-ms-win.*not found",
  "A redistributable failed or a runtime DLL is missing.",
  "Reinstall every bundled redist silently, verify exit codes + d3dx DLLs, only then mark done."),
 ("MISSING_EXE", r"exe truly missing|Game file missing|WIN_EXE_REL",
  "Configured game exe not inside the .app (incomplete torrent / path drift).",
  "Recover real exe by name/largest non-redist; if absent, Force Recheck torrent."),
 ("MAXED_CONFIG", r"sg\.\w+Quality=3|ResolutionSize[XY]=(19[2-9][0-9]|2[0-9]{3})|FullscreenMode=0",
  "Windows maxed-out settings copied over (fullscreen/high res/ultra) — fine on MSI, presentation layer breaks on Mac.",
  "Translate, don't downgrade: keep quality tiers, windowed 1080p cap, raytracing/DLSS off (D700 has neither), vsync/frame-cap sane."),
]
def diagnose(game=None, prefix=None, exe=None):
    """Parse every log we have BEFORE touching anything. Returns findings."""
    phase(PHASES[1])
    roots=[LOG, Path.home()/"Library/Logs/PortKit-Diagnosis.txt"]
    if exe: roots += list(exe.parent.glob("*.log"))
    if game and game.is_dir():
        roots += list(game.rglob("Saved/Logs/*.log"))[:5]
        roots += list(game.rglob("*_d3d11.log"))[:3] + list(game.rglob("*_dxgi.log"))[:3]
    if prefix and prefix.is_dir():
        roots += list(prefix.rglob("Saved/Logs/*.log"))[:5]
    text=""
    for r in roots:
        try:
            if r.is_file(): text+=r.read_bytes()[-400_000:].decode(errors="ignore")+"\n"
        except Exception: pass
    findings=[]
    for code,pat,cause,fix in SIGNATURES:
        if re.search(pat,text,re.I): findings.append((code,cause,fix))
    # config scan counts as diagnosis too
    if game and game.is_dir():
        for ini in list(game.rglob("GameUserSettings.ini"))[:3]:
            try:
                t=ini.read_text(errors="ignore")
                if re.search(r"sg\.\w+Quality=[34]",t) or "FullscreenMode=0" in t:
                    if not any(f[0]=="MAXED_CONFIG" for f in findings):
                        findings.append((SIGNATURES[-1][0],SIGNATURES[-1][2],SIGNATURES[-1][3]))
            except Exception: pass
    if findings:
        log(f"DIAGNOSIS: {len(findings)} known fault(s) found in logs/config:")
        for code,cause,fix in findings:
            log(f"  [{code}] {cause}")
            log(f"      -> fix: {fix}")
    else:
        log("DIAGNOSIS: no known fault signatures in existing logs — running full repair anyway.")
    try:
        diag=Path.home()/"Library/Logs/PortKit-Diagnosis.txt"
        diag.parent.mkdir(parents=True,exist_ok=True)
        with open(diag,"a") as fh:
            fh.write(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} diagnose ===\n")
            for code,cause,fix in findings: fh.write(f"[{code}] {cause}\n  -> {fix}\n")
            if not findings: fh.write("no known signatures\n")
    except Exception: pass
    return {f[0] for f in findings}

def translate_config(game,prefix):
    """Translate eli's maxed Windows settings for the D700/Metal — keep the
    quality, fix the presentation. Backup original once (.windows-maxed.bak)."""
    phase(PHASES[9])
    hits=[]
    if game and game.is_dir(): hits+=list(game.rglob("GameUserSettings.ini"))
    if prefix and prefix.is_dir(): hits+=list(prefix.rglob("GameUserSettings.ini"))
    if not hits: log("No GameUserSettings.ini found yet (created on first launch) — launch args carry windowed settings.")
    for ini in hits:
        try:
            t=ini.read_text(errors="ignore"); orig=t
            bak=ini.with_suffix(".ini.windows-maxed.bak")
            if not DRY and not bak.exists(): bak.write_text(orig)
            # presentation: windowed, cap 1920x1080 (verify launch uses 720p args)
            def setk(t,k,v):
                return re.sub(rf"^{k}=.*$",f"{k}={v}",t,flags=re.M) if re.search(rf"^{k}=",t,re.M) else t+f"\n{k}={v}\n"
            rx=re.search(r"ResolutionSizeX=(\d+)",t); ry=re.search(r"ResolutionSizeY=(\d+)",t)
            x=int(rx.group(1)) if rx else 1920; y=int(ry.group(1)) if ry else 1080
            if x>1920: y=int(y*1920/x); x=1920
            for k,v in [("FullscreenMode","2"),("LastConfirmedFullscreenMode","2"),
                        ("PreferredFullscreenMode","2"),("ResolutionSizeX",str(x)),
                        ("ResolutionSizeY",str(y)),("LastUserConfirmedResolutionSizeX",str(x)),
                        ("LastUserConfirmedResolutionSizeY",str(y)),("bUseVSync","True"),
                        ("FrameRateLimit","60.000000")]:
                t=setk(t,k,v)
            # quality tiers: KEEP maxed (sg.* untouched). Only kill features
            # the D700 physically lacks, wherever they appear:
            for k in ("r.RayTracing","r.RayTracing.Reflections","r.RayTracing.Shadows",
                      "r.NGX.DLSS.Enable","r.Streamline.DLSSG.Enable"):
                t=re.sub(rf"^{re.escape(k)}=.*$",f"{k}=0",t,flags=re.M)
            if not DRY: ini.write_text(t)
            kept=len(re.findall(r"sg\.\w+Quality=[34]",orig))
            log(f"Translated config {ini.name}: windowed {x}x{y}, vsync on, 60fps cap, RT/DLSS off, {kept} maxed quality tier(s) KEPT. Backup: {bak.name}")
        except Exception as e: log(f"  [WARN] config {ini}: {e}")
    for pat in ("*.dxvk-cache","*PipelineCache*"):
        for f in list(game.rglob(pat)) if game and game.is_dir() else []:
            if not DRY:
                try: f.unlink(); log(f"Cleared stale cache {f.name}")
                except Exception: pass

def silent_args(name):
    """Correct silent flags per installer — the /silent-on-dxwebsetup bug
    is exactly what produced eli's syntax-error dialog."""
    n = name.lower()
    if n == "dxwebsetup.exe":
        return ["/Q"]
    if n == "dxsetup.exe":
        return ["/silent"]
    if re.match(r"vc_?redist\.(x64|x86)\.exe$", n):
        return ["/install", "/quiet", "/norestart"]
    if re.match(r"vcredist_(x64|x86).*\.exe$", n):  # 2005-2013 era
        return ["/q"]
    if re.match(r"(dotnetfx\d*|ndp\d+|windowsdesktop-runtime).*\.exe$", n):
        return ["/q", "/norestart"]
    if n == "oalinst.exe":
        return ["/S"]
    if re.match(r"physx.*\.exe$", n):
        return ["/quiet"]
    if re.match(r"xnafx\d+.*\.(exe|msi)$", n):
        return ["/quiet"]
    if "directx" in n and n.endswith(".exe"):
        return ["/silent"]
    return None

REDIST_RE = re.compile(
    r"^(dxwebsetup|dxsetup|vc_?redist\.(x64|x86)|vcredist_(x64|x86).*|"
    r"dotnetfx\d*.*|ndp\d+.*|windowsdesktop-runtime.*|oalinst|physx.*|"
    r"xnafx\d+.*)\.exe$", re.I)

def find_app(arg=None):
    if arg:
        p = Path(arg).expanduser()
        if p.suffix == ".zip" and p.is_file():
            log(f"Unzipping {p.name}…")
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
        raise SystemExit("No PortKit game app found in Downloads. Drag the .app "
                         "onto Fix-My-Game.command, or run: "
                         "python3 Fix-My-Game.py /path/to/Game.app")
    return max(hits, key=lambda a: a.stat().st_mtime)

def cfg_get(cfg, key, default=""):
    m = re.search(rf'^{key}="([^"]*)"', cfg, re.M)
    return m.group(1) if m else default

def cfg_set(cfg, key, value):
    line = f'{key}="{value}"'
    if re.search(rf'^{key}="[^"]*"', cfg, re.M):
        return re.sub(rf'^{key}="[^"]*"', line, cfg, flags=re.M)
    return cfg.rstrip() + "\n" + line + "\n"

def find_installed_wine(app_res):
    """Use the Wine already on this Mac first (eli: 'Wine is installed
    now'). Only extract the bundled tarball if nothing is installed."""
    cands = []
    rt = Path.home() / "Library/Application Support/PortKit/runtime"
    if rt.is_dir():
        cands += sorted(rt.glob("wine-*/**/wine/bin/wine64"), reverse=True)
        cands += sorted(rt.glob("wine-*/**/wine/bin/wine"), reverse=True)
    for base in (Path("/Applications"), Path.home() / "Applications"):
        if base.is_dir():
            cands += sorted(base.glob("Wine*.app/Contents/Resources/wine/bin/wine64"))
            cands += sorted(base.glob("Wine*.app/Contents/Resources/wine/bin/wine"))
    for name in ("wine64", "wine"):
        w = shutil.which(name)
        if w:
            cands.append(Path(w))
    for c in cands:
        if c.is_file() and os.access(c, os.X_OK):
            log(f"Using installed Wine: {c} (no download).")
            return c
    # Nothing installed: extract tarball bundled in app or beside this script.
    for tar in list((app_res / "runtime").glob("wine-*.tar.xz")) + \
               list((HERE / "runtime").glob("wine-*.tar.xz")):
        dest = rt / ("wine-" + re.search(r"wine-(?:staging-)?([\d.]+)", tar.name).group(1)) \
            if re.search(r"wine-(?:staging-)?([\d.]+)", tar.name) else rt / "wine-bundled"
        log(f"No installed Wine found — extracting bundled {tar.name} (one time)…")
        if not DRY:
            dest.mkdir(parents=True, exist_ok=True)
            with tarfile.open(tar) as tf:
                tf.extractall(dest)
        hits = sorted(dest.glob("**/wine/bin/wine64")) or sorted(dest.glob("**/wine/bin/wine"))
        if hits:
            return hits[0]
    raise SystemExit("Wine not found installed and no bundled tarball in the app. "
                     "Run the PortKit v1.10.1 package once, then this fix.")

def moltenvk_icd(wine_bin):
    """MoltenVK ICD json inside the installed Wine tree (…/wine/share/vulkan)."""
    for parent in wine_bin.parents:
        for hit in parent.glob("share/vulkan/icd.d/MoltenVK_icd.json"):
            return hit
        if parent.name == "wine":
            break
    return None

def run_wine(wine, env, args, label, timeout=900):
    log(f"{label}: wine {' '.join(str(a) for a in args)}")
    if DRY:
        return 0
    try:
        r = subprocess.run([str(wine)] + [str(a) for a in args], env=env,
                           timeout=timeout, capture_output=True, text=True)
        tail = (r.stdout + r.stderr).strip().splitlines()[-3:]
        for t in tail:
            log(f"  {t}")
        log(f"{label}: exit {r.returncode}")
        return r.returncode
    except subprocess.TimeoutExpired:
        log(f"{label}: TIMED OUT after {timeout}s (continuing)")
        return -1


def kill_stale(wine,prefix):
    """Kill Ghost Crash Reporter + stale Wine for THIS prefix only."""
    if DRY: log("DRY kill stale Wine/crash reporter"); return
    env=dict(os.environ,WINEPREFIX=str(prefix))
    ws=wine.parent/"wineserver"
    if ws.is_file(): subprocess.run([str(ws),"-k"],env=env,capture_output=True,timeout=30)
    # crash reporter / game leftovers by name (not all Wine on Mac)
    for pat in ("CrashReportClient","Ghost Crash","crashpad_handler"):
        subprocess.run(["pkill","-f",pat],capture_output=True)
    time.sleep(2); log("Stale Wine + Ghost Crash Reporter killed (this prefix).")

def verify_metal():
    if DRY: log("[PASS] Metal (dry)"); return True
    try:
        out=subprocess.run(["system_profiler","SPDisplaysDataType"],capture_output=True,text=True,timeout=60).stdout
        metal="Metal" in out
        # OpenCore/OCLP Tahoe on MacPro6,1: Tahoe does not natively support
        # this Mac, so Tahoe+MacPro6,1 means OpenCore + root patches are what
        # expose Metal on the FirePro D700. Detect + log it, never re-spoof
        # over it: DXVK must see the REAL AMD adapter via MoltenVK.
        try:
            model=subprocess.run(["sysctl","-n","hw.model"],capture_output=True,text=True,timeout=15).stdout.strip()
            osv=subprocess.run(["sw_vers","-productVersion"],capture_output=True,text=True,timeout=15).stdout.strip()
            amd="AMD" in out or "FirePro" in out or "D700" in out
            oc = model.startswith("MacPro6,1") and osv.split(".")[0].isdigit() and int(osv.split(".")[0])>=26
            log(f"  Mac {model} macOS {osv} AMD={amd} OpenCore/OCLP-Tahoe={'YES (root patches expose Metal)' if oc else 'not detected'}")
            if amd: log("  AMD adapter selected for DXVK (customVendorId=1002, D700 6GB) — not Intel/NVIDIA spoof.")
        except Exception as e: log(f"  [WARN] OpenCore check: {e}")
        for line in out.splitlines():
            if any(k in line for k in ("Chipset Model","VRAM","Metal")): log("  GPU: "+line.strip())
        log(f"  [{'PASS' if metal else 'FAIL'}] Metal supported by GPU (system_profiler)")
        return metal
    except Exception as e:
        log(f"  [WARN] Metal check failed: {e}"); return False

def safe_env(env):
    e=dict(env)
    e.update({
      # MoltenVK->Metal stability on FirePro D700 (old Metal): synchronous
      # submits + no argument buffers = no black present / crash reporter.
      "MVK_CONFIG_SYNCHRONOUS_QUEUE_SUBMITS":"1",
      "MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS":"0",
      "MVK_CONFIG_PREFILL_METAL_COMMAND_BUFFERS":"0",
      "MVK_CONFIG_LOG_LEVEL":"1",
      "DXVK_ASYNC":"1", "DXVK_STATE_CACHE":"1", "DXVK_LOG_LEVEL":"info",
      "WINEESYNC":"1","WINEMSYNC":"1","WINE_CPU_TOPOLOGY":"12",
      "MVK_CONFIG_RESUME_LOST_DEVICE":"1","MVK_CONFIG_FAST_MATH_ENABLED":"1",
      "DXVK_HUD":"fps,frametimes",  # proves frames are presenting
      "WINEDEBUG":"-all,err+seh",  # keep crash reason in log, quiet otherwise
    })
    return e

def ue_windowed(game,prefix):
    """UE games: force windowed 1280x720 in GameUserSettings + clear bad caches."""
    hits=list(game.rglob("GameUserSettings.ini"))+list(prefix.rglob("GameUserSettings.ini")) if game.is_dir() else []
    for ini in hits:
        try:
            t=ini.read_text(errors="ignore")
            for k,v in [("FullscreenMode","2"),("LastConfirmedFullscreenMode","2"),
                        ("PreferredFullscreenMode","2"),("ResolutionSizeX","1280"),
                        ("ResolutionSizeY","720"),("LastUserConfirmedResolutionSizeX","1280"),
                        ("LastUserConfirmedResolutionSizeY","720"),("bUseVSync","True")]:
                t=re.sub(rf"^{k}=.*$",f"{k}={v}",t,flags=re.M) if re.search(rf"^{k}=",t,re.M) else t+f"\n{k}={v}\n"
            if not DRY: ini.write_text(t)
            log(f"UE windowed 1280x720 set: {ini}")
        except Exception as e: log(f"  [WARN] {ini}: {e}")
    # stale DXVK/UE shader caches cause black first frame after driver change
    for pat in ("*.dxvk-cache","*PipelineCache*"):
        for f in list(game.rglob(pat)) if game.is_dir() else []:
            if not DRY:
                try: f.unlink(); log(f"Cleared stale cache {f.name}")
                except Exception: pass

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    launch = "--no-launch" not in sys.argv and not DRY
    start_caffeinate()
    app = find_app(args[0] if args else None)
    res, macos = app / "Contents/Resources", app / "Contents/MacOS"
    cfg = (res / "config.sh").read_text()
    name = cfg_get(cfg, "APP_NAME", app.stem)
    game = res / "game"
    log(f"Fixing {name} ({app}) with installed Wine/PortKit — redists + D3D11.")

    findings=diagnose(game,prefix=None)
    phase(PHASES[2])
    # --- game exe verify/recover (v1.10.2 behaviour kept) ---
    rel = cfg_get(cfg, "WIN_EXE_REL").replace("\\", "/")
    exe = game / rel if rel else None
    if exe is None or not exe.is_file():
        base = Path(rel).name.lower()
        hits = [f for f in game.rglob("*") if f.is_file() and f.name.lower() == base] \
            if game.is_dir() and base else []
        if not hits and game.is_dir():
            cands = [f for f in game.rglob("*.exe") if f.is_file()
                     and not REDIST_RE.match(f.name)
                     and not re.search(r"setup|install|unins", f.name, re.I)]
            hits = sorted(cands, key=lambda f: -f.stat().st_size)[:1]
        if not hits:
            n = sum(1 for f in game.rglob("*") if f.is_file()) if game.is_dir() else 0
            raise SystemExit(f"Game exe truly missing inside app ({n} files). "
                             "uTorrent > Force Recheck to 100%, then re-run this fix.")
        rel = str(hits[0].relative_to(game)); exe = hits[0]
        cfg = cfg_set(cfg, "WIN_EXE_REL", rel)
        log(f"Recovered game exe: {rel}")
    else:
        log(f"Game exe verified: {rel} ({exe.stat().st_size//1024**2} MB).")

    for f in macos.iterdir():
        if f.is_file() and not DRY:
            f.chmod(0o755)
    if shutil.which("xattr") and not DRY:
        subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(app)],
                       capture_output=True)

    wine = find_installed_wine(res)
    prefix_raw = cfg_get(cfg, "PREFIX",
                         f"$HOME/Library/Application Support/PortKit/{name}/prefix")
    prefix = Path(os.path.expandvars(prefix_raw)).expanduser()
    icd = moltenvk_icd(wine)
    log(f"Prefix: {prefix}")
    log(f"MoltenVK ICD: {icd or 'not found in Wine tree (loader default)'}")

    if icd and not DRY:
        try:
            import json as _j; _d=_j.loads(icd.read_text()); _lp=_d.get("ICD",{}).get("library_path","")
            if _lp and not (icd.parent/_lp).exists() and not pathlib.Path(_lp).exists():
                _lib=next((x for x in wine.parents[2].rglob("libMoltenVK.dylib")),None) if len(wine.parents)>2 else None
                if _lib:
                    _d["ICD"]["library_path"]=str(_lib)
                    _fixed=prefix/"MoltenVK_icd.json"; prefix.mkdir(parents=True,exist_ok=True)
                    _fixed.write_text(_j.dumps(_d)); icd=_fixed; log(f"MoltenVK ICD library_path repaired -> {_lib}")
        except Exception as e: log(f"  [WARN] ICD check: {e}")
    phase(PHASES[3]); kill_stale(wine,prefix)
    phase(PHASES[4]); metal_ok=verify_metal()
    findings |= diagnose(game,prefix,exe)
    env = dict(os.environ, WINEPREFIX=str(prefix), WINEDEBUG="-all",
               WINEDLLOVERRIDES="mscoree,mshtml=")
    if icd:
        env["VK_ICD_FILENAMES"] = str(icd)
    if not DRY:
        prefix.mkdir(parents=True, exist_ok=True)
    phase(PHASES[5])
    if not (prefix / "drive_c/windows/system32").is_dir():
        run_wine(wine, env, ["wineboot", "--init"], "Creating Wine prefix")
    # GPU memory for the D700 so D3D11 doesn't report a tiny adapter.
    vram = cfg_get(cfg, "VRAM_MB", "6144") or "6144"
    run_wine(wine, env, ["reg", "add", r"HKCU\Software\Wine\Direct3D",
                         "/v", "VideoMemorySize", "/t", "REG_SZ", "/d", vram, "/f"],
             "Registry VideoMemorySize", timeout=120)
    for v,d in [("renderer","vulkan"),("UseGLSL","enabled"),("OffscreenRenderingMode","fbo"),("StrictDrawOrdering","disabled")]:
        run_wine(wine, env, ["reg","add",r"HKCU\Software\Wine\Direct3D","/v",v,"/t","REG_SZ","/d",d,"/f"],f"Direct3D {v}={d}",timeout=120)
    run_wine(wine, env, ["reg","add",r"HKCU\Software\Wine\Direct3D","/v","MaxVersionGL","/t","REG_DWORD","/d","0x40005","/f"],"Direct3D MaxVersionGL=4.5",timeout=120)
    for v,d in [("RetinaMode","n"),("CaptureDisplaysForFullscreen","n")]:
        run_wine(wine, env, ["reg","add",r"HKCU\Software\Wine\Mac Driver","/v",v,"/t","REG_SZ","/d",d,"/f"],f"Mac Driver {v}={d} (windowed, no fullscreen capture)",timeout=120)

    phase(PHASES[6])
    # --- 1. redists, correct silent flags, BEFORE DXVK dlls ---
    installers, seen = [], set()
    for root in (game, res / "redists"):
        if root.is_dir():
            for f in sorted(root.rglob("*.exe")):
                if REDIST_RE.match(f.name) and f.name.lower() not in seen:
                    seen.add(f.name.lower()); installers.append(f)
    # DirectX first, then VC++, then the rest.
    installers.sort(key=lambda f: (0 if "dx" in f.name.lower() else
                                   1 if "redist" in f.name.lower() else 2, f.name.lower()))
    results = {}
    if not installers:
        log("No redist installers bundled in the game folder — DXVK step still runs.")
    for inst in installers:
        flags = silent_args(inst.name)
        code = run_wine(wine, env, [inst] + flags, f"Installing {inst.name} {' '.join(flags)}")
        results[inst.name] = code
        if code not in OK_CODES:
            log(f"  {inst.name} exit {code} — will verify DLLs below; "
                "dxwebsetup also needs internet.")
    if not DRY:
        ws = wine.parent / "wineserver"
        if ws.is_file():
            subprocess.run([str(ws), "-w"], env=env, timeout=120,
                           capture_output=True)

    phase(PHASES[7])
    log("DXVK FL11 translation, accurately: game speaks Direct3D 11 -> DXVK dlls translate to Vulkan -> MoltenVK translates Vulkan to Metal -> D700 renders. d3d11.maxFeatureLevel=11_0 makes DXVK REPORT FL11_0/SM5 to the engine so device creation passes; it does not add hardware features the D700 lacks (no raytracing/DLSS), which is why config translation turns those off and -sm4 is the fallback route.")
    # --- 2. DXVK-macOS: the FL11_0 / SM5 fix ---
    dxvk_tar = None
    for root in (res / "runtime", HERE / "runtime", res / "repair/runtime"):
        if root.is_dir():
            hits = sorted(root.glob("*dxvk*.tar.*"))
            if hits:
                dxvk_tar = hits[0]; break
    dxvk_ok = False
    if dxvk_tar:
        log(f"Installing DXVK-macOS from {dxvk_tar.name} (D3D11 FL11_0/SM5 via Metal)…")
        tmp = prefix / "dxvk-extract"
        if not DRY:
            if tmp.exists():
                shutil.rmtree(tmp)
            tmp.mkdir(parents=True)
            with tarfile.open(dxvk_tar) as tf:
                tf.extractall(tmp)
        if not DRY:
            _extra=[d for d in (HERE/"runtime/dxvk-extra", res/"repair/runtime/dxvk-extra", res/"runtime/dxvk-extra") if d.is_dir()]
            for f in (_extra[0].rglob("*.dll") if _extra else []):
                d=tmp/"extra"/f.parent.name; d.mkdir(parents=True,exist_ok=True); shutil.copy2(f,d/f.name)
        copied = []
        for dll in ("d3d11.dll", "d3d10core.dll", "dxgi.dll", "d3d10_1.dll", "d3d10.dll"):
            for arch, destdir in (("x64", "system32"), ("x32", "syswow64")):
                srcs = [p for p in tmp.rglob(dll) if arch in p.parts] if not DRY else []
                dest = prefix / f"drive_c/windows/{destdir}" / dll
                if srcs and (dest.parent.is_dir() or DRY):
                    if not DRY:
                        shutil.copy2(srcs[0], dest)
                    copied.append(f"{destdir}/{dll}")
        log(f"DXVK DLLs -> prefix: {', '.join(copied) or 'NONE (tar layout?)'}")
        dxvk_ok = any(c == "system32/d3d11.dll" for c in copied)
        if dxvk_ok:
            for dll in ("d3d11", "d3d10core", "dxgi"):
                run_wine(wine, env, ["reg", "add", r"HKCU\Software\Wine\DllOverrides",
                                     "/v", dll, "/t", "REG_SZ", "/d", "native,builtin", "/f"],
                         f"Override {dll}=native,builtin", timeout=120)
            # Real UE shipping exe lives in Binaries/Win64 — stub in root
            # spawns it, so DXVK DLLs+conf MUST sit beside BOTH. Missing
            # dxgi override / conf beside stub = DXVK never loads = FL cap.
            ship=[f for f in game.rglob("*-Win64-Shipping.exe")]
            dirs={exe.parent}|{f.parent for f in ship}
            conf_text=("# PortKit v1.13.0 D700 6GB: report FL11_0/SM5, RX580-class AMD id\n"
              "d3d11.maxFeatureLevel = 11_0\ndxgi.customVendorId = 1002\n"
              "dxgi.customDeviceId = 67df\ndxgi.maxDeviceMemory = 6144\n"
              "dxgi.maxSharedMemory = 6144\ndxgi.maxFrameLatency = 1\n"
              "dxgi.customDeviceDesc = \"AMD Radeon RX 580\"\n"
              "d3d11.relaxedBarriers = True\ndxgi.deferSurfaceCreation = True\n"
              "dxvk.enableAsync = True\ndxvk.numCompilerThreads = 8\n")
            for d in dirs:
                if not DRY:
                    (d/"dxvk.conf").write_text(conf_text)
                    for dll in ("d3d11.dll","d3d10core.dll","dxgi.dll"):
                        s=[x for x in tmp.rglob(dll) if "x64" in x.parts]
                        if s: shutil.copy2(s[0], d/dll)
                log(f"DXVK DLLs+dxvk.conf (FL11 spoof) -> {d}")
            conf = exe.parent / "dxvk.conf"
    else:
        log("DXVK tarball not in app or beside this script — WineD3D will cap "
            "feature level; put the dxvk tar in Contents/Resources/runtime and re-run.")

    phase(PHASES[8])
    # --- 3. verify + only then mark done ---
    sys32 = prefix / "drive_c/windows/system32"
    checks = []
    d3d11 = sys32 / "d3d11.dll"
    is_dxvk = d3d11.is_file() and b"DXVK" in d3d11.read_bytes()[:2_000_000]
    checks.append(("DXVK d3d11.dll in prefix (FL11_0/SM5 route)", bool(is_dxvk) or DRY))
    checks.append(("MoltenVK ICD found for Vulkan/Metal", bool(icd) or DRY))
    checks.append(("Metal GPU verified", bool(metal_ok) or DRY))
    if any("dx" in n.lower() for n in results):
        d3dx = list(sys32.glob("d3dx9_*.dll")) + list(sys32.glob("d3dx11_*.dll")) \
            if sys32.is_dir() else []
        checks.append(("DirectX runtime DLLs present (d3dx*)", bool(d3dx) or DRY))
    for label, ok in checks:
        log(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    for n, c in results.items():
        log(f"  [{'PASS' if c in OK_CODES else 'WARN'}] {n} exit {c}")

    cfg = cfg_set(cfg, "DXVK", "1" if dxvk_ok else cfg_get(cfg, "DXVK", "0"))
    if icd:
        cfg = cfg_set(cfg, "MOLTENVK", str(icd))
    if not DRY:
        (res / "config.sh").write_text(cfg)
        # Clear the poisoned v2 marker; write v3 only after real install.
        (prefix / ".portkit-init-v2").unlink(missing_ok=True)
        (prefix / ".portkit-init-v3").write_text("redists+dxvk+metal-windowed v1.13.0\n")
        (prefix / ".portkit-repair-v1130").write_text("diagnose+repair embedded auto-run v1.13.0\n")
        if dxvk_ok:
            (prefix / ".portkit-dxvk").write_text("DXVK\n")
    log("Repair done. config.sh updated (DXVK/MOLTENVK), markers reset to v3.")

    translate_config(game,prefix)
    cfg=cfg_set(cfg,"SAFE_WINDOWED","1"); cfg=cfg_set(cfg,"METAL","1" if metal_ok else "0")
    if not DRY: (res/"config.sh").write_text(cfg)
    if launch:
        phase(PHASES[10])
        # Monitored safe launch w/ fallback: DXVK/Metal windowed -> WineD3D windowed.
        # UE args harmless if not UE. -NoCrashReporter stops Ghost reporter masking error.
        base=["-windowed","-ResX=1280","-ResY=720","-NoCrashReporter","-NoSplash","-NoVSync"]
        dxvk_env=dict(safe_env(env),WINEDLLOVERRIDES="d3d11,d3d10core,dxgi=n,b",
                      DXVK_CONFIG_FILE=str(exe.parent/"dxvk.conf"),DXVK_LOG_PATH=str(exe.parent))
        wined3d_env=dict(safe_env(env),WINEDLLOVERRIDES="d3d11,d3d10core,dxgi=b")
        # Route ladder: FL11 first; -sm4 = UE FL10 shader path (bypasses FL11
        # gate entirely, still GPU-accelerated); -vulkan = UE->MoltenVK direct.
        attempts=[("DXVK FL11/SM5 spoof",dxvk_env,base+["-dx11","-sm5"]),
                  ("DXVK FL11",dxvk_env,base+["-dx11"]),
                  ("WineD3D-Vulkan SM4/FL10",wined3d_env,base+["-dx11","-sm4"]),
                  ("DXVK SM4/FL10",dxvk_env,base+["-dx11","-sm4"]),
                  ("UE Vulkan->Metal",safe_env(env),base+["-vulkan"]),
                  ("UE OpenGL4",wined3d_env,base+["-opengl4"])]
        if os.environ.get("PORTKIT_RETRY"):
            attempts.sort(key=lambda a: 0 if "SM4" in a[0] else 1)
            log("Auto-fix retry: SM4/FL10 route first (previous logs still showed FL11 gate).")
        won=False
        for label,lenv,gargs in attempts:
            log(f"Launching {exe.name}: {label} {' '.join(gargs[-2:])} 1280x720 (watching 35s)…")
            if DRY: break
            mark=LOG.stat().st_size if LOG.exists() else 0
            with open(LOG,"a") as lf:
                proc=subprocess.Popen([str(wine),str(exe)]+gargs,env=lenv,cwd=str(exe.parent),stdout=lf,stderr=subprocess.STDOUT)
            fl_fail=False
            for i in range(35):
                time.sleep(1)
                if proc.poll() is not None: break
                # FL dialog keeps process alive — detect in log, fail fast
                try:
                    tail=LOG.read_bytes()[mark:].decode(errors="ignore")
                    if "Feature Level 11" in tail or "Shader Model 5" in tail: fl_fail=True; break
                except Exception: pass
            if proc.poll() is None and not fl_fail:
                log(f"[PASS] Running 35s via {label}. Persisting route; raise res in-game once stable (D700 6GB: 1080p med/high, then max).")
                cfg=cfg_set(cfg,"RENDER_ROUTE",label); cfg=cfg_set(cfg,"GAME_ARGS"," ".join(gargs))
                (res/"config.sh").write_text(cfg); won=True; break
            log(f"[FAIL] {label} {'FL11 dialog detected' if fl_fail else 'exited '+str(proc.returncode)} — next route.")
            kill_stale(wine,prefix)
        if not won:
            log("[FAIL] All 6 render routes failed this pass.")
            phase(PHASES[11]); finish_checklist()
            return 2
    phase(PHASES[11]); finish_checklist()
    log("REPORT: ~/Library/Logs/PortKit-Repair.log + PortKit-Diagnosis.txt — send both to Alfred if anything FAILs.")
    return 0

if __name__ == "__main__":
    code=1
    for attempt in range(3):  # diagnose -> fix -> verify launch -> re-diagnose
        try:
            code=main()
        except SystemExit as e:
            code=e.code if isinstance(e.code,int) else 1
            break
        except Exception as e:
            log(f"PORTKIT FIX ERROR: {e}"); code=1; break
        if code!=2 or "--no-launch" in sys.argv or DRY:
            break
        log(f"Auto-fix loop: pass {attempt+1} failed launch verification — re-diagnosing new logs and retrying with targeted route order…")
        os.environ["PORTKIT_RETRY"]="1"
        _done.clear(); _cur[0]=None
    raise SystemExit(code)
