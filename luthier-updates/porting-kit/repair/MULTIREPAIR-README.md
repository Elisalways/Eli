# Eli MultiRepair v1.0.0

Super-automatic multi-repair **diagnostic** tool. Point it at a folder, file,
drive, or device path; it scans everything (bounded, with progress),
diagnoses what's missing/corrupt/broken, and — only when you say `--fix` —
applies safe, non-destructive, reversible fixes.

Single file, **Python 3 standard library only**. No pip installs, no internet
needed except for files *you* tell it to fetch.

## Quick start

**Mac:** double-click `MultiRepair.command` (first time: right-click → Open
if Gatekeeper asks). **Windows:** double-click `MultiRepair.bat`.
Both open a folder picker when run with no arguments, and fall back to a
text prompt if no GUI is available.

**Terminal / cmd:**

```bash
python3 multirepair.py ~/Downloads            # dry-run scan (default)
python3 multirepair.py ~/Downloads --fix      # apply safe fixes
python3 multirepair.py "D:\" --fix            # Windows drive
python3 multirepair.py /Volumes/SomeDrive     # external drive
python3 multirepair.py --gui                  # folder picker
python3 multirepair.py --undo multirepair-backups/undo-YYYYMMDD-HHMMSS.json
```

Reports land in `multirepair-reports/` (`.txt` + `.json`).
Backups + undo log land in `multirepair-backups/`.

## What it diagnoses

- **Missing / corrupt files** — zero-byte files where content is expected;
  truncated/invalid headers for `.exe`/`.dll` (MZ + PE signature), Mach-O
  binaries/`.dylib`, `.json`, `.plist`, plus PNG/JPEG/ZIP/PDF signature checks.
- **Broken `.app` bundles** — missing `Contents/`, `Info.plist`, `MacOS/`,
  or the executable named in `Info.plist`; app binary missing `+x`.
- **Permissions** — unreadable files/folders, scripts missing `+x`,
  world-writable files.
- **Broken symlinks.**
- **macOS quarantine flag** (`com.apple.quarantine`) that blocks launching.
- **Missing runtimes / dependencies (heuristics)** — `package.json`,
  `requirements.txt`, `.csproj`, `.jar`, Windows binaries, shebang lines
  pointing at missing interpreters; checks what's actually on your PATH and
  links the **official** download page (Python, Node, Java/Temurin, .NET,
  VC++ Redistributable, DirectX, Git, FFmpeg). It never auto-installs them.
- **Error logs** — `.log`/crash/error files scanned for tracebacks, missing
  modules/DLLs, `0xc000007b`, permission errors, segfaults, etc.
- **Disk health (read-only)** — free space, `diskutil info` on macOS,
  `smartctl -H` if installed. If a probe tool isn't installed it says so —
  it does not guess.
- **iPhone / device detection (read-only)** — USB listing via
  `system_profiler` (macOS) and `idevice_id` if installed.

## What `--fix` will do (and nothing else)

Dry-run is the default. With `--fix`, only these safe fixes, each recorded
in an undo log with a backup copy where applicable:

1. `chmod +x` on scripts / app executables.
2. Restore owner read/write permission bits.
3. Remove the macOS quarantine flag — only inside the path *you* selected.
4. Recreate missing directories (app-bundle folders, manifest dirs).
5. Quarantine corrupt files by **renaming** them to `name.corrupt-<time>` —
   **never deleting**. Undo renames them back.
6. Fetch missing files **only** from a URL/manifest *you* supplied
   (see below), with optional SHA-256 verification. No random downloads,
   no guessing sources, no overwriting existing files.

Undo everything from a run:

```bash
python3 multirepair.py --undo multirepair-backups/undo-<timestamp>.json
```

Undo also never deletes: fetched files are moved aside, created folders are
left in place and noted.

## Fetching missing files (your manifest, your URLs)

```json
{
  "dirs": ["data/cache"],
  "files": [
    {"dest": "lib/thing.dll",
     "url": "https://example.com/thing.dll",
     "sha256": "optional-hex-digest"}
  ]
}
```

```bash
python3 multirepair.py ./MyApp --manifest my-manifest.json --fix
# or a single file:
python3 multirepair.py ./MyApp --fetch-url https://…/thing.dll --fetch-dest lib/thing.dll --fix
```

Destinations that escape the target folder are refused. A hash mismatch is
kept aside (`.badhash-multirepair`), never installed.

## Self-fix

If MultiRepair itself hits an error, it logs it, looks it up in a built-in
known-errors table (permission, missing path, bad JSON/plist, network,
probe timeout…), prints the plain-English remedy, and retries the step
**once** before moving on. Self-errors appear in both reports.

## Honest limits — read this

- **No bypass, ever.** It cannot unlock a passcode, Face/Touch ID,
  Activation Lock, or encrypted device/drive, and it will not try.
- **No restore / erase / format.** Device and disk checks are read-only.
  Restoring an iPhone (which erases it) is something *you* do in
  Finder/iTunes, or Apple Support helps with — not this tool.
- **No magic file recreation.** Missing proprietary files can only come
  from a source you provide, or the official runtime pages it links.
- **Heuristics, not proof.** Header checks catch truncation and wrong-file
  corruption; a file can pass headers and still be broken inside.
  Zero-byte non-content files (e.g. `.gitkeep`-style) are warnings only
  and are never auto-quarantined.
- **Bounded scans.** Default 20,000 entries / depth 12 so a whole drive
  can't hang it; raise with `--max-files` / `--max-depth`. The report
  says when the bound was hit.
- Quarantine removal is for software *you* chose and trust. Removing the
  flag on something sketchy defeats a real macOS protection — your call,
  made explicitly with `--fix` on a path you picked.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Fixtures include deliberately broken inputs: zero-byte DLL, truncated and
fake PE files, truncated JSON, garbage plist, missing-`+x` script, broken
symlink, broken `.app`, error logs, bad-hash and path-escape manifests,
dry-run-changes-nothing, and fix→undo round-trip.

## Files

| File | What |
|---|---|
| `multirepair.py` | the whole tool (stdlib only) |
| `MultiRepair.command` | macOS double-click launcher |
| `MultiRepair.bat` | Windows double-click launcher |
| `tests/test_multirepair.py` | test suite with broken-input fixtures |
| `README.md` | this file |
