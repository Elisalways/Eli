# Luthier Command Center — iOS (Xcode project)

## Run it in this order (iPhone SE 2nd gen, iOS 27.2, free account)

1. On your Mac, unzip this file.
2. Open `LuthierCommandCenter/LuthierCommandCenter.xcodeproj` in Xcode.
3. Select the **LuthierCommandCenter** target → Signing & Capabilities →
   **Automatically manage signing** → Team: your free personal team.
4. Select the **LuthierAUv3** target → same free team.
5. Plug the iPhone SE into the Mac, trust the computer on the phone if asked,
   pick the iPhone as the run destination in Xcode.
6. Press **Run** (▶). Xcode builds, signs (7-day free signing) and installs it.
   - Sideloadly route instead: Product → Build, Products →
     right-click `LuthierCommandCenter.app` → Show in Finder, put the .app in a
     folder named exactly `Payload`, zip it, rename to
     `LuthierCommandCenter.ipa`, then Sideloadly with your Apple ID.
     (Archive → Distribute → Development also works if Xcode offers it.)
7. On the phone: Settings → General → VPN & Device Management → trust your
   developer certificate (first install only).
8. Open **Luthier Command Center** on the phone. The version badge should
   read **v4.12.9**. That badge is your proof it installed — Alfred is NOT
   auto-notified; tell Alfred it opened (or send a screenshot / the exact
   Xcode error if it did not).
9. Tap **Get Updates** inside the app (same online channel as the Mac:
   full bundle — models/tools/sounds/interface). It downloads, checksum-
   verifies, saves and reloads itself. Only a native-shell change needs a
   re-sign/reinstall; bundle updates do not.
10. Allow the microphone prompt. For your interface: Lightning-to-USB
    Camera Adapter + powered hub, interface at 48 kHz, plug in, then open
    Live In-Out / tuner.
11. Logic offline pack: in Eli Pro pick favourites (storage size shown
    before you commit); presets/index sync small, EXS 54GB + Alchemy 16GB
    stay on the Mac, picked audio moves via Files/AirDrop/USB.
12. Every 7 days free signing expires: re-run from Xcode or re-sideload
    (Sideloadly auto-refresh over Wi-Fi if left running).


Version bundled: **v4.12.9** (the same single-file web bundle as the Mac app,
`index.html`, sha256 `4e483f3cca6505d626426c710ed55710fe84fe1e5e9319a22687a9a20be7cfc6`).

## Honest limit up front

This was built on a Linux machine with **no Xcode and no iOS SDK**, so there is
**no compiled `.ipa` in this zip and nothing here has been compiled or run on a
phone yet.** What you get is a complete, ready-to-open Xcode project. You build
and sign it yourself on your Mac with your free developer account. First build
may surface a Swift compile error or two — if it does, send the exact Xcode
error back and it gets fixed; do not assume it compiled clean until Xcode says so.

## What's inside

```
LuthierCommandCenter/
  LuthierCommandCenter.xcodeproj      <- open this in Xcode
  LuthierCommandCenter/               <- app target (com.eli.luthiercommandcenter)
    index.html                        <- full v4.12.9 web bundle, loaded in a WKWebView
    AppDelegate.swift / SceneDelegate.swift
    ViewController.swift              <- WKWebView host + JS bridge
    AudioManager.swift                <- low-latency AVAudioSession + native monitor
    Info.plist                        <- mic permission, background audio
    Assets.xcassets                   <- app icon
  LuthierAUv3/                        <- AUv3 extension (com.eli.luthiercommandcenter.auv3)
    LuthierAUv3AudioUnit.swift        <- original gain + low-pass AUv3 effect
    LuthierAUv3ViewController.swift   <- its UI / factory
    Info.plist
```

Because the whole web bundle is inside the app, every Mac feature in that
bundle is present on the phone: Models / Tune Guitar, Live In-Out, Eli Pro,
synth, Omnichord, wiring bench, etc. Anything in the bundle that needs the
network (e.g. Get Updates / online AI) still needs internet on the phone;
everything else runs offline from the bundled file.

### Native audio (around the web view)

- `AVAudioSession` category `.playAndRecord`, preferred **48 kHz**, preferred
  I/O buffer **5 ms** (iOS grants what the hardware allows — the app reports
  the *granted* buffer/latencies, never just the request).
- **Measurement mode ON by default** (no system EQ/AGC on the input — right for
  a tuner / instrument input). Toggle from the page:
  `LuthierNative.setMeasurementMode(false)`.
- Microphone permission string + `audio` background mode are set.
- The page's `getUserMedia` works through the WKWebView (mic or USB interface).
- JS bridge injected into the page:
  - `LuthierNative.getAudioRoute()` — ask for current route
  - `LuthierNative.startMonitor(0.8)` / `LuthierNative.stopMonitor()` —
    native input→output monitor path (AVAudioEngine), independent of Web Audio
  - `LuthierNative.setMeasurementMode(true/false)`
  - Native replies by calling `window.__luthierNativeAudio(info)` and firing a
    `luthier-native-audio` CustomEvent. `info` = `{inputs:[{name,portType,uid}],
    outputs:[...], sampleRate, ioBufferDuration, inputLatency, outputLatency,
    category, mode, measurementMode, isMonitoring, microphoneGranted}`.
    Route changes (interface plugged/unplugged) push a fresh `info` automatically.
  - If the page never calls the bridge, nothing breaks — it degrades silently.

### AUv3

`LuthierAUv3` is an original AUv3 effect (gain + one-pole low-pass, two
parameters, simple slider UI). After installing the app, it appears in
GarageBand / AUM / other AUv3 hosts as **"Eli: Luthier Gain/Filter"**
(`aufx` / `lcc1` / `EliL`). No GarageBand or Apple binaries, no extracted
plug-ins — plain `AUAudioUnit` code you own and can restyle/extend.
Note: AUv3 extensions signed with a free account follow the same 7-day expiry
as the app, and some hosts only list AUv3s after the containing app has been
launched once.

## Build it (your Mac)

1. Unzip, open `LuthierCommandCenter/LuthierCommandCenter.xcodeproj` in Xcode
   (Xcode 15+ recommended; deployment target iOS 16).
2. Select the **LuthierCommandCenter** target → Signing & Capabilities →
   check **Automatically manage signing** → **Team:** your free personal team.
3. Select the **LuthierAUv3** target → same team. (Both targets must use the
   same team; bundle IDs are `com.eli.luthiercommandcenter` and
   `com.eli.luthiercommandcenter.auv3` — if Xcode says the ID is taken, change
   both, keeping the extension ID = app ID + `.auv3`.)
4. Plug in the iPhone, pick it as the run destination, press **Run** (▶).
   First run: on the phone, Settings → General → VPN & Device Management →
   trust your developer certificate. Allow the microphone prompt when it appears.

That alone installs it for **7 days** (free-account signing). Re-run from Xcode
to refresh. That is the simplest path — no IPA needed.

## Make an .ipa for Sideloadly / Apple Configurator

Option A — from a device build (simplest, works with a free account):

1. In Xcode, destination = your iPhone (or "Any iOS Device"), **Product → Build**.
2. In the Project navigator, expand **Products**, right-click
   `LuthierCommandCenter.app` → **Show in Finder**.
3. Make a folder named exactly `Payload`, copy `LuthierCommandCenter.app` into it.
4. Zip the `Payload` folder, rename the zip to `LuthierCommandCenter.ipa`.
5. Sideload that `.ipa` with Sideloadly (sign in with your Apple ID) or install
   via Apple Configurator. Sideloadly re-signs it with your free account.

Option B — Archive: **Product → Archive**, then Organizer → Distribute App.
With a free account Xcode usually only offers development signing; if export
is blocked, use Option A — it produces the same installable bundle.

**7-day rule:** free-account signing expires after 7 days; the app (and its
AUv3) stops launching until you re-install/re-sign. Sideloadly can auto-refresh
over Wi-Fi if you leave it running; otherwise re-sideload weekly. A paid Apple
Developer account ($99/yr) removes the 7-day limit — not required.

## Lightning-to-USB audio interface

- Use the **Apple Lightning to USB Camera Adapter** (the one with a Lightning
  charging port) + a **powered USB hub** for most interfaces — bus-powered
  interfaces often draw more than the phone will supply on its own.
- Plug the interface in *before* opening the tuner/Live In-Out, or just plug it
  in anytime: the app watches route changes and pushes the new input name to
  the page (`luthier-native-audio` event). If the page still shows the built-in
  mic, call `LuthierNative.getAudioRoute()` or reopen the tuner.
- Set the interface to **48 kHz** if it has a sample-rate switch — that matches
  the app's preferred rate and avoids resampling.
- Monitoring: use the interface's direct-monitor if it has one (zero latency),
  or `LuthierNative.startMonitor(0.8)` for the native path. Headphones into the
  interface, not the phone speaker, or you'll get feedback with an open mic.
- USB-C iPhones: same idea with a USB-C hub/adapter instead of Lightning.

## Updating the bundled web app later

Replace `LuthierCommandCenter/LuthierCommandCenter/index.html` with the newer
bundle (keep the filename `index.html`), bump `MARKETING_VERSION` in both
targets if you want, rebuild/re-sideload. (In-app Get Updates, if used, updates
the web layer at runtime as it does on Mac; the bundled copy is the offline base.)

## Verified vs not

Verified on the build machine (Linux): bundled `index.html` is byte-identical
to the v4.12.9 snapshot (sha256 above); all plists/entitlements parse; every
file referenced by `project.pbxproj` exists on disk; pbxproj braces/parens
balance and target/file IDs cross-reference; Swift sources reviewed by eye.

**Not verified:** compilation (no Swift/Xcode on the build machine), signing,
install, WKWebView rendering, mic/interface routing, AUv3 hosting. Those need
the first Xcode build + a real phone.


## v4.12.9 additions
- Same Get Updates channel as Mac: full bundle (models/tools/sounds/interface)
  updates online; native shell only re-signed if shell changes.
- iPhone SE 2nd gen / iOS 27.2 layout, low-latency audio + Lightning-to-USB.
- Logic library: presets/settings/index sync small; curated offline pack
  (favourites, storage budget, ✅ Offline vs 🌐 Online/Mac-only labels,
  manifest export). EXS 54.33GB + Alchemy 15.9GB are NOT bundled — move
  picked audio from your Mac via Files/AirDrop/USB.
- Mac desktop alias: right-click /Library/Application Support/Logic →
  Make Alias, rename "Logic", put on Desktop for auto-find.
- Compile/sign: open .xcodeproj in Xcode → Signing & Capabilities → your
  free team → iPhone SE destination → Run. For Sideloadly: Product → Archive
  → Distribute → Development → export .ipa → Sideloadly (7-day free signing).

## v4.12.9 additions
- Native Get Updates bridge in the iOS shell (same manifest channel as Mac,
  sha256-verified, saved to Documents, auto-reload). Earlier zips had no
  bridge, so the button could not update on iPhone — fixed.
- Bundled web bundle v4.12.9 (Logic auto-find launch progress HUD etc.).
