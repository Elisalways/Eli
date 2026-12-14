import UIKit
import WebKit
import CryptoKit

/// Hosts the bundled single-file Luthier Command Center (index.html, the
/// v4.11.1 Mac bundle) in a WKWebView, so every Mac feature/service in that
/// bundle is present on the phone: Models / Tune Guitar, Live In-Out,
/// Eli Pro, synth, Omnichord, wiring bench, and the rest.
///
/// JS bridge (injected at document start, also usable from the page):
///   LuthierNative.getAudioRoute()          -> native replies via event
///   LuthierNative.startMonitor(gain0to1)   -> native low-latency monitor
///   LuthierNative.stopMonitor()
///   LuthierNative.setMeasurementMode(bool)
/// Native -> JS: `window.__luthierNativeAudio(info)` is called and a
/// `luthier-native-audio` CustomEvent is dispatched with the same object:
///   { inputs:[{name,portType,uid}], outputs:[...], sampleRate,
///     ioBufferDuration, inputLatency, outputLatency, category, mode,
///     measurementMode, isMonitoring, microphoneGranted }
/// The page does not have to use the bridge; if it never calls it, the
/// normal WKWebView getUserMedia path still works.
final class ViewController: UIViewController, WKScriptMessageHandler,
                            WKUIDelegate, WKNavigationDelegate {

    private var webView: WKWebView!

    private static let bridgeJS = """
    (function () {
      if (window.LuthierNative) return;
      function post(action, extra) {
        try {
          var msg = extra || {}; msg.action = action;
          window.webkit.messageHandlers.luthierNative.postMessage(msg);
        } catch (e) { /* not running in the iOS app: degrade silently */ }
      }
      window.LuthierNative = {
        isNativeApp: true,
        lastRoute: null,
        getAudioRoute: function () { post('getAudioRoute'); },
        startMonitor: function (gain) { post('startMonitor', { gain: (typeof gain === 'number' ? gain : 0.8) }); },
        stopMonitor: function () { post('stopMonitor'); },
        setMeasurementMode: function (on) { post('setMeasurementMode', { enabled: !!on }); }
      };
      /* Same Get Updates channel as Mac: page calls
         window.lccNative.getUpdates() -> Promise<{status,version,message}> */
      window.lccNative = {
        isNative: true,
        getUpdates: function () {
          return new Promise(function (resolve) {
            window.__lccUpdateResolve = resolve;
            post('getUpdates');
            setTimeout(function () {
              if (window.__lccUpdateResolve) {
                window.__lccUpdateResolve = null;
                resolve({ status: 'error',
                  message: 'Update check timed out. Try again on Wi-Fi.' });
              }
            }, 120000);
          });
        },
        onUpdateStatus: function () { return function () {}; }
      };
      window.__lccUpdateDone = function (result) {
        var r = window.__lccUpdateResolve;
        window.__lccUpdateResolve = null;
        if (r) r(result);
      };
      window.__luthierNativeAudio = function (info) {
        window.LuthierNative.lastRoute = info;
        try { window.dispatchEvent(new CustomEvent('luthier-native-audio', { detail: info })); } catch (e) {}
      };
    })();
    """

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.082, green: 0.039, blue: 0.141, alpha: 1) // #150a24

        let config = WKWebViewConfiguration()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        let bridge = WKUserScript(source: Self.bridgeJS,
                                  injectionTime: .atDocumentStart,
                                  forMainFrameOnly: true)
        config.userContentController.addUserScript(bridge)
        config.userContentController.add(self, name: "luthierNative")

        webView = WKWebView(frame: view.bounds, configuration: config)
        webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        webView.uiDelegate = self
        webView.navigationDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear
        view.addSubview(webView)

        AudioManager.shared.onRouteChange = { [weak self] in self?.sendRouteInfo() }
        AudioManager.shared.configureSession()

        if let url = Self.currentBundleURL() {
            webView.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        } else {
            webView.loadHTMLString("<h1 style='color:#f1eaff;font-family:-apple-system'>index.html missing from app bundle</h1>",
                                   baseURL: nil)
        }
    }

    // MARK: - Native -> JS

    private func sendRouteInfo(extra: [String: Any] = [:]) {
        var info = AudioManager.shared.routeInfo()
        for (k, v) in extra { info[k] = v }
        guard let data = try? JSONSerialization.data(withJSONObject: info),
              let json = String(data: data, encoding: .utf8) else { return }
        webView.evaluateJavaScript(
            "window.__luthierNativeAudio && window.__luthierNativeAudio(\(json));",
            completionHandler: nil)
    }

    // MARK: - JS -> Native

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let action = body["action"] as? String else { return }
        switch action {
        case "getAudioRoute":
            sendRouteInfo()
        case "startMonitor":
            let gain = (body["gain"] as? NSNumber)?.floatValue ?? 0.8
            AudioManager.shared.requestMicrophonePermission { [weak self] granted in
                guard let self else { return }
                if granted {
                    let ok = AudioManager.shared.startMonitor(gain: gain)
                    self.sendRouteInfo(extra: ["monitorStarted": ok])
                } else {
                    self.sendRouteInfo(extra: ["monitorStarted": false,
                                               "error": "microphone permission denied"])
                }
            }
        case "stopMonitor":
            AudioManager.shared.stopMonitor()
            sendRouteInfo()
        case "getUpdates":
            checkForUpdates()
        case "setMeasurementMode":
            AudioManager.shared.setMeasurementMode((body["enabled"] as? Bool) ?? true)
            sendRouteInfo()
        default:
            break
        }
    }

    // MARK: - WKUIDelegate: let the page's getUserMedia use the mic/interface

    func webView(_ webView: WKWebView,
                 decideMediaCapturePermissionsFor origin: WKSecurityOrigin,
                 initiatedByFrame frame: WKFrameInfo,
                 type: WKMediaCaptureType,
                 decisionHandler: @escaping (WKPermissionDecision) -> Void) {
        // The system microphone prompt (NSMicrophoneUsageDescription) still
        // gates this; granting here just avoids a second in-page prompt.
        decisionHandler(.grant)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        sendRouteInfo()
    }
}

// MARK: - Get Updates (same channel as Mac)

extension ViewController {
    private static let bundledVersion = "4.12.9"
    private static let manifestURL =
        "https://raw.githubusercontent.com/Elisalways/Eli/main/luthier-updates/manifest.json"

    private static func documentsBundleURL() -> URL? {
        guard let docs = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask).first else { return nil }
        return docs.appendingPathComponent("lcc-bundle/index.html")
    }

    /// Downloaded update if present, else the copy bundled in the app.
    static func currentBundleURL() -> URL? {
        if let updated = documentsBundleURL(),
           FileManager.default.fileExists(atPath: updated.path) {
            return updated
        }
        return Bundle.main.url(forResource: "index", withExtension: "html")
    }

    private func storedVersion() -> String {
        UserDefaults.standard.string(forKey: "lccBundleVersion")
            ?? Self.bundledVersion
    }

    private func isNewer(_ a: String, than b: String) -> Bool {
        let pa = a.split(separator: ".").map { Int($0) ?? 0 }
        let pb = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0
            let y = i < pb.count ? pb[i] : 0
            if x != y { return x > y }
        }
        return false
    }

    private func replyUpdate(_ result: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: result),
              let json = String(data: data, encoding: .utf8) else { return }
        DispatchQueue.main.async { [weak self] in
            self?.webView.evaluateJavaScript(
                "window.__lccUpdateDone && window.__lccUpdateDone(\(json));",
                completionHandler: nil)
        }
    }

    private func checkForUpdates() {
        let stamp = Int(Date().timeIntervalSince1970)
        guard let url = URL(string: "\(Self.manifestURL)?t=\(stamp)") else {
            replyUpdate(["status": "error", "message": "Bad update URL."])
            return
        }
        var req = URLRequest(url: url)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        URLSession.shared.dataTask(with: req) { [weak self] data, _, error in
            guard let self else { return }
            guard let data,
                  let obj = try? JSONSerialization.jsonObject(with: data),
                  let manifest = obj as? [String: Any],
                  let version = manifest["version"] as? String,
                  let bundle = manifest["bundleUrl"] as? String,
                  let bundleURL = URL(string: bundle) else {
                self.replyUpdate(["status": "error",
                    "message": "Update check failed: \(error?.localizedDescription ?? "bad manifest"). Try again on Wi-Fi."])
                return
            }
            let current = self.storedVersion()
            guard self.isNewer(version, than: current) else {
                self.replyUpdate(["status": "current", "version": current,
                    "message": "You're up to date (v\(current))."])
                return
            }
            URLSession.shared.dataTask(with: bundleURL) { [weak self] data, _, error in
                guard let self else { return }
                guard let data else {
                    self.replyUpdate(["status": "error",
                        "message": "Download failed: \(error?.localizedDescription ?? "no data")."])
                    return
                }
                if let expected = (manifest["sha256"] as? String)?.lowercased() {
                    let digest = SHA256.hash(data: data)
                        .map { String(format: "%02x", $0) }.joined()
                    guard digest == expected else {
                        self.replyUpdate(["status": "error",
                            "message": "Downloaded update failed its checksum — not installed."])
                        return
                    }
                }
                guard let dest = Self.documentsBundleURL() else {
                    self.replyUpdate(["status": "error",
                        "message": "No Documents folder available."])
                    return
                }
                do {
                    try FileManager.default.createDirectory(
                        at: dest.deletingLastPathComponent(),
                        withIntermediateDirectories: true)
                    try data.write(to: dest, options: .atomic)
                    UserDefaults.standard.set(version, forKey: "lccBundleVersion")
                    self.replyUpdate(["status": "updated", "version": version,
                        "message": "Updated to v\(version). Reloading…"])
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
                        if let url = Self.currentBundleURL() {
                            self?.webView.loadFileURL(
                                url, allowingReadAccessTo: url.deletingLastPathComponent())
                        }
                    }
                } catch {
                    self.replyUpdate(["status": "error",
                        "message": "Could not save update: \(error.localizedDescription)"])
                }
            }.resume()
        }.resume()
    }
}
