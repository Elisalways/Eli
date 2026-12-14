import AVFoundation
import Foundation

/// Native low-latency audio around the WKWebView.
///
/// - Category `.playAndRecord` so a Lightning-to-USB audio interface
///   (Apple Lightning to USB Camera Adapter + powered hub) shows up as the
///   input route, and the built-in mic is the fallback.
/// - Preferred sample rate 48 kHz, preferred I/O buffer 5 ms. iOS grants
///   what the hardware allows; `routeInfo()` reports the *actual* granted
///   buffer duration and latencies back to the web layer.
/// - Measurement mode (default ON) disables system input processing/EQ/AGC,
///   which is what a tuner and an instrument input want. Toggle it from JS:
///   `LuthierNative.setMeasurementMode(false)`.
/// - Optional native monitor path: input -> mixer -> output through
///   AVAudioEngine, independent of Web Audio. Start/stop from JS:
///   `LuthierNative.startMonitor(0.8)` / `LuthierNative.stopMonitor()`.
final class AudioManager {
    static let shared = AudioManager()

    private let engine = AVAudioEngine()
    private let monitorMixer = AVAudioMixerNode()
    private var monitorConnected = false

    private(set) var isMonitoring = false
    private(set) var measurementMode = true

    /// Called on the main queue whenever the route changes (interface
    /// plugged/unplugged, headphones, Bluetooth, interruption ended, ...).
    var onRouteChange: (() -> Void)?

    private init() {
        engine.attach(monitorMixer)
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(routeChanged(_:)),
                           name: AVAudioSession.routeChangeNotification, object: nil)
        center.addObserver(self, selector: #selector(interruption(_:)),
                           name: AVAudioSession.interruptionNotification, object: nil)
    }

    // MARK: - Session

    func configureSession() {
        let session = AVAudioSession.sharedInstance()
        do {
            try session.setCategory(.playAndRecord,
                                    mode: measurementMode ? .measurement : .default,
                                    options: [.defaultToSpeaker, .allowAirPlay])
            try session.setPreferredSampleRate(48_000)
            // 5 ms. The system may grant a larger buffer on some routes;
            // routeInfo() reports the granted value, never this request.
            try session.setPreferredIOBufferDuration(0.005)
            try session.setActive(true)
        } catch {
            NSLog("[Luthier] audio session configure failed: %@", error.localizedDescription)
        }
    }

    func setMeasurementMode(_ enabled: Bool) {
        measurementMode = enabled
        configureSession()
        if isMonitoring { restartMonitor() }
    }

    func requestMicrophonePermission(completion: @escaping (Bool) -> Void) {
        if #available(iOS 17.0, *) {
            AVAudioApplication.requestRecordPermission { granted in
                DispatchQueue.main.async { completion(granted) }
            }
        } else {
            AVAudioSession.sharedInstance().requestRecordPermission { granted in
                DispatchQueue.main.async { completion(granted) }
            }
        }
    }

    var microphoneGranted: Bool {
        AVAudioSession.sharedInstance().recordPermission == .granted
    }

    // MARK: - Route info for the JS bridge

    func routeInfo() -> [String: Any] {
        let session = AVAudioSession.sharedInstance()
        func ports(_ list: [AVAudioSessionPortDescription]) -> [[String: Any]] {
            list.map { ["name": $0.portName, "portType": $0.portType.rawValue, "uid": $0.uid] }
        }
        return [
            "inputs": ports(session.currentRoute.inputs),
            "outputs": ports(session.currentRoute.outputs),
            "sampleRate": session.sampleRate,
            "ioBufferDuration": session.ioBufferDuration,
            "inputLatency": session.inputLatency,
            "outputLatency": session.outputLatency,
            "category": session.category.rawValue,
            "mode": session.mode.rawValue,
            "measurementMode": measurementMode,
            "isMonitoring": isMonitoring,
            "microphoneGranted": microphoneGranted
        ]
    }

    // MARK: - Native monitor path

    /// Starts input -> mixer -> output. Returns false (and does not throw)
    /// if permission is missing or the input format is unusable, so the web
    /// layer can degrade to its own Web Audio path.
    @discardableResult
    func startMonitor(gain: Float) -> Bool {
        configureSession()
        guard microphoneGranted else { return false }
        monitorMixer.outputVolume = min(max(gain, 0), 1)
        do {
            try connectMonitor()
            if !engine.isRunning { try engine.start() }
            isMonitoring = true
            return true
        } catch {
            NSLog("[Luthier] monitor start failed: %@", error.localizedDescription)
            isMonitoring = false
            return false
        }
    }

    func stopMonitor() {
        engine.stop()
        isMonitoring = false
    }

    private func connectMonitor() throws {
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        guard format.sampleRate > 0, format.channelCount > 0 else {
            throw NSError(domain: "LuthierAudio", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "No usable audio input format"])
        }
        if monitorConnected {
            engine.disconnectNodeOutput(input)
            engine.disconnectNodeOutput(monitorMixer)
            monitorConnected = false
        }
        engine.connect(input, to: monitorMixer, format: format)
        engine.connect(monitorMixer, to: engine.mainMixerNode, format: nil)
        monitorConnected = true
    }

    private func restartMonitor() {
        let gain = monitorMixer.outputVolume
        engine.stop()
        isMonitoring = false
        startMonitor(gain: gain)
    }

    // MARK: - Notifications

    @objc private func routeChanged(_ notification: Notification) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            // A USB interface appearing/disappearing changes the input
            // format; rebuild the monitor graph on the new route.
            if self.isMonitoring { self.restartMonitor() }
            self.onRouteChange?()
        }
    }

    @objc private func interruption(_ notification: Notification) {
        guard let raw = notification.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
              let type = AVAudioSession.InterruptionType(rawValue: raw) else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if type == .ended {
                self.configureSession()
                if self.isMonitoring { self.restartMonitor() }
            }
            self.onRouteChange?()
        }
    }
}
