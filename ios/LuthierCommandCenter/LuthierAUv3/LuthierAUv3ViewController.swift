import CoreAudioKit
import UIKit

/// AUv3 UI + factory. Two sliders bound straight to the audio unit's
/// parameters (gain, low-pass cutoff). Deliberately plain: it is a working
/// skeleton eli can restyle, not a finished product UI.
public final class LuthierAUv3ViewController: AUViewController, AUAudioUnitFactory {

    private var audioUnit: LuthierAUv3AudioUnit?
    private let gainSlider = UISlider()
    private let cutoffSlider = UISlider()
    private let gainLabel = UILabel()
    private let cutoffLabel = UILabel()

    public func createAudioUnit(with componentDescription: AudioComponentDescription) throws -> AUAudioUnit {
        let unit = try LuthierAUv3AudioUnit(componentDescription: componentDescription, options: [])
        audioUnit = unit
        DispatchQueue.main.async { [weak self] in self?.connectUI() }
        return unit
    }

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.082, green: 0.039, blue: 0.141, alpha: 1) // #150a24

        let title = UILabel()
        title.text = "Luthier Gain / Filter"
        title.textColor = UIColor(red: 0.945, green: 0.918, blue: 1, alpha: 1)
        title.font = .boldSystemFont(ofSize: 17)

        for label in [gainLabel, cutoffLabel] {
            label.textColor = UIColor(red: 0.725, green: 0.651, blue: 0.863, alpha: 1)
            label.font = .systemFont(ofSize: 14)
        }
        gainSlider.minimumValue = 0; gainSlider.maximumValue = 2; gainSlider.value = 1
        // Cutoff slider is 0...1 mapped logarithmically to 100 Hz...18 kHz.
        cutoffSlider.minimumValue = 0; cutoffSlider.maximumValue = 1; cutoffSlider.value = 1
        gainSlider.addTarget(self, action: #selector(gainChanged), for: .valueChanged)
        cutoffSlider.addTarget(self, action: #selector(cutoffChanged), for: .valueChanged)

        let stack = UIStackView(arrangedSubviews: [title, gainLabel, gainSlider, cutoffLabel, cutoffSlider])
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: view.topAnchor, constant: 20)
        ])
        updateLabels()
        connectUI()
    }

    private func connectUI() {
        guard isViewLoaded, let tree = audioUnit?.parameterTree else { return }
        if let gain = tree.parameter(withAddress: 0) { gainSlider.value = gain.value }
        if let cutoff = tree.parameter(withAddress: 1) {
            cutoffSlider.value = logf(cutoff.value / 100) / logf(180)
        }
        updateLabels()
    }

    @objc private func gainChanged() {
        audioUnit?.parameterTree?.parameter(withAddress: 0)?.value = gainSlider.value
        updateLabels()
    }

    @objc private func cutoffChanged() {
        let hz = 100 * powf(180, cutoffSlider.value) // 100 Hz ... 18 kHz, log sweep
        audioUnit?.parameterTree?.parameter(withAddress: 1)?.value = hz
        updateLabels()
    }

    private func updateLabels() {
        gainLabel.text = String(format: "Gain  %.2f", gainSlider.value)
        let hz = 100 * powf(180, cutoffSlider.value)
        cutoffLabel.text = hz >= 1000
            ? String(format: "Low-pass cutoff  %.1f kHz", hz / 1000)
            : String(format: "Low-pass cutoff  %.0f Hz", hz)
    }
}
