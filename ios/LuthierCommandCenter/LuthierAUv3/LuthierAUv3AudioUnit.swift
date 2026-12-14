import AudioToolbox
import AVFoundation

/// Original AUv3 effect: gain + one-pole low-pass filter.
/// Host it in GarageBand / AUM / any AUv3 host as
/// "Eli: Luthier Gain/Filter". No Apple/GarageBand binaries or extracted
/// plug-ins are used; this is plain AUAudioUnit subclass code.
public final class LuthierAUv3AudioUnit: AUAudioUnit {

    private var _inputBusArray: AUAudioUnitBusArray!
    private var _outputBusArray: AUAudioUnitBusArray!
    private var inputBus: AUAudioUnitBus!
    private var outputBus: AUAudioUnitBus!

    private let gainParameter: AUParameter
    private let cutoffParameter: AUParameter

    // One-pole filter state, one slot per channel (stereo max).
    // Only touched on the render thread after allocateRenderResources().
    private var filterState: [Float] = [0, 0]
    private var bypassed = false

    public override init(componentDescription: AudioComponentDescription,
                         options: AudioComponentInstantiationOptions = []) throws {
        gainParameter = AUParameterTree.createParameter(
            withIdentifier: "gain", name: "Gain", address: 0,
            min: 0, max: 2, unit: .linearGain, unitName: nil,
            flags: [.flag_IsWritable, .flag_IsReadable],
            valueStrings: nil, dependentParameters: nil)
        gainParameter.value = 1.0

        cutoffParameter = AUParameterTree.createParameter(
            withIdentifier: "cutoff", name: "Low-pass cutoff", address: 1,
            min: 100, max: 18_000, unit: .hertz, unitName: nil,
            flags: [.flag_IsWritable, .flag_IsReadable, .flag_DisplayLogarithmic],
            valueStrings: nil, dependentParameters: nil)
        cutoffParameter.value = 18_000

        try super.init(componentDescription: componentDescription, options: options)

        let format = AVAudioFormat(standardFormatWithSampleRate: 44_100, channels: 2)!
        inputBus = try AUAudioUnitBus(format: format)
        outputBus = try AUAudioUnitBus(format: format)
        _inputBusArray = AUAudioUnitBusArray(audioUnit: self, busType: .input, busses: [inputBus])
        _outputBusArray = AUAudioUnitBusArray(audioUnit: self, busType: .output, busses: [outputBus])

        parameterTree = AUParameterTree.createTree(withChildren: [gainParameter, cutoffParameter])
        maximumFramesToRender = 4096
    }

    public override var inputBusses: AUAudioUnitBusArray { _inputBusArray }
    public override var outputBusses: AUAudioUnitBusArray { _outputBusArray }
    public override var canProcessInPlace: Bool { true }

    public override var shouldBypassEffect: Bool {
        get { bypassed }
        set { bypassed = newValue }
    }

    public override func allocateRenderResources() throws {
        try super.allocateRenderResources()
        filterState = [0, 0]
    }

    public override var internalRenderBlock: AUInternalRenderBlock {
        // Capture parameters/state by reference; no allocation in render.
        return { [weak self] _, timestamp, frameCount, _, outputData, _, pullInputBlock in
            guard let self, let pullInputBlock else { return kAudioUnitErr_NoConnection }
            var pullFlags = AudioUnitRenderActionFlags()
            let err = pullInputBlock(&pullFlags, timestamp, frameCount, 0, outputData)
            if err != noErr || self.bypassed { return err }

            let gain = self.gainParameter.value
            let sampleRate = Float(self.outputBus.format.sampleRate)
            let cutoff = min(max(self.cutoffParameter.value, 100), 18_000)
            // One-pole low-pass coefficient.
            let alpha = 1 - expf(-2 * Float.pi * cutoff / max(sampleRate, 1))

            let buffers = UnsafeMutableAudioBufferListPointer(outputData)
            for channel in 0..<buffers.count {
                guard let raw = buffers[channel].mData else { continue }
                let samples = raw.assumingMemoryBound(to: Float.self)
                var state = channel < self.filterState.count ? self.filterState[channel] : 0
                for frame in 0..<Int(frameCount) {
                    state += alpha * (samples[frame] - state)
                    samples[frame] = state * gain
                }
                if channel < self.filterState.count { self.filterState[channel] = state }
            }
            return noErr
        }
    }
}
