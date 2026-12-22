import Foundation
#if os(iOS)
import AVFoundation
import UIKit
#endif

/// Optional, opt-in background keep-alive helper for iOS apps (requires `UIBackgroundModes: audio` in Info.plist).
///
/// Design guardrails:
/// - **Disabled by default** (`isEnabled == false`).
/// - **Hard per-background-entry timer** (`maxDuration`, configurable, clamped to 10s...1800s).
/// - **Polite audio mixing** (`.playback` + `.mixWithOthers`, never touches `MPNowPlayingInfoCenter`,
///   yields on system audio interruptions, and deactivates audio session cleanly on stop/foreground).
/// - **Zero external audio assets**: synthesizes a 1-second 8kHz mono silent PCM WAV (~16 KB) in memory.
@MainActor
public final class VeryLinkBackgroundKeepAlive {
    public static let minDuration: TimeInterval = 10
    public static let maxAllowedDuration: TimeInterval = 1800  // 30 min hard cap

    /// Master switch (default `false`). Turning off immediately stops any active keep-alive.
    public var isEnabled: Bool = false {
        didSet {
            if !isEnabled { stop() }
        }
    }

    /// Maximum keep-alive duration per background entry (seconds). Clamped to [10, 1800].
    public var maxDuration: TimeInterval {
        didSet {
            let clamped = Self.clamp(maxDuration)
            if clamped != maxDuration { maxDuration = clamped }
        }
    }

    /// Optional predicate checked on entering background (e.g. `{ node.hasActiveSession }`).
    /// If it returns `false`, keep-alive is skipped to save battery.
    public var shouldKeepAlive: (() -> Bool)?

    /// Optional callback invoked when keep-alive starts or stops.
    public var onStateChange: ((Bool) -> Void)?

    public private(set) var isActive: Bool = false
    private var expiresAt: Date?
    nonisolated(unsafe) private var stopTimer: Timer?

    #if os(iOS)
    nonisolated(unsafe) private var player: AVAudioPlayer?
    private var bgTaskID: UIBackgroundTaskIdentifier = .invalid
    nonisolated(unsafe) private var observers: [NSObjectProtocol] = []
    #endif

    public init(maxDuration: TimeInterval = 180, isEnabled: Bool = false) {
        self.maxDuration = Self.clamp(maxDuration)
        self.isEnabled = isEnabled
        #if os(iOS)
        installObservers()
        #endif
    }

    deinit {
        stopTimer?.invalidate()
        #if os(iOS)
        player?.stop()
        for o in observers { NotificationCenter.default.removeObserver(o) }
        #endif
    }

    public static func clamp(_ duration: TimeInterval) -> TimeInterval {
        guard duration.isFinite else { return 180 }
        return min(max(duration, minDuration), maxAllowedDuration)
    }

    /// Remaining keep-alive seconds for the current background window (0 when inactive).
    public var remainingSeconds: TimeInterval {
        guard isActive, let exp = expiresAt else { return 0 }
        return max(0, exp.timeIntervalSinceNow)
    }

    /// Start keep-alive for at most `duration` (defaults to `maxDuration`). No-op if `!isEnabled`.
    @discardableResult
    public func start(for duration: TimeInterval? = nil) -> Bool {
        guard isEnabled else { return false }
        if let check = shouldKeepAlive, !check() { return false }

        stop()
        let secs = Self.clamp(duration ?? maxDuration)

        #if os(iOS)
        guard startSilentAudio() else { return false }
        bgTaskID = UIApplication.shared.beginBackgroundTask(withName: "VeryLinkKeepAlive") { [weak self] in
            Task { @MainActor [weak self] in self?.stop() }
        }
        #endif

        isActive = true
        expiresAt = Date().addingTimeInterval(secs)
        stopTimer = Timer.scheduledTimer(withTimeInterval: secs, repeats: false) { [weak self] _ in
            Task { @MainActor [weak self] in self?.stop() }
        }
        onStateChange?(true)
        return true
    }

    /// Immediately stop silent audio, cancel timer, end background task, and release audio session.
    public func stop() {
        let wasActive = isActive
        stopTimer?.invalidate()
        stopTimer = nil
        expiresAt = nil
        isActive = false

        #if os(iOS)
        player?.stop()
        player = nil
        if wasActive {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
        if bgTaskID != .invalid {
            let id = bgTaskID
            bgTaskID = .invalid
            UIApplication.shared.endBackgroundTask(id)
        }
        #endif

        if wasActive {
            onStateChange?(false)
        }
    }

    /// Synthesize a valid 1-second 8 kHz 16-bit mono silent PCM WAV buffer (16,044 bytes).
    public static func makeSilentWAVData(durationSeconds: Int = 1, sampleRate: UInt32 = 8000) -> Data {
        let secs = max(1, min(durationSeconds, 10))
        let rate = max(8000, min(sampleRate, 192_000))
        let numSamples = Int(rate) * secs
        let dataSize = UInt32(numSamples * 2)  // 16-bit mono
        let chunkSize = 36 + dataSize
        let byteRate = rate * 2
        let blockAlign: UInt16 = 2
        let bitsPerSample: UInt16 = 16

        var d = Data(capacity: Int(44 + dataSize))
        func appendLE<T: FixedWidthInteger>(_ v: T) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }

        d.append(contentsOf: "RIFF".utf8)
        appendLE(chunkSize)
        d.append(contentsOf: "WAVE".utf8)
        d.append(contentsOf: "fmt ".utf8)
        appendLE(UInt32(16))         // PCM subchunk size
        appendLE(UInt16(1))          // PCM format
        appendLE(UInt16(1))          // Mono
        appendLE(rate)
        appendLE(byteRate)
        appendLE(blockAlign)
        appendLE(bitsPerSample)
        d.append(contentsOf: "data".utf8)
        appendLE(dataSize)
        d.append(Data(count: Int(dataSize)))  // All-zero silent PCM
        return d
    }

    #if os(iOS)
    private func installObservers() {
        let nc = NotificationCenter.default
        observers.append(nc.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { _ = self?.start() }
        })
        observers.append(nc.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.stop() }
        })
        observers.append(nc.addObserver(
            forName: AVAudioSession.interruptionNotification,
            object: nil, queue: .main
        ) { [weak self] note in
            let raw = (note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt) ?? 0
            if AVAudioSession.InterruptionType(rawValue: raw) == .began {
                MainActor.assumeIsolated { self?.stop() }
            }
        })
    }

    private func startSilentAudio() -> Bool {
        let session = AVAudioSession.sharedInstance()
        do {
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            let p = try AVAudioPlayer(data: Self.makeSilentWAVData(), fileTypeHint: AVFileType.wav.rawValue)
            p.numberOfLoops = -1
            p.volume = 0.0
            guard p.prepareToPlay(), p.play() else {
                try? session.setActive(false, options: .notifyOthersOnDeactivation)
                return false
            }
            self.player = p
            return true
        } catch {
            try? session.setActive(false, options: .notifyOthersOnDeactivation)
            return false
        }
    }
    #endif
}
