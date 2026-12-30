import Foundation
import CVeryLink

/// Upper-layer configurable policy for N-path (2..8 lanes) multipath bonding.
public struct VeryLinkMultipathConfig: Sendable, Hashable, Codable {
    public var mode: VeryLinkMultipathMode
    /// Maximum concurrent active lanes to dial and keep bonded (clamped to 1...8).
    public var maxActivePaths: Int
    /// Packet loss threshold (permille, 1...1000) above which a lane is avoided or failed over.
    public var maxLossPermille: UInt32
    /// RTT spike threshold in ms for `mainBackup` failover hysteresis.
    public var failoverRttMS: UInt32
    /// Consecutive telemetry wins required before promoting/failing over (1...16).
    public var promoteThreshold: UInt8

    public init(
        mode: VeryLinkMultipathMode = .ecfStream,
        maxActivePaths: Int = 4,
        maxLossPermille: UInt32 = 150,
        failoverRttMS: UInt32 = 400,
        promoteThreshold: UInt8 = 2
    ) {
        self.mode = mode
        self.maxActivePaths = min(max(maxActivePaths, 1), Int(VLINK_MP_MAX_PATHS))
        self.maxLossPermille = min(max(maxLossPermille, 1), 1000)
        self.failoverRttMS = max(failoverRttMS, 10)
        self.promoteThreshold = min(max(promoteThreshold, 1), 16)
    }
}

/// Logical lane specification for `VeryLinkLocalForwarder.startMultiPath(...)`.
/// Allows upper layers to assign role tier, bandwidth profile, and candidate list per lane
/// (e.g. lane 1 = Direct IPv6 high-BW, lane 2 = domestic low-RTT relay, lane 3 = overseas high-BW relay, lane 4 = backup).
public struct VeryLinkLaneSpec: Sendable {
    /// Stable non-zero lane identifier (1...UInt32.max).
    public let id: UInt32
    /// Human-readable lane name (e.g. "ipv6-direct", "ali-cn", "aws2", "la").
    public let label: String
    /// Lower is preferred (0=LAN, 1=Direct IPv6/UDP, 2=Primary Relay, 3=Secondary/Backup).
    public let tier: UInt8
    /// Initial estimated throughput in bytes/sec (e.g. 500_000 for 4Mbps relay, 12_000_000 for home IPv6).
    /// Used by `ECF_STREAM` so small control/API requests pick lowest RTT while large media segments pick high BW.
    public let estimatedBandwidthBps: UInt64
    /// Dial candidates raced within this lane.
    public let candidates: [VeryLinkDialCandidate]

    public init(
        id: UInt32,
        label: String,
        tier: UInt8,
        estimatedBandwidthBps: UInt64 = 1_048_576,
        candidates: [VeryLinkDialCandidate]
    ) {
        self.id = max(id, 1)
        self.label = label
        self.tier = tier
        self.estimatedBandwidthBps = max(estimatedBandwidthBps, 65_536)
        self.candidates = candidates
    }
}

/// Snapshot of an active lane currently attached to a `VeryLinkMultiPathHandle`.
public struct VeryLinkActiveLane: Sendable {
    public let id: UInt32
    public let label: String
    public let tier: UInt8
    public let estimatedBandwidthBps: UInt64
    public let winner: VeryLinkRaceWinner

    public init(id: UInt32, label: String, tier: UInt8, estimatedBandwidthBps: UInt64, winner: VeryLinkRaceWinner) {
        self.id = max(id, 1)
        self.label = label
        self.tier = tier
        self.estimatedBandwidthBps = max(estimatedBandwidthBps, 65_536)
        self.winner = winner
    }
}

/// Thread-safe N-path (up to `VLINK_MP_MAX_PATHS = 8`) multipath handle backed by the C11 `vlink_mp_scheduler`.
/// Supports 2/3/4/8-link bonding, size-aware ECF stream routing (`port(forEstimatedBytes:)`),
/// runtime telemetry/policy tuning, non-blocking companion attachment, and leak-free `deinit`.
public final class VeryLinkMultiPathHandle: @unchecked Sendable {
    public let config: VeryLinkMultipathConfig
    private struct LanePolicyState {
        var tier: UInt8
        var policyHealthy: Bool
        var srttMS: UInt32
        var lossPermille: UInt32
        var bandwidthBps: UInt64
        var lastObservedAlive: Bool
    }
    private let lock = NSLock()
    private var sched = vlink_mp_scheduler()
    private var _lanes: [UInt32: VeryLinkActiveLane] = [:]
    private var _lanePolicies: [UInt32: LanePolicyState] = [:]
    private var _draining: [UUID: (forwarder: VeryLinkLocalForwarder, task: Task<Void, Never>)] = [:]
    private var _companionCancel: (() -> Void)?
    private var _stopped = false

    public init(config: VeryLinkMultipathConfig, initialLane: VeryLinkActiveLane) {
        self.config = config
        let cMode: vlink_mp_mode = {
            switch config.mode {
            case .mainBackup: return VLINK_MP_MAIN_BACKUP
            case .redundant: return VLINK_MP_REDUNDANT
            case .ecfStream: return VLINK_MP_ECF_STREAM
            }
        }()
        vlink_mp_init(&sched, cMode)
        vlink_mp_configure(&sched, config.maxLossPermille, config.failoverRttMS, config.promoteThreshold)
        _lanes[initialLane.id] = initialLane
        let srtt = UInt32(max(1, initialLane.winner.elapsedMS))
        _lanePolicies[initialLane.id] = LanePolicyState(
            tier: initialLane.tier, policyHealthy: true, srttMS: srtt,
            lossPermille: 0, bandwidthBps: initialLane.estimatedBandwidthBps, lastObservedAlive: true
        )
        _ = vlink_mp_update_path(&sched, initialLane.id, initialLane.tier, 1, srtt, 0, initialLane.estimatedBandwidthBps)
    }

    deinit {
        stop()
    }

    /// Snapshot of currently attached lanes ordered by tier then lane ID.
    public var activeLanes: [VeryLinkActiveLane] {
        lock.withLock {
            _lanes.values.sorted { ($0.tier, $0.id) < ($1.tier, $1.id) }
        }
    }

    /// Number of currently alive attached lanes.
    public var aliveLaneCount: Int {
        lock.withLock {
            guard !_stopped else { return 0 }
            return _lanes.values.reduce(0) { $0 + (($1.winner.forwarder.isAlive && $1.winner.forwarder.boundPort != 0) ? 1 : 0) }
        }
    }

    /// Best lane for small interactive / control-plane requests (~4 KB): prefers lowest RTT.
    public var primaryPort: UInt16 { port(forEstimatedBytes: 4_096) }

    /// Best lane for large media / video segment requests (~2 MiB): prefers high bandwidth / low completion time.
    public var mediaPort: UInt16 { port(forEstimatedBytes: 2 * 1024 * 1024) }

    /// Loopback port for bulk/background traffic (posters, downloads, crawler tasks).
    /// When >= 2 alive lanes exist in `.ecfStream`, routes bulk onto a distinct alive lane from `mediaPort`
    /// when possible (isolating interactive video from bulk transfers), otherwise falls back to `bulkPort`.
    public var bulkPort: UInt16 {
        lock.withLock {
            guard !_stopped else { return 0 }
            let alive = _lanes.values
                .filter { $0.winner.forwarder.isAlive && $0.winner.forwarder.boundPort != 0 }
                .sorted { ($0.tier, $0.id) < ($1.tier, $1.id) }
            guard !alive.isEmpty else { return 0 }
            if sched.mode == VLINK_MP_ECF_STREAM && alive.count >= 2 {
                // Pick the best companion lane distinct from the media winner (or lowest-tier primary)
                let mediaID = selectLaneIDLocked(estBytes: 2 * 1024 * 1024)
                if let alt = alive.first(where: { $0.id != mediaID }) {
                    let p = alt.winner.forwarder.boundPort
                    if p != 0 { return p }
                }
            }
            return alive[0].winner.forwarder.bulkPort
        }
    }

    /// Ask the C11 `vlink_mp_scheduler` for the optimal loopback port for a stream of `estBytes`.
    public func port(forEstimatedBytes estBytes: UInt64) -> UInt16 {
        lock.withLock {
            guard !_stopped else { return 0 }
            if let chosenID = selectLaneIDLocked(estBytes: estBytes),
               let lane = _lanes[chosenID] {
                let p = lane.winner.forwarder.boundPort
                if p != 0 && lane.winner.forwarder.isAlive { return p }
            }
            // Fallback to any alive lane ordered by tier
            let alive = _lanes.values
                .sorted { ($0.tier, $0.id) < ($1.tier, $1.id) }
            for lane in alive {
                let p = lane.winner.forwarder.boundPort
                if p != 0 && lane.winner.forwarder.isAlive { return p }
            }
            return 0
        }
    }

    /// Active streams summed across all attached lanes.
    public var totalActiveStreams: Int {
        lock.withLock {
            _lanes.values.reduce(0) { $0 + $1.winner.forwarder.activeStreams }
        }
    }

    /// Runtime policy update for an attached lane (e.g. feed measured throughput, RTT, loss, or trip circuit breaker).
    public func updatePathPolicy(
        laneID: UInt32,
        tier: UInt8? = nil,
        healthy: Bool,
        srttMS: UInt32,
        lossPermille: UInt32 = 0,
        bandwidthBps: UInt64 = 0
    ) {
        lock.withLock {
            guard !_stopped, let lane = _lanes[laneID] else { return }
            let effTier = tier ?? lane.tier
            let effBW = bandwidthBps > 0 ? bandwidthBps : lane.estimatedBandwidthBps
            let liveNow = lane.winner.forwarder.isAlive && lane.winner.forwarder.boundPort != 0
            let st = LanePolicyState(
                tier: effTier, policyHealthy: healthy, srttMS: max(srttMS, 1),
                lossPermille: lossPermille, bandwidthBps: effBW, lastObservedAlive: liveNow
            )
            _lanePolicies[laneID] = st
            _ = vlink_mp_update_path(&sched, laneID, st.tier, (liveNow && st.policyHealthy) ? 1 : 0, st.srttMS, st.lossPermille, st.bandwidthBps)
        }
    }

    /// Update scheduler mode or thresholds at runtime.
    public func reconfigure(
        mode: VeryLinkMultipathMode? = nil,
        maxLossPermille: UInt32 = 0,
        failoverRttMS: UInt32 = 0,
        promoteThreshold: UInt8 = 0
    ) {
        lock.withLock {
            guard !_stopped else { return }
            if let mode {
                let cMode: vlink_mp_mode = {
                    switch mode {
                    case .mainBackup: return VLINK_MP_MAIN_BACKUP
                    case .redundant: return VLINK_MP_REDUNDANT
                    case .ecfStream: return VLINK_MP_ECF_STREAM
                    }
                }()
                vlink_mp_set_mode(&sched, cMode)
            }
            vlink_mp_configure(&sched, maxLossPermille, failoverRttMS, promoteThreshold)
        }
    }

    private func selectLaneIDLocked(estBytes: UInt64) -> UInt32? {
        // Only push telemetry to C scheduler when live forwarder liveness ACTUALLY flips,
        // preserving MAIN_BACKUP hysteresis telemetry_gen and upper-layer updatePathPolicy() overrides!
        for (id, lane) in _lanes {
            let p = lane.winner.forwarder.boundPort
            let alive = lane.winner.forwarder.isAlive && p != 0
            var st = _lanePolicies[id] ?? LanePolicyState(
                tier: lane.tier, policyHealthy: true,
                srttMS: UInt32(max(1, lane.winner.elapsedMS)),
                lossPermille: 0, bandwidthBps: lane.estimatedBandwidthBps, lastObservedAlive: alive
            )
            if alive != st.lastObservedAlive {
                st.lastObservedAlive = alive
                _lanePolicies[id] = st
                _ = vlink_mp_update_path(&sched, id, st.tier, (alive && st.policyHealthy) ? 1 : 0, st.srttMS, st.lossPermille, st.bandwidthBps)
            }
        }
        var outID: UInt32 = 0
        let count = vlink_mp_select(&sched, estBytes, &outID, 1)
        return (count > 0 && outID != 0) ? outID : nil
    }

    /// Public helper allowing upper layers (e.g. background AutoPromotion) to attach a newly discovered higher-tier lane
    /// into an already-running multipath handle without tearing down existing relay lanes.
    public func attachPromotedLane(_ lane: VeryLinkActiveLane) {
        // 30s graceful drain so in-flight AVPlayer/HLS segments on the replaced loopback port never get ECONNREFUSED (-1004)
        attachLane(lane, drainOldSeconds: 30)
    }

    fileprivate func setCompanionCancel(_ cancel: @escaping () -> Void) {
        let shouldCancel = lock.withLock { () -> Bool in
            if _stopped { return true }
            _companionCancel = cancel
            return false
        }
        if shouldCancel { cancel() }
    }

    fileprivate func attachLane(_ lane: VeryLinkActiveLane, drainOldSeconds: UInt64 = 0) {
        let (toStop, shouldDrain): (VeryLinkLocalForwarder?, Bool) = lock.withLock {
            if _stopped { return (lane.winner.forwarder, false) }
            let prev = _lanes[lane.id]?.winner.forwarder
            let cap = max(1, min(config.maxActivePaths, Int(VLINK_MP_MAX_PATHS)))
            if prev == nil && _lanes.count >= cap {
                return (lane.winner.forwarder, false)
            }
            let srtt = UInt32(max(1, lane.winner.elapsedMS))
            guard vlink_mp_update_path(&sched, lane.id, lane.tier, 1, srtt, 0, lane.estimatedBandwidthBps) == 0 else {
                return (lane.winner.forwarder, false)
            }
            _lanes[lane.id] = lane
            _lanePolicies[lane.id] = LanePolicyState(
                tier: lane.tier, policyHealthy: true, srttMS: srtt,
                lossPermille: 0, bandwidthBps: lane.estimatedBandwidthBps, lastObservedAlive: true
            )
            return (prev, drainOldSeconds > 0)
        }
        if let fwd = toStop {
            if shouldDrain {
                let drainID = UUID()
                let task = Task.detached(priority: .utility) { [weak self] in
                    try? await Task.sleep(nanoseconds: drainOldSeconds * 1_000_000_000)
                    let owned: VeryLinkLocalForwarder? = self?.lock.withLock {
                        self?._draining.removeValue(forKey: drainID)?.forwarder
                    }
                    owned?.stop()
                }
                let stopNow: Bool = lock.withLock {
                    if _stopped { return true }
                    _draining[drainID] = (fwd, task)
                    return false
                }
                if stopNow {
                    task.cancel()
                    fwd.stop()
                }
            } else {
                fwd.stop()
            }
        }
    }

    public func notifyNetworkChange(forceReconnect: Bool) {
        let lanes = lock.withLock { Array(_lanes.values) }
        for lane in lanes {
            lane.winner.forwarder.notifyNetworkChange(forceReconnect: forceReconnect)
        }
    }

    public func stop() {
        let (lanes, draining, cancel): ([VeryLinkActiveLane], [(forwarder: VeryLinkLocalForwarder, task: Task<Void, Never>)], (() -> Void)?) = lock.withLock {
            if _stopped { return ([], [], nil) }
            _stopped = true
            let list = Array(_lanes.values)
            _lanes.removeAll()
            _lanePolicies.removeAll()
            let dr = Array(_draining.values)
            _draining.removeAll()
            let c = _companionCancel
            _companionCancel = nil
            return (list, dr, c)
        }
        cancel?()
        for lane in lanes { lane.winner.forwarder.stop() }
        for d in draining { d.task.cancel(); d.forwarder.stop() }
    }

    public func stopAsync() async {
        let (lanes, draining, cancel): ([VeryLinkActiveLane], [(forwarder: VeryLinkLocalForwarder, task: Task<Void, Never>)], (() -> Void)?) = lock.withLock {
            if _stopped { return ([], [], nil) }
            _stopped = true
            let list = Array(_lanes.values)
            _lanes.removeAll()
            _lanePolicies.removeAll()
            let dr = Array(_draining.values)
            _draining.removeAll()
            let c = _companionCancel
            _companionCancel = nil
            return (list, dr, c)
        }
        cancel?()
        for d in draining { d.task.cancel() }
        let allFwds = lanes.map(\.winner.forwarder) + draining.map(\.forwarder)
        guard !allFwds.isEmpty else { return }
        await withTaskGroup(of: Void.self) { group in
            for fwd in allFwds {
                group.addTask { fwd.stop() }
            }
        }
    }
}

extension VeryLinkLocalForwarder {
    /// Start an N-path (2..8 lanes) configurable multipath session backed by `vlink_mp_scheduler`.
    /// Returns immediately as soon as the first lane connects (zero startup blocking on slow/unreachable lanes),
    /// and attaches remaining companion lanes asynchronously up to `config.maxActivePaths`.
    public static func startMultiPath(
        gatewayID: String,
        lanes: [VeryLinkLaneSpec],
        config: VeryLinkMultipathConfig = VeryLinkMultipathConfig(),
        service: String = "home/app/service",
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        identity: VeryPassDataIdentity = .shared,
        healthCheck: (@Sendable (UInt16) async -> Bool)? = nil,
        onAttempt: (@Sendable (VeryLinkDialAttempt) -> Void)? = nil
    ) async throws -> VeryLinkMultiPathHandle {
        let cap = max(1, min(config.maxActivePaths, Int(VLINK_MP_MAX_PATHS)))
        var seenIDs: Set<UInt32> = []
        let validLanes = lanes
            .filter { !$0.candidates.isEmpty && seenIDs.insert($0.id).inserted }
            .prefix(cap)
        guard !validLanes.isEmpty else {
            throw VeryPassAdminError.invalidInput("at least one non-empty lane is required")
        }
        if validLanes.count == 1, let only = validLanes.first {
            let win = try await startBest(
                gatewayID: gatewayID,
                candidates: only.candidates,
                service: service,
                maxStreams: maxStreams,
                bulkMaxStreams: bulkMaxStreams,
                identity: identity,
                healthCheck: healthCheck,
                onAttempt: onAttempt
            )
            let active = VeryLinkActiveLane(
                id: only.id, label: only.label, tier: only.tier,
                estimatedBandwidthBps: only.estimatedBandwidthBps, winner: win
            )
            return VeryLinkMultiPathHandle(config: config, initialLane: active)
        }

        final class MultiRaceState: @unchecked Sendable {
            let lock = NSLock()
            let totalLanes: Int
            var settled = false
            var cancelled = false
            var failures = 0
            var lastError: Error = VeryPassAdminError.connectionFailed
            var continuation: CheckedContinuation<VeryLinkActiveLane, Error>?
            var pendingCompanions: [VeryLinkActiveLane] = []
            weak var handle: VeryLinkMultiPathHandle?
            var handleBound = false
            var tasks: [Task<Void, Never>] = []

            init(totalLanes: Int) { self.totalLanes = totalLanes }

            func attachContinuation(_ cont: CheckedContinuation<VeryLinkActiveLane, Error>) -> Bool {
                let immediateCancel: Bool = lock.withLock {
                    if cancelled { return true }
                    continuation = cont
                    return false
                }
                if immediateCancel {
                    cont.resume(throwing: CancellationError())
                    return false
                }
                return true
            }

            func setTasks(_ spawned: [Task<Void, Never>]) {
                let shouldCancel = lock.withLock { () -> Bool in
                    tasks = spawned
                    return cancelled
                }
                if shouldCancel { spawned.forEach { $0.cancel() } }
            }

            func bindHandle(_ h: VeryLinkMultiPathHandle) -> Bool {
                let (isCancelled, pending): (Bool, [VeryLinkActiveLane]) = lock.withLock {
                    handle = h
                    handleBound = true
                    let p = pendingCompanions
                    pendingCompanions.removeAll()
                    return (cancelled, p)
                }
                if isCancelled {
                    for lane in pending { lane.winner.forwarder.stop() }
                    return false
                }
                for lane in pending { h.attachLane(lane) }
                return true
            }

            func complete(lane: VeryLinkLaneSpec, result: Result<VeryLinkRaceWinner, Error>) {
                switch result {
                case .success(let winner):
                    let active = VeryLinkActiveLane(
                        id: lane.id, label: lane.label, tier: lane.tier,
                        estimatedBandwidthBps: lane.estimatedBandwidthBps, winner: winner
                    )
                    let action: (cont: CheckedContinuation<VeryLinkActiveLane, Error>?,
                                 handle: VeryLinkMultiPathHandle?, drop: Bool) = lock.withLock {
                        if cancelled { return (nil, nil, true) }
                        if !settled {
                            settled = true
                            let c = continuation
                            continuation = nil
                            return (c, nil, c == nil)
                        }
                        if handleBound {
                            if let h = handle { return (nil, h, false) }
                            return (nil, nil, true)
                        }
                        pendingCompanions.append(active)
                        return (nil, nil, false)
                    }
                    if let cont = action.cont {
                        cont.resume(returning: active)
                    } else if let h = action.handle {
                        h.attachLane(active)
                    } else if action.drop {
                        winner.forwarder.stop()
                    }
                case .failure(let err):
                    let res: (cont: CheckedContinuation<VeryLinkActiveLane, Error>?, err: Error) = lock.withLock {
                        if case VeryPassAdminError.connectionFailed = lastError { lastError = err }
                        failures += 1
                        guard !settled, failures >= totalLanes else { return (nil, lastError) }
                        settled = true
                        let c = continuation
                        continuation = nil
                        return (c, lastError)
                    }
                    res.cont?.resume(throwing: res.err)
                }
            }

            func cancelAll() {
                let (c, pending, spawned): (CheckedContinuation<VeryLinkActiveLane, Error>?, [VeryLinkActiveLane], [Task<Void, Never>]) = lock.withLock {
                    cancelled = true
                    settled = true
                    let cont = continuation
                    continuation = nil
                    let p = pendingCompanions
                    pendingCompanions.removeAll()
                    let t = tasks
                    tasks.removeAll()
                    return (cont, p, t)
                }
                spawned.forEach { $0.cancel() }
                for lane in pending { lane.winner.forwarder.stop() }
                c?.resume(throwing: CancellationError())
            }
        }

        let state = MultiRaceState(totalLanes: validLanes.count)
        let laneArray = Array(validLanes)
        let firstLane = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<VeryLinkActiveLane, Error>) in
                guard state.attachContinuation(cont) else { return }
                let spawned = laneArray.map { spec in
                    Task.detached(priority: .userInitiated) {
                        do {
                            let win = try await startBest(
                                gatewayID: gatewayID,
                                candidates: spec.candidates,
                                service: service,
                                maxStreams: maxStreams,
                                bulkMaxStreams: bulkMaxStreams,
                                identity: identity,
                                healthCheck: healthCheck,
                                onAttempt: onAttempt
                            )
                            state.complete(lane: spec, result: .success(win))
                        } catch {
                            state.complete(lane: spec, result: .failure(error))
                        }
                    }
                }
                state.setTasks(spawned)
            }
        } onCancel: {
            state.cancelAll()
        }

        let handle = VeryLinkMultiPathHandle(config: config, initialLane: firstLane)
        handle.setCompanionCancel { state.cancelAll() }
        if !state.bindHandle(handle) || Task.isCancelled {
            handle.stop()
            throw CancellationError()
        }
        return handle
    }
}
