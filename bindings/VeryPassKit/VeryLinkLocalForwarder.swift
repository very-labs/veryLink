import Foundation
import VeryPassBridge

/// High-concurrency local loopback TCP forwarder (`http://127.0.0.1:<port>` -> `vlinkd` service).
///
/// Designed as a drop-in WAN transport for iOS/macOS apps (e.g. `AVPlayer` / `URLSession` / custom HTTP clients):
/// - Maintains ONE persistent encrypted Noise XXpsk3 session to `vlinkd` (supports `reg.vlink`, `*.local`, LAN IPv4).
/// - Multiplexes up to 32 concurrent local HTTP/HLS TCP connections over native `vlink_stream` with backpressure
///   and automatic queuing when virtual stream slots are momentarily full.
/// - Preserves `127.0.0.1:<boundPort>` and automatically reconnects + re-`RESOLVE`s on network switches.
/// Candidate route for `VeryLinkLocalForwarder.startBest(...)` concurrent racing.
public enum VeryLinkDialCandidate: Sendable, Hashable {
    case relay(label: String, host: String, port: UInt16, relayID: String, entryRoute: String)
    case direct(label: String, host: String, port: UInt16)

    public var label: String {
        switch self {
        case .relay(let label, _, _, _, _), .direct(let label, _, _): return label
        }
    }

    public var isRelay: Bool {
        if case .relay = self { return true }
        return false
    }
}

/// Structured per-attempt diagnostic event emitted by `startBest(...)`.
public struct VeryLinkDialAttempt: Sendable, Equatable {
    public let label: String
    public let elapsedMS: Int
    public let succeeded: Bool
    public let errorDescription: String?

    public init(label: String, elapsedMS: Int, succeeded: Bool, errorDescription: String? = nil) {
        self.label = label
        self.elapsedMS = elapsedMS
        self.succeeded = succeeded
        self.errorDescription = errorDescription
    }
}

/// Winning result from `VeryLinkLocalForwarder.startBest(...)`.
public struct VeryLinkRaceWinner: Sendable {
    public let forwarder: VeryLinkLocalForwarder
    public let candidate: VeryLinkDialCandidate
    public let boundPort: UInt16
    public let bulkPort: UInt16
    public let elapsedMS: Int
}

public final class VeryLinkLocalForwarder: @unchecked Sendable {
    private let lock = NSLock()
    private let startQueue = DispatchQueue(label: "VeryPass.forwarder.start", qos: .userInitiated)
    private var handle: OpaquePointer?
    private var generation: UInt64 = 0

    public init() {}

    deinit {
        stop()
    }

    public var isAlive: Bool {
        lock.withLock {
            guard let h = handle else { return false }
            return vp_forwarder_is_alive(h) != 0
        }
    }

    public var activeStreams: Int {
        lock.withLock {
            guard let h = handle else { return 0 }
            return Int(vp_forwarder_active_streams(h))
        }
    }

    public var boundPort: UInt16 {
        lock.withLock {
            guard let h = handle else { return 0 }
            return vp_forwarder_port(h)
        }
    }

    public var baseURLString: String? {
        let p = boundPort
        return p > 0 ? "http://127.0.0.1:\(p)" : nil
    }

    /// Low-priority bulk loopback port on the SAME Noise session (QoS weight=1, capped at `bulkMaxStreams`).
    /// Ideal for posters, prefetching, and offline downloads without starving high-priority API/playback streams.
    public var bulkPort: UInt16 {
        lock.withLock {
            guard let h = handle else { return 0 }
            return vp_forwarder_bulk_port(h)
        }
    }

    public var bulkBaseURLString: String? {
        let p = bulkPort
        return p > 0 ? "http://127.0.0.1:\(p)" : nil
    }

    /// Start forwarding `127.0.0.1:<localPort>` (0 = ephemeral) to `service` on `vlinkd`.
    /// Note: `vlink_open` loads `identity` + `peers` into memory during startup, so an ephemeral
    /// directory from `VeryPassAdminVault.withUnlockedHome` can be safely wiped as soon as `start` returns.
    public func start(
        homePath: String,
        host: String,
        port: UInt16,
        gatewayID: String,
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6
    ) async throws -> UInt16 {
        let svc = try VeryPassAdminClient.validateService(service)
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanHost.isEmpty, port > 0, !homePath.isEmpty,
              !cleanHost.utf8.contains(0), !homePath.utf8.contains(0) else {
            throw VeryPassAdminError.invalidInput(cleanHost)
        }
        stop()
        let myGen: UInt64 = lock.withLock {
            generation &+= 1
            return generation
        }

        return try await withCheckedThrowingContinuation { cont in
            startQueue.async { [weak self] in
                guard let self else {
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                    return
                }
                var raw: OpaquePointer?
                var actualPort: UInt16 = 0
                let rc = vp_forwarder_start(homePath, cleanHost, port, gid, svc, localPort, &raw, &actualPort)
                switch Int(rc) {
                case VP_OK:
                    guard let h = raw else {
                        cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        return
                    }
                    if maxStreams > 0 { vp_forwarder_set_max_streams(h, Int32(min(maxStreams, 4096))) }
                    if bulkMaxStreams > 0 { vp_forwarder_set_bulk_max_streams(h, Int32(min(bulkMaxStreams, 4096))) }
                    // Check generation & swap handle under lock; NEVER call vp_forwarder_stop under lock!
                    let toStop: OpaquePointer? = self.lock.withLock {
                        if self.generation != myGen {
                            return h
                        }
                        let old = self.handle
                        self.handle = h
                        return old
                    }
                    if let toStop { vp_forwarder_stop(toStop) }
                    if toStop == h {
                        cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        return
                    }
                    cont.resume(returning: actualPort)
                case VP_DENIED:
                    cont.resume(throwing: VeryPassAdminError.denied)
                case VP_MISMATCH:
                    cont.resume(throwing: VeryPassAdminError.identityMismatch)
                case VP_INVALID:
                    cont.resume(throwing: VeryPassAdminError.invalidInput(cleanHost))
                case VP_STORAGE:
                    cont.resume(throwing: VeryPassAdminError.authFailed("未找到已配对的 identity/peers"))
                default:
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                }
            }
        }
    }

    /// Convenience helper: unlock hardware biometric vault, start the forwarder, and immediately wipe the temp dir.
    public func startWithVault(
        gatewayID: String,
        host: String,
        port: UInt16,
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        prompt: String = "验证身份以启动 veryLink 加密通道",
        vault: VeryPassAdminVault = .shared
    ) async throws -> UInt16 {
        try await vault.withUnlockedHome(gatewayID: gatewayID, prompt: prompt) { tempHome in
            try await self.start(
                homePath: tempHome,
                host: host,
                port: port,
                gatewayID: gatewayID,
                service: service,
                localPort: localPort,
                maxStreams: maxStreams,
                bulkMaxStreams: bulkMaxStreams
            )
        }
    }

    /// Start a single-layer forwarder via a named `vlink-relay` (e.g. `relay.vlink:17021` or public relay),
    /// bypassing `vlink-access + nas-home` double encapsulation while preserving end-to-end Noise XXpsk3.
    public func startViaRelay(
        homePath: String,
        relayHost: String,
        relayPort: UInt16,
        relayID: String,
        gatewayID: String,
        entryRoute: String = "home/mobile/entry",
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6
    ) async throws -> UInt16 {
        let svc = try VeryPassAdminClient.validateService(service)
        let route = try VeryPassAdminClient.validateService(entryRoute)
        let rid = try VeryPassAdminClient.validateDeviceKey(relayID)
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        let cleanHost = relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanHost.isEmpty, relayPort > 0, rid != gid, !homePath.isEmpty,
              !cleanHost.utf8.contains(0), !homePath.utf8.contains(0) else {
            throw VeryPassAdminError.invalidInput(cleanHost)
        }
        stop()
        let myGen: UInt64 = lock.withLock {
            generation &+= 1
            return generation
        }

        return try await withCheckedThrowingContinuation { cont in
            startQueue.async { [weak self] in
                guard let self else {
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                    return
                }
                var raw: OpaquePointer?
                var actualPort: UInt16 = 0
                let rc = vp_forwarder_start_via_relay(
                    homePath, cleanHost, relayPort, rid, gid, route, svc, localPort, &raw, &actualPort
                )
                switch Int(rc) {
                case VP_OK:
                    guard let h = raw else {
                        cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        return
                    }
                    if maxStreams > 0 { vp_forwarder_set_max_streams(h, Int32(min(maxStreams, 4096))) }
                    if bulkMaxStreams > 0 { vp_forwarder_set_bulk_max_streams(h, Int32(min(bulkMaxStreams, 4096))) }
                    let toStop: OpaquePointer? = self.lock.withLock {
                        if self.generation != myGen { return h }
                        let old = self.handle
                        self.handle = h
                        return old
                    }
                    if let toStop { vp_forwarder_stop(toStop) }
                    if toStop == h {
                        cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        return
                    }
                    cont.resume(returning: actualPort)
                case VP_DENIED:
                    cont.resume(throwing: VeryPassAdminError.denied)
                case VP_MISMATCH:
                    cont.resume(throwing: VeryPassAdminError.identityMismatch)
                case VP_INVALID:
                    cont.resume(throwing: VeryPassAdminError.invalidInput(cleanHost))
                case VP_STORAGE:
                    cont.resume(throwing: VeryPassAdminError.authFailed("未找到已配对的 identity/peers"))
                default:
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                }
            }
        }
    }

    /// Convenience helper: unlock hardware vault and start single-layer relay forwarder.
    public func startViaRelayWithVault(
        relayHost: String,
        relayPort: UInt16,
        relayID: String,
        gatewayID: String,
        entryRoute: String = "home/mobile/entry",
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        prompt: String = "验证身份以启动 veryLink 单层中继通道",
        vault: VeryPassAdminVault = .shared
    ) async throws -> UInt16 {
        let rid = try VeryPassAdminClient.validateDeviceKey(relayID)
        return try await vault.withUnlockedHome(
            gatewayID: gatewayID,
            prompt: prompt,
            extraPeers: [(id: rid, name: "relay")]
        ) { tempHome in
            try await self.startViaRelay(
                homePath: tempHome,
                relayHost: relayHost,
                relayPort: relayPort,
                relayID: rid,
                gatewayID: gatewayID,
                entryRoute: entryRoute,
                service: service,
                localPort: localPort,
                maxStreams: maxStreams,
                bulkMaxStreams: bulkMaxStreams
            )
        }
    }

    /// Zero-Face-ID startup using the Level 1 `VeryPassDataIdentity` (no biometric prompt).
    public func startWithDataIdentity(
        gatewayID: String,
        host: String,
        port: UInt16,
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        identity: VeryPassDataIdentity = .shared
    ) async throws -> UInt16 {
        try await identity.withDataHome(gatewayID: gatewayID) { tempHome in
            try await self.start(
                homePath: tempHome,
                host: host,
                port: port,
                gatewayID: gatewayID,
                service: service,
                localPort: localPort,
                maxStreams: maxStreams,
                bulkMaxStreams: bulkMaxStreams
            )
        }
    }

    /// Zero-Face-ID single-layer relay startup using the Level 1 `VeryPassDataIdentity`.
    public func startViaRelayWithDataIdentity(
        relayHost: String,
        relayPort: UInt16,
        relayID: String,
        gatewayID: String,
        entryRoute: String = "home/mobile/entry",
        service: String = "home/app/service",
        localPort: UInt16 = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        identity: VeryPassDataIdentity = .shared
    ) async throws -> UInt16 {
        let rid = try VeryPassAdminClient.validateDeviceKey(relayID)
        return try await identity.withDataHome(
            gatewayID: gatewayID,
            extraPeers: [(id: rid, name: "relay")]
        ) { tempHome in
            try await self.startViaRelay(
                homePath: tempHome,
                relayHost: relayHost,
                relayPort: relayPort,
                relayID: rid,
                gatewayID: gatewayID,
                entryRoute: entryRoute,
                service: service,
                localPort: localPort,
                maxStreams: maxStreams,
                bulkMaxStreams: bulkMaxStreams
            )
        }
    }

    /// Concurrent racer across single-layer relay and direct/tunnel candidates using Level 1 `Data Key`.
    /// Gives `.relay` candidates an optional `relayHeadStartMS` advantage (default 400 ms) so single-layer
    /// paths win over double-wrapped tunnels; first healthy candidate wins and all losers are stopped cleanly.
    public static func startBest(
        gatewayID: String,
        candidates: [VeryLinkDialCandidate],
        service: String = "home/app/service",
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        relayHeadStartMS: UInt64 = 400,
        identity: VeryPassDataIdentity = .shared,
        healthCheck: (@Sendable (_ boundPort: UInt16) async -> Bool)? = nil,
        onAttempt: (@Sendable (VeryLinkDialAttempt) -> Void)? = nil
    ) async throws -> VeryLinkRaceWinner {
        guard !candidates.isEmpty else {
            throw VeryPassAdminError.invalidInput("no dial candidates provided")
        }
        let hasRelay = candidates.contains { $0.isRelay }

        final class RaceState: @unchecked Sendable {
            private let lock = NSLock()
            private var settled = false
            private var remaining: Int
            private var continuation: CheckedContinuation<VeryLinkRaceWinner, Error>?
            private var tasks: [Task<Void, Never>] = []
            private var cancelled = false
            private var lastError: Error = VeryPassAdminError.connectionFailed

            init(total: Int) { self.remaining = total }

            /// Attach continuation BEFORE spawning detached tasks so `continuation` is guaranteed
            /// non-nil before `win`/`finishLoser` can execute. Resumes outside `lock` if pre-cancelled.
            func attachContinuation(_ cont: CheckedContinuation<VeryLinkRaceWinner, Error>) -> Bool {
                let immediateCancel: CheckedContinuation<VeryLinkRaceWinner, Error>? = lock.withLock {
                    if cancelled {
                        settled = true
                        return cont
                    }
                    self.continuation = cont
                    return nil
                }
                if let c = immediateCancel {
                    c.resume(throwing: CancellationError())
                    return false
                }
                return true
            }

            func setTasks(_ tasks: [Task<Void, Never>]) {
                let shouldCancel: Bool = lock.withLock {
                    if settled || cancelled { return true }
                    self.tasks = tasks
                    return false
                }
                if shouldCancel {
                    for t in tasks { t.cancel() }
                }
            }

            func win(_ winner: VeryLinkRaceWinner) -> Bool {
                let (cont, toCancel): (CheckedContinuation<VeryLinkRaceWinner, Error>?, [Task<Void, Never>]) = lock.withLock {
                    guard !settled, !cancelled else { return (nil, []) }
                    settled = true
                    let c = continuation
                    continuation = nil
                    let t = tasks
                    tasks = []
                    return (c, t)
                }
                for t in toCancel { t.cancel() }
                if let cont {
                    cont.resume(returning: winner)
                    return true
                }
                return false
            }

            func finishLoser(error: Error? = nil) {
                let res: (cont: CheckedContinuation<VeryLinkRaceWinner, Error>?, err: Error) = lock.withLock {
                    if let error, case VeryPassAdminError.connectionFailed = lastError {
                        lastError = error
                    }
                    remaining -= 1
                    guard !settled, remaining <= 0 else { return (nil, lastError) }
                    settled = true
                    let c = continuation
                    continuation = nil
                    tasks = []
                    return (c, lastError)
                }
                res.cont?.resume(throwing: res.err)
            }

            func cancelAll() {
                let (cont, toCancel): (CheckedContinuation<VeryLinkRaceWinner, Error>?, [Task<Void, Never>]) = lock.withLock {
                    cancelled = true
                    let t = tasks
                    tasks = []
                    guard !settled, let c = continuation else { return (nil, t) }
                    settled = true
                    continuation = nil
                    return (c, t)
                }
                for t in toCancel { t.cancel() }
                cont?.resume(throwing: CancellationError())
            }
        }

        let state = RaceState(total: candidates.count)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                guard state.attachContinuation(cont) else { return }
                var spawned: [Task<Void, Never>] = []
                spawned.reserveCapacity(candidates.count)
                for cand in candidates {
                    let task = Task.detached {
                        if hasRelay && !cand.isRelay && relayHeadStartMS > 0 {
                            try? await Task.sleep(nanoseconds: relayHeadStartMS * 1_000_000)
                            if Task.isCancelled {
                                state.finishLoser()
                                return
                            }
                        }
                        let t0 = DispatchTime.now().uptimeNanoseconds
                        let fwd = VeryLinkLocalForwarder()
                        do {
                            let bound: UInt16
                            switch cand {
                            case .relay(_, let rHost, let rPort, let rID, let route):
                                bound = try await fwd.startViaRelayWithDataIdentity(
                                    relayHost: rHost, relayPort: rPort, relayID: rID,
                                    gatewayID: gatewayID, entryRoute: route, service: service,
                                    localPort: 0, maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams,
                                    identity: identity
                                )
                            case .direct(_, let dHost, let dPort):
                                bound = try await fwd.startWithDataIdentity(
                                    gatewayID: gatewayID, host: dHost, port: dPort, service: service,
                                    localPort: 0, maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams,
                                    identity: identity
                                )
                            }
                            if Task.isCancelled {
                                fwd.stop()
                                state.finishLoser()
                                return
                            }
                            let healthy = await (healthCheck?(bound) ?? true)
                            let ms = Int((DispatchTime.now().uptimeNanoseconds &- t0) / 1_000_000)
                            if healthy && !Task.isCancelled {
                                let winner = VeryLinkRaceWinner(
                                    forwarder: fwd, candidate: cand,
                                    boundPort: bound, bulkPort: fwd.bulkPort, elapsedMS: ms
                                )
                                if state.win(winner) {
                                    onAttempt?(VeryLinkDialAttempt(label: cand.label, elapsedMS: ms, succeeded: true))
                                } else {
                                    fwd.stop()
                                }
                                return
                            }
                            fwd.stop()
                            onAttempt?(VeryLinkDialAttempt(
                                label: cand.label, elapsedMS: ms, succeeded: false,
                                errorDescription: "health check failed"
                            ))
                            state.finishLoser()
                        } catch {
                            fwd.stop()
                            let ms = Int((DispatchTime.now().uptimeNanoseconds &- t0) / 1_000_000)
                            onAttempt?(VeryLinkDialAttempt(
                                label: cand.label, elapsedMS: ms, succeeded: false,
                                errorDescription: error.localizedDescription
                            ))
                            state.finishLoser(error: error)
                        }
                    }
                    spawned.append(task)
                }
                state.setTasks(spawned)
            }
        } onCancel: {
            state.cancelAll()
        }
    }

    /// Dynamically adjust the business-layer concurrency limit (0 = SDK ceiling).
    public func setMaxStreams(_ count: Int) {
        lock.withLock {
            guard let h = handle else { return }
            vp_forwarder_set_max_streams(h, Int32(max(0, min(count, 4096))))
        }
    }

    /// Dynamically adjust the low-priority bulk port concurrency cap (default 6).
    public func setBulkMaxStreams(_ count: Int) {
        lock.withLock {
            guard let h = handle else { return }
            vp_forwarder_set_bulk_max_streams(h, Int32(max(1, min(count, 4096))))
        }
    }

    /// Notify the forwarder of an OS network transition:
    /// - `forceReconnect == false`: optimistic NAT rebind -> immediate ping without dropping streams.
    /// - `forceReconnect == true`: interface switch (Wi-Fi <-> 5G) -> immediate reconnect + re-RESOLVE.
    public func notifyNetworkChange(forceReconnect: Bool) {
        lock.withLock {
            guard let h = handle else { return }
            vp_forwarder_notify_network_change(h, forceReconnect ? 1 : 0)
        }
    }

    /// Start a background Make-Before-Break auto-promotion loop that periodically probes higher-priority
    /// candidates (e.g. Direct IPv6 or LAN) using 2-win hysteresis while active traffic keeps flowing
    /// uninterrupted on the current path. Returns a cancellable `Task`.
    public static func startAutoPromotion(
        currentCandidateLabel: String,
        betterCandidatesProvider: @escaping @Sendable () async -> [VeryLinkDialCandidate],
        gatewayID: String,
        service: String,
        intervalSeconds: TimeInterval = 30,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        identity: VeryPassDataIdentity = .shared,
        healthCheck: (@Sendable (UInt16) async -> Bool)? = nil,
        onPromoted: @escaping @Sendable (VeryLinkRaceWinner) async -> Void
    ) -> Task<Void, Never> {
        let safeInterval = intervalSeconds.isFinite ? min(86_400.0, max(5.0, intervalSeconds)) : 30.0
        return Task.detached(priority: .utility) {
            var activeLabel = currentCandidateLabel
            var consecutiveWins: [String: Int] = [:]
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(safeInterval * 1_000_000_000))
                if Task.isCancelled { break }
                let candidates = await betterCandidatesProvider().filter { $0.label != activeLabel }
                if Task.isCancelled { break }
                guard !candidates.isEmpty else {
                    consecutiveWins = [:]
                    continue
                }
                do {
                    let winner = try await VeryLinkLocalForwarder.startBest(
                        gatewayID: gatewayID,
                        candidates: candidates,
                        service: service,
                        maxStreams: maxStreams,
                        bulkMaxStreams: bulkMaxStreams,
                        relayHeadStartMS: 0,
                        identity: identity,
                        healthCheck: healthCheck
                    )
                    if Task.isCancelled {
                        winner.forwarder.stop()
                        break
                    }
                    let wins = (consecutiveWins[winner.candidate.label] ?? 0) + 1
                    consecutiveWins = [winner.candidate.label: wins]
                    if wins >= 2 {
                        activeLabel = winner.candidate.label
                        consecutiveWins = [:]
                        await onPromoted(winner)
                    } else {
                        // First win confirmed; wait for 2nd consecutive win (hysteresis) before promoting
                        winner.forwarder.stop()
                    }
                } catch {
                    consecutiveWins = [:]
                }
            }
        }
    }

    public func stop() {
        let old: OpaquePointer? = lock.withLock {
            generation &+= 1
            let h = handle
            handle = nil
            return h
        }
        if let old {
            vp_forwarder_stop(old)
        }
    }
}

/// Multi-link bonding strategy for `VeryLinkLocalForwarder.startDualPath(...)`.
public enum VeryLinkMultipathMode: String, Sendable, Hashable, Codable {
    /// Hot-standby primary + warm failover backup (lowest traffic cost).
    case mainBackup
    /// Dual-send redundant mode for latency-critical control/datagram paths.
    case redundant
    /// Asymmetric Earliest-Completion-First per-stream striping (e.g. Direct IPv6 primary + Relay secondary/bulk).
    case ecfStream
}

/// Active dual-path forwarder handle coordinating an independent primary and optional secondary session.
/// Thread-safe: returns immediately on the fastest winning path and attaches the companion path
/// asynchronously in the background (never blocking startup on a slow/blackholed second path).
public final class VeryLinkDualPathHandle: @unchecked Sendable {
    public let mode: VeryLinkMultipathMode
    private let lock = NSLock()
    private var _primary: VeryLinkRaceWinner
    private var _secondary: VeryLinkRaceWinner?
    private var _companionCancel: (@Sendable () -> Void)?
    private var _draining: [(id: UUID, fwd: VeryLinkLocalForwarder, task: Task<Void, Never>)] = []
    private var _stopped = false

    public var primary: VeryLinkRaceWinner { lock.withLock { _primary } }
    public var secondary: VeryLinkRaceWinner? { lock.withLock { _secondary } }

    /// Live loopback port for high-priority interactive requests (reads live `boundPort`, returns `0` after `stop()`,
    /// and automatically fails over to `secondary` if `primary` drops while `secondary` is alive).
    public var primaryPort: UInt16 {
        lock.withLock {
            if _stopped { return 0 }
            let pPort = _primary.forwarder.boundPort
            if pPort != 0 && _primary.forwarder.isAlive { return pPort }
            if let sec = _secondary, sec.forwarder.isAlive {
                let sPort = sec.forwarder.boundPort
                if sPort != 0 { return sPort }
            }
            return pPort
        }
    }
    /// Live loopback port for bulk / parallel segments (routes over `secondary` in `.ecfStream` when alive,
    /// seamlessly falling back to live `primary.forwarder.bulkPort`; returns `0` after `stop()`).
    public var bulkPort: UInt16 {
        lock.withLock {
            if _stopped { return 0 }
            if mode == .ecfStream, let sec = _secondary, sec.forwarder.isAlive {
                let sPort = sec.forwarder.boundPort
                if sPort != 0 { return sPort }
            }
            return _primary.forwarder.bulkPort
        }
    }

    public init(mode: VeryLinkMultipathMode, primary: VeryLinkRaceWinner, secondary: VeryLinkRaceWinner? = nil) {
        self.mode = mode
        self._primary = primary
        self._secondary = secondary
    }

    deinit {
        stop()
    }

    fileprivate func setCompanionCancel(_ cancel: @escaping @Sendable () -> Void) {
        let shouldCancel = lock.withLock { () -> Bool in
            if _stopped { return true }
            _companionCancel = cancel
            return false
        }
        if shouldCancel { cancel() }
    }

    fileprivate func attachCompanion(_ winner: VeryLinkRaceWinner, asPrimary: Bool) {
        let (toStop, toDrain): (VeryLinkLocalForwarder?, VeryLinkLocalForwarder?) = lock.withLock {
            if _stopped { return (winner.forwarder, nil) }
            if asPrimary {
                let prev = _primary
                _primary = winner
                let oldSec = _secondary
                if mode == .mainBackup {
                    // Enforce single-session lowest traffic cost in .mainBackup: drain & retire superseded secondary
                    _secondary = nil
                    return (oldSec?.forwarder, prev.forwarder)
                }
                _secondary = prev
                return (oldSec?.forwarder, nil)
            } else {
                if mode == .mainBackup { return (winner.forwarder, nil) }
                let oldSec = _secondary
                _secondary = winner
                return (oldSec?.forwarder, nil)
            }
        }
        toStop?.stop()
        if let drainFwd = toDrain {
            // Brief 15s grace window for in-flight requests on superseded secondary before teardown,
            // tracked so stop()/stopAsync() tear it down immediately without leaking for 15s.
            let drainID = UUID()
            let task = Task.detached(priority: .utility) { [weak self] in
                try? await Task.sleep(nanoseconds: 15_000_000_000)
                if Task.isCancelled { return }
                let popped: VeryLinkLocalForwarder? = self?.lock.withLock {
                    guard let idx = self?._draining.firstIndex(where: { $0.id == drainID }) else { return nil }
                    return self?._draining.remove(at: idx).fwd
                }
                (popped ?? drainFwd).stop()
            }
            let stopNow = lock.withLock { () -> Bool in
                if _stopped { return true }
                _draining.append((drainID, drainFwd, task))
                return false
            }
            if stopNow {
                task.cancel()
                drainFwd.stop()
            }
        }
    }

    public func notifyNetworkChange(forceReconnect: Bool) {
        let (p, s) = lock.withLock { (_primary, _secondary) }
        p.forwarder.notifyNetworkChange(forceReconnect: forceReconnect)
        s?.forwarder.notifyNetworkChange(forceReconnect: forceReconnect)
    }

    public func stop() {
        let (p, s, cancel, drained): (VeryLinkRaceWinner?, VeryLinkRaceWinner?, (@Sendable () -> Void)?, [(id: UUID, fwd: VeryLinkLocalForwarder, task: Task<Void, Never>)]) = lock.withLock {
            if _stopped { return (nil, nil, nil, []) }
            _stopped = true
            let sec = _secondary
            _secondary = nil
            let c = _companionCancel
            _companionCancel = nil
            let d = _draining
            _draining.removeAll()
            return (_primary, sec, c, d)
        }
        cancel?()
        for item in drained {
            item.task.cancel()
            item.fwd.stop()
        }
        p?.forwarder.stop()
        s?.forwarder.stop()
    }

    /// Off-MainActor concurrent teardown of primary and secondary forwarders (never blocks UI thread).
    public func stopAsync() async {
        let (p, s, cancel, drained): (VeryLinkRaceWinner?, VeryLinkRaceWinner?, (@Sendable () -> Void)?, [(id: UUID, fwd: VeryLinkLocalForwarder, task: Task<Void, Never>)]) = lock.withLock {
            if _stopped { return (nil, nil, nil, []) }
            _stopped = true
            let sec = _secondary
            _secondary = nil
            let c = _companionCancel
            _companionCancel = nil
            let d = _draining
            _draining.removeAll()
            return (_primary, sec, c, d)
        }
        cancel?()
        for item in drained { item.task.cancel() }
        guard p != nil || s != nil || !drained.isEmpty else { return }
        await withTaskGroup(of: Void.self) { group in
            if let p { group.addTask { p.forwarder.stop() } }
            if let s { group.addTask { s.forwarder.stop() } }
            for item in drained { group.addTask { item.fwd.stop() } }
        }
    }
}

extension VeryLinkLocalForwarder {
    /// Start a dual-path session across independent primary (e.g. Direct IPv6 / LAN) and secondary
    /// (e.g. single-layer relay) candidate sets.
    /// Returns **immediately** as soon as the first path connects (never blocks waiting for a timed-out
    /// second path); preserves specific errors (`denied`/`identityMismatch`) when both pools fail.
    public static func startDualPath(
        gatewayID: String,
        primaryCandidates: [VeryLinkDialCandidate],
        secondaryCandidates: [VeryLinkDialCandidate],
        mode: VeryLinkMultipathMode = .ecfStream,
        service: String = "home/app/service",
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6,
        identity: VeryPassDataIdentity = .shared,
        healthCheck: (@Sendable (UInt16) async -> Bool)? = nil,
        onAttempt: (@Sendable (VeryLinkDialAttempt) -> Void)? = nil
    ) async throws -> VeryLinkDualPathHandle {
        guard !primaryCandidates.isEmpty || !secondaryCandidates.isEmpty else {
            throw VeryPassAdminError.invalidInput("at least one candidate required")
        }
        if secondaryCandidates.isEmpty {
            let p = try await startBest(
                gatewayID: gatewayID, candidates: primaryCandidates, service: service,
                maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams, relayHeadStartMS: 0,
                identity: identity, healthCheck: healthCheck, onAttempt: onAttempt
            )
            return VeryLinkDualPathHandle(mode: mode, primary: p, secondary: nil)
        }
        if primaryCandidates.isEmpty {
            let s = try await startBest(
                gatewayID: gatewayID, candidates: secondaryCandidates, service: service,
                maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams, relayHeadStartMS: 0,
                identity: identity, healthCheck: healthCheck, onAttempt: onAttempt
            )
            return VeryLinkDualPathHandle(mode: mode, primary: s, secondary: nil)
        }

        final class DualRaceState: @unchecked Sendable {
            private let lock = NSLock()
            private var settled = false
            private var cancelled = false
            private var failures = 0
            private var lastError: Error = VeryPassAdminError.connectionFailed
            private var continuation: CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>?
            private weak var handle: VeryLinkDualPathHandle?
            private var handleBound = false
            private var pendingCompanion: (winner: VeryLinkRaceWinner, isPrimary: Bool)?
            private var pTask: Task<Void, Never>?
            private var sTask: Task<Void, Never>?
            private var cancelPrimary = false
            private var cancelSecondary = false

            /// Attach continuation BEFORE spawning detached tasks so `continuation` is guaranteed
            /// non-nil before `complete()` can ever execute. Handles pre-cancellation cleanly!
            func attachContinuation(_ cont: CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>) -> Bool {
                let immediateCancel: CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>? = lock.withLock {
                    if cancelled {
                        settled = true
                        return cont
                    }
                    self.continuation = cont
                    return nil
                }
                if let c = immediateCancel {
                    c.resume(throwing: CancellationError())
                    return false
                }
                return true
            }

            func setTasks(p: Task<Void, Never>, s: Task<Void, Never>) {
                let (cP, cS): (Bool, Bool) = lock.withLock {
                    self.pTask = p
                    self.sTask = s
                    return (cancelled || cancelPrimary, cancelled || cancelSecondary)
                }
                if cP { p.cancel() }
                if cS { s.cancel() }
            }

            /// Returns `false` if cancelled right after `first` resumed (caller must stop `handle` and throw).
            func setHandle(_ h: VeryLinkDualPathHandle, cancelOther: Bool, otherIsPrimary: Bool) -> Bool {
                let (wasCancelled, toCancel, pending): (Bool, Task<Void, Never>?, (winner: VeryLinkRaceWinner, isPrimary: Bool)?) = lock.withLock {
                    let p = self.pendingCompanion
                    self.pendingCompanion = nil
                    if cancelled {
                        return (true, nil, p)
                    }
                    self.handle = h
                    self.handleBound = true
                    if cancelOther {
                        if otherIsPrimary { cancelPrimary = true } else { cancelSecondary = true }
                    }
                    return (false, cancelOther ? (otherIsPrimary ? pTask : sTask) : nil, p)
                }
                if wasCancelled {
                    pending?.winner.forwarder.stop()
                    return false
                }
                toCancel?.cancel()
                if let pending {
                    if cancelOther { pending.winner.forwarder.stop() }
                    else { h.attachCompanion(pending.winner, asPrimary: pending.isPrimary) }
                }
                return true
            }

            func complete(isPrimary: Bool, result: Result<VeryLinkRaceWinner, Error>, mode: VeryLinkMultipathMode) {
                switch result {
                case .success(let winner):
                    let action: (cont: CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>?,
                                 handle: VeryLinkDualPathHandle?, drop: Bool) = lock.withLock {
                        if cancelled { return (nil, nil, true) }
                        if !settled {
                            settled = true
                            let c = continuation
                            continuation = nil
                            return (c, nil, c == nil)
                        }
                        if mode == .mainBackup && !isPrimary { return (nil, nil, true) }
                        if handleBound {
                            // Weak handle already released -> drop late companion cleanly without leak
                            pTask = nil; sTask = nil
                            if let h = handle { return (nil, h, false) }
                            return (nil, nil, true)
                        }
                        pendingCompanion = (winner, isPrimary)
                        return (nil, nil, false)
                    }
                    if let cont = action.cont {
                        cont.resume(returning: (isPrimary, winner))
                    } else if let h = action.handle {
                        h.attachCompanion(winner, asPrimary: isPrimary)
                    } else if action.drop {
                        winner.forwarder.stop()
                    }
                case .failure(let err):
                    let res: (cont: CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>?, err: Error) = lock.withLock {
                        if case VeryPassAdminError.connectionFailed = lastError { lastError = err }
                        failures += 1
                        if settled && handleBound { pTask = nil; sTask = nil }
                        guard !settled, failures >= 2 else { return (nil, lastError) }
                        settled = true
                        let c = continuation
                        continuation = nil
                        return (c, lastError)
                    }
                    res.cont?.resume(throwing: res.err)
                }
            }

            func cancelAll() {
                let (cont, p, s, pending): (CheckedContinuation<(isPrimary: Bool, winner: VeryLinkRaceWinner), Error>?,
                                            Task<Void, Never>?, Task<Void, Never>?,
                                            (winner: VeryLinkRaceWinner, isPrimary: Bool)?) = lock.withLock {
                    cancelled = true
                    let pend = pendingCompanion
                    pendingCompanion = nil
                    let pt = pTask; let st = sTask
                    pTask = nil; sTask = nil
                    guard !settled, let c = continuation else { return (nil, pt, st, pend) }
                    settled = true
                    continuation = nil
                    return (c, pt, st, pend)
                }
                p?.cancel()
                s?.cancel()
                pending?.winner.forwarder.stop()
                cont?.resume(throwing: CancellationError())
            }
        }

        let state = DualRaceState()
        let first = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                guard state.attachContinuation(cont) else { return }
                let pTask = Task.detached {
                    do {
                        let w = try await startBest(
                            gatewayID: gatewayID, candidates: primaryCandidates, service: service,
                            maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams, relayHeadStartMS: 0,
                            identity: identity, healthCheck: healthCheck, onAttempt: onAttempt
                        )
                        state.complete(isPrimary: true, result: .success(w), mode: mode)
                    } catch {
                        state.complete(isPrimary: true, result: .failure(error), mode: mode)
                    }
                }
                let sTask = Task.detached {
                    do {
                        let w = try await startBest(
                            gatewayID: gatewayID, candidates: secondaryCandidates, service: service,
                            maxStreams: maxStreams, bulkMaxStreams: bulkMaxStreams, relayHeadStartMS: 0,
                            identity: identity, healthCheck: healthCheck, onAttempt: onAttempt
                        )
                        state.complete(isPrimary: false, result: .success(w), mode: mode)
                    } catch {
                        state.complete(isPrimary: false, result: .failure(error), mode: mode)
                    }
                }
                state.setTasks(p: pTask, s: sTask)
            }
        } onCancel: {
            state.cancelAll()
        }

        let handle = VeryLinkDualPathHandle(mode: mode, primary: first.winner, secondary: nil)
        let cancelOther = (mode == .mainBackup && first.isPrimary)
        guard state.setHandle(handle, cancelOther: cancelOther, otherIsPrimary: !first.isPrimary) else {
            handle.stop()
            throw CancellationError()
        }
        if !cancelOther {
            handle.setCompanionCancel { state.cancelAll() }
        }
        return handle
    }
}
