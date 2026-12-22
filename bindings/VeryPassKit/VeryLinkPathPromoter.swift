import Foundation

/// Path tier matching `vlink_path_tier` (docs/30 §1).
public enum VeryLinkPathTier: Int, Sendable, Codable, Comparable {
    case lan = 0
    case direct = 1
    case primaryRelay = 2
    case bulkRelay = 3

    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// Candidate endpoint for Fast First-Connect and background dynamic path promotion.
public struct VeryLinkPathCandidate: Sendable, Hashable, Codable {
    public let id: String
    public let tier: VeryLinkPathTier
    public let host: String
    public let port: UInt16
    public let relayID: String?
    public let entryRoute: String?

    public init(
        id: String,
        tier: VeryLinkPathTier,
        host: String,
        port: UInt16,
        relayID: String? = nil,
        entryRoute: String? = nil
    ) {
        self.id = id
        self.tier = tier
        self.host = host
        self.port = port
        self.relayID = relayID
        self.entryRoute = entryRoute
    }
}

/// Decision returned by `VeryLinkPathPromoter.evaluate(nowMS:bulkActiveStreams:)`.
public enum VeryLinkPromotionDecision: Equatable, Sendable {
    case none
    case switchPrimary(VeryLinkPathCandidate)
    case activateBulk(VeryLinkPathCandidate)
    case deactivateBulk(String)
}

/// Swift runtime controller mirroring `vlink_path_race` (Fast First-Connect + 2-win hysteresis
/// promotion + 15s cooldown + `primary != bulk` invariant + 60s battery-saving bulk sleep).
public final class VeryLinkPathPromoter: @unchecked Sendable {
    private struct State {
        var cand: VeryLinkPathCandidate
        var probed: Bool = false
        var reachable: Bool = false
        var emaRttMS: UInt64 = 0
        var lossPermille: UInt16 = 0
        var score: UInt32 = 0
        var consecutiveWins: UInt8 = 0
        var lastOKMS: UInt64 = 0
    }

    private let lock = NSLock()
    private var states: [String: State] = [:]
    private var order: [String] = []
    private var activePrimaryID: String?
    private var activeBulkID: String?
    private var lastGoodID: String?
    private var lastSwitchMS: UInt64 = 0
    private var bulkIdleActive: Bool = false
    private var bulkIdleSinceMS: UInt64 = 0

    public let cooldownMS: UInt64
    public let bulkIdleMS: UInt64
    public let probeStaleMS: UInt64

    public init(cooldownMS: UInt64 = 15_000, bulkIdleMS: UInt64 = 60_000, probeStaleMS: UInt64 = 30_000) {
        self.cooldownMS = cooldownMS
        self.bulkIdleMS = bulkIdleMS
        self.probeStaleMS = probeStaleMS
    }

    public func register(_ candidate: VeryLinkPathCandidate) {
        lock.withLock {
            if states[candidate.id] == nil { order.append(candidate.id) }
            states[candidate.id] = State(cand: candidate)
        }
    }

    /// Fast First-Connect wave: on Wi-Fi prioritize LAN + lastGood; on cellular skip LAN and
    /// immediately dial lastGood + primary relay + direct IPv6 in parallel.
    public func firstWave(onWiFi: Bool, limit: Int = 3) -> [VeryLinkPathCandidate] {
        guard limit > 0 else { return [] }
        return lock.withLock {
            var picked: [VeryLinkPathCandidate] = []
            var seen = Set<String>()
            func appendIfNew(_ id: String) {
                guard picked.count < limit, !seen.contains(id), let s = states[id] else { return }
                seen.insert(id)
                picked.append(s.cand)
            }
            if onWiFi {
                for id in order where states[id]?.cand.tier == .lan { appendIfNew(id) }
            }
            if let lg = lastGoodID, let s = states[lg], onWiFi || s.cand.tier != .lan {
                appendIfNew(lg)
            }
            for tier in [VeryLinkPathTier.primaryRelay, .direct, .bulkRelay] {
                for id in order where states[id]?.cand.tier == tier { appendIfNew(id) }
            }
            return picked
        }
    }

    public func setActivePrimary(_ id: String, nowMS: UInt64) {
        lock.withLock {
            guard states[id] != nil else { return }
            activePrimaryID = id
            lastGoodID = id
            lastSwitchMS = nowMS
            if activeBulkID == id {
                activeBulkID = nil
                bulkIdleActive = false
                bulkIdleSinceMS = 0
            }
            for key in states.keys { states[key]?.consecutiveWins = 0 }
        }
    }

    public func recordProbe(id: String, ok: Bool, rttMS: UInt32, lossPermille: UInt16 = 0, nowMS: UInt64) {
        lock.withLock {
            guard var st = states[id] else { return }
            st.probed = true
            st.reachable = ok
            if !ok {
                st.lossPermille = 1000
                st.score = 0
                st.consecutiveWins = 0
                states[id] = st
                return
            }
            st.lastOKMS = nowMS
            st.lossPermille = min(lossPermille, 1000)
            let clamped = UInt64(min(rttMS, 60_000))
            st.emaRttMS = st.emaRttMS == 0 ? clamped : (st.emaRttMS * 3 + clamped) / 4
            st.score = Self.computeScore(st)
            states[id] = st

            if id == activePrimaryID {
                for key in states.keys where key != id {
                    if var other = states[key], !Self.beatsPrimary(other, cur: st) {
                        other.consecutiveWins = 0
                        states[key] = other
                    }
                }
            } else if let curID = activePrimaryID, let cur = states[curID] {
                if Self.beatsPrimary(st, cur: cur) {
                    st.consecutiveWins = st.consecutiveWins < 255 ? st.consecutiveWins + 1 : 255
                } else {
                    st.consecutiveWins = 0
                }
                states[id] = st
            }
        }
    }

    public func evaluate(nowMS: UInt64, bulkActiveStreams: Int) -> VeryLinkPromotionDecision {
        lock.withLock {
            let cur = activePrimaryID.flatMap { states[$0] }
            let curDown = cur == nil || !isFresh(cur!, nowMS: nowMS)
            let cooldownOK = nowMS >= lastSwitchMS && (nowMS - lastSwitchMS) >= cooldownMS

            if curDown || cooldownOK {
                var best: State?
                for id in order where id != activePrimaryID {
                    guard let s = states[id], isFresh(s, nowMS: nowMS) else { continue }
                    if !curDown, let cur {
                        guard s.consecutiveWins >= 2, Self.beatsPrimary(s, cur: cur) else { continue }
                    }
                    if best == nil || s.score > best!.score { best = s }
                }
                if let winner = best {
                    activePrimaryID = winner.cand.id
                    lastGoodID = winner.cand.id
                    lastSwitchMS = nowMS
                    if activeBulkID == winner.cand.id {
                        activeBulkID = nil
                        bulkIdleActive = false
                        bulkIdleSinceMS = 0
                    }
                    for key in states.keys { states[key]?.consecutiveWins = 0 }
                    return .switchPrimary(winner.cand)
                }
            }

            if let bid = activeBulkID {
                let b = states[bid]
                if b == nil || !isFresh(b!, nowMS: nowMS) || b!.lossPermille > 30 || bid == activePrimaryID {
                    activeBulkID = nil
                    bulkIdleActive = false
                    bulkIdleSinceMS = 0
                    return .deactivateBulk(bid)
                }
            }

            if bulkActiveStreams >= 2 {
                bulkIdleActive = false
                bulkIdleSinceMS = 0
                if activeBulkID == nil {
                    var bestBulk: State?
                    for id in order where id != activePrimaryID {
                        guard let s = states[id], isFresh(s, nowMS: nowMS), s.lossPermille <= 30 else { continue }
                        guard s.cand.tier == .direct || s.cand.tier == .bulkRelay else { continue }
                        if bestBulk == nil || s.score > bestBulk!.score { bestBulk = s }
                    }
                    if let chosen = bestBulk {
                        activeBulkID = chosen.cand.id
                        return .activateBulk(chosen.cand)
                    }
                }
            } else if let bid = activeBulkID {
                if !bulkIdleActive {
                    bulkIdleActive = true
                    bulkIdleSinceMS = nowMS
                } else if nowMS >= bulkIdleSinceMS && (nowMS - bulkIdleSinceMS) >= bulkIdleMS {
                    activeBulkID = nil
                    bulkIdleActive = false
                    bulkIdleSinceMS = 0
                    return .deactivateBulk(bid)
                }
            }
            return .none
        }
    }

    private func isFresh(_ s: State, nowMS: UInt64) -> Bool {
        s.probed && s.reachable && nowMS >= s.lastOKMS && (nowMS - s.lastOKMS) <= probeStaleMS
    }

    private static func computeScore(_ s: State) -> UInt32 {
        guard s.probed, s.reachable else { return 0 }
        let base: UInt32
        switch s.cand.tier {
        case .lan: base = 1000
        case .direct: base = 820
        case .primaryRelay: base = 650
        case .bulkRelay: base = 580
        }
        let rttPen = UInt32(min(s.emaRttMS, 500))
        let lossPen = UInt32(s.lossPermille) * 2
        let pen = rttPen + lossPen
        return base > pen ? (base - pen) : 1
    }

    private static func beatsPrimary(_ c: State, cur: State) -> Bool {
        if !cur.reachable { return true }
        let tierUpgrade = c.cand.tier < cur.cand.tier && c.lossPermille <= 20
        let rttBetter = cur.emaRttMS > 0 && c.emaRttMS + 15 <= cur.emaRttMS && c.emaRttMS * 4 <= cur.emaRttMS * 3
        return c.score >= cur.score + 20 && (tierUpgrade || rttBetter)
    }
}
