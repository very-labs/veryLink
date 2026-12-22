import CVeryLink

/// Semantic lane choice for unreliable, zero-HOL-blocking datagrams.
public enum LinkFastLane: UInt8, Sendable {
    /// Realtime lane (`VLINK_LANE_R`): 3x scheduler weight (audio, input events, cursor, remote control).
    case realtime = 1
    /// Telemetry lane (`VLINK_LANE_T`): status, progress, metrics (coalesces to newest value when busy).
    case telemetry = 2
}

/// One datagram received over the unreliable fast channel (no queueing / no head-of-line blocking).
public struct LinkFastDatagram: Sendable, Equatable {
    public let lane: LinkFastLane
    public let sequence: UInt32
    public let bytes: [UInt8]
}

/// A reliable, ordered, multiplexed data stream (`vlink_stream`) over a `LinkSession`.
/// Supports up to `VL_MUX_SLOTS` concurrent streams (varint-scalable) without blocking the command or fast channels.
@MainActor public final class LinkDataStream {
    private var session: LinkSession?
    private var streamPtr: OpaquePointer?

    init(session: LinkSession, ptr: OpaquePointer) {
        self.session = session
        self.streamPtr = ptr
    }

    isolated deinit {
        if let s = streamPtr, session?.node?.handle != nil {
            _ = vlink_stream_close(s)
        }
        streamPtr = nil
        session = nil
    }

    public var isReady: Bool {
        guard let s = streamPtr, session?.node?.handle != nil else { return false }
        return vlink_stream_ready(s) != 0
    }

    public var isEOF: Bool {
        guard let s = streamPtr, session?.node?.handle != nil else { return true }
        return vlink_stream_eof(s) != 0
    }

    /// Set DRR QoS scheduling weight (1..8; higher priority streams preempt lower priority bulk streams).
    public func setPriority(_ weight: UInt8) {
        guard let s = streamPtr, session?.node?.handle != nil else { return }
        vlink_stream_set_priority(s, weight)
    }

    /// Write bytes into the reliable stream. Returns `false` on backpressure ("busy"), `true` when queued.
    @discardableResult
    public func write(_ bytes: [UInt8]) throws -> Bool {
        guard let s = streamPtr, session?.node?.handle != nil else {
            throw LinkError(VLINK_E_CLOSED)
        }
        if bytes.isEmpty { return true }
        let err: UnsafePointer<CChar>? = bytes.withUnsafeBytes { raw in
            vlink_stream_write(s, raw.baseAddress, raw.count)
        }
        if let err {
            let msg = String(cString: err)
            if msg == "busy" { return false }
            throw LinkError(msg == "closed" ? VLINK_E_CLOSED : VLINK_E_IO)
        }
        return true
    }

    /// Non-blocking read of up to `maxBytes` from the reliable stream.
    public func read(maxBytes: Int = 16384) -> [UInt8] {
        guard let s = streamPtr, session?.node?.handle != nil, maxBytes > 0 else { return [] }
        var buf = [UInt8](repeating: 0, count: maxBytes)
        let n = buf.withUnsafeMutableBytes { raw in
            vlink_stream_read(s, raw.baseAddress, raw.count)
        }
        if n == 0 { return [] }
        if n < buf.count { buf.removeSubrange(n..<buf.count) }
        return buf
    }

    /// Send FIN on the write half of this stream.
    public func close() {
        guard let s = streamPtr else { return }
        streamPtr = nil
        if session?.node?.handle != nil {
            _ = vlink_stream_close(s)
        }
        session = nil
    }

    /// Immediately abort this stream (STOP_SENDING + RESET_STREAM), signaling the peer to stop sending.
    public func abort() {
        guard let s = streamPtr else { return }
        streamPtr = nil
        if session?.node?.handle != nil {
            vlink_stream_abort(s)
        }
        session = nil
    }
}

public extension LinkSession {
    // MARK: - 1. Command Channel (Reliable, Highest-Priority Control Stream `VLINK_LANE_C`)

    /// Send a reliable ordered command message (`VLINK_LANE_C`, never blocked by bulk data streams).
    func sendCommand(type: UInt8, bytes: [UInt8]) throws {
        try send(type: type, bytes: bytes)
    }

    /// Non-blocking receive of the next reliable command message (`nil` = WOULD_BLOCK).
    func receiveCommand() throws -> (type: UInt8, bytes: [UInt8])? {
        try receive()
    }

    // MARK: - 2. Unreliable Fast Channel (`VLINK_LANE_R` / `VLINK_LANE_T`, No HOL Blocking)

    /// Send an unreliable fast datagram (zero queueing / no head-of-line blocking).
    /// - Parameters:
    ///   - lane: `.realtime` (3x scheduler weight) or `.telemetry`.
    ///   - coalesceKey: non-zero key replaces any older unsent datagram with the same key (drop-old-keep-newest).
    ///   - ttlMS: drop automatically if not sent within `ttlMS` milliseconds.
    func sendFast(
        _ bytes: [UInt8],
        lane: LinkFastLane = .realtime,
        coalesceKey: UInt64 = 0,
        ttlMS: UInt16 = 250
    ) throws {
        guard node?.handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        let err: UnsafePointer<CChar>? = bytes.withUnsafeBytes { raw in
            vlink_session_send_datagram(ptr, lane.rawValue, coalesceKey, ttlMS, raw.baseAddress, raw.count)
        }
        if let err {
            let msg = String(cString: err)
            if msg == "busy" { throw LinkError(VLINK_E_WOULD_BLOCK) }
            throw LinkError(msg == "closed" ? VLINK_E_CLOSED : VLINK_E_INVALID_ARGUMENT)
        }
    }

    /// Non-blocking receive of the next unreliable fast datagram (`nil` if none ready).
    func receiveFast(maxBytes: Int = 1400) -> LinkFastDatagram? {
        guard node?.handle != nil, maxBytes > 0 else { return nil }
        var rawLane: UInt8 = 0
        var seq: UInt32 = 0
        var buf = [UInt8](repeating: 0, count: maxBytes)
        let n = buf.withUnsafeMutableBytes { raw in
            vlink_session_recv_datagram(ptr, &rawLane, &seq, raw.baseAddress, raw.count)
        }
        guard n > 0 else { return nil }
        if n < buf.count { buf.removeSubrange(n..<buf.count) }
        let lane = LinkFastLane(rawValue: rawLane) ?? .realtime
        return LinkFastDatagram(lane: lane, sequence: seq, bytes: buf)
    }

    // MARK: - 3. Reliable Multiplexed Data Channel (`vlink_stream`, 64+ varint slots)

    /// Open a reliable ordered data stream to `service` on this encrypted session.
    func openDataStream(service: String) throws -> LinkDataStream {
        guard node?.handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        guard !service.isEmpty, !service.utf8.contains(0) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        var st: OpaquePointer?
        let err: UnsafePointer<CChar>? = service.withCString { svc in
            vlink_stream_open(ptr, svc, &st)
        }
        if let err {
            let msg = String(cString: err)
            if msg == "busy" { throw LinkError(VLINK_E_WOULD_BLOCK) }
            throw LinkError(msg == "closed" ? VLINK_E_CLOSED : VLINK_E_INVALID_ARGUMENT)
        }
        guard let st else { throw LinkError(VLINK_E_UNKNOWN) }
        return LinkDataStream(session: self, ptr: st)
    }
}
