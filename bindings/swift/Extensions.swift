import Foundation

/// Pluggable upper-layer protocol extension registry on top of `VeryLink` Lane C (`sendCommand`).
///
/// Enforces strict separation from core transport reserved message types (`0x31`, `0x32`, `0x50...0x56`)
/// and prevents overlapping message type ranges across extensions (e.g. structured state sync,
/// batch asset frames, real-time voice control, custom RPC).
public final class LinkExtensionRegistry: @unchecked Sendable {
    public typealias Handler = @Sendable (_ type: UInt8, _ payload: [UInt8]) -> Bool

    public enum RegistryError: Error, Equatable, Sendable {
        case invalidName
        case reservedMessageType(UInt8)
        case invalidRange
        case invalidCapabilityBit
        case duplicateName
        case capabilityCollision
        case overlappingRange
    }

    private struct Entry {
        let name: String
        let capabilityBit: UInt32
        let range: ClosedRange<UInt8>
        let handler: Handler
    }

    private let lock = NSLock()
    private var entries: [Entry] = []

    public init() {}

    /// Returns `true` for message types reserved by the `veryLink` core transport layer
    /// (`0x31` PROBE/VLCAPS/VLDRAIN, `0x32` CAPS, `0x42` COORD_OFFER, `0x43` RELAY_PACKET, `0x50...0x56` CHAN_*).
    public static func isReservedMessageType(_ type: UInt8) -> Bool {
        type == 0x31 || type == 0x32 || type == 0x42 || type == 0x43 || (0x50...0x56).contains(type)
    }

    /// Bitmask of all locally registered upper-layer extension capabilities.
    public var localCapabilityMask: UInt32 {
        lock.withLock { entries.reduce(0) { $0 | $1.capabilityBit } }
    }

    /// Register a pluggable protocol extension covering `range` (must avoid reserved types and overlaps).
    public func register(
        name: String,
        capabilityBit: UInt32,
        range: ClosedRange<UInt8>,
        handler: @escaping Handler
    ) throws {
        guard !name.isEmpty, name.utf8.count < 32,
              name.utf8.allSatisfy({ b in
                  (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) ||
                  b == 0x2d || b == 0x5f || b == 0x2e
              }) else {
            throw RegistryError.invalidName
        }
        guard capabilityBit == 0 || (capabilityBit & (capabilityBit &- 1)) == 0 else {
            throw RegistryError.invalidCapabilityBit
        }
        for t in range {
            if Self.isReservedMessageType(t) { throw RegistryError.reservedMessageType(t) }
        }
        try lock.withLock {
            for e in entries {
                if e.name == name { throw RegistryError.duplicateName }
                if capabilityBit != 0 && e.capabilityBit == capabilityBit { throw RegistryError.capabilityCollision }
                if e.range.overlaps(range) { throw RegistryError.overlappingRange }
            }
            entries.append(Entry(name: name, capabilityBit: capabilityBit, range: range, handler: handler))
        }
    }

    public func unregister(name: String) {
        lock.withLock { entries.removeAll { $0.name == name } }
    }

    /// Negotiate active upper-layer extensions by intersecting local & peer masks.
    public func negotiate(peerMask: UInt32) -> UInt32 {
        localCapabilityMask & peerMask
    }

    /// Dispatch a received Lane C application frame to its registered extension handler.
    @discardableResult
    public func dispatch(activeMask: UInt32, type: UInt8, payload: [UInt8]) -> Bool {
        guard !Self.isReservedMessageType(type) else { return false }
        let matched: Entry? = lock.withLock {
            entries.first { $0.range.contains(type) }
        }
        guard let entry = matched else { return false }
        if entry.capabilityBit != 0 && (activeMask & entry.capabilityBit) == 0 {
            return false
        }
        return entry.handler(type, payload)
    }

    /// Minimal TLV encoder (`[u16 tag_be][u16 len_be][bytes...]`); returns `nil` if any item exceeds 65535 bytes.
    public static func encodeTLV(_ items: [(tag: UInt16, value: [UInt8])]) -> [UInt8]? {
        var out: [UInt8] = []
        for (tag, val) in items {
            guard val.count <= Int(UInt16.max) else { return nil }
            let n = UInt16(val.count)
            out.append(UInt8(tag >> 8))
            out.append(UInt8(tag & 0xff))
            out.append(UInt8(n >> 8))
            out.append(UInt8(n & 0xff))
            out.append(contentsOf: val)
        }
        return out
    }

    /// Minimal TLV decoder; returns `nil` if trailing bytes are truncated/malformed.
    public static func decodeTLV(_ bytes: [UInt8]) -> [(tag: UInt16, value: [UInt8])]? {
        var out: [(UInt16, [UInt8])] = []
        var i = 0
        while i < bytes.count {
            guard bytes.count - i >= 4 else { return nil }
            let tag = (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
            let len = Int((UInt16(bytes[i + 2]) << 8) | UInt16(bytes[i + 3]))
            i += 4
            guard bytes.count - i >= len else { return nil }
            out.append((tag, Array(bytes[i..<(i + len)])))
            i += len
        }
        return out
    }
}
