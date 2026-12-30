import Foundation
import VeryPassBridge

/// Protocol classification returned by `VeryPassEndpointProbe`.
///
/// Classification is strictly advisory and NEVER implies authenticity or trust.
public enum VeryPassEndpointProbeKind: String, Sendable, Equatable, Codable {
    case unreachable
    case stunServer
    case tcpReachable
}

/// Result of a bounded, unauthenticated endpoint probe.
///
/// Security invariant: `trusted` is always `false`. Callers MUST obtain and pin
/// the remote 64-hex `gatewayID` / `relayID` (and `entryRoute` for `vlink-relay`)
/// via QR code, invite, user confirmation, or an authenticated `vlinkd` `RELAYS`
/// response before opening any `veryLink` session.
public struct VeryPassEndpointProbeResult: Sendable, Equatable {
    public let host: String
    public let port: UInt16
    public let kind: VeryPassEndpointProbeKind
    public let transport: String
    public let rttMS: UInt64?
    /// Always `false`: probing only checks reachability/protocol hint, never identity.
    public let trusted: Bool = false
    public let note: String

    public init(host: String, port: UInt16, kind: VeryPassEndpointProbeKind, transport: String, rttMS: UInt64?, note: String) {
        self.host = host
        self.port = port
        self.kind = kind
        self.transport = transport
        self.rttMS = rttMS
        self.note = note
    }
}

/// Bounded, read-only endpoint probe for a bare `host:port` entered by a user.
///
/// Delegates to the cross-platform pure C11 implementation in `vlink_relay_probe`
/// (`vp_ep_probe_host` / `vp_ep_build_stun_req` / `vp_ep_validate_stun_resp`), so
/// Apple, Android, C++, and CLI share identical logic and safety invariants:
/// 1. UDP RFC 5389/8489 STUN Binding Request (verifies exact `0x0101` response, magic
///    cookie `0x2112A442`, and 12-byte transaction ID echo).
/// 2. TCP connect reachability check (does NOT send unauthenticated application frames).
///
/// This helper never persists state, never extracts/trusts public keys, and never
/// opens a `VeryLinkLocalForwarder` or `vlink_session`.
public enum VeryPassEndpointProbe {
    public static func probe(
        host: String,
        port: UInt16,
        timeoutMS: UInt64 = 1500
    ) async -> VeryPassEndpointProbeResult {
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanHost.isEmpty, port > 0, !cleanHost.utf8.contains(0) else {
            return VeryPassEndpointProbeResult(
                host: cleanHost,
                port: port,
                kind: .unreachable,
                transport: "none",
                rttMS: nil,
                note: "Invalid host or port."
            )
        }

        let clampedMS = UInt32(max(UInt64(200), min(timeoutMS, UInt64(5000))))
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                var cKind: Int32 = 0
                var cRTT: UInt32 = 0
                var cTrusted: Int32 = 0
                var noteBuf = [CChar](repeating: 0, count: 128)
                let rc = cleanHost.withCString { cHost in
                    vp_ep_probe_host(cHost, port, clampedMS, &cKind, &cRTT, &cTrusted,
                                     &noteBuf, UInt(noteBuf.count))
                }
                if rc != 0 {
                    cont.resume(returning: VeryPassEndpointProbeResult(
                        host: cleanHost,
                        port: port,
                        kind: .unreachable,
                        transport: "none",
                        rttMS: nil,
                        note: "Invalid host or port."
                    ))
                    return
                }
                let kind: VeryPassEndpointProbeKind
                let transport: String
                let rttMS: UInt64?
                switch cKind {
                case 1:
                    kind = .stunServer
                    transport = "udp"
                    rttMS = UInt64(cRTT)
                case 2:
                    kind = .tcpReachable
                    transport = "tcp"
                    rttMS = UInt64(cRTT)
                default:
                    kind = .unreachable
                    transport = "none"
                    rttMS = nil
                }
                let note = String(cString: noteBuf)
                cont.resume(returning: VeryPassEndpointProbeResult(
                    host: cleanHost,
                    port: port,
                    kind: kind,
                    transport: transport,
                    rttMS: rttMS,
                    note: note
                ))
            }
        }
    }

    /// Build a 20-byte RFC 5389/8489 STUN Binding Request with the given 12-byte transaction ID.
    public static func makeSTUNBindingRequest(txid: [UInt8]) -> Data {
        var padded = Array(txid.prefix(12))
        while padded.count < 12 { padded.append(0) }
        var out = [UInt8](repeating: 0, count: 20)
        _ = padded.withUnsafeBufferPointer { txPtr in
            out.withUnsafeMutableBufferPointer { outPtr in
                vp_ep_build_stun_req(outPtr.baseAddress, txPtr.baseAddress)
            }
        }
        return Data(out)
    }

    /// Strictly validate an RFC 5389/8489 STUN Binding Success Response header and transaction ID.
    public static func isValidSTUNBindingSuccess(_ data: Data, expectedTxid: [UInt8]) -> Bool {
        guard data.count >= 20, expectedTxid.count == 12 else { return false }
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            return expectedTxid.withUnsafeBufferPointer { txPtr in
                vp_ep_validate_stun_resp(base, UInt(data.count), txPtr.baseAddress) == 1
            }
        }
    }
}
