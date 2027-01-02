import Darwin
import Foundation
import VeryPass

public enum VeryLinkTunnelError: Error, LocalizedError {
    case missingGatewayID
    case missingRelayConfig
    case missingDirectHost

    public var errorDescription: String? {
        switch self {
        case .missingGatewayID: return "缺少 64 位 veryLink 网关 ID"
        case .missingRelayConfig: return "缺少中继地址、端口或 64 位 Relay ID"
        case .missingDirectHost: return "缺少直连主机地址"
        }
    }
}

public struct ResolvedSSHEndpoint: Sendable {
    public let host: String
    public let port: Int
    public let transportLabel: String
}

/// Bridges `SSHHostProfile` into a local TCP endpoint (`127.0.0.1:<port>`) via `VeryPass`
/// or returns the direct TCP target directly. Handles iOS foreground/network rebuild cleanly.
public final class VeryLinkTunnelBridge: @unchecked Sendable {
    private let lock = NSLock()
    private var forwarder: VeryLinkLocalForwarder?

    public init() {}

    /// Resolves domain names (e.g. `nas.local`, `relay.vlink`) to numeric IPv4/IPv6 for C transport dialing.
    /// Numeric IPv4/IPv6 literals are returned unchanged without DNS lookup.
    public static func resolveNumericIP(_ hostOrDomain: String) -> String {
        let trimmed = hostOrDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return trimmed }
        var addr4 = in_addr()
        if inet_pton(AF_INET, trimmed, &addr4) == 1 { return trimmed }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &addr6) == 1 { return trimmed }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(trimmed, nil, &hints, &res) == 0, let head = res else { return trimmed }
        defer { freeaddrinfo(head) }

        var fallbackV6: String?
        var cur: UnsafeMutablePointer<addrinfo>? = head
        while let node = cur {
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            if node.pointee.ai_family == AF_INET,
               let sa = node.pointee.ai_addr?.withMemoryRebound(to: sockaddr_in.self, capacity: 1, { $0.pointee }) {
                var a = sa.sin_addr
                if inet_ntop(AF_INET, &a, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    return String(cString: buf)
                }
            } else if fallbackV6 == nil, node.pointee.ai_family == AF_INET6,
                      let sa6 = node.pointee.ai_addr?.withMemoryRebound(to: sockaddr_in6.self, capacity: 1, { $0.pointee }) {
                var a6 = sa6.sin6_addr
                if inet_ntop(AF_INET6, &a6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    fallbackV6 = String(cString: buf)
                }
            }
            cur = node.pointee.ai_next
        }
        return fallbackV6 ?? trimmed
    }

    /// Queries a LAN-discovered veryLink gateway using the shared `VeryPassDataIdentity`
    /// to auto-populate all mobile relays (`primary`, `backup`, ...), live public IPv6 endpoint,
    /// and all published SSH services (`*ssh*`) on the gateway.
    public static func syncGatewayMetadata(
        gatewayID: String,
        lanHost: String,
        lanPort: UInt16,
        identity: VeryPassDataIdentity = .shared
    ) async throws -> (relays: [VeryPassRelayEndpoint], direct: VeryPassDirectEndpoint?, sshServices: [String]) {
        let resolvedLAN = resolveNumericIP(lanHost)
        return try await identity.withDataHome(gatewayID: gatewayID) { tempHome in
            let target = VeryPassAdminTarget(
                host: resolvedLAN,
                port: lanPort,
                gatewayID: gatewayID,
                adminHomePath: tempHome
            )
            let client = VeryPassAdminClient(target: target)
            let relays = (try? await client.listRelays()) ?? []
            let direct = try? await client.fetchDirectEndpoint()
            let services = (try? await client.listServices()) ?? []
            let mobileRelays = relays.filter { $0.entryRoute.hasPrefix("home/mobile/") }
            let sshServices = services
                .map(\.service)
                .filter { $0.lowercased().contains("ssh") }
                .sorted()
            return (mobileRelays, direct, sshServices.isEmpty ? ["home/admin/ssh"] : sshServices)
        }
    }

    /// Pure function: builds ordered `VeryLinkDialCandidate` list for a host profile.
    /// Domestic relays (`ali`/`cn`) and explicit relays rank ahead of double-hop fallbacks;
    /// LAN/IPv6 direct endpoints race concurrently with `relayHeadStartMS = 0` when present.
    public static func buildCandidates(for profile: SSHHostProfile, resolveDNS: Bool = false) -> [VeryLinkDialCandidate] {
        var candidates: [VeryLinkDialCandidate] = []
        let directRaw = profile.directHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !directRaw.isEmpty, profile.directPort > 0 {
            let direct = resolveDNS ? resolveNumericIP(directRaw) : directRaw
            let label = direct.contains(":") ? "veryLink IPv6 直连" : "veryLink 直连 · \(directRaw)"
            candidates.append(.direct(label: label, host: direct, port: profile.directPort))
        }

        var relays: [VeryPassRelayEndpoint] = []
        let rHost = profile.relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !rHost.isEmpty, profile.relayPort > 0, profile.relayID.count == 64 {
            relays.append(VeryPassRelayEndpoint(
                name: "relay",
                host: rHost,
                port: profile.relayPort,
                relayID: profile.relayID,
                entryRoute: profile.entryRoute
            ))
        }
        for r in profile.extraRelays where r.relayID.count == 64 && !r.host.isEmpty && r.port > 0 {
            if !relays.contains(where: { $0.host == r.host && $0.port == r.port && $0.entryRoute == r.entryRoute }) {
                relays.append(r)
            }
        }
        relays.sort { a, b in
            func score(_ r: VeryPassRelayEndpoint) -> Int {
                var s = 0
                let nl = r.name.lowercased()
                if nl.contains("ali") || nl.contains("cn") { s += 200 }
                if r.host.lowercased() == "relay.vlink" { s += 100 }
                if r.entryRoute.hasPrefix("home/mobile/") { s += 50 }
                return s
            }
            return score(a) > score(b)
        }
        for r in relays {
            let dialHost = resolveDNS ? resolveNumericIP(r.host) : r.host
            candidates.append(.relay(
                label: "veryLink 中继 · \(r.name)",
                host: dialHost,
                port: r.port,
                relayID: r.relayID,
                entryRoute: r.entryRoute
            ))
        }
        return candidates
    }

    public func open(for profile: SSHHostProfile) async throws -> ResolvedSSHEndpoint {
        stop()
        switch profile.transportMode {
        case .directTCP:
            let h = profile.host.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !h.isEmpty, profile.port > 0 else { throw VeryLinkTunnelError.missingDirectHost }
            return ResolvedSSHEndpoint(host: h, port: Int(profile.port), transportLabel: "Direct SSH")

        case .veryLinkRelay:
            guard profile.gatewayID.count == 64 else { throw VeryLinkTunnelError.missingGatewayID }
            let rHost = Self.resolveNumericIP(profile.relayHost)
            guard !rHost.isEmpty, profile.relayPort > 0, profile.relayID.count == 64 else {
                throw VeryLinkTunnelError.missingRelayConfig
            }
            let fwd = VeryLinkLocalForwarder()
            let bound = try await fwd.startViaRelayWithDataIdentity(
                relayHost: rHost,
                relayPort: profile.relayPort,
                relayID: profile.relayID,
                gatewayID: profile.gatewayID,
                entryRoute: profile.entryRoute,
                service: profile.serviceName
            )
            lock.withLock { self.forwarder = fwd }
            return ResolvedSSHEndpoint(host: "127.0.0.1", port: Int(bound), transportLabel: "veryLink · \(profile.relayHost)")

        case .veryLinkGateway:
            guard profile.gatewayID.count == 64 else { throw VeryLinkTunnelError.missingGatewayID }
            let candidates = Self.buildCandidates(for: profile, resolveDNS: true)
            guard !candidates.isEmpty else { throw VeryLinkTunnelError.missingRelayConfig }
            let hasDirect = candidates.contains { !$0.isRelay }
            let winner = try await VeryLinkLocalForwarder.startBest(
                gatewayID: profile.gatewayID,
                candidates: candidates,
                service: profile.serviceName,
                relayHeadStartMS: hasDirect ? 0 : 300
            )
            lock.withLock { self.forwarder = winner.forwarder }
            return ResolvedSSHEndpoint(
                host: "127.0.0.1",
                port: Int(winner.boundPort),
                transportLabel: winner.candidate.label
            )
        }
    }

    public func notifyNetworkChange(forceReconnect: Bool = true) {
        let fwd = lock.withLock { forwarder }
        fwd?.notifyNetworkChange(forceReconnect: forceReconnect)
    }

    public func stop() {
        let fwd: VeryLinkLocalForwarder? = lock.withLock {
            let cur = forwarder
            forwarder = nil
            return cur
        }
        fwd?.stop()
    }

    deinit {
        stop()
    }
}
