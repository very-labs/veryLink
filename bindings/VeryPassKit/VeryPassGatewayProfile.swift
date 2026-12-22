import Foundation

/// A remote `vlink-relay` registration synced from `vlinkd` so clients paired on LAN
/// can seamlessly reconnect over 5G / away-from-home networks without re-pairing.
public struct VeryPassRelayEndpoint: Codable, Hashable, Sendable, Identifiable {
    public var id: String { "\(name):\(host):\(port)" }
    public let name: String        // e.g. "primary", "edge"
    public let host: String        // domain or IP, e.g. "relay-a.example.net"
    public let port: UInt16
    public let relayID: String     // 64-hex relay public key
    public let entryRoute: String  // e.g. "home/mobile/entry"

    public init(name: String, host: String, port: UInt16, relayID: String, entryRoute: String) {
        self.name = name
        self.host = host
        self.port = port
        self.relayID = relayID
        self.entryRoute = entryRoute
    }
}

/// Unified gateway profile persisted on the client (LAN direct + synced remote relays).
public struct VeryPassGatewayProfile: Codable, Hashable, Sendable, Identifiable {
    public var id: String { gatewayID }
    public let gatewayID: String
    public let label: String
    public let lanHost: String
    public let lanPort: UInt16
    public let tunnelHost: String?     // optional private tunnel hostname (e.g. "gateway.internal")
    public let tunnelPort: UInt16
    public let relays: [VeryPassRelayEndpoint]
    public let version: Int
    public let syncedAt: Date

    public init(
        gatewayID: String,
        label: String = "NAS-vlinkd",
        lanHost: String,
        lanPort: UInt16 = VeryPassDiscovery.defaultGatewayPort,
        tunnelHost: String? = VeryPassDiscovery.defaultGatewayHost,
        tunnelPort: UInt16 = VeryPassDiscovery.defaultGatewayPort,
        relays: [VeryPassRelayEndpoint] = [],
        version: Int = 1,
        syncedAt: Date = Date()
    ) {
        self.gatewayID = gatewayID
        self.label = label
        self.lanHost = lanHost
        self.lanPort = lanPort
        self.tunnelHost = tunnelHost
        self.tunnelPort = tunnelPort
        self.relays = relays
        self.version = version
        self.syncedAt = syncedAt
    }

    public enum ConnectionRoute: Hashable, Sendable {
        case lan(host: String, port: UInt16)
        case tunnel(host: String, port: UInt16)
        case relay(VeryPassRelayEndpoint)
    }

    /// Ordered connection plan:
    /// - At home (`preferLAN == true`): LAN -> `.vps` private tunnel -> remote relays.
    /// - Away on cellular (`preferLAN == false`): private tunnel host -> remote relays.
    public func orderedRoutes(preferLAN: Bool) -> [ConnectionRoute] {
        var routes: [ConnectionRoute] = []
        if preferLAN && VeryPassLANBeacon.isPrivateLANIPv4(lanHost) && lanPort > 0 {
            routes.append(.lan(host: lanHost, port: lanPort))
        }
        if let th = tunnelHost, !th.isEmpty, tunnelPort > 0 {
            routes.append(.tunnel(host: th, port: tunnelPort))
        }
        for r in relays where !r.host.isEmpty && r.port > 0 && VeryPassLANBeacon.isValidGatewayID(r.relayID) {
            routes.append(.relay(r))
        }
        return routes
    }

    /// Merge updated relay endpoints deduplicating/replacing by `(relayID, name)` so relay host
    /// or route renames cleanly overwrite stale entries instead of leaving duplicates behind.
    public func mergingRelays(_ incoming: [VeryPassRelayEndpoint]) -> VeryPassGatewayProfile {
        var merged = relays
        for item in incoming where !item.host.isEmpty && item.port > 0 && VeryPassLANBeacon.isValidGatewayID(item.relayID) {
            let keyID = item.relayID.lowercased()
            let keyName = item.name.lowercased()
            if let idx = merged.firstIndex(where: {
                $0.relayID.lowercased() == keyID && $0.name.lowercased() == keyName
            }) {
                merged[idx] = item
            } else {
                merged.append(item)
            }
        }
        return VeryPassGatewayProfile(
            gatewayID: gatewayID,
            label: label,
            lanHost: lanHost,
            lanPort: lanPort,
            tunnelHost: tunnelHost,
            tunnelPort: tunnelPort,
            relays: merged,
            version: version + 1,
            syncedAt: Date()
        )
    }

    /// Returns a new profile with updated `lanHost`/`lanPort` (e.g. after mDNS rediscovery on router IP change).
    public func updatingLAN(host: String, port: UInt16) -> VeryPassGatewayProfile {
        VeryPassGatewayProfile(
            gatewayID: gatewayID,
            label: label,
            lanHost: host,
            lanPort: port,
            tunnelHost: tunnelHost,
            tunnelPort: tunnelPort,
            relays: relays,
            version: version + 1,
            syncedAt: Date()
        )
    }

    /// Parse JSON returned by `vlink-mcp` `vlink_gateway_profile` or a gateway sync endpoint.
    public static func parseSyncedJSON(_ data: Data) throws -> VeryPassGatewayProfile {
        struct Wire: Decodable {
            let gateway_id: String
            let label: String?
            let lan_host: String
            let lan_port: UInt16
            let relays: [WireRelay]?
        }
        struct WireRelay: Decodable {
            let name: String
            let host: String
            let port: UInt16
            let relay_id: String
            let entry_route: String
        }
        let w = try JSONDecoder().decode(Wire.self, from: data)
        guard VeryPassLANBeacon.isValidGatewayID(w.gateway_id),
              VeryPassLANBeacon.isPrivateLANIPv4(w.lan_host),
              w.lan_port > 0 else {
            throw VeryPassAdminError.invalidInput("invalid gateway profile")
        }
        let validRelays = (w.relays ?? []).compactMap { r -> VeryPassRelayEndpoint? in
            guard !r.host.isEmpty, r.port > 0, VeryPassLANBeacon.isValidGatewayID(r.relay_id),
                  !r.entry_route.isEmpty else { return nil }
            return VeryPassRelayEndpoint(
                name: r.name, host: r.host, port: r.port,
                relayID: r.relay_id, entryRoute: r.entry_route
            )
        }
        return VeryPassGatewayProfile(
            gatewayID: w.gateway_id,
            label: w.label ?? "NAS-vlinkd",
            lanHost: w.lan_host,
            lanPort: w.lan_port,
            relays: validRelays
        )
    }
}

/// Multi-gateway + multi-relay persistent registry model (JSON-codable, UI-free).
public struct VeryPassGatewayRegistry: Codable, Hashable, Sendable {
    public var profiles: [VeryPassGatewayProfile]
    public var activeGatewayID: String?

    public init(profiles: [VeryPassGatewayProfile] = [], activeGatewayID: String? = nil) {
        self.profiles = profiles
        self.activeGatewayID = activeGatewayID ?? profiles.first?.gatewayID
    }

    public var activeProfile: VeryPassGatewayProfile? {
        if let aid = activeGatewayID, let found = profiles.first(where: { $0.gatewayID == aid }) {
            return found
        }
        return profiles.first
    }

    public mutating func upsert(_ profile: VeryPassGatewayProfile) {
        if let idx = profiles.firstIndex(where: { $0.gatewayID == profile.gatewayID }) {
            profiles[idx] = profile
        } else {
            profiles.append(profile)
        }
        if activeGatewayID == nil { activeGatewayID = profile.gatewayID }
    }

    public mutating func remove(gatewayID: String) {
        profiles.removeAll { $0.gatewayID == gatewayID }
        if activeGatewayID == gatewayID {
            activeGatewayID = profiles.first?.gatewayID
        }
    }

    public mutating func upsertRelay(_ relay: VeryPassRelayEndpoint, gatewayID: String) {
        guard let idx = profiles.firstIndex(where: { $0.gatewayID == gatewayID }) else { return }
        let cur = profiles[idx]
        var list = cur.relays.filter { $0.id != relay.id && $0.name != relay.name }
        list.append(relay)
        profiles[idx] = VeryPassGatewayProfile(
            gatewayID: cur.gatewayID, label: cur.label, lanHost: cur.lanHost, lanPort: cur.lanPort,
            tunnelHost: cur.tunnelHost, tunnelPort: cur.tunnelPort, relays: list,
            version: cur.version + 1, syncedAt: Date()
        )
    }

    public mutating func removeRelay(id: String, gatewayID: String) {
        guard let idx = profiles.firstIndex(where: { $0.gatewayID == gatewayID }) else { return }
        let cur = profiles[idx]
        let list = cur.relays.filter { $0.id != id }
        profiles[idx] = VeryPassGatewayProfile(
            gatewayID: cur.gatewayID, label: cur.label, lanHost: cur.lanHost, lanPort: cur.lanPort,
            tunnelHost: cur.tunnelHost, tunnelPort: cur.tunnelPort, relays: list,
            version: cur.version + 1, syncedAt: Date()
        )
    }
}
