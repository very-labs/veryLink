import Foundation
import VeryPass

public enum SSHTransportMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case veryLinkGateway = "veryLink 网关"
    case veryLinkRelay = "veryLink 单层中继"
    case directTCP = "直连 SSH"

    public var id: String { rawValue }
}

public enum SSHAuthMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case ed25519Key = "Ed25519 密钥"
    case password = "口令认证"

    public var id: String { rawValue }
}

public struct SSHHostProfile: Identifiable, Codable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var username: String
    public var transportMode: SSHTransportMode
    public var authMode: SSHAuthMode

    // Direct TCP fields
    public var host: String
    public var port: UInt16

    // veryLink fields
    public var gatewayID: String
    public var serviceName: String
    public var directHost: String
    public var directPort: UInt16
    public var relayHost: String
    public var relayPort: UInt16
    public var relayID: String
    public var entryRoute: String
    public var extraRelays: [VeryPassRelayEndpoint]

    // Keychain key identifier (for Ed25519 key or password lookup)
    public var keyTag: String

    public init(
        id: UUID = UUID(),
        name: String,
        username: String = "root",
        transportMode: SSHTransportMode = .veryLinkGateway,
        authMode: SSHAuthMode = .ed25519Key,
        host: String = "",
        port: UInt16 = 22,
        gatewayID: String = "",
        serviceName: String = "home/admin/ssh",
        directHost: String = "",
        directPort: UInt16 = 17033,
        relayHost: String = "",
        relayPort: UInt16 = 17021,
        relayID: String = "",
        entryRoute: String = "home/mobile/entry",
        extraRelays: [VeryPassRelayEndpoint] = [],
        keyTag: String = "default-ed25519"
    ) {
        self.id = id
        self.name = name
        self.username = username
        self.transportMode = transportMode
        self.authMode = authMode
        self.host = host
        self.port = port
        self.gatewayID = gatewayID
        self.serviceName = serviceName
        self.directHost = directHost
        self.directPort = directPort
        self.relayHost = relayHost
        self.relayPort = relayPort
        self.relayID = relayID
        self.entryRoute = entryRoute
        self.extraRelays = extraRelays
        self.keyTag = keyTag
    }

    public var subtitle: String {
        switch transportMode {
        case .directTCP:
            return "\(username)@\(host):\(port)"
        case .veryLinkGateway:
            return "\(username) · \(serviceName)"
        case .veryLinkRelay:
            return "\(username) · \(relayHost):\(relayPort) → \(serviceName)"
        }
    }
}
