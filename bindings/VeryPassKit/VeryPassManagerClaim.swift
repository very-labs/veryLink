import Foundation

/// Lightweight LAN UDP broadcast discovery beacon (`Magic "VLB1"`) for zero-config
/// `vlinkd` lookup on local networks, advertising whether the gateway already has a manager.
public struct VeryPassLANBeacon: Hashable, Sendable, Codable {
    public static let magic = "VLB1"

    public let host: String
    public let port: UInt16
    public let gatewayID: String
    public let claimed: Bool   // false = no vpass manager bound yet -> eligible for first-time claim
    public let label: String

    public init(host: String, port: UInt16, gatewayID: String, claimed: Bool, label: String = "vlinkd") {
        self.host = host
        self.port = port
        self.gatewayID = gatewayID
        self.claimed = claimed
        self.label = label
    }

    /// Encode beacon as `VLB1:<json>` (<= 512 bytes) for LAN UDP broadcast responses.
    public func encode() throws -> Data {
        guard Self.isPrivateLANIPv4(host), port > 0, Self.isValidGatewayID(gatewayID) else {
            throw VeryPassAdminError.invalidInput("invalid LAN beacon fields")
        }
        let json = try JSONEncoder().encode(self)
        var out = Data("\(Self.magic):".utf8)
        out.append(json)
        guard out.count <= 512 else {
            throw VeryPassAdminError.invalidInput("beacon too large")
        }
        return out
    }

    /// Parse & validate a received `VLB1:<json>` LAN UDP broadcast reply.
    /// Strictly rejects non-LAN / Fake-IP hosts and malformed 64-hex gateway IDs.
    public static func decode(_ data: Data) throws -> VeryPassLANBeacon {
        guard data.count > 5, data.count <= 512,
              String(decoding: data.prefix(5), as: UTF8.self) == "\(magic):" else {
            throw VeryPassAdminError.invalidInput("bad beacon magic")
        }
        let b = try JSONDecoder().decode(VeryPassLANBeacon.self, from: data.dropFirst(5))
        guard isPrivateLANIPv4(b.host), b.port > 0, isValidGatewayID(b.gatewayID) else {
            throw VeryPassAdminError.invalidInput("unsafe beacon endpoint or gatewayID")
        }
        return b
    }

    public static func isValidGatewayID(_ id: String) -> Bool {
        id.utf8.count == 64 &&
        id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } &&
        id != String(repeating: "0", count: 64)
    }

    /// Strictly allows RFC 1918 private LAN IPv4 (10/8, 172.16/12, 192.168/16) or 127.0.0.1.
    /// Explicitly rejects public IPs and RFC 2544 / proxy Fake-IP ranges (198.18.0.0/15).
    public static func isPrivateLANIPv4(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        var octets: [UInt8] = []
        for p in parts {
            guard !p.isEmpty, p.count <= 3, let v = UInt8(p), String(v) == p else { return false }
            octets.append(v)
        }
        let a = octets[0], b = octets[1]
        if a == 10 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 192 && b == 168 { return true }
        if a == 127 && b == 0 && octets[2] == 0 && octets[3] == 1 { return true }
        return false
    }
}

/// Safe first-time Manager Bootstrap policy ("Claim Once on Trusted LAN" + immediate Face ID Vault seal).
///
/// Security contract:
/// 1. Only an **unclaimed** (`claimed == false`) gateway on a **private LAN IPv4** may be claimed.
/// 2. Requires a 6-digit local confirmation PIN (printed by `vlinkd` on first boot) so another device
///    on shared Wi-Fi cannot silently hijack manager rights.
/// 3. Immediately seals the newly paired manager identity into `VeryPassAdminVault`
///    (Keychain `.biometryCurrentSet` + ChaCha20-Poly1305) and wipes plaintext on disk.
public enum VeryPassManagerBootstrap {
    public static func canClaim(_ beacon: VeryPassLANBeacon) -> Bool {
        !beacon.claimed &&
        VeryPassLANBeacon.isPrivateLANIPv4(beacon.host) &&
        VeryPassLANBeacon.isValidGatewayID(beacon.gatewayID) &&
        beacon.port > 0
    }

    public static func validateClaimPIN(_ pin: String) -> Bool {
        pin.utf8.count == 6 && pin.utf8.allSatisfy { (48...57).contains($0) }
    }

    /// Seal a newly-claimed manager identity directory directly into the hardware biometric vault
    /// and return a ready-to-use `VeryPassAdminTarget`.
    public static func finalizeClaimAndSeal(
        beacon: VeryPassLANBeacon,
        claimPIN: String,
        pairedAdminHomePath: String,
        vault: VeryPassAdminVault = .shared,
        wipePlaintext: Bool = true
    ) throws -> VeryPassAdminTarget {
        guard canClaim(beacon) else {
            throw VeryPassAdminError.denied
        }
        guard validateClaimPIN(claimPIN) else {
            throw VeryPassAdminError.invalidInput("6-digit claim PIN required")
        }
        try vault.seal(
            adminHomePath: pairedAdminHomePath,
            gatewayID: beacon.gatewayID,
            wipePlaintext: wipePlaintext,
            requireBiometryCurrentSet: true
        )
        return VeryPassAdminTarget(
            host: beacon.host,
            port: beacon.port,
            gatewayID: beacon.gatewayID,
            adminHomePath: pairedAdminHomePath
        )
    }
}
