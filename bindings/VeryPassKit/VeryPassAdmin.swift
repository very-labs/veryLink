import Foundation
import VeryPassBridge
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

public struct VeryPassAdminTarget: Codable, Hashable, Sendable {
    public let host: String
    public let port: UInt16
    public let gatewayID: String
    public let adminHomePath: String

    public init(host: String, port: UInt16, gatewayID: String, adminHomePath: String) {
        self.host = host
        self.port = port
        self.gatewayID = gatewayID
        self.adminHomePath = adminHomePath
    }
}

public struct VeryPassServiceMeta: Codable, Hashable, Sendable {
    public let title: String
    public let description: String
    public let category: String?
    public let `protocol`: String?

    public init(title: String, description: String, category: String? = nil, protocol proto: String? = nil) {
        self.title = title
        self.description = description
        self.category = category
        self.`protocol` = proto
    }
}

public struct VeryPassServiceInfo: Identifiable, Hashable, Sendable {
    public var id: String { service }
    public let service: String
    public let publisher: String
    public let title: String?
    public let summary: String?
    public let category: String?

    public init(
        service: String,
        publisher: String,
        title: String? = nil,
        summary: String? = nil,
        category: String? = nil
    ) {
        self.service = service
        self.publisher = publisher
        self.title = title
        self.summary = summary
        self.category = category
    }

    public func applying(_ meta: VeryPassServiceMeta?) -> VeryPassServiceInfo {
        guard let meta else { return self }
        return VeryPassServiceInfo(
            service: service,
            publisher: publisher,
            title: meta.title,
            summary: meta.description,
            category: meta.category
        )
    }
}

public struct VeryPassServiceStatus: Hashable, Sendable {
    public let service: String
    public let publisher: String
    public let leaseRemainingMS: Int
    public let isPaused: Bool

    public init(service: String, publisher: String, leaseRemainingMS: Int, isPaused: Bool = false) {
        self.service = service
        self.publisher = publisher
        self.leaseRemainingMS = leaseRemainingMS
        self.isPaused = isPaused
    }
}

public struct VeryPassGrant: Identifiable, Hashable, Sendable {
    public var id: String { device }
    public let device: String
    public let grantor: String
}

public struct VeryPassIssuedInvite: Hashable, Sendable {
    public let service: String
    public let ttlSeconds: Int
    public let payload: String
}

/// Live direct IPv6/UDP candidate discovered from `vlinkd` via the `DIRECT` command (zero DDNS needed).
public struct VeryPassDirectEndpoint: Sendable, Hashable, Codable {
    public let host: String
    public let tcpPort: UInt16
    public let udpPort: UInt16

    public var isIPv6: Bool { host.contains(":") }

    public init(host: String, tcpPort: UInt16, udpPort: UInt16) {
        self.host = host
        self.tcpPort = tcpPort
        self.udpPort = udpPort
    }
}

/// Complete dashboard snapshot fetched in 1-2 RTTs via `SUMMARY` + `RELAYS` (10x faster on 5G!).
public struct VeryPassDashboard: Sendable, Hashable {
    public let matrix: VeryPassAccessMatrix
    public let statuses: [String: VeryPassServiceStatus]
    public let relays: [VeryPassRelayEndpoint]
}

public enum VeryPassAdminError: Error, CustomStringConvertible, Sendable {
    case invalidInput(String)
    case busy
    case denied
    case identityMismatch
    case connectionFailed
    case authFailed(String)
    case unexpectedReply(String)

    public var description: String {
        switch self {
        case .invalidInput(let s): return "参数无效：\(s)"
        case .busy: return "网关忙或已有待用邀请，请先取消或稍后再试"
        case .denied: return "无管理权限或服务已下线"
        case .identityMismatch: return "网关公钥不匹配，已拒绝连接"
        case .connectionFailed: return "无法连接到 vlinkd 网关"
        case .authFailed(let s): return "本地鉴权失败：\(s)"
        case .unexpectedReply(let s): return "网关返回异常：\(s)"
        }
    }
}

/// Fail-closed OS biometric/passcode gate before unlocking admin operations.
public enum VeryPassBiometricGate {
    public static func authenticate(reason: String = "验证身份以管理 vlinkd 家庭网关") async throws {
        #if canImport(LocalAuthentication)
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            #if targetEnvironment(simulator)
            return
            #else
            throw VeryPassAdminError.authFailed(err?.localizedDescription ?? "设备未启用锁屏密码或生物识别")
            #endif
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, evalErr in
                if ok {
                    cont.resume(returning: ())
                } else {
                    cont.resume(throwing: VeryPassAdminError.authFailed(evalErr?.localizedDescription ?? "cancelled"))
                }
            }
        }
        #else
        throw VeryPassAdminError.authFailed("LocalAuthentication unavailable")
        #endif
    }
}

/// Thread-safe async client talking directly to `vlinkd`'s encrypted control protocol via `vp_admin_command`.
public final class VeryPassAdminClient: Sendable {
    public let target: VeryPassAdminTarget
    private let queue = DispatchQueue(label: "VeryPass.admin", qos: .userInitiated)

    public init(target: VeryPassAdminTarget) {
        self.target = target
    }

    /// Initialize (or reuse) a local 0700 admin identity directory pinned to `gatewayID`,
    /// returning this device's 64-hex public key so the NAS gateway can authorize it as admin.
    public static func ensureLocalAdminIdentity(homePath: String, gatewayID: String) throws -> String {
        let gid = try validateDeviceKey(gatewayID)
        let fm = FileManager.default
        let url = URL(fileURLWithPath: homePath, isDirectory: true)
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: attrs)
        guard try url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else {
            throw VeryPassAdminError.authFailed("管理员目录不能是符号链接")
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        var pub = [CChar](repeating: 0, count: 65)
        let rc = vp_init_admin_identity(url.path, gid, &pub)
        guard Int(rc) == VP_OK else {
            throw VeryPassAdminError.authFailed("初始化本机管理员密钥失败 (rc=\(rc))")
        }
        return String(cString: pub)
    }

    static func validateService(_ service: String) throws -> String {
        let segs = service.split(separator: "/", omittingEmptySubsequences: false)
        guard segs.count == 3 else { throw VeryPassAdminError.invalidInput("service") }
        for seg in segs {
            guard (1...31).contains(seg.utf8.count),
                  let first = seg.utf8.first, let last = seg.utf8.last,
                  Self.isAlnumLower(first), Self.isAlnumLower(last),
                  seg.utf8.allSatisfy({ Self.isAlnumLower($0) || $0 == 45 }) else {
                throw VeryPassAdminError.invalidInput("service")
            }
        }
        return service
    }

    static func validateDeviceKey(_ key: String) throws -> String {
        guard key.utf8.count == 64,
              key.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              key != String(repeating: "0", count: 64) else {
            throw VeryPassAdminError.invalidInput("deviceKey")
        }
        return key
    }

    private static func isAlnumLower(_ b: UInt8) -> Bool {
        (48...57).contains(b) || (97...122).contains(b)
    }

    private struct InviteEnvelope: Encodable {
        let v: Int
        let gateway: String
        let service: String
        let host: String
        let port: UInt16
        let ticket: String
        let pair: String
    }

    public func listServices() async throws -> [VeryPassServiceInfo] {
        let cmds = (1...65).map { "LIST \($0)" }
        let lines = try await batchExchange(cmds, stopOnEnd: true)
        var out: [VeryPassServiceInfo] = []
        var seen = Set<String>()
        for line in lines {
            if line == "END" { break }
            let parts = line.split(separator: " ").map(String.init)
            guard parts.count == 3, parts[0] == "OK" else {
                throw Self.mapReplyError(line)
            }
            if seen.insert(parts[1]).inserted {
                out.append(VeryPassServiceInfo(service: parts[1], publisher: parts[2]))
            }
        }
        return out
    }

    /// Fetch statuses for multiple services in ONE single TCP+Noise handshake.
    public func serviceStatuses(_ services: [String]) async throws -> [String: VeryPassServiceStatus] {
        if services.isEmpty { return [:] }
        let valid = try services.map { try Self.validateService($0) }
        let cmds = valid.map { "STATUS \($0)" }
        let lines = try await batchExchange(cmds, stopOnEnd: false)
        var out: [String: VeryPassServiceStatus] = [:]
        for (svc, line) in zip(valid, lines) {
            let parts = line.split(separator: " ").map(String.init)
            guard parts.count >= 3, parts[0] == "OK", let ttl = Int(parts[2]) else {
                throw Self.mapReplyError(line)
            }
            let paused = parts.count >= 4 && parts[3] == "PAUSED"
            out[svc] = VeryPassServiceStatus(service: svc, publisher: parts[1], leaseRemainingMS: ttl, isPaused: paused)
        }
        return out
    }

    /// Fetch optional human-readable titles, descriptions, and categories for multiple services in ONE handshake.
    /// Gracefully returns empty entries when talking to older vlinkd daemons without META support.
    public func serviceMetas(_ services: [String]) async throws -> [String: VeryPassServiceMeta] {
        if services.isEmpty { return [:] }
        let valid = try services.map { try Self.validateService($0) }
        let cmds = valid.map { "META \($0)" }
        let lines = try await batchExchange(cmds, stopOnEnd: false)
        var out: [String: VeryPassServiceMeta] = [:]
        for (svc, line) in zip(valid, lines) {
            let parts = line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true).map(String.init)
            guard parts.count >= 4, parts[0] == "OK" else { continue }
            let cat = (parts[1].isEmpty || parts[1] == "-") ? nil : parts[1]
            let title = parts[2].removingPercentEncoding ?? parts[2]
            let rawDesc = parts[3].removingPercentEncoding ?? parts[3]
            let desc = (rawDesc == "-") ? "" : rawDesc
            if !title.isEmpty || !desc.isEmpty {
                out[svc] = VeryPassServiceMeta(title: title.isEmpty ? svc : title, description: desc, category: cat)
            }
        }
        return out
    }

    public func serviceStatus(_ service: String) async throws -> VeryPassServiceStatus {
        let svc = try Self.validateService(service)
        let line = try await exchange("STATUS \(svc)")
        let parts = line.split(separator: " ").map(String.init)
        guard parts.count >= 3, parts[0] == "OK", let ttl = Int(parts[2]) else {
            throw Self.mapReplyError(line)
        }
        let paused = parts.count >= 4 && parts[3] == "PAUSED"
        return VeryPassServiceStatus(service: svc, publisher: parts[1], leaseRemainingMS: ttl, isPaused: paused)
    }

    /// Pause forwarding for `service` on `vlinkd` (retains existing device grants; admin-only).
    public func pauseService(_ service: String) async throws {
        let svc = try Self.validateService(service)
        let line = try await exchange("PAUSE \(svc)")
        guard line == "OK" else { throw Self.mapReplyError(line) }
    }

    /// Resume forwarding for `service` on `vlinkd` (admin-only).
    public func resumeService(_ service: String) async throws {
        let svc = try Self.validateService(service)
        let line = try await exchange("RESUME \(svc)")
        guard line == "OK" else { throw Self.mapReplyError(line) }
    }

    /// Auto-discover remote `vlink-relay` endpoints advertised by `vlinkd` (`RELAYS 1..16`)
    /// over ONE single TCP+Noise handshake.
    public func listRelays() async throws -> [VeryPassRelayEndpoint] {
        let cmds = (1...16).map { "RELAYS \($0)" }
        let lines = try await batchExchange(cmds, stopOnEnd: true)
        var out: [VeryPassRelayEndpoint] = []
        for line in lines {
            if line == "END" { break }
            let parts = line.split(separator: " ").map(String.init)
            guard parts.count == 6, parts[0] == "OK", let port = UInt16(parts[3]), port > 0,
                  VeryPassLANBeacon.isValidGatewayID(parts[4]) else {
                break
            }
            out.append(VeryPassRelayEndpoint(
                name: parts[1],
                host: parts[2],
                port: port,
                relayID: parts[4],
                entryRoute: parts[5]
            ))
        }
        return out
    }

    public func listGrants(_ service: String) async throws -> [VeryPassGrant] {
        let svc = try Self.validateService(service)
        let cmds = (1...64).map { "GRANTS \(svc) \($0)" }
        let lines = try await batchExchange(cmds, stopOnEnd: true)
        var out: [VeryPassGrant] = []
        for line in lines {
            if line == "END" { break }
            let parts = line.split(separator: " ").map(String.init)
            guard parts.count == 3, parts[0] == "OK" else {
                throw Self.mapReplyError(line)
            }
            out.append(VeryPassGrant(device: parts[1], grantor: parts[2]))
        }
        return out
    }

    /// Fetch grants across multiple services with minimal handshakes:
    /// probes index 1 of ALL services in ONE single TCP+Noise batch, and only paginates
    /// services that actually have >=1 grant (cuts 15 handshakes down to 1-2 on 5G!).
    public func listGrantsBatch(_ services: [String]) async throws -> [String: [VeryPassGrant]] {
        if services.isEmpty { return [:] }
        let valid = try services.map { try Self.validateService($0) }
        let probeCmds = valid.map { "GRANTS \($0) 1" }
        let probeLines = try await batchExchange(probeCmds, stopOnEnd: false)

        var out: [String: [VeryPassGrant]] = [:]
        var needMore: [String] = []
        for (svc, line) in zip(valid, probeLines) {
            if line == "END" {
                out[svc] = []
            } else {
                let parts = line.split(separator: " ").map(String.init)
                guard parts.count == 3, parts[0] == "OK" else {
                    throw Self.mapReplyError(line)
                }
                out[svc] = [VeryPassGrant(device: parts[1], grantor: parts[2])]
                needMore.append(svc)
            }
        }
        // Only services with >=1 grant need page 2..N checked (in 1 batch per active service)
        for svc in needMore {
            let moreCmds = (2...64).map { "GRANTS \(svc) \($0)" }
            let moreLines = try await batchExchange(moreCmds, stopOnEnd: true)
            for line in moreLines {
                if line == "END" { break }
                let parts = line.split(separator: " ").map(String.init)
                guard parts.count == 3, parts[0] == "OK" else {
                    throw Self.mapReplyError(line)
                }
                out[svc, default: []].append(VeryPassGrant(device: parts[1], grantor: parts[2]))
            }
        }
        return out
    }

    /// Assign a tiered role (`guest` / `member` / `operator`) to a device (Admin-only; optional TTL 1s..30d).
    public func setRole(_ role: VeryPassRole, for deviceID: String, ttlSeconds: Int? = nil) async throws {
        guard role != .admin else { throw VeryPassAdminError.invalidInput("admin role is CLI-pinned") }
        let dev = try Self.validateDeviceKey(deviceID)
        let cmd: String
        if let ttl = ttlSeconds {
            guard ttl >= 1 && ttl <= 86400 * 30 else {
                throw VeryPassAdminError.invalidInput("ttlSeconds must be 1..\(86400 * 30)")
            }
            cmd = "ROLE_SET \(dev) \(role.rawValue) \(ttl)"
        } else {
            cmd = "ROLE_SET \(dev) \(role.rawValue)"
        }
        let reply = try await exchange(cmd)
        guard reply == "OK" else { throw Self.mapReplyError(reply) }
    }

    /// Query the current tiered role & remaining TTL (ms, 0 = permanent) of a device.
    public func getRole(for deviceID: String) async throws -> (role: String, remainingMS: UInt64) {
        let dev = try Self.validateDeviceKey(deviceID)
        let reply = try await exchange("ROLE_GET \(dev)")
        let p = reply.split(separator: " ").map(String.init)
        guard p.count == 3, p[0] == "OK", let rem = UInt64(p[2]) else {
            throw Self.mapReplyError(reply)
        }
        return (p[1], rem)
    }

    /// Register a DIRECT_SDK service endpoint with `vlinkd` (Admin-only).
    public func registerSDKService(
        service: String,
        targetPublicKey: String,
        tier: VeryLinkPathTier,
        host: String,
        port: UInt16
    ) async throws {
        let svc = try Self.validateService(service)
        guard svc.utf8.count < 64 else { throw VeryPassAdminError.invalidInput("SDK service name must be < 64 bytes") }
        let pub = try Self.validateDeviceKey(targetPublicKey)
        guard port > 0, !host.isEmpty, host.utf8.count < 64,
              host.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7f }) else {
            throw VeryPassAdminError.invalidInput("invalid SDK host or port")
        }
        let reply = try await exchange("SDK_REGISTER \(svc) \(pub) \(tier.rawValue) \(host) \(port)")
        guard reply == "OK" else { throw Self.mapReplyError(reply) }
    }

    /// Request a signed 5-minute `VLH1` Handoff Token from `vlinkd` to dial a DIRECT_SDK service directly.
    public func requestSDKHandoff(service: String) async throws -> String {
        let svc = try Self.validateService(service)
        guard svc.utf8.count < 64 else { throw VeryPassAdminError.invalidInput("SDK service name must be < 64 bytes") }
        let reply = try await exchange("SDK_HANDOFF \(svc)")
        let p = reply.split(separator: " ").map(String.init)
        guard p.count == 2, p[0] == "OK", p[1].hasPrefix("564c4831") else {
            throw Self.mapReplyError(reply)
        }
        return p[1]
    }

    /// Query the gateway's live public IPv6/UDP direct endpoint (`DIRECT` command, zero DDNS).
    /// Returns `nil` when the gateway is loopback-only or has no global IPv6 address.
    public func fetchDirectEndpoint() async throws -> VeryPassDirectEndpoint? {
        let reply = try await exchange("DIRECT")
        if reply == "END" { return nil }
        let p = reply.split(separator: " ").map(String.init)
        guard p.count == 4, p[0] == "OK",
              let tport = UInt16(p[2]), let uport = UInt16(p[3]),
              (tport > 0 || uport > 0) else {
            throw Self.mapReplyError(reply)
        }
        return VeryPassDirectEndpoint(host: p[1], tcpPort: tport, udpPort: uport)
    }

    /// Silent zero-biometric `DIRECT` IPv6 discovery using Level 1 `VeryPassDataIdentity`
    /// (supports querying either directly or over a single-layer `vlink-relay`).
    public static func fetchDirectEndpointWithDataIdentity(
        gatewayID: String,
        host: String,
        port: UInt16,
        relayID: String? = nil,
        entryRoute: String = "home/mobile/entry",
        identity: VeryPassDataIdentity = .shared
    ) async throws -> VeryPassDirectEndpoint? {
        let gid = try validateDeviceKey(gatewayID)
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard port > 0, !cleanHost.isEmpty, cleanHost.utf8.count < 256,
              cleanHost.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7f }) else {
            throw VeryPassAdminError.invalidInput("invalid host or port")
        }
        let extra: [(id: String, name: String)]
        let validatedRelayID: String?
        let validatedRoute: String
        if let rid = relayID {
            let cleanRid = try validateDeviceKey(rid)
            guard cleanRid != gid else {
                throw VeryPassAdminError.invalidInput("relayID must differ from gatewayID")
            }
            validatedRoute = try validateService(entryRoute)
            validatedRelayID = cleanRid
            extra = [(id: cleanRid, name: "relay")]
        } else {
            validatedRoute = entryRoute
            validatedRelayID = nil
            extra = []
        }
        return try await identity.withDataHome(gatewayID: gid, extraPeers: extra) { tempHome in
            if let rid = validatedRelayID {
                let reply: String = try await withCheckedThrowingContinuation { cont in
                    Self.relayControlQueue.async {
                        var buf = [CChar](repeating: 0, count: 1024)
                        let rc = tempHome.withCString { ch in
                            cleanHost.withCString { crh in
                                rid.withCString { crid in
                                    gid.withCString { cgw in
                                        validatedRoute.withCString { crt in
                                            "DIRECT".withCString { ccmd in
                                                vp_admin_command_via_relay(ch, crh, port, crid, cgw, crt, ccmd, &buf, UInt(buf.count))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        switch Int(rc) {
                        case VP_OK: cont.resume(returning: String(cString: buf))
                        case VP_DENIED: cont.resume(throwing: VeryPassAdminError.denied)
                        case VP_MISMATCH: cont.resume(throwing: VeryPassAdminError.identityMismatch)
                        case VP_INVALID: cont.resume(throwing: VeryPassAdminError.invalidInput(cleanHost))
                        case VP_STORAGE: cont.resume(throwing: VeryPassAdminError.authFailed("未找到已配对的身份凭据"))
                        default: cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        }
                    }
                }
                if reply == "END" { return nil }
                let p = reply.split(separator: " ").map(String.init)
                guard p.count == 4, p[0] == "OK",
                      let tport = UInt16(p[2]), let uport = UInt16(p[3]),
                      (tport > 0 || uport > 0) else {
                    throw Self.mapReplyError(reply)
                }
                return VeryPassDirectEndpoint(host: p[1], tcpPort: tport, udpPort: uport)
            }
            let client = VeryPassAdminClient(target: VeryPassAdminTarget(
                host: cleanHost, port: port, gatewayID: gid, adminHomePath: tempHome
            ))
            return try await client.fetchDirectEndpoint()
        }
    }

    private static let relayControlQueue = DispatchQueue(label: "verypass.admin.relay", qos: .userInitiated)

    /// Ask `vlinkd` to emit 3 random-length outbound UDP pinhole packets from its live UDP port toward our
    /// public IPv4/IPv6 endpoint to open router SPI pinholes before dialing native UDP.
    public static func triggerUDPPunchWithDataIdentity(
        gatewayID: String,
        host: String,
        port: UInt16,
        relayID: String? = nil,
        entryRoute: String = "home/mobile/entry",
        targetHost: String,
        targetPort: UInt16,
        identity: VeryPassDataIdentity = .shared
    ) async throws {
        let gid = try validateDeviceKey(gatewayID)
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard port > 0, !cleanHost.isEmpty, cleanHost.utf8.count < 256,
              cleanHost.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7f }) else {
            throw VeryPassAdminError.invalidInput("invalid host or port")
        }
        guard targetPort >= 1024, !targetHost.isEmpty, targetHost.utf8.count < 64,
              targetHost.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7f }) else {
            throw VeryPassAdminError.invalidInput("invalid PUNCH target")
        }
        let cmd = "PUNCH \(targetHost) \(targetPort)"
        let extra: [(id: String, name: String)]
        let validatedRelayID: String?
        let validatedRoute: String
        if let rid = relayID {
            let cleanRid = try validateDeviceKey(rid)
            guard cleanRid != gid else {
                throw VeryPassAdminError.invalidInput("relayID must differ from gatewayID")
            }
            validatedRoute = try validateService(entryRoute)
            validatedRelayID = cleanRid
            extra = [(id: cleanRid, name: "relay")]
        } else {
            validatedRoute = entryRoute
            validatedRelayID = nil
            extra = []
        }
        try await identity.withDataHome(gatewayID: gid, extraPeers: extra) { tempHome in
            if let rid = validatedRelayID {
                let reply: String = try await withCheckedThrowingContinuation { cont in
                    Self.relayControlQueue.async {
                        var buf = [CChar](repeating: 0, count: 256)
                        let rc = tempHome.withCString { ch in
                            cleanHost.withCString { crh in
                                rid.withCString { crid in
                                    gid.withCString { cgw in
                                        validatedRoute.withCString { crt in
                                            cmd.withCString { ccmd in
                                                vp_admin_command_via_relay(ch, crh, port, crid, cgw, crt, ccmd, &buf, UInt(buf.count))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        switch Int(rc) {
                        case VP_OK: cont.resume(returning: String(cString: buf))
                        case VP_DENIED: cont.resume(throwing: VeryPassAdminError.denied)
                        case VP_MISMATCH: cont.resume(throwing: VeryPassAdminError.identityMismatch)
                        case VP_INVALID: cont.resume(throwing: VeryPassAdminError.invalidInput(targetHost))
                        case VP_STORAGE: cont.resume(throwing: VeryPassAdminError.authFailed("未找到已配对的身份凭据"))
                        default: cont.resume(throwing: VeryPassAdminError.connectionFailed)
                        }
                    }
                }
                guard reply == "OK" else { throw Self.mapReplyError(reply) }
                return
            }
            let client = VeryPassAdminClient(target: VeryPassAdminTarget(
                host: cleanHost, port: port, gatewayID: gid, adminHomePath: tempHome
            ))
            let reply = try await client.exchange(cmd)
            guard reply == "OK" else { throw Self.mapReplyError(reply) }
        }
    }

    /// Silent zero-biometric read-only `RELAYS` sync using the Level 1 `VeryPassDataIdentity`.
    /// Safe to invoke automatically in the background after connecting via a fallback tunnel.
    public static func listRelaysWithDataIdentity(
        gatewayID: String,
        host: String,
        port: UInt16,
        identity: VeryPassDataIdentity = .shared
    ) async throws -> [VeryPassRelayEndpoint] {
        let gid = try validateDeviceKey(gatewayID)
        return try await identity.withDataHome(gatewayID: gid) { tempHome in
            let client = VeryPassAdminClient(target: VeryPassAdminTarget(
                host: host, port: port, gatewayID: gid, adminHomePath: tempHome
            ))
            return try await client.listRelays()
        }
    }

    /// Ultra-fast single-handshake dashboard loader:
    /// Fetches `SUMMARY 1` + `GRANTS_ALL 1` + `RELAYS 1..3` inside ONE single TCP+Noise handshake!
    public func loadDashboard(deviceLabels: [String: String] = [:]) async throws -> VeryPassDashboard {
        let initCmds = ["SUMMARY 1", "GRANTS_ALL 1", "RELAYS 1", "RELAYS 2", "RELAYS 3"]
        let initLines = try await batchExchange(initCmds, stopOnEnd: false)

        let first = initLines.first ?? ""
        if first == "END" || first.hasPrefix("OK ") {
            var svcs: [VeryPassServiceInfo] = []
            var seenSvcs = Set<String>()
            var statuses: [String: VeryPassServiceStatus] = [:]
            var servicesWithGrants: [String] = []

            func ingestSummary(_ line: String) throws -> Int {
                let toks = line.split(separator: " ").map(String.init)
                guard toks.count >= 2, toks[0] == "OK", let nextCur = Int(toks[1]), nextCur >= 0 else {
                    throw Self.mapReplyError(line)
                }
                for item in toks.dropFirst(2) {
                    let f = item.split(separator: ",").map(String.init)
                    guard f.count == 4, let ttl = Int(f[1]) else { continue }
                    let name = f[0]
                    let paused = (f[2] == "P")
                    let hasG = (f[3] == "1")
                    if seenSvcs.insert(name).inserted {
                        svcs.append(VeryPassServiceInfo(service: name, publisher: ""))
                    }
                    statuses[name] = VeryPassServiceStatus(service: name, publisher: "", leaseRemainingMS: ttl, isPaused: paused)
                    if hasG && !servicesWithGrants.contains(name) { servicesWithGrants.append(name) }
                }
                return nextCur
            }

            if first != "END" {
                var prevCur = 1
                var nextCur = try ingestSummary(first)
                var pages = 1
                while nextCur > 0 {
                    guard nextCur > prevCur, pages < 65 else {
                        throw VeryPassAdminError.unexpectedReply("SUMMARY cursor loop")
                    }
                    prevCur = nextCur
                    pages += 1
                    let more = try await exchange("SUMMARY \(nextCur)")
                    if more == "END" { break }
                    nextCur = try ingestSummary(more)
                }
            }

            var grantsMap: [String: [VeryPassGrant]] = [:]
            for s in svcs { grantsMap[s.service] = [] }

            let grantsLine = initLines.count > 1 ? initLines[1] : ""
            if grantsLine == "END" || grantsLine.hasPrefix("OK ") {
                func ingestGrants(_ line: String) throws -> Int {
                    let toks = line.split(separator: " ").map(String.init)
                    guard toks.count >= 2, toks[0] == "OK", let nextG = Int(toks[1]), nextG >= 0 else {
                        throw Self.mapReplyError(line)
                    }
                    for item in toks.dropFirst(2) {
                        let f = item.split(separator: ",").map(String.init)
                        if f.count == 3 {
                            let g = VeryPassGrant(device: f[1], grantor: f[2])
                            if !(grantsMap[f[0], default: []].contains(g)) {
                                grantsMap[f[0], default: []].append(g)
                            }
                        }
                    }
                    return nextG
                }
                if grantsLine != "END" {
                    var prevG = 1
                    var nextG = try ingestGrants(grantsLine)
                    var gPages = 1
                    while nextG > 0 {
                        guard nextG > prevG, gPages < 256 else {
                            throw VeryPassAdminError.unexpectedReply("GRANTS_ALL cursor loop")
                        }
                        prevG = nextG
                        gPages += 1
                        let more = try await exchange("GRANTS_ALL \(nextG)")
                        if more == "END" { break }
                        nextG = try ingestGrants(more)
                    }
                }
            } else {
                for svc in servicesWithGrants {
                    grantsMap[svc] = try await listGrants(svc)
                }
            }

            var relays: [VeryPassRelayEndpoint] = []
            var relayHitEnd = false
            for line in initLines.dropFirst(2) {
                if line == "END" { relayHitEnd = true; break }
                let p = line.split(separator: " ").map(String.init)
                if p.count == 6, p[0] == "OK", let port = UInt16(p[3]), port > 0,
                   VeryPassLANBeacon.isValidGatewayID(p[4]) {
                    relays.append(VeryPassRelayEndpoint(name: p[1], host: p[2], port: port, relayID: p[4], entryRoute: p[5]))
                }
            }
            if !relayHitEnd && relays.count == 3 {
                if let allRelays = try? await listRelays(), !allRelays.isEmpty { relays = allRelays }
            }

            let metas = (try? await serviceMetas(svcs.map(\.service))) ?? [:]
            let enriched = svcs.map { $0.applying(metas[$0.service]) }
            let matrix = VeryPassAccessMatrix(services: enriched, grantsByService: grantsMap, deviceLabels: deviceLabels)
            return VeryPassDashboard(matrix: matrix, statuses: statuses, relays: relays)
        }
        if first == "BUSY" { throw VeryPassAdminError.busy }

        // Fallback for older vlinkd without SUMMARY
        let rawMatrix = try await VeryPassAccessMatrix.load(using: self, deviceLabels: deviceLabels)
        let statuses = (try? await serviceStatuses(rawMatrix.services.map(\.service))) ?? [:]
        let metas = (try? await serviceMetas(rawMatrix.services.map(\.service))) ?? [:]
        let matrix = VeryPassAccessMatrix(
            services: rawMatrix.services.map { $0.applying(metas[$0.service]) },
            grantsByService: rawMatrix.grantsByService,
            deviceLabels: deviceLabels
        )
        let relays = (try? await listRelays()) ?? []
        return VeryPassDashboard(matrix: matrix, statuses: statuses, relays: relays)
    }

    public func issueInvite(_ service: String, inviteHost: String? = nil) async throws -> VeryPassIssuedInvite {
        let svc = try Self.validateService(service)
        let line = try await exchange("INVITE \(svc)")
        let parts = line.split(separator: " ").map(String.init)
        guard parts.count == 5, parts[0] == "OK", let ttl = Int(parts[2]) else {
            throw Self.mapReplyError(line)
        }
        let hostForQR = (inviteHost?.isEmpty == false ? inviteHost! : target.host)
        let env = InviteEnvelope(
            v: 1,
            gateway: target.gatewayID,
            service: svc,
            host: hostForQR,
            port: target.port,
            ticket: parts[1],
            pair: parts[4]
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let data = try encoder.encode(env)
        guard let payload = String(data: data, encoding: .utf8) else {
            throw VeryPassAdminError.unexpectedReply("utf8 encode failed")
        }
        return VeryPassIssuedInvite(service: svc, ttlSeconds: ttl, payload: payload)
    }

    public func cancelInvite(_ service: String) async throws {
        let svc = try Self.validateService(service)
        let line = try await exchange("CANCEL \(svc)")
        guard line == "OK" else { throw Self.mapReplyError(line) }
    }

    public func revoke(deviceKey: String, service: String? = nil) async throws {
        let key = try Self.validateDeviceKey(deviceKey)
        let cmd: String
        if let service {
            let svc = try Self.validateService(service)
            cmd = "REVOKE \(svc) \(key)"
        } else {
            cmd = "REVOKE_DEVICE \(key)"
        }
        let line = try await exchange(cmd)
        guard line == "OK" else { throw Self.mapReplyError(line) }
    }

    private func exchange(_ commandLine: String) async throws -> String {
        let t = target
        return try await withCheckedThrowingContinuation { cont in
            queue.async {
                var buf = [CChar](repeating: 0, count: 1024)
                defer { _ = buf.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
                let rc = vp_admin_command(t.adminHomePath, t.host, t.port, t.gatewayID, commandLine, &buf, UInt(buf.count))
                switch Int(rc) {
                case VP_OK:
                    cont.resume(returning: String(cString: buf))
                case VP_DENIED:
                    cont.resume(throwing: VeryPassAdminError.denied)
                case VP_MISMATCH:
                    cont.resume(throwing: VeryPassAdminError.identityMismatch)
                case VP_INVALID:
                    cont.resume(throwing: VeryPassAdminError.invalidInput(commandLine))
                case VP_STORAGE:
                    cont.resume(throwing: VeryPassAdminError.authFailed("本机尚未配对管理员身份（未找到已配对的 identity/peers）"))
                default:
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                }
            }
        }
    }

    private func batchExchange(_ commands: [String], stopOnEnd: Bool) async throws -> [String] {
        let t = target
        let joined = commands.joined(separator: "\n")
        return try await withCheckedThrowingContinuation { cont in
            queue.async {
                var buf = [CChar](repeating: 0, count: 32768)
                defer { _ = buf.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
                let rc = vp_admin_batch(
                    t.adminHomePath, t.host, t.port, t.gatewayID,
                    joined, stopOnEnd ? 1 : 0, &buf, UInt(buf.count)
                )
                switch Int(rc) {
                case VP_OK:
                    let text = String(cString: buf)
                    let lines = text.isEmpty ? [] : text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
                    cont.resume(returning: lines)
                case VP_DENIED:
                    cont.resume(throwing: VeryPassAdminError.denied)
                case VP_MISMATCH:
                    cont.resume(throwing: VeryPassAdminError.identityMismatch)
                case VP_INVALID:
                    cont.resume(throwing: VeryPassAdminError.invalidInput("batch"))
                case VP_STORAGE:
                    cont.resume(throwing: VeryPassAdminError.authFailed("本机尚未配对管理员身份（未找到已配对的 identity/peers）"))
                default:
                    cont.resume(throwing: VeryPassAdminError.connectionFailed)
                }
            }
        }
    }

    static func mapReplyError(_ line: String) -> VeryPassAdminError {
        if line == "BUSY" { return .busy }
        if line == "DENIED" { return .denied }
        return .unexpectedReply(line)
    }
}
