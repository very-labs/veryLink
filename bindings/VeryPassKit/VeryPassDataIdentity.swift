import CryptoKit
import Foundation
import Security
import VeryPassBridge

/// Tiered authorization role enforced by `vlinkd` (`roles_v2` + CLI-pinned admins).
public enum VeryPassRole: String, Sendable, Codable, CaseIterable {
    /// Level 0: Scoped subset of services, optional TTL expiration, zero control-plane verbs.
    case guest
    /// Level 1: Normal data-plane key (zero Face ID prompts), authorized services only, zero admin verbs.
    case member
    /// Level 2: Read-only summary + PAUSE/RESUME non-protected services; cannot revoke devices or edit admins.
    case operatorRole = "operator"
    /// Level 3: Full control plane (CLI-pinned admin key locked behind Face ID `VeryPassAdminVault`).
    case admin
}

/// Level 1 Data-Plane Identity Store (physically separated from `VeryPassAdminVault`).
///
/// Key differences vs `VeryPassAdminVault`:
/// - Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with **NO `.biometryCurrentSet`** ->
///   normal app connections (media playback, 5G handovers, background resume) connect silently with
///   **ZERO Face ID prompts**.
/// - Serializes all Keychain + disk I/O on a dedicated queue (never blocks Swift Concurrency pool).
/// - Excludes sealed storage from iCloud backups (`isExcludedFromBackup = true`) so device-only KEK
///   and ciphertext never diverge across device migrations.
public final class VeryPassDataIdentity: @unchecked Sendable {
    public static let shared = VeryPassDataIdentity()
    public static let veryFamilyAppGroup = "group.com.veryfamily.verypass"
    public static let veryFamilyKeychainGroup = "com.veryfamily.verypass"

    private let serviceName: String
    private let accessGroup: String?
    private let storageRoot: URL
    private let ioQueue = DispatchQueue(label: "VeryPass.data-identity.io", qos: .userInitiated)

    public init(
        serviceName: String = "com.verylink.verypass.data-identity",
        storageRoot: URL? = nil,
        appGroup: String? = nil,
        accessGroup: String? = nil
    ) {
        self.serviceName = serviceName
        self.accessGroup = accessGroup
        if let storageRoot {
            self.storageRoot = storageRoot
        } else if let appGroup,
                  let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            self.storageRoot = container.appendingPathComponent("VeryPassDataIdentity", isDirectory: true)
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.storageRoot = base.appendingPathComponent("VeryPassDataIdentity", isDirectory: true)
        }
    }

    /// Shared family Data Key store backed entirely by Keychain Access Group (`<team>.com.veryfamily.verypass`)
    /// so all first-party family apps on the same Apple Team share one Level 1 Data Key without needing a new App Group profile.
    public static func veryFamily(teamPrefix: String? = nil) -> VeryPassDataIdentity {
        let kcGroup = teamPrefix.map { "\($0).\(veryFamilyKeychainGroup)" }
        return VeryPassDataIdentity(
            serviceName: "com.veryfamily.verypass.data-identity",
            accessGroup: kcGroup
        )
    }

    /// One-shot migration: if this shared store lacks a Data Key for `gatewayID` while `legacy` already holds one,
    /// re-seals the existing identity into this store so previously paired apps keep working seamlessly.
    public func migrateIfNeeded(from legacy: VeryPassDataIdentity, gatewayID: String) async {
        guard !hasDataIdentity(gatewayID: gatewayID), legacy.hasDataIdentity(gatewayID: gatewayID) else { return }
        let pub = try? legacy.publicKey(gatewayID: gatewayID)
        _ = try? await legacy.withDataHome(gatewayID: gatewayID) { tempHome in
            try self.sealDataDirectory(homePath: tempHome, gatewayID: gatewayID, devicePub: pub)
        }
    }

    public func hasDataIdentity(gatewayID: String) -> Bool {
        ioQueue.sync {
            guard let gid = try? VeryPassAdminClient.validateDeviceKey(gatewayID) else { return false }
            return hasBundleLocked(gatewayID: gid)
        }
    }

    /// Creates (if absent) or returns the 64-hex public key of this device's Level 1 Data Key for `gatewayID`.
    public func ensureDataIdentity(gatewayID: String) throws -> String {
        try ioQueue.sync {
            let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
            if hasBundleLocked(gatewayID: gid) {
                return try readPublicKeyLocked(gatewayID: gid)
            }
            let fm = FileManager.default
            let tempDir = fm.temporaryDirectory.appendingPathComponent("vp-data-init-\(UUID().uuidString)", isDirectory: true)
            var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
            #if os(iOS)
            attrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
            #endif
            try fm.createDirectory(at: tempDir, withIntermediateDirectories: true, attributes: attrs)
            defer {
                Self.secureRemove(tempDir.appendingPathComponent("identity"))
                Self.secureRemove(tempDir.appendingPathComponent("peers"))
                try? fm.removeItem(at: tempDir)
            }

            let pub = try VeryPassAdminClient.ensureLocalAdminIdentity(homePath: tempDir.path, gatewayID: gid)
            try sealDataDirectoryLocked(homePath: tempDir.path, gatewayID: gid, devicePub: pub)
            return pub
        }
    }

    /// Returns the stored 64-hex public key of the Level 1 Data Key without touching Face ID.
    public func publicKey(gatewayID: String) throws -> String {
        try ioQueue.sync { try readPublicKeyLocked(gatewayID: gatewayID) }
    }

    /// Seals an existing `homePath` (`identity` + `peers`) into the non-biometric Level 1 Data Identity store.
    public func sealDataDirectory(homePath: String, gatewayID: String, devicePub: String? = nil) throws {
        try ioQueue.sync {
            try sealDataDirectoryLocked(homePath: homePath, gatewayID: gatewayID, devicePub: devicePub)
        }
    }

    /// Silently unseals the Level 1 Data Key to an ephemeral `0700` directory (NO Face ID prompt),
    /// merges any trusted `extraPeers` in `vlink-peers/1` 4-column tab format, runs `body`, and securely wipes.
    public func withDataHome<T>(
        gatewayID: String,
        extraPeers: [(id: String, name: String)] = [],
        _ body: (String) async throws -> T
    ) async throws -> T {
        let (idData, peersData): (Data, Data) = try await withCheckedThrowingContinuation { cont in
            ioQueue.async {
                do {
                    let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
                    let sealed = try self.loadBundleLocked(gatewayID: gid)
                    let kek = try self.loadKeyFromKeychain(account: gid)
                    let (idRaw, rawPeers) = try Self.unsealBundle(sealed, gatewayID: gid, using: kek)
                    let mergedPeers = try Self.mergeExtraPeers(rawPeers, extraPeers: extraPeers)
                    cont.resume(returning: (idRaw, mergedPeers))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }

        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("vp-data-\(UUID().uuidString)", isDirectory: true)
        var dirAttrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        dirAttrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
        #endif
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true, attributes: dirAttrs)
        let idURL = tempDir.appendingPathComponent("identity")
        let peersURL = tempDir.appendingPathComponent("peers")

        defer {
            Self.secureRemove(idURL)
            Self.secureRemove(peersURL)
            try? fm.removeItem(at: tempDir)
        }
        try Self.writePrivateFile(idData, to: idURL)
        try Self.writePrivateFile(peersData, to: peersURL)
        return try await body(tempDir.path)
    }

    /// One-shot Level 3 -> Level 1 self-provisioning:
    /// Performs a single biometric unlock of `VeryPassAdminVault`, issues an invite (retrying once on `BUSY`),
    /// enrolls a fresh local Data Key via `VeryPassWallet`, seals it into Keychain (zero biometric prompts),
    /// securely wipes plaintext, and assigns `VeryPassRole.member`. Returns the new 64-hex Data Key ID.
    public func provisionDataIdentity(
        gatewayID: String,
        adminHost: String,
        adminPort: UInt16,
        service: String,
        enrollHost: String? = nil,
        enrollPort: UInt16? = nil,
        vault: VeryPassAdminVault = .shared,
        reason: String = "授权开通免生物识别数据通道密钥"
    ) async throws -> String {
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)

        return try await vault.withUnlockedHome(gatewayID: gid, prompt: reason) { adminHome in
            let admin = VeryPassAdminClient(target: VeryPassAdminTarget(
                host: adminHost, port: adminPort, gatewayID: gid, adminHomePath: adminHome
            ))
            let invite: VeryPassIssuedInvite
            do {
                invite = try await admin.issueInvite(service)
            } catch {
                try? await Task.sleep(nanoseconds: 250_000_000)
                invite = try await admin.issueInvite(service)
            }

            let fm = FileManager.default
            let tmpRoot = fm.temporaryDirectory.appendingPathComponent("vp-prov-\(UUID().uuidString)", isDirectory: true)
            try fm.createDirectory(at: tmpRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            defer {
                if let sub = try? fm.contentsOfDirectory(at: tmpRoot, includingPropertiesForKeys: nil) {
                    for dir in sub {
                        Self.secureRemove(dir.appendingPathComponent("identity"))
                        Self.secureRemove(dir.appendingPathComponent("peers"))
                    }
                }
                try? fm.removeItem(at: tmpRoot)
            }

            var inviteJSON = invite.payload
            if enrollHost != nil || enrollPort != nil,
               let data = invite.payload.data(using: .utf8),
               var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                if let h = enrollHost { obj["host"] = h }
                if let p = enrollPort { obj["port"] = Int(p) }
                if let patched = try? JSONSerialization.data(withJSONObject: obj),
                   let s = String(data: patched, encoding: .utf8) {
                    inviteJSON = s
                }
            }
            guard let parsed = try VeryPassInvite.parse(inviteJSON) else {
                throw VeryPassAdminError.unexpectedReply("无法解析网关签发的邀请载荷")
            }
            let wallet = VeryPassWallet(root: tmpRoot)
            let receipt = try await wallet.enroll(parsed)
            let enrolledDir = try wallet.enrolledHome(gid)
            try self.sealDataDirectory(homePath: enrolledDir.path, gatewayID: gid, devicePub: receipt.device)
            try? await admin.setRole(.member, for: receipt.device)
            return receipt.device
        }
    }

    public func deleteDataIdentity(gatewayID: String) throws {
        try ioQueue.sync {
            let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
            for acct in [gid, "\(gid).bundle", "\(gid).pub"] {
                var query: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: serviceName,
                    kSecAttrAccount as String: acct,
                ]
                if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
                SecItemDelete(query as CFDictionary)
            }
            if let u = try? bundleFileURL(gatewayID: gid) { Self.secureRemove(u) }
            if let p = try? pubFileURL(gatewayID: gid) { Self.secureRemove(p) }
        }
    }

    // MARK: - Internal helpers (must be called on ioQueue)

    private func hasBundleLocked(gatewayID gid: String) -> Bool {
        if accessGroup != nil {
            return (try? loadBlobFromKeychain(account: "\(gid).bundle")) != nil
        }
        guard let url = try? bundleFileURL(gatewayID: gid) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    private func loadBundleLocked(gatewayID gid: String) throws -> Data {
        if accessGroup != nil {
            return try loadBlobFromKeychain(account: "\(gid).bundle")
        }
        let fileURL = try bundleFileURL(gatewayID: gid)
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            throw VeryPassAdminError.authFailed("未找到本机数据通道密钥（Data Key）")
        }
        return try Data(contentsOf: fileURL)
    }

    private func readPublicKeyLocked(gatewayID: String) throws -> String {
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        if accessGroup != nil {
            let data = try loadBlobFromKeychain(account: "\(gid).pub")
            let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return try VeryPassAdminClient.validateDeviceKey(text)
        }
        let metaURL = try pubFileURL(gatewayID: gid)
        let text = try String(contentsOf: metaURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        return try VeryPassAdminClient.validateDeviceKey(text)
    }

    private func sealDataDirectoryLocked(homePath: String, gatewayID: String, devicePub: String?) throws {
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        let idURL = URL(fileURLWithPath: homePath).appendingPathComponent("identity")
        let peersURL = URL(fileURLWithPath: homePath).appendingPathComponent("peers")
        let idData = try Data(contentsOf: idURL)
        let peersData = try Data(contentsOf: peersURL)
        guard !idData.isEmpty, !peersData.isEmpty else {
            throw VeryPassAdminError.invalidInput("empty data identity or peers")
        }
        let kek = SymmetricKey(size: .bits256)
        let sealed = try Self.sealBundle(idData: idData, peersData: peersData, gatewayID: gid, using: kek)
        let validPub = try devicePub.map { try VeryPassAdminClient.validateDeviceKey($0) }
        if accessGroup != nil {
            try saveBlobToKeychain(sealed, account: "\(gid).bundle")
            try saveKeyToKeychain(kek, account: gid)
            if let vp = validPub {
                try saveBlobToKeychain(Data(vp.utf8), account: "\(gid).pub")
            } else {
                var delQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: serviceName,
                    kSecAttrAccount as String: "\(gid).pub"
                ]
                if let grp = accessGroup { delQuery[kSecAttrAccessGroup as String] = grp }
                SecItemDelete(delQuery as CFDictionary)
            }
            return
        }
        try ensureRootDir()
        // Write ciphertext atomically first, then update Keychain KEK (SecItemUpdate prefers in-place update)
        try Self.writePrivateFile(sealed, to: try bundleFileURL(gatewayID: gid))
        try saveKeyToKeychain(kek, account: gid)
        let pubURL = try pubFileURL(gatewayID: gid)
        if let vp = validPub {
            try Self.writePrivateFile(Data(vp.utf8), to: pubURL)
        } else {
            Self.secureRemove(pubURL)
        }
    }

    private func ensureRootDir() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: storageRoot.path) {
            var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
            #if os(iOS)
            attrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
            #endif
            try fm.createDirectory(at: storageRoot, withIntermediateDirectories: true, attributes: attrs)
        }
        var rv = URLResourceValues()
        rv.isExcludedFromBackup = true
        var mutableRoot = storageRoot
        try? mutableRoot.setResourceValues(rv)
    }

    private func bundleFileURL(gatewayID: String) throws -> URL {
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        return storageRoot.appendingPathComponent("\(gid).vpdata")
    }

    private func pubFileURL(gatewayID: String) throws -> URL {
        let gid = try VeryPassAdminClient.validateDeviceKey(gatewayID)
        return storageRoot.appendingPathComponent("\(gid).pub")
    }

    private func saveKeyToKeychain(_ key: SymmetricKey, account: String) throws {
        let keyData = key.withUnsafeBytes { Data($0) }
        try saveBlobToKeychain(keyData, account: account)
    }

    private func saveBlobToKeychain(_ blob: Data, account: String) throws {
        var baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup { baseQuery[kSecAttrAccessGroup as String] = accessGroup }
        let updateAttrs: [String: Any] = [
            kSecValueData as String: blob,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if updStatus == errSecSuccess { return }
        if updStatus != errSecItemNotFound { SecItemDelete(baseQuery as CFDictionary) }

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = blob
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VeryPassAdminError.authFailed("写入 Data Key Keychain 失败 (OSStatus \(status))")
        }
    }

    private func loadKeyFromKeychain(account: String) throws -> SymmetricKey {
        let data = try loadBlobFromKeychain(account: account)
        guard data.count == 32 else {
            throw VeryPassAdminError.authFailed("读取 Data Key 长度无效")
        }
        return SymmetricKey(data: data)
    }

    private func loadBlobFromKeychain(account: String) throws -> Data {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data, !data.isEmpty else {
            throw VeryPassAdminError.authFailed("读取 Data Key 失败 (OSStatus \(status))")
        }
        return data
    }

    static func mergeExtraPeers(_ rawPeers: Data, extraPeers: [(id: String, name: String)]) throws -> Data {
        guard !extraPeers.isEmpty else { return rawPeers }
        guard var peersText = String(data: rawPeers, encoding: .utf8) else {
            throw VeryPassAdminError.authFailed("peers 文件编码无效")
        }
        if !peersText.isEmpty && !peersText.hasSuffix("\n") { peersText += "\n" }
        let ts = UInt64(Date().timeIntervalSince1970)
        for ep in extraPeers {
            let validID = try VeryPassAdminClient.validateDeviceKey(ep.id)
            let cleanName = ep.name.filter { $0.isASCII && !$0.isWhitespace && $0 != "\0" }
            let label = cleanName.isEmpty ? "relay" : String(cleanName.prefix(32))
            if !peersText.contains(validID) {
                /* Must match vlink-peers/1 4-column tab format: <64hex>\t<unix_ts>\t<via>\t<name> */
                peersText += "\(validID)\t\(ts)\trelay\t\(label)\n"
            }
        }
        guard let merged = peersText.data(using: .utf8) else {
            throw VeryPassAdminError.authFailed("peers 编码失败")
        }
        return merged
    }

    static func sealBundle(idData: Data, peersData: Data, gatewayID: String, using key: SymmetricKey) throws -> Data {
        var plain = Data()
        var idLen = UInt32(idData.count).bigEndian
        plain.append(Data(bytes: &idLen, count: 4))
        plain.append(idData)
        plain.append(peersData)
        let aad = Data("verypass-data-v1:\(gatewayID)".utf8)
        let sealed = try ChaChaPoly.seal(plain, using: key, authenticating: aad)
        return sealed.combined
    }

    static func unsealBundle(_ combined: Data, gatewayID: String, using key: SymmetricKey) throws -> (Data, Data) {
        let box = try ChaChaPoly.SealedBox(combined: combined)
        let aad = Data("verypass-data-v1:\(gatewayID)".utf8)
        let plain = try ChaChaPoly.open(box, using: key, authenticating: aad)
        guard plain.count >= 4 else { throw VeryPassAdminError.authFailed("数据密钥密文损坏") }
        let idLen = Int(plain.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) })
        guard idLen > 0, 4 + idLen < plain.count else {
            throw VeryPassAdminError.authFailed("数据密钥长度异常")
        }
        return (plain.subdata(in: 4..<(4 + idLen)), plain.subdata(in: (4 + idLen)..<plain.count))
    }

    private static func writePrivateFile(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private static func secureRemove(_ url: URL) {
        if let fh = try? FileHandle(forUpdating: url) {
            let size = (try? fh.seekToEnd()) ?? 0
            if size > 0 {
                try? fh.seek(toOffset: 0)
                try? fh.write(contentsOf: Data(repeating: 0, count: Int(min(size, 65536))))
                try? fh.synchronize()
            }
            try? fh.close()
        }
        try? FileManager.default.removeItem(at: url)
    }
}
