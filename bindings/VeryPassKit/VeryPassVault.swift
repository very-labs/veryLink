import CryptoKit
import Foundation
import Security
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// Hardware-backed Keychain + ChaCha20-Poly1305 vault for `vlinkd` admin identities.
///
/// Security model:
/// - Biometrics (Face ID / Touch ID) stay strictly inside Apple Secure Enclave and are never transmitted.
/// - A random 256-bit key-encryption key (KEK) is stored in Keychain with
///   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `.biometryCurrentSet`.
/// - Ciphertext binds `gatewayID` as AEAD AAD to prevent cross-gateway substitution.
/// - Blocking Keychain queries execute on a dedicated serial DispatchQueue, never on Swift Concurrency's pool.
public final class VeryPassAdminVault: Sendable {
    public static let shared = VeryPassAdminVault()

    private let serviceName: String
    private let rootOverride: URL?
    private let keychainQueue = DispatchQueue(label: "VeryPass.vault.keychain", qos: .userInitiated)

    public init(serviceName: String = "com.verylink.verypass.admin-vault", root: URL? = nil) {
        self.serviceName = serviceName
        self.rootOverride = root
    }

    private struct BundlePayload: Codable {
        let identity: Data
        let peers: Data
    }

    // MARK: - Pure AEAD helpers (unit-testable without Keychain UI)

    public static func sealBundle(
        identity: Data,
        peers: Data,
        gatewayID: String = "",
        using key: SymmetricKey
    ) throws -> Data {
        let plain = try JSONEncoder().encode(BundlePayload(identity: identity, peers: peers))
        let box = try ChaChaPoly.seal(plain, using: key, authenticating: Data(gatewayID.utf8))
        return box.combined
    }

    public static func unsealBundle(
        _ sealed: Data,
        gatewayID: String = "",
        using key: SymmetricKey
    ) throws -> (identity: Data, peers: Data) {
        let box = try ChaChaPoly.SealedBox(combined: sealed)
        let plain = try ChaChaPoly.open(box, using: key, authenticating: Data(gatewayID.utf8))
        let payload = try JSONDecoder().decode(BundlePayload.self, from: plain)
        return (payload.identity, payload.peers)
    }

    // MARK: - Vault filesystem + Keychain operations

    public func isSealed(gatewayID: String) -> Bool {
        guard let url = try? vaultFileURL(gatewayID: gatewayID) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    /// Encrypts an existing paired `0700` admin home directory (`identity` + `peers`) into the hardware-sealed vault.
    public func seal(
        adminHomePath: String,
        gatewayID: String,
        wipePlaintext: Bool = true,
        requireBiometryCurrentSet: Bool = true
    ) throws {
        let fileURL = try vaultFileURL(gatewayID: gatewayID)
        let homeURL = URL(fileURLWithPath: adminHomePath, isDirectory: true)
        let idURL = homeURL.appendingPathComponent("identity")
        let peersURL = homeURL.appendingPathComponent("peers")
        let idData = try Data(contentsOf: idURL)
        let peersData = try Data(contentsOf: peersURL)

        let kek = SymmetricKey(size: .bits256)
        let sealed = try Self.sealBundle(identity: idData, peers: peersData, gatewayID: gatewayID, using: kek)

        try storeKeyInKeychain(kek, account: gatewayID, requireBiometryCurrentSet: requireBiometryCurrentSet)

        try Self.writePrivateFile(sealed, to: fileURL)

        if wipePlaintext {
            Self.secureRemove(idURL)
            Self.secureRemove(peersURL)
        }
    }

    /// Releases the hardware-protected KEK via Face ID / Touch ID / device passcode on a dedicated queue,
    /// decrypts the admin identity into an ephemeral `0700` directory, executes `body(tempHomePath)`,
    /// and wipes the temp directory on exit.
    public func withUnlockedHome<T>(
        gatewayID: String,
        prompt: String = "验证面容或密码以解锁 vlinkd 管理员私钥",
        extraPeers: [(id: String, name: String)] = [],
        _ body: (String) async throws -> T
    ) async throws -> T {
        let fileURL = try vaultFileURL(gatewayID: gatewayID)
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            throw VeryPassAdminError.authFailed("未找到已加密封装的管理员凭证")
        }
        let sealed = try Data(contentsOf: fileURL)
        let kek = try await loadKeyFromKeychainAsync(account: gatewayID, prompt: prompt)
        let (idData, rawPeersData) = try Self.unsealBundle(sealed, gatewayID: gatewayID, using: kek)

        var peersData = rawPeersData
        if !extraPeers.isEmpty {
            guard var peersText = String(data: rawPeersData, encoding: .utf8) else {
                throw VeryPassAdminError.authFailed("peers 文件编码无效")
            }
            if !peersText.isEmpty && !peersText.hasSuffix("\n") { peersText += "\n" }
            let ts = UInt64(Date().timeIntervalSince1970)
            for ep in extraPeers {
                let validID = try VeryPassAdminClient.validateDeviceKey(ep.id)
                let cleanName = ep.name.filter { $0.isASCII && !$0.isWhitespace && $0 != "\0" }
                let label = cleanName.isEmpty ? "relay" : String(cleanName.prefix(32))
                if !peersText.contains(validID) {
                    /* Must follow vlink-peers/1 4-column tab format: <64hex>\t<unix_ts>\t<via>\t<name> */
                    peersText += "\(validID)\t\(ts)\trelay\t\(label)\n"
                }
            }
            if let merged = peersText.data(using: .utf8) { peersData = merged }
        }

        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("vp-admin-\(UUID().uuidString)", isDirectory: true)
        var dirAttrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        dirAttrs[.protectionKey] = FileProtectionType.complete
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

    /// Deletes both the Keychain KEK and the sealed ciphertext for `gatewayID`.
    public func deleteVault(gatewayID: String) throws {
        let fileURL = try vaultFileURL(gatewayID: gatewayID)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: gatewayID,
        ]
        SecItemDelete(query as CFDictionary)
        Self.secureRemove(fileURL)
    }

    // MARK: - Private helpers

    private func validateGatewayID(_ gatewayID: String) throws {
        guard gatewayID.utf8.count == 64,
              gatewayID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              gatewayID != String(repeating: "0", count: 64) else {
            throw VeryPassAdminError.invalidInput("invalid gatewayID")
        }
    }

    private func vaultFileURL(gatewayID: String) throws -> URL {
        try validateGatewayID(gatewayID)
        let fm = FileManager.default
        let base = try rootOverride ?? fm.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let dir = base
            .appendingPathComponent("VeryPass", isDirectory: true)
            .appendingPathComponent("AdminVaults", isDirectory: true)
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: attrs)
        var vals = URLResourceValues()
        vals.isExcludedFromBackup = true
        var mutableDir = dir
        try? mutableDir.setResourceValues(vals)
        return dir.appendingPathComponent("\(gatewayID).sealed")
    }

    private func storeKeyInKeychain(_ key: SymmetricKey, account: String, requireBiometryCurrentSet: Bool) throws {
        let keyData = key.withUnsafeBytes { Data($0) }
        let flags: SecAccessControlCreateFlags = requireBiometryCurrentSet ? .biometryCurrentSet : .userPresence
        var cfErr: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfErr
        ) else {
            let desc = cfErr?.takeRetainedValue().localizedDescription ?? "SecAccessControlCreateWithFlags failed"
            throw VeryPassAdminError.authFailed(desc)
        }

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
        ]
        // Update value in place first (never pass kSecAttrAccessControl in attributesToUpdate).
        let updStatus = SecItemUpdate(baseQuery as CFDictionary, [kSecValueData as String: keyData] as CFDictionary)
        if updStatus == errSecSuccess { return }
        if updStatus != errSecItemNotFound {
            throw VeryPassAdminError.authFailed("Keychain update failed (OSStatus \(updStatus))")
        }

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = keyData
        addQuery[kSecAttrAccessControl as String] = ac
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess { return }

        #if targetEnvironment(simulator)
        if requireBiometryCurrentSet {
            try storeKeyInKeychain(key, account: account, requireBiometryCurrentSet: false)
            return
        }
        #endif
        throw VeryPassAdminError.authFailed("Keychain store failed (OSStatus \(addStatus))")
    }

    private func loadKeyFromKeychainAsync(account: String, prompt: String) async throws -> SymmetricKey {
        let svc = serviceName
        return try await withCheckedThrowingContinuation { cont in
            keychainQueue.async {
                var query: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: svc,
                    kSecAttrAccount as String: account,
                    kSecReturnData as String: true,
                    kSecMatchLimit as String: kSecMatchLimitOne,
                ]
                #if canImport(LocalAuthentication)
                let ctx = LAContext()
                ctx.localizedReason = prompt
                query[kSecUseAuthenticationContext as String] = ctx
                #endif
                var item: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &item)
                guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
                    cont.resume(throwing: VeryPassAdminError.authFailed("硬件生物识别解封失败 (OSStatus \(status))"))
                    return
                }
                cont.resume(returning: SymmetricKey(data: data))
            }
        }
    }

    private static func writePrivateFile(_ data: Data, to url: URL) throws {
        var opts: Data.WritingOptions = [.atomic]
        #if os(iOS)
        opts.insert(.completeFileProtection)
        #endif
        try data.write(to: url, options: opts)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private static func secureRemove(_ url: URL) {
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int, size > 0 {
            try? Data(count: size).write(to: url)
        }
        try? FileManager.default.removeItem(at: url)
    }
}
