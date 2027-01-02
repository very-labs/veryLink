import CryptoKit
import Foundation
import Security

public enum SSHKeyStoreError: Error, LocalizedError {
    case keychainFailure(OSStatus)
    case keyNotFound
    case invalidKeyData

    public var errorDescription: String? {
        switch self {
        case .keychainFailure(let status): return "Keychain 操作失败 (OSStatus \(status))"
        case .keyNotFound: return "未找到对应的 SSH 密钥或密码"
        case .invalidKeyData: return "无效的 Ed25519 密钥数据"
        }
    }
}

public enum SSHKeyStore {
    private static let keyService = "com.verylink.veryssh.ed25519"
    private static let passwordService = "com.verylink.veryssh.password"

    /// Ensures an Ed25519 private key exists in Keychain for `tag` and returns it.
    public static func ensureEd25519Key(tag: String = "default-ed25519") throws -> Curve25519.Signing.PrivateKey {
        if let existing = try? loadEd25519Key(tag: tag) {
            return existing
        }
        let fresh = Curve25519.Signing.PrivateKey()
        try saveEd25519Key(fresh, tag: tag)
        return fresh
    }

    public static func loadEd25519Key(tag: String) throws -> Curve25519.Signing.PrivateKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: tag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw status == errSecItemNotFound ? SSHKeyStoreError.keyNotFound : SSHKeyStoreError.keychainFailure(status)
        }
        do {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: data)
        } catch {
            throw SSHKeyStoreError.invalidKeyData
        }
    }

    public static func saveEd25519Key(_ key: Curve25519.Signing.PrivateKey, tag: String) throws {
        let raw = key.rawRepresentation
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: tag,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = raw
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw SSHKeyStoreError.keychainFailure(status) }
    }

    public static func rotateEd25519Key(tag: String = "default-ed25519") throws -> Curve25519.Signing.PrivateKey {
        let fresh = Curve25519.Signing.PrivateKey()
        try saveEd25519Key(fresh, tag: tag)
        return fresh
    }

    /// Formats a Curve25519 public key into standard OpenSSH `authorized_keys` line format.
    public static func openSSHPublicKey(for key: Curve25519.Signing.PublicKey, comment: String = "veryssh@ios") -> String {
        let keyType = Data("ssh-ed25519".utf8)
        let rawPub = key.rawRepresentation
        var wire = Data()
        wire.appendBigEndianUInt32(UInt32(keyType.count))
        wire.append(keyType)
        wire.appendBigEndianUInt32(UInt32(rawPub.count))
        wire.append(rawPub)
        let b64 = wire.base64EncodedString()
        return comment.isEmpty ? "ssh-ed25519 \(b64)" : "ssh-ed25519 \(b64) \(comment)"
    }

    // MARK: - Password storage (per host UUID)

    public static func savePassword(_ password: String, for hostID: UUID) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: passwordService,
            kSecAttrAccount as String: hostID.uuidString,
        ]
        SecItemDelete(query as CFDictionary)
        guard !password.isEmpty else { return }
        var add = query
        add[kSecValueData as String] = Data(password.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw SSHKeyStoreError.keychainFailure(status) }
    }

    public static func loadPassword(for hostID: UUID) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: passwordService,
            kSecAttrAccount as String: hostID.uuidString,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    public static func deletePassword(for hostID: UUID) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: passwordService,
            kSecAttrAccount as String: hostID.uuidString,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

private extension Data {
    mutating func appendBigEndianUInt32(_ value: UInt32) {
        var be = value.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }
}
