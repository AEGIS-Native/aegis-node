// NE9 macOS owner-local primitives. Not an activated host or a new protocol.
// Requires a signed macOS app with the correct Keychain entitlement.
import Foundation
import CryptoKit
import Security

@available(macOS 12.0, *)
enum NodePlatformError: Error { case denied, keychain(OSStatus), invalidKey }

@available(macOS 12.0, *)
final class MacDeviceCrypto {
    private let service: String
    private let account: String

    // Caller is the trusted installer. Never derive a key slot from mission text.
    init(service: String, nodeID: String) throws {
        guard !service.isEmpty, service.utf8.count <= 128,
              nodeID.range(of: "^nod_[0-9a-f]{16}$", options: .regularExpression) != nil
        else { throw NodePlatformError.denied }
        self.service = service
        self.account = nodeID
    }
    private func query(add: Bool = false) throws -> [String: Any] {
#if AEGIS_MAC_BETA_TEST
        return try MacBetaTestBackend.query(service: service, account: account, add: add)
#else
        return [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrSynchronizable as String: false]
#endif
    }
    // Explicit new enrollment only. SecItemAdd refuses an existing slot;
    // never delete/overwrite it or initialize as a recovery action.
    func initializeNew() throws -> Data {
        let key = Curve25519.Signing.PrivateKey()
        var item = try query(add: true)
        item[kSecValueData as String] = key.rawRepresentation
#if !AEGIS_MAC_BETA_TEST
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
#endif
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw NodePlatformError.keychain(status) }
        return key.publicKey.rawRepresentation
    }
    private func existing() throws -> Curve25519.Signing.PrivateKey {
        var item = try query()
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &value)
        guard status == errSecSuccess else { throw NodePlatformError.keychain(status) }
        guard let data = value as? Data, data.count == 32 else { throw NodePlatformError.invalidKey }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: data)
    }
    // Same raw public key, SHA256 and Ed25519 signing shapes as DeviceCrypto.
    // Key material stays within this trusted app; no CLI args/files/logs.
    // This is a software Ed25519 key protected by Keychain, not Secure Enclave.
    // Separate existing committed enrollment record; never use the device
    // key as a bearer, initialize a missing record, or overwrite it on recovery.
    // The trusted pairing installer must publish the validated combined record
    // to this distinct slot before a Terminal session can open.
    // Only invoked by the validated import callback in MacTerminalSession.
    // SecItemAdd is atomic and refuses an occupied slot. No SecItemUpdate
    // or delete fallback, and no auto-import during session recovery.
    func addValidatedEnrollmentRecord(_ bytes: Data) throws {
        guard (1...16384).contains(bytes.count) else { throw NodePlatformError.denied }
        var item = try query(add: true)
        item[kSecAttrService as String] = service + ".node-record.v1"
        item[kSecValueData as String] = bytes
#if !AEGIS_MAC_BETA_TEST
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
#endif
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw NodePlatformError.keychain(status) }
    }
    // Trusted explicit installer only. Production uses the same device-local
    // Data Protection Keychain as the existing key. Never fall back to a
    // file keychain, update, or delete an occupied item.
    func installerSlotsEmpty() -> Bool {
        for suffix in [".node-record.v1", ".installer-policy.v1"] {
            guard var item = try? query() else { return false }
            item[kSecAttrService as String] = service + suffix
            item[kSecMatchLimit as String] = kSecMatchLimitOne
#if !AEGIS_MAC_BETA_TEST
            item[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
#endif
            guard SecItemCopyMatching(item as CFDictionary, nil) == errSecItemNotFound else { return false }
        }
        return true
    }
    func addValidatedInstallerPolicy(_ bytes: Data) throws {
        guard (1...16384).contains(bytes.count) else { throw NodePlatformError.denied }
        var item = try query(add: true)
        item[kSecAttrService as String] = service + ".installer-policy.v1"
        item[kSecValueData as String] = bytes
#if !AEGIS_MAC_BETA_TEST
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
#endif
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw NodePlatformError.keychain(status) }
    }
    func loadEnrollmentRecord() throws -> Data {
        var item = try query()
        item[kSecAttrService as String] = service + ".node-record.v1"
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &value)
        guard status == errSecSuccess else { throw NodePlatformError.keychain(status) }
        guard let bytes = value as? Data, (1...16384).contains(bytes.count) else { throw NodePlatformError.denied }
        return bytes
    }
    func publicKey() throws -> Data { try existing().publicKey.rawRepresentation }
    func sha256(_ bytes: Data) -> Data { Data(SHA256.hash(data: bytes)) }
    func signEd25519(_ canonicalBytes: Data) throws -> Data {
        guard !canonicalBytes.isEmpty, canonicalBytes.count <= 4096 else { throw NodePlatformError.denied }
        let key = try existing()
        let result = try key.signature(for: canonicalBytes)
        guard key.publicKey.isValidSignature(result, for: canonicalBytes) else { throw NodePlatformError.denied }
        return result
    }
}

@available(macOS 12.0, *)
struct MacPowerSample {
    let observedAtMs: UInt64
    let thermalSafe: Bool
    let lowPowerMode: Bool
    // Explicit owner-configured permission for use in low-power mode.
    // Other consent and execution gates are independently mandatory.
    func permitsPowerThermal(allowLowPowerMode: Bool) -> Bool {
        thermalSafe && (!lowPowerMode || allowLowPowerMode)
    }
    static func read() -> MacPowerSample? {
        let now = Date().timeIntervalSince1970 * 1000
        guard now.isFinite, now >= 1, now < 9007199254740991 else { return nil }
        let process = ProcessInfo.processInfo
        let safe: Bool
        switch process.thermalState {
        case .nominal, .fair: safe = true
        case .serious, .critical: safe = false
        @unknown default: return nil
        }
        return MacPowerSample(observedAtMs: UInt64(now), thermalSafe: safe,
                              lowPowerMode: process.isLowPowerModeEnabled)
    }
}
