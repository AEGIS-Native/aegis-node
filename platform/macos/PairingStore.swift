// Where the pairing result lives on this Mac: the existing MacDeviceCrypto Keychain key slot plus one Keychain item for the credentials.
// Try the Data Protection Keychain first (needs a signed app with the entitlement); an unsigned test build gets errSecMissingEntitlement (-34018)
// and then uses the login Keychain (encrypted, this device only, not synced). Never a plain file, never UserDefaults for a secret.
import Foundation
import Security

struct KeyStorage: Codable, Equatable {
    var slotId: String
    var dataProtection: Bool
}

enum PairingStore {
    // Never open the former unscoped record, including a pending trial key.
    private static let service = "aegis-node-mac." + PairingCore.origin
    private static let recordKey = service + ".record-dp"
    private static let pendingKey = service + ".pending-slot" // slot id + mode only, no secret

    static func newSlotId() -> String {
        "nod_" + PairingCore.randomBytes(8).map { String(format: "%02x", $0) }.joined()
    }

    /// The key slot to pair with: an unpaired earlier one (same key, no orphan) or a new one. Returns the 32-byte public key.
    static func prepareKey() throws -> (storage: KeyStorage, publicKey: Data) {
        if let raw = UserDefaults.standard.data(forKey: pendingKey), let saved = try? JSONDecoder().decode(KeyStorage.self, from: raw),
           let crypto = try? MacDeviceCrypto(service: service, nodeID: saved.slotId, dataProtection: saved.dataProtection), let pub = try? crypto.publicKey() {
            return (saved, pub)
        }
        for mode in [true, false] {
            let slot = newSlotId()
            let crypto = try MacDeviceCrypto(service: service, nodeID: slot, dataProtection: mode)
            do {
                let pub = try crypto.initializeNew()
                let storage = KeyStorage(slotId: slot, dataProtection: mode)
                UserDefaults.standard.set(try JSONEncoder().encode(storage), forKey: pendingKey)
                return (storage, pub)
            } catch NodePlatformError.keychain(let status) where mode && status == errSecMissingEntitlement {
                continue // unsigned test build: fall to the login Keychain
            } catch NodePlatformError.keychain(let status) {
                throw PairingError.storage(status)
            }
        }
        throw PairingError.storage(errSecMissingEntitlement)
    }

    static func crypto(_ storage: KeyStorage) throws -> MacDeviceCrypto {
        try MacDeviceCrypto(service: service, nodeID: storage.slotId, dataProtection: storage.dataProtection)
    }

    private static func recordQuery(dataProtection: Bool) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: "paired",
         kSecUseDataProtectionKeychain as String: dataProtection, kSecAttrSynchronizable as String: false]
    }

    /// Saves the credentials. Fails (nothing saved) when a record exists: a second pairing is a deliberate reset, not an overwrite.
    static func save(_ paired: PairingCore.Paired, storage: KeyStorage) throws {
        var item = recordQuery(dataProtection: storage.dataProtection)
        item[kSecValueData as String] = try JSONEncoder().encode(paired)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw PairingError.storage(status) }
        UserDefaults.standard.removeObject(forKey: pendingKey)
        UserDefaults.standard.set(storage.dataProtection, forKey: recordKey)
    }

    static func load() -> PairingCore.Paired? {
        let mode = UserDefaults.standard.object(forKey: recordKey) as? Bool
        for dp in (mode.map { [$0] } ?? []) {
            var item = recordQuery(dataProtection: dp)
            item[kSecReturnData as String] = true
            item[kSecMatchLimit as String] = kSecMatchLimitOne
            var value: CFTypeRef?
            if SecItemCopyMatching(item as CFDictionary, &value) == errSecSuccess, let data = value as? Data,
               let paired = try? JSONDecoder().decode(PairingCore.Paired.self, from: data) { return paired }
        }
        return nil
    }
}
