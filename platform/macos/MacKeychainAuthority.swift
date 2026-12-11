// Concrete read-only installer authority backed by the existing
// device-local Data Protection Keychain. Never creates, renews or widens
// consent or a mission grant. A trusted owner installer publishes these
// records independently; the mission lookup is NOT the source of authority.
import Foundation
import Security

@available(macOS 12.0, *)
final class MacKeychainAuthority: MacInstallerAuthority {
    private let service: String
    private let keyService: String
    private let nodeID: String
    private let generation: UInt64
    private let stopLock = NSLock()
    private var stopped = false

    init(keyService: String, nodeID: String, ownerPolicyGeneration: UInt64) throws {
        guard !keyService.isEmpty, keyService.utf8.count <= 128,
              nodeID.range(of: "^nod_[0-9a-f]{16}$", options: .regularExpression) != nil,
              ownerPolicyGeneration > 0, ownerPolicyGeneration <= MacIdleCPU.jsonMax
        else { throw NodePlatformError.denied }
        service = keyService + ".installer-policy.v1"
        self.keyService = keyService
        self.nodeID = nodeID
        generation = ownerPolicyGeneration
    }

    // Separate, immediate stop latch. No execution mutex or worker wait.
    func requestStop() {
        stopLock.lock(); stopped = true; stopLock.unlock()
    }
    private func notStopped() -> Bool {
        stopLock.lock(); defer { stopLock.unlock() }
        return !stopped
    }
    // The protected reread and the sample of read_at_ms are one act: the clock is read right AFTER
    // SecItemCopyMatching returns (the Rust side checks clock-before <= read_at_ms <= clock-after around the callback).
    // The stored checked_at_ms stays the immutable approval time inside consent; there is no age guard on it here:
    // approval validity = expires_at_ms, window, generation, identity (ATLAS freshness decision 12-11).
    private func readPolicyAt() -> (p: [String: Any], at: UInt64)? {
        guard notStopped() else { return nil }
#if AEGIS_MAC_BETA_TEST
        guard var query = try? MacBetaTestBackend.query(service: service, account: nodeID, add: false) else { return nil }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
#else
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: nodeID,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail
        ]
#endif
        var value: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &value) == errSecSuccess else { return nil }
        let at = Self.clock()
        guard let data = value as? Data, (1...16384).contains(data.count),
              let p = Self.object(data), Self.validPolicy(p, keyService: keyService, nodeID: nodeID,
                  generation: generation, now: at), notStopped() else { return nil }
        return (p, at)
    }
    private func readPolicy() -> [String: Any]? { readPolicyAt()?.p }
    private static func clock() -> UInt64 {
        let t = Date().timeIntervalSince1970 * 1000
        return t.isFinite && t >= 1 && t < Double(MacIdleCPU.jsonMax) ? UInt64(t) : 0
    }
    static func object(_ data: Data) -> [String: Any]? {
        try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }
    private static func equal(_ a: Any?, _ b: Any?) -> Bool {
        guard let a = a as? NSObject, let b = b as? NSObject else { return false }
        return a.isEqual(b)
    }
    private static let identityKeys = ["origin","owner_id","agent_id","node_id",
        "key_generation","public_key_fingerprint","owner_policy_generation","profile"]
    // v1 record (docs/design/mac-installer-record-v1.md, ATLAS option 1): the owner authorizes a SCOPE
    // (cpu_time_us_v1, per-turn max, the original window); a mission grant is never stored, it is resolved at
    // run time from the genuine Hub lease and held in memory for that turn only. A non-empty grants array is denied.
    static let perTurnCPUUS: UInt64 = 2_000_000
    static let maxWindowMS: UInt64 = 86_400_000
    static func scopeValues(_ p: [String: Any], now: UInt64) -> (start: UInt64, end: UInt64, perTurn: UInt64)? {
        guard let sc = p["scope"] as? [String: Any], Set(sc.keys) == Set(["day_start_ms","day_end_ms","per_turn_cpu_us"]),
              let start = sc["day_start_ms"] as? UInt64, let end = sc["day_end_ms"] as? UInt64,
              let perTurn = sc["per_turn_cpu_us"] as? UInt64,
              start > 0, end > start, end - start <= maxWindowMS, end <= MacIdleCPU.jsonMax,
              start <= now, now < end, perTurn == perTurnCPUUS else { return nil }
        return (start, end, perTurn)
    }
    static func validPolicy(_ p: [String: Any], keyService: String, nodeID: String, generation: UInt64, now: UInt64) -> Bool {
        guard now > 0, p["version"] as? UInt64 == 1, p["key_service"] as? String == keyService,
              scopeValues(p, now: now) != nil, let c = p["consent"] as? [String: Any],
              c["node_id"] as? String == nodeID,
              c["owner_policy_generation"] as? UInt64 == generation,
              c["profile"] as? String == "cpu_time_us_v1", c["enabled"] as? Bool == true,
              let checked = c["checked_at_ms"] as? UInt64, checked > 0, checked <= now,
              let expires = c["expires_at_ms"] as? UInt64, now < expires, expires <= MacIdleCPU.jsonMax,
              let daily = c["daily_cpu_us"] as? UInt64, daily >= 2_000_000, daily <= MacIdleCPU.jsonMax,
              p["execution_allowed"] as? Bool == true,
              p["owner_priority_clear"] as? Bool == true, p["local_stop_clear"] as? Bool == true,
              let grants = p["grants"] as? [[String: Any]], grants.isEmpty,
              let diagnostics = p["diagnostics"] as? [[String: Any]], diagnostics.count <= 16,
              resourcePolicy(p) != nil else { return false }
        return identityKeys.allSatisfy { c[$0] != nil }
    }
    static func consent(_ p: [String: Any], _ lookup: [String: Any]) -> [String: Any]? {
        guard let c = p["consent"] as? [String: Any],
              Set(lookup.keys) == Set(identityKeys),
              identityKeys.allSatisfy({ equal(c[$0], lookup[$0]) }) else { return nil }
        return c
    }
    // op33: input is the EXACT identity (same as op30, no mission or lease fields); output is the stored consent
    // exactly as stored, the original scope window and the per-turn ceiling, plus read_at_ms taken HERE, by the trusted
    // host, at this read (ATLAS 12-11: freshness is judged on read_at_ms, age <= 60 s, never on checked_at_ms).
    // Nothing is manufactured from the caller's request; there is no fallback to stored grants.
    static func scope(_ p: [String: Any], _ lookup: [String: Any], readAt: UInt64) -> [String: Any]? {
        guard readAt > 0, let c = consent(p, lookup), let sc = scopeValues(p, now: readAt) else { return nil }
        return ["consent": c, "read_at_ms": readAt, "day_start_ms": sc.start, "day_end_ms": sc.end,
                "per_turn_cpu_us": sc.perTurn]
    }
    static func diagnostic(_ p: [String: Any], _ lookup: [String: Any]) -> Bool {
        guard let identity = lookup["identity"] as? [String: Any], consent(p, identity) != nil,
              let entries = p["diagnostics"] as? [[String: Any]],
              let seq = lookup["diagnostic_sequence"] as? UInt64, (1...16).contains(seq),
              lookup["diagnostic_cpu_us"] as? UInt64 == 4_000_000 else { return false }
        let keys = ["day_start_ms","day_end_ms","diagnostic_cpu_us","diagnostic_sequence"]
        guard Set(lookup.keys) == Set(keys + ["identity"]) else { return false }
        let matches = entries.filter { d in keys.allSatisfy { equal(d[$0], lookup[$0]) } }
        return matches.count == 1 && matches[0]["approved"] as? Bool == true
    }
    private static func resourcePolicy(_ p: [String: Any]) -> MacResourceSafety.Policy? {
        guard let r = p["resource_policy"] as? [String: Any],
              let ac = r["require_ac"] as? Bool, let battery = r["min_battery_percent"] as? UInt64,
              battery <= 100, let memory = r["min_free_bytes"] as? UInt64,
              memory > 0, memory <= MacIdleCPU.jsonMax, let low = r["allow_low_power"] as? Bool
        else { return nil }
        return .init(requireAC: ac, minBatteryPercent: battery, minFreeBytes: memory, allowLowPower: low)
    }
    // op30 and op33 return the SAME envelope {consent, read_at_ms, day_start_ms, day_end_ms, per_turn_cpu_us} (AKI a599d354).
    func readProtectedConsent(_ lookup: Data) -> Data? { scopeEnvelope(lookup) }
    private func scopeEnvelope(_ lookup: Data) -> Data? {
        guard let (p, at) = readPolicyAt(), let r = Self.object(lookup), let g = Self.scope(p, r, readAt: at) else { return nil }
        return try? JSONSerialization.data(withJSONObject: g)
    }
    func readProtectedGrant(_ lookup: Data) -> Data? { scopeEnvelope(lookup) }
    func separatelyApprovedDiagnostic(_ lookup: Data) -> Bool {
        guard let p = readPolicy(), let r = Self.object(lookup) else { return false }
        return Self.diagnostic(p,r)
    }
    func currentResourcePolicy() -> MacResourceSafety.Policy? {
        guard let p = readPolicy() else { return nil }
        return Self.resourcePolicy(p)
    }
    func executionAllowed() -> Bool? { readPolicy() != nil }
    func ownerPriorityClear() -> Bool? { readPolicy() != nil }
    func localStopClear() -> Bool? { readPolicy() != nil }
}
