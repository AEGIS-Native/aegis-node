// Compiled ONLY with AEGIS_MAC_BETA_TEST, never in the release build.
// No production fallback. Isolated file keychain, pinned staging origin,
// explicit private runner directory and exact pre-approved policy digest.
#if AEGIS_MAC_BETA_TEST
import Foundation
import Security
import CryptoKit
import Darwin

@available(macOS 12.0, *)
enum MacBetaTestBackend {
    static let stagingOrigin = "https://ai-agent-world-staging.tradefabric-ops.workers.dev"
    static let servicePrefix = "aegis.beta."
    static let marker = "AEGIS_MAC_BETA_TEST_BACKEND_FILE_KEYCHAIN"
    static func permits(origin: String, service: String) -> Bool {
        origin == stagingOrigin && service.hasPrefix(servicePrefix) &&
            service.utf8.count <= 128 && service.utf8.count > servicePrefix.utf8.count
    }
    // Existing native NE9 proof; no alternate signer, credential minting or
    // key initialization. Bound to the selected test service and staging.
    static func enrollmentProof(_ raw: Data) throws -> Data {
        guard (1...4096).contains(raw.count), let x = MacKeychainAuthority.object(raw),
              Set(x.keys) == ["origin","key_service","node_id","code","issued_at_ms"],
              let origin = x["origin"] as? String, let service = x["key_service"] as? String,
              let node = x["node_id"] as? String, let code = x["code"] as? String,
              let issued = x["issued_at_ms"] as? UInt64, permits(origin: origin, service: service)
        else { throw NodePlatformError.denied }
        let now = Date().timeIntervalSince1970 * 1000
        guard now.isFinite, now >= 1, now < Double(MacIdleCPU.jsonMax),
              issued > 0, issued <= UInt64(now), UInt64(now) - issued <= 60_000
        else { throw NodePlatformError.denied }
        let crypto = try MacDeviceCrypto(service: service, nodeID: node)
        var request = try JSONSerialization.data(withJSONObject: [
            "origin":origin,"node":node,"code":code,"issued_at_ms":issued
        ])
        defer { request.resetBytes(in: 0..<request.count) }
        return try crypto.enrollmentProof(request: request)
    }
    static func approved(_ policy: Data, digest: String?) -> Bool {
        guard let digest, digest.count == 64 else { return false }
        return SHA256.hash(data: policy).map { String(format: "%02x", $0) }.joined() == digest
    }
    // The CI job creates an isolated file keychain first. Never search or
    // modify the default keychain. Refuse symlinks and paths outside its
    // private runner-owned directory. No automatic creation or unlock.
    static func openKeychain() throws -> SecKeychain {
        let env = ProcessInfo.processInfo.environment
        guard let root = env["RUNNER_TEMP"], let path = env["AEGIS_MAC_BETA_KEYCHAIN"],
              root.hasPrefix("/"), path.hasPrefix("/"),
              URL(fileURLWithPath: path).standardizedFileURL.path == path else { throw NodePlatformError.denied }
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
        let rootPath = URL(fileURLWithPath: root).resolvingSymlinksInPath().path
        let parentPath = parent.resolvingSymlinksInPath().path
        guard parentPath.hasPrefix(rootPath + "/"), parentPath == parent.path else { throw NodePlatformError.denied }
        var d = stat(), f = stat()
        guard lstat(parentPath, &d) == 0, (d.st_mode & S_IFMT) == S_IFDIR,
              d.st_uid == geteuid(), (d.st_mode & 0o077) == 0,
              lstat(path, &f) == 0, (f.st_mode & S_IFMT) == S_IFREG,
              f.st_uid == geteuid(), (f.st_mode & 0o077) == 0, f.st_nlink == 1
        else { throw NodePlatformError.denied }
        var chain: SecKeychain?
        guard SecKeychainOpen(path, &chain) == errSecSuccess, let chain else { throw NodePlatformError.denied }
        var status: SecKeychainStatus = 0
        guard SecKeychainGetStatus(chain, &status) == errSecSuccess,
              status & SecKeychainStatus(kSecUnlockStateStatus) != 0 else { throw NodePlatformError.denied }
        return chain
    }
    static func query(service: String, account: String, add: Bool) throws -> [String: Any] {
        guard service.hasPrefix(servicePrefix) else { throw NodePlatformError.denied }
        let chain = try openKeychain()
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        if add { q[kSecUseKeychain as String] = chain }
        else { q[kSecMatchSearchList as String] = [chain] }
        return q
    }
}
#endif
