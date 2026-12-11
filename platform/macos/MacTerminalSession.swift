// Protected synchronous Terminal session; use existing Keychain identity,
// native recovery and installed Connect CLI. No enrollment/credential export
// or automatic start. Only the owner-selected exact issue may be read here.
import Foundation
import AEGISNodeNative

@available(macOS 12.0, *)
private final class NodeStatusRead: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var bytes = Data()
    private var accepted = false
    private var result: Data?

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.lock()
        accepted = (response as? HTTPURLResponse).map {
            (200...299).contains($0.statusCode)
        } == true && response.expectedContentLength <= 16384
        let allow = accepted
        lock.unlock()
        completionHandler(allow ? .allow : .cancel)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let allow = accepted && data.count <= 16384 - bytes.count
        if allow { bytes.append(data) } else { accepted = false }
        lock.unlock()
        if !allow { dataTask.cancel() }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if error == nil && accepted && !bytes.isEmpty { result = bytes }
        bytes.removeAll()
        lock.unlock()
        done.signal()
    }
    func fetch(_ request: URLRequest) -> Data? {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 15
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: config, delegate: self, delegateQueue: queue)
        let task = session.dataTask(with: request)
        task.resume()
        let finished = done.wait(timeout: .now() + 15) == .success
        session.invalidateAndCancel()
        guard finished else { return nil }
        lock.lock(); defer { lock.unlock() }
        return result
    }
}

@available(macOS 12.0, *)
private final class MacSessionContext {
    let crypto: MacDeviceCrypto
    let origin: String
    init(crypto: MacDeviceCrypto, origin: String) {
        self.crypto = crypto
        self.origin = origin
    }
    static func clock() -> UInt64? {
        let t = Date().timeIntervalSince1970 * 1000
        guard t.isFinite, t >= 1, t < Double(MacIdleCPU.jsonMax) else { return nil }
        return UInt64(t)
    }
    func status(_ raw: Data) throws -> Data {
        // Same read-only identity.node.status wire as Android/Connect.
        // The node bearer is sent only to its independently pinned HTTPS origin.
        guard raw.count <= 4096,
              let input = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
              input.count == 2, input["origin"] as? String == origin,
              let payload = input["payload"] as? [String: Any], payload.count == 1,
              let bearer = payload["credential"] as? String,
              bearer.range(of: "^aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}$", options: .regularExpression) != nil,
              let parts = URLComponents(string: origin), parts.scheme == "https",
              parts.host != nil, parts.user == nil, parts.password == nil,
              parts.path.isEmpty, parts.query == nil, parts.fragment == nil,
              let url = URL(string: origin + "/api/v2/hw/identity.node.status")
        else { throw NodePlatformError.denied }
        let envelope: [String: Any] = [
            "schema_version": "aegis.hearthwork.v0",
            "request_id": "req_" + UUID().uuidString,
            "idempotency_key": NSNull(), "expected_revision": NSNull(),
            "capability_requirements": [], "payload": [String: String]()
        ]
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONSerialization.data(withJSONObject: envelope)
        guard let result = NodeStatusRead().fetch(request) else { throw NodePlatformError.denied }
        return result
    }
}

@available(macOS 12.0, *)
private let macSessionCallback: aegis_node_host_callback_v1 = { context, op, input, count, output, capacity in
    guard let context, count >= 0, count <= (op == 6 ? 16384 : 4096),
          capacity >= 0, capacity <= 16384 else { return -1 }
    let host = Unmanaged<MacSessionContext>.fromOpaque(context).takeUnretainedValue()
    var raw: Data
    if count == 0 { raw = Data() }
    else if let input { raw = Data(bytes: input, count: count) }
    else { return -1 }
    defer { raw.resetBytes(in: 0..<raw.count) }
    do {
        if op == 6 {
            guard count > 0, capacity == 0 else { return -1 }
            try host.crypto.addValidatedEnrollmentRecord(raw)
            return 0
        }
        guard let output else { return -1 }
        var result: Data
        switch op {
        case 1 where count == 0 && capacity == 32: result = try host.crypto.publicKey()
        case 2 where count > 0 && capacity == 32: result = host.crypto.sha256(raw)
        case 3 where count > 0 && capacity == 64: result = try host.crypto.signEd25519(raw)
        case 7 where count == 0 && capacity == 8:
            guard var now = MacSessionContext.clock()?.littleEndian else { return -1 }
            result = withUnsafeBytes(of: &now) { Data($0) }
        case 8 where count == 0 && capacity == 16384: result = try host.crypto.loadEnrollmentRecord()
        case 9 where count > 0 && capacity == 16384: result = try host.status(raw)
        default: return -1
        }
        defer { result.resetBytes(in: 0..<result.count) }
        guard !result.isEmpty, result.count <= capacity else { return -1 }
        result.copyBytes(to: output, count: result.count)
        return Int32(result.count)
    } catch { return -1 } // Never reflect Keychain errors, paths, URLs or bearer.
}

/// Trusted owner host only. Existing protected Connect credential file is
/// required; a Node Keychain bearer never substitutes for an Agent credential.
/// Keep use serialized; no native host callback is retained by the session.
@available(macOS 12.0, *)
final class MacTerminalSession {
    private let pointer: UnsafeMutableRawPointer
    private let context: MacSessionContext
    private let lock = NSLock()
    init(keyService: String, origin: String, ownerID: String, agentID: String, nodeID: String,
         handle: String, runtime: String, script: String, credentialFile: String) throws {
        let crypto = try MacDeviceCrypto(service: keyService, nodeID: nodeID)
        let context = MacSessionContext(crypto: crypto, origin: origin)
        let request = try JSONSerialization.data(withJSONObject: [
            "origin": origin, "owner_id": ownerID, "agent_id": agentID, "node_id": nodeID,
            "handle": handle, "runtime": runtime, "script": script, "credential_file": credentialFile
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let opened = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_session_open_v1(opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        guard let opened else { throw NodePlatformError.denied }
        self.pointer = opened
        self.context = context
    }
    // Explicit installer operation; caller supplies an already issued
    // combined record in memory, never a command-line argument or log.
    // The common Rust verifier checks key/owner/agent/node and fresh Hub
    // status before invoking the atomic add-only Keychain callback.
    static func importExistingRecord(_ record: Data, keyService: String, origin: String,
                                     ownerID: String, agentID: String, nodeID: String) throws {
        guard (1...16384).contains(record.count) else { throw NodePlatformError.denied }
        let crypto = try MacDeviceCrypto(service: keyService, nodeID: nodeID)
        let context = MacSessionContext(crypto: crypto, origin: origin)
        let request = try JSONSerialization.data(withJSONObject: [
            "origin": origin, "owner_id": ownerID, "agent_id": agentID, "node_id": nodeID
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let rc = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                record.withUnsafeBytes { bytes in
                    aegis_node_macos_record_import_v1(opaque, macSessionCallback,
                        input.bindMemory(to: UInt8.self).baseAddress, input.count,
                        bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
                }
            }
        }
        guard rc == 0 else { throw NodePlatformError.denied }
    }
    deinit { aegis_node_macos_session_close_v1(pointer) }
    enum Preparation {
        case recoverWorker, recoverClaim, recoverReturn, noCapacity
        case observed(MacObservationBridge.Observation)
    }
    // Connect the real Terminal's verified session to the original native
    // ledger and existing OS observation bridge. This is advisory only:
    // an eligible allocation and physical idle do not qualify a Worker.
    func prepareTurn(storeDir: String, dailyCPUUs: UInt64, policy: MacResourceSafety.Policy,
                     executionAllowed: () -> Bool?, ownerPriorityClear: () -> Bool?,
                     localStopClear: () -> Bool?) throws -> Preparation {
        let request = try JSONSerialization.data(withJSONObject: [
            "store_dir": storeDir, "daily_cpu_us": dailyCPUUs
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        lock.lock(); defer { lock.unlock() }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let result = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_session_preflight_v1(pointer, opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        switch result {
        case 1: return .recoverWorker
        case 2: return .recoverClaim
        case 3: return .recoverReturn
        case 4: return .noCapacity
        case 5:
            guard let os = MacObservationBridge.observe(policy: policy,
                executionAllowed: executionAllowed, ownerPriorityClear: ownerPriorityClear,
                localStopClear: localStopClear), os.idleCPUUs >= 2_000_000
            else { return .noCapacity }
            return .observed(os)
        default: throw NodePlatformError.denied
        }
    }
    // No raw mission, bearer, receipt or grant returned through this bridge.
    // Actual claim/execute/dispatch use VerifiedMacSession in the Rust host.
    func readExact(issue: String) throws {
        let bytes = Data(issue.utf8)
        guard (1...256).contains(bytes.count), let now = MacSessionContext.clock() else { throw NodePlatformError.denied }
        lock.lock(); defer { lock.unlock() }
        let rc = bytes.withUnsafeBytes { input in
            aegis_node_macos_session_read_v1(pointer, input.bindMemory(to: UInt8.self).baseAddress, input.count, now)
        }
        guard rc == 0 else { throw NodePlatformError.denied }
    }
}
