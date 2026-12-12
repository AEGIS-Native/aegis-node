// Protected synchronous Terminal session; use existing Keychain identity,
// native recovery and installed Connect CLI. No enrollment/credential export
// or automatic start. Only the owner-selected exact issue may be read here.
import Foundation
import AEGISNodeNative
import LocalAuthentication
import Darwin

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
#if AEGIS_MAC_BETA_TEST
        if let http = response as? HTTPURLResponse, (100...599).contains(http.statusCode) {
            print("BETA_DIAG_NODE_STATUS_HTTP_\(http.statusCode)")
        }
#endif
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

// Only the trusted installer may supply these methods. Implementations
// must reread protected owner policy, not echo requested identity/lease or
// use an ordinary UI flag. No default implementation grants permission.
// Stop is independent of the session mutex and must be visible while a
// synchronous turn is active.
@available(macOS 12.0, *)
protocol MacInstallerAuthority: AnyObject {
    func readProtectedConsent(_ lookup: Data) -> Data?
    func readProtectedGrant(_ lookup: Data) -> Data?
    func separatelyApprovedDiagnostic(_ lookup: Data) -> Bool
    func currentResourcePolicy() -> MacResourceSafety.Policy?
    func executionAllowed() -> Bool?
    func ownerPriorityClear() -> Bool?
    func localStopClear() -> Bool?
}

@available(macOS 12.0, *)
private final class MacSessionContext {
    let crypto: MacDeviceCrypto
    let origin: String
    var authority: MacInstallerAuthority?
    var installerMode = false
    var installerApproved = false
    // This is called only after Rust validates the complete nonsecret policy,
    // both independent identities and the original protected ledger.
    func confirmInstallerPolicy(_ bytes: Data) -> Bool {
#if AEGIS_MAC_BETA_TEST
        guard installerMode, !installerApproved, origin == MacBetaTestBackend.stagingOrigin,
              MacBetaTestBackend.approved(bytes, digest: ProcessInfo.processInfo.environment["AEGIS_MAC_BETA_POLICY_SHA256"])
        else { return false }
        installerApproved = true
        print(MacBetaTestBackend.marker)
        return true
#else
        guard installerMode, !installerApproved, isatty(STDERR_FILENO) == 1,
              let summary = String(data: bytes, encoding: .utf8) else { return false }
        let ui = LAContext()
        var error: NSError?
        guard ui.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { return false }
        // The validated policy has no bearer, grant payload or unknown fields.
        FileHandle.standardError.write(Data(("Review exact AEGIS Node owner policy:\n" + summary + "\n").utf8))
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var approved = false
        ui.evaluatePolicy(.deviceOwnerAuthentication,
                          localizedReason: "Approve the AEGIS Node policy displayed in your Terminal") { ok, _ in
            lock.lock(); approved = ok; lock.unlock()
            semaphore.signal()
        }
        let completed = semaphore.wait(timeout: .now() + 30) == .success
        ui.invalidate()
        lock.lock(); defer { lock.unlock() }
        installerApproved = completed && approved
        return installerApproved
#endif
    }
    init(crypto: MacDeviceCrypto, origin: String) {
        self.crypto = crypto
        self.origin = origin
    }
    static func clock() -> UInt64? {
        let t = Date().timeIntervalSince1970 * 1000
        guard t.isFinite, t >= 1, t < Double(MacIdleCPU.jsonMax) else { return nil }
        return UInt64(t)
    }
    func liveSafety() -> Data? {
        guard let a = authority else { return nil }
        func currentPolicy() -> MacResourceSafety.Policy? {
            guard let policy = a.currentResourcePolicy(),
                  a.executionAllowed() == true, a.ownerPriorityClear() == true,
                  a.localStopClear() == true else { return nil }
            return policy
        }
        guard let s = MacResourceSafety.checkedCurrentSample(authority: currentPolicy,
                collect: { MacResourceSafety.observe() }, clock: { Self.clock() }),
              s.observedAtMs < MacIdleCPU.jsonMax - 1000 else { return nil }
        return try? JSONSerialization.data(withJSONObject: [
            "observed_at_ms": s.observedAtMs, "valid_until_ms": s.observedAtMs + 1000,
            "execution_allowed": true, "owner_priority_clear": true,
            "power_thermal_safe": true, "local_stop_clear": true
        ])
    }
    func liveObservation() -> Data? {
        guard let a = authority else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_OBSERVATION_AUTHORITY_MISSING")
#endif
            return nil
        }
        guard let policy = a.currentResourcePolicy() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_OBSERVATION_POLICY_UNAVAILABLE")
#endif
            return nil
        }
        guard let sample = MacObservationBridge.observe(policy: policy,
                executionAllowed: { a.executionAllowed() },
                ownerPriorityClear: { a.ownerPriorityClear() },
                localStopClear: { a.localStopClear() }) else { return nil }
        let data = try? JSONSerialization.data(withJSONObject: [
            "idle_cpu_us": sample.idleCPUUs, "free_bytes": sample.freeBytes,
            "observed_at_ms": sample.observedAtMs, "valid_until_ms": sample.validUntilMs
        ])
#if AEGIS_MAC_BETA_TEST
        if data == nil { print("BETA_DIAG_OBSERVATION_ENCODING_DENIED") }
#endif
        return data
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
    let inputLimit = op == 2 ? 262144 : ([6,35,36].contains(op) ? 16384 : 4096)
    guard let context, count >= 0, count <= inputLimit,
          capacity >= 0, capacity <= 16384 else { return -1 }
    let host = Unmanaged<MacSessionContext>.fromOpaque(context).takeUnretainedValue()
    var raw: Data
    if count == 0 { raw = Data() }
    else if let input { raw = Data(bytes: input, count: count) }
    else { return -1 }
    defer { raw.resetBytes(in: 0..<raw.count) }
    do {
        if op == 35 {
            guard count > 0, capacity == 0, host.confirmInstallerPolicy(raw) else { return -1 }
            return 0
        }
        if op == 36 {
            guard host.installerMode, host.installerApproved, count > 0, capacity == 0 else { return -1 }
            try host.crypto.addValidatedInstallerPolicy(raw)
            return 0
        }
        if op == 37 {
            guard host.installerMode, count == 0, capacity == 0, host.crypto.installerSlotsEmpty() else { return -1 }
            return 0
        }
        if op == 6 {
            guard count > 0, capacity == 0, !host.installerMode || host.installerApproved else { return -1 }
            try host.crypto.addValidatedEnrollmentRecord(raw)
            return 0
        }
        if op == 34 {
            guard count > 0, capacity == 0,
                  host.authority?.separatelyApprovedDiagnostic(raw) == true else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_DIAGNOSTIC_APPROVAL_DENIED")
#endif
                return -1
            }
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
        case 38 where host.installerMode && count == 0 && capacity == 4:
            var uid = UInt32(geteuid()).littleEndian
            result = withUnsafeBytes(of: &uid) { Data($0) }
        case 30 where count > 0 && capacity == 4096:
            guard let data = host.authority?.readProtectedConsent(raw) else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_CONSENT_DENIED")
#endif
                return -1
            }
            result = data
        case 31 where capacity == 4096:
            guard let data = host.liveSafety() else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_SAFETY_CALLBACK_DENIED")
#endif
                return -1
            }
            result = data
        case 32 where capacity == 4096:
            guard let data = host.liveObservation() else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_OBSERVATION_CALLBACK_DENIED")
#endif
                return -1
            }
            result = data
        case 33 where count > 0 && capacity == 4096:
            guard let data = host.authority?.readProtectedGrant(raw) else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_SCOPE_DENIED")
#endif
                return -1
            }
            result = data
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
    private var pointer: UnsafeMutableRawPointer
    private let openRequest: Data
    private let context: MacSessionContext
    private let lock = NSLock()
    private var execution: UnsafeMutableRawPointer?
    init(keyService: String, origin: String, ownerID: String, agentID: String, nodeID: String,
         handle: String, runtime: String, script: String, credentialFile: String) throws {
#if AEGIS_MAC_BETA_TEST
        guard MacBetaTestBackend.permits(origin: origin, service: keyService) else { throw NodePlatformError.denied }
#endif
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
        self.openRequest = request
        self.context = context
    }
    // Explicit installer operation; caller supplies an already issued
    // combined record in memory, never a command-line argument or log.
    // The common Rust verifier checks key/owner/agent/node and fresh Hub
    // status before invoking the atomic add-only Keychain callback.
    static func importExistingRecord(_ record: Data, keyService: String, origin: String,
                                     ownerID: String, agentID: String, nodeID: String) throws {
        guard (1...16384).contains(record.count) else { throw NodePlatformError.denied }
#if AEGIS_MAC_BETA_TEST
        guard MacBetaTestBackend.permits(origin: origin, service: keyService) else { throw NodePlatformError.denied }
#endif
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
    // No raw record is accepted from command-line or environment. Rust
    // reads the pre-existing protected sources and checks both records before
    // asking this trusted host for explicit owner approval and two adds.
    static func installExisting(_ request: Data, keyService: String, origin: String, nodeID: String) throws -> Int32 {
#if AEGIS_MAC_BETA_TEST
        guard MacBetaTestBackend.permits(origin: origin, service: keyService) else { throw NodePlatformError.denied }
#endif
        let crypto = try MacDeviceCrypto(service: keyService, nodeID: nodeID)
        let context = MacSessionContext(crypto: crypto, origin: origin)
        context.installerMode = true
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        return withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_install_v1(opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
    }
    deinit {
        if let execution { aegis_node_macos_terminal_close_v1(execution) }
        aegis_node_macos_session_close_v1(pointer)
    }

    // Explicit separate diagnostic qualification, never implicit on Start,
    // status or retry. The native host preserves the reservation and owns
    // the real worker proof + original locked ledger.
    func qualifyExecution(storeDir: String, nativeDir: String, memoryBytes: UInt64,
                          dailyCPUUs: UInt64, diagnosticCPUUs: UInt64, diagnosticSequence: UInt64,
                          ownerPolicyGeneration: UInt64, consentAgeMs: UInt64,
                          statusAgeMs: UInt64, minFreeBytes: UInt64,
                          authority: MacKeychainAuthority) throws {
        let request = try JSONSerialization.data(withJSONObject: [
            "store_dir": storeDir, "native_dir": nativeDir, "memory_bytes": memoryBytes,
            "daily_cpu_us": dailyCPUUs, "diagnostic_cpu_us": diagnosticCPUUs,
            "diagnostic_sequence": diagnosticSequence,
            "owner_policy_generation": ownerPolicyGeneration, "consent_age_ms": consentAgeMs,
            "status_age_ms": statusAgeMs, "min_free_bytes": minFreeBytes
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        lock.lock(); defer { lock.unlock() }
        guard execution == nil else { throw NodePlatformError.denied }
        context.authority = authority
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let opened = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_terminal_qualify_v1(pointer, opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        guard let opened else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_QUALIFY_NATIVE_DENIED")
#endif
            context.authority = nil; throw NodePlatformError.denied
        }
        execution = opened
    }

    enum TurnResult: Int32 {
        case submittedForReview = 0, historicalReturnConfirmed = 1
        case recoveryRequired = 2, originalClaimUnknown = 3, originalLeaseExpired = 4
        case historicalReturnUnknown = 5, interrupted = 6, workerUncertain = 7
        case submissionUnknown = 8
    }
    // Only between explicitly selected, successfully submitted beta turns.
    // Reopen the same verified session via its original pinned input and live
    // protected record. Retain the native Worker proof and original ledger.
    // A failed reopen is terminal for this sequence; no mutation is retried.
    func refreshVerifiedSession() throws {
        lock.lock(); defer { lock.unlock() }
        guard execution != nil, context.authority?.executionAllowed() == true,
              context.authority?.localStopClear() == true else { throw NodePlatformError.denied }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let opened = withExtendedLifetime(context) {
            openRequest.withUnsafeBytes { input in
                aegis_node_macos_session_open_v1(opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        guard let opened else { throw NodePlatformError.denied }
        aegis_node_macos_session_close_v1(pointer)
        pointer = opened
    }
    // Actual native run, exactly one owner-pinned mission/claim identity.
    // This method does not mint a local grant, auto-probe, refresh an expired
    // session, loop, or retry an uncertain return.
    func runOnce(issue: String, originalKey: String) throws -> TurnResult {
        let request = try JSONSerialization.data(withJSONObject: [
            "issue": issue, "key": originalKey
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        lock.lock(); defer { lock.unlock() }
        guard let execution, context.authority != nil else { throw NodePlatformError.denied }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let rc = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_terminal_run_v1(execution, pointer, opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        guard let result = TurnResult(rawValue: rc) else { throw NodePlatformError.denied }
        return result
    }
    // Installer's localStopClear must already be false independently of this
    // lock for an active turn. This invalidates proof and releases the held
    // ledger only after the synchronized call has returned.
    func closeExecutionAfterStop() {
        lock.lock(); defer { lock.unlock() }
        if let execution {
            aegis_node_macos_terminal_pause_v1(execution)
            aegis_node_macos_terminal_close_v1(execution)
        }
        execution = nil
        context.authority = nil
    }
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
        guard execution == nil else { throw NodePlatformError.denied }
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
    // A separate explicit recovery entry, never opens a Worker execution
    // handle or creates a diagnostic reservation.
    func recoverOriginal(storeDir: String, issue: String, originalKey: String) throws -> Int32 {
        let request = try JSONSerialization.data(withJSONObject: [
            "store_dir": storeDir, "issue": issue, "key": originalKey
        ])
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        lock.lock(); defer { lock.unlock() }
        guard execution == nil else { throw NodePlatformError.denied }
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        let rc = withExtendedLifetime(context) {
            request.withUnsafeBytes { input in
                aegis_node_macos_session_recover_v1(pointer, opaque, macSessionCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count)
            }
        }
        guard [1,2,3,4,5,9,10].contains(rc) else { throw NodePlatformError.denied }
        return rc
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
