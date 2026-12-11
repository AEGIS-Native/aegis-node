// Explicit owner invocation of the existing verified session and genuine
// Worker. Configuration is selection only; it cannot publish consent, mint
// grants, re-enroll, reset a ledger, or approve a diagnostic. No background
// loop, implicit retry or new credential storage.
import Foundation
import Darwin

@available(macOS 12.0, *)
public enum MacTerminalCommand {
    struct Request: Decodable {
        let keyService: String
        let origin: String
        let ownerID: String
        let agentID: String
        let nodeID: String
        let handle: String
        let runtime: String
        let script: String
        let credentialFile: String
        let storeDir: String
        let nativeDir: String
        let memoryBytes: UInt64
        let dailyCPUUs: UInt64
        let diagnosticCPUUs: UInt64
        let diagnosticSequence: UInt64
        let ownerPolicyGeneration: UInt64
        let consentAgeMs: UInt64
        let statusAgeMs: UInt64
        let minFreeBytes: UInt64
        let issue: String
        let originalKey: String
    }

    static func decode(_ raw: Data) -> Request? {
        let fields: Set<String> = ["keyService","origin","ownerID","agentID","nodeID",
            "handle","runtime","script","credentialFile","storeDir","nativeDir",
            "memoryBytes","dailyCPUUs","diagnosticCPUUs","diagnosticSequence",
            "ownerPolicyGeneration","consentAgeMs","statusAgeMs","minFreeBytes",
            "issue","originalKey"]
        guard (1...4096).contains(raw.count),
              let object = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              Set(object.keys) == fields,
              let r = try? JSONDecoder().decode(Request.self, from: raw),
              !r.keyService.isEmpty, r.keyService.utf8.count <= 128,
              !r.handle.isEmpty, r.handle.utf8.count <= 128,
              r.nodeID.range(of: "^nod_[0-9a-f]{16}$", options: .regularExpression) != nil,
              r.agentID.range(of: "^agt_[0-9a-f]{16}$", options: .regularExpression) != nil,
              r.ownerID.range(of: "^own_[0-9a-f]{16}$", options: .regularExpression) != nil,
              let origin = URLComponents(string: r.origin), origin.scheme == "https",
              origin.host != nil, origin.user == nil, origin.password == nil,
              origin.path.isEmpty, origin.query == nil, origin.fragment == nil,
              [r.runtime,r.script,r.credentialFile,r.storeDir,r.nativeDir].allSatisfy({
                  $0.hasPrefix("/") && !$0.contains("\u{0}")
              }),
              (1...MacIdleCPU.jsonMax).contains(r.memoryBytes),
              r.minFreeBytes >= r.memoryBytes, r.minFreeBytes <= MacIdleCPU.jsonMax,
              (2_000_000...MacIdleCPU.jsonMax).contains(r.dailyCPUUs),
              r.diagnosticCPUUs == 4_000_000, (1...16).contains(r.diagnosticSequence),
              (1...MacIdleCPU.jsonMax).contains(r.ownerPolicyGeneration),
              (1...60_000).contains(r.consentAgeMs), (1...60_000).contains(r.statusAgeMs),
              (1...256).contains(r.issue.utf8.count),
              !r.issue.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              r.originalKey.range(of: "^[A-Za-z0-9_-]{8,80}$", options: .regularExpression) != nil
        else { return nil }
        return r
    }

    // Only closed status labels; never print raw errors, policy or paths.
    static func outcome(_ result: MacTerminalSession.TurnResult) -> (Int32, String) {
        switch result {
        case .submittedForReview: return (0,"SUBMITTED_FOR_REVIEW")
        case .historicalReturnConfirmed: return (10,"HISTORICAL_RETURN_CONFIRMED")
        case .recoveryRequired: return (11,"RECOVERY_REQUIRED")
        case .originalClaimUnknown: return (12,"ORIGINAL_CLAIM_UNKNOWN")
        case .originalLeaseExpired: return (13,"ORIGINAL_LEASE_EXPIRED")
        case .historicalReturnUnknown: return (14,"HISTORICAL_RETURN_UNKNOWN")
        case .interrupted: return (15,"INTERRUPTED")
        case .workerUncertain: return (16,"WORKER_UNCERTAIN")
        case .submissionUnknown: return (17,"SUBMISSION_UNKNOWN")
        }
    }

    /// A single explicitly selected turn, using an existing owner-published
    /// Keychain policy, independently approved diagnostic and locked ledger.
    /// The input contains only identifiers, settings and paths, no secrets.
    /// No policy publication or activation takes place on denial.
    static func recoveryOutcome(_ code: Int32) -> (Int32, String) {
        switch code {
        case 1: return (10,"HISTORICAL_RETURN_CONFIRMED")
        case 2: return (11,"RECOVERY_REQUIRED")
        case 3: return (12,"ORIGINAL_CLAIM_UNKNOWN")
        case 4: return (13,"ORIGINAL_LEASE_EXPIRED")
        case 5: return (14,"HISTORICAL_RETURN_UNKNOWN")
        case 9: return (18,"ORIGINAL_CLAIM_HELD")
        case 10: return (19,"NOTHING_PENDING")
        default: return (4,"DENIED_OR_RECOVERY_REQUIRED")
        }
    }
    public static func install(_ raw: Data) -> Int32 {
        let fields: Set<String> = ["origin","owner_id","agent_id","node_id","handle",
            "runtime","script","credential_file","store_dir","node_record_file","policy_file","key_service"]
#if !AEGIS_MAC_BETA_TEST
        guard isatty(STDERR_FILENO) == 1 else { print("INSTALL_SELECTION_DENIED"); return 2 }
#endif
        guard (1...4096).contains(raw.count),
              let object = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              Set(object.keys) == fields, object.values.allSatisfy({ $0 is String }),
              let service = object["key_service"] as? String,
              let origin = object["origin"] as? String,
              let nodeID = object["node_id"] as? String else {
            print("INSTALL_SELECTION_DENIED"); return 2
        }
        do {
            let result = try MacTerminalSession.installExisting(raw, keyService: service, origin: origin, nodeID: nodeID)
            switch result {
            case 0: print("INSTALL_RECORDS_ADDED"); return 0
            case 2: print("PARTIAL_PUBLICATION_RECOVERY_REQUIRED"); return 21
            default: print("INSTALL_DENIED"); return 4
            }
        } catch {
            print("INSTALL_DENIED"); return 4
        }
    }
#if AEGIS_MAC_BETA_TEST
    // Only test binary supports generating a new test device key. Print only
    // its public key for genuine staging registration, never private data.
    public static func betaInitializeKey(_ raw: Data) -> Int32 {
        guard let x = MacKeychainAuthority.object(raw), Set(x.keys) == ["origin","key_service","node_id"],
              let origin = x["origin"] as? String, let service = x["key_service"] as? String,
              let node = x["node_id"] as? String, MacBetaTestBackend.permits(origin: origin, service: service)
        else { return 2 }
        do {
            let crypto = try MacDeviceCrypto(service: service, nodeID: node)
            let key = try crypto.initializeNew()
            print(key.base64EncodedString())
            return 0
        } catch { return 4 }
    }
    // Proof may contain a one-use enrollment code on stdin. Output only to
    // an anonymous pipe owned by the trusted CI driver, never job stdout.
    public static func betaEnrollmentProof(_ raw: Data) -> Int32 {
        var input = stat(), output = stat()
        guard fstat(STDIN_FILENO, &input) == 0, fstat(STDOUT_FILENO, &output) == 0,
              (input.st_mode & S_IFMT) == S_IFIFO, (output.st_mode & S_IFMT) == S_IFIFO
        else { return 2 }
        do {
            var proof = try MacBetaTestBackend.enrollmentProof(raw)
            defer { proof.resetBytes(in: 0..<proof.count) }
            FileHandle.standardOutput.write(proof)
            return 0
        } catch { return 4 }
    }
#endif
    public static func run(_ raw: Data, recoveryOnly: Bool = false) -> Int32 {
        guard let r = decode(raw) else { print("INVALID_SELECTION"); return 2 }
        return runSelected(r, recoveryOnly: recoveryOnly, batch: nil)
    }
    public static func runBatch(_ raw: Data) -> Int32 {
        guard let selection = MacBetaSequence.decode(raw), let r = decode(selection.base) else {
            print("INVALID_SELECTION"); return 2
        }
        return runSelected(r, recoveryOnly: false, batch: selection.turns)
    }
    private static func runSelected(_ r: Request, recoveryOnly: Bool,
                                    batch: [MacBetaSequence.Turn]?) -> Int32 {
#if AEGIS_MAC_BETA_TEST
        guard MacBetaTestBackend.permits(origin: r.origin, service: r.keyService) else { return 2 }
#endif
        do {
            let authority = try MacKeychainAuthority(keyService: r.keyService, nodeID: r.nodeID,
                ownerPolicyGeneration: r.ownerPolicyGeneration)
            // Independent OS signal queue sets the stop latch without taking
            // the session mutex or waiting for the worker to finish.
            let queue = DispatchQueue(label: "aegis.node.terminal.stop")
            signal(SIGINT, SIG_IGN)
            signal(SIGTERM, SIG_IGN)
            let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
            let terminate = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
            interrupt.setEventHandler { authority.requestStop() }
            terminate.setEventHandler { authority.requestStop() }
            interrupt.resume(); terminate.resume()
            defer {
                interrupt.cancel(); terminate.cancel()
                signal(SIGINT, SIG_DFL); signal(SIGTERM, SIG_DFL)
            }
            guard authority.executionAllowed() == true else {
                print("OWNER_POLICY_DENIED"); return 3
            }
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_SESSION_OPEN_BEGIN")
#endif
            let session = try MacTerminalSession(keyService: r.keyService, origin: r.origin,
                ownerID: r.ownerID, agentID: r.agentID, nodeID: r.nodeID, handle: r.handle,
                runtime: r.runtime, script: r.script, credentialFile: r.credentialFile)
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_SESSION_OPEN_OK")
#endif
            defer {
                authority.requestStop()
                session.closeExecutionAfterStop()
            }
            if recoveryOnly {
                guard authority.localStopClear() == true else {
                    print("OWNER_POLICY_DENIED"); return 3
                }
                let (code,label) = recoveryOutcome(try session.recoverOriginal(
                    storeDir: r.storeDir, issue: r.issue, originalKey: r.originalKey))
                print(label)
                return code
            }
            // Never qualify a new worker automatically following a recovery
            // result. All historical evidence remains in the original ledger.
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_QUALIFY_BEGIN")
#endif
            try session.qualifyExecution(storeDir: r.storeDir, nativeDir: r.nativeDir,
                memoryBytes: r.memoryBytes, dailyCPUUs: r.dailyCPUUs, diagnosticCPUUs: r.diagnosticCPUUs,
                diagnosticSequence: r.diagnosticSequence, ownerPolicyGeneration: r.ownerPolicyGeneration,
                consentAgeMs: r.consentAgeMs, statusAgeMs: r.statusAgeMs, minFreeBytes: r.minFreeBytes,
                authority: authority)
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_QUALIFY_OK")
#endif
            if let batch {
#if AEGIS_MAC_BETA_TEST
                var betaTurn = 0
#endif
                return try MacBetaSequence.execute(batch,
                    refresh: {
#if AEGIS_MAC_BETA_TEST
                        print("BETA_DIAG_REFRESH_BEGIN")
#endif
                        try session.refreshVerifiedSession()
#if AEGIS_MAC_BETA_TEST
                        print("BETA_DIAG_REFRESH_OK")
#endif
                    },
                    run: { turn in
#if AEGIS_MAC_BETA_TEST
                        betaTurn += 1
                        print("BETA_DIAG_TURN_\(betaTurn)_BEGIN")
#endif
                        let (code, label) = outcome(try session.runOnce(issue: turn.issue, originalKey: turn.key))
#if AEGIS_MAC_BETA_TEST
                        print("BETA_DIAG_TURN_\(betaTurn)_\(label)")
#endif
                        return code
                    }, report: { index, code in
                        // No raw receipts or identifiers in logs. A zero is
                        // returned only after native exact receipt readback.
                        print("BETA_TURN_\(index)_EXIT_\(code)")
                    })
            }
            let (code,label) = outcome(try session.runOnce(issue: r.issue, originalKey: r.originalKey))
            print(label)
            return code
        } catch {
            print("DENIED_OR_RECOVERY_REQUIRED")
            return 4
        }
    }
}
