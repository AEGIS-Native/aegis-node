import XCTest
import AEGISNodeNative
@testable import AEGISNodePlatform

final class MacNativeLinkTests: XCTestCase {
    func testLinkedReceiptRecoveryDeniesNullAndNeverReportsNewSubmission() {
        let raw = Data("{}".utf8)
        let result = raw.withUnsafeBytes { bytes in
            aegis_node_macos_session_recover_v1(nil, nil, nil,
                bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        XCTAssertEqual(result, -1)
        for code: Int32 in [1,2,3,4,5,9,10,-1] {
            XCTAssertNotEqual(MacTerminalCommand.recoveryOutcome(code).0, 0)
        }
        XCTAssertEqual(MacTerminalCommand.recoveryOutcome(9).1, "ORIGINAL_CLAIM_HELD")
    }
    func testTerminalCommandRejectsImplicitOrExtraAuthorityAndSeparatesRecovery() throws {
        var selection: [String: Any] = [
            "keyService":"test.fixture", "origin":"https://hub.example",
            "ownerID":"own_1111111111111111","agentID":"agt_2222222222222222",
            "nodeID":"nod_3333333333333333","handle":"fixture",
            "runtime":"/private/runtime","script":"/private/script",
            "credentialFile":"/private/agent","storeDir":"/private/store","nativeDir":"/private/native",
            "memoryBytes":UInt64(4096),"dailyCPUUs":UInt64(10_000_000),
            "diagnosticCPUUs":UInt64(4_000_000),"diagnosticSequence":UInt64(1),
            "ownerPolicyGeneration":UInt64(1),"consentAgeMs":UInt64(1000),
            "statusAgeMs":UInt64(1000),"minFreeBytes":UInt64(4096),
            "issue":"mission","originalKey":"original-key"
        ]
        func decode() throws -> MacTerminalCommand.Request? {
            MacTerminalCommand.decode(try JSONSerialization.data(withJSONObject: selection))
        }
        XCTAssertNotNil(try decode())
        selection["allowed"] = true
        XCTAssertNil(try decode())
        selection.removeValue(forKey: "allowed")
        selection["diagnosticSequence"] = 17
        XCTAssertNil(try decode())
        selection["diagnosticSequence"] = 1
        selection["origin"] = "https://hub.example/other"
        XCTAssertNil(try decode())
        selection["origin"] = "https://hub.example"
        selection["credentialFile"] = "relative"
        XCTAssertNil(try decode())
        XCTAssertNil(MacTerminalCommand.decode(Data(repeating: 65, count: 4097)))
        XCTAssertEqual(MacTerminalCommand.outcome(.submittedForReview).0, 0)
        XCTAssertEqual(MacTerminalCommand.outcome(.historicalReturnConfirmed).0, 10)
        XCTAssertNotEqual(MacTerminalCommand.outcome(.submissionUnknown).0, 0)
        XCTAssertNotEqual(MacTerminalCommand.outcome(.workerUncertain).0, 0)
        // Parsing and status mapping only. Never invoke run with fixture authority.
    }
    func testLinkedTerminalSessionRejectsMalformedOpen() {
        let raw = Data("{}".utf8)
        var calls: Int32 = 0
        let callback: aegis_node_host_callback_v1 = { context, _, _, _, _, _ in
            context?.assumingMemoryBound(to: Int32.self).pointee += 1
            return -1
        }
        let pointer = withUnsafeMutablePointer(to: &calls) { context in
            raw.withUnsafeBytes { bytes in
                aegis_node_macos_session_open_v1(UnsafeMutableRawPointer(context), callback,
                    bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
        XCTAssertNil(pointer)
        XCTAssertEqual(calls, 0)
        raw.withUnsafeBytes { bytes in
            XCTAssertEqual(aegis_node_macos_session_read_v1(pointer,
                bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, 100), -1)
        }
        aegis_node_macos_session_close_v1(pointer)
    }
    func testProtectedAuthorityUsesExactStoredRecordAndSeparateDiagnostic() {
        let identity: [String: Any] = [
            "origin": "https://hub.example", "owner_id": "own_fixture",
            "agent_id": "agt_fixture", "node_id": "nod_1111111111111111",
            "key_generation": UInt64(1), "public_key_fingerprint": Array(repeating: 3, count: 32),
            "owner_policy_generation": UInt64(1), "profile": "cpu_time_us_v1"
        ]
        var consent = identity
        consent["enabled"] = true
        consent["checked_at_ms"] = UInt64(100)
        consent["expires_at_ms"] = UInt64(500)
        consent["daily_cpu_us"] = UInt64(10_000_000)
        let grant: [String: Any] = [
            "mission": "m", "agent": "agt_fixture", "node": "nod_1111111111111111",
            "lease": "l", "epoch": UInt64(1), "lease_expires_at_ms": UInt64(400),
            "attempt_id": UInt64(1), "required_cpu_us": UInt64(2_000_000),
            "allowed": true, "policy_revision": UInt64(3)
        ]
        var grantLookup = grant
        grantLookup.removeValue(forKey: "allowed")
        grantLookup.removeValue(forKey: "policy_revision")
        grantLookup["identity"] = identity
        let diagnostic: [String: Any] = [
            "day_start_ms": UInt64(100), "day_end_ms": UInt64(500),
            "diagnostic_cpu_us": UInt64(4_000_000), "diagnostic_sequence": UInt64(1),
            "approved": true
        ]
        var diagnosticLookup = diagnostic
        diagnosticLookup.removeValue(forKey: "approved")
        diagnosticLookup["identity"] = identity
        var policy: [String: Any] = [
            "consent": consent, "grants": [grant], "diagnostics": [diagnostic],
            "execution_allowed": true, "owner_priority_clear": true, "local_stop_clear": true,
            "resource_policy": ["require_ac": true, "min_battery_percent": UInt64(50),
                                "min_free_bytes": UInt64(4096), "allow_low_power": false]
        ]
        let valid = { (p: [String: Any], now: UInt64) in
            MacKeychainAuthority.validPolicy(p, nodeID: "nod_1111111111111111", generation: 1, now: now)
        }
        XCTAssertTrue(valid(policy, 110))
        XCTAssertFalse(valid(policy, 500))
        XCTAssertNotNil(MacKeychainAuthority.consent(policy, identity))
        var wrong = identity; wrong["owner_policy_generation"] = UInt64(2)
        XCTAssertNil(MacKeychainAuthority.consent(policy, wrong))
        XCTAssertEqual(MacKeychainAuthority.grant(policy, grantLookup)?["policy_revision"] as? UInt64, 3)
        grantLookup["lease"] = "other"
        XCTAssertNil(MacKeychainAuthority.grant(policy, grantLookup))
        grantLookup["lease"] = "l"; policy["grants"] = [grant, grant]
        XCTAssertNil(MacKeychainAuthority.grant(policy, grantLookup))
        XCTAssertTrue(MacKeychainAuthority.diagnostic(policy, diagnosticLookup))
        diagnosticLookup["diagnostic_sequence"] = UInt64(2)
        XCTAssertFalse(MacKeychainAuthority.diagnostic(policy, diagnosticLookup))
        policy["local_stop_clear"] = false
        XCTAssertFalse(valid(policy, 110))
    }
    func testLinkedExecutionRejectsMissingSessionWithoutCallback() {
        let raw = Data("{}".utf8)
        var calls: Int32 = 0
        let callback: aegis_node_host_callback_v1 = { context, _, _, _, _, _ in
            context?.assumingMemoryBound(to: Int32.self).pointee += 1
            return -1
        }
        withUnsafeMutablePointer(to: &calls) { ctx in
            raw.withUnsafeBytes { bytes in
                let input = bytes.bindMemory(to: UInt8.self).baseAddress
                let opaque = UnsafeMutableRawPointer(ctx)
                XCTAssertNil(aegis_node_macos_terminal_qualify_v1(nil, opaque, callback, input, bytes.count))
                XCTAssertEqual(aegis_node_macos_terminal_run_v1(nil, nil, opaque, callback, input, bytes.count), -1)
            }
        }
        XCTAssertEqual(calls, 0)
        aegis_node_macos_terminal_pause_v1(nil)
        aegis_node_macos_terminal_close_v1(nil)
    }
    func testLinkedPreflightRejectsMissingSessionWithoutCallback() {
        let raw = Data("{}".utf8)
        var calls: Int32 = 0
        let callback: aegis_node_host_callback_v1 = { context, _, _, _, _, _ in
            context?.assumingMemoryBound(to: Int32.self).pointee += 1
            return -1
        }
        let rc = withUnsafeMutablePointer(to: &calls) { ctx in
            raw.withUnsafeBytes { bytes in
                aegis_node_macos_session_preflight_v1(nil, UnsafeMutableRawPointer(ctx), callback,
                    bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
        XCTAssertEqual(rc, -1)
        XCTAssertEqual(calls, 0)
    }
    // Link and call the actual Rust static archive through the existing C ABI.
    // Synthetic observations only: no Keychain, network, worker or activation.
    func testLinkedObservationABI() {
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 15, 1200), 2_500_000)
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 7, 1200), 0)
    }
}
