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
        // v1 scope record (ATLAS option 1): the owner authorizes a SCOPE; no grant is ever stored; op33 returns the
        // stored consent + the original window + the per-turn ceiling + read_at_ms taken by the host at the read.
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
        let scope: [String: Any] = ["day_start_ms": UInt64(100), "day_end_ms": UInt64(500),
                                    "per_turn_cpu_us": UInt64(2_000_000)]
        let diagnostic: [String: Any] = [
            "day_start_ms": UInt64(100), "day_end_ms": UInt64(500),
            "diagnostic_cpu_us": UInt64(4_000_000), "diagnostic_sequence": UInt64(1),
            "approved": true
        ]
        var diagnosticLookup = diagnostic
        diagnosticLookup.removeValue(forKey: "approved")
        diagnosticLookup["identity"] = identity
        let base: [String: Any] = [
            "version": UInt64(1), "key_service": "svc.fixture", "consent": consent, "scope": scope,
            "grants": [[String: Any]](), "diagnostics": [diagnostic],
            "execution_allowed": true, "owner_priority_clear": true, "local_stop_clear": true,
            "resource_policy": ["require_ac": true, "min_battery_percent": UInt64(50),
                                "min_free_bytes": UInt64(4096), "allow_low_power": false]
        ]
        let valid = { (p: [String: Any], now: UInt64) in
            MacKeychainAuthority.validPolicy(p, keyService: "svc.fixture", nodeID: "nod_1111111111111111",
                                             generation: 1, now: now)
        }
        XCTAssertTrue(valid(base, 110))
        XCTAssertFalse(valid(base, 500), "expired consent and window end")
        XCTAssertFalse(valid(base, 99), "window not started")
        XCTAssertFalse(MacKeychainAuthority.validPolicy(base, keyService: "other.service",
            nodeID: "nod_1111111111111111", generation: 1, now: 110), "key_service must match the selected service")
        XCTAssertFalse(MacKeychainAuthority.validPolicy(base, keyService: "svc.fixture",
            nodeID: "nod_1111111111111111", generation: 2, now: 110), "wrong generation")
        XCTAssertFalse(MacKeychainAuthority.validPolicy(base, keyService: "svc.fixture",
            nodeID: "nod_2222222222222222", generation: 1, now: 110), "wrong node")
        var p = base; p["version"] = UInt64(2); XCTAssertFalse(valid(p, 110))
        p = base; p["grants"] = [["mission": "m"]]; XCTAssertFalse(valid(p, 110), "a stored grant is denied")
        p = base; var c2 = consent; c2["enabled"] = false; p["consent"] = c2
        XCTAssertFalse(valid(p, 110), "revoked")
        p = base; var s2 = scope; s2["day_end_ms"] = UInt64(100); p["scope"] = s2
        XCTAssertFalse(valid(p, 110), "window end not after start")
        s2 = scope; s2["day_end_ms"] = UInt64(100 + 86_400_001); p["scope"] = s2
        XCTAssertFalse(valid(p, 110), "window over 24 h")
        s2 = scope; s2["per_turn_cpu_us"] = UInt64(3_000_000); p["scope"] = s2
        XCTAssertFalse(valid(p, 110), "per-turn ceiling is the fixed workload")
        s2 = scope; s2["extra"] = UInt64(1); p["scope"] = s2
        XCTAssertFalse(valid(p, 110), "exact scope keys")
        p = base; p.removeValue(forKey: "scope"); XCTAssertFalse(valid(p, 110), "no scope, no authority")
        // consent / scope lookups: exact identity only
        XCTAssertNotNil(MacKeychainAuthority.consent(base, identity))
        var wrong = identity; wrong["owner_policy_generation"] = UInt64(2)
        XCTAssertNil(MacKeychainAuthority.consent(base, wrong))
        var wrongOwner = identity; wrongOwner["owner_id"] = "own_other"
        XCTAssertNil(MacKeychainAuthority.scope(base, wrongOwner, readAt: 110))
        var extra = identity; extra["mission"] = "m"
        XCTAssertNil(MacKeychainAuthority.scope(base, extra, readAt: 110), "no mission or lease fields in the lookup")
        let got = MacKeychainAuthority.scope(base, identity, readAt: 110)
        XCTAssertNotNil(got)
        XCTAssertEqual(got?["read_at_ms"] as? UInt64, 110)
        XCTAssertEqual(got?["day_start_ms"] as? UInt64, 100)
        XCTAssertEqual(got?["day_end_ms"] as? UInt64, 500)
        XCTAssertEqual(got?["per_turn_cpu_us"] as? UInt64, 2_000_000)
        XCTAssertEqual((got?["consent"] as? [String: Any])?["checked_at_ms"] as? UInt64, 100,
                       "the stored approval time is returned unchanged")
        XCTAssertEqual(Set((got ?? [:]).keys), Set(["consent", "read_at_ms", "day_start_ms", "day_end_ms", "per_turn_cpu_us"]))
        XCTAssertNil(MacKeychainAuthority.scope(base, identity, readAt: 500), "window and consent ended")
        // the diagnostic gate stays independent
        XCTAssertTrue(MacKeychainAuthority.diagnostic(base, diagnosticLookup))
        diagnosticLookup["diagnostic_sequence"] = UInt64(2)
        XCTAssertFalse(MacKeychainAuthority.diagnostic(base, diagnosticLookup))
        p = base; p["local_stop_clear"] = false
        XCTAssertFalse(valid(p, 110))
        // A LONG-LIVED approval stays valid: freshness is the separate read_at_ms, not the age of checked_at_ms.
        var oldConsent = consent
        oldConsent["checked_at_ms"] = UInt64(1)
        oldConsent["expires_at_ms"] = UInt64(9_900_000)
        let oldScope: [String: Any] = ["day_start_ms": UInt64(9_000_000), "day_end_ms": UInt64(9_500_000),
                                       "per_turn_cpu_us": UInt64(2_000_000)]
        var longLived = base
        longLived["consent"] = oldConsent; longLived["scope"] = oldScope
        XCTAssertTrue(valid(longLived, 9_100_000), "an approval made long ago, still unexpired and inside its window")
        let env = MacKeychainAuthority.scope(longLived, identity, readAt: 9_100_000)
        XCTAssertEqual(env?["read_at_ms"] as? UInt64, 9_100_000)
        XCTAssertEqual((env?["consent"] as? [String: Any])?["checked_at_ms"] as? UInt64, 1)
        XCTAssertNil(MacKeychainAuthority.scope(longLived, identity, readAt: 9_500_000), "read after the window end")
        XCTAssertNil(MacKeychainAuthority.scope(longLived, identity, readAt: 8_999_999), "read before the window start")
        XCTAssertNil(MacKeychainAuthority.scope(longLived, identity, readAt: 0), "no clock, no read")
        var expired = longLived; var ec = oldConsent; ec["expires_at_ms"] = UInt64(9_050_000); expired["consent"] = ec
        XCTAssertFalse(valid(expired, 9_100_000), "approval expired inside the window")
        // op30 and op33 share ONE envelope builder: the same bytes for the same read
        XCTAssertEqual(Set((env ?? [:]).keys), Set(["consent", "read_at_ms", "day_start_ms", "day_end_ms", "per_turn_cpu_us"]))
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
