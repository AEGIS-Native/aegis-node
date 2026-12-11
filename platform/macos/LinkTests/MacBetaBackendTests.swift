#if AEGIS_MAC_BETA_TEST
import XCTest
import CryptoKit
import Security
@testable import AEGISNodePlatform

final class MacBetaBackendTests: XCTestCase {
    func testClosedSafetyClassificationMatchesExistingGate() {
        let p = MacResourceSafety.Policy(requireAC: true, minBatteryPercent: 50, minFreeBytes: 512, allowLowPower: false)
        func check(_ power: MacResourceSafety.Power, _ battery: UInt64?, _ free: UInt64,
                   _ thermal: Bool, _ low: Bool, _ at: UInt64, _ expected: String?) {
            let s = MacResourceSafety.Sample(power: power, batteryPercent: battery, freeBytes: free,
                thermalSafe: thermal, lowPower: low, observedAtMs: at)
            XCTAssertEqual(MacResourceSafety.betaDenial(s, p, nowMs: 2000), expected)
            XCTAssertEqual(MacResourceSafety.permits(s, p, nowMs: 2000), expected == nil)
        }
        check(.ac, nil, 512, true, false, 1900, nil)
        check(.battery, 90, 512, true, false, 1900, "AC_REQUIRED")
        check(.ac, 49, 512, true, false, 1900, "BATTERY")
        check(.ac, nil, 511, true, false, 1900, "FREE_MEMORY")
        check(.ac, nil, 512, false, false, 1900, "THERMAL")
        check(.ac, nil, 512, true, true, 1900, "LOW_POWER")
        check(.ac, nil, 512, true, false, 1000, "SAMPLE_STALE")
    }
    func testExactStagingAndPolicyDigest() {
        let p = Data("exact policy fixture".utf8)
        let digest = SHA256.hash(data: p).map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(MacBetaTestBackend.approved(p, digest: digest))
        XCTAssertFalse(MacBetaTestBackend.approved(p + Data([0]), digest: digest))
        XCTAssertFalse(MacBetaTestBackend.approved(p, digest: nil))
        XCTAssertTrue(MacBetaTestBackend.permits(origin: MacBetaTestBackend.stagingOrigin, service: "aegis.beta.fixture"))
        XCTAssertFalse(MacBetaTestBackend.permits(origin: "https://hub.example", service: "aegis.beta.fixture"))
        XCTAssertFalse(MacBetaTestBackend.permits(origin: MacBetaTestBackend.stagingOrigin, service: "production"))
    }
    func testNativeEnrollmentProofUsesExistingTestKeyAndRejectsWrongOrigin() throws {
        let service = "aegis.beta." + UUID().uuidString
        let node = "nod_2222222222222222"
        let crypto = try MacDeviceCrypto(service: service, nodeID: node)
        let publicKey = try crypto.initializeNew()
        let code = "aaw_cc_" + String(repeating: "1", count: 8) + "_" + String(repeating: "2", count: 32)
        let issued = UInt64(Date().timeIntervalSince1970 * 1000)
        var input: [String: Any] = ["origin":MacBetaTestBackend.stagingOrigin,"key_service":service,
                                   "node_id":node,"code":code,"issued_at_ms":issued]
        let proof = try MacBetaTestBackend.enrollmentProof(JSONSerialization.data(withJSONObject: input))
        let data = try XCTUnwrap(MacKeychainAuthority.object(proof))
        XCTAssertEqual(data["public_key_b64"] as? String, publicKey.base64EncodedString())
        XCTAssertEqual(data["issued_at_ms"] as? UInt64, issued)
        let hash = SHA256.hash(data: Data(code.utf8)).map { String(format: "%02x", $0) }.joined()
        let message = "aegis-node-enroll/v1|\(MacBetaTestBackend.stagingOrigin)|\(hash)|\(node)|\(publicKey.base64EncodedString())|\(issued)"
        let sig = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(data["signature_b64"] as? String)))
        XCTAssertTrue(try Curve25519.Signing.PublicKey(rawRepresentation: publicKey).isValidSignature(sig, for: Data(message.utf8)))
        input["origin"] = "https://hub.example"
        XCTAssertThrowsError(try MacBetaTestBackend.enrollmentProof(JSONSerialization.data(withJSONObject: input)))
        input["origin"] = MacBetaTestBackend.stagingOrigin
        input["issued_at_ms"] = UInt64(1)
        XCTAssertThrowsError(try MacBetaTestBackend.enrollmentProof(JSONSerialization.data(withJSONObject: input)))
    }
    func testIsolatedRealFileKeychainAndAddOnlySlots() throws {
        let service = "aegis.beta." + UUID().uuidString
        let node = "nod_1111111111111111"
        let crypto = try MacDeviceCrypto(service: service, nodeID: node)
        let publicKey = try crypto.initializeNew()
        XCTAssertEqual(publicKey.count, 32)
        XCTAssertEqual(try crypto.publicKey(), publicKey)
        XCTAssertThrowsError(try crypto.initializeNew())
        XCTAssertEqual(try crypto.signEd25519(Data("fixture".utf8)).count, 64)
        XCTAssertTrue(crypto.installerSlotsEmpty())
        let record = Data("synthetic record, no credential".utf8)
        try crypto.addValidatedEnrollmentRecord(record)
        XCTAssertEqual(try crypto.loadEnrollmentRecord(), record)
        XCTAssertThrowsError(try crypto.addValidatedEnrollmentRecord(record))
        XCTAssertFalse(crypto.installerSlotsEmpty())
        try crypto.addValidatedInstallerPolicy(Data("synthetic policy".utf8))
        XCTAssertThrowsError(try crypto.addValidatedInstallerPolicy(Data("replacement".utf8)))
        let authority = try MacKeychainAuthority(keyService: service, nodeID: node, ownerPolicyGeneration: 1)
        XCTAssertFalse(authority.executionAllowed() == true)
        print("test approval backend, file keychain; synthetic record only")
    }
}
#endif
