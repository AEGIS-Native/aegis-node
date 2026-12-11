#if AEGIS_MAC_BETA_TEST
import XCTest
import CryptoKit
import Security
@testable import AEGISNodePlatform

final class MacBetaBackendTests: XCTestCase {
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
