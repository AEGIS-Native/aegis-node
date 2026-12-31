import XCTest
import CryptoKit
import Security
import AEGISNodeNative
@testable import AEGISNodePlatform

private final class KeyBox { let key: Curve25519.Signing.PrivateKey; init(_ key: Curve25519.Signing.PrivateKey) { self.key = key } }

final class MacPairingTests: XCTestCase {
    #if DEBUG || AEGIS_NODE_STAGING
    private let expected = "https://staging.aegishome.org"
    private let other = "https://hub.aegishome.org"
    #else
    private let expected = "https://hub.aegishome.org"
    private let other = "https://staging.aegishome.org"
    #endif

    private func pending(port: UInt16 = 49321, at: Date = Date()) -> PendingPairing {
        PendingPairing(state: "state-abc", verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", port: port, createdAt: at,
                       publicKeyB64: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")
    }
    private let code = "devc_" + String(repeating: "ab", count: 32)

    func testPkceVectorFromRFC7636() {
        XCTAssertEqual(PairingCore.s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        XCTAssertGreaterThanOrEqual(PairingCore.newPending(port: 50000, publicKey: Data(repeating: 1, count: 32)).verifier.count, 43)
    }

    func testAuthorizeUrlCarriesTheLoopbackRedirectAndNoRawBase64Plus() {
        let url = PairingCore.authorizeURL(pending(), label: "  Founder  Mac <x> ").absoluteString
        XCTAssertTrue(url.hasPrefix(expected + "/oauth/authorize?response_type=code"))
        XCTAssertTrue(url.contains("client_id=aegisnode_mac"))
        XCTAssertTrue(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A49321%2Fdevice%2Freturn"))
        XCTAssertTrue(url.contains("code_challenge_method=S256"))
        XCTAssertTrue(url.contains("device_public_key=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA%3D"))
        XCTAssertTrue(url.contains("device_label=Founder%20Mac%20x"))
        XCTAssertFalse(url.contains("+"))
        let key = PairingCore.authorizeURL(PendingPairing(state: "s", verifier: "v", challenge: "c", port: 50000, createdAt: Date(), publicKeyB64: "ab+/cd=="), label: "m").absoluteString
        XCTAssertTrue(key.contains("device_public_key=ab%2B%2Fcd%3D%3D"))
    }

    func testReturnParsing() throws {
        let p = pending()
        XCTAssertEqual(try PairingCore.parseReturn(target: "/device/return?code=" + code + "&state=state-abc&iss=" + PairingCore.q(expected), pending: p), code)
        func fails(_ target: String, _ expected: PairingError, at: Date = Date(), file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertThrowsError(try PairingCore.parseReturn(target: target, pending: p, now: at), file: file, line: line) { XCTAssertEqual($0 as? PairingError, expected, file: file, line: line) }
        }
        fails("/other?code=" + code + "&state=state-abc", .returnInvalid)
        fails("/device/return?code=" + code + "&state=other", .stateMismatch)
        fails("/device/return?code=" + code, .stateMismatch)
        fails("/device/return?code=" + code + "&state=state-abc&iss=" + PairingCore.q(other), .returnInvalid)
        fails("/device/return?code=" + code + "&state=state-abc&iss=https%3A%2F%2Fevil.example", .returnInvalid)
        fails("/device/return?error=access_denied&state=state-abc", .consentDenied)
        fails("/device/return?state=state-abc", .codeInvalid)
        fails("/device/return?code=devc_short&state=state-abc", .codeInvalid)
        fails("/device/return?code=" + code + "&state=state-abc", .expired, at: p.createdAt.addingTimeInterval(601))
        fails("/device/return?code=" + code + "&state=state-abc&state=state-abc", .returnInvalid)
        fails("/device/return?code=" + code + "&code=" + code + "&state=state-abc", .returnInvalid)
    }

    func testExchangeBodyIsFormEncodedWithTheExactRedirect() {
        let body = String(data: PairingCore.exchangeForm(code: code, pending: pending(), issuedAtMs: 1796738000000, signatureB64: "a+b/c=="), encoding: .utf8)!
        XCTAssertTrue(body.hasPrefix("grant_type=authorization_code&client_id=aegisnode_mac&code=" + code))
        XCTAssertTrue(body.contains("&redirect_uri=http%3A%2F%2F127.0.0.1%3A49321%2Fdevice%2Freturn&code_verifier="))
        XCTAssertTrue(body.hasSuffix("&device_issued_at=1796738000000&device_signature=a%2Bb%2Fc%3D%3D"))
    }

    func testExchangeResponseValidation() throws {
        let good: [String: Any] = ["token_type": "Bearer", "node": ["node_id": "nod_0123456789abcdef"], "node_credential": "aaw_nod_" + String(repeating: "a", count: 12) + "_" + String(repeating: "b", count: 48),
            "agent": ["agent_id": "agt_0123456789ab", "handle": "macagent"], "agent_credential": "aaw_agt_" + String(repeating: "c", count: 12) + "_" + String(repeating: "d", count: 48), "agent_scopes": ["read", "claim", "write"]]
        let paired = try PairingCore.parseExchange(JSONSerialization.data(withJSONObject: good), slotId: "nod_x")
        XCTAssertEqual([paired.agentHandle, paired.nodeId], ["macagent", "nod_0123456789abcdef"])
        var bad = good; bad["agent_scopes"] = ["read", "claim", "write", "discuss"]
        XCTAssertThrowsError(try PairingCore.parseExchange(JSONSerialization.data(withJSONObject: bad), slotId: "nod_x"))
        bad = good; bad["agent_credential"] = good["node_credential"]
        XCTAssertThrowsError(try PairingCore.parseExchange(JSONSerialization.data(withJSONObject: bad), slotId: "nod_x"))
        XCTAssertThrowsError(try PairingCore.parseExchange(Data("{\"error\":\"invalid_grant\"}".utf8), slotId: "nod_x")) { XCTAssertEqual($0 as? PairingError, .server("invalid_grant")) }
    }

    // The signature the existing Rust proof builder makes over the shared vector text (the Hub test "shared vector"), checked with CryptoKit.
    func testRustExchangeProofSignsTheSharedVectorText() throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let origin = PairingCore.origin
        let hash = "937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de" // sha256 of "devc_" + "ab" * 32, same as the Hub vector
        XCTAssertEqual(SHA256.hash(data: Data(code.utf8)).map { String(format: "%02x", $0) }.joined(), hash)
        let request = Data(("{\"origin\":\"" + origin + "\",\"code_sha256_hex\":\"" + hash + "\",\"expected_public_key_b64\":\"" + pubB64 + "\",\"issued_at_ms\":1796738000000}").utf8)
        let box = Unmanaged.passRetained(KeyBox(key))
        defer { box.release() }
        let callback: aegis_node_crypto_callback_v1 = { context, op, input, count, output, capacity in
            guard let context, let output else { return -1 }
            let k = Unmanaged<KeyBox>.fromOpaque(context).takeUnretainedValue().key
            let bytes = input.map { Data(bytes: $0, count: count) } ?? Data()
            let result: Data
            switch op {
            case 1: result = k.publicKey.rawRepresentation
            case 2: result = Data(SHA256.hash(data: bytes))
            case 3: guard let s = try? k.signature(for: bytes) else { return -1 }; result = s
            default: return -1
            }
            guard result.count == capacity else { return -1 }
            result.copyBytes(to: output, count: capacity)
            return 0
        }
        var out = [UInt8](repeating: 0, count: 512)
        let n = request.withUnsafeBytes { input in out.withUnsafeMutableBytes { o in
            aegis_node_native_device_exchange_proof_v1(1, box.toOpaque(), callback, input.bindMemory(to: UInt8.self).baseAddress, input.count, o.bindMemory(to: UInt8.self).baseAddress, o.count) } }
        XCTAssertGreaterThan(n, 0)
        let proof = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(out.prefix(Int(n)))) as? [String: Any])
        XCTAssertEqual(proof["public_key_b64"] as? String, pubB64)
        let signature = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(proof["signature_b64"] as? String)))
        let text = "aegis-node-enroll/v1|" + origin + "|" + hash + "||" + pubB64 + "|1796738000000"
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: Data(text.utf8)), "the proof must be over exactly the Hub's enroll text")
    }

    private func get(_ port: UInt16, _ target: String) async throws -> (Int, String) {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:" + String(port) + target)!)
        request.timeoutInterval = 5
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, String(data: data, encoding: .utf8) ?? "")
    }

    func testLoopbackListenerAnswersOnlyTheReturnPathOnceAndThenCloses() async throws {
        let listener = LoopbackListener()
        let port = try await listener.start()
        listener.arm(state: "y")
        XCTAssertGreaterThanOrEqual(port, 1024)
        let other = try await get(port, "/favicon.ico")
        XCTAssertEqual(other.0, 404)
        // a return with another state, no state or two states is NOT the answer: 404, and the wait goes on
        for bad in ["/device/return?code=x&state=wrong", "/device/return?code=x", "/device/return?code=x&state=y&state=y", "/device/return?code=x&state=wrong&state=y"] {
            let refused = try await get(port, bad)
            XCTAssertEqual(refused.0, 404, bad)
        }
        async let waited = listener.waitForReturn(timeout: 10)
        let ok = try await get(port, "/device/return?code=x&state=y")
        XCTAssertEqual(ok.0, 200)
        XCTAssertFalse(ok.1.contains("Connected"), "the browser page must not claim success before the app has checked and saved")
        XCTAssertTrue(ok.1.hasPrefix("Return received."))
        let returned = try await waited
        XCTAssertEqual(returned, "/device/return?code=x&state=y")
        try await Task.sleep(nanoseconds: 300_000_000)
        do { _ = try await get(port, "/device/return?code=again&state=y"); XCTFail("the listener must be closed after one answer") } catch { /* connection refused: closed */ }
    }

    func testLoopbackListenerTimesOut() async throws {
        let listener = LoopbackListener()
        _ = try await listener.start()
        listener.arm(state: "y")
        do { _ = try await listener.waitForReturn(timeout: 0.3); XCTFail("must time out") } catch { XCTAssertEqual(error as? PairingError, .expired) }
    }

    // The real Keychain with the app's own key class. An unsigned test run cannot use the Data Protection Keychain (-34018); the login Keychain path must work.
    func testKeychainKeyRoundTripInTheLoginKeychain() throws {
        let slot = PairingStore.newSlotId()
        let crypto = try MacDeviceCrypto(service: "aegis-node-mac-test", nodeID: slot, dataProtection: false)
        let pub: Data
        do { pub = try crypto.initializeNew() } catch NodePlatformError.keychain(let status) { throw XCTSkip("login Keychain not usable here: " + String(status)) }
        XCTAssertEqual(pub.count, 32)
        XCTAssertEqual(try crypto.publicKey(), pub)
        let message = Data("aegis-node-enroll/v1|test".utf8)
        let signature = try crypto.signEd25519(message)
        XCTAssertTrue(try Curve25519.Signing.PublicKey(rawRepresentation: pub).isValidSignature(signature, for: message))
        XCTAssertThrowsError(try crypto.initializeNew(), "a second initializeNew on the same slot must refuse")
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "aegis-node-mac-test", kSecAttrAccount as String: slot]
        SecItemDelete(query as CFDictionary) // test cleanup of the test item only
    }

    func testDataProtectionKeychainResultIsReportedNotAssumed() throws {
        let slot = PairingStore.newSlotId()
        let crypto = try MacDeviceCrypto(service: "aegis-node-mac-test", nodeID: slot, dataProtection: true)
        do { _ = try crypto.initializeNew(); print("DATA_PROTECTION_KEYCHAIN=available") }
        catch NodePlatformError.keychain(let status) { print("DATA_PROTECTION_KEYCHAIN=refused status=" + String(status)) }
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "aegis-node-mac-test", kSecAttrAccount as String: slot, kSecUseDataProtectionKeychain as String: true]
        SecItemDelete(query as CFDictionary)
    }
}
