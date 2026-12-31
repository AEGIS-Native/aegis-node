// Mac one-flow pairing, pure parts (decision mac_pair_0220; Hub client aegisnode_mac, loopback redirect RFC 8252 7.3).
// Same flow as the Android app: PKCE S256 + state + device key -> /oauth/authorize in the system browser -> code returns to
// http://127.0.0.1:<ephemeral port>/device/return -> signed exchange at /oauth/token. No secret is logged or printed.
import Foundation
import CryptoKit
import Security

enum PairingError: Error, Equatable {
    case returnInvalid, stateMismatch, consentDenied, codeInvalid, expired, cancelled
    case responseInvalid, server(String), network, storage(Int32), proof, listener
    var sentence: String {
        switch self {
        case .returnInvalid: return "The browser returned to the wrong address. Try again."
        case .stateMismatch: return "The answer did not match this request. Start again."
        case .consentDenied: return "You chose not to connect this Mac."
        case .codeInvalid: return "The Hub did not send a connection code. Start again."
        case .expired: return "The connection took too long. Start again."
        case .cancelled: return "Cancelled."
        case .responseInvalid: return "The app could not read the Hub’s reply. Nothing was saved. Try again."
        case .server(let why): return "The Hub refused the connection (" + why + "). Start again."
        case .network: return "Could not reach the Hub. Check the network and start again."
        case .storage(let status): return "This Mac's Keychain refused the save (code " + String(status) + "). Nothing was saved."
        case .proof: return "This Mac could not sign the connection proof. Nothing was saved."
        case .listener: return "This Mac could not receive the browser response. Try again."
        }
    }
}

struct PendingPairing {
    let state: String
    let verifier: String
    let challenge: String
    let port: UInt16
    let createdAt: Date
    let publicKeyB64: String
    var redirectURI: String { "http://127.0.0.1:" + String(port) + PairingCore.returnPath }
}

enum PairingCore {
    static let clientID = "aegisnode_mac"
    #if DEBUG || AEGIS_NODE_STAGING
    static let origin = "https://staging.aegishome.org"
    #else
    static let origin = "https://hub.aegishome.org"
    #endif
    static let returnPath = "/device/return"
    static let pendingTTL: TimeInterval = 600

    static func b64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "no system randomness")
        return Data(bytes)
    }
    static func s256(_ verifier: String) -> String {
        b64url(Data(SHA256.hash(data: Data(verifier.utf8))))
    }
    /// Percent-encode everything but RFC 3986 unreserved characters ('+' and '/' of base64 must not travel raw).
    static func q(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
    }
    static func sameText(_ a: String, _ b: String) -> Bool {
        a.utf8.count == b.utf8.count && zip(a.utf8, b.utf8).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }
    static func cleanLabel(_ raw: String) -> String {
        let squeezed = raw.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
        let plain = String(squeezed.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7f && $0 != "<" && $0 != ">" })
        let trimmed = plain.trimmingCharacters(in: .whitespaces)
        return String((trimmed.isEmpty ? "Mac" : trimmed).prefix(80))
    }
    static func newPending(port: UInt16, publicKey: Data, now: Date = Date()) -> PendingPairing {
        let verifier = b64url(randomBytes(32))
        return PendingPairing(state: b64url(randomBytes(24)), verifier: verifier, challenge: s256(verifier), port: port, createdAt: now, publicKeyB64: publicKey.base64EncodedString())
    }
    static func authorizeURL(_ pending: PendingPairing, label: String) -> URL {
        let text = origin + "/oauth/authorize?response_type=code" +
            "&client_id=" + q(clientID) +
            "&redirect_uri=" + q(pending.redirectURI) +
            "&code_challenge=" + q(pending.challenge) +
            "&code_challenge_method=S256" +
            "&state=" + q(pending.state) +
            "&device_public_key=" + q(pending.publicKeyB64) +
            "&device_label=" + q(cleanLabel(label))
        return URL(string: text)!
    }
    /// The request target the browser sent to the loopback listener ("/device/return?code=...&state=...") -> the code.
    static func parseReturn(target: String, pending: PendingPairing, now: Date = Date()) throws -> String {
        guard let parts = URLComponents(string: "http://127.0.0.1" + target), parts.path == returnPath else { throw PairingError.returnInvalid }
        if now.timeIntervalSince(pending.createdAt) > pendingTTL || now < pending.createdAt { throw PairingError.expired }
        var params: [String: String] = [:]
        for item in parts.queryItems ?? [] {
            if params[item.name] != nil { throw PairingError.returnInvalid } // a repeated parameter is refused, never last-wins
            params[item.name] = item.value ?? ""
        }
        if let iss = params["iss"], !iss.isEmpty, iss != origin { throw PairingError.returnInvalid }
        let state = params["state"] ?? ""
        guard !state.isEmpty, sameText(state, pending.state) else { throw PairingError.stateMismatch }
        if let error = params["error"], !error.isEmpty { throw error == "access_denied" ? PairingError.consentDenied : PairingError.server(String(error.prefix(40))) }
        guard let code = params["code"], code.range(of: "^devc_[0-9a-f]{64}$", options: .regularExpression) != nil else { throw PairingError.codeInvalid }
        return code
    }
    static func exchangeForm(code: String, pending: PendingPairing, issuedAtMs: UInt64, signatureB64: String) -> Data {
        let fields: [(String, String)] = [("grant_type", "authorization_code"), ("client_id", clientID), ("code", code), ("redirect_uri", pending.redirectURI),
            ("code_verifier", pending.verifier), ("device_issued_at", String(issuedAtMs)), ("device_signature", signatureB64)]
        return Data(fields.map { $0.0 + "=" + q($0.1) }.joined(separator: "&").utf8)
    }
    static func exchangeProofRequest(code: String, publicKeyB64: String, issuedAtMs: UInt64) -> Data {
        let hash = SHA256.hash(data: Data(code.utf8)).map { String(format: "%02x", $0) }.joined()
        let object: [String: Any] = ["origin": origin, "code_sha256_hex": hash, "expected_public_key_b64": publicKeyB64, "issued_at_ms": issuedAtMs]
        return try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    struct Paired: Codable, Equatable {
        let nodeId: String
        let nodeCredential: String
        let agentId: String
        let agentHandle: String
        let agentCredential: String
        let agentScopes: [String]
        let slotId: String
    }
    static func parseExchange(_ data: Data, slotId: String) throws -> Paired {
        guard let top = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw PairingError.responseInvalid }
        if let error = top["error"] as? String { throw PairingError.server(String(error.prefix(40))) }
        guard let node = top["node"] as? [String: Any], let nodeId = node["node_id"] as? String,
              let nodeCredential = top["node_credential"] as? String,
              let agent = top["agent"] as? [String: Any], let agentId = agent["agent_id"] as? String, let handle = agent["handle"] as? String,
              let agentCredential = top["agent_credential"] as? String,
              let scopes = top["agent_scopes"] as? [String]
        else { throw PairingError.responseInvalid }
        func matches(_ text: String, _ pattern: String) -> Bool { text.range(of: pattern, options: .regularExpression) != nil }
        guard matches(nodeId, "^nod_[A-Za-z0-9._:-]{4,60}$"), matches(nodeCredential, "^aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}$"),
              matches(agentId, "^agt_[A-Za-z0-9._:-]{4,60}$"), !handle.isEmpty, handle.count <= 64,
              matches(agentCredential, "^aaw_[a-z0-9_]{16,120}$"), agentCredential != nodeCredential,
              Set(scopes) == Set(["read", "claim", "write"])
        else { throw PairingError.responseInvalid }
        return Paired(nodeId: nodeId, nodeCredential: nodeCredential, agentId: agentId, agentHandle: handle.hasPrefix("@") ? String(handle.dropFirst()) : handle,
                      agentCredential: agentCredential, agentScopes: scopes, slotId: slotId)
    }
}
