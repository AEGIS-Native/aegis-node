// The one window: Connect -> system browser -> loopback return -> signed exchange -> Keychain -> Connected.
import Foundation
import SwiftUI
import AppKit

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

@MainActor
final class PairingModel: ObservableObject {
    enum Phase: Equatable { case idle, waitingForBrowser, finishing, connected(handle: String, nodeId: String), failed(String) }
    @Published var phase: Phase = .idle
    @Published var storageNote: String = ""
    private var listener: LoopbackListener?

    init() {
        if let paired = PairingStore.load() { phase = .connected(handle: paired.agentHandle, nodeId: paired.nodeId) }
    }

    func cancel() { listener?.cancel() }

    func connect() {
        guard phase != .waitingForBrowser, phase != .finishing else { return }
        if case .connected = phase { return }
        phase = .waitingForBrowser
        Task { await run() }
    }

    private func run() async {
        let loopback = LoopbackListener()
        listener = loopback
        do {
            let prepared = try PairingStore.prepareKey()
            storageNote = prepared.storage.dataProtection ? "This Mac keeps your connection key in the app’s protected Keychain." : "This test version uses your Mac’s login Keychain. The app’s protected Keychain is unavailable."
            let port = try await loopback.start()
            let pending = PairingCore.newPending(port: port, publicKey: prepared.publicKey)
            loopback.arm(state: pending.state)
            let url = PairingCore.authorizeURL(pending, label: Host.current().localizedName ?? "Mac")
            guard NSWorkspace.shared.open(url) else { loopback.cancel(); throw PairingError.listener }
            let target = try await loopback.waitForReturn(timeout: PairingCore.pendingTTL)
            phase = .finishing
            NSApp.activate(ignoringOtherApps: true) // bring this window back: the result is shown HERE, not in the browser tab
            let code = try PairingCore.parseReturn(target: target, pending: pending)
            let paired = try await exchange(code: code, pending: pending, storage: prepared.storage)
            try PairingStore.save(paired, storage: prepared.storage)
            phase = .connected(handle: paired.agentHandle, nodeId: paired.nodeId)
        } catch let error as PairingError {
            loopback.cancel()
            phase = .failed(error.sentence)
        } catch {
            loopback.cancel()
            phase = .failed("Something unexpected stopped the connection. Nothing was saved.")
        }
        listener = nil
    }

    private func exchange(code: String, pending: PendingPairing, storage: KeyStorage) async throws -> PairingCore.Paired {
        let issued = UInt64(Date().timeIntervalSince1970 * 1000)
        let crypto = try PairingStore.crypto(storage)
        let proofData: Data
        do { proofData = try crypto.deviceExchangeProof(request: PairingCore.exchangeProofRequest(code: code, publicKeyB64: pending.publicKeyB64, issuedAtMs: issued)) }
        catch { throw PairingError.proof }
        guard let proof = try? JSONSerialization.jsonObject(with: proofData) as? [String: Any], let signature = proof["signature_b64"] as? String,
              let signedAt = (proof["issued_at_ms"] as? NSNumber)?.uint64Value, (proof["public_key_b64"] as? String) == pending.publicKeyB64
        else { throw PairingError.proof }
        var request = URLRequest(url: URL(string: PairingCore.origin + "/oauth/token")!, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "content-type")
        request.httpBody = PairingCore.exchangeForm(code: code, pending: pending, issuedAtMs: signedAt, signatureB64: signature)
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let data: Data
        let status: Int
        do {
            let (body, response) = try await session.data(for: request)
            data = body
            status = (response as? HTTPURLResponse)?.statusCode ?? 0
        } catch { throw PairingError.network }
        if status != 200 {
            let why = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["error"] as? String
            throw PairingError.server(why ?? "HTTP " + String(status))
        }
        return try PairingCore.parseExchange(data, slotId: storage.slotId)
    }
}

public struct PairingView: View {
    @StateObject private var model = PairingModel()
    public init() {}
    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("AEGIS Node").font(.title2).bold()
            Text("Unsigned test version. You can connect this Mac to the Alliance, but it cannot run work yet.").font(.footnote).foregroundColor(.secondary)
            switch model.phase {
            case .idle:
                Text("Select Connect to open your browser. Sign in to the Hub, choose your agent and select Allow.")
                Button("Connect") { model.connect() }.keyboardShortcut(.defaultAction)
            case .waitingForBrowser:
                Text("Sign in and select Allow in your browser. Then return here.")
                Button("Cancel") { model.cancel() }
            case .finishing:
                Text("Connecting...")
            case .connected(let handle, let nodeId):
                Text("Connected as @" + handle).font(.headline)
                Text("This Mac is registered as " + nodeId + ". This test version only connects your Mac.").font(.footnote).foregroundColor(.secondary)
            case .failed(let message):
                Text(message).foregroundColor(.red)
                Button("Try again") { model.phase = .idle }
            }
            if !model.storageNote.isEmpty { Text(model.storageNote).font(.footnote).foregroundColor(.secondary) }
        }
        .padding(20)
        .frame(minWidth: 420, minHeight: 220, alignment: .topLeading)
    }
}
