// One-shot loopback return (RFC 8252 7.3): listens on the loopback interface, ephemeral port, only for the pairing; the first request to
// /device/return with the right Host ends it. Anything else gets a 404 and does not end it. Closes after one answer or the timeout.
import Foundation
import Network

final class LoopbackListener {
    private let queue = DispatchQueue(label: "aegis.node.loopback")
    private var listener: NWListener?
    private var port: UInt16 = 0
    private var waiter: CheckedContinuation<String, Error>?
    private var delivered: String?
    private var finished = false
    private var armedState: String?

    /// Starts the listener; returns the port the OS gave (1024-65535).
    func start() async throws -> UInt16 {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<UInt16, Error>) in
            queue.async {
                let params = NWParameters.tcp
                params.requiredInterfaceType = .loopback
                guard let listener = try? NWListener(using: params, on: .any) else { cont.resume(throwing: PairingError.listener); return }
                self.listener = listener
                var answered = false
                listener.stateUpdateHandler = { state in
                    if answered { return }
                    switch state {
                    case .ready:
                        answered = true
                        if let p = listener.port?.rawValue, p >= 1024 { self.port = p; cont.resume(returning: p) } else { cont.resume(throwing: PairingError.listener) }
                    case .failed, .cancelled:
                        answered = true
                        cont.resume(throwing: PairingError.listener)
                    default: break
                    }
                }
                listener.newConnectionHandler = { connection in self.handle(connection) }
                listener.start(queue: self.queue)
            }
        }
    }

    /// The state of THIS pairing. A return with any other state (or none, or two) is answered 404 and does not end the wait.
    func arm(state: String) { queue.async { self.armedState = state } }

    /// The request target ("/device/return?code=...") of the one valid return, or PairingError.expired after the timeout.
    func waitForReturn(timeout: TimeInterval) async throws -> String {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
            queue.async {
                if let target = self.delivered { cont.resume(returning: target); return }
                if self.finished { cont.resume(throwing: PairingError.cancelled); return }
                self.waiter = cont
                self.queue.asyncAfter(deadline: .now() + timeout) {
                    if let waiting = self.waiter { self.waiter = nil; self.shutdown(); waiting.resume(throwing: PairingError.expired) }
                }
            }
        }
    }

    func cancel() {
        queue.async {
            if let waiting = self.waiter { self.waiter = nil; waiting.resume(throwing: PairingError.cancelled) }
            self.shutdown()
        }
    }

    private func shutdown() {
        finished = true
        listener?.cancel()
        listener = nil
    }

    private func handle(_ connection: NWConnection) {
        connection.start(queue: queue)
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
            let head = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let lines = head.components(separatedBy: "\r\n")
            let first = lines.first?.split(separator: " ", omittingEmptySubsequences: true).map(String.init) ?? []
            let host = lines.dropFirst().first { $0.lowercased().hasPrefix("host:") }.map { $0.dropFirst(5).trimmingCharacters(in: .whitespaces) } ?? ""
            let hostOk = host == "127.0.0.1:" + String(self.port)
            let target = first.count == 3 && first[0] == "GET" ? first[1] : ""
            let path = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            let states = (URLComponents(string: "http://127.0.0.1" + target)?.queryItems ?? []).filter { $0.name == "state" }.map { $0.value ?? "" }
            let stateOk = self.armedState != nil && states.count == 1 && PairingCore.sameText(states[0], self.armedState!)
            let accept = hostOk && path == PairingCore.returnPath && stateOk && !self.finished && self.delivered == nil
            let body = accept ? "Return received. Go back to AEGIS Node to see whether this Mac connected." : "Not found."
            let reply = "HTTP/1.1 " + (accept ? "200 OK" : "404 Not Found") + "\r\ncontent-type: text/plain; charset=utf-8\r\ncache-control: no-store\r\nreferrer-policy: no-referrer\r\nconnection: close\r\ncontent-length: " + String(body.utf8.count) + "\r\n\r\n" + body
            connection.send(content: Data(reply.utf8), completion: .contentProcessed { _ in connection.cancel() })
            if accept {
                self.delivered = target
                if let waiting = self.waiter { self.waiter = nil; waiting.resume(returning: target) }
                self.shutdown()
            }
        }
    }
}
