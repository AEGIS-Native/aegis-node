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
        // Bound the whole header read, not each TCP fragment. No retry or
        // permission change. A slow/invalid request cannot consume the return.
        let deadline = DispatchTime.now() + 5
        queue.asyncAfter(deadline: deadline) { connection.cancel() }
        receiveHead(connection, head: LoopbackRequestHead(), deadline: deadline)
    }

    private func receiveHead(_ connection: NWConnection, head: LoopbackRequestHead, deadline: DispatchTime) {
        guard !finished, DispatchTime.now() < deadline, head.remaining > 0 else { connection.cancel(); return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: head.remaining) { data, _, complete, error in
            guard !self.finished, DispatchTime.now() < deadline, error == nil,
                  let data, !data.isEmpty else { connection.cancel(); return }
            var next = head
            switch next.append(data, port: self.port) {
            case .pending:
                if complete { self.answer(connection, target: "") }
                else { self.receiveHead(connection, head: next, deadline: deadline) }
            case .rejected: self.answer(connection, target: "")
            case .target(let target): self.answer(connection, target: target)
            }
        }
    }

    private func answer(_ connection: NWConnection, target: String) {
        let path = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        let states = (URLComponents(string: "http://127.0.0.1" + target)?.queryItems ?? []).filter { $0.name == "state" }.map { $0.value ?? "" }
        let stateOk = armedState != nil && states.count == 1 && PairingCore.sameText(states[0], armedState!)
        let accept = path == PairingCore.returnPath && stateOk && !finished && delivered == nil
        let body = accept ? "Return received. Go back to the Aegis node app; it shows the result." : "Not found."
        let reply = "HTTP/1.1 " + (accept ? "200 OK" : "404 Not Found") + "\r\ncontent-type: text/plain; charset=utf-8\r\ncache-control: no-store\r\nreferrer-policy: no-referrer\r\nconnection: close\r\ncontent-length: " + String(body.utf8.count) + "\r\n\r\n" + body
        connection.send(content: Data(reply.utf8), completion: .contentProcessed { _ in connection.cancel() })
        if accept {
            delivered = target
            if let waiting = waiter { waiter = nil; waiting.resume(returning: target) }
            shutdown()
        }
    }
}
