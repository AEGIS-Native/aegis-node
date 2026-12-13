import Foundation
@main struct LoopbackRequestCheck {
    static func main() {
        let port: UInt16 = 49321
        let target = "/device/return?code=x&state=y"
        let first = "GET \(target) HTTP/1.1\r\n"
        let host = "Host: 127.0.0.1:\(port)\r\n"
        let request = Data((first + host + "User-Agent: fixture\r\n\r\n").utf8)
        // Every possible TCP split, including splits inside CRLF and the Host.
        for split in 1..<request.count {
            var h = LoopbackRequestHead()
            precondition(h.append(Data(request.prefix(split)), port: port) == .pending)
            precondition(h.append(Data(request.dropFirst(split)), port: port) == .target(target))
        }
        var single = LoopbackRequestHead()
        precondition(single.append(request, port: port) == .target(target))
        var bytewise = LoopbackRequestHead()
        for (i, byte) in request.enumerated() {
            precondition(bytewise.append(Data([byte]), port: port) == (i == request.count - 1 ? .target(target) : .pending))
        }
        let bad = [
            first + "\r\n", first + "Host: localhost:\(port)\r\n\r\n",
            first + host + host + "\r\n", first + host + "Host : evil\r\n\r\n",
            first + host + " folded\r\n\r\n", first + host + "Content-Length: 1\r\n\r\n",
            first + host + "Transfer-Encoding: chunked\r\n\r\n",
            first + host + "\r\nx", "POST \(target) HTTP/1.1\r\n" + host + "\r\n",
            "GET //evil.example HTTP/1.1\r\n" + host + "\r\n",
            "GET \(target)#fragment HTTP/1.1\r\n" + host + "\r\n",
            "GET \(target) HTTP/2\r\n" + host + "\r\n",
            first + host + "X: a\u{0}b\r\n\r\n"
        ]
        for input in bad {
            var h = LoopbackRequestHead()
            precondition(h.append(Data(input.utf8), port: port) == .rejected)
        }
        var over = LoopbackRequestHead()
        precondition(over.append(Data(repeating: 65, count: LoopbackRequestHead.limit), port: port) == .rejected)
        var oversized = LoopbackRequestHead()
        precondition(oversized.append(Data(repeating: 65, count: LoopbackRequestHead.limit + 1), port: port) == .rejected)
        var incomplete = LoopbackRequestHead()
        precondition(incomplete.append(Data((first + host).utf8), port: port) == .pending)
        var zero = LoopbackRequestHead()
        precondition(zero.append(Data((first + host + "Content-Length: 0\r\n\r\n").utf8), port: port) == .target(target))
        print("Loopback header: \(request.count - 1) split positions + 19 cases PASS (portable Swift; no macOS Network runtime)")
    }
}
