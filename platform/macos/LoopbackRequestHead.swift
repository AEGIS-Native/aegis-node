// NE9: bounded incremental HTTP header parsing for the existing loopback return.
// No listener, credential, authority, or token exchange in this pure helper.
import Foundation

struct LoopbackRequestHead {
    static let limit = 8192
    enum Result: Equatable { case pending, rejected, target(String) }
    private var bytes = Data()
    var remaining: Int { Self.limit - bytes.count }

    mutating func append(_ chunk: Data, port: UInt16) -> Result {
        guard port >= 1024, chunk.count <= remaining else { return .rejected }
        bytes.append(chunk)
        let terminator = Data([13, 10, 13, 10])
        guard let end = bytes.range(of: terminator) else {
            return remaining > 0 ? .pending : .rejected
        }
        // One GET, no body or pipelined request. Never accept partial headers.
        guard end.upperBound == bytes.endIndex,
              let head = String(data: bytes[..<end.lowerBound], encoding: .utf8) else { return .rejected }
        let lines = head.components(separatedBy: "\r\n")
        guard let first = lines.first else { return .rejected }
        let request = first.split(separator: " ", omittingEmptySubsequences: false)
        guard request.count == 3, request[0] == "GET",
              request[2] == "HTTP/1.1" || request[2] == "HTTP/1.0",
              request[1].hasPrefix("/"), !request[1].hasPrefix("//"),
              request[1].utf8.allSatisfy({ (33...126).contains($0) && $0 != 35 }) else { return .rejected }
        var host: String?, contentLength: String?
        let token = Set("!#$%&'*+-.^_`|~".utf8)
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return .rejected }
            let name = line[..<colon]
            guard !name.isEmpty, name.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || token.contains($0) }) else { return .rejected }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !value.utf8.contains(where: { $0 < 32 && $0 != 9 || $0 == 127 }) else { return .rejected }
            switch name.lowercased() {
            case "host":
                guard host == nil else { return .rejected }
                host = value
            case "content-length":
                guard contentLength == nil, value == "0" else { return .rejected }
                contentLength = value
            case "transfer-encoding": return .rejected
            default: break
            }
        }
        guard host == "127.0.0.1:" + String(port) else { return .rejected }
        return .target(String(request[1]))
    }
}
