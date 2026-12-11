import Foundation
import Darwin
import AEGISNodePlatform

// The executable performs no installation, policy write or automatic retry.
// Require one explicit command and a bounded non-secret selection on stdin.
let args = Array(CommandLine.arguments.dropFirst())
guard args == ["run"] || args == ["recover"] else {
    print("Usage: aegis-node-mac-terminal run|recover (non-secret selection JSON on stdin)")
    exit(2)
}
do {
    var raw = Data()
    while raw.count <= 4096 {
        guard let chunk = try FileHandle.standardInput.read(upToCount: 4097 - raw.count),
              !chunk.isEmpty else { break }
        raw.append(chunk)
    }
    guard raw.count <= 4096 else { print("INVALID_SELECTION"); exit(2) }
    if #available(macOS 12.0, *) {
        exit(MacTerminalCommand.run(raw, recoveryOnly: args == ["recover"]))
    } else { exit(2) }
} catch {
    print("INVALID_SELECTION")
    exit(2)
}
