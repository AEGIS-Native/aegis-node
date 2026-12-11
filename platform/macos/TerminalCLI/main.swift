import Foundation
import Darwin
import AEGISNodePlatform

// Installation is a separate explicit owner-authenticated subcommand.
 // Run and recover never publish policy, and no command automatically retries.
// Require one explicit command and a bounded non-secret selection on stdin.
let args = Array(CommandLine.arguments.dropFirst())
guard args == ["run"] || args == ["run-batch"] || args == ["recover"] || args == ["install"] else {
    print("Usage: aegis-node-mac-terminal install|run|run-batch|recover (non-secret selection JSON on stdin)")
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
        if args == ["install"] { exit(MacTerminalCommand.install(raw)) }
        if args == ["run-batch"] { exit(MacTerminalCommand.runBatch(raw)) }
        exit(MacTerminalCommand.run(raw, recoveryOnly: args == ["recover"]))
    } else { exit(2) }
} catch {
    print("INVALID_SELECTION")
    exit(2)
}
