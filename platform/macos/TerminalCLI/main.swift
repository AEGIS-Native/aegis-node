import Foundation
import Darwin
import AEGISNodePlatform

// Installation is a separate explicit owner-authenticated subcommand.
 // Run and recover never publish policy, and no command automatically retries.
// Require one explicit command and a bounded non-secret selection on stdin.
let args = Array(CommandLine.arguments.dropFirst())
#if AEGIS_MAC_BETA_TEST
let betaKeyCommand = args == ["beta-init-key"]
let betaProofCommand = args == ["beta-enroll-proof"]
#else
let betaKeyCommand = false
let betaProofCommand = false
#endif
guard args == ["run"] || args == ["run-batch"] || args == ["recover"] || args == ["install"] || betaKeyCommand || betaProofCommand else {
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
#if AEGIS_MAC_BETA_TEST
        if betaKeyCommand { exit(MacTerminalCommand.betaInitializeKey(raw)) }
        if betaProofCommand {
            let rc = MacTerminalCommand.betaEnrollmentProof(raw)
            raw.resetBytes(in: 0..<raw.count)
            exit(rc)
        }
#endif
        if args == ["install"] { exit(MacTerminalCommand.install(raw)) }
        if args == ["run-batch"] { exit(MacTerminalCommand.runBatch(raw)) }
        exit(MacTerminalCommand.run(raw, recoveryOnly: args == ["recover"]))
    } else { exit(2) }
} catch {
    print("INVALID_SELECTION")
    exit(2)
}
