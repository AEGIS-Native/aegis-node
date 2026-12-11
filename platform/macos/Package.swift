// swift-tools-version: 5.9
import PackageDescription

// Native library plus explicit owner-invoked Terminal executable; not an installer.
// The owner build supplies the exact architecture-matching Rust archive
// with -Xlinker -L<absolute archive directory>. No network or auto enrollment.
let package = Package(
    name: "AEGISNodePlatform",
    platforms: [.macOS(.v12)],
    products: [.library(name: "AEGISNodePlatform", targets: ["AEGISNodePlatform"]),
               .executable(name: "aegis-node-mac-terminal", targets: ["MacTerminalCLI"])],
    targets: [
        .systemLibrary(name: "AEGISNodeNative", path: "CBridge"),
        .target(name: "AEGISNodePlatform", dependencies: ["AEGISNodeNative"],
                path: ".", exclude: ["CBridge", "tests", "LinkTests", "TerminalCLI"],
                sources: ["NodePlatform.swift", "NodeProofBridge.swift", "MacIdleCPU.swift", "MacResourceSafety.swift", "MacObservationBridge.swift", "MacTerminalSession.swift", "MacKeychainAuthority.swift", "MacTerminalCommand.swift", "MacBetaSequence.swift", "MacBetaTestBackend.swift"],
                linkerSettings: [.linkedLibrary("aegis_node_fixed_worker")]),
        .executableTarget(name: "MacTerminalCLI", dependencies: ["AEGISNodePlatform"], path: "TerminalCLI"),
        .testTarget(name: "MacNativeLinkTests", dependencies: ["AEGISNodePlatform", "AEGISNodeNative"],
                    path: "LinkTests")
    ]
)
