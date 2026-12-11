// swift-tools-version: 5.9
import PackageDescription

// Compile/link the native proof library, not a runnable host or installer.
// The owner build supplies the exact architecture-matching Rust archive
// with -Xlinker -L<absolute archive directory>. No network or auto enrollment.
let package = Package(
    name: "AEGISNodePlatform",
    platforms: [.macOS(.v12)],
    products: [.library(name: "AEGISNodePlatform", targets: ["AEGISNodePlatform"])],
    targets: [
        .systemLibrary(name: "AEGISNodeNative", path: "CBridge"),
        .target(name: "AEGISNodePlatform", dependencies: ["AEGISNodeNative"],
                path: ".", exclude: ["CBridge", "tests", "LinkTests"],
                sources: ["NodePlatform.swift", "NodeProofBridge.swift", "MacIdleCPU.swift", "MacResourceSafety.swift", "MacObservationBridge.swift", "MacTerminalSession.swift", "MacKeychainAuthority.swift"],
                linkerSettings: [.linkedLibrary("aegis_node_fixed_worker")]),
        .testTarget(name: "MacNativeLinkTests", dependencies: ["AEGISNodePlatform", "AEGISNodeNative"],
                    path: "LinkTests")
    ]
)
