// swift-tools-version: 5.9
import PackageDescription

// Compile/link the native proof library, not a runnable host or installer.
// The owner build supplies the exact architecture-matching Rust archive
// with -Xlinker -L<absolute archive directory>. No network or auto enrollment.
let package = Package(
    name: "AEGISNodePlatform",
    platforms: [.macOS(.v12)],
    products: [.library(name: "AEGISNodePlatform", targets: ["AEGISNodePlatform"]), .executable(name: "AEGISNodeMac", targets: ["AEGISNodeMac"])],
    targets: [
        .systemLibrary(name: "AEGISNodeNative", path: "CBridge"),
        .target(name: "AEGISNodePlatform", dependencies: ["AEGISNodeNative"],
                path: ".", exclude: ["CBridge", "tests", "LinkTests", "App", "PairingTests"],
                sources: ["NodePlatform.swift", "NodeProofBridge.swift", "MacIdleCPU.swift", "MacResourceSafety.swift", "MacObservationBridge.swift",
                          "PairingCore.swift", "LoopbackListener.swift", "LoopbackRequestHead.swift", "PairingStore.swift", "PairingModel.swift"],
                linkerSettings: [.linkedLibrary("aegis_node_connect_adapter")]),
        .executableTarget(name: "AEGISNodeMac", dependencies: ["AEGISNodePlatform"], path: "App"),
        .testTarget(name: "MacNativeLinkTests", dependencies: ["AEGISNodePlatform", "AEGISNodeNative"],
                    path: "LinkTests"),
        .testTarget(name: "MacPairingTests", dependencies: ["AEGISNodePlatform", "AEGISNodeNative"],
                    path: "PairingTests")
    ]
)
