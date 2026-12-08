// swift-tools-version: 5.9
import PackageDescription

// Compile-only native adapter library. No executable, installer, LaunchAgent,
// network permission or automatic enrollment. App signing and real-device
// Keychain access are separate integration gates.
let package = Package(
    name: "AEGISNodePlatform",
    platforms: [.macOS(.v12)],
    products: [.library(name: "AEGISNodePlatform", targets: ["AEGISNodePlatform"])],
    targets: [
        .target(name: "AEGISNodePlatform", path: ".", sources: ["NodePlatform.swift"])
    ]
)
