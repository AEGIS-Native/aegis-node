import SwiftUI
import AEGISNodePlatform

// Top-level @main-free entry: a plain SwiftPM executable that runs the SwiftUI app.
struct AegisNodeMacApp: App {
    var body: some Scene { WindowGroup("Aegis node") { PairingView() } }
}
AegisNodeMacApp.main()
