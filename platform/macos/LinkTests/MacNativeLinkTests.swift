import XCTest
import AEGISNodeNative

final class MacNativeLinkTests: XCTestCase {
    // Link and call the actual Rust static archive through the existing C ABI.
    // Synthetic observations only: no Keychain, network, worker or activation.
    func testLinkedObservationABI() {
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 15, 1200), 2_500_000)
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 7, 1200), 0)
    }
}
