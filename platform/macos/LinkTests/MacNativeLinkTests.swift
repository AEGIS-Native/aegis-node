import XCTest
import AEGISNodeNative

final class MacNativeLinkTests: XCTestCase {
    func testLinkedTerminalSessionRejectsMalformedOpen() {
        let raw = Data("{}".utf8)
        var calls: Int32 = 0
        let callback: aegis_node_host_callback_v1 = { context, _, _, _, _, _ in
            context?.assumingMemoryBound(to: Int32.self).pointee += 1
            return -1
        }
        let pointer = withUnsafeMutablePointer(to: &calls) { context in
            raw.withUnsafeBytes { bytes in
                aegis_node_macos_session_open_v1(UnsafeMutableRawPointer(context), callback,
                    bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
        XCTAssertNil(pointer)
        XCTAssertEqual(calls, 0)
        raw.withUnsafeBytes { bytes in
            XCTAssertEqual(aegis_node_macos_session_read_v1(pointer,
                bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, 100), -1)
        }
        aegis_node_macos_session_close_v1(pointer)
    }
    func testLinkedPreflightRejectsMissingSessionWithoutCallback() {
        let raw = Data("{}".utf8)
        var calls: Int32 = 0
        let callback: aegis_node_host_callback_v1 = { context, _, _, _, _, _ in
            context?.assumingMemoryBound(to: Int32.self).pointee += 1
            return -1
        }
        let rc = withUnsafeMutablePointer(to: &calls) { ctx in
            raw.withUnsafeBytes { bytes in
                aegis_node_macos_session_preflight_v1(nil, UnsafeMutableRawPointer(ctx), callback,
                    bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
        XCTAssertEqual(rc, -1)
        XCTAssertEqual(calls, 0)
    }
    // Link and call the actual Rust static archive through the existing C ABI.
    // Synthetic observations only: no Keychain, network, worker or activation.
    func testLinkedObservationABI() {
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 15, 1200), 2_500_000)
        XCTAssertEqual(aegis_node_macos_observation_v1(
            2_500_000, 1000, 2000, 8192, 4096, 1100, 2100, 7, 1200), 0)
    }
}
