// Compile with NodePlatform.swift and the Rust static library.
// Call only from the trusted app's explicitly selected existing key.
import Foundation
import AEGISNodeNative

@available(macOS 12.0, *)
private let nodeCryptoCallback: aegis_node_crypto_callback_v1 = { context, op, input, count, output, capacity in
    guard let context, let output, count >= 0, count <= 4096 else { return -1 }
    let key = Unmanaged<MacDeviceCrypto>.fromOpaque(context).takeUnretainedValue()
    let bytes: Data
    if count == 0 { bytes = Data() }
    else if let input { bytes = Data(bytes: input, count: count) }
    else { return -1 }
    do {
        let result: Data
        switch op {
        case 1 where count == 0: result = try key.publicKey()
        case 2 where count > 0: result = key.sha256(bytes)
        case 3 where count > 0: result = try key.signEd25519(bytes)
        default: return -1
        }
        guard result.count == capacity else { return -1 }
        result.copyBytes(to: output, count: capacity)
        return 0
    } catch { return -1 }
}

@available(macOS 12.0, *)
extension MacDeviceCrypto {
    // Input contains the one-use enrollment code; never log or persist it.
    // Return is only proof JSON, not an authenticated enrollment receipt.
    func enrollmentProof(request: Data) throws -> Data {
        try nativeProof(request: request, exchange: false)
    }
    // The original pending request supplies pinned origin, code hash and key.
    func deviceExchangeProof(request: Data) throws -> Data {
        try nativeProof(request: request, exchange: true)
    }
    private func nativeProof(request: Data, exchange: Bool) throws -> Data {
        guard (1...4096).contains(request.count) else { throw NodePlatformError.denied }
        var output = [UInt8](repeating: 0, count: 512)
        let context = Unmanaged.passUnretained(self).toOpaque()
        let n = request.withUnsafeBytes { input in
            output.withUnsafeMutableBytes { out in
                if exchange {
                    return aegis_node_native_device_exchange_proof_v1(1, context, nodeCryptoCallback,
                        input.bindMemory(to: UInt8.self).baseAddress, input.count,
                        out.bindMemory(to: UInt8.self).baseAddress, out.count)
                }
                return aegis_node_native_enrollment_proof_v1(1, context, nodeCryptoCallback,
                    input.bindMemory(to: UInt8.self).baseAddress, input.count,
                    out.bindMemory(to: UInt8.self).baseAddress, out.count)
            }
        }
        guard n > 0, n <= 512 else { throw NodePlatformError.denied }
        return Data(output.prefix(Int(n)))
    }
}
