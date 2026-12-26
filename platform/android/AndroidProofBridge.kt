package aegis.node.platform

// This JNI bridge is explicitly loaded by the trusted app on use; no startup
// registration, service, or network call. The caller serializes key rotation.
object AndroidProofBridge {
    init { System.loadLibrary("aegis_node_platform_jni") }
    // A successful library load only; never a proof or activation.
    fun libraryLoaded(): Boolean = true
    private external fun proof(key: AndroidExistingDeviceCrypto, request: ByteArray): ByteArray?
    private external fun exchangeProof(key: AndroidExistingDeviceCrypto, request: ByteArray): ByteArray?
    fun deviceExchangeProof(key: AndroidExistingDeviceCrypto, request: ByteArray): ByteArray {
        require(request.size in 1..4096)
        return exchangeProof(key, request) ?: throw IllegalStateException("Device exchange proof unavailable")
    }
    fun enrollmentProof(key: AndroidExistingDeviceCrypto, request: ByteArray): ByteArray {
        require(request.size in 1..4096)
        return proof(key, request) ?: throw IllegalStateException("Device proof unavailable")
    }
}
