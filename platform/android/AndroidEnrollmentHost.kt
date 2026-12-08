package aegis.node.platform

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Trusted, already pinned Connect transport boundary.
 * Implementations must use identity.node.enroll, return the complete
 * existing response envelope for Rust verification and exact HTTPS origin, bound response/time, and never
 * retry an uncertain mutation. No raw receipt or credential may be logged. */
internal interface AndroidEnrollmentTransport {
    fun dispatch(originAndPayload: ByteArray): ByteArray
    fun status(originAndPayload: ByteArray): ByteArray
}

/** In-process callback composition. No public Activity entry point.
 * The approved installer supplies the existing key for this vault.
 * Do not expose this host to Intents, WebView, or mission content. */
internal class AndroidEnrollmentHost(
    private val vault: AndroidEnrollmentVault,
    private val transport: AndroidEnrollmentTransport
) {
    companion object { private val lock = Any() }
    private val key = vault.existingCrypto()
    // Called synchronously by JNI. Return lengths are checked by C/Rust.
    fun operation(op: Int, data: ByteArray): ByteArray = when (op) {
        1 -> { require(data.isEmpty()); key.publicKey() }
        2 -> key.sha256(data)
        3 -> key.signEd25519(data)
        4 -> { vault.reserveEnrollment(data); byteArrayOf() }
        5 -> transport.dispatch(data)
        6 -> {
            require(data.size in 33..16416)
            val tag = data.copyOfRange(0,32)
            val record = data.copyOfRange(32,data.size)
            try { vault.storeValidatedNew(tag,record); byteArrayOf() }
            finally { record.fill(0); data.fill(0) }
        }
        7 -> {
            require(data.isEmpty())
            ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(System.currentTimeMillis()).array()
        }
        8 -> { require(data.isEmpty()); vault.readExisting() }
        9 -> transport.status(data)
        else -> error("Unsupported native operation")
    }
    private external fun enroll(request: ByteArray): Int
    private external fun recover(request: ByteArray): Int
    /** Read-only observation; never reconstruct a worker or local grant. */
    fun recoverStatus(request: ByteArray) = synchronized(lock) {
        require(request.size in 1..4096)
        check(AndroidProofBridge.libraryLoaded())
        check(recover(request) == 0) { "Node status unverified" }
    }
    /** Success is durable enrollment only, not permission to execute.
     * Failure is uncertain and must be reconciled by the owner. */
    fun enrollOnce(request: ByteArray) = synchronized(lock) {
        require(request.size in 1..4096)
        check(AndroidProofBridge.libraryLoaded())
        try { check(enroll(request) == 0) { "Enrollment unverified; reconcile before any retry" } }
        finally { request.fill(0) }
    }
}
