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
    fun sessionOp(op: Int, requestBytes: ByteArray, agentCredential: String, agentId: String): ByteArray =
        throw UnsupportedOperationException("SessionTransport op not supported")
}

/** In-process callback composition. No public Activity entry point.
 * The approved installer supplies the existing key for this vault.
 * Do not expose this host to Intents, WebView, or mission content. */
internal class AndroidEnrollmentHost(
    private val vault: AndroidEnrollmentVault,
    private val transport: AndroidEnrollmentTransport,
    private val thermalDuty: () -> Int = { 0 },
    private val stopClear: () -> Boolean = { false }
) {
    companion object { private val lock = Any() }
    private val key = vault.existingCrypto()
    // Per invocation only; never an authorization or a second CPU ledger.
    var completedCpuUs: Long? = null
        private set
    // Called synchronously by JNI. Return lengths are checked by C/Rust.
    private var backgroundActive=false
    var callbackFailure: String?=null
        private set
    fun operation(op: Int, data: ByteArray): ByteArray = try {
        operationInner(op,data)
    } catch (e: Exception) {
        if(backgroundActive) callbackFailure=when(op) {
            1,2,3 -> "device key"
            8 -> "sealed node record"
            9 -> "Hub node status transport"
            in 10..16 -> "agent credential or Connect transport"
            7 -> "device clock"
            else -> "local callback"
        }
        throw e
    }
    private fun operationInner(op: Int, data: ByteArray): ByteArray = when (op) {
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
        in 10..16 -> {
            val agentBytes = vault.readAgentCredential()
            try {
                val obj = org.json.JSONObject(agentBytes.toString(Charsets.UTF_8))
                val cred = obj.getString("credential")
                val agentId = obj.getString("agent_id")
                transport.sessionOp(op, data, cred, agentId)
            } finally {
                agentBytes.fill(0)
            }
        }
        17 -> {
            // Native expects zero bytes on permission; nonempty means deny.
            // Never leave a pending Java exception during native stop/reap.
            if (data.isEmpty() && runCatching { stopClear() }.getOrDefault(false)) byteArrayOf() else byteArrayOf(1)
        }
        18 -> {
            // A nonempty reply is refused by native's zero-capacity callback.
            // Do not throw through JNI after a successful remote mutation.
            val measured = if (data.size == 8) ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).long else 0L
            if (measured <= 0 || completedCpuUs != null) byteArrayOf(1)
            else { completedCpuUs = measured; byteArrayOf() }
        }
        19 -> {
            val duty = if (data.isEmpty()) runCatching { thermalDuty() }.getOrDefault(0) else 0
            byteArrayOf(if (duty in listOf(25,50,100)) duty.toByte() else 0)
        }
        else -> error("Unsupported native operation")
    }
    private external fun enroll(request: ByteArray): Int
    private external fun recover(request: ByteArray): Int
    private external fun backgroundTurn(request: ByteArray): Int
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
    /** Execute at most one bounded claim/execute/return turn per wake via native personal_execution. */
    fun runBackgroundTurn(request: ByteArray): Int = synchronized(lock) {
        require(request.size in 1..4096)
        check(stopClear()) { "Paused or stopped" }
        check(AndroidProofBridge.libraryLoaded())
        completedCpuUs = null
        callbackFailure=null
        backgroundActive=true
        try { backgroundTurn(request) } finally { backgroundActive=false }
    }
}
