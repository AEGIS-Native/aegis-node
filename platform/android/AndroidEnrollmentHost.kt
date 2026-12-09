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
    private val stopClear: () -> Boolean = { false }
) {
    companion object { private val lock = Any() }
    private val key = vault.existingCrypto()
    private var measuredCpuUs: Long? = null
    internal data class TurnResult(val code: Int, val submittedCpuUs: Long?)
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
            require(data.isEmpty())
            check(stopClear()) { "Paused or stopped" }
            byteArrayOf()
        }
        18 -> {
            check(measuredCpuUs == null) { "Duplicate CPU observation" }
            measuredCpuUs = decodeMeasuredCpuUs(data)
            byteArrayOf()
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
    fun runBackgroundTurn(request: ByteArray): TurnResult = synchronized(lock) {
        require(request.size in 1..4096)
        check(stopClear()) { "Paused or stopped" }
        check(AndroidProofBridge.libraryLoaded())
        measuredCpuUs = null
        try {
            val rc = backgroundTurn(request)
            // A successful return without the matching CPU measurement is a
            // protocol fault, not a zero-usage success or a retry invitation.
            if (rc == 0 && measuredCpuUs == null) TurnResult(-1, null)
            else TurnResult(rc, if (rc == 0) measuredCpuUs else null)
        } finally { measuredCpuUs = null }
    }
}

/** Wire projection only. The native durable candidate remains authoritative. */
internal fun decodeMeasuredCpuUs(data: ByteArray): Long {
    require(data.size == 8)
    return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).long.also {
        require(it in 1..9007199254740991L)
    }
}
