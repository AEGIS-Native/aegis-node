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
    fun reportCapacity(frame: AndroidCapacityFrame, credential: String): Unit =
        throw UnsupportedOperationException("Node capacity report unavailable")
    fun sessionOp(op: Int, requestBytes: ByteArray, agentCredential: String, agentId: String): ByteArray =
        throw UnsupportedOperationException("SessionTransport op not supported")
}

/** Only nonsecret fields of the already verified binding + native ledger.
 * Timestamps do not form the change key: expiry cannot cause a heartbeat. */
internal data class AndroidCapacityFrame(
    val origin:String,val owner:String,val agent:String,val node:String,val credentialId:String,
    val keyGeneration:Long,val policyGeneration:Long,val dayStart:Long,val dayEnd:Long,
    val ownerLimit:Long,val remaining:Long,val observed:Long,val expires:Long
) {
    fun key()=copy(observed=0L,expires=0L)
    fun valid()=origin==ConnectCodeParser.HUB_ORIGIN &&
        owner.matches(Regex("own_[0-9a-f]{16}")) && agent.matches(Regex("agt_[0-9a-f]{16}")) &&
        node.matches(Regex("nod_[0-9a-f]{16}")) && credentialId.matches(Regex("nodcred_[0-9a-f]{16}")) &&
        keyGeneration>0 && policyGeneration>0 && dayStart>0 && dayEnd>dayStart &&
        dayEnd-dayStart<=86_400_000L && ownerLimit in 1L..9_007_199_254_740_991L &&
        remaining in 0L..ownerLimit && observed in dayStart until dayEnd &&
        expires>observed && expires<=dayEnd && expires-observed<=60_000L
    companion object {
        fun parse(bytes:ByteArray):AndroidCapacityFrame {
            require(bytes.size in 1..4096)
            val x=org.json.JSONObject(bytes.toString(Charsets.UTF_8))
            require(x.length()==13)
            return AndroidCapacityFrame(x.getString("origin"),x.getString("owner_id"),x.getString("agent_id"),
                x.getString("node_id"),x.getString("credential_id"),x.getLong("key_generation"),
                x.getLong("policy_generation"),x.getLong("day_start_ms"),x.getLong("day_end_ms"),
                x.getLong("owner_limit"),x.getLong("remaining"),x.getLong("observed_at_ms"),
                x.getLong("expires_at_ms")).also{require(it.valid())}
        }
    }
}
/** One bounded state slot, no clock wake. Reserve before dispatch so an
 * uncertain response is not retried on every discovery. A changed state
 * within the existing server rate window is coalesced on the next turn. */
internal class AndroidCapacityReportGate {
    private var last:AndroidCapacityFrame?=null
    private var finishedAt:Long?=null
    fun reserve(frame:AndroidCapacityFrame,tick:Long):Boolean {
        if(tick<0 || frame.key()==last)return false
        val previous=finishedAt
        if(previous!=null && (tick<previous || tick-previous<30_000L))return false
        last=frame.key();finishedAt=tick;return true
    }
    fun complete(tick:Long){if(tick>=0)finishedAt=maxOf(finishedAt?:tick,tick)}
    fun invalidateState(){last=null}
}
internal object AndroidCapacityReporter {
    private val gate=AndroidCapacityReportGate()
    private var lastVerified:AndroidCapacityFrame?=null
    @Synchronized fun publish(vault:AndroidEnrollmentVault,transport:AndroidEnrollmentTransport,
        frame:AndroidCapacityFrame) {
        require(frame.valid())
        // Positive frames arrive only after native recover_binding; a
        // negative frame is derived from that same verified binding.
        // Do not decrypt the vault again for an unchanged observation.
        lastVerified=frame
        if(!gate.reserve(frame,android.os.SystemClock.elapsedRealtime()))return
        var record=ByteArray(0)
        try {
            record=vault.readExisting()
            val x=org.json.JSONObject(record.toString(Charsets.UTF_8))
            check(x.getString("origin")==frame.origin && x.getString("owner_id")==frame.owner &&
                x.getString("agent_id")==frame.agent && x.getString("node_id")==frame.node &&
                x.getString("credential_id")==frame.credentialId && x.getLong("key_generation")==frame.keyGeneration &&
                x.getString("platform")=="android")
            val expiry=minOf(frame.expires,x.getLong("expires_at_ms"))
            check(expiry>frame.observed)
            transport.reportCapacity(frame.copy(expires=expiry),x.getString("credential"))
        } finally {record.fill(0);gate.complete(android.os.SystemClock.elapsedRealtime())}
    }
    /** Safety loss uses only the prior verified binding in this process.
     * Never fabricate capacity when there was no verified positive turn.
     * Zero is the existing wire's insufficient quantity, not an auth grant.
     * If rate-limited, the prior advisory observation expires in <=60 s. */
    @Synchronized fun safetyLost(vault:AndroidEnrollmentVault,transport:AndroidEnrollmentTransport,
        generation:Long,now:Long) {
        gate.invalidateState()
        val f=lastVerified?.takeIf{it.policyGeneration==generation} ?: return
        val expiry=minOf(now+60_000L,f.dayEnd)
        if(now !in f.dayStart until f.dayEnd || expiry<=now)return
        publish(vault,transport,f.copy(remaining=0L,observed=now,expires=expiry))
    }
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
    /** CPU of the first check, once this phone has computed the real program rightly. */
    var firstCheckCpuUs: Long? = null
        private set
    // Called synchronously by JNI. Return lengths are checked by C/Rust.
    private var backgroundActive=false
    private var enrollmentActive=false
    private var enrollmentFailure: EnrollmentStage?=null
    var callbackFailure: String?=null
        private set
    var eligibilityReasons: List<String> = emptyList()
        private set
    var workerDiagnostic: WorkerQualificationDiagnostic?=null
        private set
    fun operation(op: Int, data: ByteArray): ByteArray = try {
        operationInner(op,data)
    } catch (e: Exception) {
        if(enrollmentActive && enrollmentFailure==null) enrollmentFailure=when(op) {
            1,2,3 -> EnrollmentStage.NATIVE_PROOF
            4 -> EnrollmentStage.INTENT_PUBLISH
            5 -> EnrollmentStage.NODE_TRANSPORT
            6 -> EnrollmentStage.NODE_SEAL
            else -> EnrollmentStage.NATIVE_ENROLL
        }
        if(backgroundActive) callbackFailure=when(op) {
            1,2,3 -> "device key"
            8 -> "sealed node record"
            9 -> "Hub node status transport"
            in 10..16 -> "agent credential or Connect transport"
            7 -> "device clock"
            20 -> returnCapacityFailure(e)
            else -> "local callback"
        }
        throw e
    }
    private fun returnCapacityFailure(e:Exception):String? {
        val kind=when(e) {
            is java.net.SocketTimeoutException -> "timeout"
            is java.io.IOException -> "transport"
            is IllegalArgumentException -> "invalid local observation"
            is IllegalStateException -> "report refused or unverified"
            else -> "unavailable"
        }
        eligibilityReasons=(eligibilityReasons+"CPU availability report: $kind").distinct()
        return null // never mislabel a subsequent independent failure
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
        // Native hands a closed refusal label (stage, check). Log only; it
        // never changes the result and never throws back into native.
        23 -> { if (enrollmentActive && data.size == 2) EnrollWireDiag.nativeRefusal(data[0].toInt() and 255, data[1].toInt() and 255); byteArrayOf() }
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
        20 -> {
            check(backgroundActive && stopClear())
            AndroidCapacityReporter.publish(vault,transport,AndroidCapacityFrame.parse(data))
            byteArrayOf()
        }
        21 -> {
            check(backgroundActive && data.size in 1..12)
            eligibilityReasons=(eligibilityReasons+data.map { when(it.toInt()) {
                1 -> "No matching CPU opportunity"
                2 -> "Discovery page partial"
                3 -> "Discovery index not ready"
                4 -> "Parallel mission unsupported"
                5 -> "Owner CPU limit too low"
                6 -> "Remaining CPU allowance too low"
                7 -> "Pinned mission not in page"
                8 -> "Original lease not yet reconciled"
                9 -> "CPU availability report: invalid local observation"
                10 -> eligibilityReasons.firstOrNull{it.startsWith("CPU availability report:")}
                    ?: "CPU availability report: transport or receipt unavailable"
                11 -> "Worker CPU reservation not qualified"
                12 -> "No mission can use a phone yet"
                else -> error("Invalid eligibility reason")
            }}).distinct()
            byteArrayOf()
        }
        22 -> {
            // The sixth byte names the check that ended the real job (phase 4).
            check(backgroundActive && (data.size==5 || data.size==6))
            workerDiagnostic=WorkerQualificationDiagnostic.parse(data[0].toInt() and 255,data[1].toInt() and 255,
                data[2].toInt() and 255,data[3].toInt() and 255,data[4].toInt() and 255,
                if (data.size==6) data[5].toInt() and 255 else 0)
            check(workerDiagnostic!=null)
            byteArrayOf()
        }
        24 -> {
            val used = if (data.size == 8) ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).long else 0L
            check(backgroundActive && used > 0 && firstCheckCpuUs == null)
            firstCheckCpuUs = used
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
        enrollmentFailure=null
        enrollmentActive=true
        try {
            requireNativeEnrollment({ enrollmentFailure }) { enroll(request) }
        } finally { enrollmentActive=false; enrollmentFailure=null; request.fill(0) }
    }
    /** One turn: settle what is owed, report, and the first check when it is asked for. It takes no mission. */
    fun runBackgroundTurn(request: ByteArray): Int = synchronized(lock) {
        require(request.size in 1..4096)
        check(stopClear()) { "Paused or stopped" }
        check(AndroidProofBridge.libraryLoaded())
        completedCpuUs = null
        firstCheckCpuUs = null
        callbackFailure=null
        eligibilityReasons=emptyList()
        workerDiagnostic=null
        backgroundActive=true
        try { backgroundTurn(request) } finally { backgroundActive=false }
    }
}
