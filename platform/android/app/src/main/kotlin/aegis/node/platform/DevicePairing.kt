package aegis.node.platform

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

internal data class PkcePairingRequest(
    val state: String,
    val verifier: String,
    val challenge: String,
    val createdAtMs: Long
)

internal data class ReturnLinkResult(
    val code: String?,
    val state: String,
    val errorCode: String?
)

internal data class PairedExchangeResult(
    val nodeId: String,
    val nodeCredential: String,
    val nodeCredentialId: String,
    val nodeExpiresAtMs: Long,
    val ownerId: String,
    val agentId: String,
    val agentHandle: String,
    val agentCredential: String,
    val agentCredentialId: String,
    val agentExpiresAtMs: Long
)

internal class DevicePairingException(val code: String) : IllegalStateException(code)

/** Pure-Kotlin PKCE, staging return-link validation, Ed25519 exchange message
 * construction, error sentence mapping, and atomic both-or-neither storage
 * coordination for Decision 29300 one-flow device pairing. */
internal object DevicePairing {
    const val CLIENT_ID = "aegisnode_android"
    const val AUTHORIZE_PATH = "/oauth/authorize"
    const val TOKEN_PATH = "/oauth/token"
    const val RETURN_PATH = "/device/return"
    const val EXCHANGE_DOMAIN = "aegis-node-enroll/v1"
    const val PENDING_TTL_MS = 10 * 60_000L

    private val NODE_CRED_REGEX = Regex("^aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}$")
    private val AGENT_CRED_REGEX = Regex("^aaw_[a-z0-9]+_[0-9a-f]{48}$")
    private val ID_SAFE_REGEX = Regex("^[A-Za-z0-9._:-]{4,64}$")

    fun generatePkceRequest(
        nowMs: Long = System.currentTimeMillis(),
        rng: SecureRandom = SecureRandom()
    ): PkcePairingRequest {
        val verifierBytes = ByteArray(32).also { rng.nextBytes(it) }
        val stateBytes = ByteArray(24).also { rng.nextBytes(it) }
        val verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierBytes)
        val state = Base64.getUrlEncoder().withoutPadding().encodeToString(stateBytes)
        val challenge = s256Challenge(verifier)
        return PkcePairingRequest(
            state = state,
            verifier = verifier,
            challenge = challenge,
            createdAtMs = nowMs
        )
    }

    fun s256Challenge(verifier: String): String {
        require(verifier.length in 43..128) { "Invalid PKCE verifier length" }
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    fun buildConnectUrl(
        origin: String,
        state: String,
        challenge: String,
        devicePub32: ByteArray,
        label: String
    ): String {
        val safeOrigin = ConnectCodeParser.requireStagingOrigin(origin)
        require(state.isNotBlank() && challenge.isNotBlank()) { "Missing PKCE parameters" }
        require(devicePub32.size == 32 && devicePub32.any { it.toInt() != 0 }) {
            "Invalid device public key"
        }
        val pubB64 = Base64.getEncoder().encodeToString(devicePub32)
        val cleanLabel = label
            .replace(Regex("\\s+"), " ")
            .replace(Regex("[<>\\u0000-\\u001f\\u007f]"), "")
            .trim()
            .ifEmpty { "Android" }
            .take(80)
        val redirectUri = "$safeOrigin$RETURN_PATH"
        fun q(v: String): String = URLEncoder.encode(v, Charsets.UTF_8.name())
        return "$safeOrigin$AUTHORIZE_PATH" +
            "?response_type=code" +
            "&client_id=${q(CLIENT_ID)}" +
            "&redirect_uri=${q(redirectUri)}" +
            "&code_challenge=${q(challenge)}" +
            "&code_challenge_method=S256" +
            "&state=${q(state)}" +
            "&device_public_key=${q(pubB64)}" +
            "&device_label=${q(cleanLabel)}"
    }

    fun parseReturnLink(
        uriString: String,
        expectedOrigin: String = ConnectCodeParser.STAGING_ORIGIN,
        pending: PkcePairingRequest?,
        nowMs: Long = System.currentTimeMillis()
    ): ReturnLinkResult {
        val safeOrigin = ConnectCodeParser.requireStagingOrigin(expectedOrigin)
        val parsed = try {
            URI(uriString)
        } catch (_: Exception) {
            throw DevicePairingException("RETURN_URI_INVALID")
        }
        val expected = URI(safeOrigin)
        if (parsed.scheme != "https" ||
            parsed.host != expected.host ||
            parsed.port != -1 ||
            parsed.path != RETURN_PATH
        ) {
            throw DevicePairingException("RETURN_URI_INVALID")
        }
        if (pending == null || pending.verifier.isBlank() || pending.state.isBlank()) {
            throw DevicePairingException("MISSING_VERIFIER")
        }
        if (nowMs - pending.createdAtMs > PENDING_TTL_MS || nowMs < pending.createdAtMs) {
            throw DevicePairingException("DEVICE_CODE_EXPIRED")
        }

        val params = parseQueryParams(parsed.rawQuery)
        val iss = params["iss"]?.trim()?.takeIf { it.isNotEmpty() }
        if (iss != null && iss != safeOrigin) {
            throw DevicePairingException("RETURN_URI_INVALID")
        }
        val state = params["state"]?.trim().orEmpty()
        if (state.isEmpty() || !MessageDigest.isEqual(
                state.toByteArray(Charsets.UTF_8),
                pending.state.toByteArray(Charsets.UTF_8)
            )
        ) {
            throw DevicePairingException("STATE_MISMATCH")
        }

        val error = params["error"]?.trim()?.takeIf { it.isNotEmpty() }
        if (error != null) {
            val mapped = if (error == "access_denied") "CONSENT_DENIED" else error
            throw DevicePairingException(mapped)
        }

        val code = params["code"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw DevicePairingException("DEVICE_CODE_INVALID")
        return ReturnLinkResult(code = code, state = state, errorCode = null)
    }

    /** Exact signing message for POST /oauth/token (node PoP with pairing code):
     * `aegis-node-enroll/v1|<origin>|<sha256 hex of code>||<device_public_key as sent>|<device_issued_at>` */
    fun exchangeSigningMessage(
        origin: String,
        code: String,
        devicePub32: ByteArray,
        issuedAtMs: Long
    ): ByteArray {
        val safeOrigin = ConnectCodeParser.requireStagingOrigin(origin)
        require(code.isNotBlank()) { "Missing device code" }
        require(devicePub32.size == 32) { "Invalid device public key" }
        require(issuedAtMs > 0L) { "Invalid timestamp" }
        val codeHashHex = sha256Hex(code.toByteArray(Charsets.UTF_8))
        val pubB64 = Base64.getEncoder().encodeToString(devicePub32)
        return "$EXCHANGE_DOMAIN|$safeOrigin|$codeHashHex||$pubB64|$issuedAtMs".toByteArray(Charsets.UTF_8)
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun validateExchangeFields(
        nodeId: String,
        nodeCredential: String,
        nodeCredentialId: String,
        nodeExpiresAtMs: Long,
        nodeOwnerId: String?,
        agentId: String,
        agentHandle: String,
        agentCredential: String,
        agentCredentialId: String,
        agentExpiresAtMs: Long,
        agentOwnerId: String?,
        nowMs: Long = System.currentTimeMillis()
    ): PairedExchangeResult {
        if (!nodeId.startsWith("nod_") || !ID_SAFE_REGEX.matches(nodeId)) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (!NODE_CRED_REGEX.matches(nodeCredential)) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (!agentId.startsWith("agt_") || !ID_SAFE_REGEX.matches(agentId)) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (agentHandle.isBlank() || agentHandle.length > 64) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (!(AGENT_CRED_REGEX.matches(agentCredential) ||
                (agentCredential.startsWith("aaw_") && agentCredential.length >= 20)) ||
            agentCredential == nodeCredential
        ) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        val ownerId = (agentOwnerId ?: nodeOwnerId).orEmpty()
        if (!ownerId.startsWith("own_") || !ID_SAFE_REGEX.matches(ownerId)) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (nodeOwnerId != null && agentOwnerId != null && nodeOwnerId != agentOwnerId) {
            throw DevicePairingException("EXCHANGE_RESPONSE_INVALID")
        }
        if (nodeExpiresAtMs <= nowMs || agentExpiresAtMs <= nowMs) {
            throw DevicePairingException("DEVICE_CODE_EXPIRED")
        }
        return PairedExchangeResult(
            nodeId = nodeId,
            nodeCredential = nodeCredential,
            nodeCredentialId = nodeCredentialId.ifBlank { "nodcred_${nodeId.removePrefix("nod_")}" },
            nodeExpiresAtMs = nodeExpiresAtMs,
            ownerId = ownerId,
            agentId = agentId,
            agentHandle = agentHandle.trim().removePrefix("@"),
            agentCredential = agentCredential,
            agentCredentialId = agentCredentialId.ifBlank { "cred_${agentId.removePrefix("agt_")}" },
            agentExpiresAtMs = agentExpiresAtMs
        )
    }

    /** Executes two storage writes with rollback if the second fails, enforcing
     * both-or-neither persistence even across partial I/O failure. */
    fun <T> commitBothOrNeither(
        writeFirst: () -> T,
        writeSecond: () -> Unit,
        rollbackFirst: (T) -> Unit
    ) {
        val firstToken = writeFirst()
        try {
            writeSecond()
        } catch (t: Throwable) {
            runCatching { rollbackFirst(firstToken) }
            throw t
        }
    }

    fun errorSentence(code: String): String = when (code.trim().uppercase()) {
        "DEVICE_CODE_INVALID" ->
            "The pairing code was invalid. Please tap Connect to AEGIS Hub to try again."
        "DEVICE_CODE_EXPIRED" ->
            "The pairing code expired before it could be used. Please tap Connect to AEGIS Hub again."
        "DEVICE_PROOF_INVALID" ->
            "Device key verification failed. Please tap Connect to AEGIS Hub to try again."
        "MAX_NODES_REACHED" ->
            "This account has reached its maximum number of connected devices."
        "AGENT_NOT_YOURS" ->
            "The selected agent does not belong to your account."
        "CONSENT_DENIED" ->
            "Device pairing was cancelled."
        "STATE_MISMATCH" ->
            "Pairing session did not match this request. Please tap Connect to AEGIS Hub again."
        "MISSING_VERIFIER" ->
            "No active pairing request was found. Please tap Connect to AEGIS Hub again."
        "RETURN_URI_INVALID" ->
            "The return link did not match the staging AEGIS Hub."
        else ->
            "Device pairing could not be completed. Please try again."
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val idx = part.indexOf('=')
            val k = URLDecoder.decode(if (idx >= 0) part.substring(0, idx) else part, Charsets.UTF_8.name())
            val v = URLDecoder.decode(if (idx >= 0) part.substring(idx + 1) else "", Charsets.UTF_8.name())
            out[k] = v
        }
        return out
    }
}
