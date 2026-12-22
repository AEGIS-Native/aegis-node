package aegis.node.platform

import java.io.File
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

internal data class PkcePairingRequest(
    val state: String,
    val verifier: String,
    val challenge: String,
    val createdAtMs: Long,
    val origin: String = ConnectCodeParser.HUB_ORIGIN,
    val devicePubB64: String = ""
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
    // Pending browser consent has no local elapsed-time expiry. Hub alone expires its issued one-use code.
    private val pendingLock = Any()
    fun <T> withPendingSlot(block: () -> T): T = synchronized(pendingLock, block)

    /** Serialize read, validation and consume across Activity instances. Invalid/stale
     * callbacks leave the current pending request intact; no token exchange after failed consume. */
    fun takeReturn(uri: String, read: () -> PkcePairingRequest?, consume: () -> Boolean,
        nowMs: Long = System.currentTimeMillis()): Pair<PkcePairingRequest, ReturnLinkResult> = withPendingSlot {
        val pending = read() ?: throw DevicePairingException("MISSING_VERIFIER")
        val result = try { parseReturnLink(uri, pending = pending, nowMs = nowMs) }
        catch (e: DevicePairingException) {
            if (e.code == "CONSENT_DENIED" && !consume()) throw DevicePairingException("PENDING_CONSUME_FAILED")
            throw e
        }
        if (!consume()) throw DevicePairingException("PENDING_CONSUME_FAILED")
        pending to result
    }

    private val NODE_CRED_REGEX = Regex("^aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}$")
    private val AGENT_CRED_REGEX = Regex("^aaw_[a-z0-9]+_[0-9a-f]{48}$")
    private val ID_SAFE_REGEX = Regex("^[A-Za-z0-9._:-]{4,64}$")

    fun generatePkceRequest(
        nowMs: Long = System.currentTimeMillis(),
        origin: String = ConnectCodeParser.HUB_ORIGIN,
        devicePub32: ByteArray? = null,
        rng: SecureRandom = SecureRandom()
    ): PkcePairingRequest {
        val safeOrigin = ConnectCodeParser.requireStagingOrigin(origin)
        val verifierBytes = ByteArray(32).also { rng.nextBytes(it) }
        val stateBytes = ByteArray(24).also { rng.nextBytes(it) }
        val verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierBytes)
        val state = Base64.getUrlEncoder().withoutPadding().encodeToString(stateBytes)
        val challenge = s256Challenge(verifier)
        val pubB64 = devicePub32?.let {
            require(it.size == 32 && it.any { b -> b.toInt() != 0 }) { "Invalid device public key" }
            Base64.getEncoder().encodeToString(it)
        } ?: ""
        return PkcePairingRequest(
            state = state,
            verifier = verifier,
            challenge = challenge,
            createdAtMs = nowMs,
            origin = safeOrigin,
            devicePubB64 = pubB64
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
        expectedOrigin: String = ConnectCodeParser.HUB_ORIGIN,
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
            parsed.port != -1 || parsed.rawUserInfo != null || parsed.rawFragment != null ||
            parsed.rawPath != RETURN_PATH
        ) {
            throw DevicePairingException("RETURN_URI_INVALID")
        }
        if (pending == null || pending.verifier.isBlank() || pending.state.isBlank()) {
            throw DevicePairingException("MISSING_VERIFIER")
        }
        if (pending.origin != safeOrigin) throw DevicePairingException("RETURN_URI_INVALID")
        if (pending.createdAtMs <= 0L || nowMs < pending.createdAtMs) {
            throw DevicePairingException("DEVICE_CLOCK_SKEW")
        }

        val params = try { parseQueryParams(parsed.rawQuery) }
        catch (_: IllegalArgumentException) { throw DevicePairingException("RETURN_URI_INVALID") }
        // Hub authorizationResponse always supplies the exact canonical issuer (RFC 9207).
        if (params["iss"] != safeOrigin) {
            throw DevicePairingException("RETURN_URI_INVALID")
        }
        val state = params["state"].orEmpty()
        if (state.isEmpty() || !MessageDigest.isEqual(
                state.toByteArray(Charsets.UTF_8),
                pending.state.toByteArray(Charsets.UTF_8)
            )
        ) {
            throw DevicePairingException("STATE_MISMATCH")
        }

        val error = params["error"]?.trim()?.takeIf { it.isNotEmpty() }
        if (error != null) {
            if (params.containsKey("code")) throw DevicePairingException("RETURN_URI_INVALID")
            val mapped = when(error) {
                "access_denied", "CONSENT_DENIED" -> "CONSENT_DENIED"
                "DEVICE_CODE_EXPIRED", "DEVICE_CODE_EXPIRED_OR_USED" -> error
                else -> "DEVICE_CODE_INVALID"
            }
            throw DevicePairingException(mapped)
        }

        val code = params["code"]?.takeIf { Regex("^devc_[0-9a-f]{64}$").matches(it) }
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

    /** Length-prefixed atomic pair bundle encoding:
     * [4B nodeLen][nodeBytes][4B agentLen][agentBytes]. */
    fun encodePairedBundle(nodeRecord: ByteArray, agentRecord: ByteArray): ByteArray {
        require(nodeRecord.size in 1..16384 && agentRecord.size in 1..16384)
        val buf = ByteBuffer.allocate(8 + nodeRecord.size + agentRecord.size)
        buf.putInt(nodeRecord.size)
        buf.put(nodeRecord)
        buf.putInt(agentRecord.size)
        buf.put(agentRecord)
        return buf.array()
    }

    fun decodePairedBundle(bundle: ByteArray): Pair<ByteArray, ByteArray> {
        require(bundle.size in 10..32776)
        val buf = ByteBuffer.wrap(bundle)
        val nodeLen = buf.int
        require(nodeLen in 1..16384 && buf.remaining() >= nodeLen + 4)
        val nodeBytes = ByteArray(nodeLen)
        buf.get(nodeBytes)
        val agentLen = buf.int
        require(agentLen in 1..16384 && buf.remaining() == agentLen)
        val agentBytes = ByteArray(agentLen)
        buf.get(agentBytes)
        return nodeBytes to agentBytes
    }

    /** Crash-atomic visibility gate for a paired bundle vs legacy dual-file slots.
     * Any pending .next file fails closed so partial writes are never visible. */
    fun hasAtomicOrLegacyPair(
        pairedBundle: File,
        pairedNext: File,
        legacyNode: File,
        legacyNodeNext: File,
        legacyAgent: File,
        legacyAgentNext: File,
        marker: File,
        intent: File
    ): Pair<Boolean, Boolean> {
        if (pairedNext.exists() || legacyNodeNext.exists() || legacyAgentNext.exists()) {
            return false to false
        }
        if (pairedBundle.isFile) {
            return true to true
        }
        val hasNode = marker.isFile && intent.isFile && legacyNode.isFile
        val hasAgent = marker.isFile && intent.isFile && legacyAgent.isFile // D2 (DEEP audit): a lone legacy agent file is not a pairing: the same marker + intent gate as the node
        return hasNode to hasAgent
    }

    /** D1 (DEEP audit): a crash after enrollment.intent was written and before the commit rename leaves the old intent tag and paired_bundle.next behind with NOTHING sealed under them.
     * The retry uses a new random tag, so without this the slot stays unpairable until clear-data. Only when nothing is committed (no paired bundle, no legacy node or agent record)
     * the stale .next is removed and the intent is rewritten with the new tag (fsync). Committed state is never touched. Returns true when something was reconciled. */
    fun clearAbandonedAttempt(pairedBundle: File, pairedNext: File, legacyNode: File, legacyAgent: File, intent: File, tag: ByteArray): Boolean {
        if (pairedBundle.exists() || legacyNode.exists() || legacyAgent.exists()) return false
        var did = false
        if (pairedNext.exists()) { check(pairedNext.delete()); did = true }
        if (intent.exists() && !MessageDigest.isEqual(intent.readBytes(), tag)) {
            java.io.FileOutputStream(intent).use { f -> f.write(tag); f.fd.sync() }
            did = true
        }
        return did
    }

    /** A slot may be reset for a new Connect only when NOTHING is committed in it (no paired bundle, no legacy node record, no legacy agent record); a half-made slot (marker, intent, stale .next) has nothing to lose. */
    fun slotHoldsNoPairing(pairedBundle: File, legacyNode: File, legacyAgent: File): Boolean =
        !pairedBundle.exists() && !legacyNode.exists() && !legacyAgent.exists()

    /** Software device key fallback (Founder 2799: the phone's Keystore has no Ed25519): the key is made by the platform's Ed25519 provider (Android 13+) and kept ONLY as an AES-256-GCM blob sealed by the AndroidKeyStore seal key.
     * Blob = version(1) | iv(12) | AES-GCM(pub32 | pkcs8 private); the node id is the AAD, so a blob moved to another slot or edited refuses. Never on disk in clear, never logged. */
    private val SOFT_AAD_PREFIX = "aegis-device-key-soft/v1|".toByteArray(Charsets.UTF_8)
    fun sealSoftKey(seal: javax.crypto.SecretKey, nodeId: String, pub: ByteArray, pkcs8: ByteArray): ByteArray {
        require(pub.size == 32 && pkcs8.size in 16..128)
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, seal)
        cipher.updateAAD(SOFT_AAD_PREFIX + nodeId.toByteArray(Charsets.UTF_8))
        val enc = cipher.doFinal(pub + pkcs8)
        check(cipher.iv.size == 12)
        return byteArrayOf(1) + cipher.iv + enc
    }
    /** Returns (pub32, pkcs8) or throws DevicePairingException("SOFT_KEY_REFUSED") on a wrong version, a tampered blob or a wrong slot. */
    fun openSoftKey(seal: javax.crypto.SecretKey, nodeId: String, blob: ByteArray): Pair<ByteArray, ByteArray> {
        try {
            if (blob.size < 13 + 16 + 32 + 16 || blob[0].toInt() != 1) throw DevicePairingException("SOFT_KEY_REFUSED")
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, seal, javax.crypto.spec.GCMParameterSpec(128, blob.copyOfRange(1, 13)))
            cipher.updateAAD(SOFT_AAD_PREFIX + nodeId.toByteArray(Charsets.UTF_8))
            val plain = cipher.doFinal(blob, 13, blob.size - 13)
            return plain.copyOfRange(0, 32) to plain.copyOfRange(32, plain.size)
        } catch (e: DevicePairingException) { throw e } catch (e: Exception) { throw DevicePairingException("SOFT_KEY_REFUSED") }
    }

    fun atomicMoveReplace(src: File, dst: File) {
        Files.move(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    fun errorSentence(code: String): String = when (code.trim().uppercase()) {
        "DEVICE_CODE_INVALID" ->
            "The pairing code was invalid. Please tap Connect to AEGIS Hub to try again."
        "DEVICE_CODE_EXPIRED" ->
            "The pairing code expired before it could be used. Please tap Connect to AEGIS Hub again."
        "DEVICE_CODE_EXPIRED_OR_USED" ->
            "The pairing code expired, was already used, or belongs to another device. Please tap Connect to AEGIS Hub again, and finish within a minute."
        "DEVICE_CLOCK_SKEW" ->
            "This phone's clock is more than five minutes off. Set the date and time to automatic, then tap Connect to AEGIS Hub again."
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
            "The return link did not match this AEGIS Hub."
        "NETWORK_UNAVAILABLE" ->
            "No internet connection. Connect to Wi-Fi or mobile data and tap Connect again."
        "HUB_TIMEOUT" ->
            "AEGIS Hub did not answer in time. Check your connection and tap Connect again."
        "ALREADY_PAIRED" ->
            "This phone is still connected. To connect it again, first remove it in AEGIS Hub, then tap Connect again."
        "STOP_FIRST" ->
            "Tap Stop first, then Connect again."
        "HUB_CHECK_FAILED" ->
            "AEGIS Hub did not confirm the state of this phone. Nothing was changed. Please try again."
        else ->
            "Device pairing could not be completed. Please try again."
    }

    /** Closed code for a failed Hub exchange; null keeps the generic sentence. TLS errors stay generic: they are not a lost connection. */
    fun transportErrorCode(e: Throwable): String? = when (e) {
        is java.net.SocketTimeoutException -> "HUB_TIMEOUT"
        is javax.net.ssl.SSLException -> null
        is java.io.IOException -> "NETWORK_UNAVAILABLE"
        else -> null
    }

    /** The 15 s exchange deadline: no time left means the Hub did not answer in time. */
    fun deadlineMs(remainingMs: Long): Int =
        if (remainingMs in 1L..15000L) remainingMs.toInt() else throw DevicePairingException("HUB_TIMEOUT")

    /** What the Hub says about this phone's own key. true = still connected, false = the Hub refuses the key or
     * names the device as removed, null = no clear answer. Only `false` may retire the local records: a timeout,
     * a proxy page or a server error never does (ATLAS MAIL-54D958B0). */
    fun hubKnowsThisPhone(http: Int, ourSchema: Boolean, status: String, errorCode: String, node: String, key: String): Boolean? = when {
        !ourSchema -> null
        http in 200..299 && status == "OK" && node == "active" && key == "ACTIVE" -> true
        http in 200..299 && status == "OK" && (node == "revoked" || key == "REVOKED" || key == "EXPIRED") -> false
        http == 401 && errorCode == "UNAUTHENTICATED_CLAIM" -> false
        else -> null
    }

    /** Connect is blocked when any local pairing record exists, so the screen and the Connect guard always agree. */
    fun pairingBlocked(hasNode: Boolean, hasAgent: Boolean): Boolean = hasNode || hasAgent

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val idx = part.indexOf('=')
            val k = URLDecoder.decode(if (idx >= 0) part.substring(0, idx) else part, Charsets.UTF_8.name())
            val v = URLDecoder.decode(if (idx >= 0) part.substring(idx + 1) else "", Charsets.UTF_8.name())
            if (out.containsKey(k)) throw DevicePairingException("RETURN_URI_INVALID")
            out[k] = v
        }
        return out
    }
}
