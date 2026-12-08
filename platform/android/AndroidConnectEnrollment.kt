package aegis.node.platform

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import android.os.SystemClock

/** Native transport implementation of the existing Connect node-enroll,
 * agent-redeem, and SessionTransport contracts. Staging HTTPS origin only.
 * No redirects, custom TLS trust, credential logs, or app-level retries. */
internal class AndroidConnectEnrollment(private val origin: String) : AndroidEnrollmentTransport {
    init {
        ConnectCodeParser.requireStagingOrigin(origin)
        val u = URI(origin)
        require(origin.length in 1..256 && u.scheme == "https" && u.host != null &&
            u.rawUserInfo == null && u.rawQuery == null && u.rawFragment == null &&
            u.rawPath == "" && u.port == -1 && u.rawAuthority == u.host &&
            u.host == u.host.lowercase(java.util.Locale.ROOT))
    }

    override fun dispatch(originAndPayload: ByteArray): ByteArray = request(originAndPayload, false)
    override fun status(originAndPayload: ByteArray): ByteArray = request(originAndPayload, true)

    private fun request(originAndPayload: ByteArray, readOnly: Boolean): ByteArray {
        var body: ByteArray? = null
        var conn: HttpsURLConnection? = null
        try {
            require(originAndPayload.size in 1..4096)
            val input = JSONObject(originAndPayload.toString(Charsets.UTF_8))
            require(input.length() == 2 && input.getString("origin") == origin)
            val supplied = input.getJSONObject("payload")
            val credential: String?
            val payload: JSONObject
            if (readOnly) {
                require(supplied.length() == 1)
                credential = supplied.getString("credential")
                require(credential.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}")))
                payload = JSONObject()
            } else {
                credential = null
                val fields = setOf("connect_code","node_id","agent_id","label","platform",
                    "public_key_b64","signature_b64","issued_at_ms")
                require(supplied.length() == fields.size && fields.all { supplied.has(it) } &&
                    supplied.getString("platform") == "android")
                payload = supplied
            }
            val envelope = JSONObject()
                .put("schema_version", "aegis.hearthwork.v0")
                .put("request_id", "req_" + UUID.randomUUID())
                .put("idempotency_key", if (readOnly) JSONObject.NULL else "idem_" + UUID.randomUUID())
                .put("expected_revision", JSONObject.NULL)
                .put("capability_requirements", JSONArray())
                .put("payload", payload)
            val bytes = envelope.toString().toByteArray(Charsets.UTF_8)
            body = bytes
            require(bytes.size in 1..16384)
            val verb = if (readOnly) "identity.node.status" else "identity.node.enroll"
            val endpoint = "$origin/api/v2/hw/$verb"
            return postHttps(endpoint, credential, bytes)
        } catch (_: Exception) {
            // Never reflect endpoint, body, connect code, bearer or exception.
            throw IllegalStateException("NODE_ENROLLMENT_UNVERIFIED")
        } finally {
            body?.fill(0)
            originAndPayload.fill(0)
            conn?.disconnect()
        }
    }

    /** Redeem an independent STANDARD agent Connect code against the staging origin. */
    fun redeemAgentConnectCode(connectCode: String, agentId: String): ByteArray {
        require(ConnectCodeParser.isValidConnectCode(connectCode))
        require(agentId.startsWith("agt_"))
        val req = JSONObject()
            .put("connectCode", connectCode)
            .put("agentId", agentId)
            .put("requireCredentialMode", "STANDARD")
        val bytes = req.toString().toByteArray(Charsets.UTF_8)
        return try {
            val raw = postHttps("$origin/api/v2/g2/agents/connect/redeem", null, bytes)
            val root = JSONObject(raw.toString(Charsets.UTF_8))
            val record = root.getJSONObject("credentialRecord")
            val parsed = ConnectCodeParser.validateAgentRedeemFields(
                ok = root.optBoolean("ok", false),
                credential = root.getString("credential"),
                credentialMode = record.optString("credentialMode", ""),
                agentId = record.getString("agentId"),
                expectedAgentId = agentId,
                status = record.optString("status", ""),
                credentialId = record.getString("credentialId"),
                ownerId = record.getString("ownerId"),
                expiresAtMs = record.getLong("expiresAt")
            )
            JSONObject()
                .put("credential", parsed.credential)
                .put("credential_id", parsed.credentialId)
                .put("agent_id", parsed.agentId)
                .put("owner_id", parsed.ownerId)
                .put("credential_mode", parsed.credentialMode)
                .put("expires_at_ms", parsed.expiresAtMs)
                .toString()
                .toByteArray(Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    /** Bridge SessionTransport ops (10..=16) to staging /api/v2/hw/<verb> using the sealed STANDARD agent credential. */
    override fun sessionOp(op: Int, requestBytes: ByteArray, agentCredential: String, agentId: String): ByteArray {
        val input = JSONObject(requestBytes.toString(Charsets.UTF_8))
        val (verb, command, readOnly, payload) = when (op) {
            10 -> SessionCall(
                verb = "discover.opportunities",
                command = "resources",
                readOnly = true,
                payload = JSONObject()
                    .put("limit", input.optInt("limit", 1))
                    .apply { if (!input.isNull("cursor")) put("cursor", input.optString("cursor")) }
            )
            11 -> {
                require(input.getString("origin") == origin)
                SessionCall(
                    verb = "contract.get",
                    command = "issue",
                    readOnly = true,
                    payload = JSONObject().put("issue_id", input.getString("issue"))
                )
            }
            12, 13 -> {
                require(input.getString("origin") == origin)
                SessionCall(
                    verb = "lease.claim",
                    command = if (op == 12) "join" else "claim-receipt",
                    readOnly = (op == 13),
                    payload = JSONObject()
                        .put("issue_id", input.getString("issue"))
                        .put("idempotency_key", input.getString("key"))
                        .put("resource_profile", "cpu_time_us_v1")
                )
            }
            14 -> SessionCall(
                verb = "contract.get",
                command = "execution-binding",
                readOnly = true,
                payload = JSONObject().put("issue_id", input.getString("issue"))
            )
            15, 16 -> {
                val cand = JSONObject(input.getString("candidate"))
                val cObj = cand.optJSONObject("candidate") ?: cand
                SessionCall(
                    verb = "review.submit",
                    command = "execution-return",
                    readOnly = (op == 16),
                    payload = cObj
                )
            }
            else -> throw IllegalArgumentException("Unsupported SessionTransport op")
        }
        val envelope = JSONObject()
            .put("schema_version", "aegis.hearthwork.v0")
            .put("request_id", "req_" + UUID.randomUUID())
            .put("idempotency_key", if (readOnly) JSONObject.NULL else "idem_" + UUID.randomUUID())
            .put("expected_revision", JSONObject.NULL)
            .put("capability_requirements", JSONArray())
            .put("payload", payload)
        val bodyBytes = envelope.toString().toByteArray(Charsets.UTF_8)
        return try {
            val raw = postHttps("$origin/api/v2/hw/$verb", agentCredential, bodyBytes)
            val hw = JSONObject(raw.toString(Charsets.UTF_8))
            val ok = hw.optString("status") == "OK" && hw.isNull("error")
            val cliEnvelope = JSONObject()
                .put("ok", ok)
                .put("contract", 1)
                .put("command", command)
                .put("as", agentId)
            if (ok) {
                cliEnvelope.put("data", hw.getJSONObject("data"))
            } else {
                cliEnvelope.put("error", hw.opt("error") ?: JSONObject.NULL)
            }
            JSONObject()
                .put("exit", if (ok) 0 else 1)
                .put("envelope", cliEnvelope.toString())
                .toString()
                .toByteArray(Charsets.UTF_8)
        } finally {
            bodyBytes.fill(0)
        }
    }

    /** One-flow device pairing exchange (Decision 29300):
     * POST <origin>/oauth/token (application/x-www-form-urlencoded):
     * grant_type=authorization_code, client_id, code, redirect_uri, code_verifier,
     * device_issued_at, device_signature. Never logs request/response bodies or credentials. */
    fun exchangeDevicePairing(
        code: String,
        verifier: String,
        issuedAtMs: Long,
        signatureB64: String
    ): PairedExchangeResult {
        require(code.isNotBlank() && verifier.isNotBlank() && signatureB64.isNotBlank())
        fun q(v: String): String = URLEncoder.encode(v, Charsets.UTF_8.name())
        val formBody = "grant_type=authorization_code" +
            "&client_id=${q(DevicePairing.CLIENT_ID)}" +
            "&code=${q(code)}" +
            "&redirect_uri=${q(origin + DevicePairing.RETURN_PATH)}" +
            "&code_verifier=${q(verifier)}" +
            "&device_issued_at=${q(issuedAtMs.toString())}" +
            "&device_signature=${q(signatureB64)}"
        val bytes = formBody.toByteArray(Charsets.UTF_8)
        var raw = ByteArray(0)
        return try {
            val (status, resp) = postHttpsAllowError(
                "$origin${DevicePairing.TOKEN_PATH}",
                bytes,
                contentType = "application/x-www-form-urlencoded"
            )
            raw = resp
            val root = JSONObject(resp.toString(Charsets.UTF_8))
            val errObj = root.optJSONObject("error")
            val errCode = errObj?.optString("code", "")?.takeIf { it.isNotEmpty() }
                ?: root.optString("error", "").takeIf { it.isNotEmpty() }
                ?: root.optString("code", "").takeIf { it.isNotEmpty() }
            if (status !in 200..299 || errCode != null || root.optBoolean("ok", true).not()) {
                val desc = root.optString("error_description", "").lowercase(java.util.Locale.ROOT)
                val mapped = when {
                    desc.contains("stale") || desc.contains("clock") -> "DEVICE_CLOCK_SKEW"
                    desc.contains("expired") -> "DEVICE_CODE_EXPIRED"
                    desc.contains("proof") || desc.contains("signature") || desc.contains("key") -> "DEVICE_PROOF_INVALID"
                    desc.contains("max") && desc.contains("node") -> "MAX_NODES_REACHED"
                    errCode == "invalid_grant" -> "DEVICE_CODE_EXPIRED_OR_USED" // the Hub says only invalid_grant for an expired (60 s), used or other-device code
                    else -> errCode ?: "DEVICE_PAIRING_FAILED"
                }
                throw DevicePairingException(mapped)
            }
            val data = root.optJSONObject("data") ?: root
            val node = data.getJSONObject("node")
            val agent = data.getJSONObject("agent")
            val nodeRec = data.optJSONObject("node_credential_record")
            val agentRec = data.optJSONObject("agent_credential_record")
            val defaultExpires = data.optLong("expires_at_ms", data.optLong("expiresAt", 0L))
            val nodeExpires = nodeRec?.optLong("expires_at_ms", nodeRec.optLong("expiresAt", nodeRec.optLong("expires_at", defaultExpires)))
                ?: node.optLong("expires_at_ms", node.optLong("expiresAt", defaultExpires))
            val agentExpires = agentRec?.optLong("expires_at_ms", agentRec.optLong("expiresAt", agentRec.optLong("expires_at", defaultExpires)))
                ?: agent.optLong("expires_at_ms", agent.optLong("expiresAt", defaultExpires))
            val nodeCredId = nodeRec?.optString("credential_id", nodeRec.optString("credentialId", ""))
                ?.takeIf { it.isNotEmpty() }
                ?: node.optString("credential_id", data.optString("node_credential_id", ""))
            val agentCredId = agentRec?.optString("credential_id", agentRec.optString("credentialId", ""))
                ?.takeIf { it.isNotEmpty() }
                ?: agent.optString("credential_id", data.optString("agent_credential_id", ""))
            val nodeOwnerId = nodeRec?.optString("owner_id", nodeRec.optString("ownerId", ""))
                ?.takeIf { it.isNotEmpty() }
                ?: node.optString("owner_id", node.optString("ownerId", "")).takeIf { it.isNotEmpty() }
                ?: data.optString("owner_id", "").takeIf { it.isNotEmpty() }
            val agentOwnerId = agentRec?.optString("owner_id", agentRec.optString("ownerId", ""))
                ?.takeIf { it.isNotEmpty() }
                ?: agent.optString("owner_id", agent.optString("ownerId", "")).takeIf { it.isNotEmpty() }
                ?: data.optString("owner_id", "").takeIf { it.isNotEmpty() }
            DevicePairing.validateExchangeFields(
                nodeId = node.getString("node_id"),
                nodeCredential = data.getString("node_credential"),
                nodeCredentialId = nodeCredId,
                nodeExpiresAtMs = nodeExpires,
                nodeOwnerId = nodeOwnerId,
                agentId = agent.getString("agent_id"),
                agentHandle = agent.getString("handle"),
                agentCredential = data.getString("agent_credential"),
                agentCredentialId = agentCredId,
                agentExpiresAtMs = agentExpires,
                agentOwnerId = agentOwnerId
            )
        } finally {
            bytes.fill(0)
            raw.fill(0)
        }
    }

    private data class SessionCall(
        val verb: String,
        val command: String,
        val readOnly: Boolean,
        val payload: JSONObject
    )

    private fun postHttps(endpoint: String, credential: String?, bytes: ByteArray): ByteArray {
        val (status, out) = postHttpsRaw(endpoint, credential, bytes, allowError = false, contentType = "application/json")
        check(status in 200..299)
        return out
    }

    private fun postHttpsAllowError(
        endpoint: String,
        bytes: ByteArray,
        contentType: String = "application/json"
    ): Pair<Int, ByteArray> =
        postHttpsRaw(endpoint, null, bytes, allowError = true, contentType = contentType)

    private fun postHttpsRaw(
        endpoint: String,
        credential: String?,
        bytes: ByteArray,
        allowError: Boolean,
        contentType: String
    ): Pair<Int, ByteArray> {
        var conn: HttpsURLConnection? = null
        try {
            require(bytes.size in 1..16384)
            val deadline = SystemClock.elapsedRealtime() + 15000L
            fun remaining(): Int {
                val ms = deadline - SystemClock.elapsedRealtime()
                check(ms in 1..15000)
                return ms.toInt()
            }
            val https = URL(endpoint).openConnection() as HttpsURLConnection
            conn = https
            https.instanceFollowRedirects = false
            https.useCaches = false
            https.connectTimeout = remaining()
            https.readTimeout = remaining()
            https.requestMethod = "POST"
            https.doOutput = true
            https.setRequestProperty("Content-Type", contentType)
            if (credential != null) https.setRequestProperty("Authorization", "Bearer $credential")
            https.setRequestProperty("Cache-Control", "no-store")
            https.setRequestProperty("Accept-Encoding", "identity")
            https.setFixedLengthStreamingMode(bytes.size)
            https.outputStream.use { it.write(bytes) }
            https.readTimeout = remaining()
            val status = https.responseCode
            remaining()
            check(https.url.toExternalForm() == endpoint)
            if (!allowError) check(status in 200..299)
            val stream = if (status in 200..299) https.inputStream else https.errorStream
            val out = ByteArrayOutputStream()
            stream?.use { s ->
                val chunk = ByteArray(4096)
                while (true) {
                    https.readTimeout = remaining()
                    val n = s.read(chunk)
                    remaining()
                    if (n < 0) break
                    check(n > 0 && out.size() + n <= 16384)
                    out.write(chunk, 0, n)
                }
                chunk.fill(0)
            }
            val result = out.toByteArray()
            if (!allowError) require(result.isNotEmpty())
            return status to result
        } finally {
            conn?.disconnect()
        }
    }
}
