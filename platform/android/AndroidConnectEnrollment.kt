package aegis.node.platform

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URL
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

    private data class SessionCall(
        val verb: String,
        val command: String,
        val readOnly: Boolean,
        val payload: JSONObject
    )

    private fun postHttps(endpoint: String, credential: String?, bytes: ByteArray): ByteArray {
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
            https.setRequestProperty("Content-Type", "application/json")
            if (credential != null) https.setRequestProperty("Authorization", "Bearer $credential")
            https.setRequestProperty("Cache-Control", "no-store")
            https.setRequestProperty("Accept-Encoding", "identity")
            https.setFixedLengthStreamingMode(bytes.size)
            https.outputStream.use { it.write(bytes) }
            https.readTimeout = remaining()
            val status = https.responseCode
            remaining()
            check(status in 200..299 && https.url.toExternalForm() == endpoint)
            val out = ByteArrayOutputStream()
            https.inputStream.use { stream ->
                val chunk = ByteArray(4096)
                while (true) {
                    https.readTimeout = remaining()
                    val n = stream.read(chunk)
                    remaining()
                    if (n < 0) break
                    check(n > 0 && out.size() + n <= 16384)
                    out.write(chunk, 0, n)
                }
                chunk.fill(0)
            }
            return out.toByteArray().also { require(it.isNotEmpty()) }
        } finally {
            conn?.disconnect()
        }
    }
}
