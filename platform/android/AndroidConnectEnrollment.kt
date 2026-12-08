package aegis.node.platform

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URL
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import android.os.SystemClock

/** Native transport implementation of the existing Connect node-enroll
 * contract. Only the trusted installer supplies the exact origin. No
 * redirects, custom TLS trust, credential logs, or app-level retries.
 * The trial manifest intentionally still lacks INTERNET permission. */
internal class AndroidConnectEnrollment(private val origin: String) : AndroidEnrollmentTransport {
    init {
        val u = URI(origin)
        require(origin.length in 1..256 && u.scheme == "https" && u.host != null &&
            u.rawUserInfo == null && u.rawQuery == null && u.rawFragment == null &&
            u.rawPath == "" && u.port == -1 && u.rawAuthority == u.host &&
            u.host == u.host.lowercase(java.util.Locale.ROOT))
    }

    override fun dispatch(originAndPayload: ByteArray): ByteArray {
        var body: ByteArray? = null
        var conn: HttpsURLConnection? = null
        try {
            require(originAndPayload.size in 1..4096)
            val input = JSONObject(originAndPayload.toString(Charsets.UTF_8))
            require(input.length() == 2 && input.getString("origin") == origin)
            val payload = input.getJSONObject("payload")
            val fields = setOf("connect_code","node_id","agent_id","label","platform",
                "public_key_b64","signature_b64","issued_at_ms")
            require(payload.length() == fields.size && fields.all { payload.has(it) } &&
                payload.getString("platform") == "android")
            val envelope = JSONObject()
                .put("schema_version", "aegis.hearthwork.v0")
                .put("request_id", "req_" + UUID.randomUUID())
                .put("idempotency_key", "idem_" + UUID.randomUUID())
                .put("expected_revision", JSONObject.NULL)
                .put("capability_requirements", JSONArray())
                .put("payload", payload)
            val bytes = envelope.toString().toByteArray(Charsets.UTF_8)
            body = bytes
            require(bytes.size in 1..16384)
            val endpoint = "$origin/api/v2/hw/identity.node.enroll"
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
            https.setRequestProperty("Cache-Control", "no-store")
            https.setRequestProperty("Accept-Encoding", "identity")
            // Fixed streaming mode prevents redirect/auth replay by the
            // high-level client; the durable intent fences uncertain sends.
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
                    out.write(chunk,0,n)
                }
                chunk.fill(0)
            }
            return out.toByteArray().also { require(it.isNotEmpty()) }
        } catch (_: Exception) {
            // Never reflect endpoint, body, connect code, bearer or exception.
            throw IllegalStateException("NODE_ENROLLMENT_UNVERIFIED")
        } finally {
            body?.fill(0)
            originAndPayload.fill(0)
            conn?.disconnect()
        }
    }
}
