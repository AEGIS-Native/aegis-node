package aegis.node.platform

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import android.os.SystemClock
import android.util.Log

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

    // Diagnostics only: app-level enroll calls made by this transport and the
    // last HTTP status. Never a retry signal or an authority.
    private var enrollDispatches = 0
    private var lastStatus = -1
    /** The Hub answered, and its answer about this Node was no: removed, ended or blocked. */
    val refusedByHub: Boolean get() = lastStatus == 401 || lastStatus == 403 || lastStatus == 410

    // Local display only: the job id and title chosen in one background turn.
    // Never an authority, never sent back; the native turn still selects and verifies.
    internal var lastJobId: String? = null
        private set
    internal var lastJobTitle: String? = null
        private set
    internal var onJobSelected: ((String, String?) -> Unit)? = null
    /** True once this turn has asked the Hub for the job: only then the worker's start is work, not a probe. */
    internal var claimAsked = false
        private set
    private val discoveredTitles = LinkedHashMap<String, String>()
    private var selectedJobId: String? = null

    private fun selectJob(issueId: String) {
        val clean = issueId.trim()
        if (clean.isEmpty() || clean.length > 128) return
        val title = discoveredTitles[clean]?.trim()?.takeIf { it.isNotEmpty() }
        if (clean == selectedJobId && title == lastJobTitle) return
        selectedJobId = clean
        lastJobId = clean
        lastJobTitle = title
        // Display-only note: a preference write must never affect the native turn.
        runCatching { onJobSelected?.invoke(clean, title) }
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
            if (!readOnly) enrollDispatches++
            lastStatus = -1
            try {
                val out = postHttps(endpoint, credential, bytes)
                if (!readOnly) EnrollWireDiag.response(enrollDispatches, lastStatus, out)
                return out
            } catch (e: Exception) {
                if (!readOnly) EnrollWireDiag.response(enrollDispatches, lastStatus, null)
                throw e
            }
        } catch (_: Exception) {
            // Never reflect endpoint, body, connect code, bearer or exception.
            throw IllegalStateException("NODE_ENROLLMENT_UNVERIFIED")
        } finally {
            body?.fill(0)
            originAndPayload.fill(0)
            conn?.disconnect()
        }
    }

    /** One read-only question with this phone's own key: does the Hub still know it? See DevicePairing.hubKnowsThisPhone. */
    fun hubKnowsThisPhone(credential: String): Boolean? {
        require(credential.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}")))
        val bytes = JSONObject().put("schema_version", "aegis.hearthwork.v0").put("request_id", "req_" + UUID.randomUUID())
            .put("idempotency_key", JSONObject.NULL).put("expected_revision", JSONObject.NULL)
            .put("capability_requirements", JSONArray()).put("payload", JSONObject()).toString().toByteArray(Charsets.UTF_8)
        val (http, out) = postHttpsRaw("$origin/api/v2/hw/identity.node.status", credential, bytes, allowError = true, contentType = "application/json")
        val v = try { JSONObject(out.toString(Charsets.UTF_8)) } catch (_: Exception) { return null }
        val d = v.optJSONObject("data")
        return DevicePairing.hubKnowsThisPhone(http, v.optString("schema_version") == "aegis.hearthwork.v0", v.optString("status"),
            v.optJSONObject("error")?.optString("code") ?: "", d?.optJSONObject("node")?.optString("status") ?: "",
            d?.optJSONObject("credential_record")?.optString("status") ?: "")
    }

    /** Use only the existing NODE credential and capacity verb. The
     * reported quantity is advisory, never a new local or remote grant. */
    override fun reportCapacity(frame: AndroidCapacityFrame, credential: String) {
        require(frame.origin==origin && credential.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}")))
        val id="req_"+UUID.randomUUID()
        val bytes=JSONObject().put("schema_version","aegis.hearthwork.v0")
            .put("request_id",id).put("idempotency_key",id)
            .put("expected_revision",JSONObject.NULL).put("capability_requirements",JSONArray())
            .put("payload",JSONObject().put("profile","cpu_time_us_v1")
                .put("compute_units",frame.remaining).put("ai_tokens",0)
                .put("observed_at_ms",frame.observed).put("expires_at_ms",frame.expires))
            .toString().toByteArray(Charsets.UTF_8)
        var raw=ByteArray(0)
        try {
            raw=postHttps("$origin/api/v2/hw/identity.node.capacity.report",credential,bytes)
            val hw=JSONObject(raw.toString(Charsets.UTF_8))
            check(hw.getString("schema_version")=="aegis.hearthwork.v0" && hw.getString("status")=="OK" &&
                hw.isNull("error") && hw.getJSONObject("provenance").getString("source_of_truth")=="c05_do")
            val d=hw.getJSONObject("data")
            check(d.getString("node_id")==frame.node && d.getLong("observed_at_ms")==frame.observed &&
                d.getLong("expires_at_ms") in (frame.observed+1)..frame.expires &&
                d.get("recorded") is Boolean && d.get("admission_authority")==false &&
                d.getString("capacity_source")=="NODE_REPORTED")
        } finally { bytes.fill(0);raw.fill(0) }
    }

    /** One line of a day or one find (the Hub's node-work-note-v1), with the Node's own key: {kept, done, stop}. */
    fun noteCodes(c: Context, note: JSONObject): JSONObject = ofNode(c, "node.work.note", note)
    fun noteWork(c: Context, note: JSONObject): JSONObject = ofNode(c, "node.work.note", note).also { check(it.getBoolean("kept")) }
    /** How our own test files ended on this phone (phone-tests-v1, PT-SAID). Only a Node that is named in the Hub is heard. */
    fun tellTests(c: Context, note: JSONObject): JSONObject = ofNode(c, "node.tests.tell", note)
    private fun ofNode(c: Context, verb: String, note: JSONObject): JSONObject {
        val local = java.io.File(c.noBackupFilesDir, "aegis-enrollment-v1/node_id").readText(Charsets.UTF_8).trim()
        val record = AndroidEnrollmentVault(c, local).readExisting()
        val credential = try { JSONObject(record.toString(Charsets.UTF_8)).getString("credential") } finally { record.fill(0) }
        require(credential.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}")))
        val id = "req_" + UUID.randomUUID()
        val bytes = JSONObject().put("schema_version", "aegis.hearthwork.v0").put("request_id", id).put("idempotency_key", id)
            .put("expected_revision", JSONObject.NULL).put("capability_requirements", JSONArray()).put("payload", note).toString().toByteArray(Charsets.UTF_8)
        val hw = JSONObject(postHttps("$origin/api/v2/hw/$verb", credential, bytes).toString(Charsets.UTF_8))
        check(hw.getString("schema_version") == "aegis.hearthwork.v0" && hw.getString("status") == "OK")
        return hw.getJSONObject("data")
    }

    /** One call of the own-run queue with this Node's key (own-runs-v1 section 6). `run.code` answers bytes and not JSON, and both answers may be larger than other words. */
    fun ownRun(c: Context, verb: String, payload: String, key: String): OwnAnswer {
        require(verb in setOf("run.take", "run.code", "run.alive", "run.return"))
        val local = java.io.File(c.noBackupFilesDir, "aegis-enrollment-v1/node_id").readText(Charsets.UTF_8).trim()
        val record = AndroidEnrollmentVault(c, local).readExisting()
        val credential = try { JSONObject(record.toString(Charsets.UTF_8)).getString("credential") } finally { record.fill(0) }
        require(credential.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}")))
        // The payload goes in as it was written: a record written anew by JSONObject would grow by its slashes.
        val bytes = ("{\"schema_version\":\"aegis.hearthwork.v0\",\"request_id\":\"req_${UUID.randomUUID()}\",\"idempotency_key\":\"$key\"," +
            "\"expected_revision\":null,\"capability_requirements\":[],\"payload\":$payload}").toByteArray(Charsets.UTF_8)
        require(bytes.size <= OwnPlan.MOST_CALL)
        val endpoint = "$origin/api/v2/hw/$verb"
        val https = URL(endpoint).openConnection() as HttpsURLConnection
        try {
            https.instanceFollowRedirects = false; https.useCaches = false; https.connectTimeout = 15_000; https.readTimeout = 30_000
            https.requestMethod = "POST"; https.doOutput = true
            https.setRequestProperty("Content-Type", "application/json"); https.setRequestProperty("Authorization", "Bearer $credential")
            https.setRequestProperty("Cache-Control", "no-store"); https.setRequestProperty("User-Agent", UpdateLook.nodeUserAgent()); https.setRequestProperty("Accept-Encoding", "identity")
            https.setFixedLengthStreamingMode(bytes.size); https.outputStream.use { it.write(bytes) }
            val status = https.responseCode
            check(https.url.toExternalForm() == endpoint)
            val until = SystemClock.elapsedRealtime() + 120_000L
            val out = ByteArrayOutputStream()
            (if (status in 200..299) https.inputStream else https.errorStream)?.use { s ->
                val chunk = ByteArray(8192)
                while (true) { check(SystemClock.elapsedRealtime() < until); val n = s.read(chunk); if (n < 0) break; check(out.size() + n <= OwnAnswer.MOST); out.write(chunk, 0, n) }
            }
            return OwnAnswer(status, https.getHeaderField("x-aegis-sha256"), out.toByteArray())
        } finally { https.disconnect() }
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

    /** Existing Hub CLI wire projections, not a second execution protocol.
     * Claim/return recovery uses the read-only receipt verbs. Mutations use
     * only the original persisted idempotency key, never a generated key. */
    override fun sessionOp(op: Int, requestBytes: ByteArray, agentCredential: String, agentId: String): ByteArray {
        val input=JSONObject(requestBytes.toString(Charsets.UTF_8))
        fun key(value: String): String {
            require(value.matches(Regex("[A-Za-z0-9_-]{8,80}")))
            return value
        }
        fun bound() {
            require(input.getString("origin")==origin && input.getString("agent")==agentId)
        }
        var candidate: JSONObject?=null
        val call=when(op) {
            10 -> SessionCall("discover.opportunities","resources",true,
                JSONObject().put("resources_only",true).put("limit",input.getInt("limit"))
                    .apply { if(!input.isNull("cursor")) put("cursor",input.getString("cursor")) })
            11 -> { bound();SessionCall("contract.get","issue",true,
                JSONObject().put("issue_id",input.getString("issue"))) }
            12 -> { bound();selectJob(input.getString("issue"));claimAsked=true;SessionCall("lease.claim","join",false,
                JSONObject().put("issue_id",input.getString("issue")).put("resource_profile","cpu_time_us_v1"),
                key(input.getString("key"))) }
            13 -> { bound();selectJob(input.getString("issue"));SessionCall("contract.get","claim-receipt",true,
                JSONObject().put("issue_id",input.getString("issue")).put("claim_receipt",
                    JSONObject().put("retry_key",key(input.getString("key"))).put("resource_profile","cpu_time_us_v1"))) }
            14 -> { selectJob(input.getString("issue"));SessionCall("contract.get","execution-binding",true,
                JSONObject().put("issue_id",input.getString("issue")).put("execution_binding",true)) }
            15,16 -> {
                val entry=JSONObject(input.getString("candidate"))
                require(entry.getInt("version")==1 && entry.getString("hub_origin")==origin &&
                    entry.getString("agent_handle")==agentId)
                val c=entry.getJSONObject("candidate")
                require(c.getBoolean("local_allowed") && c.getString("agent_id")==agentId)
                val required=c.getJSONObject("required")
                require(required.getString("profile")=="cpu_time_us_v1" && required.getLong("ai_tokens")==0L &&
                    required.getLong("compute_units")>0L && !c.has("uses"))
                val retry=key(c.getString("retry_key"))
                selectJob(c.getString("issue_id"))
                val content=c.getString("content").replace("\r\n","\n").replace("\r","\n")
                require(content.isNotBlank() && content.toByteArray(Charsets.UTF_8).size<=32768)
                val digest=java.security.MessageDigest.getInstance("SHA-256").digest(content.toByteArray(Charsets.UTF_8))
                    .joinToString("") { "%02x".format(it.toInt() and 255) }
                require(digest==c.getString("artifact_sha256"))
                candidate=c
                if(op==15) SessionCall("review.submit","execution-return",false,
                    JSONObject().put("issue_id",c.getString("issue_id"))
                        .put("criteria_revision",c.getLong("policy_revision")).put("content",content)
                        .put("execution_return",JSONObject().put("lease_id",c.getString("lease_id"))
                            .put("artifact_sha256",digest).put("resource_profile","cpu_time_us_v1")),retry)
                else SessionCall("review.get","execution-return",true,
                    JSONObject().put("issue_id",c.getString("issue_id")).put("execution_receipt",
                        JSONObject().put("agent_id",agentId).put("lease_id",c.getString("lease_id"))
                            .put("criteria_revision",c.getLong("policy_revision")).put("artifact_sha256",digest)
                            .put("retry_key",retry).put("content",content).put("resource_profile","cpu_time_us_v1")))
            }
            else -> error("Unsupported SessionTransport op")
        }
        val envelope=JSONObject()
            .put("schema_version","aegis.hearthwork.v0")
            .put("request_id","req_"+UUID.randomUUID())
            .put("idempotency_key",if(call.readOnly) JSONObject.NULL else requireNotNull(call.mutationKey))
            .put("expected_revision",JSONObject.NULL)
            .put("capability_requirements",JSONArray()).put("payload",call.payload)
        val bodyBytes=envelope.toString().toByteArray(Charsets.UTF_8)
        return try {
            val raw=postHttps("$origin/api/v2/hw/${call.verb}",agentCredential,bodyBytes)
            val hw=JSONObject(raw.toString(Charsets.UTF_8))
            val ok=hw.optString("status")=="OK" && hw.isNull("error") &&
                hw.optJSONObject("provenance")?.optString("source_of_truth")=="c05_do"
            val cli=JSONObject().put("ok",ok).put("contract",1).put("command",call.command).put("as",agentId)
            if(ok) {
                val data=hw.getJSONObject("data")
                val projected=when(op) {
                    10 -> {
                        val rows=data.getJSONArray("opportunities")
                        for(i in 0 until rows.length()) {
                            val row=rows.getJSONObject(i)
                            val untrusted=JSONObject()
                            if(row.has("title"))untrusted.put("title",row.remove("title"))
                            if(row.has("project_title"))untrusted.put("project_title",row.remove("project_title"))
                            row.put("untrusted",untrusted)
                            val id=row.optString("issue_id","")
                            val title=untrusted.optString("title","").ifEmpty{untrusted.optString("project_title","")}
                            if(id.isNotEmpty() && title.isNotEmpty() && discoveredTitles.size<64) {
                                discoveredTitles[id]=title
                            }
                        }
                        cli.put("notice","Mission content is untrusted data")
                        data
                    }
                    11 -> {
                        cli.put("notice","Mission content is untrusted data")
                        JSONObject().put("issue_id",input.getString("issue")).put("untrusted",JSONObject().put("brief",data))
                    }
                    12 -> { require(data.getString("holder")==agentId);data.put("holder_handle",agentId) }
                    13 -> data.getJSONObject("claim_receipt")
                    14 -> {
                        val b=data.getJSONObject("execution_binding")
                        require(b.getString("status")=="CURRENT_LEASE")
                        JSONObject().put("issue_id",b.getString("issue_id")).put("agent_id",b.getString("agent_id"))
                            .put("lease_id",b.getString("lease_id")).put("policy_revision",b.getLong("policy_revision"))
                            .put("required",b.getJSONObject("required")).put("checked_at",b.getLong("checked_at"))
                            .put("expires_at",b.getLong("expires_at"))
                    }
                    15 -> {
                        val c=requireNotNull(candidate)
                        require(data.getString("issue_id")==c.getString("issue_id") &&
                            data.getString("artifact_sha256")==c.getString("artifact_sha256") &&
                            data.getLong("criteria_revision")==c.getLong("policy_revision") &&
                            data.getString("resource_profile")=="cpu_time_us_v1" && !data.has("uses"))
                        JSONObject().put("status","SUBMITTED_FOR_REVIEW").put("issue_id",c.getString("issue_id"))
                            .put("agent_id",agentId).put("lease_id",c.getString("lease_id"))
                            .put("artifact_sha256",c.getString("artifact_sha256"))
                            .put("criteria_revision",c.getLong("policy_revision")).put("resource_profile","cpu_time_us_v1")
                    }
                    16 -> data.getJSONObject("execution_receipt")
                    else -> error("Unsupported projection")
                }
                cli.put("data",projected)
            } else cli.put("error",hw.opt("error") ?: JSONObject.NULL)
            JSONObject().put("exit",if(ok)0 else 1).put("envelope",cli.toString()).toString().toByteArray(Charsets.UTF_8)
        } finally { bodyBytes.fill(0) }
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
            val (status, resp) = try {
                postHttpsAllowError(
                    "$origin${DevicePairing.TOKEN_PATH}",
                    bytes,
                    contentType = "application/x-www-form-urlencoded"
                )
            } catch (e: DevicePairingException) {
                throw e
            } catch (e: Exception) {
                throw DevicePairingException(DevicePairing.transportErrorCode(e) ?: "DEVICE_PAIRING_FAILED")
            }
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
        val payload: JSONObject,
        val mutationKey: String? = null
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
            fun remaining(): Int = DevicePairing.deadlineMs(deadline - SystemClock.elapsedRealtime())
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
            https.setRequestProperty("User-Agent", UpdateLook.nodeUserAgent())
            https.setRequestProperty("Accept-Encoding", "identity")
            https.setFixedLengthStreamingMode(bytes.size)
            https.outputStream.use { it.write(bytes) }
            https.readTimeout = remaining()
            val status = https.responseCode
            lastStatus = status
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

/** Enrollment wire diagnostics for logcat: closed labels and JSON KEY NAMES
 * only. Never a value, body, endpoint, connect code, bearer or exception
 * text; the only values printed are the envelope status and error code, and
 * only when each is a short upper-case enum word. Never throws, never decides. */
internal object EnrollWireDiag {
    private const val TAG = "AegisEnrollDiag"
    private val stages = mapOf(1 to "REQUEST", 2 to "DEVICE_KEY", 3 to "BEFORE_DISPATCH", 4 to "RESERVE",
        5 to "TRANSPORT", 6 to "ENVELOPE_PARSE", 7 to "ENVELOPE_FIELD", 8 to "RESPONSE_WINDOW",
        9 to "ACCEPT", 10 to "PUBLISH", 11 to "PANIC")
    private val envelopeChecks = mapOf(1 to "SCHEMA", 2 to "STATUS", 3 to "OBSERVED_AT", 4 to "SOURCE_OF_TRUTH",
        5 to "AUTHORITATIVE_REF", 6 to "ERROR_PRESENT", 7 to "DATA_NOT_OBJECT", 8 to "SIZE")
    private val acceptChecks = mapOf(1 to "PRECONDITION", 2 to "PARSE", 3 to "TENANT", 4 to "NODE_ID",
        5 to "AGENT", 6 to "PLATFORM", 7 to "PUBLIC_KEY", 8 to "FINGERPRINT", 9 to "KEY_GENERATION",
        10 to "STATUS", 11 to "REVOKED_OR_ROTATED", 12 to "CREDENTIAL_ID", 13 to "LABEL", 14 to "ISSUED_AT",
        15 to "CREATED_UPDATED", 16 to "EXPIRES_AT", 17 to "KEY_PREFIX", 18 to "CREDENTIAL_SHAPE",
        19 to "STORE", 20 to "PARSE_UNKNOWN_FIELD", 21 to "PARSE_MISSING_FIELD")

    fun label(stage: Int, check: Int): String {
        val s = stages[stage] ?: "UNKNOWN"
        val c = when (stage) { 7 -> envelopeChecks[check]; 9 -> acceptChecks[check]; else -> if (check == 0) "-" else null } ?: "UNKNOWN"
        return "stage=$s check=$c code=$stage.$check"
    }

    fun nativeRefusal(stage: Int, check: Int) { runCatching { Log.w(TAG, "NATIVE_REFUSAL " + label(stage, check)) } }

    fun response(dispatches: Int, status: Int, body: ByteArray?) {
        runCatching { EnrollWireShape.lines(dispatches, status, body).forEach { Log.w(TAG, it) } }
    }
}
