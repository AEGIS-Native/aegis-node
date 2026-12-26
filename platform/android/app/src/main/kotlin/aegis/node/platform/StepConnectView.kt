package aegis.node.platform

import android.app.Activity
import android.content.Intent
import android.graphics.Paint
import android.net.Uri
import android.os.Build
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ExecutorService

/** Step 1: Connect. Browser pairing (Decision 29300), connected confirmation and
 * folded manual Connect codes fallback. Pairing consent stays on the Hub page. */
internal class StepConnectView(
    private val activity: Activity,
    private val ioExecutor: ExecutorService,
    private val onRefresh: () -> Unit
) {
    val scrollView: ScrollView
    val body: LinearLayout

    private val crestView: AegisShieldStageView
    private val headlineText: TextView
    private val subcopyText: TextView
    private val hubTargetText: TextView
    private val connectBtn: Button
    private val consentNote: TextView
    private val pairedStatusText: TextView
    private val connectedBadge: TextView
    private val continueBtn: Button
    private val enrollFeedback: TextView
    private val fallbackToggle: TextView
    private val manualBox: LinearLayout
    private val ownerIdInput: EditText
    private val agentIdInput: EditText
    private val nodeCodeInput: EditText
    private val agentCodeInput: EditText
    private val enrollBtn: Button

    private val pendingFile = File(activity.noBackupFilesDir, "aegis-enrollment-v1/pending_pairing.json")
    private var returnInFlight = false
    private var lastConnectEnabled: Boolean? = null

    init {
        val c = activity
        val page = StageScroll(c).apply {
            isFillViewport = true
            clipToPadding = false
            overScrollMode = View.OVER_SCROLL_NEVER // the emblem needs the ground behind it in its own layer
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        scrollView = page
        body = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(c.dpInt(20), c.dpInt(8), c.dpInt(20), c.dpInt(24))
        }

        crestView = AegisShieldStageView(c).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                gravity = Gravity.CENTER_HORIZONTAL
            }
            setMode(StageMode.SEARCH)
        }
        headlineText = TextView(c).apply {
            text = c.getString(R.string.step1_headline)
            words(25f, Palette.HEADLINE, 700)
            letterSpacing = -0.02f
            gravity = Gravity.CENTER
            setPadding(0, c.dpInt(16), 0, c.dpInt(6))
        }
        subcopyText = TextView(c).apply {
            text = c.getString(R.string.step1_subcopy)
            words(15f, Palette.SUB)
            setLineSpacing(0f, 1.2f)
            gravity = Gravity.CENTER
            maxWidth = c.dpInt(280)
            breakStrategy = android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                .apply { gravity = Gravity.CENTER_HORIZONTAL }
        }

        // What a person does here stands at the foot of the page, as in the drawing.
        val primaryCard = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = c.dpInt(16) }
        }
        val host = runCatching { Uri.parse(ConnectCodeParser.HUB_ORIGIN).host }.getOrNull()
            ?: ConnectCodeParser.HUB_ORIGIN
        hubTargetText = TextView(c).apply {
            text = "${BuildConfig.HUB_LABEL} \u00B7 $host"
            textSize = 13f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(color(Palette.ACCENT))
            background = roundedDrawable(Palette.CHIP, 99, context = c)
            setPadding(c.dpInt(12), c.dpInt(4), c.dpInt(12), c.dpInt(4))
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                bottomMargin = c.dpInt(12)
            }
        }
        connectBtn = Button(c).apply {
            text = c.getString(R.string.action_connect_full)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            styleMainButton(this, c)
        }
        consentNote = TextView(c).apply {
            text = c.getString(R.string.step1_consent_note)
            words(13.5f, Palette.NOTE)
            gravity = Gravity.CENTER
            setPadding(0, c.dpInt(12), 0, 0)
        }
        pairedStatusText = TextView(c).apply {
            textSize = 14f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(color(Palette.TEXT))
            gravity = Gravity.CENTER
            setPadding(0, c.dpInt(12), 0, c.dpInt(4))
        }
        connectedBadge = TextView(c).apply {
            text = c.getString(R.string.connection_connected)
            textSize = 12f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(color(Palette.DONE_TEXT))
            background = roundedDrawable(Palette.DONE, 99, context = c)
            setPadding(c.dpInt(10), c.dpInt(3), c.dpInt(10), c.dpInt(3))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = c.dpInt(8); gravity = Gravity.CENTER_HORIZONTAL }
            visibility = View.GONE
        }
        continueBtn = Button(c).apply {
            text = c.getString(R.string.step1_continue)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = c.dpInt(8) }
            styleMainButton(this, c)
            visibility = View.GONE
            setOnClickListener { onContinueToSettings() }
        }
        enrollFeedback = TextView(c).apply {
            words(13.5f, Palette.SUB)
            gravity = Gravity.CENTER
            setPadding(0, c.dpInt(6), 0, 0)
        }
        primaryCard.addView(stepDots(c, 0), LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { bottomMargin = c.dpInt(12) })
        // The Hub everybody uses needs no name here; a test Hub does.
        if (BuildConfig.HUB_LABEL != "Hub") primaryCard.addView(hubTargetText)
        primaryCard.addView(connectBtn)
        primaryCard.addView(consentNote)
        primaryCard.addView(pairedStatusText)
        primaryCard.addView(connectedBadge)
        primaryCard.addView(continueBtn)
        primaryCard.addView(enrollFeedback)

        fallbackToggle = TextView(c).apply {
            text = c.getString(R.string.details_manual_codes)
            textSize = 13f
            setTextColor(color(Palette.LINK))
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(44)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding(0, c.dpInt(4), 0, c.dpInt(4))
        }
        manualBox = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, c.dpInt(6), 0, c.dpInt(8))
        }
        val manualCard = makeCardBase(c)
        manualCard.visibility = View.GONE

        fun makeInput(hintText: String, secret: Boolean): EditText = EditText(c).apply {
            hint = hintText
            imeOptions = EditorInfo.IME_ACTION_DONE
            isSingleLine = true
            words(15f, Palette.TEXT)
            setHintTextColor(color(Palette.NOTE))
            backgroundTintList = android.content.res.ColorStateList.valueOf(color(Palette.NOTE))
            inputType = if (secret) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT
            }
            setOnEditorActionListener { v, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_DONE) {
                    hideKeyboard(activity, scrollView, v)
                    v.clearFocus()
                    true
                } else {
                    false
                }
            }
            setOnFocusChangeListener { v, hasFocus ->
                if (hasFocus) {
                    scrollView.post {
                        var y = 0
                        var cur: View? = v
                        while (true) {
                            val view = cur ?: break
                            if (view === body) break
                            y += view.top
                            cur = view.parent as? View
                        }
                        scrollView.smoothScrollTo(0, y.coerceAtLeast(0))
                    }
                }
            }
        }

        ownerIdInput = makeInput("Owner ID (own_...)", secret = false)
        agentIdInput = makeInput("Agent ID (agt_...)", secret = false)
        nodeCodeInput = makeInput("NODE Connect code (aaw_cc_...)", secret = true)
        agentCodeInput = makeInput("STANDARD Agent Connect code (aaw_cc_...)", secret = true)
        enrollBtn = Button(c).apply {
            text = "Enroll Node + STANDARD Agent"
            minimumHeight = c.dpInt(44)
            styleSecondaryButton(this, c)
        }
        manualBox.addView(ownerIdInput)
        manualBox.addView(agentIdInput)
        manualBox.addView(nodeCodeInput)
        manualBox.addView(agentCodeInput)
        manualBox.addView(enrollBtn)
        manualCard.addView(manualBox)

        fallbackToggle.setOnClickListener {
            val open = manualCard.visibility != View.VISIBLE
            manualCard.visibility = if (open) View.VISIBLE else View.GONE
            manualBox.visibility = manualCard.visibility
        }
        connectBtn.setOnClickListener { launchConnect() }
        enrollBtn.setOnClickListener { enrollManually() }

        body.addView(crestView)
        body.addView(headlineText)
        body.addView(subcopyText)
        body.addView(View(c), LinearLayout.LayoutParams(0, 0, 1f))
        body.addView(primaryCard)
        body.addView(fallbackToggle)
        body.addView(manualCard)
        scrollView.addView(body)
        page.stage = crestView
        page.button = primaryCard
    }

    fun setBottomBar(px: Int) {
        (scrollView as StageScroll).barPx = px
        body.setPadding(body.paddingLeft, body.paddingTop, body.paddingRight, activity.dpInt(24) + px)
    }

    fun bind(
        paired: Boolean,
        statusText: String,
        connectButtonText: String,
        connectEnabled: Boolean
    ) {
        pairedStatusText.setTextIfChanged(statusText)
        // The lamp already says "not connected"; this line is for what the lamp can not say.
        pairedStatusText.setVisibilityIfChanged(if (statusText == activity.getString(R.string.connection_not_connected)) View.GONE else View.VISIBLE)
        consentNote.setVisibilityIfChanged(if (paired) View.GONE else View.VISIBLE)
        connectedBadge.setVisibilityIfChanged(if (paired) View.VISIBLE else View.GONE)
        continueBtn.setVisibilityIfChanged(if (paired) View.VISIBLE else View.GONE)
        connectBtn.setTextIfChanged(connectButtonText)
        if (lastConnectEnabled != connectEnabled) {
            connectBtn.setPressable(connectEnabled)
            lastConnectEnabled = connectEnabled
        }
    }

    fun onResume() {
        if (!returnInFlight) {
            val text = if (pendingFile.isFile) {
                activity.getString(R.string.msg_finish_in_browser)
            } else ""
            enrollFeedback.setTextIfChanged(text)
        }
    }

    fun onConfigurationChanged() {
        crestView.requestLayout()
    }

    private fun onContinueToSettings() {
        connectionContinue?.invoke()
    }

    private var connectionContinue: (() -> Unit)? = null

    fun setOnContinueToSettings(listener: () -> Unit) {
        connectionContinue = listener
    }

    fun setFeedback(message: String) {
        showResult(activity, enrollFeedback, message)
    }

    private fun launchConnect() {
        hideKeyboard(activity, scrollView, activity.currentFocus)
        enrollFeedback.setTextIfChanged(activity.getString(R.string.msg_opening_browser))
        ioExecutor.execute {
            val urlOrError = try {
                fun openVault() = enrollmentStage(EnrollmentStage.SLOT_ACCESS) {
                    AndroidEnrollmentVault(
                        activity,
                        enrollmentStage(EnrollmentStage.NODE_ID) {
                            AndroidEnrollmentVault.loadOrCreateNodeId(activity)
                        }
                    )
                }
                var vault = openVault()
                if (enrollmentStage(EnrollmentStage.SLOT_ACCESS) {
                        DevicePairing.pairingBlocked(vault.hasExistingNode(), vault.hasAgentCredential())
                    }) {
                    if (AndroidBackground.serviceActive) throw DevicePairingException("STOP_FIRST")
                    val record = enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.readExisting() }
                    val known = try {
                        // The Hub can answer "no" to a good key during a short fault of its own: a "no" counts only twice,
                        // some seconds apart (FORGE T2, 3c38430a). The keys are destroyed after it.
                        val hub = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN)
                        val key = JSONObject(String(record, Charsets.UTF_8)).getString("credential")
                        val first = hub.hubKnowsThisPhone(key)
                        if (first != false) first else { Thread.sleep(5_000L); hub.hubKnowsThisPhone(key) }
                    } catch (e: java.io.IOException) {
                        throw DevicePairingException(DevicePairing.transportErrorCode(e) ?: "HUB_CHECK_FAILED")
                    } finally { record.fill(0) }
                    if (known == true) throw DevicePairingException("ALREADY_PAIRED")
                    if (known == null) throw DevicePairingException("HUB_CHECK_FAILED")
                    enrollmentStage(EnrollmentStage.SLOT_ACCESS) { PhoneJobs.disconnected(activity.applicationContext); vault.retireDisconnected(); TestsStore.drop(activity.applicationContext) }
                    vault = openVault()
                }
                val pub = enrollmentStage(EnrollmentStage.EXISTING_KEY) { vault.ensureDevicePublicKey() }
                val pkce = DevicePairing.generatePkceRequest(
                    origin = ConnectCodeParser.HUB_ORIGIN,
                    devicePub32 = pub
                )
                writePending(pkce)
                val label = (Build.MODEL ?: "Android").trim().ifEmpty { "Android" }
                Result.success(
                    DevicePairing.buildConnectUrl(
                        ConnectCodeParser.HUB_ORIGIN,
                        pkce.state,
                        pkce.challenge,
                        pub,
                        label
                    )
                )
            } catch (e: Exception) {
                Result.failure<String>(e)
            }
            activity.runOnUiThread {
                urlOrError.onSuccess { url ->
                    try {
                        activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    } catch (_: Exception) {
                        setFeedback(activity.getString(R.string.msg_no_browser))
                    }
                }.onFailure { e ->
                    // Closed codes only: provider exception text can contain private paths.
                    val message = (e as? DevicePairingException)?.let { pairingError(activity, it.code) }
                        ?: activity.getString(R.string.msg_connect_failed, ((e as? EnrollmentFailure)?.stage ?: EnrollmentStage.BROWSER_REQUEST).code)
                    setFeedback(message)
                }
            }
        }
    }

    private fun enrollManually() {
        hideKeyboard(activity, scrollView, activity.currentFocus)
        val ownerId = ownerIdInput.text.toString().trim()
        val agentId = agentIdInput.text.toString().trim()
        val pair = try {
            require(ownerId.startsWith("own_")) { "Owner ID must start with own_" }
            require(agentId.startsWith("agt_")) { "Agent ID must start with agt_" }
            ConnectCodeParser.parseConnectCodePair(
                nodeCodeInput.text.toString(),
                agentCodeInput.text.toString()
            )
        } catch (e: Exception) {
            setFeedback(e.message ?: "Invalid enrollment input")
            return
        }
        enrollFeedback.setTextIfChanged(activity.getString(R.string.msg_connecting))
        ioExecutor.execute {
            val outcome = try {
                val nodeId = enrollmentStage(EnrollmentStage.NODE_ID) {
                    AndroidEnrollmentVault.loadOrCreateNodeId(activity)
                }
                val vault = enrollmentStage(EnrollmentStage.SLOT_ACCESS) {
                    AndroidEnrollmentVault(activity, nodeId)
                }
                // DEEP audit: the manual fallback must never overwrite meta.json (the wake gate's owner and agent ids) of a phone that is already paired
                if (enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.hasExistingNode() && vault.hasAgentCredential() }) {
                    activity.runOnUiThread {
                        setFeedback(pairingError(activity, "ALREADY_PAIRED"))
                        onRefresh()
                    }
                    return@execute
                }
                if (!enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.hasExistingNode() }) {
                    vault.initializeNew()
                }
                val transport = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN)
                val host = enrollmentStage(EnrollmentStage.EXISTING_KEY) { AndroidEnrollmentHost(vault, transport) }
                if (!enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.hasExistingNode() }) {
                    val req = JSONObject()
                        .put("origin", ConnectCodeParser.HUB_ORIGIN)
                        .put("owner_id", ownerId)
                        .put("agent_id", agentId)
                        .put("node_id", nodeId)
                        .put("label", "Android")
                        .put("connect_code", pair.nodeConnectCode)
                        .toString()
                        .toByteArray(Charsets.UTF_8)
                    enrollmentStage(EnrollmentStage.NATIVE_ENROLL) { host.enrollOnce(req) }
                }
                if (!enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.hasAgentCredential() }) {
                    val agentBytes = enrollmentStage(EnrollmentStage.AGENT_REDEEM) {
                        transport.redeemAgentConnectCode(pair.agentConnectCode, agentId)
                    }
                    try {
                        enrollmentStage(EnrollmentStage.AGENT_SEAL) { vault.storeAgentCredential(agentBytes) }
                    } finally {
                        agentBytes.fill(0)
                    }
                }
                val metaFile = File(activity.noBackupFilesDir, "aegis-enrollment-v1/meta.json")
                enrollmentStage(EnrollmentStage.METADATA) {
                    metaFile.writeText(
                        JSONObject().put("owner_id", ownerId).put("agent_id", agentId).toString(),
                        Charsets.UTF_8
                    )
                }
                "Enrolled node + sealed STANDARD agent key"
            } catch (e: EnrollmentFailure) {
                activity.getString(R.string.msg_connect_failed, (e.stage).code)
            } catch (_: Exception) {
                activity.getString(R.string.msg_connect_failed, (EnrollmentStage.NATIVE_ENROLL).code)
            }
            activity.runOnUiThread {
                nodeCodeInput.text.clear()
                agentCodeInput.text.clear()
                showResult(activity, enrollFeedback, outcome)
                onRefresh()
            }
        }
    }

    fun handleReturnUri(uriString: String) {
        returnInFlight = true
        enrollFeedback.setTextIfChanged(activity.getString(R.string.msg_completing))
        ioExecutor.execute {
            val outcome = try {
                val (pending, ret) = DevicePairing.takeReturn(uriString, ::readPending, { pendingFile.delete() })
                val code = ret.code ?: throw DevicePairingException("DEVICE_CODE_INVALID")
                val verifier = pending.verifier
                if (pending.origin != ConnectCodeParser.HUB_ORIGIN) {
                    throw DevicePairingException("RETURN_URI_INVALID")
                }
                val slotNodeId = AndroidEnrollmentVault.loadOrCreateNodeId(activity)
                val vault = AndroidEnrollmentVault(activity, slotNodeId)
                val crypto = vault.existingCrypto()
                val pub = crypto.publicKey()
                val pubB64 = Base64.getEncoder().encodeToString(pub)
                if (pending.devicePubB64.isEmpty() || !MessageDigest.isEqual(
                        pending.devicePubB64.toByteArray(Charsets.UTF_8),
                        pubB64.toByteArray(Charsets.UTF_8)
                    )
                ) {
                    throw DevicePairingException("DEVICE_PROOF_INVALID")
                }
                // The signature comes from the shared native proof (AKI d916b31): the exact Hub NE9 bytes, bound to the
                // original pending origin and device key; no raw code or verifier crosses the proof ABI.
                val requestedAtMs = System.currentTimeMillis()
                val proofRequest = JSONObject()
                    .put("origin", pending.origin)
                    .put("code_sha256_hex", DevicePairing.sha256Hex(code.toByteArray(Charsets.UTF_8)))
                    .put("expected_public_key_b64", pending.devicePubB64)
                    .put("issued_at_ms", requestedAtMs)
                    .toString().toByteArray(Charsets.UTF_8)
                val proof = JSONObject(String(AndroidProofBridge.deviceExchangeProof(crypto, proofRequest), Charsets.UTF_8))
                val issuedAtMs = proof.getLong("issued_at_ms")
                val sigB64 = proof.getString("signature_b64")
                val paired = AndroidConnectEnrollment(pending.origin)
                    .exchangeDevicePairing(code, verifier, issuedAtMs, sigB64)

                val fingerprint = MessageDigest.getInstance("SHA-256").digest(pub)
                val fpArray = org.json.JSONArray().apply { fingerprint.forEach { put(it.toInt() and 0xFF) } }
                val nodeRecord = JSONObject()
                    .put("version", 1)
                    .put("origin", ConnectCodeParser.HUB_ORIGIN)
                    .put("owner_id", paired.ownerId)
                    .put("agent_id", paired.agentId)
                    .put("node_id", paired.nodeId)
                    .put("platform", "android")
                    .put("key_generation", 1)
                    .put("public_key_fingerprint", fpArray)
                    .put("public_key_b64", pubB64)
                    .put("credential_id", paired.nodeCredentialId)
                    .put("expires_at_ms", paired.nodeExpiresAtMs)
                    .put("credential", paired.nodeCredential)
                    .toString()
                    .toByteArray(Charsets.UTF_8)
                val agentRecord = JSONObject()
                    .put("credential", paired.agentCredential)
                    .put("credential_id", paired.agentCredentialId)
                    .put("agent_id", paired.agentId)
                    .put("owner_id", paired.ownerId)
                    .put("credential_mode", "STANDARD")
                    .put("expires_at_ms", paired.agentExpiresAtMs)
                    .put("handle", paired.agentHandle)
                    .toString()
                    .toByteArray(Charsets.UTF_8)
                val tag = ByteArray(32).also { SecureRandom().nextBytes(it) }
                try {
                    vault.storePairedCredentials(tag, nodeRecord, agentRecord)
                } finally {
                    nodeRecord.fill(0)
                    agentRecord.fill(0)
                }
                val metaFile = File(activity.noBackupFilesDir, "aegis-enrollment-v1/meta.json")
                metaFile.writeText(
                    JSONObject()
                        .put("owner_id", paired.ownerId)
                        .put("agent_id", paired.agentId)
                        .put("agent_handle", paired.agentHandle)
                        .put("node_id", paired.nodeId)
                        .toString(),
                    Charsets.UTF_8
                )
                activity.getString(R.string.connection_connected_as, paired.agentHandle)
            } catch (e: DevicePairingException) {
                pairingError(activity, e.code)
            } catch (_: Exception) {
                pairingError(activity, "FAILED")
            }
            activity.runOnUiThread {
                returnInFlight = false
                showResult(activity, enrollFeedback, outcome)
                onRefresh()
            }
        }
    }

    private fun writePending(req: PkcePairingRequest) = DevicePairing.withPendingSlot {
        pendingFile.parentFile?.let { if (!it.isDirectory) it.mkdirs() }
        pendingFile.writeText(
            JSONObject()
                .put("state", req.state)
                .put("verifier", req.verifier)
                .put("created_at_ms", req.createdAtMs)
                .put("origin", req.origin)
                .put("device_pub_b64", req.devicePubB64)
                .toString(),
            Charsets.UTF_8
        )
    }

    private fun readPending(): PkcePairingRequest? {
        if (!pendingFile.isFile) return null
        return try {
            val obj = JSONObject(pendingFile.readText(Charsets.UTF_8))
            PkcePairingRequest(
                state = obj.getString("state"),
                verifier = obj.getString("verifier"),
                challenge = "",
                createdAtMs = obj.getLong("created_at_ms"),
                origin = obj.getString("origin"),
                devicePubB64 = obj.getString("device_pub_b64")
            )
        } catch (_: Exception) {
            null
        }
    }
}
