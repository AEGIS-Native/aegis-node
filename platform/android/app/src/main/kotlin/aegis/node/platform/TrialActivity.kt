package aegis.node.platform

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.CheckBox
import android.text.InputType
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

/** Trial app host: explicit owner enrollment (separate NODE and STANDARD agent
 * Connect codes to staging origin only, key sealed in AndroidEnrollmentVault)
 * and opt-in OS-scheduled background turn with immediate Pause. */
class TrialActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * density).toInt()
            setPadding(pad, pad, pad, pad)
        }
        body.addView(TextView(this).apply { text = "AEGIS Node"; textSize = 24f })
        val status = TextView(this).apply { textSize = 16f }
        body.addView(status)
        fun refresh() {
            val loaded = try {
                AndroidProofBridge.libraryLoaded()
            } catch (_: LinkageError) { false }
              catch (_: SecurityException) { false }
            val sample = AndroidResources.read(this)
            val nodeId = AndroidEnrollmentVault.loadOrCreateNodeId(this)
            val vault = AndroidEnrollmentVault(this, nodeId)
            val vaultState = "Node vault: " + (if (vault.hasExistingNode()) "enrolled" else "not enrolled") +
                " | Agent key: " + (if (vault.hasAgentCredential()) "sealed" else "absent")
            status.text = trialStatus(loaded, sample) + "\n" + vaultState + "\n" + AndroidBackground.status(this)
        }
        body.addView(Button(this).apply {
            text = "Refresh local status"
            setOnClickListener { refresh() }
        })
        body.addView(TextView(this).apply {
            text = "Staging enrollment (${ConnectCodeParser.STAGING_ORIGIN})"
        })
        val ownerIdInput = EditText(this).apply { hint = "Owner ID (own_...)" }
        val agentIdInput = EditText(this).apply { hint = "Agent ID (agt_...)" }
        val nodeCodeInput = EditText(this).apply {
            hint = "NODE Connect code (aaw_cc_...)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val agentCodeInput = EditText(this).apply {
            hint = "STANDARD Agent Connect code (aaw_cc_...)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val enrollFeedback = TextView(this)
        body.addView(ownerIdInput); body.addView(agentIdInput)
        body.addView(nodeCodeInput); body.addView(agentCodeInput)
        body.addView(Button(this).apply {
            text = "Enroll Node + STANDARD Agent"
            setOnClickListener {
                val ownerId = ownerIdInput.text.toString().trim()
                val agentId = agentIdInput.text.toString().trim()
                val pair = try {
                    require(ownerId.startsWith("own_") && agentId.startsWith("agt_")) {
                        "Invalid owner_id or agent_id"
                    }
                    ConnectCodeParser.parseConnectCodePair(
                        nodeCodeInput.text.toString(),
                        agentCodeInput.text.toString()
                    )
                } catch (e: Exception) {
                    enrollFeedback.text = e.message ?: "Invalid enrollment input"
                    return@setOnClickListener
                }
                enrollFeedback.text = "Enrolling against staging..."
                ioExecutor.execute {
                    val outcome = try {
                        val nodeId = AndroidEnrollmentVault.loadOrCreateNodeId(this@TrialActivity)
                        val vault = AndroidEnrollmentVault(this@TrialActivity, nodeId)
                        if (!vault.hasExistingNode()) {
                            vault.initializeNew()
                        }
                        val transport = AndroidConnectEnrollment(ConnectCodeParser.STAGING_ORIGIN)
                        val host = AndroidEnrollmentHost(vault, transport)
                        if (!vault.hasExistingNode()) {
                            val req = JSONObject()
                                .put("origin", ConnectCodeParser.STAGING_ORIGIN)
                                .put("owner_id", ownerId)
                                .put("agent_id", agentId)
                                .put("node_id", nodeId)
                                .put("label", "Android")
                                .put("connect_code", pair.nodeConnectCode)
                                .toString()
                                .toByteArray(Charsets.UTF_8)
                            host.enrollOnce(req)
                        }
                        if (!vault.hasAgentCredential()) {
                            val agentBytes = transport.redeemAgentConnectCode(pair.agentConnectCode, agentId)
                            try {
                                vault.storeAgentCredential(agentBytes)
                            } finally {
                                agentBytes.fill(0)
                            }
                        }
                        val metaFile = File(noBackupFilesDir, "aegis-enrollment-v1/meta.json")
                        metaFile.writeText(
                            JSONObject().put("owner_id", ownerId).put("agent_id", agentId).toString(),
                            Charsets.UTF_8
                        )
                        "Enrolled node + sealed STANDARD agent key"
                    } catch (_: Exception) {
                        "Enrollment refused or failed (reconcile before retry)"
                    }
                    runOnUiThread {
                        nodeCodeInput.text.clear()
                        agentCodeInput.text.clear()
                        enrollFeedback.text = outcome
                        refresh()
                    }
                }
            }
        })
        body.addView(enrollFeedback)
        body.addView(TextView(this).apply { text = "Background resource observation & work" })
        val battery = EditText(this).apply { hint = "Minimum battery % (0–100)"; inputType = InputType.TYPE_CLASS_NUMBER }
        val memory = EditText(this).apply { hint = "Minimum free memory MiB"; inputType = InputType.TYPE_CLASS_NUMBER }
        val charging = CheckBox(this).apply { text = "Require charging" }
        val saver = CheckBox(this).apply { text = "Allow observation in power saver" }
        body.addView(battery); body.addView(memory); body.addView(charging); body.addView(saver)
        val feedback = TextView(this)
        body.addView(Button(this).apply {
            text = "Enable background observation"
            setOnClickListener {
                val b = battery.text.toString().toIntOrNull()
                val m = memory.text.toString().toLongOrNull()
                val bytes = m?.takeIf { it in 1..Long.MAX_VALUE/1048576 }?.times(1048576)
                val ok = b != null && bytes != null && AndroidBackground.enable(this@TrialActivity,b,charging.isChecked,saver.isChecked,bytes)
                feedback.text = if (ok) "Observation scheduled; actual wake times depend on Android." else "Invalid limits or scheduling failed."
                refresh()
            }
        })
        body.addView(Button(this).apply {
            text = "Pause background observation"
            setOnClickListener {
                feedback.text = if (AndroidBackground.pause(this@TrialActivity)) "Paused" else "Pause persistence failed; check settings."
                refresh()
            }
        })
        body.addView(feedback)
        setContentView(ScrollView(this).apply { addView(body) })
        refresh()
    }

    override fun onDestroy() {
        ioExecutor.shutdownNow()
        super.onDestroy()
    }
}
