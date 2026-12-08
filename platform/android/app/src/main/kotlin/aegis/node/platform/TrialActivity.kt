package aegis.node.platform

import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.ActivityManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** Trial app host with AEGIS Hub top bar, live Status card, slider-based
 * Background limits card, IME-safe Staging enrollment card, and visible
 * immediate feedback on every action. */
class TrialActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())
    private var pulseAnimator: ObjectAnimator? = null
    private var tickerActive = false
    private var refreshUi: (() -> Unit)? = null

    private val tickRunnable = object : Runnable {
        override fun run() {
            if (!tickerActive) return
            refreshUi?.invoke()
            val snap = AndroidBackground.readSnapshot(this@TrialActivity)
            if (snap.state == NodeUiState.CHECKING || snap.state == NodeUiState.RUNNING) {
                uiHandler.postDelayed(this, 1000L)
            } else {
                tickerActive = false
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F4F7FC"))
        }

        // 1) AEGIS Hub top bar matching mobile Studio header (#FFFFFF, #DCE5F5 border, #283D86 shield mark)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(16), dp(12), dp(16), dp(12))
        }
        val shieldBadge = TextView(this).apply {
            text = "\uD83D\uDEE1"
            textSize = 18f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#E6EFFF"))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#283D86"))
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38)).apply {
                marginEnd = dp(12)
            }
        }
        val headerTitles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        headerTitles.addView(TextView(this).apply {
            text = "AEGIS Hub"
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#1D2C49"))
        })
        headerTitles.addView(TextView(this).apply {
            text = "AEGIS Node · Staging Trial"
            textSize = 12f
            setTextColor(Color.parseColor("#66768A"))
        })
        topBar.addView(shieldBadge)
        topBar.addView(headerTitles)
        rootContainer.addView(topBar)
        rootContainer.addView(View(this).apply {
            setBackgroundColor(Color.parseColor("#DCE5F5"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1).coerceAtLeast(1)
            )
        })

        val scrollView = ScrollView(this).apply {
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(24))
        }

        fun makeCard(title: String): LinearLayout {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(14), dp(16), dp(14))
                background = GradientDrawable().apply {
                    setColor(Color.WHITE)
                    cornerRadius = dp(14).toFloat()
                    setStroke(dp(1).coerceAtLeast(1), Color.parseColor("#C7D5EF"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(14) }
            }
            card.addView(TextView(this).apply {
                text = title
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#233653"))
                setPadding(0, 0, 0, dp(8))
            })
            return card
        }

        fun hideKeyboard(view: View? = currentFocus) {
            val imm = getSystemService(InputMethodManager::class.java)
            val target = view ?: rootContainer
            imm?.hideSoftInputFromWindow(target.windowToken, 0)
        }

        fun showResult(banner: TextView, msg: String) {
            banner.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        }

        // Card 1: Status Card (live state badge, next wake, today's counters, active mission)
        val statusCard = makeCard("Status")
        val stateBadge = TextView(this).apply {
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(12), dp(6), dp(12), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val wakeSummary = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#4C5C77"))
        }
        val countersText = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#233653"))
            setPadding(0, dp(6), 0, dp(4))
        }
        val cpuProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 1000
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(8)
            ).apply { bottomMargin = dp(8) }
        }
        val activeMissionText = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#2C43A8"))
            visibility = View.GONE
            setPadding(0, 0, 0, dp(6))
        }
        val deviceStatusText = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#556781"))
        }
        val refreshBtn = Button(this).apply {
            text = "Refresh local status"
        }
        statusCard.addView(stateBadge)
        statusCard.addView(wakeSummary)
        statusCard.addView(countersText)
        statusCard.addView(cpuProgressBar)
        statusCard.addView(activeMissionText)
        statusCard.addView(deviceStatusText)
        statusCard.addView(refreshBtn)
        body.addView(statusCard)

        // Card 2: Background limits (Battery & Memory SeekBars with totals + current markers)
        val limitsCard = makeCard("Background limits")
        val totalRamMiB = totalSystemRamMiB()
        val initialSample = AndroidResources.read(this)
        val defaultBattery = (AndroidBackground.current(this)?.minimumBattery ?: 30).coerceIn(0, 100)
        val defaultMemMiB = (AndroidBackground.current(this)?.minimumFreeMemory?.div(1048576L)
            ?: (totalRamMiB / 8L).coerceAtLeast(1L)).coerceIn(1L, totalRamMiB)
        val defaultCpuMin = AndroidBackground.currentCpuMinutes(this)

        var selectedBattery = defaultBattery
        var selectedMemoryMiB = defaultMemMiB
        var selectedCpuMinutes = defaultCpuMin

        val batteryLabel = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#233653"))
        }
        val batterySeek = SeekBar(this).apply {
            max = 100
            progress = selectedBattery
        }
        val memoryLabel = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#233653"))
            setPadding(0, dp(10), 0, 0)
        }
        val memorySeek = SeekBar(this).apply {
            max = totalRamMiB.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            progress = selectedMemoryMiB.coerceAtMost(max.toLong()).toInt()
        }
        val cpuLabel = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#233653"))
            setPadding(0, dp(10), 0, 0)
        }
        val cpuSeek = SeekBar(this).apply {
            max = 60
            progress = selectedCpuMinutes
        }
        fun updateSliderLabels(sample: AndroidResourceSample?) {
            val curBat = sample?.batteryPercent?.let { "$it%" } ?: "unknown"
            batteryLabel.text = "Minimum battery: $selectedBattery% / 100%  (Phone current: $curBat)"
            val curAvail = sample?.availableMemoryBytes?.let { "${it / 1048576L} MiB" } ?: "unknown"
            memoryLabel.text = "Minimum free memory: $selectedMemoryMiB MiB / $totalRamMiB MiB  (Currently available: $curAvail)"
            cpuLabel.text = "CPU allowance: $selectedCpuMinutes min/day / 60 min/day (allocated)"
        }
        batterySeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                selectedBattery = progress
                updateSliderLabels(AndroidResources.read(this@TrialActivity))
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        memorySeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                selectedMemoryMiB = progress.toLong()
                updateSliderLabels(AndroidResources.read(this@TrialActivity))
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        cpuSeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                selectedCpuMinutes = progress
                updateSliderLabels(AndroidResources.read(this@TrialActivity))
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        updateSliderLabels(initialSample)

        val charging = Switch(this).apply {
            text = "Run only while charging"
            isChecked = AndroidBackground.current(this@TrialActivity)?.requireCharging ?: true
            setPadding(0, dp(8), 0, dp(4))
        }
        val saver = CheckBox(this).apply {
            text = "Allow observation in power saver"
            isChecked = AndroidBackground.current(this@TrialActivity)?.allowPowerSaver ?: false
        }
        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, dp(4))
        }
        val enableBtn = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val pauseBtn = Button(this).apply {
            text = "Pause"
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val limitsFeedback = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#4C5C77"))
        }
        actionRow.addView(enableBtn)
        actionRow.addView(pauseBtn)
        limitsCard.addView(batteryLabel)
        limitsCard.addView(batterySeek)
        limitsCard.addView(memoryLabel)
        limitsCard.addView(memorySeek)
        limitsCard.addView(cpuLabel)
        limitsCard.addView(cpuSeek)
        limitsCard.addView(charging)
        limitsCard.addView(saver)
        limitsCard.addView(actionRow)
        limitsCard.addView(limitsFeedback)
        body.addView(limitsCard)

        // Card 3: Staging Enrollment (two independent codes + Done closes keyboard + scroll into view)
        val enrollCard = makeCard("Enrollment (Staging only)")
        enrollCard.addView(TextView(this).apply {
            text = "Origin: ${ConnectCodeParser.STAGING_ORIGIN}"
            textSize = 12f
            setTextColor(Color.parseColor("#556781"))
            setPadding(0, 0, 0, dp(8))
        })

        fun makeInput(hintText: String, secret: Boolean): EditText = EditText(this).apply {
            hint = hintText
            imeOptions = EditorInfo.IME_ACTION_DONE
            isSingleLine = true
            inputType = if (secret) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT
            }
            setOnEditorActionListener { v, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_DONE) {
                    hideKeyboard(v)
                    v.clearFocus()
                    true
                } else {
                    false
                }
            }
            setOnFocusChangeListener { v, hasFocus ->
                if (hasFocus) {
                    scrollView.post {
                        scrollView.smoothScrollTo(0, (v.top + enrollCard.top).coerceAtLeast(0))
                    }
                }
            }
        }

        val ownerIdInput = makeInput("Owner ID (own_...)", secret = false)
        val agentIdInput = makeInput("Agent ID (agt_...)", secret = false)
        val nodeCodeInput = makeInput("NODE Connect code (aaw_cc_...)", secret = true)
        val agentCodeInput = makeInput("STANDARD Agent Connect code (aaw_cc_...)", secret = true)
        val enrollBtn = Button(this).apply { text = "Enroll Node + STANDARD Agent" }
        val enrollFeedback = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#4C5C77"))
            setPadding(0, dp(4), 0, 0)
        }
        enrollCard.addView(ownerIdInput)
        enrollCard.addView(agentIdInput)
        enrollCard.addView(nodeCodeInput)
        enrollCard.addView(agentCodeInput)
        enrollCard.addView(enrollBtn)
        enrollCard.addView(enrollFeedback)
        body.addView(enrollCard)

        scrollView.addView(body)
        rootContainer.addView(scrollView)
        setContentView(rootContainer)

        // IME insets so ScrollView shrinks above the keyboard and lower fields/buttons stay reachable
        rootContainer.setOnApplyWindowInsetsListener { _, insets ->
            val bottomInset = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.ime()).bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetBottom
            }
            scrollView.setPadding(0, 0, 0, bottomInset)
            insets
        }

        fun updateBadgeStyle(state: NodeUiState, blockedReason: String?) {
            stateBadge.text = NodeLiveStatus.badgeText(state, blockedReason)
            val (bg, fg) = when (state) {
                NodeUiState.OFF, NodeUiState.PAUSED -> "#EEF2F7" to "#4C5C77"
                NodeUiState.WAITING -> "#E9EFFF" to "#2C43A8"
                NodeUiState.CHECKING, NodeUiState.RUNNING -> "#DCE8FF" to "#1B368F"
                NodeUiState.SUBMITTED -> "#E6F6EC" to "#176B3A"
                NodeUiState.BLOCKED -> "#FDECEC" to "#A62626"
            }
            stateBadge.setTextColor(Color.parseColor(fg))
            stateBadge.background = GradientDrawable().apply {
                setColor(Color.parseColor(bg))
                cornerRadius = dp(99).toFloat()
            }
            val scale = runCatching {
                Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1.0f)
            }.getOrDefault(1.0f)
            if (NodeLiveStatus.shouldPulse(state, scale)) {
                if (pulseAnimator == null) {
                    pulseAnimator = ObjectAnimator.ofFloat(stateBadge, "alpha", 1f, 0.55f).apply {
                        duration = 900L
                        repeatMode = ValueAnimator.REVERSE
                        repeatCount = ValueAnimator.INFINITE
                        start()
                    }
                }
            } else {
                pulseAnimator?.cancel()
                pulseAnimator = null
                stateBadge.alpha = 1f
            }
        }

        fun refresh() {
            val loaded = try {
                AndroidProofBridge.libraryLoaded()
            } catch (_: LinkageError) { false }
              catch (_: SecurityException) { false }
            val sample = AndroidResources.read(this)
            updateSliderLabels(sample)

            val snap = AndroidBackground.readSnapshot(this)
            updateBadgeStyle(snap.state, snap.blockedReason)
            val lastWakeStr = if (snap.lastWakeMs > 0L) {
                SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(snap.lastWakeMs))
            } else "never"
            val nextWakeStr = NodeLiveStatus.formatNextWake(
                snap.state,
                snap.lastWakeMs,
                System.currentTimeMillis(),
                AndroidBackground.PERIOD_MS
            )
            wakeSummary.text = "Last wake: $lastWakeStr · $nextWakeStr"
            val usedSec = snap.cpuUsedUsToday / 1_000_000.0
            val limitMin = snap.cpuLimitUsToday / 60_000_000L
            countersText.text = String.format(
                Locale.US,
                "Today: %d wakes · %d missions · Allocated CPU: %.1fs / %d min",
                snap.wakesToday,
                snap.missionsDoneToday,
                usedSec,
                limitMin
            )
            cpuProgressBar.progress = if (snap.cpuLimitUsToday > 0L) {
                ((snap.cpuUsedUsToday * 1000L) / snap.cpuLimitUsToday).toInt().coerceIn(0, 1000)
            } else 0

            if (snap.state == NodeUiState.RUNNING && !snap.activeMissionName.isNullOrBlank()) {
                activeMissionText.visibility = View.VISIBLE
                activeMissionText.text = "Running ${snap.activeMissionName}: ${snap.activeElapsedSec}s · CPU ${snap.activeCpuUsedUs}/${snap.activeCpuReservedUs} us"
            } else {
                activeMissionText.visibility = View.GONE
            }

            val isScheduled = AndroidBackground.current(this) != null
            enableBtn.text = if (isScheduled) "Observing" else "Enable"
            enableBtn.isEnabled = !isScheduled
            pauseBtn.isEnabled = isScheduled

            val nodeId = AndroidEnrollmentVault.loadOrCreateNodeId(this)
            val vault = AndroidEnrollmentVault(this, nodeId)
            val vaultState = "Node vault: " + (if (vault.hasExistingNode()) "enrolled" else "not enrolled") +
                " | Agent key: " + (if (vault.hasAgentCredential()) "sealed" else "absent")
            deviceStatusText.text = trialStatus(loaded, sample) + "\n" + vaultState

            if ((snap.state == NodeUiState.CHECKING || snap.state == NodeUiState.RUNNING) && !tickerActive) {
                tickerActive = true
                uiHandler.postDelayed(tickRunnable, 1000L)
            }
        }
        refreshUi = ::refresh

        refreshBtn.setOnClickListener {
            hideKeyboard()
            refresh()
        }

        enableBtn.setOnClickListener {
            hideKeyboard()
            val err = NodeLiveStatus.validateSliderLimits(selectedBattery, selectedMemoryMiB, totalRamMiB, selectedCpuMinutes)
            if (err != null) {
                showResult(limitsFeedback, err)
                refresh()
                return@setOnClickListener
            }
            val bytes = selectedMemoryMiB * 1048576L
            val ok = AndroidBackground.enable(
                this@TrialActivity,
                selectedBattery,
                charging.isChecked,
                saver.isChecked,
                bytes,
                selectedCpuMinutes
            )
            val msg = if (ok) {
                "Scheduled (battery >= $selectedBattery%, free >= $selectedMemoryMiB MiB, allocated CPU $selectedCpuMinutes min/day)"
            } else {
                "Scheduling refused by Android JobScheduler"
            }
            showResult(limitsFeedback, msg)
            refresh()
        }

        pauseBtn.setOnClickListener {
            hideKeyboard()
            val msg = if (AndroidBackground.pause(this@TrialActivity)) {
                "Paused; claiming stopped immediately"
            } else {
                "Pause persistence failed; check settings"
            }
            showResult(limitsFeedback, msg)
            refresh()
        }

        enrollBtn.setOnClickListener {
            hideKeyboard()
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
                showResult(enrollFeedback, e.message ?: "Invalid enrollment input")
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
                    showResult(enrollFeedback, outcome)
                    refresh()
                }
            }
        }

        refresh()
    }

    override fun onResume() {
        super.onResume()
        refreshUi?.invoke()
    }

    override fun onPause() {
        tickerActive = false
        uiHandler.removeCallbacks(tickRunnable)
        pulseAnimator?.cancel()
        pulseAnimator = null
        super.onPause()
    }

    override fun onDestroy() {
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun totalSystemRamMiB(): Long {
        return try {
            val am = getSystemService(ActivityManager::class.java)
            val info = ActivityManager.MemoryInfo()
            am?.getMemoryInfo(info)
            (info.totalMem / 1048576L).coerceAtLeast(512L)
        } catch (_: Exception) {
            4096L
        }
    }
}
