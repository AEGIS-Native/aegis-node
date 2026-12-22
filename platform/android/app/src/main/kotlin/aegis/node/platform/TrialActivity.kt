package aegis.node.platform

import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.ActivityManager
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.accessibility.AccessibilityEvent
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
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** Trial app host with AEGIS Hub top bar, live Status card, slider-based
 * Background limits card, one-flow browser pairing card (Decision 29300),
 * and visible immediate feedback on every action. */
class TrialActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())
    private var pulseAnimator: ObjectAnimator? = null
    private var tickerActive = false
    private var refreshUi: (() -> Unit)? = null
    private var handleReturnUri: ((String) -> Unit)? = null
    private var resumeFeedback: (() -> Unit)? = null

    private val tickRunnable = object : Runnable {
        override fun run() {
            if (!tickerActive) return
            refreshUi?.invoke()
            if (AndroidBackground.serviceActive) {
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

        // 1) AEGIS Hub mobile top bar matching aegis-hub app/studio CSS at 390px:
        // .topline background #1d2644, color #c7ceef, min-height 44px, padding 0 12px.
        val appVersion = runCatching {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
        }.getOrDefault("0.1.0")
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(44)
            setBackgroundColor(Color.parseColor("#1D2644"))
            setPadding(dp(12), 0, dp(12), 0)
        }
        val topStatusIcon = TextView(this).apply {
            text = "\u25CF"
            textSize = 10f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#A8E7D1"))
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply {
                marginEnd = dp(8)
            }
        }
        val topHubTitle = TextView(this).apply {
            text = "AEGIS Hub"
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val topProductVersion = TextView(this).apply {
            text = "AEGIS Node $appVersion"
            textSize = 11f
            setTextColor(Color.parseColor("#C7CEEF"))
        }
        topBar.addView(topStatusIcon)
        topBar.addView(topHubTitle)
        topBar.addView(topProductVersion)
        val topBarBasePaddingTop = topBar.paddingTop
        rootContainer.addView(topBar)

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

        fun makeCardBase(): LinearLayout = LinearLayout(this).apply {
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

        fun makeCard(title: String): LinearLayout {
            val card = makeCardBase()
            card.addView(TextView(this).apply {
                text = title
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#233653"))
                setPadding(0, 0, 0, dp(8))
            })
            return card
        }

        fun makeFold(title: String, startOpen: Boolean, onUserToggle: (() -> Unit)? = null): FoldSection {
            val card = makeCardBase()
            val titleView = TextView(this).apply {
                text = title
                textSize = 17f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#132238"))
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val arrow = TextView(this).apply {
                textSize = 16f
                setTextColor(Color.parseColor("#4C5C77"))
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val header = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(48)
                isClickable = true
                isFocusable = true
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            }
            header.addView(titleView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            header.addView(arrow)
            val content = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(8), 0, 0)
            }
            card.addView(header)
            card.addView(content)
            val fold = FoldSection(
                card = card,
                header = header,
                content = content,
                arrow = arrow,
                title = title,
                openDesc = getString(R.string.fold_open_desc),
                closedDesc = getString(R.string.fold_closed_desc)
            )
            fold.setOpen(startOpen)
            header.setOnClickListener {
                fold.toggle()
                onUserToggle?.invoke()
                header.sendAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED)
            }
            return fold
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

        // A. MAIN CARD: what the phone did, what it does now and one big action.
        val mainCard = makeCardBase()
        val headlineText = TextView(this).apply {
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#132238"))
        }
        val sentenceText = TextView(this).apply {
            textSize = 15f
            setTextColor(Color.parseColor("#233653"))
            setPadding(0, dp(4), 0, 0)
        }
        val headlineGroup = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            isFocusable = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            setPadding(0, 0, 0, dp(8))
        }
        headlineText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        sentenceText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        headlineGroup.addView(headlineText)
        headlineGroup.addView(sentenceText)
        val monthText = TextView(this).apply {
            textSize = 14f
            setTextColor(Color.parseColor("#2C43A8"))
            setPadding(0, 0, 0, dp(2))
        }
        val lastJobLink = TextView(this).apply {
            text = getString(R.string.link_last_job)
            textSize = 14f
            setTextColor(Color.parseColor("#2B59C3"))
            paintFlags = paintFlags or android.graphics.Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = dp(48)
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
        }
        val mainButton = Button(this).apply {
            minimumHeight = dp(48)
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            isAllCaps = false
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        var currentAction: HomeAction = HomeAction.CONNECT
        var currentLastJobUrl: String? = null
        mainCard.addView(headlineGroup)
        mainCard.addView(monthText)
        mainCard.addView(lastJobLink)
        mainCard.addView(mainButton)
        body.addView(mainCard)

        // B. WHEN IT WORKS: one sentence made from the owner's settings.
        val whenCard = makeCard(getString(R.string.title_when))
        val whenText = TextView(this).apply {
            textSize = 15f
            setTextColor(Color.parseColor("#233653"))
        }
        whenCard.addView(whenText)
        body.addView(whenCard)

        // C. LIMITS (folded): today's three settings and the two switches.
        val limitsFold = makeFold(getString(R.string.title_limits), startOpen = false)
        val totalRamMiB = totalSystemRamMiB()
        val initialSample = AndroidResources.read(this)
        val defaultBattery = AndroidBackground.currentOwnerBattery(this)
        val defaultMemMiB = (AndroidBackground.current(this)?.minimumFreeMemory?.div(1048576L)
            ?: (totalRamMiB / 8L).coerceAtLeast(1L)).coerceIn(1L, totalRamMiB)
        val defaultCpuMin = AndroidBackground.currentCpuMinutes(this)

        var selectedBattery = if (defaultBattery==NO_OWNER_BATTERY_LIMIT) 30 else defaultBattery
        val batteryCap = CheckBox(this).apply {
            text = getString(R.string.limits_set_battery)
            isChecked = defaultBattery!=NO_OWNER_BATTERY_LIMIT
        }
        var selectedMemoryMiB = defaultMemMiB
        var selectedCpuMinutes = if (defaultCpuMin==ContinuousAllocation.NO_OWNER_CAP) 60 else defaultCpuMin
        val cpuCap = CheckBox(this).apply {
            text = getString(R.string.limits_set_cpu)
            isChecked = defaultCpuMin!=ContinuousAllocation.NO_OWNER_CAP
        }

        val batteryLabel = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#233653"))
        }
        val batterySeek = SeekBar(this).apply {
            max = 100
            progress = selectedBattery
            isEnabled = batteryCap.isChecked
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
            max = ContinuousAllocation.MAX_SERIAL_MINUTES
            progress = selectedCpuMinutes
            isEnabled = cpuCap.isChecked
        }
        val charging = Switch(this).apply {
            text = getString(R.string.limits_charging)
            isChecked = AndroidBackground.current(this@TrialActivity)?.requireCharging ?: true
            setPadding(0, dp(8), 0, dp(4))
        }
        val saver = Switch(this).apply {
            text = getString(R.string.limits_power_saver)
            isChecked = AndroidBackground.current(this@TrialActivity)?.allowPowerSaver ?: false
        }
        fun updateWhenText() {
            val pct = HomeScreen.effectiveBatteryPercent(
                if (batteryCap.isChecked) selectedBattery else NO_OWNER_BATTERY_LIMIT
            )
            whenText.text = getString(homeStringRes(HomeScreen.whenKey(charging.isChecked)), pct)
        }
        fun updateSliderLabels(sample: AndroidResourceSample?) {
            val unknown = getString(R.string.limits_unknown)
            val curBat = sample?.batteryPercent?.let { "$it%" } ?: unknown
            batteryLabel.text = if (batteryCap.isChecked) {
                getString(R.string.limits_battery_label, selectedBattery, curBat)
            } else {
                getString(R.string.limits_battery_label_none, curBat)
            }
            val curAvail = sample?.availableMemoryBytes?.let { "${it / 1048576L} MiB" } ?: unknown
            memoryLabel.text = getString(R.string.limits_memory_label, selectedMemoryMiB, totalRamMiB, curAvail)
            cpuLabel.text = if (cpuCap.isChecked) {
                getString(R.string.limits_cpu_label, selectedCpuMinutes)
            } else {
                getString(R.string.limits_cpu_label_none)
            }
            updateWhenText()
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
        batteryCap.setOnCheckedChangeListener { _, checked ->
            batterySeek.isEnabled=checked
            updateSliderLabels(AndroidResources.read(this@TrialActivity))
        }
        cpuCap.setOnCheckedChangeListener { _, checked ->
            cpuSeek.isEnabled=checked
            updateSliderLabels(AndroidResources.read(this@TrialActivity))
        }
        updateSliderLabels(initialSample)
        charging.setOnCheckedChangeListener { _, _ -> updateWhenText() }

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, dp(4))
            visibility = View.GONE
        }
        val enableBtn = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val pauseBtn = Button(this).apply {
            text = getString(R.string.action_stop)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val limitsFeedback = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#4C5C77"))
        }
        actionRow.addView(enableBtn)
        actionRow.addView(pauseBtn)
        limitsFold.content.addView(batteryCap)
        limitsFold.content.addView(batteryLabel)
        limitsFold.content.addView(batterySeek)
        limitsFold.content.addView(memoryLabel)
        limitsFold.content.addView(memorySeek)
        limitsFold.content.addView(cpuCap)
        limitsFold.content.addView(cpuLabel)
        limitsFold.content.addView(cpuSeek)
        limitsFold.content.addView(charging)
        limitsFold.content.addView(saver)
        limitsFold.content.addView(actionRow)
        limitsFold.content.addView(limitsFeedback)
        body.addView(limitsFold.card)

        // D. CONNECTION (folded when connected): status and Connect again.
        var connectionUserToggled = false
        val connectionFold = makeFold(getString(R.string.title_connection), startOpen = true) {
            connectionUserToggled = true
        }
        val pairedStatusText = TextView(this).apply {
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#132238"))
            setPadding(0, 0, 0, dp(4))
        }
        connectionFold.content.addView(pairedStatusText)
        connectionFold.content.addView(TextView(this).apply {
            text = "${BuildConfig.HUB_LABEL}: ${ConnectCodeParser.HUB_ORIGIN}"
            textSize = 12f
            setTextColor(Color.parseColor("#556781"))
            setPadding(0, 0, 0, dp(8))
        })
        val connectBtn = Button(this).apply {
            text = getString(R.string.action_connect_full)
        }
        val enrollFeedback = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#4C5C77"))
            setPadding(0, dp(6), 0, 0)
        }
        connectionFold.content.addView(connectBtn)
        connectionFold.content.addView(enrollFeedback)
        body.addView(connectionFold.card)

        // E. DETAILS (folded): everything the page showed before, out of the way.
        val detailsFold = makeFold(getString(R.string.title_details), startOpen = false)
        if (BuildConfig.SCOPE_NOTICE.isNotEmpty()) detailsFold.content.addView(TextView(this).apply {
            text = BuildConfig.SCOPE_NOTICE
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#132238"))
            setPadding(0, 0, 0, dp(8))
        })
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
            text = getString(R.string.details_refresh)
        }
        val repairBtn = Button(this).apply {
            text = getString(R.string.details_repair)
            visibility = if (BuildConfig.FLAVOR=="trial") View.VISIBLE else View.GONE
        }
        detailsFold.content.addView(stateBadge)
        detailsFold.content.addView(wakeSummary)
        detailsFold.content.addView(countersText)
        detailsFold.content.addView(cpuProgressBar)
        detailsFold.content.addView(activeMissionText)
        detailsFold.content.addView(deviceStatusText)
        detailsFold.content.addView(refreshBtn)
        detailsFold.content.addView(repairBtn)

        val fallbackToggle = TextView(this).apply {
            text = getString(R.string.details_manual_codes)
            textSize = 12f
            setTextColor(Color.parseColor("#2B59C3"))
            setPadding(0, dp(10), 0, dp(4))
        }
        val manualBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }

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

        val ownerIdInput = makeInput("Owner ID (own_...)", secret = false)
        val agentIdInput = makeInput("Agent ID (agt_...)", secret = false)
        val nodeCodeInput = makeInput("NODE Connect code (aaw_cc_...)", secret = true)
        val agentCodeInput = makeInput("STANDARD Agent Connect code (aaw_cc_...)", secret = true)
        val enrollBtn = Button(this).apply { text = "Enroll Node + STANDARD Agent" }
        manualBox.addView(ownerIdInput)
        manualBox.addView(agentIdInput)
        manualBox.addView(nodeCodeInput)
        manualBox.addView(agentCodeInput)
        manualBox.addView(enrollBtn)
        fallbackToggle.setOnClickListener {
            manualBox.visibility = if (manualBox.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        }
        detailsFold.content.addView(fallbackToggle)
        detailsFold.content.addView(manualBox)
        body.addView(detailsFold.card)

        mainButton.setOnClickListener {
            hideKeyboard()
            when (currentAction) {
                HomeAction.CONNECT -> if (connectBtn.isEnabled) connectBtn.performClick()
                HomeAction.START -> if (enableBtn.isEnabled) enableBtn.performClick()
                HomeAction.STOP -> if (pauseBtn.isEnabled) pauseBtn.performClick()
            }
        }
        lastJobLink.setOnClickListener {
            val url = currentLastJobUrl ?: return@setOnClickListener
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            } catch (_: Exception) {
                showResult(limitsFeedback, "No browser app was found to open AEGIS Hub.")
            }
        }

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
            val barBottom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.systemBars()).bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetBottom
            }
            val statusTop = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.statusBars()).top
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetTop
            }
            // targetSdk 35 is edge-to-edge (Founder 2793): the dark top bar grows by the status bar height so its text sits below the clock; the lower content clears the navigation bar or the keyboard
            topBar.setPadding(topBar.paddingLeft, topBarBasePaddingTop + statusTop, topBar.paddingRight, topBar.paddingBottom)
            scrollView.setPadding(0, 0, 0, maxOf(bottomInset, barBottom))
            insets
        }
        rootContainer.requestApplyInsets()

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
            if (state == NodeUiState.PAUSED) {
                topStatusIcon.text = "\u25A0"
                topStatusIcon.setTextColor(Color.parseColor("#C7CEEF"))
            } else {
                topStatusIcon.text = "\u25CF"
                topStatusIcon.setTextColor(Color.parseColor(if (state == NodeUiState.BLOCKED) "#F4A3A3" else "#A8E7D1"))
            }
            if (NodeLiveStatus.shouldPulse(state, scale)) {
                if (pulseAnimator == null) {
                    pulseAnimator = ObjectAnimator.ofFloat(topStatusIcon, "alpha", 1f, 0.35f).apply {
                        duration = 900L
                        repeatMode = ValueAnimator.REVERSE
                        repeatCount = ValueAnimator.INFINITE
                        start()
                    }
                }
            } else {
                pulseAnimator?.cancel()
                pulseAnimator = null
                topStatusIcon.alpha = 1f
            }
        }

        fun renderHome(snap: NodeLiveSnapshot, connected: Boolean) {
            val copy = HomeScreen.decide(
                HomeScreenInput(
                    connected = connected,
                    state = snap.state,
                    serviceActive = AndroidBackground.serviceActive,
                    blockedReason = snap.blockedReason,
                    totalJobs = snap.totalJobs,
                    monthJobs = snap.monthJobs,
                    legacyJobDone = snap.legacyJobDone,
                    activeJobTitle = snap.activeJobTitle,
                    lastJobId = snap.lastJobId,
                    lastJobTitle = snap.lastJobTitle,
                    ownerBatteryPercent = if (batteryCap.isChecked) selectedBattery else NO_OWNER_BATTERY_LIMIT,
                    requireCharging = charging.isChecked,
                    hubOrigin = ConnectCodeParser.HUB_ORIGIN
                )
            )
            val headline = getString(homeStringRes(copy.headlineKey))
            val sentence = copy.sentenceKey?.let { getString(homeStringRes(it)) }
                ?: copy.sentenceText.orEmpty()
            headlineText.text = headline
            sentenceText.text = sentence
            sentenceText.visibility = if (sentence.isEmpty()) View.GONE else View.VISIBLE
            headlineGroup.contentDescription = if (sentence.isEmpty()) headline else "$headline $sentence"
            monthText.text = getString(homeStringRes(copy.monthKey), copy.monthCount)
            currentLastJobUrl = copy.lastJobUrl
            lastJobLink.visibility = if (copy.lastJobUrl == null) View.GONE else View.VISIBLE
            whenText.text = getString(homeStringRes(copy.whenKey), copy.whenBatteryPercent)
            mainButton.text = getString(homeStringRes(copy.actionKey))
            currentAction = copy.action
            mainButton.isEnabled = when (copy.action) {
                HomeAction.CONNECT -> connectBtn.isEnabled
                HomeAction.START -> enableBtn.isEnabled
                HomeAction.STOP -> pauseBtn.isEnabled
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
            wakeSummary.text = "Last check: $lastWakeStr · " + if (AndroidBackground.serviceActive) "Foreground runtime" else "Stopped"
            val usedSec = snap.cpuUsedUsToday / 1_000_000.0
            val limitLabel = if (snap.cpuLimitUsToday<0) "no owner cap" else "${snap.cpuLimitUsToday / 60_000_000L} min allowance"
            countersText.text = String.format(Locale.US,"Today: %d checks · %d missions · Measured CPU: %.1fs · %s",
                snap.wakesToday,snap.missionsDoneToday,usedSec,limitLabel)
            cpuProgressBar.visibility = if (snap.cpuLimitUsToday>0) View.VISIBLE else View.GONE
            cpuProgressBar.progress = if (snap.cpuLimitUsToday > 0L) {
                ((snap.cpuUsedUsToday * 1000L) / snap.cpuLimitUsToday).toInt().coerceIn(0, 1000)
            } else 0

            if (snap.state == NodeUiState.RUNNING && !snap.activeMissionName.isNullOrBlank()) {
                activeMissionText.visibility = View.VISIBLE
                activeMissionText.text = "Running ${snap.activeMissionName}: ${snap.activeElapsedSec}s · CPU ${snap.activeCpuUsedUs}/${snap.activeCpuReservedUs} us"
            } else {
                activeMissionText.visibility = View.GONE
            }

            val isRunning = AndroidBackground.serviceActive
            enableBtn.text = if (isRunning) "Enabled" else "Start"
            enableBtn.isEnabled = !isRunning && !AndroidBackground.ledgerRepairActive
            repairBtn.isEnabled = !isRunning && !AndroidBackground.ledgerRepairActive && AndroidBackground.current(this)==null
            pauseBtn.isEnabled = isRunning || AndroidBackground.current(this)!=null

            if (AndroidBackground.serviceActive && !tickerActive) {
                tickerActive = true
                uiHandler.postDelayed(tickRunnable, 1000L)
            }
            val pairingFlags = runCatching {
                val vault = AndroidEnrollmentVault(this, AndroidEnrollmentVault.loadOrCreateNodeId(this))
                vault.hasExistingNode() to vault.hasAgentCredential()
            }.getOrNull()
            if (pairingFlags == null) {
                val unreadable = "Local pairing data could not be read. Close and reopen the app."
                pairedStatusText.text = unreadable
                connectBtn.isEnabled = false
                enableBtn.isEnabled = false
                deviceStatusText.text = unreadable
                if (!connectionUserToggled) connectionFold.setOpen(true)
                renderHome(snap, connected = false)
                return
            }
            val (hasNode, hasAgent) = pairingFlags
            val paired = hasNode && hasAgent
            val metaFile = File(noBackupFilesDir, "aegis-enrollment-v1/meta.json")
            val handle = if (paired && metaFile.isFile) {
                runCatching {
                    val m = JSONObject(metaFile.readText(Charsets.UTF_8))
                    m.optString("agent_handle", "").ifEmpty { m.optString("agent_id", "") }
                }.getOrDefault("")
            } else ""
            pairedStatusText.text = when {
                paired && handle.isNotEmpty() -> getString(R.string.connection_connected_as, handle)
                paired -> getString(R.string.connection_connected)
                hasNode || hasAgent -> DevicePairing.errorSentence("ALREADY_PAIRED")
                else -> getString(R.string.connection_not_connected)
            }
            // Paired: the button asks the Hub first; it starts a new pairing only when the Hub has removed this phone.
            connectBtn.isEnabled = !isRunning || !DevicePairing.pairingBlocked(hasNode, hasAgent)
            connectBtn.text = if (DevicePairing.pairingBlocked(hasNode, hasAgent)) {
                getString(R.string.action_connect_again)
            } else {
                getString(R.string.action_connect_full)
            }
            val vaultState = "Node vault: " + (if (hasNode) "enrolled" else "not enrolled") +
                " | Agent key: " + (if (hasAgent) "sealed" else "absent")
            deviceStatusText.text = trialStatus(loaded, sample, paired, AndroidBackground.foregroundConfirmed, snap.state) + "\n" + vaultState
            if (!connectionUserToggled) connectionFold.setOpen(!paired)
            renderHome(snap, connected = paired)
        }
        refreshUi = ::refresh

        refreshBtn.setOnClickListener {
            hideKeyboard()
            refresh()
        }

        enableBtn.setOnClickListener {
            hideKeyboard()
            val cpuChoice=if (cpuCap.isChecked) selectedCpuMinutes else ContinuousAllocation.NO_OWNER_CAP
            val batteryChoice=if (batteryCap.isChecked) selectedBattery else NO_OWNER_BATTERY_LIMIT
            val err = NodeLiveStatus.validateSliderLimits(batteryChoice, selectedMemoryMiB, totalRamMiB, cpuChoice)
            if (err != null) {
                showResult(limitsFeedback, err)
                refresh()
                return@setOnClickListener
            }
            if (Build.VERSION.SDK_INT>=33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),4145)
                showResult(limitsFeedback,"Allow notifications for visible operation and Pause, then tap Start.")
                return@setOnClickListener
            }
            val bytes = selectedMemoryMiB * 1048576L
            val ok = AndroidBackground.enable(
                this@TrialActivity,
                batteryChoice,
                charging.isChecked,
                saver.isChecked,
                bytes,
                cpuChoice
            )
            val msg = if (ok) {
                "Start requested (device protection active, free >= $selectedMemoryMiB MiB)"
            } else {
                "Foreground start refused; check Android settings"
            }
            showResult(limitsFeedback, msg)
            refresh()
        }

        pauseBtn.setOnClickListener {
            hideKeyboard()
            val msg = if (AndroidBackground.pause(this@TrialActivity)) {
                "Stopped; claiming stopped immediately"
            } else {
                "Stop could not be saved; check settings"
            }
            showResult(limitsFeedback, msg)
            refresh()
        }

        repairBtn.setOnClickListener {
            hideKeyboard()
            android.app.AlertDialog.Builder(this)
                .setTitle("Repair known failed initialization")
                .setMessage("Confirm only if this test installation has never initialized its ledger or executed a mission, and no ledger data was removed. Stop the service first. An empty folder may be made private, or its sole empty failed-start lock marker may be set aside, once. Any state, receipt, other file or busy lock is refused. Existing keys and files are preserved. If history is uncertain, Cancel.")
                .setNegativeButton("Cancel",null)
                .setPositiveButton("Confirm never initialized / Repair") { _,_ ->
                    repairBtn.isEnabled=false
                    enableBtn.isEnabled=false
                    ioExecutor.execute {
                        val result=AndroidBackground.repairEmptyLedgerPermissions(this@TrialActivity)
                        runOnUiThread {
                            showResult(limitsFeedback,result)
                            refresh()
                        }
                    }
                }.show()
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
            enrollFeedback.text = "Connecting to AEGIS Hub..."
            ioExecutor.execute {
                val outcome = try {
                    val nodeId = enrollmentStage(EnrollmentStage.NODE_ID) { AndroidEnrollmentVault.loadOrCreateNodeId(this@TrialActivity) }
                    val vault = enrollmentStage(EnrollmentStage.SLOT_ACCESS) { AndroidEnrollmentVault(this@TrialActivity, nodeId) }
                    // DEEP audit: the manual fallback must never overwrite meta.json (the wake gate's owner and agent ids) of a phone that is already paired
                    if (enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.hasExistingNode() && vault.hasAgentCredential() }) {
                        runOnUiThread { showResult(enrollFeedback, "This phone is already paired. Revoke its keys in Agents and keys before pairing again."); refresh() }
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
                        val agentBytes = enrollmentStage(EnrollmentStage.AGENT_REDEEM) { transport.redeemAgentConnectCode(pair.agentConnectCode, agentId) }
                        try {
                            enrollmentStage(EnrollmentStage.AGENT_SEAL) { vault.storeAgentCredential(agentBytes) }
                        } finally {
                            agentBytes.fill(0)
                        }
                    }
                    val metaFile = File(noBackupFilesDir, "aegis-enrollment-v1/meta.json")
                    enrollmentStage(EnrollmentStage.METADATA) { metaFile.writeText(
                        JSONObject().put("owner_id", ownerId).put("agent_id", agentId).toString(),
                        Charsets.UTF_8
                    ) }
                    "Enrolled node + sealed STANDARD agent key"
                } catch (e: EnrollmentFailure) {
                    enrollmentFailureMessage(e.stage)
                } catch (_: Exception) {
                    enrollmentFailureMessage(EnrollmentStage.NATIVE_ENROLL)
                }
                runOnUiThread {
                    nodeCodeInput.text.clear()
                    agentCodeInput.text.clear()
                    showResult(enrollFeedback, outcome)
                    refresh()
                }
            }
        }

        val pendingFile = File(noBackupFilesDir, "aegis-enrollment-v1/pending_pairing.json")

        fun writePending(req: PkcePairingRequest) = DevicePairing.withPendingSlot {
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

        fun readPending(): PkcePairingRequest? {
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

        connectBtn.setOnClickListener {
            hideKeyboard()
            enrollFeedback.text = "Asking AEGIS Hub, then opening your browser..."
            ioExecutor.execute {
                val urlOrError = try {
                    fun openVault() = enrollmentStage(EnrollmentStage.SLOT_ACCESS) {
                        AndroidEnrollmentVault(this@TrialActivity, enrollmentStage(EnrollmentStage.NODE_ID) { AndroidEnrollmentVault.loadOrCreateNodeId(this@TrialActivity) })
                    }
                    var vault = openVault()
                    if (enrollmentStage(EnrollmentStage.SLOT_ACCESS) { DevicePairing.pairingBlocked(vault.hasExistingNode(), vault.hasAgentCredential()) }) {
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
                        enrollmentStage(EnrollmentStage.SLOT_ACCESS) { vault.retireDisconnected() }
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
                runOnUiThread {
                    urlOrError.onSuccess { url ->
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                        } catch (_: Exception) {
                            showResult(enrollFeedback, "No browser app was found to open AEGIS Hub.")
                        }
                    }.onFailure { e ->
                        // Closed codes only: provider exception text can contain private paths.
                        val message = (e as? DevicePairingException)?.let { DevicePairing.errorSentence(it.code) }
                            ?: enrollmentFailureMessage((e as? EnrollmentFailure)?.stage ?: EnrollmentStage.BROWSER_REQUEST)
                        showResult(enrollFeedback, message)
                    }
                }
            }
        }

        var returnInFlight = false
        resumeFeedback = {
            if (!returnInFlight) {
                enrollFeedback.text = if (pendingFile.isFile) "Finish pairing in your browser, or tap Connect to AEGIS Hub to start again." else ""
            }
        }
        handleReturnUri = { uriString ->
            returnInFlight = true
            enrollFeedback.text = "Completing pairing with AEGIS Hub..."
            ioExecutor.execute {
                val outcome = try {
                    val (pending, ret) = DevicePairing.takeReturn(uriString, ::readPending, { pendingFile.delete() })
                    val code = ret.code ?: throw DevicePairingException("DEVICE_CODE_INVALID")
                    val verifier = pending.verifier
                    if (pending.origin != ConnectCodeParser.HUB_ORIGIN) {
                        throw DevicePairingException("RETURN_URI_INVALID")
                    }
                    val slotNodeId = AndroidEnrollmentVault.loadOrCreateNodeId(this@TrialActivity)
                    val vault = AndroidEnrollmentVault(this@TrialActivity, slotNodeId)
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
                    val fpArray = JSONArray().apply { fingerprint.forEach { put(it.toInt() and 0xFF) } }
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
                    val metaFile = File(noBackupFilesDir, "aegis-enrollment-v1/meta.json")
                    metaFile.writeText(
                        JSONObject()
                            .put("owner_id", paired.ownerId)
                            .put("agent_id", paired.agentId)
                            .put("agent_handle", paired.agentHandle)
                            .put("node_id", paired.nodeId)
                            .toString(),
                        Charsets.UTF_8
                    )
                    "Connected as @${paired.agentHandle}"
                } catch (e: DevicePairingException) {
                    DevicePairing.errorSentence(e.code)
                } catch (_: Exception) {
                    DevicePairing.errorSentence("DEVICE_PAIRING_FAILED")
                }
                runOnUiThread {
                    returnInFlight = false
                    showResult(enrollFeedback, outcome)
                    refresh()
                }
            }
        }

        refresh()
        intent?.dataString?.let { dataUri ->
            if (dataUri.startsWith(ConnectCodeParser.HUB_ORIGIN + DevicePairing.RETURN_PATH)) {
                handleReturnUri?.invoke(dataUri)
            }
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        val dataUri = intent?.dataString ?: return
        if (dataUri.startsWith(ConnectCodeParser.HUB_ORIGIN + DevicePairing.RETURN_PATH)) {
            handleReturnUri?.invoke(dataUri)
        }
    }

    override fun onResume() {
        super.onResume()
        resumeFeedback?.invoke()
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

private class FoldSection(
    val card: LinearLayout,
    val header: LinearLayout,
    val content: LinearLayout,
    val arrow: TextView,
    val title: String,
    val openDesc: String,
    val closedDesc: String
) {
    var isOpen: Boolean = true
        private set

    fun setOpen(open: Boolean) {
        isOpen = open
        content.visibility = if (open) View.VISIBLE else View.GONE
        arrow.text = if (open) "\u25BE" else "\u25B8"
        header.contentDescription = if (open) openDesc.format(title) else closedDesc.format(title)
    }

    fun toggle() {
        setOpen(!isOpen)
    }
}
