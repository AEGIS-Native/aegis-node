package aegis.node.platform

import android.Manifest
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** Host for the three guided steps (dec:48441, docs/design/android-node-app-ux-v1.md):
 * Connect, Settings and Running. Each step owns its own ScrollView and views so the
 * 1-second refresh only changes text that changed and layout state stays put. */
class TrialActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())
    private var pulseAnimator: ObjectAnimator? = null
    private var tickerActive = false

    private lateinit var store: SettingsStore
    private lateinit var rootContainer: LinearLayout
    private lateinit var topBar: LinearLayout
    private lateinit var topStatusIcon: TextView
    private lateinit var stepIndicator: TextView
    private lateinit var topSettingsButton: TextView
    private lateinit var contentHolder: FrameLayout
    private lateinit var connectView: StepConnectView
    private lateinit var settingsView: StepSettingsView
    private lateinit var runningView: StepRunningView

    private var totalRamMiB: Long = 4096L
    private var appVersion: String = "0.1.0"
    private var currentStep: AppStep = AppStep.CONNECT
    private var runningFlow: Boolean = false
    private var restarting = false
    private var startWhenAllowed = false
    private var topBarBasePaddingLeft: Int = 0
    private var topBarBasePaddingTop: Int = 0
    private var topBarBasePaddingRight: Int = 0
    private var lastDotHex: String? = null
    private val savedScroll = mutableMapOf<AppStep, Int>()

    private val tickRunnable = object : Runnable {
        override fun run() {
            if (!tickerActive) return
            refresh()
            if (AndroidBackground.serviceActive || restarting) {
                uiHandler.postDelayed(this, 1000L)
            } else {
                tickerActive = false
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configureEdgeToEdge()

        store = SettingsStore(this)
        totalRamMiB = totalSystemRamMiB()
        appVersion = packageVersion()

        val resolvedDraft = SettingsResolver.resolve(store.readSavedOwnerLimits(), totalRamMiB)
        val initialDraft = if (savedInstanceState != null) {
            readDraftFromBundle(savedInstanceState, resolvedDraft)
        } else {
            resolvedDraft
        }

        rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(color(Palette.BAR))
        }

        topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dpInt(44)
            setBackgroundColor(color(Palette.BAR))
            setPadding(dpInt(12), 0, dpInt(12), 0)
        }
        topStatusIcon = TextView(this).apply {
            text = "\u25CF"
            textSize = 10f
            gravity = Gravity.CENTER
            setTextColor(color(Palette.LAMP_ON))
            layoutParams = LinearLayout.LayoutParams(dpInt(14), dpInt(14)).apply {
                marginEnd = dpInt(8)
            }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val topTitle = TextView(this).apply {
            text = "AEGIS Node"
            textSize = 14f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(color(Palette.BAR_TEXT))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        stepIndicator = TextView(this).apply {
            text = "1 / 3"
            textSize = 12f
            setTextColor(color(Palette.BAR_SUB))
            gravity = Gravity.CENTER
            minimumHeight = dpInt(44)
            setPadding(dpInt(8), 0, dpInt(8), 0)
        }
        topSettingsButton = TextView(this).apply {
            text = getString(R.string.action_settings)
            textSize = 13f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(color(Palette.BAR_TEXT))
            gravity = Gravity.CENTER
            minWidth = dpInt(44)
            minimumHeight = dpInt(44)
            setPadding(dpInt(8), 0, dpInt(8), 0)
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { openSettingsFromRunning() }
        }
        topBar.addView(topStatusIcon)
        topBar.addView(topTitle)
        topBar.addView(stepIndicator)
        topBar.addView(topSettingsButton)
        topBarBasePaddingLeft = topBar.paddingLeft
        topBarBasePaddingTop = topBar.paddingTop
        topBarBasePaddingRight = topBar.paddingRight
        rootContainer.addView(topBar)

        contentHolder = FrameLayout(this).apply {
            setBackgroundColor(color(Palette.BAR))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        rootContainer.addView(contentHolder)

        connectView = StepConnectView(this, ioExecutor) { refresh() }
        connectView.setOnContinueToSettings { continueFromConnect() }
        settingsView = StepSettingsView(this, totalRamMiB, initialDraft) { draft -> saveSettings(draft) }
        runningView = StepRunningView(
            this,
            onStart = { startNode() },
            onStop = { stopNode() },
            onOpenSettings = { openSettingsFromRunning() },
            onOpenConnection = { openConnectionFromRunning() },
            onRefreshStatus = { refresh() },
            onRepairLedger = { confirmRepairLedger() },
            onOpenLastJob = { url -> openLastJob(url) }
        )
        connectView.scrollView.setBackgroundColor(color(Palette.PAGE))
        settingsView.scrollView.setBackgroundColor(color(Palette.PAGE))
        runningView.scrollView.setBackgroundColor(color(Palette.PAGE))
        contentHolder.addView(connectView.scrollView)
        contentHolder.addView(settingsView.scrollView)
        contentHolder.addView(runningView.scrollView)

        breakBetweenWords(rootContainer)
        setContentView(rootContainer)

        val restoredStep = savedInstanceState?.getString(KEY_STEP)?.let { name ->
            runCatching { AppStep.valueOf(name) }.getOrNull()
        }
        val pairing = readPairing()
        currentStep = restoredStep ?: StepRouter.decide(
            connected = pairing?.paired == true,
            hasSavedLimits = store.hasSavedLimits(),
            setupConfirmed = store.setupConfirmed()
        )
        runningFlow = savedInstanceState?.getBoolean(KEY_RUNNING_FLOW, false) ?: false
        if (savedInstanceState != null) {
            settingsView.moreLimits.setOpen(savedInstanceState.getBoolean(KEY_SETTINGS_MORE_OPEN, false))
            runningView.detailsFold.setOpen(savedInstanceState.getBoolean(KEY_DETAILS_OPEN, false))
            for (step in AppStep.values()) {
                savedScroll[step] = savedInstanceState.getInt(scrollKey(step), 0)
            }
        }
        applyStepVisibility()

        rootContainer.setOnApplyWindowInsetsListener { _, insets ->
            applyInsets(insets)
            insets
        }
        rootContainer.requestApplyInsets()

        refresh()
        val restoreScroll = scrollFor(currentStep)
        val restoreY = savedScroll[currentStep] ?: 0
        if (restoreY > 0) {
            restoreScroll.post { restoreScroll.scrollTo(0, restoreY) }
        }
        intent?.dataString?.let { dataUri ->
            if (dataUri.startsWith(ConnectCodeParser.HUB_ORIGIN + DevicePairing.RETURN_PATH)) {
                connectView.handleReturnUri(dataUri)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun configureEdgeToEdge() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            window.statusBarColor = Color.TRANSPARENT
            window.navigationBarColor = Color.TRANSPARENT
            // Dark system bars (the top bar and the inset strip are dark navy): light icons.
            // Asking the window for its controller before it has a decor view throws; the decor view makes itself.
            window.decorView.windowInsetsController?.setSystemBarsAppearance(
                0,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            )
        } else {
            window.statusBarColor = Color.TRANSPARENT
            window.navigationBarColor = Color.TRANSPARENT
            window.decorView.systemUiVisibility =
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
        }
    }

    @Suppress("DEPRECATION")
    private fun applyInsets(insets: WindowInsets) {
        val statusTop: Int
        val barBottom: Int
        val imeBottom: Int
        val sideLeft: Int
        val sideRight: Int
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bars = insets.getInsets(WindowInsets.Type.systemBars())
            statusTop = insets.getInsets(WindowInsets.Type.statusBars()).top
            barBottom = bars.bottom
            imeBottom = insets.getInsets(WindowInsets.Type.ime()).bottom
            sideLeft = bars.left
            sideRight = bars.right
        } else {
            statusTop = insets.systemWindowInsetTop
            barBottom = insets.systemWindowInsetBottom
            imeBottom = insets.systemWindowInsetBottom
            sideLeft = insets.systemWindowInsetLeft
            sideRight = insets.systemWindowInsetRight
        }
        topBar.setPadding(
            topBarBasePaddingLeft + sideLeft,
            topBarBasePaddingTop + statusTop,
            topBarBasePaddingRight + sideRight,
            topBar.paddingBottom
        )
        contentHolder.setPadding(sideLeft, 0, sideRight, maxOf(imeBottom, barBottom))
    }

    private fun applyStepVisibility() {
        connectView.scrollView.visibility = if (currentStep == AppStep.CONNECT) View.VISIBLE else View.GONE
        settingsView.scrollView.visibility = if (currentStep == AppStep.SETTINGS) View.VISIBLE else View.GONE
        runningView.scrollView.visibility = if (currentStep == AppStep.RUNNING) View.VISIBLE else View.GONE
        val onboarding = currentStep != AppStep.RUNNING
        stepIndicator.visibility = if (onboarding) View.VISIBLE else View.GONE
        stepIndicator.text = if (currentStep == AppStep.CONNECT) "1 / 3" else "2 / 3"
        topSettingsButton.visibility = if (currentStep == AppStep.RUNNING) View.VISIBLE else View.GONE
    }

    private fun scrollFor(step: AppStep): ScrollView = when (step) {
        AppStep.CONNECT -> connectView.scrollView
        AppStep.SETTINGS -> settingsView.scrollView
        AppStep.RUNNING -> runningView.scrollView
    }

    private fun rememberScroll() {
        if (::connectView.isInitialized && ::settingsView.isInitialized && ::runningView.isInitialized) {
            savedScroll[currentStep] = scrollFor(currentStep).scrollY
        }
    }

    private fun goTo(step: AppStep) {
        if (step == currentStep) return
        rememberScroll()
        if (currentStep == AppStep.SETTINGS) {
            // A draft is editor state, not a limit: leaving Settings shows the saved values again.
            settingsView.setDraft(SettingsResolver.resolve(store.readSavedOwnerLimits(), totalRamMiB))
        }
        if (step == AppStep.SETTINGS) {
            if (currentStep == AppStep.RUNNING) runningFlow = true
            settingsView.setFromRunning(runningFlow)
        }
        if (step == AppStep.CONNECT && currentStep == AppStep.RUNNING) {
            runningFlow = true
        }
        currentStep = step
        applyStepVisibility()
        val y = savedScroll[step] ?: 0
        if (y > 0) {
            val scroll = scrollFor(step)
            scroll.post { scroll.scrollTo(0, y) }
        }
    }

    private fun continueFromConnect() {
        if (readPairing()?.paired == true) {
            goTo(AppStep.SETTINGS)
        } else {
            refresh()
        }
    }

    private fun openSettingsFromRunning() {
        if (currentStep == AppStep.RUNNING) {
            runningFlow = true
            goTo(AppStep.SETTINGS)
        }
    }

    private fun openConnectionFromRunning() {
        if (currentStep == AppStep.RUNNING) {
            runningFlow = true
            goTo(AppStep.CONNECT)
        }
    }

    private fun saveSettings(draft: SettingsDraft) {
        store.saveDraft(draft, setupConfirmed = true)
        runningFlow = false
        goTo(AppStep.RUNNING)
        // Limits belong to one start. A node that works now is stopped and starts again by itself with the new ones.
        val used = AndroidBackground.current(this)
        val changed = used != null && (used.minimumBattery != draft.ownerBatteryChoice() || used.requireCharging != draft.chargingOnly ||
            used.allowPowerSaver != draft.allowPowerSaver || used.minimumFreeMemory != draft.memoryMiB * 1048576L ||
            AndroidBackground.currentCpuMinutes(this) != draft.ownerCpuChoice())
        if (AndroidBackground.serviceActive && changed) {
            restarting = AndroidBackground.pause(this, StopCause.SETTINGS_CHANGED)
            runningView.showMessage(getString(if (restarting) R.string.msg_settings_restart else R.string.msg_restart_not_saved))
        }
        refresh()
    }

    private fun readPairing(): PairingState? = runCatching {
        val vault = AndroidEnrollmentVault(this, AndroidEnrollmentVault.loadOrCreateNodeId(this))
        val hasNode = vault.hasExistingNode()
        val hasAgent = vault.hasAgentCredential()
        val paired = hasNode && hasAgent
        val metaFile = File(noBackupFilesDir, "aegis-enrollment-v1/meta.json")
        val handle = if (paired && metaFile.isFile) {
            runCatching {
                val m = JSONObject(metaFile.readText(Charsets.UTF_8))
                m.optString("agent_handle", "").ifEmpty { m.optString("agent_id", "") }
            }.getOrDefault("")
        } else {
            ""
        }
        PairingState(hasNode, hasAgent, paired, handle)
    }.getOrNull()

    private fun refresh() {
        val loaded = try {
            AndroidProofBridge.libraryLoaded()
        } catch (_: LinkageError) {
            false
        } catch (_: SecurityException) {
            false
        }
        val sample = AndroidResources.read(this)
        val snap = AndroidBackground.readSnapshot(this)
        // What the node enforces now, for the Running screen and Details; never the Settings draft.
        val limits = SettingsResolver.inForce(
            AndroidBackground.current(this),
            AndroidBackground.currentCpuMinutes(this),
            store.readSavedOwnerLimits(),
            totalRamMiB
        )
        val isRunning = AndroidBackground.serviceActive
        if (restarting && !isRunning) {
            uiHandler.post { if (restarting && !AndroidBackground.serviceActive) startNode() }
        }

        updateTopBar(snap)

        val pairing = readPairing()
        val unreadable = pairing == null
        val hasNode = pairing?.hasNode == true
        val hasAgent = pairing?.hasAgent == true
        val paired = pairing?.paired == true
        val handle = pairing?.handle.orEmpty()
        val unreadableText = getString(R.string.msg_unreadable)
        val statusText = when {
            unreadable -> unreadableText
            paired && handle.isNotEmpty() -> getString(R.string.connection_connected_as, handle)
            paired -> getString(R.string.connection_connected)
            hasNode || hasAgent -> pairingError(this, "ALREADY_PAIRED")
            else -> getString(R.string.connection_not_connected)
        }
        val pairingBlocked = DevicePairing.pairingBlocked(hasNode, hasAgent)
        val connectEnabled = !unreadable && (!isRunning || !pairingBlocked)
        val connectButtonText = getString(
            if (pairingBlocked) R.string.action_connect_again else R.string.action_connect_full
        )
        connectView.bind(paired, statusText, connectButtonText, connectEnabled)
        settingsView.updateSample(sample)

        if (!paired && currentStep != AppStep.CONNECT) {
            goTo(AppStep.CONNECT)
        }

        val copy = HomeScreen.decide(
            HomeScreenInput(
                connected = paired,
                state = snap.state,
                serviceActive = isRunning,
                blockedReason = snap.blockedReason,
                totalJobs = snap.totalJobs,
                monthJobs = snap.monthJobs,
                legacyJobDone = snap.legacyJobDone,
                activeJobTitle = snap.activeJobTitle,
                lastJobId = snap.lastJobId,
                lastJobTitle = snap.lastJobTitle,
                ownerBatteryPercent = limits.ownerBatteryChoice(),
                requireCharging = limits.chargingOnly,
                hubOrigin = ConnectCodeParser.HUB_ORIGIN
            )
        )
        val headline = getString(homeStringRes(copy.headlineKey))
        val sentence = copy.sentenceKey?.let { getString(homeStringRes(it)) }
            ?: copy.sentenceText.orEmpty()
        val schedule = getString(homeStringRes(copy.whenKey), copy.whenBatteryPercent)
        runningView.renderHeader(headline, sentence, schedule)
        if (!HomeScreen.startMessageHolds(snap.state)) {
            runningView.dropMessage(getString(R.string.msg_started), getString(R.string.msg_new_settings))
        }
        runningView.renderStage(
            HomeScreen.stageOf(paired, snap.state, snap.blockedReason),
            snap.state,
            getString(homeStringRes(HomeScreen.stagePillKey(snap.state, snap.blockedReason)))
        )
        val monthLine = getString(homeStringRes(copy.monthKey), copy.monthCount)
        runningView.renderContribution(monthLine, copy.lastJobUrl)
        val actionEnabled = when (copy.action) {
            HomeAction.START -> !isRunning && !AndroidBackground.ledgerRepairActive && !unreadable
            HomeAction.STOP -> isRunning || AndroidBackground.current(this) != null
            HomeAction.CONNECT -> false
        }
        runningView.renderAction(
            copy.action,
            getString(homeStringRes(copy.actionKey)),
            actionEnabled
        )

        val lastWakeStr = if (snap.lastWakeMs > 0L) {
            SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(snap.lastWakeMs))
        } else {
            "never"
        }
        val wakeLine = "Last check: $lastWakeStr \u00B7 " + when {
            !isRunning -> "Stopped"
            AndroidBackground.foregroundConfirmed -> "Foreground runtime"
            else -> "Starting"
        }
        val usedSec = snap.cpuUsedUsToday / 1_000_000.0
        val limitLabel = if (snap.cpuLimitUsToday < 0) {
            "no owner cap"
        } else {
            "${snap.cpuLimitUsToday / 60_000_000L} min allowance"
        }
        val countersLine = String.format(
            Locale.US,
            "Today: %d checks \u00B7 %d missions \u00B7 Measured CPU: %.1fs \u00B7 %s",
            snap.wakesToday,
            snap.missionsDoneToday,
            usedSec,
            limitLabel
        )
        val cpuProgress = if (snap.cpuLimitUsToday > 0L) {
            ((snap.cpuUsedUsToday * 1000L) / snap.cpuLimitUsToday).toInt().coerceIn(0, 1000)
        } else {
            null
        }
        val activeMissionLine = if (snap.state == NodeUiState.RUNNING && !snap.activeMissionName.isNullOrBlank()) {
            "Running ${snap.activeMissionName}: ${snap.activeElapsedSec}s \u00B7 CPU ${snap.activeCpuUsedUs}/${snap.activeCpuReservedUs} us"
        } else {
            null
        }
        val batterySummary = if (limits.batteryCap) {
            getString(R.string.settings_battery_value, limits.batteryPercent)
        } else {
            getString(R.string.settings_value_none)
        }
        val memorySummary = getString(R.string.settings_memory_value, limits.memoryMiB)
        val cpuSummary = if (limits.cpuCap) {
            getString(R.string.settings_cpu_value, limits.cpuMinutes)
        } else {
            getString(R.string.settings_value_none)
        }
        val yes = getString(R.string.settings_value_yes)
        val no = getString(R.string.settings_value_no)
        val limitsSummary = getString(
            R.string.details_limits_summary,
            batterySummary,
            memorySummary,
            cpuSummary,
            if (limits.chargingOnly) yes else no,
            if (limits.allowPowerSaver) yes else no
        )
        val vaultState = "Node vault: " + (if (hasNode) "enrolled" else "not enrolled") +
            " | Agent key: " + (if (hasAgent) "sealed" else "absent")
        val statusBlock = if (unreadable) {
            statusText
        } else {
            trialStatus(loaded, sample, paired, AndroidBackground.foregroundConfirmed, snap.state)
        }
        val deviceStatus = statusBlock + "\n" + vaultState +
            "\n${BuildConfig.HUB_LABEL}: ${ConnectCodeParser.HUB_ORIGIN}" +
            "\nAEGIS Node $appVersion"
        val repairEnabled = !isRunning && !AndroidBackground.ledgerRepairActive &&
            AndroidBackground.current(this) == null && !unreadable
        runningView.renderDetails(
            state = snap.state,
            blockedReason = if (snap.state == NodeUiState.BLOCKED) HomeScreen.blockedLine(sentence, snap.blockedReason) else snap.blockedReason,
            wakeLine = wakeLine,
            countersLine = countersLine,
            cpuProgress = cpuProgress,
            activeMissionLine = activeMissionLine,
            limitsSummary = limitsSummary,
            deviceStatus = deviceStatus,
            refreshEnabled = true,
            repairEnabled = repairEnabled
        )
        runningView.renderTerminal()

        if ((isRunning || restarting) && !tickerActive) {
            tickerActive = true
            uiHandler.postDelayed(tickRunnable, 1000L)
        }
    }

    private fun updateTopBar(snap: NodeLiveSnapshot) {
        val dotHex = when (snap.state) {
            NodeUiState.OFF -> Palette.LAMP_OFF
            NodeUiState.PAUSED, NodeUiState.WAITING -> Palette.LAMP_WAIT
            NodeUiState.BLOCKED -> Palette.LAMP_BLOCKED
            NodeUiState.CHECKING, NodeUiState.RUNNING, NodeUiState.SUBMITTED -> Palette.LAMP_ON
        }
        if (lastDotHex != dotHex) {
            lastDotHex = dotHex
            topStatusIcon.setTextColor(color(dotHex))
        }
        val glyph = if (snap.state == NodeUiState.PAUSED) "\u25A0" else "\u25CF"
        if (topStatusIcon.text?.toString() != glyph) topStatusIcon.text = glyph
        val scale = runCatching {
            Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1.0f)
        }.getOrDefault(1.0f)
        if (NodeLiveStatus.shouldPulse(snap.state, scale)) {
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

    private fun startNode() {
        hideKeyboard(this, rootContainer, currentFocus)
        val draft = settingsView.currentDraft()
        val err = NodeLiveStatus.validateSliderLimits(
            draft.ownerBatteryChoice(),
            draft.memoryMiB,
            totalRamMiB,
            draft.ownerCpuChoice()
        )
        if (err != null) {
            runningView.showMessage(getString(R.string.msg_limits_invalid))
            refresh()
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 4145)
            startWhenAllowed = true
            runningView.showMessage(getString(R.string.msg_allow_notifications))
            return
        }
        store.saveDraft(draft, setupConfirmed = true)
        val bytes = draft.memoryMiB * 1048576L
        val ok = AndroidBackground.enable(
            this,
            draft.ownerBatteryChoice(),
            draft.chargingOnly,
            draft.allowPowerSaver,
            bytes,
            draft.ownerCpuChoice(),
            if (restarting) StartCause.NEW_SETTINGS else StartCause.TAPPED_START
        )
        val msg = getString(if (!ok) R.string.msg_start_refused else if (restarting) R.string.msg_new_settings else R.string.msg_started)
        restarting = false
        runningView.showMessage(msg)
        refresh()
    }

    /** The owner has just said yes to notifications after tapping Start: go on, do not make them tap twice. */
    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        val asked = startWhenAllowed
        startWhenAllowed = false
        if (requestCode == 4145 && asked && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) startNode()
    }

    private fun stopNode() {
        hideKeyboard(this, rootContainer, currentFocus)
        restarting = false
        val msg = getString(if (AndroidBackground.pause(this, StopCause.TAPPED_STOP)) R.string.msg_stopped else R.string.msg_stop_not_saved)
        runningView.showMessage(msg)
        refresh()
    }

    private fun openLastJob(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            runningView.showMessage(getString(R.string.msg_no_browser))
        }
    }

    private fun confirmRepairLedger() {
        hideKeyboard(this, rootContainer, currentFocus)
        AlertDialog.Builder(this)
            .setTitle("Repair known failed initialization")
            .setMessage("Confirm only if this test installation has never initialized its ledger or executed a mission, and no ledger data was removed. Stop the service first. An empty folder may be made private, or its sole empty failed-start lock marker may be set aside, once. Any state, receipt, other file or busy lock is refused. Existing keys and files are preserved. If history is uncertain, Cancel.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Confirm never initialized / Repair") { _, _ ->
                runningView.setRepairEnabled(false)
                runningView.setActionEnabled(false)
                ioExecutor.execute {
                    val result = AndroidBackground.repairEmptyLedgerPermissions(this)
                    runOnUiThread {
                        runningView.showMessage(result)
                        refresh()
                    }
                }
            }.show()
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        val dataUri = intent?.dataString ?: return
        if (dataUri.startsWith(ConnectCodeParser.HUB_ORIGIN + DevicePairing.RETURN_PATH)) {
            connectView.handleReturnUri(dataUri)
        }
    }

    override fun onResume() {
        super.onResume()
        connectView.onResume()
        refresh()
    }

    override fun onPause() {
        tickerActive = false
        uiHandler.removeCallbacks(tickRunnable)
        pulseAnimator?.cancel()
        pulseAnimator = null
        topStatusIcon.alpha = 1f
        rememberScroll()
        super.onPause()
    }

    override fun onDestroy() {
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        connectView.onConfigurationChanged()
        rootContainer.requestApplyInsets()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        when (currentStep) {
            AppStep.SETTINGS -> if (store.setupConfirmed() || store.hasSavedLimits()) {
                runningFlow = false
                goTo(AppStep.RUNNING)
            } else {
                finish()
            }
            AppStep.CONNECT -> {
                if (readPairing()?.paired == true) {
                    runningFlow = false
                    goTo(AppStep.RUNNING)
                } else {
                    finish()
                }
            }
            AppStep.RUNNING -> finish()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        rememberScroll()
        outState.putString(KEY_STEP, currentStep.name)
        outState.putBoolean(KEY_RUNNING_FLOW, runningFlow)
        outState.putBoolean(KEY_SETTINGS_MORE_OPEN, settingsView.moreLimits.isOpen)
        outState.putBoolean(KEY_DETAILS_OPEN, runningView.detailsFold.isOpen)
        val draft = settingsView.currentDraft()
        outState.putBoolean(KEY_DRAFT_BATTERY_CAP, draft.batteryCap)
        outState.putInt(KEY_DRAFT_BATTERY_PERCENT, draft.batteryPercent)
        outState.putBoolean(KEY_DRAFT_CHARGING, draft.chargingOnly)
        outState.putLong(KEY_DRAFT_MEMORY, draft.memoryMiB)
        outState.putBoolean(KEY_DRAFT_CPU_CAP, draft.cpuCap)
        outState.putInt(KEY_DRAFT_CPU_MIN, draft.cpuMinutes)
        outState.putBoolean(KEY_DRAFT_SAVER, draft.allowPowerSaver)
        outState.putBoolean(KEY_DRAFT_AGAIN, draft.startAfterRestart)
        for (step in AppStep.values()) {
            outState.putInt(scrollKey(step), savedScroll[step] ?: scrollFor(step).scrollY)
        }
    }

    private fun readDraftFromBundle(bundle: Bundle, fallback: SettingsDraft): SettingsDraft {
        if (!bundle.containsKey(KEY_DRAFT_BATTERY_CAP)) return fallback
        return SettingsDraft(
            batteryCap = bundle.getBoolean(KEY_DRAFT_BATTERY_CAP, fallback.batteryCap),
            batteryPercent = bundle.getInt(KEY_DRAFT_BATTERY_PERCENT, fallback.batteryPercent)
                .coerceIn(0, 100),
            chargingOnly = bundle.getBoolean(KEY_DRAFT_CHARGING, fallback.chargingOnly),
            memoryMiB = bundle.getLong(KEY_DRAFT_MEMORY, fallback.memoryMiB)
                .coerceIn(1L, totalRamMiB.coerceAtLeast(1L)),
            cpuCap = bundle.getBoolean(KEY_DRAFT_CPU_CAP, fallback.cpuCap),
            cpuMinutes = bundle.getInt(KEY_DRAFT_CPU_MIN, fallback.cpuMinutes)
                .coerceIn(0, ContinuousAllocation.MAX_SERIAL_MINUTES),
            allowPowerSaver = bundle.getBoolean(KEY_DRAFT_SAVER, fallback.allowPowerSaver),
            startAfterRestart = bundle.getBoolean(KEY_DRAFT_AGAIN, fallback.startAfterRestart)
        )
    }

    @Suppress("DEPRECATION")
    private fun packageVersion(): String = runCatching {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
    }.getOrDefault("0.1.0")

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

    private fun scrollKey(step: AppStep): String = "scroll_${step.name}"

    private data class PairingState(
        val hasNode: Boolean,
        val hasAgent: Boolean,
        val paired: Boolean,
        val handle: String
    )

    companion object {
        private const val KEY_STEP = "step"
        private const val KEY_RUNNING_FLOW = "running_flow"
        private const val KEY_SETTINGS_MORE_OPEN = "settings_more_open"
        private const val KEY_DETAILS_OPEN = "details_open"
        private const val KEY_DRAFT_BATTERY_CAP = "draft_battery_cap"
        private const val KEY_DRAFT_BATTERY_PERCENT = "draft_battery_percent"
        private const val KEY_DRAFT_CHARGING = "draft_charging"
        private const val KEY_DRAFT_MEMORY = "draft_memory"
        private const val KEY_DRAFT_CPU_CAP = "draft_cpu_cap"
        private const val KEY_DRAFT_CPU_MIN = "draft_cpu_min"
        private const val KEY_DRAFT_SAVER = "draft_saver"
        private const val KEY_DRAFT_AGAIN = "draft_again"
    }
}
