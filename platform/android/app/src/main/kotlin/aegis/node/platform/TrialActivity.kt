package aegis.node.platform

import android.Manifest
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
import android.os.SystemClock
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** Host for the three guided steps (dec:48441, android-node-app-ux-v1):
 * Connect, Settings and Running. Each step owns its own ScrollView and views so the
 * 1-second refresh only changes text that changed and layout state stays put. */
class TrialActivity : Activity() {
    override fun attachBaseContext(base: android.content.Context) = super.attachBaseContext(base.phoneWords())

    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())
    private var tickerActive = false

    private val frameMeter = FrameMeter(this)
    private lateinit var store: SettingsStore
    private lateinit var rootContainer: LinearLayout
    private lateinit var topBar: TopBar
    private lateinit var contentHolder: FrameLayout
    private lateinit var connectView: StepConnectView
    private lateinit var settingsView: StepSettingsView
    private lateinit var runningView: StepRunningView

    private var totalRamMiB: Long = 4096L
    private var appVersion: String = "0.1.0"
    private var currentStep: AppStep = AppStep.CONNECT
    private var runningFlow: Boolean = false
    private var restarting = false
    private var agreed = false
    private var startWhenAllowed = false
    private var topBarBasePaddingLeft: Int = 0
    private var topBarBasePaddingTop: Int = 0
    private var topBarBasePaddingRight: Int = 0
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
        if (!AndroidBackground.serviceActive) OwnRunWork.drop(applicationContext) // what a run that was cut off left (OW-APART)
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
            background = NightGround(resources.displayMetrics.density)
        }

        topBar = TopBar(this)
        topBarBasePaddingLeft = topBar.paddingLeft
        topBarBasePaddingTop = topBar.paddingTop
        topBarBasePaddingRight = topBar.paddingRight
        rootContainer.addView(topBar)
        rootContainer.addView(hairline(this))

        contentHolder = FrameLayout(this).apply {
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
            onStart = { if (AndroidBackground.serviceActive) startUnderNewWords() else startNode() },
            onStop = { stopNode() },
            onOpenSettings = { openSettingsFromRunning() },
            onOpenConnection = { openConnectionFromRunning() },
            onRefreshStatus = { refresh() },
            onRepairLedger = { confirmRepairLedger() },
            onLookForVersion = { lookForVersion() },
            onOpenLastJob = { url -> openLastJob(url) }
        )
        contentHolder.addView(connectView.scrollView)
        contentHolder.addView(settingsView.root)
        contentHolder.addView(runningView.root)

        finishWords(rootContainer)
        setContentView(rootContainer)
        See.settle(this)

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
        installIfAsked(intent)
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
        topBar.minimumHeight = dpInt(68) + statusTop
        topBar.setPadding(
            topBarBasePaddingLeft + sideLeft,
            topBarBasePaddingTop + statusTop,
            topBarBasePaddingRight + sideRight,
            topBar.paddingBottom
        )
        // The pages go on under the bar and keep their last words clear of it; a keyboard pushes them up instead.
        val keyboard = imeBottom > barBottom
        contentHolder.setPadding(sideLeft, 0, sideRight, if (keyboard) imeBottom else 0)
        val bar = if (keyboard) 0 else barBottom
        connectView.setBottomBar(bar)
        settingsView.setBottomBar(bar)
        runningView.setBottomBar(bar)
    }

    private fun applyStepVisibility() {
        connectView.scrollView.visibility = if (currentStep == AppStep.CONNECT) View.VISIBLE else View.GONE
        settingsView.root.visibility = if (currentStep == AppStep.SETTINGS) View.VISIBLE else View.GONE
        runningView.root.visibility = if (currentStep == AppStep.RUNNING) View.VISIBLE else View.GONE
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
        val first = !AndroidBackground.everStarted(this)
        store.saveDraft(draft, setupConfirmed = true)
        SeeLooks.setByItself(this, settingsView.seeByItself)
        val auto = settingsView.updateByItself
        if (auto != UpdateStore.read(this).auto) ioExecutor.execute { runCatching { UpdateStore.setAuto(applicationContext, auto) } }
        runningFlow = false
        goTo(AppStep.RUNNING)
        if (first) { startNode(); return } // the button says "Save and start"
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

        val work = if (isRunning) CompareWork.lookNow(this) else CompareWork.lookStopped(this)
        val tests = TestsWork.look(this)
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
                hubOrigin = ConnectCodeParser.HUB_ORIGIN,
                checked = AndroidBackground.firstCheckDone(this),
                work = work,
                wordsRead = store.startTextIsRead(),
                tests = tests,
                testRuns = isRunning && TestsWork.running
            )
        )
        val job = PhoneJobs.current?.takeIf { paired && isRunning && !copy.asksStart && snap.state != NodeUiState.RUNNING }
        val taken = PhoneJobs.taken?.takeIf { paired && isRunning && !copy.asksStart && snap.state != NodeUiState.RUNNING }
        val fresh = taken != null && (job != null || snap.state == NodeUiState.WAITING) && SystemClock.elapsedRealtime() < PhoneJobs.newUntil
        val headline = when {
            fresh -> getString(R.string.job_taken)
            job?.kind == "codes" -> getString(R.string.job_codes)
            else -> getString(homeStringRes(copy.headlineKey))
        }
        val left = secondsOf(sample?.thermalWaitMs ?: 0)
        val settling = copy.sentenceKey == "sentence_settling"
        val sentence = if (job?.kind == "codes") getString(R.string.job_use) else if (settling) getString(R.string.sentence_settling, left) else if (copy.sentenceKey == "sentence_ready") "" else copy.sentenceKey?.let {
            // The day of the counts is one of UTC; a person reads the hour of their own clock.
            if (it in HomeScreen.withHour) getString(homeStringRes(it), android.text.format.DateFormat.getTimeFormat(this).format(Date(CompareState.nextDayMs(System.currentTimeMillis()))))
            else getString(homeStringRes(it), *copy.sentenceNumbers.toTypedArray())
        }
            ?: copy.sentenceText.orEmpty()
        // The reader for the blind hears the seconds only every ten.
        val spoken = if (settling) getString(R.string.sentence_settling, (left + 9) / 10 * 10)
            // The counts grow every second: the reader hears the sentence without them.
            else if (copy.sentenceKey == "sentence_compare") getString(R.string.spoken_compare) else sentence
        val schedule = getString(homeStringRes(copy.whenKey), copy.whenBatteryPercent) +
            if (paired && isRunning && !copy.asksStart) {
                val minutes = PhoneJobs.nextMinutes()
                "\n" + if (minutes == 0) getString(R.string.jobs_due) else getString(R.string.jobs_next, minutes)
            } else ""
        val totals = PhoneJobs.totals(this)
        val counts = if (paired) getString(R.string.job_counts, CompareStore.read(this).casesOn(CompareState.dayOf(System.currentTimeMillis())), totals.first, totals.second) else ""
        val action = when(job?.kind) {
            "compare" -> getString(R.string.job_compare_use)
            "tests" -> getString(R.string.job_tests_use)
            else -> ""
        }
        runningView.renderHeader(headline, sentence, schedule, spoken,
            listOf(counts, action).filter { it.isNotBlank() }.joinToString("\n"))
        runningView.renderNewWords(copy.asksStart)
        runningView.renderCard(paired, copy.card, copy.whenBatteryPercent, limits.chargingOnly, isRunning && !copy.asksStart)
        val mission = taken?.mission
        runningView.renderMission(mission?.let { getString(R.string.link_mission, it.number, it.title) }, mission?.let { ConnectCodeParser.HUB_ORIGIN.trimEnd('/') + it.path })
        if (!HomeScreen.startMessageHolds(snap.state)) {
            runningView.dropMessage(getString(R.string.msg_started), getString(R.string.msg_new_settings))
        }
        topBar.show(HomeScreen.lampOf(paired, snap.state, snap.blockedReason, isRunning, Happened.lastLookFailed(AndroidBackground.terminal.recent(20))))
        val atWork = HomeScreen.atWork(paired, snap.state, snap.blockedReason, isRunning, work)
        runningView.renderStage(if (job?.kind == "codes" || isRunning && TestsWork.running) StageMode.WORK else if (atWork) HomeScreen.stageOfWork(SystemClock.elapsedRealtime() - work.lastUnitAt) else HomeScreen.stageOf(paired, snap.state, snap.blockedReason))
        val (cpuKey, cpuNumbers) = HomeScreen.cpuWords(snap.cpuUsedUsToday)
        runningView.renderFacts(
            copy.monthCount,
            getString(homeStringRes(cpuKey), *cpuNumbers.toTypedArray()),
            sample?.let { "${it.batteryPercent}%" } ?: "\u2013",
            copy.lastJobUrl
        )
        runningView.renderHappened()
        runningView.renderHud(
            copy.monthCount.toString(),
            getString(homeStringRes(cpuKey), *cpuNumbers.toTypedArray()),
            String.format(Locale.getDefault(), "%,d", work.casesToday),
            (sample?.let { "${it.batteryPercent}%" } ?: "\u2013") + " · " + getString(
                if (snap.state == NodeUiState.BLOCKED && HomeScreen.blockedKind(snap.blockedReason) == BlockedKind.HEAT) R.string.hud_hot else R.string.hud_ok)
        )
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

        val lastCheck = if (snap.lastAnswerMs > 0L) SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(snap.lastAnswerMs)) else getString(R.string.details_never)
        val wakeLine = getString(R.string.details_last_check, lastCheck) + "\n" + getString(when {
            !isRunning -> R.string.details_stopped
            AndroidBackground.foregroundConfirmed -> R.string.details_runs
            else -> R.string.details_starting
        })
        // The month's number is the tile's own, so the two can not differ; a count of one day says that it is one day's.
        val standing = work.mission?.takeIf { work.workedThisMonth }?.number
        val monthLine = if (standing == null) getString(R.string.details_month, copy.monthCount) else getString(R.string.details_month_working, copy.monthCount, standing)
        val countersLine = monthLine + "\n" + getString(R.string.details_today, snap.wakesToday, snap.missionsDoneToday, getString(homeStringRes(cpuKey), *cpuNumbers.toTypedArray())) + "\n" +
            if (snap.cpuLimitUsToday < 0) getString(R.string.details_cpu_free) else getString(R.string.details_cpu_allowed, snap.cpuLimitUsToday / 60_000_000L)
        val cpuProgress = if (snap.cpuLimitUsToday > 0L) {
            ((snap.cpuUsedUsToday * 1000L) / snap.cpuLimitUsToday).toInt().coerceIn(0, 1000)
        } else {
            null
        }
        val activeMissionLine = if (snap.state == NodeUiState.RUNNING && !snap.activeMissionName.isNullOrBlank()) {
            getString(R.string.details_mission, snap.activeMissionName, snap.activeElapsedSec, snap.activeCpuUsedUs / 1_000_000.0)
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
        val checkedLine = if (!paired) null else PhoneJobs.checkedDay?.let { sample ->
            val locale = resources.configuration.locales[0]
            val month = if (resources.getBoolean(R.bool.details_numeric_month)) sample.day.monthValue.toString()
                else sample.day.month.getDisplayName(java.time.format.TextStyle.FULL, locale)
            val day = getString(R.string.details_sample_date, month, sample.day.dayOfMonth)
            if (sample.right) getString(R.string.details_sample_good, day, sample.blocks)
            else getString(R.string.details_sample_wrong, day)
        }
        val deviceStatus = (
            (if (unreadable) listOf(statusText) else (detailLines(loaded, sample, paired) + if (snap.state == NodeUiState.WAITING) waitLines(snap.blockedReason) else emptyList()).map { getString(detailRes(it.key), *it.numbers.toTypedArray()) }) +
                getString(R.string.details_version, appVersion, ConnectCodeParser.HUB_ORIGIN.removePrefix("https://")) + versionLine() + testsLine() + "\n" + getString(R.string.own_run_note) +
                listOfNotNull(frameMeter.last()?.let { getString(R.string.details_drawing, it.msEach, it.aSecond, it.percentOfACore) })
            ).joinToString("\n")
        val repairEnabled = !isRunning && !AndroidBackground.ledgerRepairActive &&
            AndroidBackground.current(this) == null && !unreadable
        runningView.renderDetails(
            state = snap.state,
            stateWords = if (snap.state == NodeUiState.BLOCKED) HomeScreen.blockedLine(sentence, snap.blockedReason) else headline,
            wakeLine = wakeLine,
            countersLine = listOfNotNull(countersLine, checkedLine).joinToString("\n"),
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

    /** What a project's test files did on this phone, only where the Hub gave some. */
    private fun testsLine(): String = TestsWork.look(this).let { t ->
        if (!t.given) "" else "\n" + if (t.closed) getString(R.string.tests_closed) else getString(R.string.tests_line, t.project, t.run, t.files, t.right) }

    private fun versionLine(): String {
        val s = UpdateStore.read(this); val line = updateLine(s.word, s.version)
        settingsView.showLargeUpdate(s)
        val at = if (s.askedAt > 0) SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(s.askedAt)) else "\u2013"
        return getString(R.string.update_line, getString(detailRes(line.key), *line.numbers.toTypedArray()), at)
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
        if (askToInstallOnce(thenStart = true)) return
        val bytes = draft.memoryMiB * 1048576L
        val ok = AndroidBackground.enable(
            this,
            draft.ownerBatteryChoice(),
            draft.chargingOnly,
            draft.allowPowerSaver,
            bytes,
            draft.ownerCpuChoice(),
            if (agreed) StartCause.NEW_WORDS else if (restarting) StartCause.NEW_SETTINGS else StartCause.TAPPED_START
        )
        if (ok && (!restarting || agreed)) store.noteStartTextRead()
        val msg = getString(if (!ok) R.string.msg_start_refused else if (restarting && !agreed) R.string.msg_new_settings else R.string.msg_started)
        restarting = false
        agreed = false
        runningView.showMessage(msg)
        refresh()
    }

    /** The Node is on since before these words. It stops and starts once more under them, so the work begins at once. */
    private fun startUnderNewWords() {
        if (restarting) return
        restarting = AndroidBackground.pause(this, StopCause.NEW_WORDS)
        agreed = restarting
        if (!restarting) runningView.showMessage(getString(R.string.msg_restart_not_saved))
        refresh()
    }

    /** Android's question about installing, once in the life of the app, together with Start. True: it is put now, and Start goes on in onResume. */
    private fun askToInstallOnce(thenStart: Boolean): Boolean {
        if (store.askedToInstall() || packageManager.canRequestPackageInstalls()) return false
        store.noteAskedToInstall()
        fun goOn() { store.takeStartWaits(0); if (thenStart) startNode() }
        AlertDialog.Builder(this).setTitle(R.string.updater_perm_title).setMessage(R.string.updater_perm_body)
            .setNegativeButton(R.string.updater_perm_later) { _, _ -> goOn() }
            .setPositiveButton(R.string.updater_perm_allow) { _, _ ->
                if (thenStart) store.startWaits(System.currentTimeMillis())
                if (runCatching { startActivity(installPage(this)) }.isFailure) goOn()
            }
            .setOnCancelListener { goOn() }.show()
        return true
    }

    private fun lookForVersion() {
        val s = UpdateStore.read(this)
        if (!UpdatePlan.loads(s.word, s.askedAt, System.currentTimeMillis())) UpdateJob.now(applicationContext, pressed = true)
        refresh()
    }

    /** From the notice on a phone whose Android asks at every version: its question opens now. */
    private fun installIfAsked(i: Intent?) {
        if (i?.getBooleanExtra(UpdateHand.OPEN, false) != true) return
        i.removeExtra(UpdateHand.OPEN)
        val app = applicationContext
        Thread({ runCatching { UpdateHand.over(app, pressed = true, ask = { q -> runOnUiThread { runCatching { startActivity(q) } } }) { false } } }, "aegis-install").start()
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
        agreed = false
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
            .setTitle(getString(R.string.repair_title))
            .setMessage(getString(R.string.repair_warning))
            .setNegativeButton(getString(R.string.repair_cancel), null)
            .setPositiveButton(getString(R.string.repair_ok)) { _, _ ->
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
        installIfAsked(intent)
        val dataUri = intent?.dataString ?: return
        if (dataUri.startsWith(ConnectCodeParser.HUB_ORIGIN + DevicePairing.RETURN_PATH)) {
            connectView.handleReturnUri(dataUri)
        }
    }

    override fun dispatchTouchEvent(e: android.view.MotionEvent): Boolean { frameMeter.touched(); return super.dispatchTouchEvent(e) }

    override fun onStart() {
        super.onStart()
        if (AndroidBackground.serviceActive) PhoneJobs.requests.opened()
    }

    override fun onResume() {
        super.onResume()
        CompareWork.opened = true
        frameMeter.begin()
        connectView.onResume()
        settingsView.showInstallAllowed(packageManager.canRequestPackageInstalls())
        if (store.takeStartWaits(System.currentTimeMillis())) startNode()
        else if (AndroidBackground.serviceActive) askToInstallOnce(thenStart = false) // a phone that was started before there was this question
        val app = applicationContext
        ioExecutor.execute { UpdateJob.ensure(app) }
        refresh()
    }

    override fun onPause() {
        frameMeter.end()
        tickerActive = false
        uiHandler.removeCallbacks(tickRunnable)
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
