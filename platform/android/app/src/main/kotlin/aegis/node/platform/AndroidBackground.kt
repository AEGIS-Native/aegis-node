package aegis.node.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.job.JobScheduler
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import java.util.concurrent.atomic.AtomicBoolean

/** Explicit local opt-in, one process-wide runner and the existing durable Rust turn.
 * A legacy scheduled-job consent does not silently authorize the new service. */
internal object AndroidBackground {
    /** What the engine really did, newest last. Written here and never by the screen: a whole job can
     * take less than two seconds, and the screen may be closed. Memory only; gone with the process. */
    val terminal = NodeTerminalLog()
    fun note(tag: String, level: NodeTerminalLevel, message: String) =
        terminal.append(System.currentTimeMillis(), tag, level, message)
    /** Lines of the work, for the terminal of Details only: the home screen and the lamp do not read them. */
    val workLog = NodeTerminalLog(maxEntries = 100)
    fun noteWork(tag: String, level: NodeTerminalLevel, message: String) =
        workLog.append(System.currentTimeMillis(), tag, level, message)
    private const val JOB = 0x414547
    const val DEFAULT_CPU_MINUTES_PER_DAY = ContinuousAllocation.NO_OWNER_CAP
    val turns = BackgroundTurnGate()
    @Volatile var serviceActive = false
        private set
    @Volatile var ledgerRepairActive=false
        private set
    @Volatile var foregroundConfirmed=false
        private set
    fun confirmForeground() { foregroundConfirmed=true }
    fun adopt(why: String) { serviceActive=true;note("restart",NodeTerminalLevel.INFO,why) }
    private val lock = Any()
    private fun prefs(c: Context) = c.getSharedPreferences("background-observation-v1", Context.MODE_PRIVATE)
    private fun scheduler(c: Context) = c.getSystemService(JobScheduler::class.java)
    private fun todayKey(nowMs: Long): Long = nowMs / 86_400_000L
    private fun read(c: Context, mark: String = "enabled"): BackgroundPolicy? {
        val p = prefs(c)
        if (!p.getBoolean(mark, false) || p.getString("runner",null)!="foreground-v1") return null
        return BackgroundPolicy(p.getLong("generation",0),p.getInt("battery",Int.MIN_VALUE),
            p.getBoolean("charging",true),p.getBoolean("saver",false),p.getLong("memory",0))
            .takeIf { it.valid() }
    }
    fun current(c: Context): BackgroundPolicy? = synchronized(lock) { read(c) }
    /** The limits of a Node that ended by its own error, not by its owner's Stop: it begins again after an update, once (NR-A-WHEN). */
    fun endedByError(c: Context): BackgroundPolicy? = synchronized(lock) { read(c, ENDED_BY_ERROR) }
    private const val ENDED_BY_ERROR = "ended_by_error"
    fun everStarted(c: Context): Boolean = prefs(c).getLong("generation", 0) > 0
    fun currentOwnerBattery(c: Context): Int = synchronized(lock) {
        // Preserve existing choice, including paused or legacy policy.
        prefs(c).getInt("battery",NO_OWNER_BATTERY_LIMIT).takeIf { validOwnerBatteryLimit(it) } ?: 100
    }
    fun currentCpuMinutes(c: Context): Int = synchronized(lock) {
        prefs(c).getInt("cpu_minutes", DEFAULT_CPU_MINUTES_PER_DAY).takeIf { ContinuousAllocation.valid(it) } ?: 0
    }

    /** Called from the visible installer Activity after explicit consent.
     * Cancel the legacy job before any new service start. */
    fun enable(
        c: Context,
        battery: Int,
        charging: Boolean,
        saver: Boolean,
        memory: Long,
        cpuMinutes: Int = DEFAULT_CPU_MINUTES_PER_DAY,
        cause: StartCause
    ): Boolean = synchronized(lock) {
        val p = prefs(c)
        val old = p.getLong("generation",0)
        if (serviceActive || ledgerRepairActive || old < 0 || old >= Long.MAX_VALUE - 1 || !ContinuousAllocation.valid(cpuMinutes)) return@synchronized false
        val policy = BackgroundPolicy(old + 1,battery,charging,saver,memory)
        if (!policy.valid()) return@synchronized false
        if (!p.edit().putBoolean("enabled",true).putString("runner","foreground-v1").putLong("generation",policy.generation)
                .putInt("battery",battery).putBoolean("charging",charging)
                .putBoolean("saver",saver).putLong("memory",memory)
                .putInt("cpu_minutes", cpuMinutes)
                .putString("ui_state", NodeUiState.WAITING.name)
                .remove("blocked_reason").remove("active_mission").remove(ENDED_BY_ERROR)
                .remove("active_job_id").remove("active_job_title")
                .remove("active_started_ms").remove("active_cpu_used_us").remove("active_cpu_reserved_us")
                .remove("last_time").remove("last_result").remove("count").commit()) return@synchronized false
        scheduler(c)?.cancel(JOB)
        See.stop(c, SeeOutcome.STOPPED_AT_LIMIT, "the Node was started")
        serviceActive = true
        val started = try {
            c.startForegroundService(Intent(c,NodeForegroundService::class.java)
                .putExtra("generation",policy.generation)) != null
        } catch (_: Exception) { false }
        if (!started) {
            serviceActive = false
            p.edit().putBoolean("enabled",false).putString("ui_state",NodeUiState.BLOCKED.name)
                .putString("blocked_reason","Foreground start refused by Android").commit()
            note("blocked", NodeTerminalLevel.WARN, "Android refused the start")
        } else note("started", NodeTerminalLevel.INFO, cause.words)
        started
    }
    fun pause(c: Context, cause: StopCause): Boolean = synchronized(lock) {
        if (!turns.stopCurrent()) serviceActive=false
        val committed = prefs(c).edit().putBoolean("enabled",false).remove(ENDED_BY_ERROR)
            .putString("ui_state", NodeUiState.PAUSED.name)
            .remove("active_mission").remove("active_started_ms")
            .remove("active_job_id").remove("active_job_title")
            .commit()
        scheduler(c)?.cancel(JOB)
        c.stopService(Intent(c,NodeForegroundService::class.java))
        See.stop(c)
        note("stopped", NodeTerminalLevel.WAIT, cause.words)
        committed
    }
    /** One stopped, explicitly requested trial repair. The
     * runner gate excludes a still-reaping service; no restart or claim. */
    fun repairEmptyLedgerPermissions(c: Context): String {
        val token=synchronized(lock) {
            if (serviceActive || ledgerRepairActive || read(c)!=null) return "Pause and let the service stop first"
            val slot=turns.acquire() ?: return "Previous native worker is still stopping"
            ledgerRepairActive=true;slot
        }
        return try {
            val base=java.io.File(c.noBackupFilesDir,"aegis-enrollment-v1")
            val slot=java.io.File(base,"node_id")
            check(slot.isFile && slot.length() in 1L..64L)
            val local=slot.readText(Charsets.UTF_8).trim()
            check(local.matches(Regex("nod_[0-9a-f]{16}")))
            val vault=AndroidEnrollmentVault(c,local)
            check(vault.hasExistingNode() && vault.hasAgentCredential())
            val meta=org.json.JSONObject(java.io.File(base,"meta.json").readText(Charsets.UTF_8))
            val owner=meta.getString("owner_id");val agent=meta.getString("agent_id")
            val node=meta.optString("node_id","").ifEmpty{local}
            check(owner.matches(Regex("own_[0-9a-f]{16}")) && agent.matches(Regex("agt_[0-9a-f]{16}")) &&
                node.matches(Regex("nod_[0-9a-f]{16}")))
            val host=AndroidEnrollmentHost(vault,AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN))
            val req=org.json.JSONObject().put("origin",ConnectCodeParser.HUB_ORIGIN)
                .put("owner_id",owner).put("agent_id",agent).put("node_id",node)
                .toString().toByteArray(Charsets.UTF_8)
            host.recoverStatus(req)
            synchronized(lock) {
                check(!serviceActive && read(c)==null && !token.get())
                when (vault.cpuStoreDir().list()?.toList()) {
                    emptyList<String>() -> {
                        check(vault.repairEmptyCpuDirectoryPermissions())
                        "Empty ledger directory permissions verified; no records or allocation reset. Start only after review."
                    }
                    listOf("device.lock") -> {
                        val rc=vault.archiveKnownFailedInitMarker(node)
                        if (rc==0) "Repaired: failed-start empty ledger marker set aside. Start once to initialize."
                        else "Repair refused: "+TurnDiagnostics.failure(rc,null)
                    }
                    else -> "Repair refused: existing or ambiguous ledger preserved"
                }
            }
        } catch (_: Exception) {
            "Repair refused; existing data preserved. Nonempty, missing or ambiguous ledger requires reconciliation."
        } catch (_: LinkageError) {
            "Repair unavailable; existing data preserved"
        } finally {
            synchronized(lock) { turns.release(token);ledgerRepairActive=false }
        }
    }
    fun serviceFinished(c: Context, expected: BackgroundPolicy, reason: String?) = synchronized(lock) {
        serviceActive = false
        foregroundConfirmed=false
        if (read(c) == expected && reason != null) {
            val p=prefs(c)
            val detail=if(p.getString("ui_state",null)==NodeUiState.BLOCKED.name) p.getString("blocked_reason",null) else null
            p.edit().putBoolean("enabled",false).putBoolean(ENDED_BY_ERROR,true)
                .putString("ui_state",NodeUiState.BLOCKED.name).putString("blocked_reason",detail ?: reason)
                .remove("active_mission").remove("active_started_ms")
                .remove("active_job_id").remove("active_job_title").commit()
            note("ended", NodeTerminalLevel.WARN, detail ?: reason)
        }
    }
    fun updateTurnState(
        c: Context,
        expected: BackgroundPolicy,
        stop: AtomicBoolean,
        state: NodeUiState,
        blockedReason: String? = null,
        missionName: String? = null,
        startedMs: Long = 0L,
        cpuUsedUs: Long = 0L,
        cpuReservedUs: Long = 0L,
        incrementMission: Boolean = false,
        jobId: String? = null,
        jobTitle: String? = null
    ) = synchronized(lock) {
        if (stop.get() || read(c)!=expected) return@synchronized
        val p = prefs(c)
        val now = System.currentTimeMillis()
        val day = todayKey(now)
        val storedDay = p.getLong("day_key", -1L)
        val baseMissions = if (storedDay == day) p.getLong("missions_today", 0L) else 0L
        val baseCpu = if (storedDay == day) p.getLong("cpu_used_us_today", 0L) else 0L
        val baseWakes = if (storedDay == day) p.getLong("wakes_today", 0L) else 0L
        val legacyDone = p.getBoolean("jobs_done_before_counters", false) ||
            (p.getLong("jobs_total", 0L) == 0L && p.getLong("missions_today", 0L) > 0L)
        val history = JobHistory(
            total = p.getLong("jobs_total", 0L),
            monthKey = p.getString("jobs_month", "") ?: "",
            monthCount = p.getLong("jobs_month_count", 0L),
            lastJobId = p.getString("last_job_id", null),
            lastJobTitle = p.getString("last_job_title", null),
            legacyDone = legacyDone
        )
        val nextHistory = if (incrementMission) JobCounter.recordJob(history, now, jobId, jobTitle) else history
        p.edit()
            .putLong("day_key", day)
            .putLong("wakes_today", baseWakes)
            .putLong("missions_today", baseMissions + if (incrementMission) 1L else 0L)
            .putLong("cpu_used_us_today", baseCpu + cpuUsedUs)
            .putString("ui_state", state.name)
            .apply {
                if (blockedReason != null) putString("blocked_reason", blockedReason) else remove("blocked_reason")
                if (missionName != null) putString("active_mission", missionName) else remove("active_mission")
                remove("active_job_id")
                remove("active_job_title")
                if (legacyDone) putBoolean("jobs_done_before_counters", true)
                if (incrementMission) {
                    putLong("jobs_total", nextHistory.total)
                    putString("jobs_month", nextHistory.monthKey)
                    putLong("jobs_month_count", nextHistory.monthCount)
                    nextHistory.lastJobId?.let { id -> putString("last_job_id", id) } ?: remove("last_job_id")
                    nextHistory.lastJobTitle?.let { t -> putString("last_job_title", t) } ?: remove("last_job_title")
                }
            }
            .putLong("active_started_ms", startedMs)
            .putLong("active_cpu_used_us", cpuUsedUs)
            .putLong("active_cpu_reserved_us", cpuReservedUs)
            .commit()
        when (state) {
            NodeUiState.RUNNING -> note("working", NodeTerminalLevel.INFO, jobId ?: "job")
            NodeUiState.SUBMITTED -> note("done", NodeTerminalLevel.DONE,
                (jobId ?: "job") + String.format(java.util.Locale.US, " sent, %.1f s CPU", cpuUsedUs / 1_000_000.0))
            NodeUiState.BLOCKED -> note("blocked", NodeTerminalLevel.WARN, blockedReason ?: "local limits")
            else -> Unit
        }
    }
    /** What the owner's own daily limit still leaves, in milliseconds of processor time; null without a limit. */
    fun cpuLeftMs(c: Context): Long? = ContinuousAllocation.ownerLimitUs(currentCpuMinutes(c))?.let { limit -> synchronized(lock) {
        val p = prefs(c); ((limit - if (p.getLong("day_key", -1L) == todayKey(System.currentTimeMillis())) p.getLong("cpu_used_us_today", 0L) else 0L) / 1000).coerceAtLeast(0) } }
    /** Work of the loop: it belongs to no mission and changes no word of the state. */
    fun addCpu(c: Context, us: Long) = synchronized(lock) {
        val p = prefs(c); val day = todayKey(System.currentTimeMillis()); val same = p.getLong("day_key", -1L) == day
        p.edit().putLong("day_key", day).putLong("cpu_used_us_today", (if (same) p.getLong("cpu_used_us_today", 0L) else 0L) + us.coerceAtLeast(0))
            .apply { if (!same) { putLong("missions_today", 0); putLong("wakes_today", 0) } }.commit()
    }
    /** An update brings another program, so every installed version is checked once. */
    private fun installed(c: Context): String =
        c.packageManager.getPackageInfo(c.packageName, 0).let { "${it.longVersionCode}:${it.lastUpdateTime}" }
    fun firstCheckDone(c: Context): Boolean = prefs(c).getString("first_check", null) == installed(c)
    fun noteFirstCheck(c: Context, cpuUs: Long) {
        prefs(c).edit().putString("first_check", installed(c)).commit()
        note("checked", NodeTerminalLevel.DONE, String.format(java.util.Locale.US, "a real program computed rightly, %.1f s CPU", cpuUs / 1_000_000.0))
    }
    /** Display-only note of the job claimed by the current turn. */
    fun noteSelectedJob(
        c: Context,
        expected: BackgroundPolicy,
        stop: AtomicBoolean,
        jobId: String,
        jobTitle: String?
    ) {
        synchronized(lock) {
            if (stop.get() || read(c) != expected) return@synchronized
            val cleanId = jobId.trim().takeIf { it.isNotEmpty() } ?: return@synchronized
            val cleanTitle = jobTitle?.trim()?.takeIf { it.isNotEmpty() }
            prefs(c).edit()
                .putString("active_job_id", cleanId)
                .apply {
                    if (cleanTitle != null) putString("active_job_title", cleanTitle)
                    else remove("active_job_title")
                }
                .commit()
        }
    }
    /** When the Hub last answered; what stands on the screen is this and never the time a look began. */
    fun noteAnswer(c: Context) { prefs(c).edit().putLong("last_answer", System.currentTimeMillis()).apply() }
    fun readSnapshot(c: Context, nowMs: Long = System.currentTimeMillis()): NodeLiveSnapshot = synchronized(lock) {
        val p = prefs(c)
        val configured = read(c)
        val rawState = p.getString("ui_state", null)?.let {
            runCatching { NodeUiState.valueOf(it) }.getOrNull()
        }
        val state = when {
            rawState == NodeUiState.PAUSED -> NodeUiState.PAUSED
            configured == null && rawState == NodeUiState.BLOCKED -> NodeUiState.BLOCKED
            configured == null -> NodeUiState.OFF
            !serviceActive -> NodeUiState.OFF // it worked before a restart or an update; one tap goes on
            rawState != null -> rawState
            else -> NodeUiState.WAITING
        }
        val day = todayKey(nowMs)
        val sameDay = p.getLong("day_key", -1L) == day
        val lastWakeMs = p.getLong("last_time", 0L)
        val startedMs = p.getLong("active_started_ms", 0L)
        val elapsedSec = if (state == NodeUiState.RUNNING && startedMs > 0L && nowMs >= startedMs) {
            (nowMs - startedMs) / 1000L
        } else 0L
        val cpuAllowanceUs = ContinuousAllocation.ownerLimitUs(currentCpuMinutes(c)) ?: -1L
        val legacyDone = p.getBoolean("jobs_done_before_counters", false) ||
            (p.getLong("jobs_total", 0L) == 0L && p.getLong("missions_today", 0L) > 0L)
        val history = JobHistory(
            total = p.getLong("jobs_total", 0L),
            monthKey = p.getString("jobs_month", "") ?: "",
            monthCount = p.getLong("jobs_month_count", 0L),
            lastJobId = p.getString("last_job_id", null),
            lastJobTitle = p.getString("last_job_title", null),
            legacyDone = legacyDone
        )
        NodeLiveSnapshot(
            state = state,
            blockedReason = if (configured!=null && !serviceActive) null else p.getString("blocked_reason", null),
            lastWakeMs = lastWakeMs,
            lastAnswerMs = p.getLong("last_answer", 0L),
            nextWakeMinutes = null,
            wakesToday = if (sameDay) p.getLong("wakes_today", 0L) else 0L,
            missionsDoneToday = if (sameDay) p.getLong("missions_today", 0L) else 0L,
            cpuUsedUsToday = if (sameDay) p.getLong("cpu_used_us_today", 0L) else 0L,
            cpuLimitUsToday = cpuAllowanceUs,
            activeMissionName = p.getString("active_mission", null),
            activeElapsedSec = elapsedSec,
            activeCpuUsedUs = p.getLong("active_cpu_used_us", 0L),
            activeCpuReservedUs = p.getLong("active_cpu_reserved_us", 0L),
            totalJobs = history.total.coerceAtLeast(0L),
            monthJobs = JobCounter.monthCount(history, nowMs),
            lastJobId = history.lastJobId,
            lastJobTitle = history.lastJobTitle,
            legacyJobDone = history.legacyDone,
            activeJobId = p.getString("active_job_id", null),
            activeJobTitle = p.getString("active_job_title", null)
        )
    }
    fun record(c: Context, expected: BackgroundPolicy, sample: AndroidResourceSample?, stopped: AtomicBoolean) = synchronized(lock) {
        if (stopped.get() || read(c) != expected) return@synchronized
        val now = System.currentTimeMillis()
        val p = prefs(c)
        val last = p.getLong("last_time",0)
        if (now <= last || now <= 0) return@synchronized
        val count = p.getLong("count",0).coerceIn(0,Long.MAX_VALUE-1)
        val day = todayKey(now)
        val sameDay = p.getLong("day_key", -1L) == day
        val wakesToday = if (sameDay) p.getLong("wakes_today", 0L) else 0L
        val observation = observeBackground(expected,sample,now)
        val reason = if (observation == BackgroundObservation.SAFE_OBSERVED) null else safetyRestrictionReason(expected, sample, now)
        val nextUiState = when (reason) { null -> NodeUiState.CHECKING; SETTLING -> NodeUiState.WAITING; else -> NodeUiState.BLOCKED }
        val legacyDone = p.getBoolean("jobs_done_before_counters", false) ||
            (p.getLong("jobs_total", 0L) == 0L && p.getLong("missions_today", 0L) > 0L)
        // Bounded aggregate only. No observation history, identity, task or secret.
        p.edit().putLong("last_time",now).putString("last_result",observation.name)
            .putLong("count",count+1).putLong("day_key", day).putLong("wakes_today", wakesToday + 1L)
            .apply { if (!sameDay) { putLong("missions_today",0); putLong("cpu_used_us_today",0) } }
            .apply { if (legacyDone) putBoolean("jobs_done_before_counters", true) }
            .putString("ui_state", nextUiState.name)
            .apply { if (reason != null) putString("blocked_reason", reason) else remove("blocked_reason") }
            .commit()
        if (reason == null) note("check", NodeTerminalLevel.INFO, "reporting to the Hub")
        else if (reason == SETTLING) note("resting", NodeTerminalLevel.WAIT, "watching temperature, ${secondsOf(sample?.thermalWaitMs ?: 0)} s")
        else note("blocked", NodeTerminalLevel.WARN, reason)
    }
    fun status(c: Context): String = synchronized(lock) {
        if (read(c)==null) "Continuous node: off"
        else if (serviceActive) "Continuous node: foreground service"
        else "Continuous node: stopped; use Start"
    }
}

/** NOT_NOW: the phone or its owner's limits did not allow it at the moment it was to begin; nothing began. */
internal enum class NativeTurnOutcome { SUBMITTED, IDLE, WAIT_FOR_SAFETY_CHANGE, LOOK_AGAIN, NOT_NOW, REFUSED }

/** Single explicitly started, non-exported foreground service. No auto-restart
 * or background-start exemption. Stop keeps the runner slot until native reap. */
class NodeForegroundService : Service() {
    companion object {
        private const val CHANNEL="aegis-node-runtime"
        private const val NOTICE=0x414548
        private const val STOP="aegis.node.platform.STOP"
    }
    private var token: AtomicBoolean? = null
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int): Int {
        val policy=AndroidBackground.current(this)
        if (intent?.action==STOP) {
            if (policy!=null && intent.getLongExtra("generation",-1)==policy.generation) AndroidBackground.pause(this, StopCause.TAPPED_STOP)
            return START_NOT_STICKY
        }
        if (token!=null) return START_NOT_STICKY
        // Android ended the process and brings the service back without an intent: go on only with the owner's choice.
        val broughtBack=intent==null && policy!=null && SettingsStore(this).startAfterRestart()
        if(broughtBack) AndroidBackground.adopt("Android ended the app and brought it back")
        if (policy==null || (!broughtBack && intent?.getLongExtra("generation",-1)!=policy.generation)) {
            stopSelf(startId);return START_NOT_STICKY
        }
        val run=AndroidBackground.turns.acquire()
        if (run==null) {
            AndroidBackground.serviceFinished(this,policy,"Previous worker still stopping")
            stopSelf(startId);return START_NOT_STICKY
        }
        token=run
        try {
            val manager=getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(NotificationChannel(CHANNEL,"Node operation",NotificationManager.IMPORTANCE_LOW))
            check(manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL).importance!=NotificationManager.IMPORTANCE_NONE)
            val stop=PendingIntent.getService(this,NOTICE,Intent(this,NodeForegroundService::class.java)
                .setAction(STOP).putExtra("generation",policy.generation),PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val open=PendingIntent.getActivity(this,NOTICE,Intent(this,TrialActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val notice=Notification.Builder(this,CHANNEL).setSmallIcon(R.drawable.ic_shield)
                .setContentTitle("AEGIS Node").setContentText(getString(R.string.service_notice))
                .setContentIntent(open).setOngoing(true).addAction(Notification.Action.Builder(null,getString(R.string.service_stop),stop).build()).build()
            if (Build.VERSION.SDK_INT>=34) startForeground(NOTICE,notice,ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTICE,notice)
            AndroidBackground.confirmForeground()
            Thread({runLoop(policy,run,startId)},"aegis-node-runtime").start()
            if (SettingsStore(this).startAfterRestart()) return START_STICKY
        } catch (_: Exception) {
            AndroidBackground.turns.stop(run);AndroidBackground.turns.release(run)
            token=null;AndroidBackground.serviceFinished(this,policy,"Foreground service or notification unavailable")
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }
    private fun runLoop(policy: BackgroundPolicy,run: AtomicBoolean,startId: Int) {
        var failure: String?=null
        var idleMs=60_000L
        var lastSafety: BackgroundObservation?=null
        var lastWhy: String?=null
        var waitingForSafetyChange=false
        var failedLooks=0
        // The Hub is asked at this time; what lies before it is work (node-compare-v1 section 1).
        var askAt=0L
        var askedAt=0L
        var mayCompare=false
        PhoneJobs.started()
        fun active()=!run.get() && AndroidBackground.current(this)==policy
        // PS-WHEN: a look by itself keeps the limits of the Node; one at a press is the person's own and has those of the look.
        fun looksEnd(byItself: Boolean): SeeEnd? = when {
            !active() -> SeeEnd(SeeOutcome.STOPPED_BY_OWNER,null)
            byItself && AndroidResources.read(this).let { it==null || observeBackground(policy,it,System.currentTimeMillis())!=BackgroundObservation.SAFE_OBSERVED } ->
                SeeEnd(SeeOutcome.STOPPED_AT_LIMIT,"the limits of this Node")
            else -> null
        }
        fun waitWhileActive(ms: Long, idle: Boolean = false) {
            val end=SystemClock.elapsedRealtime()+ms
            val long=ms>=30_000L
            if(long) { NodeWake.ringAt(this,end);NodeWake.letGo() } else NodeWake.ringWhileBlocked(this)
            while(active()) {
                val left=end-SystemClock.elapsedRealtime()
                if(left<=0 || (idle && mayCompare && failedLooks == 0 && PhoneJobs.requests.requested()))break
                SeeLooks.ifPressed(this) { looksEnd(false) }
                Thread.sleep(minOf(left,1000L))
            }
            val late=if(long) SystemClock.elapsedRealtime()-end else 0L // a phone that waits for its limits is not late
            NodeWake.sleptWords(0,late)?.let { AndroidBackground.note("slept",NodeTerminalLevel.WAIT,it) }
        }
        // NC-JOBS. Only one monitored child at a time.
        fun askLists() {
            if (!active()) return
            PhoneJobs.refreshIfOpened()
            if(active()) runCatching { PhoneJobs.ask(this,::active) }.onFailure { android.util.Log.w("AegisNode","jobs: ${it.javaClass.simpleName}") }
            if(active()) runCatching { TestsWork.tell(this);if(active()) TestsWork.ask(this) { !active() } }.onFailure { android.util.Log.w("AegisNode","tests: ${it.javaClass.simpleName}") }
        }
        fun between(leftMs: Long) {
            val own = mayCompare && OwnRunWork.pending()
            val eligible = mayCompare && !own && SettingsStore(this).startTextIsRead() && AndroidBackground.firstCheckDone(this)
            val test = if (eligible) TestsWork.next(this,leftMs,AndroidResources.read(this)?.thermalDuty ?: 0,policy.minimumFreeMemory) as? TestsNext.File else null
            val wall = minOf(leftMs, CompareState.LONGEST_MS, AndroidBackground.cpuLeftMs(this) ?: Long.MAX_VALUE)
            val job = if (eligible) PhoneJobs.choose(this, test != null, wall) else null
            val next = if (job?.kind == "compare") CompareWork.next(this,leftMs) as? CompareNext.Work else null
            if (next == null) CompareWork.pause()
            if (!own && (job == null || job.kind == "compare" && (next == null || next.wallMs < CompareState.SHORTEST_MS))) {
                waitWhileActive(leftMs, idle = true)
                return
            }
            NodeWake.ringAt(this,askAt+60_000L)
            var readAt=0L;var heldAt=0L;var calledAt=0L;var share=0
            fun clear(): Boolean {
                if(run.get() || SeeLooks.wanted)return false
                val tick=SystemClock.elapsedRealtime()
                if(readAt==0L || tick-readAt>=1000L) {
                    readAt=tick
                    val s=AndroidResources.read(this)
                    share=if(s!=null && AndroidBackground.current(this)==policy && policy.permits(s,System.currentTimeMillis())) s.thermalDuty else 0
                    if(share>0 && (calledAt==0L || tick-calledAt>=5_000L)) { calledAt=tick;if(UpdateStore.stopsThis(this))share=0 }
                    if(share>0) { AndroidResources.work();if(heldAt==0L || tick-heldAt>=20_000L) { heldAt=tick;NodeWake.hold(this) } }
                }
                return share>0
            }
            if(own) { CompareWork.pause();OwnRunWork.drive(this,512,{ active() },{ UpdateStore.stopsThis(this) },::clear);return }
            if (job == null || !clear()) { CompareWork.pause(); waitWhileActive(minOf(1000L,leftMs)); return }
            PhoneJobs.begin(job)
            try {
                when (job.kind) {
                    "tests" -> TestsWork.file(this,checkNotNull(test),::clear)
                    "codes" -> PhoneJobs.search(this,job,wall,::clear) { share }
                    "compare" -> CompareWork.child(this,checkNotNull(next),::clear) { share }
                }
            } finally { PhoneJobs.end(); CompareWork.pause() }
            if(active() && job.kind == "compare") runCatching { CompareWork.tellToday(this) }.onFailure { android.util.Log.w("AegisNode","today's line: ${it.javaClass.simpleName}") }
        }
        // After a deep sleep the net needs a moment; a look that begins before it only fails, and the next is a long way off.
        fun waitForNet() {
            val last=SystemClock.elapsedRealtime()+10_000L
            while(active() && SeeLooks.net(this)==SeeNet.NONE && SystemClock.elapsedRealtime()<last) Thread.sleep(250L)
        }
        try {
            OwnRunWork.drop(this) // what a crash left goes before any other work (OW-APART)
            while(active()) {
                SeeLooks.ifPressed(this) { looksEnd(false) }
                val sample=AndroidResources.read(this)
                val now=System.currentTimeMillis()
                val safety=observeBackground(policy,sample,now)
                if (safety!=BackgroundObservation.SAFE_OBSERVED || sample==null) {
                    CompareWork.pause()
                    val why=safetyRestrictionReason(policy,sample,now)
                    if(safety!=lastSafety || why!=lastWhy) AndroidBackground.record(this,policy,sample,run)
                    lastWhy=why
                    if(lastSafety==BackgroundObservation.SAFE_OBSERVED && active()) {
                        AndroidNativeTurn.reportSafetyLost(this,policy)
                    }
                    if(lastSafety==BackgroundObservation.SAFE_OBSERVED)waitingForSafetyChange=false
                    lastSafety=safety
                    if((sample?.thermalWaitMs ?: 0)==0L)NodeWake.letGo() // a phone that is only watched is held awake until that is done
                    // Local safety evidence only, no network polling while blocked.
                    waitWhileActive(1000L);continue
                }
                // Allowed again: the Hub hears of it at once, but not more than once a minute.
                if(lastSafety!=null && lastSafety!=safety) {
                    askAt=minOf(askAt,askedAt+60_000L)
                    if(askAt>SystemClock.elapsedRealtime()) AndroidBackground.updateTurnState(this,policy,run,NodeUiState.WAITING)
                }
                lastSafety=safety
                // Known stopped/unavailable qualification: keep service visible
                // but do not start a new turn on the idle clock. Only a real
                // transition out of the safe state and back (or explicit
                // owner Stop/Start) permits a fresh attempt. Uncertain child
                // outcomes still stop the runner and require reconciliation.
                if(waitingForSafetyChange){CompareWork.pause();NodeWake.letGo();waitWhileActive(1000L);continue}
                val left=askAt-SystemClock.elapsedRealtime()
                if(left>0 && !UpdateStore.stopsThis(this)) {
                    // A normal idle wait can yield. Never skip retry backoff or interrupt a file.
                    if (mayCompare && failedLooks == 0 && PhoneJobs.requests.requested()) {
                        NodeWake.hold(this)
                        askLists()
                        continue // time, limits or the running version may have changed
                    }
                    between(left)
                    continue
                }
                NodeWake.hold(this)
                waitForNet()
                if(!active())continue
                UpdateJob.ensure(this)
                if(UpdateStore.stopsThis(this)) {
                    CompareWork.pause()
                    // NR-A-BACK: the Hub called this version back. It takes no work; the next version comes by itself.
                    AndroidBackground.updateTurnState(this,policy,run,NodeUiState.BLOCKED,HomeScreen.CALLED_BACK)
                    waitWhileActive(NodeWake.BLOCKED_MS);continue
                }
                // Null: a new version is being handed to Android right now; this process ends in a moment.
                val turn=try { TurnLock.take(this,60_000L) } catch (_: java.io.IOException) { AutoCloseable {} }
                if(turn==null) { waitWhileActive(5_000L);continue }
                val outcome=turn.use {
                    // The waits above take up to a minute, and a reading of the phone is good for five seconds: it is read again here.
                    val fresh=AndroidResources.read(this);val at=System.currentTimeMillis()
                    if(fresh==null || observeBackground(policy,fresh,at)!=BackgroundObservation.SAFE_OBSERVED) NativeTurnOutcome.NOT_NOW
                    else {
                        AndroidBackground.record(this,policy,fresh,run)
                        AndroidNativeTurn.runNativeTurnOnce(this,policy,fresh,at,run)
                    }
                }
                failedLooks=if(outcome==NativeTurnOutcome.LOOK_AGAIN) minOf(failedLooks+1,5) else 0
                if(outcome==NativeTurnOutcome.IDLE || outcome==NativeTurnOutcome.SUBMITTED) {
                    AndroidBackground.noteAnswer(this)
                    if(active()) runCatching { CompareWork.tell(this) }.onFailure { android.util.Log.w("AegisNode","work note: ${it.javaClass.simpleName}") }
                    if(active()) runCatching { OwnRunWork.ask(this) { active() } }.onFailure { android.util.Log.w("AegisNode","own run: ${it.javaClass.simpleName}") }
                    askLists()
                }
                // The Hub knows this Node no more: a project's files do not stay on the phone (PT-HUB-ONLY).
                if(AndroidNativeTurn.refusedByHub) runCatching { PhoneJobs.started(); TestsStore.drop(this);OwnRunWork.drop(this) }
                askedAt=SystemClock.elapsedRealtime()
                mayCompare=(outcome==NativeTurnOutcome.IDLE || outcome==NativeTurnOutcome.LOOK_AGAIN) && !AndroidNativeTurn.refusedByHub
                when(outcome) {
                    NativeTurnOutcome.SUBMITTED -> idleMs=60_000L
                    NativeTurnOutcome.IDLE -> {
                        if(active())SeeLooks.ifDue(this) { looksEnd(true) }
                        askAt=SystemClock.elapsedRealtime()+idleMs
                        idleMs=if(idleMs==60_000L)120_000L else if(idleMs==120_000L)240_000L else 300_000L
                    }
                    NativeTurnOutcome.WAIT_FOR_SAFETY_CHANGE -> {waitingForSafetyChange=true;waitWhileActive(1000L)}
                    NativeTurnOutcome.LOOK_AGAIN -> {
                        val pause=TurnDiagnostics.pauseMs(failedLooks)
                        if(active())AndroidBackground.note("resting",NodeTerminalLevel.WAIT,"next look in ${pause/60_000L} min")
                        askAt=SystemClock.elapsedRealtime()+pause
                    }
                    // The next round reads the phone and says what it waits for.
                    NativeTurnOutcome.NOT_NOW -> waitWhileActive(1000L)
                    NativeTurnOutcome.REFUSED -> {failure="Turn refused or uncertain; reconcile before restart";break}
                }
            }
        } catch (_: Exception) { failure="Runtime stopped; reconcile before restart" }
        finally {
            SeeLooks.forget()
            runCatching { OwnRunWork.drop(this) }
            CompareWork.pause()
            NodeWake.quiet(this)
            // Serialize teardown with Activity Start on the main thread;
            // don't let a new runner race an old service instance's stopSelf.
            Handler(Looper.getMainLooper()).post {
                AndroidBackground.turns.release(run)
                token=null
                stopSelf(startId)
                AndroidBackground.serviceFinished(this,policy,failure)
            }
        }
    }
    override fun onDestroy() {
        token?.let { AndroidBackground.turns.stop(it) }
        super.onDestroy()
    }
}

internal object AndroidNativeTurn {
    /** The last turn ended because the Hub does not let this Node work. */
    @Volatile var refusedByHub = false; private set
    /** No new timer, network request or ledger open on stable unsafe state.
     * Reuse the existing local safety transition and the verified node seal. */
    fun reportSafetyLost(c:Context,policy:BackgroundPolicy) {
        runCatching {
            val slot=java.io.File(c.noBackupFilesDir,"aegis-enrollment-v1/node_id")
            check(slot.isFile && slot.length() in 1L..64L)
            val node=slot.readText(Charsets.UTF_8).trim()
            check(node.matches(Regex("nod_[0-9a-f]{16}")))
            val vault=AndroidEnrollmentVault(c,node)
            AndroidCapacityReporter.safetyLost(vault,AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN),
                policy.generation,System.currentTimeMillis())
        }
    }
    fun runNativeTurnOnce(
        c: Context,
        policy: BackgroundPolicy,
        sample: AndroidResourceSample,
        now: Long,
        stop: AtomicBoolean
    ): NativeTurnOutcome {
        var wake: PowerManager.WakeLock? = null
        var stage="Local vault"
        fun refuse(reason: String): NativeTurnOutcome {
            AndroidBackground.updateTurnState(c,policy,stop,NodeUiState.BLOCKED,reason)
            return NativeTurnOutcome.REFUSED
        }
        try {
            val nodeId = AndroidEnrollmentVault.loadOrCreateNodeId(c)
            val vault = AndroidEnrollmentVault(c, nodeId)
            if (!vault.hasExistingNode() || !vault.hasAgentCredential()) {
                AndroidBackground.updateTurnState(c, policy, stop, NodeUiState.BLOCKED, "Enrollment incomplete")
                return NativeTurnOutcome.REFUSED
            }
            stage="Enrollment metadata"
            val metaFile = java.io.File(c.noBackupFilesDir, "aegis-enrollment-v1/meta.json")
            if (!metaFile.isFile) {
                AndroidBackground.updateTurnState(c, policy, stop, NodeUiState.BLOCKED, "Missing owner/agent binding")
                return NativeTurnOutcome.REFUSED
            }
            val meta = org.json.JSONObject(metaFile.readText(Charsets.UTF_8))
            val ownerId = meta.optString("owner_id", "")
            val agentId = meta.optString("agent_id", "")
            val effectiveNodeId = meta.optString("node_id", "").ifEmpty { nodeId }
            if (!ownerId.startsWith("own_") || !agentId.startsWith("agt_") || !effectiveNodeId.startsWith("nod_")) return refuse("Enrollment metadata invalid")
            stage="Device key / native host"
            val transport = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN)
            transport.onJobSelected = { id, title ->
                AndroidBackground.noteSelectedJob(c, policy, stop, id, title)
            }
            // Recheck real device signals during the native worker, not merely
            // the policy generation. Bound OS sampling to avoid a 10ms Binder loop.
            var lastSample = sample
            var lastSampleAt = 0L // the store and the key were opened since that reading: the first question reads again
            fun permitted(): Boolean {
                return if (stop.get() || AndroidBackground.current(c) != policy) { android.util.Log.i("AegisNode","not permitted: stopped or limits changed"); false }
                else {
                    val tick = android.os.SystemClock.elapsedRealtime()
                    if (tick < lastSampleAt || tick - lastSampleAt >= 250) {
                        val fresh = AndroidResources.read(c)
                        lastSampleAt = tick
                        if (fresh != null) lastSample = fresh
                        else lastSample = lastSample.copy(thermalSafe = false, thermalMode = ThermalMode.UNAVAILABLE, thermalDuty = 0)
                    }
                    policy.permits(lastSample, System.currentTimeMillis()).also { if (!it) android.util.Log.i("AegisNode",
                        "not permitted: age=${System.currentTimeMillis()-lastSample.observedAtMs} thermal=${lastSample.thermalMode}/${lastSample.thermalDuty}/${lastSample.thermalSafe}") }
                }
            }
            var heldAt = 0L
            var workStarted: (() -> Unit)? = null
            val host = AndroidEnrollmentHost(vault, transport, thermalDuty = {
                if (!permitted()) 0 else {
                    AndroidResources.work()
                    runCatching { workStarted?.invoke() }
                    // Called only by native probe/worker path, not idle discovery.
                    // Held a minute ahead for as long as the work asks: until version 6 the hold ended after one minute, and the work with it.
                    val tick = android.os.SystemClock.elapsedRealtime()
                    if (wake==null || tick-heldAt>=20_000L) {
                        val w=wake ?: c.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"aegis.node:worker").apply { setReferenceCounted(false) }
                        wake=w;w.acquire(60_000L);heldAt=tick
                    }
                    lastSample.thermalDuty
                }
            }, stopClear = { permitted() })
            workStarted = {
                if (transport.claimAsked) {
                    workStarted = null
                    AndroidBackground.updateTurnState(c, policy, stop, NodeUiState.RUNNING, missionName = transport.lastJobId,
                        startedMs = System.currentTimeMillis(), jobId = transport.lastJobId)
                    transport.lastJobId?.let { AndroidBackground.noteSelectedJob(c, policy, stop, it, transport.lastJobTitle) }
                }
            }
            stage="Local CPU policy / request"
            val claimKey = "wake_" + java.util.UUID.randomUUID().toString().replace("-", "").take(16)
            val allocatedCpuUs = ContinuousAllocation.accountingEnvelopeUs(AndroidBackground.currentCpuMinutes(c))
                ?: return refuse("Invalid CPU allowance")
            if (allocatedCpuUs == 0L) {
                AndroidBackground.updateTurnState(c,policy,stop,NodeUiState.BLOCKED,"Owner CPU allowance is zero")
                return NativeTurnOutcome.REFUSED
            }
            val dayStartMs = (now / 86_400_000L) * 86_400_000L
            val dayEndMs = dayStartMs + 86_400_000L
            // Compatibility wire name, no artificial per-wake allocation.
            // The provider still qualifies the exact finite fixed workload.
            val perWakeCpuUs = allocatedCpuUs
            val workerMemoryBytes = (policy.minimumFreeMemory.coerceAtMost(128L * 1024L * 1024L)).coerceAtLeast(16L * 1024L * 1024L)
            val firstCheck = !AndroidBackground.firstCheckDone(c)
            // record() already shows CHECKING. RUNNING is written when the worker starts, not before a job exists.
            val req = org.json.JSONObject()
                .put("origin", ConnectCodeParser.HUB_ORIGIN)
                .put("store_dir", vault.cpuStoreDir().absolutePath)
                .put("native_dir", c.applicationInfo.nativeLibraryDir)
                .put("owner_id", ownerId)
                .put("agent_id", agentId)
                .put("node_id", effectiveNodeId)
                .put("pinned_issue", org.json.JSONObject.NULL)
                .put("claim_key", claimKey)
                .put("consent_age_ms", 60_000L)
                .put("status_age_ms", 60_000L)
                .put("memory_bytes", workerMemoryBytes)
                .put("diagnostic_budget_cpu_us", 4_000_000L)
                .put("per_wake_cpu_us", perWakeCpuUs)
                .put("per_day_cpu_us", allocatedCpuUs)
                .put("owner_policy_generation", policy.generation)
                .put("day_start_ms", dayStartMs)
                .put("day_end_ms", dayEndMs)
                .put("consent_checked_at_ms", sample.observedAtMs)
                .put("consent_expires_at_ms", now + 300_000L)
                .put("first_check", firstCheck)
                .toString()
                .toByteArray(Charsets.UTF_8)
            // The check computes for a few seconds; a sleeping phone would let it run out of time.
            if (firstCheck) wake=c.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"aegis.node:check")
                .apply { setReferenceCounted(false); acquire(60_000L) }
            stage="Native entry / local safety"
            val rc = host.runBackgroundTurn(req)
            refusedByHub = rc == -39 || (TurnDiagnostics.looksAgain(rc) && transport.refusedByHub)
            host.firstCheckCpuUs?.let { AndroidBackground.noteFirstCheck(c, it) }
            return when (rc) {
                0 -> {
                    val measured = host.completedCpuUs
                    // Never invent usage. The native durable ledger remains
                    // authoritative even if this display update is unavailable.
                    AndroidBackground.updateTurnState(
                        c, policy, stop,
                        if (measured != null) NodeUiState.SUBMITTED else NodeUiState.BLOCKED,
                        blockedReason = if (measured == null) "Submitted; CPU display unavailable" else null,
                        cpuUsedUs = measured ?: 0L,
                        incrementMission = true,
                        jobId = transport.lastJobId,
                        jobTitle = transport.lastJobTitle
                    )
                    if (measured!=null) NativeTurnOutcome.SUBMITTED else NativeTurnOutcome.REFUSED
                }
                1 -> {
                    AndroidBackground.updateTurnState(c,policy,stop,NodeUiState.WAITING,
                        blockedReason=host.eligibilityReasons.takeIf{it.isNotEmpty()}?.joinToString("; "),
                        cpuUsedUs=host.firstCheckCpuUs ?: 0L)
                    NativeTurnOutcome.IDLE
                }
                2 -> {
                    // Exact proven stop, not a lost or ambiguous mutation.
                    // Rust still fences the original unexpired lease/debit.
                    AndroidBackground.updateTurnState(c,policy,stop,NodeUiState.WAITING,
                        blockedReason=(listOfNotNull(host.workerDiagnostic?.takeIf{it.phase==4}?.text())+host.eligibilityReasons).takeIf{it.isNotEmpty()}?.joinToString("; "))
                    NativeTurnOutcome.IDLE
                }
                -18 -> {
                    val detail=host.workerDiagnostic
                    val message=(listOf(detail?.text() ?: TurnDiagnostics.failure(rc,host.callbackFailure))+
                        host.eligibilityReasons).distinct().joinToString("; ")
                    if(detail!=null && !detail.uncertain) {
                        AndroidBackground.updateTurnState(c,policy,stop,NodeUiState.BLOCKED,
                            "$message; existing data preserved")
                        NativeTurnOutcome.WAIT_FOR_SAFETY_CHANGE
                    } else refuse(message)
                }
                TurnDiagnostics.LIMITS -> if (permitted()) {
                    refuse(TurnDiagnostics.failure(rc,host.callbackFailure));NativeTurnOutcome.LOOK_AGAIN
                } else NativeTurnOutcome.NOT_NOW
                else -> {
                    val refused=refuse((listOf(TurnDiagnostics.failure(rc,host.callbackFailure))+host.eligibilityReasons).distinct().joinToString("; "))
                    if (TurnDiagnostics.looksAgain(rc)) NativeTurnOutcome.LOOK_AGAIN else refused
                }
            }
        } catch (_: NotPermittedNow) {
            return NativeTurnOutcome.NOT_NOW
        } catch (e: Exception) {
            android.util.Log.i("AegisNode","turn ended at $stage: ${e.javaClass.simpleName}") // the kind alone, never its words
            return refuse("$stage refused; existing data preserved")
        } catch (_: LinkageError) {
            return refuse("Native entry unavailable; existing data preserved")
        } finally {
            runCatching { wake?.let { if (it.isHeld) it.release() } }
        }
    }
}
