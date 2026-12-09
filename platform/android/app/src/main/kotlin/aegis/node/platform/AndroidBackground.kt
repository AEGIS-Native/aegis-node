package aegis.node.platform

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Handler
import android.os.Looper
import java.util.concurrent.atomic.AtomicBoolean

/** One persisted OS job, no timer loop, foreground service, wake lock,
 * network request, credential creation or worker launch in this trial.
 * A future admitted mission callback must use the existing durable Rust
 * reservation and check stop/local policy on every bounded step. */
internal object AndroidBackground {
    private const val JOB = 0x414547
    const val PERIOD_MS = 15L * 60 * 1000
    const val DEFAULT_CPU_MINUTES_PER_DAY = 10
    private val lock = Any()
    private fun prefs(c: Context) = c.getSharedPreferences("background-observation-v1", Context.MODE_PRIVATE)
    private fun scheduler(c: Context) = c.getSystemService(JobScheduler::class.java)
    private fun todayKey(nowMs: Long): Long = nowMs / 86_400_000L
    private fun read(c: Context): BackgroundPolicy? {
        val p = prefs(c)
        if (!p.getBoolean("enabled", false)) return null
        return BackgroundPolicy(p.getLong("generation",0),p.getInt("battery",-1),
            p.getBoolean("charging",true),p.getBoolean("saver",false),p.getLong("memory",0))
            .takeIf { it.valid() }
    }
    fun current(c: Context): BackgroundPolicy? = synchronized(lock) { read(c) }
    fun currentCpuMinutes(c: Context): Int = synchronized(lock) {
        prefs(c).getInt("cpu_minutes", DEFAULT_CPU_MINUTES_PER_DAY).coerceIn(0, 60)
    }

    /** Explicit UI consent; no defaults or automatic enable after install.
     * Schedule persisted work only after durable policy write succeeds. */
    fun enable(
        c: Context,
        battery: Int,
        charging: Boolean,
        saver: Boolean,
        memory: Long,
        cpuMinutes: Int = DEFAULT_CPU_MINUTES_PER_DAY
    ): Boolean = synchronized(lock) {
        val p = prefs(c)
        val old = p.getLong("generation",0)
        if (old < 0 || old >= Long.MAX_VALUE - 1 || cpuMinutes !in 0..60) return@synchronized false
        val policy = BackgroundPolicy(old + 1,battery,charging,saver,memory)
        if (!policy.valid()) return@synchronized false
        if (!p.edit().putBoolean("enabled",true).putLong("generation",policy.generation)
                .putInt("battery",battery).putBoolean("charging",charging)
                .putBoolean("saver",saver).putLong("memory",memory)
                .putInt("cpu_minutes", cpuMinutes)
                .putString("ui_state", NodeUiState.WAITING.name)
                .remove("blocked_reason").remove("active_mission")
                .remove("active_started_ms").remove("active_cpu_used_us").remove("active_cpu_reserved_us")
                .remove("last_time").remove("last_result").remove("count").commit()) return@synchronized false
        val job = JobInfo.Builder(JOB,ComponentName(c,NodeObservationJob::class.java))
            .setPersisted(true).setPeriodic(PERIOD_MS)
            .setRequiresBatteryNotLow(true).setRequiresCharging(charging)
            .build()
        val scheduled = try { scheduler(c)?.schedule(job) == JobScheduler.RESULT_SUCCESS } catch (_: Exception) { false }
        if (!scheduled) {
            // Disable before returning; never treat an unscheduled job as active.
            p.edit().putBoolean("enabled",false).putString("ui_state", NodeUiState.BLOCKED.name)
                .putString("blocked_reason", "JobScheduler refused").commit()
            scheduler(c)?.cancel(JOB)
        }
        scheduled
    }
    fun pause(c: Context): Boolean = synchronized(lock) {
        val committed = prefs(c).edit().putBoolean("enabled",false)
            .putString("ui_state", NodeUiState.PAUSED.name)
            .remove("active_mission").remove("active_started_ms")
            .commit()
        scheduler(c)?.cancel(JOB)
        committed
    }
    fun updateTurnState(
        c: Context,
        state: NodeUiState,
        blockedReason: String? = null,
        missionName: String? = null,
        startedMs: Long = 0L,
        cpuUsedUs: Long = 0L,
        cpuReservedUs: Long = 0L,
        incrementMission: Boolean = false
    ) = synchronized(lock) {
        val p = prefs(c)
        val now = System.currentTimeMillis()
        val day = todayKey(now)
        val storedDay = p.getLong("day_key", -1L)
        val baseMissions = if (storedDay == day) p.getLong("missions_today", 0L) else 0L
        val baseCpu = if (storedDay == day) p.getLong("cpu_used_us_today", 0L) else 0L
        val baseWakes = if (storedDay == day) p.getLong("wakes_today", 0L) else 0L
        p.edit()
            .putLong("day_key", day)
            .putLong("wakes_today", baseWakes)
            .putLong("missions_today", baseMissions + if (incrementMission) 1L else 0L)
            .putLong("cpu_used_us_today", baseCpu + cpuUsedUs)
            .putString("ui_state", state.name)
            .apply {
                if (blockedReason != null) putString("blocked_reason", blockedReason) else remove("blocked_reason")
                if (missionName != null) putString("active_mission", missionName) else remove("active_mission")
            }
            .putLong("active_started_ms", startedMs)
            .putLong("active_cpu_used_us", cpuUsedUs)
            .putLong("active_cpu_reserved_us", cpuReservedUs)
            .commit()
    }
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
        val cpuAllowanceUs = p.getInt("cpu_minutes", DEFAULT_CPU_MINUTES_PER_DAY).coerceIn(0, 60).toLong() * 60_000_000L
        NodeLiveSnapshot(
            state = state,
            blockedReason = p.getString("blocked_reason", null),
            lastWakeMs = lastWakeMs,
            nextWakeMinutes = null,
            wakesToday = if (sameDay) p.getLong("wakes_today", 0L) else 0L,
            missionsDoneToday = if (sameDay) p.getLong("missions_today", 0L) else 0L,
            cpuUsedUsToday = if (sameDay) p.getLong("cpu_used_us_today", 0L) else 0L,
            cpuLimitUsToday = cpuAllowanceUs,
            activeMissionName = p.getString("active_mission", null),
            activeElapsedSec = elapsedSec,
            activeCpuUsedUs = p.getLong("active_cpu_used_us", 0L),
            activeCpuReservedUs = p.getLong("active_cpu_reserved_us", 0L)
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
        val wakesToday = if (p.getLong("day_key", -1L) == day) p.getLong("wakes_today", 0L) else 0L
        val observation = observeBackground(expected,sample,now)
        val nextUiState = if (observation == BackgroundObservation.SAFE_OBSERVED) NodeUiState.CHECKING else NodeUiState.BLOCKED
        val reason = if (observation == BackgroundObservation.SAFE_OBSERVED) null else observation.name.lowercase()
        // Bounded aggregate only. No observation history, identity, task or secret.
        p.edit().putLong("last_time",now).putString("last_result",observation.name)
            .putLong("count",count+1).putLong("day_key", day).putLong("wakes_today", wakesToday + 1L)
            .putString("ui_state", nextUiState.name)
            .apply { if (reason != null) putString("blocked_reason", reason) else remove("blocked_reason") }
            .commit()
    }
    fun status(c: Context): String = synchronized(lock) {
        val p = prefs(c)
        val configured = read(c)
        val pending = try { scheduler(c)?.getPendingJob(JOB) != null } catch (_: Exception) { false }
        if (configured == null) return@synchronized "Background observation: off"
        "Background observation: " + (if (pending) "scheduled (OS-controlled)" else "not scheduled") +
            "\nLast observed UTC ms: " + p.getLong("last_time",0) +
            "\nObservation: " + p.getString("last_result","not observed") +
            "\nSamples: " + p.getLong("count",0) +
            "\nMission execution: disabled; samples do not prove 24h availability"
    }
}

/** Android owns wake scheduling and reboot persistence. No retry storm.
 * Only one bounded observation per callback; never call jobFinished after
 * onStopJob. UI and service share the same app-private policy. */
class NodeObservationJob : JobService() {
    companion object { private val turns = BackgroundTurnGate() }
    private data class Run(val params: JobParameters,val stop: AtomicBoolean)
    private var active: Run? = null
    private val main = Handler(Looper.getMainLooper())
    override fun onStartJob(params: JobParameters): Boolean {
        val policy = AndroidBackground.current(this) ?: return false
        if (active != null) return false
        val token = turns.acquire() ?: return false
        val run = Run(params,token)
        active = run
        try { Thread({
            try {
                if (!run.stop.get()) {
                    val sample = AndroidResources.read(this)
                    AndroidBackground.record(this,policy,sample,run.stop)
                    val now = System.currentTimeMillis()
                    if (!run.stop.get() && AndroidBackground.current(this) == policy &&
                        observeBackground(policy, sample, now) == BackgroundObservation.SAFE_OBSERVED &&
                        sample != null) {
                        runNativeTurnOnce(this, policy, sample, now, run.stop)
                    }
                }
            } finally {
                // Future worker integration must finish stop/reap before
                // leaving this runner. onStopJob never releases this slot.
                turns.release(run.stop)
                main.post {
                    if (active === run) {
                        active = null
                        if (!run.stop.get()) jobFinished(run.params,false)
                    }
                }
            }
        },"aegis-node-observation").start() } catch (_: Exception) {
            active = null
            turns.release(run.stop)
            return false
        }
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean {
        active?.takeIf { it.params === params || it.params.jobId == params.jobId }?.let {
            turns.stop(it.stop)
            active = null
        }
        // Periodic policy controls next lawful wake; no immediate retry.
        return false
    }
    override fun onDestroy() {
        active?.let { turns.stop(it.stop) }
        active = null
        super.onDestroy()
    }

    private fun runNativeTurnOnce(
        c: Context,
        policy: BackgroundPolicy,
        sample: AndroidResourceSample,
        now: Long,
        stop: AtomicBoolean
    ) {
        try {
            val nodeId = AndroidEnrollmentVault.loadOrCreateNodeId(c)
            val vault = AndroidEnrollmentVault(c, nodeId)
            if (!vault.hasExistingNode() || !vault.hasAgentCredential()) {
                AndroidBackground.updateTurnState(c, NodeUiState.BLOCKED, "Enrollment incomplete")
                return
            }
            val metaFile = java.io.File(c.noBackupFilesDir, "aegis-enrollment-v1/meta.json")
            if (!metaFile.isFile) {
                AndroidBackground.updateTurnState(c, NodeUiState.BLOCKED, "Missing owner/agent binding")
                return
            }
            val meta = org.json.JSONObject(metaFile.readText(Charsets.UTF_8))
            val ownerId = meta.optString("owner_id", "")
            val agentId = meta.optString("agent_id", "")
            val effectiveNodeId = meta.optString("node_id", "").ifEmpty { nodeId }
            if (!ownerId.startsWith("own_") || !agentId.startsWith("agt_") || !effectiveNodeId.startsWith("nod_")) return
            val transport = AndroidConnectEnrollment(ConnectCodeParser.STAGING_ORIGIN)
            // Recheck real device signals during the native worker, not merely
            // the policy generation. Bound OS sampling to avoid a 10ms Binder loop.
            var lastSample = sample
            var lastSampleAt = android.os.SystemClock.elapsedRealtime()
            fun permitted(): Boolean {
                return if (stop.get() || AndroidBackground.current(c) != policy) false
                else {
                    val tick = android.os.SystemClock.elapsedRealtime()
                    if (tick < lastSampleAt || tick - lastSampleAt >= 250) {
                        val fresh = AndroidResources.read(c)
                        lastSampleAt = tick
                        if (fresh != null) lastSample = fresh
                        else lastSample = lastSample.copy(thermalSafe = false, thermalMode = ThermalMode.UNAVAILABLE, thermalDuty = 0)
                    }
                    policy.permits(lastSample, System.currentTimeMillis())
                }
            }
            val host = AndroidEnrollmentHost(vault, transport, thermalDuty = {
                if (permitted()) lastSample.thermalDuty else 0
            }, stopClear = { permitted() })
            val claimKey = "wake_" + java.util.UUID.randomUUID().toString().replace("-", "").take(16)
            val allocatedCpuUs = AndroidBackground.currentCpuMinutes(c).toLong() * 60_000_000L
            val dayStartMs = (now / 86_400_000L) * 86_400_000L
            val dayEndMs = dayStartMs + 86_400_000L
            val perWakeCpuUs = 2_000_000L
            val workerMemoryBytes = (policy.minimumFreeMemory.coerceAtMost(128L * 1024L * 1024L)).coerceAtLeast(16L * 1024L * 1024L)
            AndroidBackground.updateTurnState(
                c,
                NodeUiState.RUNNING,
                missionName = claimKey,
                startedMs = now,
                cpuUsedUs = 0L,
                cpuReservedUs = allocatedCpuUs
            )
            val req = org.json.JSONObject()
                .put("origin", ConnectCodeParser.STAGING_ORIGIN)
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
                .put("day_start_ms", dayStartMs)
                .put("day_end_ms", dayEndMs)
                .put("consent_checked_at_ms", sample.observedAtMs)
                .put("consent_expires_at_ms", now + 300_000L)
                .toString()
                .toByteArray(Charsets.UTF_8)
            val rc = host.runBackgroundTurn(req)
            when (rc) {
                0 -> {
                    val measured = host.completedCpuUs
                    // Never invent usage. The native durable ledger remains
                    // authoritative even if this display update is unavailable.
                    AndroidBackground.updateTurnState(
                        c,
                        if (measured != null) NodeUiState.SUBMITTED else NodeUiState.BLOCKED,
                        blockedReason = if (measured == null) "Submitted; CPU display unavailable" else null,
                        cpuUsedUs = measured ?: 0L,
                        incrementMission = true
                    )
                }
                1 -> AndroidBackground.updateTurnState(c, NodeUiState.WAITING)
                else -> AndroidBackground.updateTurnState(c, NodeUiState.BLOCKED, "Turn refused")
            }
        } catch (_: Exception) {
            if (AndroidBackground.current(c) == null) {
                AndroidBackground.updateTurnState(c, NodeUiState.PAUSED)
            } else {
                AndroidBackground.updateTurnState(c, NodeUiState.WAITING)
            }
        }
    }
}
