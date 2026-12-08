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
    private const val PERIOD_MS = 15L * 60 * 1000
    private val lock = Any()
    private fun prefs(c: Context) = c.getSharedPreferences("background-observation-v1", Context.MODE_PRIVATE)
    private fun scheduler(c: Context) = c.getSystemService(JobScheduler::class.java)
    private fun read(c: Context): BackgroundPolicy? {
        val p = prefs(c)
        if (!p.getBoolean("enabled", false)) return null
        return BackgroundPolicy(p.getLong("generation",0),p.getInt("battery",-1),
            p.getBoolean("charging",true),p.getBoolean("saver",false),p.getLong("memory",0))
            .takeIf { it.valid() }
    }
    fun current(c: Context): BackgroundPolicy? = synchronized(lock) { read(c) }

    /** Explicit UI consent; no defaults or automatic enable after install.
     * Schedule persisted work only after durable policy write succeeds. */
    fun enable(c: Context, battery: Int, charging: Boolean, saver: Boolean, memory: Long): Boolean = synchronized(lock) {
        val p = prefs(c)
        val old = p.getLong("generation",0)
        if (old < 0 || old >= Long.MAX_VALUE - 1) return@synchronized false
        val policy = BackgroundPolicy(old + 1,battery,charging,saver,memory)
        if (!policy.valid()) return@synchronized false
        if (!p.edit().putBoolean("enabled",true).putLong("generation",policy.generation)
                .putInt("battery",battery).putBoolean("charging",charging)
                .putBoolean("saver",saver).putLong("memory",memory)
                .remove("last_time").remove("last_result").remove("count").commit()) return@synchronized false
        val job = JobInfo.Builder(JOB,ComponentName(c,NodeObservationJob::class.java))
            .setPersisted(true).setPeriodic(PERIOD_MS)
            .setRequiresBatteryNotLow(true).setRequiresCharging(charging)
            .build()
        val scheduled = try { scheduler(c)?.schedule(job) == JobScheduler.RESULT_SUCCESS } catch (_: Exception) { false }
        if (!scheduled) {
            // Disable before returning; never treat an unscheduled job as active.
            p.edit().putBoolean("enabled",false).commit()
            scheduler(c)?.cancel(JOB)
        }
        scheduled
    }
    fun pause(c: Context): Boolean = synchronized(lock) {
        val committed = prefs(c).edit().putBoolean("enabled",false).commit()
        scheduler(c)?.cancel(JOB)
        committed
    }
    fun record(c: Context, expected: BackgroundPolicy, sample: AndroidResourceSample?, stopped: AtomicBoolean) = synchronized(lock) {
        if (stopped.get() || read(c) != expected) return@synchronized
        val now = System.currentTimeMillis()
        val p = prefs(c)
        val last = p.getLong("last_time",0)
        if (now <= last || now <= 0) return@synchronized
        val count = p.getLong("count",0).coerceIn(0,Long.MAX_VALUE-1)
        val observation = observeBackground(expected,sample,now)
        // Bounded aggregate only. No observation history, identity, task or secret.
        p.edit().putLong("last_time",now).putString("last_result",observation.name)
            .putLong("count",count+1).commit()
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
            if (!vault.hasExistingNode() || !vault.hasAgentCredential()) return
            val metaFile = java.io.File(c.noBackupFilesDir, "aegis-enrollment-v1/meta.json")
            if (!metaFile.isFile) return
            val meta = org.json.JSONObject(metaFile.readText(Charsets.UTF_8))
            val ownerId = meta.optString("owner_id", "")
            val agentId = meta.optString("agent_id", "")
            if (!ownerId.startsWith("own_") || !agentId.startsWith("agt_")) return
            val transport = AndroidConnectEnrollment(ConnectCodeParser.STAGING_ORIGIN)
            val host = AndroidEnrollmentHost(vault, transport) {
                !stop.get() && AndroidBackground.current(c) == policy
            }
            val req = org.json.JSONObject()
                .put("origin", ConnectCodeParser.STAGING_ORIGIN)
                .put("store_dir", vault.cpuStoreDir().absolutePath)
                .put("owner_id", ownerId)
                .put("agent_id", agentId)
                .put("node_id", nodeId)
                .put("pinned_issue", org.json.JSONObject.NULL)
                .put("claim_key", "wake_" + java.util.UUID.randomUUID().toString().replace("-", "").take(16))
                .put("consent_age_ms", 60_000L)
                .put("status_age_ms", 60_000L)
                .put("max_cpu_us", 1_000_000L)
                .put("consent_checked_at_ms", sample.observedAtMs)
                .put("consent_expires_at_ms", now + 300_000L)
                .put("idle_cpu_us", 1_000_000L)
                .put("enforced_cpu_us", 1_000_000L)
                .toString()
                .toByteArray(Charsets.UTF_8)
            host.runBackgroundTurn(req)
        } catch (_: Exception) {
            // Fail closed on any refusal, pause, or network error; never retry in same wake.
        }
    }
}
