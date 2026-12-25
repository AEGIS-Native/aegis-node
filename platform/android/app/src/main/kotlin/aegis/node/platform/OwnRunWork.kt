package aegis.node.platform

import android.content.Context
import android.os.SystemClock
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * The phone's half of own runs (own-runs-v1 section 7): it asks once an hour, takes one run, fetches the bundle, runs its test files in the cage one after
 * another and returns the record. Called by the Node's own loop alone, so private code and other work are never at work at the same time (OW-APART).
 * The owner's Stop ends it without a further word; the bundle is deleted after every end.
 */
internal object OwnRunWork {
    private var lookAt = 0L
    private var held: OwnRun? = null
    private var aliveAt = 0L
    private var takenAt = 0L

    private fun dir(c: Context) = File(c.noBackupFilesDir, "own")
    private fun bundle(c: Context) = File(dir(c).apply { mkdirs() }, "bundle.gz")
    fun drop(c: Context) { held = null; dir(c).deleteRecursively() }
    fun pending() = held != null
    /** Whether the owner's yes stands on the Hub, as the last `run.take` said it; null: not heard yet. */
    fun allowed(c: Context): Boolean? = c.getSharedPreferences("own", Context.MODE_PRIVATE).let { if (it.contains("allowed")) it.getBoolean("allowed", false) else null }

    private fun call(c: Context, verb: String, payload: String, key: String = "req_" + UUID.randomUUID()) = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN).ownRun(c, verb, payload, key)
    private fun about(askId: String) = "{\"ask_id\":${OwnPlan.quote(askId)}"
    private fun data(a: OwnAnswer): JSONObject? = if (a.status !in 200..299) null else runCatching { JSONObject(a.body.toString(Charsets.UTF_8)).takeIf { it.getString("status") == "OK" }?.getJSONObject("data") }.getOrNull()
    private fun version(c: Context) = c.packageManager.getPackageInfo(c.packageName, 0).versionName ?: "0"

    /** False once the owner pressed Stop. */
    private fun rest(ms: Long, on: () -> Boolean): Boolean {
        val end = SystemClock.elapsedRealtime() + ms
        while (on() && SystemClock.elapsedRealtime() < end) Thread.sleep(500L)
        return on()
    }

    /** Beside the Node's question to the Hub. Without the owner's yes on the Hub the answer is no run, and the Node asks again an hour later. */
    fun ask(c: Context, on: () -> Boolean) {
        if (held != null || !on() || !SettingsStore(c).startTextIsRead() || !AndroidBackground.firstCheckDone(c)) return
        val now = SystemClock.elapsedRealtime(); if (lookAt != 0L && now < lookAt) return
        lookAt = now + OwnPlan.LOOK_MS
        dir(c).deleteRecursively() // what a crash or a restart left
        val answer = call(c, "run.take", "{\"can\":[\"${OwnPlan.KIND}\"]}")
        // A refused key or Node: nothing is kept, and no yes is shown.
        if (OwnPlan.refused(answer.status)) { drop(c); c.getSharedPreferences("own", Context.MODE_PRIVATE).edit().remove("allowed").apply(); return }
        val said = data(answer) ?: return
        if (said.has("allowed")) c.getSharedPreferences("own", Context.MODE_PRIVATE).edit().putBoolean("allowed", said.optBoolean("allowed")).apply()
        val taken = said.optJSONObject("ask") ?: return
        if (taken.optString("kind") != OwnPlan.KIND || !on()) return
        val id = taken.getString("ask_id"); val input = taken.getString("input_sha256")
        val started = System.currentTimeMillis(); takenAt = SystemClock.elapsedRealtime(); aliveAt = takenAt
        fun unrun(outcome: String, reason: String) = send(c, id, OwnRun.unrun(id, input, version(c), outcome, reason, started, System.currentTimeMillis()), on)
        var keep = false
        try {
            var bytes: ByteArray? = null
            for (attempt in 1..3) {
                if (!on()) return
                val a = runCatching { call(c, "run.code", about(id) + "}") }.getOrNull()
                val right = a?.sha256 != null && OwnPlan.sha256(a.body) == a.sha256
                when (OwnPlan.code(a?.status, right, a?.body?.takeIf { a.status >= 400 }?.toString(Charsets.UTF_8).orEmpty())) {
                    OwnPlan.Code.TAKE -> bytes = a!!.body
                    OwnPlan.Code.AGAIN -> if (attempt < 3 && !rest(OwnPlan.AGAIN_MS, on)) return
                    OwnPlan.Code.NOT_OURS -> return
                    OwnPlan.Code.NO_COMMIT -> { unrun("NOT_STARTED", "COMMIT_NOT_FOUND"); return }
                    OwnPlan.Code.TOO_LARGE -> { unrun("NOT_STARTED", "REPOSITORY_TOO_LARGE"); return }
                }
                if (bytes != null) break
            }
            if (!on()) return
            val got = bytes ?: run { unrun("MACHINE_FAILED", "FETCH_FAILED"); return }
            if (got.size > OwnBundle.MOST_PACKED) { unrun("NOT_STARTED", "REPOSITORY_TOO_LARGE"); return }
            bundle(c).writeBytes(got)
            val listed = Cage.list(c, bundle(c))
            val tests = listed?.first
            if (tests == null) {
                if (listed == null) unrun("MACHINE_FAILED", "CAGE_FAILED") else unrun("NOT_STARTED", OwnPlan.reason(listed.second))
                return
            }
            if (!on()) return
            held = OwnRun(id, input, tests, started); keep = true
            AndroidBackground.note("tests", NodeTerminalLevel.INFO, c.getString(R.string.own_run_came, tests.size))
        } finally { if (!keep) drop(c) }
    }

    /** The record, under one key however often it is sent. After Stop nothing is sent. */
    private fun send(c: Context, askId: String, record: String, on: () -> Boolean) {
        val key = "req_" + UUID.randomUUID()
        var again = 0
        for (attempt in 1..4) {
            if (!on()) return
            val a = runCatching { call(c, "run.return", "{\"record\":$record}", key) }.getOrNull()
            if (a != null && a.status in 400..499 && a.status != 429) { android.util.Log.w("AegisNode", "own run $askId: the record was refused (${a.status})"); return }
            val said = a?.let(::data)
            if (said != null) {
                if (said.optBoolean("kept") || !said.optBoolean("again") || ++again > 1) { android.util.Log.i("AegisNode", "own run $askId: returned ${said.optBoolean("kept")}"); return }
            } else if (attempt < 4 && !rest(20_000L, on)) return
        }
    }

    /** False: the Hub says the run is not this phone's any more, or refuses its key: the Commander removed the phone or took the yes back. */
    private fun alive(c: Context, run: OwnRun): Boolean {
        val now = SystemClock.elapsedRealtime(); if (now - aliveAt < OwnPlan.ALIVE_MS) return true
        aliveAt = now
        val answer = runCatching { call(c, "run.alive", about(run.askId) + ",\"log_tail\":\"\"}") }.getOrNull()
        return OwnPlan.goesOn(answer?.status, answer?.let(::data)?.optBoolean("go_on", true))
    }

    /**
     * The whole run. `clear` is the Node's own word on heat, battery and limits, asked ten times a second while a file runs; `on` is false once the owner
     * pressed Stop, and then nothing more is said to the Hub. `leaving`: a new version waits; the run is left and the Hub counts it as lost.
     */
    fun drive(c: Context, memoryMb: Int, on: () -> Boolean, leaving: () -> Boolean, clear: () -> Boolean) {
        var run = held ?: return
        var over = true // a run is dropped after every end; only a look that the owner pressed for leaves it for the next turn
        try {
            while (true) {
                if (!on() || leaving()) return
                if (!alive(c, run)) return
                val file = run.next()
                if (file == null || SystemClock.elapsedRealtime() - takenAt > OwnPlan.TAKE_MS) break
                if (!clear()) { if (SeeLooks.wanted) { over = false; return }; Thread.sleep(5_000L); continue } // resting: the run waits, within the take's time
                val result = Cage.run(c, run.tests[file], bundle(c), memoryMb, true) { clear() }
                AndroidBackground.addCpu(c, result.cpuMs * 1000)
                if (!on()) return
                run = run.ended(file, result); held = run
            }
            if (run.lines.isEmpty() && run.next() != null) return // the phone rested the take's whole time: nothing ran, and the Hub counts it as lost
            send(c, run.askId, run.record(version(c), System.currentTimeMillis()), on)
            val right = run.lines.values.count { it.end == CageEnd.ENDED && it.code == 0 }
            AndroidBackground.noteWork("dev", NodeTerminalLevel.INFO, c.getString(R.string.own_run_done, right, run.tests.size))
        } catch (e: Exception) { android.util.Log.w("AegisNode", "own run: ${e.javaClass.simpleName}")
        } finally { if (over) drop(c) }
    }
}
