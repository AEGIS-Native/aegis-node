package aegis.node.platform

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.zip.GZIPInputStream

/** The bundle of this phone and how far it is: `list`, `bundle.tar` and `state` in the app's own folder, which Android does not back up (PT-HUB-ONLY). */
internal object TestsStore {
    private var list: TestsList? = null
    private var state: TestsState? = null
    private var read = false
    private fun dir(c: Context) = File(c.noBackupFilesDir, "tests")
    fun tar(c: Context) = File(dir(c), "bundle.tar")
    fun part(c: Context) = File(dir(c).apply { mkdirs() }, "bundle.part")
    @Synchronized fun list(c: Context): TestsList? { load(c); return list }
    @Synchronized fun state(c: Context): TestsState { load(c); return state!! }
    private fun load(c: Context) {
        if (read) return
        list = runCatching { TestsList.parse(File(dir(c), "list").readText()) }.getOrNull()?.takeIf { it.canRestore(tar(c).isFile) }
        state = (runCatching { TestsState.parse(File(dir(c), "state").readText()) }.getOrNull() ?: TestsState()).forBundle(list?.progressKey ?: "", app(c)); read = true
    }
    fun app(c: Context): Long = c.packageManager.getPackageInfo(c.packageName, 0).longVersionCode
    private fun write(c: Context, name: String, text: String) {
        val new = File(dir(c).apply { mkdirs() }, "$name.new"); FileOutputStream(new).use { it.write(text.toByteArray()); it.fd.sync() }
        Files.move(new.toPath(), File(dir(c), name).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }
    @Synchronized fun change(c: Context, next: (TestsState) -> TestsState) { load(c); val s = next(state!!); if (s != state) { write(c, "state", s.text()); state = s } }
    /** The archive lies there whole before the list that names it. */
    @Synchronized fun take(c: Context, new: TestsList): Boolean {
        File(dir(c), "list").delete(); check(File(dir(c), "bundle.open").renameTo(tar(c))); write(c, "list", new.text())
        list = new; read = true; state = (state ?: TestsState()).forBundle(new.progressKey, app(c)).also { write(c, "state", it.text()) }
        return true
    }
    /** The Hub names (or renames) the mission these files belong to; the files stay. */
    @Synchronized fun mission(c: Context, m: CompareMission?) {
        val l = list(c) ?: return; if (m == null || m == l.mission) return
        val next = l.copy(mission = m); write(c, "list", next.text()); list = next
    }
    /** The same bundle, said again: its mission and the numbers that are this phone's may have changed; the files stay. */
    @Synchronized fun refresh(c: Context, said: TestsList) {
        val l = list(c) ?: return
        val next = l.refreshFrom(said) ?: return
        if (next == l) return
        write(c, "list", next.text())
        list = next
        // load() performs the same reconciliation if interrupted between the two writes.
        change(c) { it.forBundle(next.progressKey, app(c)) }
    }
    /** Remember even a first empty assignment without fetching a tar. */
    @Synchronized fun remember(c: Context, next: TestsList) {
        require(next.check != null && next.mine?.isEmpty() == true)
        val old = list(c)
        if (old?.sha256 == next.sha256) { refresh(c, next); return }
        if (old != null || tar(c).exists()) drop(c)
        write(c, "list", next.text())
        list = next
        change(c) { it.forBundle(next.progressKey, app(c)) }
    }
    /** Nothing of a project stays: neither its files nor what was counted. That a cage was open on this phone is kept. */
    @Synchronized fun drop(c: Context) {
        load(c); val closed = state!!.closedApp; if (dir(c).exists()) dir(c).deleteRecursively()
        list = null; state = TestsState(app = app(c), closedApp = closed); if (closed > 0) write(c, "state", state!!.text())
    }
}

/** What a screen may say about it. */
internal data class TestsLook(val given: Boolean = false, val closed: Boolean = false, val mission: CompareMission? = null, val project: String = "", val files: Int = 0, val run: Int = 0, val right: Int = 0)

/** Test files of a project, one at a time in the cage, between two questions to the Hub (docs/design/phone-tests-v1.md). Called by the Node's own loop alone. */
internal object TestsWork {
    @Volatile var running = false; private set
    private var failed = 0
    private var troubleUntil = 0L
    @Volatile var lookAt = 0L
        private set
    fun started() { lookAt = 0L }
    private var toldAt = 0L
    private var tellNotBefore = 0L

    fun look(c: Context): TestsLook = TestsStore.list(c).let { l -> val s = TestsStore.state(c)
        TestsLook(l != null, s.closedApp > 0 && s.closedApp == s.app, l?.mission, l?.project ?: "", l?.numbers?.size ?: 0, s.lines.size, s.right) }

    /** Memory that Android would give without ending others: half of what is free, and never into the part that the owner keeps free. */
    private fun freeMb(c: Context, keepFree: Long): Long = ActivityManager.MemoryInfo().also { c.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }.let { m ->
        minOf(m.availMem / 2, m.availMem - maxOf(keepFree, m.threshold)) / 1048576L }
    /** What goes wrong in the plan (a state that cannot be read) is logged and rests this kind ten minutes; the Node goes on (ATLAS T2 on 3a861888). */
    fun next(c: Context, leftMs: Long, share: Int, keepFree: Long): TestsNext? = try { plan(c, leftMs, share, keepFree) } catch (e: Exception) {
        troubleUntil = SystemClock.elapsedRealtime() + 600_000L; android.util.Log.w("AegisNode", "tests: plan ${e.javaClass.simpleName}"); null
    }
    private fun plan(c: Context, leftMs: Long, share: Int, keepFree: Long): TestsNext =
        TestsPlan.next(TestsStore.list(c), TestsStore.state(c), SettingsStore(c).startTextIsRead(), AndroidBackground.firstCheckDone(c), leftMs, AndroidBackground.cpuLeftMs(c), share, freeMb(c, keepFree), troubleUntil - SystemClock.elapsedRealtime())

    /** One file, from the first of its walls until its process is gone. `clear` is asked ten times a second and must answer at once. */
    fun file(c: Context, next: TestsNext.File, clear: () -> Boolean) {
        // Whatever goes wrong here (a state that cannot be written, a service that Android will not bind) must never end the Node: this kind rests ten minutes (ATLAS T2 on 1077bbdd).
        try { fileRun(c, next, clear) } catch (e: Exception) {
            running = false; troubleUntil = SystemClock.elapsedRealtime() + 600_000L
            android.util.Log.w("AegisNode", "tests: ${e.javaClass.simpleName}")
        }
    }
    private fun fileRun(c: Context, next: TestsNext.File, clear: () -> Boolean) {
        val list = TestsStore.list(c) ?: return
        if (next.number !in list.numbers || list.check?.remains(System.currentTimeMillis(), TestsPlan.WHOLE_MS) == false) return
        val name = list.files[next.number]
        running = true
        val run = try { Cage.run(c, name, TestsStore.tar(c), next.memoryMb) { clear() } } finally { running = false }
        AndroidBackground.addCpu(c, run.cpuMs * 1000)
        if (TestsStore.list(c)?.progressKey != list.progressKey) return
        TestsStore.change(c) { it.ended(next.number, run) }
        if (run.end == CageEnd.ENDED) PhoneJobs.fileDone(c)
        // The last of the bundle: one row of the grid, in the person's words. What the phone saw is a hint: it says "differ", never "issue".
        TestsStore.state(c).let { s -> if (s.next(list.numbers) == null) {
            val n = s.lines.size; val odd = n - s.right
            AndroidBackground.noteWork("dev", NodeTerminalLevel.INFO, if (odd == 0) c.getString(R.string.tests_done_all, n) else c.getString(R.string.tests_done_some, n, odd)) } }
        failed = if (run.end == CageEnd.FAILED) failed + 1 else 0
        TestsPlan.troubleMs(failed).let { if (it > 0) troubleUntil = SystemClock.elapsedRealtime() + it }
        val level = if (run.end == CageEnd.ENDED && run.code == 0) NodeTerminalLevel.DONE else NodeTerminalLevel.WARN
        val how = when (run.end) {
            CageEnd.ENDED -> c.getString(R.string.file_exit, run.code)
            CageEnd.TIME -> c.getString(R.string.file_timeout)
            CageEnd.MEMORY -> c.getString(R.string.file_memory)
            CageEnd.WALL -> c.getString(R.string.file_wall)
            CageEnd.STOPPED -> c.getString(R.string.happened_stopped)
            CageEnd.OPEN -> c.getString(R.string.tests_closed)
            CageEnd.FAILED -> c.getString(R.string.file_failed)
        }
        AndroidBackground.note("tests", level, c.getString(R.string.file_elapsed, name, how, run.ms))
        if (run.why.isNotEmpty()) android.util.Log.i("AegisNode", "cage: ${run.end} ${run.why}")
    }

    /** Beside the Node's question to the Hub. A 401 or 404 keeps the ordinary deadline set before the read. */
    fun ask(c: Context, ended: () -> Boolean) {
        // Nothing is asked or fetched before the owner has read the start words (REX T1 on 24ebfd44).
        if (!SettingsStore(c).startTextIsRead()) return
        val now = SystemClock.elapsedRealtime(); if (lookAt != 0L && now < lookAt) return
        lookAt = now + TestsPlan.LOOK_MS
        val got = TestsHub.current(c) ?: run { lookAt = now + 600_000L; return } // nobody could say
        if (got.first == 404 || got.first == 401) { if (TestsStore.list(c) != null) { TestsStore.drop(c); AndroidBackground.note("tests", NodeTerminalLevel.INFO, c.getString(R.string.file_empty)) }; return }
        val previous = TestsStore.list(c)
        val wall = System.currentTimeMillis()
        val new = if (previous == null) got.second else previous.checkedRefresh(got.second, wall)
        if (new == null && previous?.check == null) return
        if (new == null || new.check?.remains(System.currentTimeMillis()) == false) {
            if (TestsStore.list(c) != null) TestsStore.drop(c)
            return
        }
        // No file of this bundle is for this phone: nothing is fetched and nothing runs.
        if (new.mine?.isEmpty() == true) {
            if (new.check != null) TestsStore.remember(c, new)
            else if (previous != null) TestsStore.drop(c)
            return
        }
        if (previous?.progressKey != new.progressKey && new.check != null) {
            tellNotBefore = 0L
            toldAt = 0L
        }
        if (previous != null && new.sha256 == previous.sha256) {
            if (previous.bytes != new.bytes) return
            if (TestsStore.tar(c).isFile) { TestsStore.refresh(c, new); return }
        }
        // Other files: what is waiting is told first, then the old ones go.
        if (previous?.check == null) tell(c, true)
        if (new.check != null) TestsStore.remember(c, new.copy(mine = emptyList()))
        else if (previous?.check != null) TestsStore.drop(c)
        val net = wifi(c) ?: run { lookAt = now + 600_000L; return }
        if (new.check == null) TestsStore.drop(c)
        if (!TestsHub.load(c, net, new) { ended() }) { TestsStore.part(c).delete(); lookAt = now + 600_000L; return }
        if (!TestsStore.take(c, new)) return
        toldAt = 0L
        AndroidBackground.note("tests", NodeTerminalLevel.INFO, c.getString(R.string.file_arrived, new.files.size, new.project))
    }
    /** The Wi-Fi that costs nothing by the byte, or null. What is loaded comes over this one alone: when it goes, the load is cut. */
    private fun wifi(c: Context): Network? { val m = c.getSystemService(ConnectivityManager::class.java); val on = m.activeNetwork ?: return null; val n = runCatching { m.getNetworkCapabilities(on) }.getOrNull() ?: return null
        return on.takeIf { n.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && n.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) } }

    fun tell(c: Context, all: Boolean = false) {
        val list = TestsStore.list(c) ?: return
        if (list.numbers.isEmpty()) return
        val now = SystemClock.elapsedRealtime(); if (now < tellNotBefore) return
        if (toldAt == 0L) toldAt = now
        while (true) {
            // A line of a file that is no longer this phone's (the Hub says other numbers now) is never sent: the Hub would refuse the whole message.
            TestsStore.state(c).waiting.filter { it.file !in list.numbers }.map(TestsLine::file).takeIf { it.isNotEmpty() }?.let { gone -> TestsStore.change(c) { it.told(gone) } }
            val s = TestsStore.state(c)
            if (s.sha256 != list.progressKey || list.check?.remains(System.currentTimeMillis()) == false) return
            val waiting = s.waiting; val left = list.shouldFlush(s, System.currentTimeMillis())
            if (!(all && waiting.isNotEmpty()) && !TestsPlan.tellNow(waiting.size, left, now - toldAt)) return
            val some = waiting.take(TestsPlan.MOST_TOLD)
            val note = JSONObject().put("v", 1).put("app", s.app).put("sha256", list.sha256).put("battery", UpdateLook.power(c).first.coerceIn(0, 100))
                .put("heat", c.getSystemService(PowerManager::class.java).currentThermalStatus.coerceIn(0, 6))
                .put("results", JSONArray(some.map { JSONObject().put("file", it.file).put("end", it.end.name).put("code", it.code).put("ms", it.ms).put("cpu_ms", it.cpuMs).put("peak_mb", it.peakMb) }))
            list.check?.let { note.put("check", JSONObject().put("id", it.id).put("round", it.round)) }
            val answer = try { AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN).tellTests(c, note) } catch (e: Exception) {
                android.util.Log.i("AegisNode", "tests: ${e.javaClass.simpleName}"); tellNotBefore = now + if (e is java.io.IOException) 600_000L else 3_600_000L; return }
            answer.optJSONObject("mission")?.let { CompareMission.of(it.optString("number"), it.optString("title"), it.optString("path")) }?.let { TestsStore.mission(c, it) }
            if (answer.optBoolean("later")) { tellNotBefore = now + 600_000L; return }
            if (answer.optBoolean("stop")) { TestsStore.drop(c); lookAt = 0L; return } // other files count now
            if (!answer.getBoolean("kept")) { tellNotBefore = now + 3_600_000L; return }
            TestsStore.change(c) { it.told(some.map(TestsLine::file)) }; toldAt = now
        }
    }
}

/** The two addresses of the Hub. The key goes to the Hub alone; the store behind it gets none. */
internal object TestsHub {
    /** The answer's number and the list, or null when nobody can say. */
    fun current(c: Context): Pair<Int, TestsList?>? {
        val key = UpdateLook.key(c) ?: return null
        return try {
            val h = UpdateLook.open("${BuildConfig.HUB_ORIGIN}/node/tests/current.json", key)
            try {
                val status = h.responseCode
                if (status == 404 || status == 401) status to null else if (status != 200) null else {
                    val text = h.inputStream.use { i -> val b = java.io.ByteArrayOutputStream(); val part = ByteArray(8192); while (true) { val n = i.read(part); if (n < 0) break; b.write(part, 0, n); if (b.size() > 524_288) return 200 to null }; b.toString("UTF-8") }
                    val o = JSONObject(text); val files = o.getJSONArray("files")
                    val check = if (o.has("check")) {
                        val raw = o.optJSONObject("check") ?: return 200 to null
                        PhoneCheck.fromWire(raw.opt("id"), raw.opt("round"), raw.opt("deadline")) ?: return 200 to null
                    } else null
                    val mine = o.optJSONArray("mine")?.let { a ->
                        (0 until a.length()).map { if (check == null) a.getInt(it) else (a.opt(it) as? Int ?: return 200 to null) }
                    }
                    if (o.opt("v") != 1) 200 to null else 200 to TestsList.of(o.getString("project"), o.getString("commit"), o.getString("sha256"), o.getLong("bytes"), (0 until files.length()).map(files::getString), o.optJSONObject("mission")?.let { CompareMission.of(it.optString("number"), it.optString("title"), it.optString("path")) }, mine, check)
                }
            } finally { h.disconnect() }
        } catch (_: java.io.IOException) { null } catch (_: org.json.JSONException) { 200 to null }
    }
    /** Loaded whole, its hash looked at, and only then opened; both in the app's own folder. */
    fun load(c: Context, on: Network, list: TestsList, ended: () -> Boolean): Boolean {
        val key = UpdateLook.key(c) ?: return false; val part = TestsStore.part(c)
        if (part.parentFile!!.usableSpace < TestsList.MOST_OPEN + list.bytes) return false
        return try {
            var h = UpdateLook.open("${BuildConfig.HUB_ORIGIN}/node/tests/${list.sha256}.tar.gz", key, on)
            val got = try {
                if (h.responseCode != 302) return false
                val next = h.getHeaderField("Location"); h.disconnect(); if (!UpdatePlan.mayFollow(next)) return false
                h = UpdateLook.open(next, null, on); if (h.responseCode != 200) return false
                h.inputStream.use { UpdateLook.copy(it, list.bytes, part) { ended() || UpdateLook.costs(c, on) } }
            } finally { h.disconnect() }
            if (got != list.sha256 || part.length() != list.bytes) return false
            val open = File(part.parentFile, "bundle.open"); var n = 0L
            GZIPInputStream(part.inputStream()).use { i -> FileOutputStream(open).use { o -> val b = ByteArray(65_536)
                while (true) { val r = i.read(b); if (r < 0) break; n += r; if (n > TestsList.MOST_OPEN || ended()) { open.delete(); return false }; o.write(b, 0, r) }; o.fd.sync() } }
            part.delete(); true
        } catch (_: java.io.IOException) { false }
    }
}
