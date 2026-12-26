package aegis.node.platform

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** One child process of COMPARE, held by this object for as long as it lives. The native side asks and tells through `operation`; an answer with a byte in it is a no. */
internal class CompareChild(private val clear: () -> Boolean, private val share: () -> Int, private val keep: (String) -> Boolean) {
    /** Processor time in microseconds, also of a child that was stopped. */
    @Volatile var usedUs = 0L; private set
    private var facts: String? = null
    fun operation(op: Int, data: ByteArray): ByteArray = when (op) {
        17 -> yes(runCatching(clear).getOrDefault(false))
        19 -> byteArrayOf((runCatching(share).getOrDefault(0).takeIf { it in listOf(25, 50, 100) } ?: 0).toByte())
        25 -> yes(runCatching { keep(String(data, Charsets.US_ASCII)) }.getOrDefault(false))
        26 -> { usedUs = java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN).long.coerceAtLeast(0); yes(true) }
        27 -> { facts = String(data, Charsets.UTF_8); yes(true) }
        else -> yes(false)
    }
    private fun yes(it: Boolean) = if (it) byteArrayOf() else byteArrayOf(1)
    private external fun run(request: ByteArray): Int
    /** 0: it ended by itself and in order; 1: it was stopped or failed, and is gone; 2: nobody can say that it is gone; -1: not understood. */
    fun start(nativeDir: String, work: CompareNext.Work): Int =
        run(JSONObject().put("native_dir", nativeDir).put("targets", work.targets).put("wall_ms", work.wallMs).toString().toByteArray())
    companion object {
        init { System.loadLibrary("aegis_node_platform_jni") }
        /** The set in this app, from the native library itself: named in one place. */
        private val info: JSONObject by lazy {
            val child = CompareChild({ false }, { 0 }, { false }); check(child.run("""{"facts":true}""".toByteArray()) == 0)
            JSONObject(checkNotNull(child.facts))
        }
        val codes: String get() = info.getString("codes")
        val set: CompareSet by lazy {
            val o = info; val t = o.getJSONArray("targets")
            CompareSet(o.getString("set"), (0 until t.length()).map { i -> t.getJSONObject(i).let { CompareTarget(it.getString("name"), it.getInt("cases"), it.getLong("end")) } })
        }
    }
}

/** One file, whole or not there. A find is on the disk before anything goes on; a count may lose the last minute. */
internal object CompareStore {
    private var state: CompareState? = null
    private fun dir(c: Context) = File(c.noBackupFilesDir, "compare").apply { mkdirs() }
    @Synchronized fun read(c: Context): CompareState = state ?: run {
        val f = File(dir(c), "state")
        val s = if (f.isFile) CompareState.parse(f.readText()) else CompareState()
        // Not ours any more: it is set aside, for a find may lie in it, and counting begins anew.
        if (s == null) runCatching { f.renameTo(File(dir(c), "state.unread")) }
        (s ?: CompareState()).also { state = it }
    }
    @Synchronized fun change(c: Context, write: Boolean, next: (CompareState) -> CompareState): CompareState {
        val s = next(read(c)); if (s == state && !write) return s
        if (write) {
            val new = File(dir(c), "state.new")
            FileOutputStream(new).use { it.write(s.text().toByteArray()); it.fd.sync() }
            Files.move(new.toPath(), File(dir(c), "state").toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }
        state = s; return s
    }
}

/** What the screen may say about it. Written by the service, in the same process. */
internal data class CompareLook(val working: Boolean = false, val rest: CompareRest? = null, val casesToday: Long = 0, val oddToday: Int = 0, val find: Boolean = false, val lastUnitAt: Long = 0,
    val mission: CompareMission? = null, val workedThisMonth: Boolean = false)

/** COMPARE between two questions to the Hub (node-compare-v1 section 1). Called by the Node's own loop alone. */
internal object CompareWork {
    @Volatile var look = CompareLook(); private set
    private var turn = 0
    private var barren = 0
    private var troubleUntil = 0L

    private fun today() = CompareState.dayOf(System.currentTimeMillis())
    /** For a screen that is opened before the service runs. */
    fun lookNow(c: Context): CompareLook = look.let { if (it.lastUnitAt > 0 || it.working) it else show(c, false, it.rest) }
    /** A Node that is off works on nothing and names nothing; what it did this month stays counted. */
    fun lookStopped(c: Context) = CompareLook(workedThisMonth = CompareStore.read(c).workedInMonthOf(today()))
    private fun show(c: Context, working: Boolean, rest: CompareRest?, unitAt: Long = look.lastUnitAt): CompareLook = CompareStore.read(c).let { s -> val d = today()
        CompareLook(working, rest, s.casesOn(d), s.oddOn(d), s.finds.isNotEmpty() || s.findsOn(d) > 0, unitAt, s.mission, s.workedInMonthOf(d)).also { look = it } }
    fun pause() { if (look.working) look = look.copy(working = false) }

    fun next(c: Context, leftMs: Long): CompareNext {
        val set = CompareChild.set; val s = CompareStore.change(c, false) { it.forSet(set.hash) }
        val n = ComparePlan.next(s, set, today(), turn, leftMs, AndroidBackground.cpuLeftMs(c), SettingsStore(c).startTextIsRead(), AndroidBackground.firstCheckDone(c),
            troubleUntil - SystemClock.elapsedRealtime())
        show(c, n is CompareNext.Work, (n as? CompareNext.Rest)?.why)
        if (n !is CompareNext.Work) return n
        // With a start of today from the Hub, the phone works on a block that the Hub can check; without, on seeds of its own drawing.
        val word = CompareStore.change(c, false) { it.opened(set, today()) }.word(set, today())
        return if (word == null) n else n.copy(targets = word)
    }
    /** One child, from its start to its end. `clear` is asked 25 times a second and must answer at once. */
    fun child(c: Context, work: CompareNext.Work, clear: () -> Boolean, share: () -> Int) {
        val set = CompareChild.set; val app = c.packageManager.getPackageInfo(c.packageName, 0).longVersionCode; var units = 0; var differed = false; var last = ""
        val before = CompareStore.read(c).casesOn(today())
        val child = CompareChild(clear, share) { line ->
            val e = CompareEvent.of(line) ?: return@CompareChild false
            val target = when (e) { is CompareEvent.Agreed -> e.target; is CompareEvent.Odd -> e.target; is CompareEvent.Proven -> e.target; is CompareEvent.Find -> e.target }
            // An odd one and a find are on the disk before the child goes on; if that fails, the child ends.
            val agreed = e is CompareEvent.Agreed || e is CompareEvent.Proven
            CompareStore.change(c, !agreed) { it.add(CompareDay(today(), set.hash), set.targets[target], e, app) }
            units++; last = set.targets[target].name; if (!agreed) differed = true
            if (!agreed) AndroidBackground.note("compare", NodeTerminalLevel.WARN, c.getString(if (e is CompareEvent.Odd) R.string.line_odd else R.string.line_differs))
            show(c, true, null, SystemClock.elapsedRealtime()); true
        }
        turn++
        val end = child.start(c.applicationInfo.nativeLibraryDir, work)
        AndroidBackground.addCpu(c, child.usedUs)
        if (units > 0) {
            // What this run added, by the counts on the disk. A day that changed under it counts from nothing.
            val total = CompareStore.read(c).casesOn(today()); val more = (total - before).coerceAtLeast(0L)
            AndroidBackground.noteWork("work", NodeTerminalLevel.INFO, c.getString(R.string.line_work, units, last, String.format(java.util.Locale.getDefault(), "%.1f", child.usedUs / 1_000_000.0)))
            if (more > 0 && !differed) AndroidBackground.noteWork("match", NodeTerminalLevel.DONE, c.getString(R.string.line_match,
                String.format(java.util.Locale.getDefault(), "%,d", more), String.format(java.util.Locale.getDefault(), "%,d", total)))
        }
        runCatching { CompareStore.change(c, true) { it } }
        // A child that was stopped by the phone's limits or by its owner is no trouble.
        barren = if (units > 0) 0 else if (end == 0 || clear()) barren + 1 else barren
        val wait = maxOf(ComparePlan.troubleMs(barren), if (end == 2) 600_000L else 0L) // no second child beside one that may live
        // A number of a block that no child gets through is met again and again: the block is left, the next one has other numbers.
        if (barren >= 3 && '@' in work.targets) CompareStore.change(c, true) { it.copy(open = null) }
        if (wait > 0) { troubleUntil = SystemClock.elapsedRealtime() + wait; AndroidBackground.note("compare", NodeTerminalLevel.WARN, c.getString(R.string.line_trouble, (wait / 60_000).toInt())) }
    }

    private var askNotBefore = 0L
    /** Beside the Node's question to the Hub: a find at once, a day when it is over. Without an answer it is kept, and tried again within the hour. */
    fun tell(c: Context) {
        val set = CompareChild.set; val app = c.packageManager.getPackageInfo(c.packageName, 0).longVersionCode; val today = today()
        var s = CompareStore.change(c, false) { it.forSet(set.hash).fresh(today, set.targets[0].name) }
        val now = SystemClock.elapsedRealtime(); if (now < askNotBefore) return
        // Each of them once in this round: one that the Hub does not take must not hold back the others.
        val asked = HashSet<Any>()
        while (true) {
            val find = s.finds.firstOrNull { it !in asked }; val day = if (find == null) s.toSend(today, asked) else null
            asked.add(find ?: day ?: return)
            val note = when {
                find != null -> JSONObject().put("v", 1).put("app", find.app).put("programs", find.set)
                    .put("find", JSONObject().put("target", find.target).put("seed", find.seed).put("answers", JSONArray(find.answers)))
                day != null -> dayNote(app, day, s.lines.getValue(day))
                else -> return
            }
            val answer = try { send(c, note, if (day != null) s.blocksFor(day) else emptyList()) } catch (e: Exception) {
                android.util.Log.i("AegisNode", "work note: ${e.javaClass.simpleName}"); askNotBefore = now + 3_600_000L
                if (e is java.io.IOException) return else continue
            }
            AndroidBackground.noteWork("hub", NodeTerminalLevel.DONE, c.getString(if (find != null) R.string.line_find else R.string.line_report))
            if (day != null) PhoneJobs.receive(c, answer)
            val worked = if (day != null && s.lines.getValue(day).values.any { it.cases > 0 }) day.day else ""
            s = CompareStore.change(c, true) { old -> heard(if (find != null) old.taken(find) else old.sent(day!!).proofHeard(proofIn(answer)), answer, (find?.set ?: day!!.set), worked) }
        }
    }
    /** A line with its blocks. A Hub that does not take them must not cost the line: then it goes without. */
    private fun send(c: Context, note: JSONObject, blocks: List<ProvenBlock>): JSONObject {
        val hub = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN)
        if (blocks.isEmpty()) return hub.noteWork(c, note)
        note.put("blocks", JSONArray(blocks.map { JSONArray().put(it.target).put(it.block).put(it.proof) }))
        return try { hub.noteWork(c, note) } catch (e: java.io.IOException) { throw e } catch (e: Exception) {
            android.util.Log.i("AegisNode", "work note with blocks: ${e.javaClass.simpleName}"); note.remove("blocks"); hub.noteWork(c, note)
        }
    }
    private fun proofIn(answer: JSONObject): ProofDay? = answer.optJSONObject("proof")?.let { ProofDay.of(it.optString("day"), it.optString("start"), it.optInt("units"), it.optInt("blocks_a_day", -1))
        // A phone that forgot its day begins behind the blocks that the Hub has: a number that was told is not taken again.
        ?.copy(next = (it.optJSONObject("kept")?.optInt("blocks") ?: 0).coerceIn(0, CompareState.MOST_BLOCK)) }
    private fun dayNote(app: Long, day: CompareDay, lines: Map<String, CompareCount>) = JSONObject().put("v", 1).put("app", app).put("programs", day.set).put("day", day.day)
        .put("lines", JSONArray(lines.map { (t, n) -> JSONObject().put("target", t).put("cases", n.cases).put("odd", n.odd.coerceAtMost(1000)) }))
    private fun heard(s: CompareState, answer: JSONObject, about: String, worked: String): CompareState {
        againMs = CompareState.againMs((answer.opt("again_s") as? Number)?.toLong())
        val done = answer.getJSONArray("done").let { a -> (0 until a.length()).map(a::getString).toSet() }
        val mission = answer.optJSONObject("mission")?.let { CompareMission.of(it.optString("number"), it.optString("title"), it.optString("path")) }
        return s.answered(done, answer.getBoolean("stop"), about, mission, worked)
    }

    /** A person opened the app: what the mission's page shows shall be what they see here. */
    @Volatile var opened = false
    private var told = CompareDay("", "") to 0L
    private var toldAt = 0L
    private var againMs = CompareState.againMs(null)
    private var todayNotBefore = 0L
    /** Today's line, between two children. The last word on a day is said by `tell` when it is over. */
    fun tellToday(c: Context) {
        val now = SystemClock.elapsedRealtime(); if (now < todayNotBefore) return
        val s = CompareStore.read(c); val day = CompareDay(today(), CompareChild.set.hash); val lines = s.lines[day] ?: return
        val cases = lines.values.sumOf { it.cases }
        // A new day has a new start: the Hub that gave one is asked soon, not after the hours that it named.
        val again = if (s.proof != null && s.proof.day != day.day) 600_000L else againMs
        if (!CompareState.todayDue(cases, if (told.first == day) told.second else 0, if (toldAt == 0L) null else now - toldAt, opened, again)) return
        val app = c.packageManager.getPackageInfo(c.packageName, 0).longVersionCode
        val answer = try { send(c, dayNote(app, day, lines), s.blocksFor(day)) } catch (e: Exception) {
            android.util.Log.i("AegisNode", "today's line: ${e.javaClass.simpleName}"); todayNotBefore = now + if (e is java.io.IOException) 600_000L else 3_600_000L; return
        }
        PhoneJobs.receive(c, answer)
        told = day to cases; toldAt = now; opened = false
        CompareStore.change(c, true) { heard(it.proofHeard(proofIn(answer)), answer, day.set, day.day) }
    }
    /** The words beside Start that say what this work does. */
}
