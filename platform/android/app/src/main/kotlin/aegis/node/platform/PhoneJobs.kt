package aegis.node.platform

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject

/** NC-JOBS. Only the foreground service owns this queue. UI reads immutable snapshots. */
internal object PhoneJobs {
    @Volatile var checkedDay: CheckedDay? = null
        private set
    private var plan = JobPlan()
    private var jobs = emptyList<PhoneJob>()
    val requests = JobRefresh()
    @Volatile private var refresh = 0L
    fun nextMinutes() = requests.minutes(now(), refresh, TestsWork.lookAt)
    fun refreshIfOpened() {
        if (requests.take()) {
            refresh = 0L
            TestsWork.started()
        }
    }

    private var retry = 0L
    private var trouble = 0L
    private var expires = 0L
    private val cursors = mutableMapOf<String, Int>()
    private var uncertainUntil = 0L
    @Volatile var current: PhoneJob? = null
        private set
    @Volatile var taken: PhoneJob? = null
        private set
    @Volatile var newUntil = 0L
        private set
    private fun prefs(c: Context) = c.getSharedPreferences("phone-jobs", Context.MODE_PRIVATE)
    private fun today() = CompareState.dayOf(System.currentTimeMillis())
    private fun now() = SystemClock.elapsedRealtime()

    // Never submit a previous enrollment's counts or improvement under a new key.
    fun disconnected(c: Context) {
        checkedDay = null
        check(prefs(c).edit().remove("day").remove("pending").remove("previous").commit())
    }

    fun started() {
        requests.take()
        jobs = emptyList()
        plan = JobPlan()
        refresh = 0L
        current = null
        taken = null
        newUntil = 0L
        TestsWork.started()
    }

    private fun parse(row: JSONObject): PhoneJob? {
        val kind = row.getString("kind")
        if (row.get("fills") != (kind == "compare")) return null
        val m = row.getJSONObject("mission")
        val mission = CompareMission.of(m.getString("number"), m.getString("title"), m.getString("path")) ?: return null
        val id = m.getString("id").takeIf { it.isNotBlank() && it.length <= 128 } ?: return null
        return when (kind) {
            "compare" -> PhoneJob(id, kind, mission).takeIf { row.getString("programs") == CompareChild.set.hash }
            "tests" -> PhoneJob(id, kind, mission, project = row.getString("project"))
            "codes" -> {
                if (row.getString("programs") != CompareChild.codes) return null
                val a = row.getJSONArray("cells")
                if (a.length() !in 1..20) return null
                val cells = (0 until a.length()).map { i ->
                    val o = a.getJSONObject(i)
                    fun int(k: String) = o.get(k) as Int
                    CodeCell(o.getString("target"), int("n"), int("d"), int("w"), int("known"), int("upper"), int("beat"))
                }.filter { it.valid() }.distinctBy { it.target }
                PhoneJob(id, kind, mission, cells).takeIf { cells.isNotEmpty() }
            }
            else -> null
        }
    }

    fun receive(c: Context, answer: JSONObject, daily: Boolean = true) {
        // Only daily lines can replace the sampled comparison day, including on codes-only phones.
        if (daily) checkedDay = answer.optJSONObject("checked")?.let {
            CheckedDay.of(it.opt("day"), it.opt("state"), it.opt("blocks"))
        }
        jobs = emptyList()
        val list = answer.optJSONArray("jobs") ?: run { taken = null; return }
        if (list.length() > 8) return
        val next = (0 until list.length()).mapNotNull { i -> runCatching { parse(list.getJSONObject(i)) }.getOrNull() }.distinctBy { it.id }
        cursors.keys.retainAll(next.map { it.id }.toSet())
        jobs = next.filterNot { it.kind == "compare" && prefs(c).getBoolean("retired", false) }
        if (jobs.none { it.mission == taken?.mission }) taken = null
        expires = now() + 2 * JobPlan.REFRESH_MS
    }

    private fun day(c: Context): JSONObject {
        val data = JSONObject(prefs(c).getString("day", "{}") ?: "{}")
        val date = today()
        return if (data.optString("day") == date) data else JSONObject().put("day", date).put("counts", JSONObject())
    }
    private fun save(c: Context, data: JSONObject) {
        val p = prefs(c)
        val old = JSONObject(p.getString("day","{}") ?: "{}")
        val edit = p.edit()
        if (old.has("day") && old.getString("day") != data.getString("day") && old.optInt("units") > 0)
            edit.putString("previous",old.toString())
        check(edit.putString("day", data.toString()).commit())
    }
    fun fileDone(c: Context) {
        val d = day(c)
        save(c, d.put("files", d.optInt("files")+1))
    }
    fun totals(c: Context): Pair<Int, Int> {
        val d = day(c)
        return d.optInt("units") to d.optInt("files")
    }

    /** Empty lines are a read. Retry received counts by replacement and keep an improvement until answered. */
    fun ask(c: Context, active: () -> Boolean) {
        try { exchange(c,active) } catch (e: Exception) {
            jobs = emptyList()
            taken = null
            throw e
        }
    }

    private fun exchange(c: Context, active: () -> Boolean) {
        if (!SettingsStore(c).startTextIsRead() || !AndroidBackground.firstCheckDone(c)) return
        val hub = AndroidConnectEnrollment(ConnectCodeParser.HUB_ORIGIN)
        fun base() = JSONObject().put("v",1).put("app",TestsStore.app(c)).put("programs",CompareChild.codes)
        val p = prefs(c)
        val d = day(c)
        if (active() && now() >= refresh) {
            refresh = now() + JobPlan.REFRESH_MS
            save(c,d)
            val previous = p.getString("previous",null)?.let { JSONObject(it) }
            val open = jobs.flatMap { it.cells }.map { it.target }.toSet()
            // A day replaces its predecessor in full. One registered program set has at most 20 targets.
            val report = if (JobPlan.previousFirst(previous?.getJSONObject("counts")?.keys()?.asSequence()?.toSet().orEmpty(),open))
                checkNotNull(previous) else d
            val counts = report.getJSONObject("counts")
            val lines = JSONArray()
            counts.keys().asSequence().filter { counts.length() <= 20 || it in open }.forEach {
                lines.put(JSONObject().put("target", it).put("cases", counts.getInt(it)).put("odd", 0))
            }
            // A rejected or malformed list cannot authorize the next turn.
            jobs = emptyList()
            var daily = lines.length() > 0
            val answer = try {
                hub.noteCodes(c, base().put("day", report.getString("day")).put("lines", lines)).also {
                    if (report === previous && it.optBoolean("kept")) check(p.edit().remove("previous").commit())
                }
            } catch (e: java.io.IOException) { throw e } catch (e: Exception) {
                if (lines.length() == 0 || hub.refusedByHub || !active()) throw e
                daily = false
                val fresh = hub.noteCodes(c, base().put("day", d.getString("day")).put("lines", JSONArray()))
                if (report === previous && fresh.has("jobs")) check(p.edit().remove("previous").commit())
                fresh
            }
            if (!active()) return
            receive(c, answer, daily)
            refresh = now() + (answer.optLong("again_s",1800L).coerceIn(900L,1800L) * 1000)
        }
        val pending = JSONObject(p.getString("pending",null) ?: return)
        val available = jobs.flatMap { it.cells }.map { it.target }.toSet()
        val target = pending.keys().asSequence().filter { it in available }.maxByOrNull { pending.getJSONObject(it).getInt("gain") } ?: return
        val code = pending.getJSONObject(target).getJSONObject("code")
        if (!active() || now() < retry || d.optInt("notes") >= JobPlan.NOTES) return
        retry = now() + 600_000L
        save(c, d.put("notes",d.optInt("notes")+1))
        val answer = hub.noteCodes(c, base().put("code",code))
        check(answer.get("kept") is Boolean)
        pending.remove(target)
        check(p.edit().putString("pending",pending.toString()).commit())
        receive(c, answer, daily = false)
        AndroidBackground.noteWork("codes", NodeTerminalLevel.INFO, c.getString(if (answer.getBoolean("kept")) R.string.code_kept else R.string.code_known))
    }

    fun choose(c: Context, test: Boolean, wall: Long): PhoneJob? {
        if (now() >= expires || now() < uncertainUntil) return null
        val list = TestsStore.list(c)
        val d = day(c)
        val counts = d.getJSONObject("counts")
        val pending = JSONObject(prefs(c).getString("pending","{}") ?: "{}")
        val ready = jobs.mapNotNull { job ->
            when (job.kind) {
                "tests" -> if (test && list != null && job.project == list.project && (list.mission == null || list.mission.number == job.mission?.number))
                    job.copy(id = job.id + ":" + list.sha256) else null
                "codes" -> job.copy(cells = job.cells.filter { maxOf(counts.optInt(it.target), d.optInt("reserve:"+it.target)) < JobPlan.DAILY &&
                    maxOf(d.optInt(it.target),pending.optJSONObject(it.target)?.optJSONObject("code")?.optJSONArray("words")?.length() ?: 0) < it.upper &&
                    (pending.length() < 20 || pending.has(it.target)) })
                    .takeIf { wall >= CompareState.SHORTEST_MS && now() >= trouble && it.cells.isNotEmpty() }
                else -> job
            }
        }
        val listed = jobs.map { if (it.kind == "tests" && list != null) it.id + ":" + list.sha256 else it.id }.toSet()
        return plan.choose(ready,listed)
    }

    fun begin(job: PhoneJob) {
        if (plan.taken(job)) newUntil = now() + 8_000L else if (taken?.id != job.id) newUntil = 0L
        taken = job
        current = job
    }
    fun end() { current = null }

    fun search(c: Context, job: PhoneJob, wall: Long, clear: () -> Boolean, share: () -> Int) {
        if (!prefs(c).getBoolean("retired",false)) {
            check(prefs(c).edit().putBoolean("retired",true).commit())
            jobs = jobs.filterNot { it.kind == "compare" }
        }
        val index = (cursors[job.id] ?: 0) % job.cells.size
        val cell = job.cells[index]
        cursors[job.id] = index + 1
        val d = day(c)
        val counts = d.getJSONObject("counts")
        val p = prefs(c)
        var units = counts.optInt(cell.target)
        val before = units
        // Reserve in small blocks. On process loss the remainder consumes quota but is never reported as work.
        val key = "reserve:" + cell.target
        var used = maxOf(units,d.optInt(key))
        var reserved = used
        var counted = units
        fun reserve() {
            reserved = JobPlan.reservation(used)
            counts.put(cell.target,units)
            save(c,d.put(key,reserved).put("units",d.optInt("units")+units-counted))
            counted = units
        }
        reserve()
        val pending = JSONObject(p.getString("pending","{}") ?: "{}")
        // The Hub asks for improvements over its own beat, including below the published record (NW-CODES).
        var best = maxOf(cell.beat,d.optInt(cell.target),pending.optJSONObject(cell.target)?.getJSONObject("code")?.getJSONArray("words")?.length() ?: 0)
        val child = CompareChild(clear, share) { line ->
            if (!line.startsWith("c[") || today() != d.getString("day") || used >= reserved) return@CompareChild false
            val words = JSONArray(line.substring(1))
            require(words.length() in 1..cell.upper)
            units++
            used++
            if (words.length() > best) {
                val code = JSONObject().put("target",cell.target).put("words",words)
                pending.put(cell.target,JSONObject().put("code",code).put("gain",words.length()-cell.known))
                check(p.edit().putString("pending",pending.toString()).commit())
                best = words.length()
                d.put(cell.target,best)
            }
            if (used == reserved && used < JobPlan.DAILY && best < cell.upper) reserve()
            used < JobPlan.DAILY && best < cell.upper
        }
        val end = try {
            child.start(c.applicationInfo.nativeLibraryDir, CompareNext.Work(cell.copy(beat = best).request(),wall))
        } finally { AndroidBackground.addCpu(c,child.usedUs) }
        if (end == 2) uncertainUntil = now() + 600_000L
        if (units == before) trouble = now() + 600_000L
        counts.put(cell.target,units)
        save(c,d.put(key,used).put("units",d.optInt("units")+units-counted))
    }
}
