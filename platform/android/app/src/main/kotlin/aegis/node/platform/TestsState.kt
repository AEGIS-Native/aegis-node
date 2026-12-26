package aegis.node.platform

/** PT-VOTE. Only the Hub issues these values. Reject strings and decimals for JSON integers. */
internal data class PhoneCheck(val id: String, val round: Int, val deadline: Long) {
    val valid get() = id.matches(Regex("[a-f0-9]{64}")) && round >= 0 && deadline in 1L..(Long.MAX_VALUE / 1000)
    fun remains(nowMs: Long, needMs: Long = 0) = valid && nowMs >= 0 && deadline * 1000 - nowMs > needMs

    companion object {
        fun fromWire(id: Any?, round: Any?, deadline: Any?): PhoneCheck? {
            if (id !is String || round !is Int || (deadline !is Int && deadline !is Long)) return null
            return PhoneCheck(id, round, (deadline as Number).toLong()).takeIf { it.valid }
        }
    }
}

/** The list beside a bundle of test files, as the Hub gives it (its page node-tests-v1). A list of any other shape is none. */
internal data class TestsList(val project: String, val commit: String, val sha256: String, val bytes: Long, val files: List<String>, val mission: CompareMission? = null, val mine: List<Int>? = null, val check: PhoneCheck? = null) {
    // Keep the tar across rounds, never the old progress or unsent answers.
    val progressKey get() = check?.let { "$sha256:${it.id}:${it.round}" } ?: sha256
    fun refreshFrom(said: TestsList): TestsList? {
        if (sha256 != said.sha256 || bytes != said.bytes) return null
        val incoming = said.check
        if (check == null && incoming == null) return copy(mission = said.mission ?: mission, mine = said.mine ?: mine)
        if (check != null && incoming != null && incoming.id == check.id) {
            if (incoming.round < check.round || incoming.deadline != check.deadline ||
                project != said.project || commit != said.commit || files != said.files || bytes != said.bytes) return null
        }
        return said
    }
    /** A bad refresh suspends work without forgetting the round we already accepted. */
    fun checkedRefresh(said: TestsList?, nowMs: Long): TestsList? {
        val prior = check ?: return said
        if (!prior.remains(nowMs)) return said?.takeUnless { it.check?.id == prior.id }
        if (said == null || (said.check?.id == prior.id && refreshFrom(said) == null)) return copy(mine = emptyList())
        return said
    }
    fun canRestore(hasTar: Boolean) = hasTar || (check != null && mine?.isEmpty() == true)
    fun shouldFlush(s: TestsState, nowMs: Long) = s.next(numbers) == null || s.closedApp == s.app ||
        check?.remains(nowMs, TestsPlan.WHOLE_MS) == false
    /** The numbers of the files that this phone is to run: the Hub says them, none said is all. */
    val numbers: List<Int> get() = mine ?: files.indices.toList()
    /** A mission is one more line behind the numbers, "@" and tabs; no name of a file can begin with "@". */
    fun text(): String = (listOf(project, commit, sha256, bytes.toString()) + listOfNotNull(mission?.let { "@${it.number}\t${it.title}\t${it.path}" }, mine?.let { "#" + it.joinToString(",") }) + listOfNotNull(check?.let { "!${it.id}:${it.round}:${it.deadline}" }) + files).joinToString("\n", postfix = "\n")
    companion object {
        const val MOST_FILES = 2000
        const val MOST_BYTES = 64_000_000L
        /** What a bundle may become when it is opened. */
        const val MOST_OPEN = 256_000_000L
        fun of(project: String, commit: String, sha256: String, bytes: Long, files: List<String>, mission: CompareMission? = null, mine: List<Int>? = null, check: PhoneCheck? = null): TestsList? = TestsList(project, commit, sha256, bytes, files, mission, mine, check).takeIf {
            (check == null || (check.valid && mine != null && bytes <= 1_000_000L)) &&
            mine?.let { m -> m.all { it in files.indices } && m.toSet().size == m.size && m == m.sorted() } != false &&
            project.matches(Regex("[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}")) && commit.matches(Regex("[0-9a-f]{40}")) && sha256.matches(Regex("[0-9a-f]{64}")) &&
                bytes in 1..MOST_BYTES && files.size in 1..MOST_FILES && files.toSet().size == files.size && files.all(::name) }
        /** A name becomes a word of a command: it begins with a letter or a number and stays inside the archive. */
        private fun name(s: String) = s.matches(Regex("[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}")) && s.split("/").none { it.isEmpty() || it == "." || it == ".." }
        fun parse(text: String): TestsList? = text.split("\n").let { l ->
            if (l.size < 6 || l.last().isNotEmpty()) return null
            val bytes = l[3].toLongOrNull() ?: return null
            val at = l[4].takeIf { it.startsWith("@") }?.drop(1)?.split("\t")
            // A line of a mission that is not whole is no list at all.
            val mission = at?.let { if (it.size == 3) CompareMission.of(it[0], it[1], it[2]) ?: return null else return null }
            val from = if (at != null) 5 else 4
            val own = l[from].takeIf { it.startsWith("#") }?.drop(1)?.let { w -> if (w.isEmpty()) emptyList() else w.split(",").map { it.toIntOrNull() ?: return null } }
            val start = if (own != null) from + 1 else from
            val check = l[start].takeIf { it.startsWith("!") }?.let {
                val parts = it.drop(1).split(":")
                if (parts.size != 3) return null
                PhoneCheck.fromWire(parts[0], parts[1].toIntOrNull(), parts[2].toLongOrNull()) ?: return null
            }
            of(l[0], l[1], l[2], bytes, l.subList(if (check == null) start else start + 1, l.size - 1), mission, own, check) }
    }
}

/** What is told of one file: what the cage's service measured, never a word of the test (PT-SAID). */
internal data class TestsLine(val file: Int, val end: CageEnd, val code: Int, val ms: Long, val cpuMs: Long, val peakMb: Int, val told: Boolean = false)

/** How far this phone is with one bundle. It belongs to one bundle and one version of the app: a new one of either begins anew. */
internal data class TestsState(val sha256: String = "", val app: Long = 0, val lines: Map<Int, TestsLine> = emptyMap(), val tries: Map<Int, Int> = emptyMap(), val closedApp: Long = 0) {
    fun forBundle(sha: String, version: Long) = if (sha == sha256 && version == app) this else TestsState(sha, version, closedApp = closedApp.takeIf { it == version } ?: 0)

    /** STOPPED and FAILED say nothing of the file: it is tried again, three times in all. */
    fun ended(file: Int, run: CageRun): TestsState {
        val again = run.end == CageEnd.STOPPED || run.end == CageEnd.FAILED; val n = (tries[file] ?: 0) + 1
        if (again && n < MOST_TRIES) return copy(tries = tries + (file to n))
        val line = TestsLine(file, run.end, if (run.end == CageEnd.ENDED) run.code.coerceIn(0, 255) else 0, run.ms.coerceIn(0, 600_000), run.cpuMs.coerceIn(0, 6_000_000), run.peakMb.coerceIn(0, 65_536))
        return copy(lines = lines + (file to line), tries = tries - file, closedApp = if (run.end == CageEnd.OPEN) app else closedApp)
    }
    /** The first that has not run; one that was stopped waits behind the others. */
    fun next(of: List<Int>): Int? = of.filter { it !in lines }.minByOrNull { (tries[it] ?: 0) * 100_000 + it }
    fun next(files: Int): Int? = (0 until files).filter { it !in lines }.minByOrNull { (tries[it] ?: 0) * 100_000 + it }
    val waiting get() = lines.values.filter { !it.told }.sortedBy { it.file }
    fun told(files: Collection<Int>) = copy(lines = lines.mapValues { (n, l) -> if (n in files) l.copy(told = true) else l })
    val right get() = lines.values.count { it.end == CageEnd.ENDED && it.code == 0 }

    fun text(): String = buildString {
        append("tests/1 ").append(sha256.ifEmpty { "-" }).append(' ').append(app).append(' ').append(closedApp).append('\n')
        for (l in lines.values.sortedBy { it.file }) append("line ${l.file} ${l.end} ${l.code} ${l.ms} ${l.cpuMs} ${l.peakMb} ${if (l.told) 1 else 0}\n")
        for ((f, n) in tries.toSortedMap()) append("tries $f $n\n")
        append("end\n")
    }
    companion object {
        const val MOST_TRIES = 3
        /** Null: not ours any more, or cut. Then it begins anew; the Hub keeps each file once. */
        fun parse(text: String): TestsState? = runCatching {
            val l = text.split("\n"); check(l.size >= 3 && l[l.size - 2] == "end" && l.last().isEmpty())
            val (mark, sha, app, closed) = l[0].split(" "); check(mark == "tests/1")
            var s = TestsState(sha.takeIf { it != "-" } ?: "", app.toLong(), closedApp = closed.toLong())
            for (one in l.subList(1, l.size - 2)) { val w = one.split(" ")
                s = when (w[0]) {
                    "line" -> s.copy(lines = s.lines + (w[1].toInt() to TestsLine(w[1].toInt(), CageEnd.valueOf(w[2]), w[3].toInt(), w[4].toLong(), w[5].toLong(), w[6].toInt(), w[7] == "1")))
                    "tries" -> s.copy(tries = s.tries + (w[1].toInt() to w[2].toInt()))
                    else -> error("unknown")
                } }
            s
        }.getOrNull()
    }
}

/** Why no test file runs now. */
internal enum class TestsRest { NONE_GIVEN, OLD_WORDS, CLOSED, NOT_CHECKED, DONE, NO_TIME, WARM, DAY_LIMIT, NO_MEMORY, TROUBLE }
internal sealed class TestsNext {
    data class File(val number: Int, val memoryMb: Int) : TestsNext()
    data class Rest(val why: TestsRest) : TestsNext()
}

/** Decisions without a phone (phone-tests-v1). */
internal object TestsPlan {
    /** A whole file, its try-out before it and its end after it: it begins only when all of this fits before the next question to the Hub (PT-LIMITS). */
    const val WHOLE_MS = CageRules.WALL_MS + 15_000L
    const val LEAST_MB = 256
    const val MOST_MB = 1024
    const val LOOK_MS = JobPlan.REFRESH_MS
    const val LOOK_NAMELESS_MS = LOOK_MS
    const val MOST_TOLD = 50

    /** `share`: what the phone's heat allows now, in percent. A file can not run at half speed, so it begins only when the phone is cool. */
    fun next(list: TestsList?, s: TestsState, wordsRead: Boolean, checked: Boolean, leftMs: Long, cpuLeftMs: Long?, share: Int, freeMb: Long, troubleMs: Long, nowMs: Long = System.currentTimeMillis()): TestsNext {
        fun rest(why: TestsRest) = TestsNext.Rest(why)
        val file = list?.let { s.next(it.numbers) }
        return when {
            list == null -> rest(TestsRest.NONE_GIVEN)
            list.check != null && s.sha256 != list.progressKey -> rest(TestsRest.NONE_GIVEN)
            list.check?.remains(nowMs, WHOLE_MS) == false -> rest(TestsRest.NO_TIME)
            !wordsRead -> rest(TestsRest.OLD_WORDS)
            s.closedApp == s.app && s.app > 0 -> rest(TestsRest.CLOSED)
            !checked -> rest(TestsRest.NOT_CHECKED)
            file == null -> rest(TestsRest.DONE)
            troubleMs > 0 -> rest(TestsRest.TROUBLE)
            leftMs < WHOLE_MS -> rest(TestsRest.NO_TIME)
            cpuLeftMs != null && cpuLeftMs < WHOLE_MS -> rest(TestsRest.DAY_LIMIT)
            share < 100 -> rest(TestsRest.WARM)
            freeMb < LEAST_MB -> rest(TestsRest.NO_MEMORY)
            else -> TestsNext.File(file, freeMb.coerceAtMost(MOST_MB.toLong()).toInt())
        }
    }
    /** Few writes: a full message, or the last lines when nothing is left to run, or an hour after the last. */
    fun tellNow(waiting: Int, nothingLeft: Boolean, sinceMs: Long?): Boolean = waiting > 0 && (waiting >= MOST_TOLD || nothingLeft || (sinceMs != null && sinceMs >= 3_600_000L))
    /** After three runs in a row that Android gave no cage for: ten minutes, then an hour. */
    fun troubleMs(failed: Int): Long = ComparePlan.troubleMs(failed)
}
