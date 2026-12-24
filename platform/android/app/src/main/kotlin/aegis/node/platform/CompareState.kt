package aegis.node.platform

import java.time.LocalDate
import java.time.ZoneOffset

/** COMPARE as this phone remembers it (node-compare-v1): what was counted on which day, what is reached, and a find until the Hub has it. Decisions without a phone, so that a test can read every case. */
internal data class CompareTarget(val name: String, val cases: Int, val end: Long)

/** The set of programs in this app, by its hash, and its targets; a target's place is its number on the child's pipe. */
internal data class CompareSet(val hash: String, val targets: List<CompareTarget>)
internal data class CompareCount(val cases: Long = 0, val odd: Int = 0, val finds: Int = 0)

/** One line for the Hub: a day of UTC and a set of programs. The Hub keeps one line for the two and the later one replaces it, so an update in the middle of a day must not begin a second. */
internal data class CompareDay(val day: String, val set: String)
internal data class CompareFind(val target: String, val seed: String, val answers: List<String>, val set: String, val app: Long) {
    companion object {
        private val HASH = Regex("[0-9a-f]{64}")
        /** Two libraries came to their end and do not say the same. One that failed, or three, is trouble of the phone or of ours and never a find. */
        fun differ(answers: List<String>) = answers.filter(HASH::matches).distinct().size > 1
    }
}

/** The Open Mission on the Hub that this work belongs to, in the Hub's own words. A field of another form: no mission is named, and nothing else changes. */
internal data class CompareMission(val number: String, val title: String, val path: String) {
    companion object {
        private val NUMBER = Regex("MSN-[0-9]{6}"); private val PATH = Regex("/[A-Za-z0-9_-][A-Za-z0-9/_-]{0,118}")
        fun of(number: String, title: String, path: String): CompareMission? =
            if (NUMBER.matches(number) && PATH.matches(path) && title.isNotBlank() && title.length <= 120 && title == title.trim() && title.none { it.isISOControl() || it.category == CharCategory.FORMAT || it == '\u2028' || it == '\u2029' })
                CompareMission(number, title, path) else null
    }
}

/** What a child said of one unit. */
internal sealed class CompareEvent {
    data class Agreed(val target: Int) : CompareEvent()
    data class Odd(val target: Int) : CompareEvent()
    data class Find(val target: Int, val seed: String, val answers: List<String>) : CompareEvent()
    companion object {
        private val FIND = Regex("f([0-9]) ([0-9a-f]{64}) ([0-9a-f]{64}|trap|fuel|failed) ([0-9a-f]{64}|trap|fuel|failed) ([0-9a-f]{64}|trap|fuel|failed)")
        fun of(line: String): CompareEvent? {
            if (line.length == 2 && line[1] in '0'..'9') return when (line[0]) { 'u' -> Agreed(line[1] - '0'); 'o' -> Odd(line[1] - '0'); else -> null }
            val (t, seed, a, b, c) = (FIND.matchEntire(line) ?: return null).destructured
            return if (CompareFind.differ(listOf(a, b, c))) Find(t.toInt(), seed, listOf(a, b, c)) else null
        }
    }
}

/** Why a Node that is on does not compute just now. */
internal enum class CompareRest { OLD_WORDS, NOT_CHECKED, DAY_LIMIT, MISCOUNTS, REACHED, HUB_STOPPED, TROUBLE }
internal sealed class CompareNext {
    data class Work(val targets: String, val wallMs: Long) : CompareNext()
    data class Rest(val why: CompareRest) : CompareNext()
}

internal data class CompareState(
    /** The set the totals and `done` belong to. */
    val set: String = "",
    val total: Map<String, Long> = emptyMap(),
    /** Reached by all Nodes together, as the Hub said. */
    val done: Set<String> = emptySet(),
    /** The Hub ended this work everywhere. */
    val stop: Boolean = false,
    val lines: Map<CompareDay, Map<String, CompareCount>> = emptyMap(),
    val finds: List<CompareFind> = emptyList(),
    /** The day whose empty line was made, see `fresh`. */
    val askedOn: String = "",
    val mission: CompareMission? = null,
    /** The month in which the Hub last took cases of this phone for that mission. */
    val workedIn: String = ""
) {
    /** Another set of programs is another target: its totals begin anew. Lines and finds of the old one still go to the Hub. */
    fun forSet(hash: String) = if (set == hash) this else copy(set = hash, total = emptyMap(), done = emptySet())
    fun add(day: CompareDay, target: CompareTarget, event: CompareEvent, app: Long): CompareState {
        val old = lines[day]?.get(target.name) ?: CompareCount()
        val new = when (event) {
            is CompareEvent.Agreed -> old.copy(cases = old.cases + target.cases)
            is CompareEvent.Odd -> old.copy(odd = old.odd + 1)
            is CompareEvent.Find -> old.copy(finds = old.finds + 1)
        }
        val more = if (event is CompareEvent.Agreed) total + (target.name to (total[target.name] ?: 0) + target.cases) else total
        val found = if (event is CompareEvent.Find) finds + CompareFind(target.name, event.seed, event.answers, day.set, app) else finds
        return copy(total = more, lines = lines + (day to (lines[day].orEmpty() + (target.name to new))), finds = found)
    }
    private fun of(day: String) = lines.filterKeys { it.day == day }.values.flatMap { it.values }
    fun casesOn(day: String) = of(day).sumOf { it.cases }
    fun oddOn(day: String) = of(day).sumOf { it.odd }
    fun findsOn(day: String) = of(day).sumOf { it.finds }

    /** The next line that goes: the oldest day that is over. Older than the Hub takes: dropped by `fresh`. */
    fun toSend(today: String, but: Set<Any> = emptySet()): CompareDay? = lines.keys.filter { it.day < today && it !in but }.minWithOrNull(compareBy({ it.day }, { it.set }))
    /** A day that was told is not told again: an empty line would take its cases back. */
    fun sent(day: CompareDay) = copy(lines = lines - day, askedOn = maxOf(askedOn, day.day))
    fun taken(find: CompareFind) = copy(finds = finds - find)
    fun answered(doneNow: Set<String>, stopNow: Boolean, about: String, missionNow: CompareMission? = mission, worked: String = "") =
        copy(done = if (about == set) doneNow else done, stop = stopNow, mission = missionNow, workedIn = if (missionNow != null) maxOf(workedIn, worked.take(7)) else workedIn)
    fun workedInMonthOf(day: String) = workedIn == day.take(7)
    /** Lines the Hub takes no more go. A Node whose work the Hub ended asks once a day whether it goes on: with a line of nothing. */
    fun fresh(today: String, anyTarget: String): CompareState {
        val oldest = LocalDate.parse(today).minusDays(DAYS_BACK).toString(); val yesterday = LocalDate.parse(today).minusDays(1).toString()
        val kept = copy(lines = lines.filterKeys { it.day >= oldest && it.day <= today })
        return if (kept.stop && set.isNotEmpty() && kept.askedOn < yesterday && kept.lines.keys.none { it.day == yesterday })
            kept.copy(lines = kept.lines + (CompareDay(yesterday, set) to mapOf(anyTarget to CompareCount())), askedOn = yesterday) else kept
    }

    fun text(): String = buildString {
        append("v1\n"); if (set.isNotEmpty()) append("set $set\n"); if (stop) append("stop\n"); if (askedOn.isNotEmpty()) append("asked $askedOn\n")
        mission?.let { append("mission ${it.number} ${it.path} ${it.title}\n") }; if (workedIn.isNotEmpty()) append("worked $workedIn\n")
        total.forEach { (t, n) -> append("total $t $n\n") }; done.forEach { append("done $it\n") }
        lines.forEach { (d, of) -> of.forEach { (t, c) -> append("day ${d.day} ${d.set} $t ${c.cases} ${c.odd} ${c.finds}\n") } }
        finds.forEach { f -> append("find ${f.target} ${f.seed} ${f.answers.joinToString(" ")} ${f.set} ${f.app}\n") }
        append("end\n")
    }
    companion object {
        const val DAYS_BACK = 6L
        /** So many a day end the work of this phone until the next day: it miscounts, or something is wrong with all it does. */
        const val MOST_ODD = 3
        const val MOST_FINDS = 3
        /** A child with less time than this is not worth its start. */
        const val SHORTEST_MS = 5_000L
        const val LONGEST_MS = 60_000L
        /** Today's line goes after the first minute of work, then when the Hub wants it again, and ten minutes after the last one when a person opened the app: so the
         * mission's page on the Hub shows what this phone shows. `told`: the cases of today that the Hub has; `sinceMs`: how long ago, null for never. */
        fun todayDue(cases: Long, told: Long, sinceMs: Long?, opened: Boolean, againMs: Long): Boolean =
            cases > told && (sinceMs == null || sinceMs >= againMs || (opened && sinceMs >= 600_000L))
        /** The Hub's `again_s`, inside the phone's own bounds: never under 15 minutes, never over a day; three hours when it says nothing. */
        fun againMs(seconds: Long?): Long = (seconds ?: 10_800L).coerceIn(900L, 86_400L) * 1000L
        fun dayOf(ms: Long): String = LocalDate.ofEpochDay(Math.floorDiv(ms, 86_400_000L)).toString()
        fun nextDayMs(ms: Long): Long = LocalDate.parse(dayOf(ms)).plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()

        /** Null: not a whole file of ours. */
        fun parse(text: String): CompareState? = runCatching {
            val all = text.split("\n"); require(all.first() == "v1" && all.size >= 3 && all[all.size - 2] == "end" && all.last().isEmpty())
            var s = CompareState()
            for (line in all.subList(1, all.size - 2)) {
                val w = line.split(" ")
                s = when (w[0]) {
                    "set" -> s.copy(set = w[1]); "stop" -> s.copy(stop = true); "asked" -> s.copy(askedOn = LocalDate.parse(w[1]).toString())
                    "mission" -> s.copy(mission = CompareMission.of(w[1], w.drop(3).joinToString(" "), w[2])); "worked" -> s.copy(workedIn = w[1])
                    "total" -> s.copy(total = s.total + (w[1] to w[2].toLong())); "done" -> s.copy(done = s.done + w[1])
                    "day" -> CompareDay(LocalDate.parse(w[1]).toString(), w[2]).let { d -> s.copy(lines = s.lines + (d to (s.lines[d].orEmpty() + (w[3] to CompareCount(w[4].toLong(), w[5].toInt(), w[6].toInt()))))) }
                    "find" -> CompareFind(w[1], w[2], w.subList(3, 6), w[6], w[7].toLong()).let { f -> if (CompareFind.differ(f.answers)) s.copy(finds = s.finds + f) else s } // one that is none: the Hub never takes it
                    else -> error("unknown line")
                }
            }
            s
        }.getOrNull()
    }
}

internal object ComparePlan {
    /** `turn` counts the children: the two families take turns. `cpuLeftMs`: null without a limit of the owner. `troubleMs`: how long it still waits after children that did nothing. */
    fun next(s: CompareState, set: CompareSet, today: String, turn: Int, leftMs: Long, cpuLeftMs: Long?, wordsRead: Boolean, checked: Boolean, troubleMs: Long): CompareNext {
        fun rest(why: CompareRest) = CompareNext.Rest(why)
        val open = set.targets.indices.filter { i -> set.targets[i].let { it.name !in s.done && (s.total[it.name] ?: 0) < it.end } }
        return when {
            !wordsRead -> rest(CompareRest.OLD_WORDS)
            !checked -> rest(CompareRest.NOT_CHECKED)
            s.stop -> rest(CompareRest.HUB_STOPPED)
            open.isEmpty() -> rest(CompareRest.REACHED)
            s.oddOn(today) >= CompareState.MOST_ODD || s.findsOn(today) >= CompareState.MOST_FINDS -> rest(CompareRest.MISCOUNTS)
            cpuLeftMs != null && cpuLeftMs < CompareState.SHORTEST_MS -> rest(CompareRest.DAY_LIMIT)
            troubleMs > 0 -> rest(CompareRest.TROUBLE)
            else -> {
                val families = open.groupBy { it / 3 }.toSortedMap().values.toList()
                CompareNext.Work(families[Math.floorMod(turn, families.size)].joinToString(""), minOf(CompareState.LONGEST_MS, leftMs, cpuLeftMs ?: Long.MAX_VALUE))
            }
        }
    }
    /** After three children in a row that ended without one unit it waits: ten minutes, then an hour. */
    fun troubleMs(barren: Int): Long = when { barren < 3 -> 0; barren < 6 -> 600_000L; else -> 3_600_000L }
}
