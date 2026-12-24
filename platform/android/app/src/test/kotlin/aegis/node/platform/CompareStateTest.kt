package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class CompareStateTest {
    private val names = listOf("ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
    private val set = CompareSet("a".repeat(64), names.mapIndexed { i, n -> CompareTarget(n, if (i < 3) 16 else 2, if (i < 3) 100_000_000 else 10_000_000) })
    private val day = CompareDay("2026-12-24", set.hash)
    private val seed = "0".repeat(62) + "ab"
    private val found = CompareEvent.Find(4, seed, listOf("1".repeat(64), "2".repeat(64), "trap"))
    private fun next(s: CompareState, turn: Int = 0, left: Long = 300_000, cpu: Long? = null, read: Boolean = true, checked: Boolean = true, trouble: Long = 0, today: String = day.day) =
        ComparePlan.next(s, set, today, turn, left, cpu, read, checked, trouble)
    private fun rest(n: CompareNext) = (n as CompareNext.Rest).why

    @Test fun aLineOfTheChildIsReadWholeOrNotAtAll() {
        assertEquals(CompareEvent.Agreed(2), CompareEvent.of("u2")); assertEquals(CompareEvent.Odd(5), CompareEvent.of("o5"))
        assertEquals(found, CompareEvent.of("f4 $seed ${"1".repeat(64)} ${"2".repeat(64)} trap"))
        for (bad in listOf("", "u", "u12", "x1", "f4", "f4 $seed trap trap", "f4 ${seed.uppercase()} trap fuel trap", "u1\n")) assertNull(bad, CompareEvent.of(bad))
    }
    @Test fun onlyTwoFinishedAnswersThatDifferAreAFind() {
        val h = "1".repeat(64); val o = "2".repeat(64)
        for (none in listOf(listOf("failed", "failed", "failed"), listOf("trap", "trap", "trap"), listOf(h, "failed", "failed"), listOf("fuel", h, "trap"), listOf(h, h, "trap"), listOf(h, h, h))) {
            assertFalse("$none", CompareFind.differ(none)); assertNull("$none", CompareEvent.of("f4 $seed ${none.joinToString(" ")}"))
        }
        for (one in listOf(listOf(h, o, "trap"), listOf("failed", h, o), listOf(h, h, o))) { assertTrue("$one", CompareFind.differ(one)); assertNotNull(CompareEvent.of("f4 $seed ${one.joinToString(" ")}")) }
        val held = CompareState().forSet(set.hash).add(day, set.targets[4], found, 8)
        assertEquals(1, CompareState.parse(held.text())!!.finds.size)
        assertEquals("one that is none does not stay on the disk", 0, CompareState.parse(held.text().replace("$h $o trap", "failed failed failed"))!!.finds.size)
    }
    @Test fun theHubSaysWhenTodayIsWantedAgainInsideOurBounds() {
        assertEquals("the Hub says nothing", 10_800_000L, CompareState.againMs(null)); assertEquals(10_800_000L, CompareState.againMs(10_800))
        for (little in listOf(0L, -5L, 1L, 899L, Long.MIN_VALUE)) assertEquals("$little", 900_000L, CompareState.againMs(little))
        for (much in listOf(86_401L, 31_536_000L, Long.MAX_VALUE)) assertEquals("$much", 86_400_000L, CompareState.againMs(much))
        assertEquals(3_600_000L, CompareState.againMs(3_600))
    }
    @Test fun unitsAreCountedInCasesByDayAndTarget() {
        var s = CompareState().forSet(set.hash)
        repeat(3) { s = s.add(day, set.targets[0], CompareEvent.Agreed(0), 8) }
        s = s.add(day, set.targets[3], CompareEvent.Agreed(3), 8).add(day, set.targets[3], CompareEvent.Odd(3), 8).add(day.copy(day = "2026-12-25"), set.targets[0], CompareEvent.Agreed(0), 8)
        assertEquals(50L, s.casesOn("2026-12-24")); assertEquals(16L, s.casesOn("2026-12-25")); assertEquals(1, s.oddOn("2026-12-24"))
        assertEquals(64L, s.total["ml-kem-512"]); assertEquals(2L, s.total["ml-dsa-44"])
        assertEquals("another set begins anew, its days stay", 0, s.forSet("b".repeat(64)).total.size); assertEquals(50L, s.forSet("b".repeat(64)).casesOn("2026-12-24"))
    }
    @Test fun whatIsWrittenIsReadAgainAndHalfAFileIsNone() {
        val s = CompareState().forSet(set.hash).add(day, set.targets[1], CompareEvent.Agreed(1), 8).add(day, set.targets[4], found, 8).answered(setOf("ml-kem-512"), true, set.hash)
            .fresh("2026-12-26", "ml-kem-512")
        assertEquals(s, CompareState.parse(s.text())); assertEquals(CompareState(), CompareState.parse(CompareState().text()))
        for (bad in listOf("", "v1\n", s.text().dropLast(5), s.text().replace("v1", "v2"), s.text().replace("total", "sum"))) assertNull(CompareState.parse(bad))
    }
    @Test fun theOldestDayThatIsOverGoesFirst() {
        var s = CompareState().forSet(set.hash)
        for (d in listOf("2026-12-24", "2026-12-23", "2026-12-10", "2026-12-25")) s = s.add(day.copy(day = d), set.targets[0], CompareEvent.Agreed(0), 8)
        s = s.fresh("2026-12-25", "ml-kem-512")
        assertEquals("the Hub takes no day of long ago", "2026-12-23", s.toSend("2026-12-25")?.day)
        s = s.sent(s.toSend("2026-12-25")!!); assertEquals("2026-12-24", s.toSend("2026-12-25")?.day)
        s = s.sent(s.toSend("2026-12-25")!!); assertNull("today is not over", s.toSend("2026-12-25")); assertEquals(16L, s.casesOn("2026-12-25"))
    }
    @Test fun aNodeWhoseWorkWasEndedAsksOnceADay() {
        var s = CompareState().forSet(set.hash).answered(emptySet(), true, set.hash).fresh("2026-12-25", "ml-kem-512")
        val line = s.toSend("2026-12-25")!!; assertEquals("2026-12-24", line.day); assertEquals(mapOf("ml-kem-512" to CompareCount()), s.lines[line])
        s = s.sent(line).fresh("2026-12-25", "ml-kem-512"); assertNull("not twice", s.toSend("2026-12-25"))
        assertNotNull(s.fresh("2026-12-26", "ml-kem-512").toSend("2026-12-26"))
        assertNull(s.answered(emptySet(), false, set.hash).fresh("2026-12-27", "ml-kem-512").toSend("2026-12-27"))
    }
    @Test fun aDayThatWasToldIsNeverTakenBack() {
        var s = CompareState().forSet(set.hash).add(day, set.targets[0], CompareEvent.Agreed(0), 8).add(day, set.targets[0], CompareEvent.Agreed(0), 9)
        val line = s.fresh("2026-12-25", "ml-kem-512").toSend("2026-12-25")!!
        assertEquals("an update in the middle of the day adds to its line", 32L, s.lines.getValue(line).getValue("ml-kem-512").cases); assertEquals(1, s.lines.size)
        s = s.sent(line).answered(emptySet(), true, set.hash).fresh("2026-12-25", "ml-kem-512")
        assertNull("the Hub ended the work with this answer: no empty line for the day it just took", s.toSend("2026-12-25"))
        assertNotNull(s.fresh("2026-12-26", "ml-kem-512").toSend("2026-12-26"))
    }
    @Test fun theMissionIsTheHubsOrNone() {
        val m = CompareMission.of("MSN-000123", "Do three programs give the same answer?", "/missions/goal-1")!!
        for ((n, t, p) in listOf(Triple("MSN-12", m.title, m.path), Triple(m.number, "", m.path), Triple(m.number, "a\nb", m.path), Triple(m.number, "a\u202eb", m.path), Triple(m.number, "a".repeat(121), m.path),
            Triple(m.number, m.title, "//evil.example/x"), Triple(m.number, m.title, "missions"), Triple(m.number, m.title, "/a?b=c"), Triple(m.number, m.title, "/a.b"), Triple(m.number, m.title, "/a@b"))) assertNull("$n $t $p", CompareMission.of(n, t, p))
        val s = CompareState().forSet(set.hash).add(day, set.targets[0], CompareEvent.Agreed(0), 8).answered(emptySet(), false, set.hash, m, "2026-12-24")
        assertEquals(s, CompareState.parse(s.text())); assertEquals(m, s.mission); assertTrue(s.workedInMonthOf("2026-12-31")); assertFalse(s.workedInMonthOf("2027-01-01"))
        assertEquals("the last word on November comes in December and takes nothing back", "2026-12", s.answered(emptySet(), false, set.hash, m, "2026-11-30").workedIn)
        assertNull("the Hub names none any more", s.answered(emptySet(), false, set.hash, null).mission)
        assertEquals("no mission, nothing worked for", "", CompareState().answered(emptySet(), false, set.hash, null, "2026-12-24").workedIn)
        assertEquals("the line of today stays until the day is over", 16L, s.casesOn("2026-12-24"))
    }
    @Test fun todayIsToldAfterTheFirstMinuteThenSeldom() {
        val minute = 60_000L
        assertFalse("nothing to tell", CompareState.todayDue(0, 0, null, true, 180 * minute)); assertTrue(CompareState.todayDue(16, 0, null, false, 180 * minute))
        assertFalse(CompareState.todayDue(32, 16, 179 * minute, false, 180 * minute)); assertTrue(CompareState.todayDue(32, 16, 180 * minute, false, 180 * minute))
        assertFalse("the app was opened, but it was told a moment ago", CompareState.todayDue(32, 16, 9 * minute, true, 180 * minute)); assertTrue(CompareState.todayDue(32, 16, 10 * minute, true, 180 * minute))
        assertTrue("the Hub wants it sooner", CompareState.todayDue(32, 16, 15 * minute, false, 15 * minute)); assertFalse("or later", CompareState.todayDue(32, 16, 180 * minute, false, 1440 * minute))
        assertFalse("nothing new", CompareState.todayDue(32, 32, 600 * minute, true, 180 * minute))
    }
    @Test fun aFindStaysUntilTheHubHasIt() {
        val s = CompareState().forSet(set.hash).add(day, set.targets[4], found, 8)
        assertEquals(CompareFind("ml-dsa-65", seed, found.answers, set.hash, 8), s.finds.single()); assertEquals(0L, s.casesOn(day.day))
        assertEquals(1, s.fresh("2027-02-01", "ml-kem-512").finds.size); assertEquals(0, s.taken(s.finds[0]).finds.size)
    }
    @Test fun theFamiliesTakeTurnsAndTheChildEndsBeforeTheNextQuestion() {
        val s = CompareState().forSet(set.hash)
        assertEquals(CompareNext.Work("012", 60_000), next(s)); assertEquals(CompareNext.Work("345", 60_000), next(s, turn = 1)); assertEquals(CompareNext.Work("012", 9_000), next(s, turn = 2, left = 9_000))
        assertEquals(CompareNext.Work("012", 20_000), next(s, cpu = 20_000))
        assertEquals("a target that is reached is left out", CompareNext.Work("02", 60_000), next(s.answered(setOf("ml-kem-768"), false, set.hash)))
        val alone = s.copy(total = mapOf("ml-kem-512" to 100_000_000L, "ml-kem-768" to 100_000_000L, "ml-kem-1024" to 100_000_000L))
        for (turn in 0..3) assertEquals(CompareNext.Work("345", 60_000), next(alone, turn = turn))
        assertEquals(CompareRest.REACHED, rest(next(s.answered(names.toSet(), false, set.hash))))
        assertEquals("the word is about another set", CompareNext.Work("012", 60_000), next(s.answered(names.toSet(), false, "b".repeat(64))))
    }
    @Test fun itRestsForATrueReason() {
        val s = CompareState().forSet(set.hash)
        assertEquals(CompareRest.OLD_WORDS, rest(next(s, read = false))); assertEquals(CompareRest.NOT_CHECKED, rest(next(s, checked = false)))
        assertEquals(CompareRest.HUB_STOPPED, rest(next(s.answered(emptySet(), true, set.hash)))); assertEquals(CompareRest.DAY_LIMIT, rest(next(s, cpu = 4_999))); assertEquals(CompareRest.TROUBLE, rest(next(s, trouble = 1)))
        var odd = s; repeat(3) { odd = odd.add(day, set.targets[it], CompareEvent.Odd(it), 8) }
        assertEquals(CompareRest.MISCOUNTS, rest(next(odd))); assertTrue("until the next day", next(odd, today = "2026-12-25") is CompareNext.Work)
        var finds = s; repeat(3) { finds = finds.add(day, set.targets[4], found, 8) }; assertEquals(CompareRest.MISCOUNTS, rest(next(finds)))
        assertEquals(listOf(0L, 0L, 0L, 600_000L, 600_000L, 600_000L, 3_600_000L), (0..6).map(ComparePlan::troubleMs))
    }
    @Test fun aDayIsOneOfUtc() {
        assertEquals("2026-12-24", CompareState.dayOf(1_798_156_799_999)); assertEquals("2026-12-25", CompareState.dayOf(1_798_156_800_000))
        assertEquals(1_798_156_800_000, CompareState.nextDayMs(1_798_156_799_999))
    }
}
