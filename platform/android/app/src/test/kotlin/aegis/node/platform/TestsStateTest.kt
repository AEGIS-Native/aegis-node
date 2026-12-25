package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** docs/design/phone-tests-v1.md: when a file runs, what is told, and what is forgotten. */
class TestsStateTest {
    private val sha = "a".repeat(64)
    private fun list(files: List<String> = listOf("t/a.test.mjs", "t/b.test.mjs", "t/c.test.mjs"), project: String = "Org/open", bytes: Long = 100) = TestsList.of(project, "c".repeat(40), sha, bytes, files)
    private val state = TestsState(sha, 12)
    private fun next(l: TestsList? = list(), s: TestsState = state, words: Boolean = true, checked: Boolean = true, left: Long = 300_000, cpu: Long? = null, share: Int = 100, free: Long = 4000, trouble: Long = 0) =
        TestsPlan.next(l, s, words, checked, left, cpu, share, free, trouble)
    private fun why(n: TestsNext) = (n as TestsNext.Rest).why
    private fun ran(end: CageEnd, code: Int = 0) = CageRun(end, code, 900, 700, 90)

    @Test fun aListOfAnotherShapeIsNone() {
        assertNotNull(list())
        for (bad in listOf(emptyList(), listOf("a", "a"), listOf("../a"), listOf("/a"), listOf("a//b"), listOf("--eval"), listOf("a b"), listOf("a\nb"), List(2001) { "f$it" })) assertNull("$bad".take(40), list(bad))
        assertNull(list(project = "open")); assertNull(list(bytes = 0)); assertNull(list(bytes = 64_000_001))
        assertEquals(list(), TestsList.parse(list()!!.text())); assertNull(TestsList.parse(list()!!.text().dropLast(3))); assertNull(TestsList.parse(""))
    }
    @Test fun itRunsOnlyWhenEverythingSaysYes() {
        assertEquals(TestsNext.File(0, 1024), next()); assertEquals(TestsNext.File(0, 300), next(free = 300))
        assertEquals(TestsRest.NONE_GIVEN, why(next(l = null)))
        assertEquals("no press, no run", TestsRest.OLD_WORDS, why(next(words = false))); assertEquals(TestsRest.NOT_CHECKED, why(next(checked = false)))
        assertEquals(TestsRest.WARM, why(next(share = 50))); assertEquals(TestsRest.WARM, why(next(share = 0)))
        assertEquals(TestsRest.NO_MEMORY, why(next(free = 255))); assertEquals(TestsRest.TROUBLE, why(next(trouble = 1)))
        assertEquals(TestsRest.DAY_LIMIT, why(next(cpu = 74_999)))
        assertEquals("the gap of a minute is too short for a whole file", TestsRest.NO_TIME, why(next(left = 60_000)))
        assertEquals(TestsNext.File(0, 1024), next(left = 75_000))
    }
    @Test fun whatWasStoppedIsTriedAgainBehindTheOthersAndToldAtTheThirdTime() {
        var s = state.ended(0, ran(CageEnd.STOPPED)); assertEquals(1, s.next(3)); assertTrue(s.waiting.isEmpty())
        s = s.ended(1, ran(CageEnd.ENDED)).ended(2, ran(CageEnd.ENDED, 1)); assertEquals(0, s.next(3)); assertEquals(1, s.right)
        s = s.ended(0, ran(CageEnd.FAILED)); assertEquals(0, s.next(3))
        s = s.ended(0, ran(CageEnd.STOPPED, 137)); assertNull(s.next(3)); assertEquals(TestsRest.DONE, why(next(s = s)))
        assertEquals("a file that did not run has no code of its own", listOf("STOPPED" to 0, "ENDED" to 0, "ENDED" to 1), s.waiting.map { it.end.name to it.code })
    }
    @Test fun anOpenWallClosesThisKindForThisVersionOfTheAppAlsoWithOtherFiles() {
        val s = state.ended(0, ran(CageEnd.OPEN)); assertEquals(TestsRest.CLOSED, why(next(s = s))); assertEquals(1, s.waiting.size)
        val other = s.forBundle("b".repeat(64), 12); assertEquals(TestsRest.CLOSED, why(next(s = other))); assertTrue(other.lines.isEmpty())
        assertEquals("a new version tries again", TestsNext.File(0, 1024), next(s = s.forBundle(sha, 13)))
    }
    @Test fun whatIsKeptIsReadBackAndACutFileIsNone() {
        val s = state.ended(0, ran(CageEnd.TIME)).ended(1, ran(CageEnd.STOPPED)).ended(2, ran(CageEnd.OPEN)).told(listOf(0))
        assertEquals(s, TestsState.parse(s.text())); assertEquals(listOf(2), s.waiting.map { it.file })
        for (n in 1 until s.text().length) assertNull("cut at $n", TestsState.parse(s.text().take(n)))
        assertEquals(TestsState(app = 3), TestsState.parse(TestsState(app = 3).text())); assertEquals(s, s.forBundle(sha, 12))
    }
    @Test fun itTellsInFewMessages() {
        assertFalse(TestsPlan.tellNow(0, true, 9_999_999)); assertFalse(TestsPlan.tellNow(49, false, 60_000)); assertTrue(TestsPlan.tellNow(50, false, 0))
        assertTrue(TestsPlan.tellNow(1, true, 0)); assertTrue(TestsPlan.tellNow(1, false, 3_600_000))
    }
    @Test fun aMissionIsKeptWithTheListAndAnOldListHasNone() {
        val files = listOf("tests/a.test.mjs", "tests/b.test.mjs")
        val none = TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, files)!!
        assertEquals(none, TestsList.parse(none.text())); assertNull(none.mission)
        val m = CompareMission.of("MSN-000230", "Do the tests of Org/open pass here?", "/missions/goal-1")!!
        val with = none.copy(mission = m); assertEquals(with, TestsList.parse(with.text()))
        assertNull("a mission line that is not whole", TestsList.parse(with.text().replace("\t/missions/goal-1", "")))
        assertNull("a mission of another form", TestsList.parse(with.text().replace("MSN-000230", "MSN-23")))
        assertNull("a name of a file never begins with @", TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, listOf("@x.mjs")))
    }
    @Test fun theNumbersThatAreThisPhonesAreKeptAndOnlyTheyRun() {
        val files = listOf("a.test.mjs", "b.test.mjs", "c.test.mjs", "d.test.mjs")
        val all = TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, files)!!
        assertEquals(listOf(0, 1, 2, 3), all.numbers)
        val some = TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, files, null, listOf(1, 3))!!
        assertEquals(some, TestsList.parse(some.text())); assertEquals(listOf(1, 3), some.numbers)
        val both = some.copy(mission = CompareMission.of("MSN-000230", "Run the tests", "/missions/node-tests")); assertEquals(both, TestsList.parse(both.text()))
        val none = some.copy(mine = emptyList()); assertEquals(none, TestsList.parse(none.text()))
        assertNull("a number outside the list", TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, files, null, listOf(1, 4)))
        assertNull("not in order", TestsList.of("Org/open", "a".repeat(40), "b".repeat(64), 1000, files, null, listOf(3, 1)))
        assertEquals(TestsRest.DONE, why(next(l = some, s = state.ended(1, ran(CageEnd.ENDED)).ended(3, ran(CageEnd.ENDED)))))
        assertEquals(TestsNext.File(3, 1024), next(l = some, s = state.ended(1, ran(CageEnd.ENDED))))
    }
    @Test fun theNamesOfTheEndsAreTheHubs() = assertEquals(listOf("ENDED", "TIME", "MEMORY", "WALL", "STOPPED", "OPEN", "FAILED"), CageEnd.entries.map { it.name })
}
