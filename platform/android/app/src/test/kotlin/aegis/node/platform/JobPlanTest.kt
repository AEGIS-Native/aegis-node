package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class JobPlanTest {
    @Test fun anInterruptedBlockConsumesOnlyItsReservationAndStopsAtTheCap() {
        assertEquals(32, JobPlan.reservation(0))
        assertEquals(64, JobPlan.reservation(32))
        assertEquals(JobPlan.DAILY, JobPlan.reservation(JobPlan.DAILY-2))
        assertEquals(JobPlan.DAILY, JobPlan.reservation(JobPlan.DAILY))
        assertFalse(JobPlan.previousFirst(setOf("old"),setOf("new")))
        assertTrue(JobPlan.previousFirst(setOf("same"),setOf("same")))
    }
    @Test fun aBundleKeepsItsTurnAfterCooling() {
        val plan = JobPlan()
        val test = PhoneJob("t:bundle","tests",null)
        val search = PhoneJob("s","codes",null)
        val listed = setOf(test.id,search.id)
        assertTrue(plan.taken(test))
        assertEquals(search,plan.choose(listOf(search),listed))
        assertTrue(plan.taken(search))
        assertFalse(plan.taken(test))
        assertTrue(plan.taken(test.copy(id="t:next")))
    }
    @Test fun newMissionDisplacesFillerAndFiniteWorkRotates() {
        val p = JobPlan()
        val a = PhoneJob("a", "compare", null)
        val b = PhoneJob("b", "codes", null)
        val c = PhoneJob("c", "tests", null)
        val d = PhoneJob("d", "codes", null)
        fun take(vararg jobs: PhoneJob): PhoneJob? =
            p.choose(jobs.toList(), jobs.map { it.id }.toSet())?.also { p.taken(it) }
        assertEquals(a, take(a))
        assertEquals(b, take(a,b))
        assertEquals(c, take(a,b,c))
        assertEquals(b, take(a,b,c))
        assertEquals(d, take(d,a,b,c))
        assertEquals(c, take(d,a,b,c))
        assertNull(take())
        assertEquals(1_800_000L, TestsPlan.LOOK_MS)
    }
    @Test fun openingCoalescesAndOverridesBothWorkTimers() {
        val r = JobRefresh()
        val now = 5000L
        val normal = now + TestsPlan.LOOK_MS
        assertEquals(30, r.minutes(now, normal, normal))
        assertEquals(10, r.minutes(now, normal, now + 600_000L))
        assertEquals(1, r.minutes(now, now + 1, normal))
        repeat(3) { r.opened() }
        assertEquals(0, r.minutes(now, normal, normal))
        assertTrue(r.take())
        assertFalse(r.take())
        assertEquals(0, r.minutes(now, 0, normal))
        assertEquals(0, r.minutes(now, normal, now))
        assertEquals(30, r.minutes(now, normal, normal))
    }
    @Test fun boundedCellsOnly() {
        val c = CodeCell("cw-32-16-13",32,16,13,25,26,0)
        assertTrue(c.valid())
        assertEquals("cw:32:16:13:26", c.request())
        assertFalse(c.copy(beat=26).valid())
        assertFalse(c.copy(target="cw-32-16-12").valid())
        assertFalse(c.copy(upper=65).valid())
    }
}
