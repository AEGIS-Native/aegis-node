package aegis.node.platform

import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StageMotionTest {
    private val frame = 1 / 30f

    private fun StageMotion.run(seconds: Float) = repeat((seconds / frame).toInt()) { step(frame) }

    @Test
    fun everyStateOfTheEngineHasItsMotion() {
        val expected = mapOf(
            NodeUiState.OFF to StageMode.REST, NodeUiState.PAUSED to StageMode.REST, NodeUiState.WAITING to StageMode.LISTEN,
            NodeUiState.CHECKING to StageMode.SEARCH, NodeUiState.RUNNING to StageMode.WORK, NodeUiState.SUBMITTED to StageMode.DONE,
            NodeUiState.BLOCKED to StageMode.STOPPED
        )
        assertEquals(expected, NodeUiState.values().associateWith { HomeScreen.stageOf(true, it, null) })
        assertEquals(StageMode.SEARCH, HomeScreen.stageOf(true, NodeUiState.WAITING, SETTLING))
        NodeUiState.values().forEach { assertEquals(StageMode.SEARCH, HomeScreen.stageOf(false, it, null)) }
    }

    @Test
    fun nothingJumpsWhenTheStateChanges() {
        fun apart(a: Float, b: Float) = abs(a - b).let { minOf(it, 1 - it) }
        for (from in StageMode.values()) for (to in StageMode.values()) {
            val m = StageMotion(from)
            m.run(3f)
            m.goTo(to)
            repeat(90) {
                val look = m.look
                val phases = listOf(m.outer, m.inner, m.sweep, m.ring, m.signal, m.halo, m.gold)
                m.step(frame)
                val now = m.look
                val way = "$from to $to"
                listOf(m.outer, m.inner, m.sweep, m.ring, m.signal, m.halo, m.gold).zip(phases).forEach { (a, b) -> assertTrue(way, apart(a, b) < 0.03f) }
                listOf(now.gold - look.gold, now.sweep - look.sweep, now.rings - look.rings, now.signals - look.signals, now.light - look.light, now.amber - look.amber)
                    .forEach { assertTrue(way, abs(it) < 0.17f) }
                if (look.gold > 0f) assertTrue("$way: the gold ring", abs(now.arc - look.arc) < 11f)
            }
            assertEquals("$from to $to", StageLook.of(to).copy(arc = 0f), m.look.copy(arc = 0f))
        }
    }

    @Test
    fun theGoldRingClosesWithinTwoSecondsAndStandsStill() {
        val m = StageMotion(StageMode.WORK)
        m.run(5f)
        assertEquals(22f, m.look.arc, 0f)
        m.goTo(StageMode.DONE)
        m.run(2f)
        assertTrue(m.look.arc > 99f)
        m.run(2f)
        val still = m.gold
        m.run(1f)
        assertEquals(100f, m.look.arc, 0f)
        assertEquals(still, m.gold, 0f)
        // The next job begins with a short arc, not with a closed ring that opens.
        m.goTo(StageMode.SEARCH)
        m.run(3f)
        m.goTo(StageMode.WORK)
        m.step(frame)
        assertEquals(22f, m.look.arc, 0f)
    }

    @Test
    fun atRestOnlyTheBreathGoesOn() {
        for (mode in listOf(StageMode.REST, StageMode.STOPPED)) {
            val m = StageMotion(StageMode.WORK)
            m.goTo(mode)
            m.step(frame)
            assertTrue(!m.onlyBreathes)
            m.run(6f)
            assertTrue(m.onlyBreathes)
            val before = listOf(m.outer, m.inner, m.sweep, m.ring, m.signal, m.gold)
            val breath = m.halo
            m.run(1f)
            assertEquals(before, listOf(m.outer, m.inner, m.sweep, m.ring, m.signal, m.gold))
            assertTrue(m.halo != breath)
        }
    }

    /** Founder 3547: the light in the middle is the sign of work, and of nothing else. */
    @Test
    fun theLightInTheMiddleShowsOnlyAtWork() {
        for (mode in StageMode.values()) assertEquals(mode.name, if (mode == StageMode.WORK) 1f else 0f, StageLook.of(mode).nucleus, 0f)
        val m = StageMotion(StageMode.SEARCH)
        m.goTo(StageMode.WORK)
        m.step(frame)
        assertTrue(m.look.nucleus > 0f && m.look.nucleus < 1f) // it comes softly
        m.run(3f)
        assertEquals(1f, m.look.nucleus, 0f)
        m.goTo(StageMode.DONE)
        m.run(3f)
        assertEquals(0f, m.look.nucleus, 0f)
    }

    @Test
    fun workTurnsTheOuterRingOnceInTwelveSeconds() {
        val m = StageMotion(StageMode.WORK)
        m.run(3f)
        assertEquals(0.25f, m.outer, 0.005f)
        val asleep = StageMotion(StageMode.WORK)
        asleep.step(3600f) // a phone that slept an hour goes on where it stood
        assertTrue(asleep.outer < 0.01f)
    }

    @Test
    fun theCurvesAreTheStyleSheets() {
        assertEquals(0f, StageMotion.ease(0.42f, 0.58f, 0f), 0f)
        assertEquals(1f, StageMotion.ease(0.42f, 0.58f, 1f), 0f)
        assertEquals(0.5f, StageMotion.ease(0.42f, 0.58f, 0.5f), 0.001f)
        assertEquals(0.315f, StageMotion.ease(0.42f, 1f, 0.5f), 0.005f) // ease-in
        assertEquals(0.685f, StageMotion.ease(0f, 0.58f, 0.5f), 0.005f) // ease-out
        assertEquals(1f, StageMotion.swing(0.5f), 0f)
    }
}
