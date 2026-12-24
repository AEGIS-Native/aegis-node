package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class TerminalViewTest {
    private fun e(at: Long, tag: String, message: String) = NodeTerminalEvent(at, tag, NodeTerminalLevel.INFO, message)

    @Test fun theTwoLogsStandByTimeAndARepeatStandsOnce() {
        val engine = listOf(e(1, "check", "reporting to the Hub"), e(3, "check", "reporting to the Hub"), e(5, "check", "reporting to the Hub"))
        val got = TerminalView.lines(engine, listOf(e(4, "work", "2 units")))
        assertEquals(listOf(3L, 4L, 5L), got.map { it.timestampMs })
    }

    @Test fun eachLineHasItsKind() {
        assertEquals(TermKind.MATCH, TerminalView.kindOf(e(1, "match", "12 cases match")))
        assertEquals(TermKind.HUB, TerminalView.kindOf(e(1, "hub", "report taken")))
        assertEquals(TermKind.THERM, TerminalView.kindOf(e(1, "resting", "watching temperature, 9 s")))
        assertEquals(TermKind.NODE, TerminalView.kindOf(e(1, "resting", "next look in 5 min")))
    }
}
