package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeWakeTest {
    @Test fun aLongSleepIsSaidAndAShortOneIsNot() {
        assertNull(NodeWake.sleptWords(1_000, 1_000)); assertNull(NodeWake.sleptWords(1_000, 120_999)); assertNull(NodeWake.sleptWords(5_000, 1_000))
        assertEquals("the phone slept, 23 min longer than asked", NodeWake.sleptWords(0, 23 * 60_000L + 59_999))
    }
    @Test fun oneWakeOutlastsTheMinuteThatIsWatchedAfterHeat() = assertTrue(NodeWake.HOLD_MS >= ThermalLimits().stableMs + 20_000)
    @Test fun aSleepIsNoLineOfItsOwnOnTheFirstScreen() = assertNull(Happened.keyOf(NodeTerminalEvent(1, "slept", NodeTerminalLevel.WAIT, "the phone slept, 23 min longer than asked")))
}
