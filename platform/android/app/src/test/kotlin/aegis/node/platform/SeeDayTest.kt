package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SeeDayTest {
    private val h = 3_600_000L
    private fun SeeDay.itself(day: Long, at: Long, net: SeeNet = SeeNet.WIFI, wifiOnly: Boolean = false) = no(day, at, true, net, wifiOnly)
    private fun SeeDay.press(day: Long, at: Long, net: SeeNet = SeeNet.WIFI, wifiOnly: Boolean = false) = no(day, at, false, net, wifiOnly)

    @Test fun oneLookADayAndTheNextDayAgain() {
        assertNull(SeeDay().itself(100, 50 * h))
        val seen = SeeDay().begun(100, 50 * h, true, SeeNet.WIFI).ended(SeeOutcome.SEEN)
        assertEquals(SeeNo.HAD_TODAY, seen.itself(100, 60 * h))
        assertTrue(seen.doneOn(100)); assertFalse(seen.doneOn(101))
        assertNull(seen.itself(101, 74 * h))
    }
    @Test fun aPressCountsForTheDayAndIsNeverHeldUpByIt() {
        val seen = SeeDay().begun(100, 50 * h, false, SeeNet.WIFI).ended(SeeOutcome.SEEN)
        assertEquals(SeeNo.HAD_TODAY, seen.itself(100, 51 * h))
        assertNull(seen.press(100, 50 * h + 1))
    }
    @Test fun aLookThatSawNothingIsTriedAgainAfterAnHourAndThreeTimes() {
        for (nothing in listOf(null, SeeOutcome.NOT_SEEN, SeeOutcome.STOPPED_BY_OWNER, SeeOutcome.STOPPED_AT_LIMIT, SeeOutcome.LEFT_THE_LIST)) {
            var d = SeeDay()
            for (n in 0 until 3) {
                assertNull("$nothing $n", d.itself(100, (50 + n) * h))
                d = d.begun(100, (50 + n) * h, true, SeeNet.WIFI).ended(nothing)
                assertEquals(SeeNo.LATER, d.itself(100, (50 + n) * h + h - 1))
            }
            assertEquals(SeeNo.LATER, d.itself(100, 60 * h))
            assertNull(d.itself(101, 74 * h))
        }
    }
    @Test fun aPageThatDidNotComeIsAnAnswerForTheDay() =
        assertEquals(SeeNo.HAD_TODAY, SeeDay().begun(100, 50 * h, true, SeeNet.WIFI).ended(SeeOutcome.NOT_REACHED).itself(100, 60 * h))
    @Test fun aClockThatWasSetBackHoldsNothingUp() {
        val ahead = SeeDay().begun(400, 9000 * h, true, SeeNet.WIFI).ended(SeeOutcome.NOT_SEEN)
        assertNull(ahead.itself(100, 50 * h))
    }
    @Test fun mobileDataTwiceADayWhoeverAsked() {
        var d = SeeDay().begun(100, 50 * h, true, SeeNet.MOBILE).ended(SeeOutcome.SEEN)
        assertNull(d.press(100, 51 * h, SeeNet.MOBILE))
        d = d.begun(100, 51 * h, false, SeeNet.MOBILE).ended(SeeOutcome.SEEN)
        assertEquals(SeeNo.MOBILE_ENOUGH, d.press(100, 52 * h, SeeNet.MOBILE))
        assertNull(d.press(100, 52 * h, SeeNet.WIFI)); assertNull(d.press(101, 74 * h, SeeNet.MOBILE))
    }
    @Test fun onlyWifiAndNoNet() {
        for (net in listOf(SeeNet.MOBILE, SeeNet.OTHER)) { assertEquals(SeeNo.NOT_ON_WIFI, SeeDay().press(100, h, net, true)); assertNull(SeeDay().press(100, h, net)) }
        assertNull(SeeDay().press(100, h, SeeNet.WIFI, true))
        assertEquals(SeeNo.NO_NET, SeeDay().press(100, h, SeeNet.NONE, true))
    }
}
