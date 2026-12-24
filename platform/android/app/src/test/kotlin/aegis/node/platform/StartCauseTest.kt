package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class StartCauseTest {
    @Test fun everyStartSaysExactlyWhyItStarted() {
        assertEquals("you tapped Start", StartCause.TAPPED_START.words)
        assertEquals("started after a restart", StartCause.AFTER_RESTART.words)
        assertEquals("started after an update", StartCause.AFTER_UPDATE.words)
        assertEquals("started again with new settings", StartCause.NEW_SETTINGS.words)
        assertEquals(StartCause.entries.size, StartCause.entries.map { it.words }.toSet().size)
    }

    @Test fun everyStopSaysExactlyWhyItStopped() {
        assertEquals("you tapped Stop", StopCause.TAPPED_STOP.words)
        assertEquals("you saved new settings", StopCause.SETTINGS_CHANGED.words)
        assertEquals(StopCause.entries.size, StopCause.entries.map { it.words }.toSet().size)
    }

    @Test fun theOneTapNoticeNamesTheEventThatHappened() {
        val keys = listOf(StartCause.AFTER_RESTART, StartCause.AFTER_UPDATE, StartCause.BY_ALARM).map(StartAgain::oneTapTextKey)
        assertEquals(listOf(R.string.start_again_one_tap_restarted, R.string.start_again_one_tap_updated, R.string.start_again_one_tap_ended), keys)
        assertEquals(3, keys.toSet().size)
    }
}
