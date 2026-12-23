package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class NodeTerminalLogTest {
    @Test
    fun ringBufferRetainsNewestEntriesAndFormatsMonospaceLines() {
        val log = NodeTerminalLog(maxEntries = 3, timeZone = TimeZone.getTimeZone("UTC"))
        log.append(1_000L, "check", NodeTerminalLevel.INFO, "first")
        log.append(2_000L, "claimed", NodeTerminalLevel.INFO, "dev-android-founder-1")
        log.append(3_000L, "done", NodeTerminalLevel.DONE, "submitted sha256:080acf35")
        log.append(4_000L, "resting", NodeTerminalLevel.WAIT, "next look in 5 min")

        val lines = log.renderLines(limit = 5)
        assertEquals(3, lines.size)
        assertEquals("00:00:02  claimed  dev-android-founder-1", lines[0])
        assertEquals("00:00:03  done     submitted sha256:080acf35", lines[1])
        assertEquals("00:00:04  resting  next look in 5 min", lines[2])
    }

    @Test
    fun shieldStageStyleMatchesActiveRestingPausedAndBlockedStates() {
        val running = AegisShieldStageStyle.forState(NodeUiState.RUNNING)
        val checking = AegisShieldStageStyle.forState(NodeUiState.CHECKING)
        val waiting = AegisShieldStageStyle.forState(NodeUiState.WAITING)
        val off = AegisShieldStageStyle.forState(NodeUiState.OFF)
        val blocked = AegisShieldStageStyle.forState(NodeUiState.BLOCKED)

        assertTrue(running.allowsPulse)
        assertTrue(checking.allowsPulse)
        assertTrue(running.pulseDurationMs in 1L until checking.pulseDurationMs)
        assertTrue(running.maxAuraAlpha > checking.maxAuraAlpha)
        assertTrue(running.baseAuraAlpha > checking.baseAuraAlpha)
        assertTrue(running.pulseMaxScale > checking.pulseMaxScale)
        assertFalse(waiting.allowsPulse)
        assertFalse(off.allowsPulse)
        assertEquals(0.0f, off.baseAuraAlpha, 0.001f)
        assertNotNull(blocked.warningRingHex)
        assertNull(running.warningRingHex)
    }
}
