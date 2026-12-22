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
        log.append(4_000L, "resting", NodeTerminalLevel.WAIT, "next check ~15 min")

        val lines = log.renderLines(limit = 5)
        assertEquals(3, lines.size)
        assertEquals("00:00:02  claimed  dev-android-founder-1", lines[0])
        assertEquals("00:00:03  done     submitted sha256:080acf35", lines[1])
        assertEquals("00:00:04  resting  next check ~15 min", lines[2])
    }

    @Test
    fun appendFromSnapshotDeduplicatesIdenticalTicksAndLogsTransitions() {
        val log = NodeTerminalLog(maxEntries = 10, timeZone = TimeZone.getTimeZone("UTC"))
        val waiting = NodeLiveSnapshot(
            state = NodeUiState.WAITING,
            blockedReason = null,
            lastWakeMs = 0L,
            nextWakeMinutes = 15,
            wakesToday = 3L,
            missionsDoneToday = 1L,
            cpuUsedUsToday = 100_000L,
            cpuLimitUsToday = 3_600_000_000L,
            activeMissionName = null,
            activeElapsedSec = 0L,
            activeCpuUsedUs = 0L,
            activeCpuReservedUs = 0L
        )
        log.appendFromSnapshot(waiting, 10_000L)
        log.appendFromSnapshot(waiting, 11_000L)
        assertEquals(1, log.recent().size)

        val running = waiting.copy(state = NodeUiState.RUNNING, activeMissionName = "dev-android-founder-1")
        log.appendFromSnapshot(running, 12_000L)
        assertEquals(2, log.recent().size)
        assertTrue(log.renderLines().last().contains("working on dev-android-founder-1"))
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
        assertFalse(waiting.allowsPulse)
        assertFalse(off.allowsPulse)
        assertEquals(0.0f, off.baseAuraAlpha, 0.001f)
        assertNotNull(blocked.warningRingHex)
        assertNull(running.warningRingHex)
    }
}
