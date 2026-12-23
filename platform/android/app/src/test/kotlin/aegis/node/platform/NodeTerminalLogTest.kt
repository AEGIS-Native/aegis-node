package aegis.node.platform

import org.junit.Assert.assertEquals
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
}
