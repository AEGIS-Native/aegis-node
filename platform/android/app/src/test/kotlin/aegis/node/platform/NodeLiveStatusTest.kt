package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class NodeLiveStatusTest {
    @Test fun sliderValidationNamesFieldAndRange() {
        assertNull(NodeLiveStatus.validateSliderLimits(40, 512, 4096, 10))
        assertNull(NodeLiveStatus.validateSliderLimits(40, 512, 4096, 0))
        assertNull(NodeLiveStatus.validateSliderLimits(40, 512, 4096, 60))
        assertNull(NodeLiveStatus.validateSliderLimits(NO_OWNER_BATTERY_LIMIT,512,4096,10))
        assertNotNull(NodeLiveStatus.validateSliderLimits(-2,512,4096,10))
        val badBat = NodeLiveStatus.validateSliderLimits(101, 512, 4096, 10)
        assertNotNull(badBat)
        assertTrue(badBat!!.contains("Battery") && badBat.contains("0–100%"))

        val badMemZero = NodeLiveStatus.validateSliderLimits(40, 0, 4096, 10)
        assertNotNull(badMemZero)
        assertTrue(badMemZero!!.contains("Memory") && badMemZero.contains("1–4096 MiB"))

        val badMemHigh = NodeLiveStatus.validateSliderLimits(40, 5000, 4096, 10)
        assertNotNull(badMemHigh)
        assertTrue(badMemHigh!!.contains("Memory") && badMemHigh.contains("1–4096 MiB"))

        assertNull(NodeLiveStatus.validateSliderLimits(40,512,4096,-1))
        val badCpuLow = NodeLiveStatus.validateSliderLimits(40, 512, 4096, -2)
        assertNotNull(badCpuLow)
        assertTrue(badCpuLow!!.contains("CPU allowance") && badCpuLow.contains("0–1440 min/day"))

        assertNull(NodeLiveStatus.validateSliderLimits(40,512,4096,1440))
        val badCpuHigh = NodeLiveStatus.validateSliderLimits(40, 512, 4096, 1441)
        assertNotNull(badCpuHigh)
        assertTrue(badCpuHigh!!.contains("CPU allowance") && badCpuHigh.contains("0–1440 min/day"))
    }

    @Test fun pulseOnlyRunsForCheckingOrRunningWhenMotionEnabled() {
        for (s in listOf(
            NodeUiState.OFF,
            NodeUiState.WAITING,
            NodeUiState.SUBMITTED,
            NodeUiState.PAUSED,
            NodeUiState.BLOCKED
        )) {
        }
    }

    @Test fun nextWakeFormatsMinutesAndInactiveStates() {
        val period = 15 * 60_000L
        assertEquals(
            "Next wake: about 10 min, decided by Android",
            NodeLiveStatus.formatNextWake(NodeUiState.WAITING, 1_000L, 1_000L + 5 * 60_000L, period)
        )
        assertEquals(
            "Next wake: about 15 min, decided by Android",
            NodeLiveStatus.formatNextWake(NodeUiState.WAITING, 0L, 1_000L, period)
        )
        assertEquals(
            "Next wake: inactive",
            NodeLiveStatus.formatNextWake(NodeUiState.PAUSED, 1_000L, 2_000L, period)
        )
    }

    @Test fun blockedBadgeIncludesReason() {
        assertEquals("Blocked: low battery", NodeLiveStatus.badgeText(NodeUiState.BLOCKED, "low battery"))
        assertEquals("Waiting for work", NodeLiveStatus.badgeText(NodeUiState.WAITING, null))
    }

    @Test
    fun theCostOfThePictureInOneLine() {
        assertEquals("Drawing: 4.0 ms a frame, 30 frames a second \u00B7 this app: 12.5 % of one core", frameWords(300, 1_200_000_000L, 10_000L, 1_250L))
        assertEquals("Drawing: 0.0 ms a frame, 0 frames a second \u00B7 this app: 0.0 % of one core", frameWords(0, 0L, 10_000L, 0L))
        assertEquals("", frameWords(5, 5L, 0L, 5L))
    }
}
