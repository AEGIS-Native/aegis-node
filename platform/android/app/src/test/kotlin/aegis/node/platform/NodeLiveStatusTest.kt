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
        assertTrue(NodeLiveStatus.shouldPulse(NodeUiState.CHECKING, 1.0f))
        assertTrue(NodeLiveStatus.shouldPulse(NodeUiState.RUNNING, 1.0f))
        assertFalse(NodeLiveStatus.shouldPulse(NodeUiState.CHECKING, 0.0f))
        assertFalse(NodeLiveStatus.shouldPulse(NodeUiState.RUNNING, 0.0f))
        for (s in listOf(
            NodeUiState.OFF,
            NodeUiState.WAITING,
            NodeUiState.SUBMITTED,
            NodeUiState.PAUSED,
            NodeUiState.BLOCKED
        )) {
            assertFalse(NodeLiveStatus.shouldPulse(s, 1.0f))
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

    @Test fun serviceCompletionPreservesFailureAcrossPauseAndRejectsOldRunner() {
        val reason = "Turn refused or uncertain; reconcile before restart"
        // Pause has already disabled the policy, but retains its generation.
        assertEquals(reason, NodeLiveStatus.serviceCompletion(7,7,reason,false,null)?.blockedReason)
        assertEquals(reason, NodeLiveStatus.serviceCompletion(7,7,reason,false,"old waiting reason")?.blockedReason)
        assertEquals("Exact native refusal", NodeLiveStatus.serviceCompletion(7,7,reason,true,"Exact native refusal")?.blockedReason)
        assertEquals(reason, NodeLiveStatus.serviceCompletion(7,7,reason,true," ")?.blockedReason)
        val clean=NodeLiveStatus.serviceCompletion(7,7,null,false,null)
        assertNotNull(clean);assertNull(clean?.blockedReason)
        assertNull(NodeLiveStatus.serviceCompletion(6,7,reason,true,"old failure"))
        assertNull(NodeLiveStatus.serviceCompletion(6,7,null,false,null))
        assertNull(NodeLiveStatus.serviceCompletion(0,0,reason,false,null))
        assertNull(NodeLiveStatus.serviceCompletion(-1,-1,reason,false,null))
    }

    @Test fun blockedBadgeIncludesReason() {
        assertEquals("Blocked: low battery", NodeLiveStatus.badgeText(NodeUiState.BLOCKED, "low battery"))
        assertEquals("Waiting for work", NodeLiveStatus.badgeText(NodeUiState.WAITING, null))
    }
}
