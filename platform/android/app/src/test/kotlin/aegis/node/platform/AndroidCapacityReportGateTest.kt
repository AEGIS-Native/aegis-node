package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class AndroidCapacityReportGateTest {
    private fun frame()=AndroidCapacityFrame(
        "https://ai-agent-world-staging.tradefabric-ops.workers.dev",
        "own_1111111111111111","agt_1111111111111111","nod_1111111111111111","nodcred_1111111111111111",
        1,1,1000,86_401_000,600_000_000,600_000_000,2000,62_000)
    @Test fun unchangedExpiryNeverBecomesHeartbeat(){
        val gate=AndroidCapacityReportGate();val f=frame()
        assertTrue(gate.reserve(f,1000))
        gate.complete(1100)
        assertFalse(gate.reserve(f.copy(observed=200_000,expires=250_000),200_000))
        assertTrue(gate.reserve(f.copy(remaining=f.remaining-2_000_000),200_000))
        assertFalse(gate.reserve(f.copy(remaining=f.remaining-2_000_000),400_000))
    }
    @Test fun changeCoalescesAndSafetyTransitionDoesNotResetRateBound(){
        val gate=AndroidCapacityReportGate();val f=frame()
        assertTrue(gate.reserve(f,1000));gate.complete(2000)
        gate.invalidateState()
        assertFalse(gate.reserve(f.copy(remaining=0),2500))
        assertTrue(gate.reserve(f.copy(remaining=0),32000));gate.complete(33000)
        assertFalse(gate.reserve(f,34000))
        assertTrue(gate.reserve(f,63000))
        assertFalse(gate.reserve(f,120000))
    }
    @Test fun waitingBadgeExplainsLocalSelection(){
        assertEquals("Waiting: Remaining CPU allowance too low",
            NodeLiveStatus.badgeText(NodeUiState.WAITING,"Remaining CPU allowance too low"))
    }
}
