package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean

class BackgroundTurnGateTest {
    @Test fun stoppedTurnRetainsSlotUntilRunnerExits() {
        val gate=BackgroundTurnGate()
        val a=gate.acquire()!!
        assertNull(gate.acquire())
        gate.stop(a)
        assertTrue(a.get())
        assertNull(gate.acquire())
        assertTrue(gate.release(a))
        val b=gate.acquire()!!
        assertFalse(b.get())
        assertFalse(gate.release(a))
        assertNull(gate.acquire())
        assertTrue(gate.release(b))
    }
    @Test fun safetyReadCannotOutliveStopOrPolicyChange() {
        for (scenario in 0..8) {
            val stop=AtomicBoolean(scenario==1)
            var policy=true
            var policies=0
            var reads=0
            var validations=0
            val allowed=activeTurnSafety(stop,
                policyCurrent={
                    policies++
                    if(scenario==2) policy=false
                    if(scenario==3 || scenario==7 && policies==2) stop.set(true)
                    policy
                },
                refresh={
                    reads++
                    if(scenario==4) stop.set(true)
                    if(scenario==5) policy=false
                    scenario!=6
                },
                sampleSafe={
                    validations++
                    if(scenario==8) stop.set(true)
                    true
                })
            assertEquals("case $scenario",scenario==0,allowed)
            assertEquals(if(scenario in 1..3) 0 else 1,reads)
            assertEquals(if(scenario==0 || scenario==8) 1 else 0,validations)
        }
        assertFalse(activeTurnSafety(AtomicBoolean(false),{true},{true},{false}))
    }
    @Test fun staleCancellationCannotAffectReplacement() {
        val gate=BackgroundTurnGate()
        val a=gate.acquire()!!
        assertTrue(gate.release(a))
        val b=gate.acquire()!!
        gate.stop(a)
        assertFalse(b.get())
        assertFalse(gate.release(a))
        assertNull(gate.acquire())
        assertTrue(gate.release(b))
    }
}
