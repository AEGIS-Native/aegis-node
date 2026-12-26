package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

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
