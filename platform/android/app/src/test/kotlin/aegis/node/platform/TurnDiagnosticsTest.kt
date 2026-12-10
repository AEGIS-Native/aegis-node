package aegis.node.platform
import org.junit.Assert.*
import org.junit.Test
class TurnDiagnosticsTest {
    @Test fun contentionAndLockIoAreDistinctAndBounded() {
        assertTrue(TurnDiagnostics.failure(-23,null).contains("holder unknown"))
        assertTrue(TurnDiagnostics.failure(-29,null).contains("own process lock observed"))
        for (code in -35..-30) {
            val text=TurnDiagnostics.failure(code,"private raw path")
            assertTrue(text.contains("IO"))
            assertFalse(text.contains("Busy"))
            assertFalse(text.contains("private raw path"))
        }
        assertEquals(13,(-35..-23).map{TurnDiagnostics.failure(it,null)}.toSet().size)
    }
    @Test fun stableStageNamesAndUnknownCallbacksAreBounded() {
        val stages=(-22..-10).map{TurnDiagnostics.failure(it,null)}
        assertEquals(13,stages.toSet().size)
        assertTrue(TurnDiagnostics.failure(-12,"Hub node status transport").contains("Hub node status transport"))
        assertFalse(TurnDiagnostics.failure(-12,"raw private exception").contains("raw private exception"))
        assertTrue(TurnDiagnostics.failure(-999,null).startsWith("Native turn unavailable"))
    }
}
