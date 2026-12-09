package aegis.node.platform
import org.junit.Assert.*
import org.junit.Test
class TurnDiagnosticsTest {
    @Test fun stableStageNamesAndUnknownCallbacksAreBounded() {
        val stages=(-22..-10).map{TurnDiagnostics.failure(it,null)}
        assertEquals(13,stages.toSet().size)
        assertTrue(TurnDiagnostics.failure(-12,"Hub node status transport").contains("Hub node status transport"))
        assertFalse(TurnDiagnostics.failure(-12,"raw private exception").contains("raw private exception"))
        assertTrue(TurnDiagnostics.failure(-999,null).startsWith("Native turn unavailable"))
    }
}
