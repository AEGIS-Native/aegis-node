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
    @Test fun executionSubstagesShowClosedNumericCodesAndSafeAction() {
        val codes=(-47..-37).map{TurnDiagnostics.failure(it,"raw private path")}
        assertEquals(11,codes.toSet().size)
        for (code in -47..-37) {
            val message=TurnDiagnostics.failure(code,"raw private path")
            assertTrue(message.contains("(code $code)"))
            assertTrue(message.contains("Your existing data was kept."))
            assertFalse(message.contains("raw private path"))
        }
        assertTrue(TurnDiagnostics.failure(-37,null).contains("keep app paused"))
        assertTrue(TurnDiagnostics.failure(-42,null).contains("receipt invalid or mismatched"))
        assertTrue(TurnDiagnostics.failure(-44,null).contains("ledger begin failed"))
        assertTrue(TurnDiagnostics.failure(-46,null).contains("Worker outcome uncertain"))
    }
    @Test fun stableStageNamesAndUnknownCallbacksAreBounded() {
        val stages=(-22..-10).map{TurnDiagnostics.failure(it,null)}
        assertEquals(13,stages.toSet().size)
        assertTrue(TurnDiagnostics.failure(-12,"Hub node status transport").contains("Hub node status transport"))
        assertFalse(TurnDiagnostics.failure(-12,"raw private exception").contains("raw private exception"))
        assertTrue(TurnDiagnostics.failure(-999,null).startsWith("Native turn unavailable"))
    }
    @Test fun userSentencesLeadWithPlainTextAndKeepTheCodeLast() {
        assertEquals("Resource ledger Busy (holder unknown). Your existing data was kept.", TurnDiagnostics.failure(-23,null))
        assertEquals("This phone is not allowed to run work right now; check it in AEGIS Hub. Your existing data was kept. (code -39)", TurnDiagnostics.failure(-39,null))
        assertEquals("Original lease expired; keep app paused. Your existing data was kept. (code -37)", TurnDiagnostics.failure(-37,null))
    }
}
