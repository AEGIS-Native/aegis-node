package aegis.node.platform
import org.junit.Assert.*
import org.junit.Test
class WorkerQualificationDiagnosticTest {
    @Test fun closedCodesKeepUncertainOutcomesFenced() {
        val missing=WorkerQualificationDiagnostic.parse(2,0)!!
        assertFalse(missing.uncertain)
        assertEquals("Worker qualification: not extracted / missing worker",missing.text())
        assertTrue(WorkerQualificationDiagnostic.parse(4,1)!!.uncertain)
        assertTrue(WorkerQualificationDiagnostic.parse(15,0)!!.uncertain)
        assertNull(WorkerQualificationDiagnostic.parse(16,0))
        assertNull(WorkerQualificationDiagnostic.parse(1,2))
    }
}
