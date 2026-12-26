package aegis.node.platform
import org.junit.Assert.*
import org.junit.Test
class WorkerQualificationDiagnosticTest {
    @Test fun exitAndSignalAreDistinctClosedNumericDetails() {
        assertEquals("Worker qualification: child exit or workload mismatch [completion probe]; child exit 24",
            WorkerQualificationDiagnostic.parse(7,0,1,1,24)!!.text())
        assertEquals("Worker qualification: child exit or workload mismatch [stop/reap probe]; child signal 6",
            WorkerQualificationDiagnostic.parse(7,0,2,2,6)!!.text())
        assertNull(WorkerQualificationDiagnostic.parse(7,0,0,1,24))
        assertNull(WorkerQualificationDiagnostic.parse(7,0,1,2,0))
        assertNull(WorkerQualificationDiagnostic.parse(7,0,1,1,256))
        assertNull(WorkerQualificationDiagnostic.parse(7,0,1,0,24))
    }
    @Test fun closedCodesKeepUncertainOutcomesFenced() {
        val missing=WorkerQualificationDiagnostic.parse(2,0)!!
        assertFalse(missing.uncertain)
        assertEquals("Worker qualification: not extracted / missing worker",missing.text())
        assertTrue(WorkerQualificationDiagnostic.parse(4,1)!!.uncertain)
        assertTrue(WorkerQualificationDiagnostic.parse(15,0)!!.uncertain)
        assertEquals("Worker qualification: resident memory limit exceeded [completion probe]; child signal 9",
            WorkerQualificationDiagnostic.parse(16,0,1,2,9)!!.text())
        assertEquals("resident memory measurement unavailable",WorkerQualificationDiagnostic.parse(17,0)!!.reason)
        assertEquals("the first check gave a wrong answer",WorkerQualificationDiagnostic.parse(18,0,3)!!.reason)
        val lost=WorkerQualificationDiagnostic.parse(19,0,1)!!
        assertEquals("the worker no longer listened",lost.reason);assertFalse(lost.uncertain)
        assertNull(WorkerQualificationDiagnostic.parse(20,0))
        assertNull(WorkerQualificationDiagnostic.parse(1,2))
    }

    @Test fun aJobThatEndsEarlySaysWhy() {
        assertEquals("The job stopped early: the time for this job ended",
            WorkerQualificationDiagnostic.parse(10,0,4,2,9,2)!!.text())
        assertEquals("The job stopped early: child exit or workload mismatch (exit 24)",
            WorkerQualificationDiagnostic.parse(7,0,4,1,24,0)!!.text())
        assertNull(WorkerQualificationDiagnostic.parse(7,0,4,1,24,7))
    }
}
