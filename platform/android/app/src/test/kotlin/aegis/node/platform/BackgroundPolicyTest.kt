package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class BackgroundPolicyTest {
    private val p = BackgroundPolicy(1,40,true,false,1024)
    private val sample = AndroidResourceSample(1000,80,true,true,false,2048,false)
    @Test fun freshSafeObservationIsNotExecutionAuthority() {
        assertEquals(BackgroundObservation.SAFE_OBSERVED,observeBackground(p,sample,1001))
        assertFalse(p.copy(generation=0).permits(sample,1001))
        assertFalse(p.copy(minimumFreeMemory=0).permits(sample,1001))
    }
    @Test fun ownerAndSystemLimitsNarrow() {
        for (s in listOf(sample.copy(batteryPercent=39),sample.copy(charging=false),
            sample.copy(powerSaveMode=true),sample.copy(thermalSafe=false),
            sample.copy(lowMemory=true),sample.copy(availableMemoryBytes=1023))) {
            assertEquals(BackgroundObservation.RESTRICTED,observeBackground(p,s,1001))
        }
    }
    @Test fun missingStaleAndClockRegressionFailClosed() {
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,null,1001))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,6000))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,999))
    }
}
