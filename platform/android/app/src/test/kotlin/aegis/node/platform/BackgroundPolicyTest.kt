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
    @Test fun thermalSignalFallbackAndStricterGuardWin() {
        val limits = ThermalLimits()
        assertEquals(ThermalMode.NORMAL, thermalMode(null, 410, false, limits))
        assertEquals(ThermalMode.NORMAL, thermalMode(-1, 410, false, limits))
        assertEquals(ThermalMode.NORMAL, thermalMode(0, null, false, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(null, null, false, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(-1, Int.MIN_VALUE, false, limits))
        assertEquals(ThermalMode.REDUCED, thermalMode(2, 410, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(3, 410, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(0, 450, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(null, 450, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(0, 410, true, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(0, 410, false, ThermalLimits(460,420)))
    }
    @Test fun coolingNeedsContinuousMonotonicEvidence() {
        val g = ThermalRecovery()
        assertEquals(ThermalMode.STOP, g.update(3,450,false,0))
        assertEquals(ThermalMode.STOP, g.update(0,430,false,1000))
        for (t in 2000L..61000L step 1000) assertEquals(ThermalMode.STOP,g.update(null,420,false,t))
        assertEquals(ThermalMode.NORMAL,g.update(null,420,false,62000))
        assertEquals(ThermalMode.STOP,g.update(3,410,false,63000))
        assertEquals(ThermalMode.STOP,g.update(0,410,false,64000))
        assertEquals(ThermalMode.STOP,g.update(0,410,false,130000)) // gap is not evidence
        assertEquals(ThermalMode.STOP,g.update(0,410,false,129999)) // clock regression
    }
    @Test fun missingStaleAndClockRegressionFailClosed() {
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,null,1001))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,6000))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,999))
    }
}
