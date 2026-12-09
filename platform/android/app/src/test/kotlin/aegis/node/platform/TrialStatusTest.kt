package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class TrialStatusTest {
    @Test fun loadedLibraryCannotActivateWork() {
        val text = trialStatus(true, AndroidResourceSample(1000, 75, true, true, false, 104857600, false))
        assertTrue(text.contains("Native library: loaded"))
        assertTrue(text.contains("Battery: 75%"))
        assertTrue(text.contains("100 MiB (observation only)"))
        assertTrue(text.contains("Enrollment: local pairing incomplete"))
        assertTrue(text.contains("Mission execution: stopped"))
        assertTrue(text.contains("CPU capacity / enforced limit: unverified"))
    }
    @Test fun pairedServiceStatusIsNotHardcodedOrCapacityProof() {
        val text=trialStatus(true,null,true,true,NodeUiState.CHECKING)
        assertTrue(text.contains("Node service: foreground"))
        assertTrue(text.contains("Enrollment: local credentials present"))
        assertTrue(text.contains("checking / waiting"))
        assertTrue(text.contains("CPU capacity / enforced limit: unverified"))
        assertFalse(text.contains("Enrollment: not attempted"))
    }
    @Test fun missingEvidenceRemainsUnavailable() {
        val text = trialStatus(false, null)
        assertTrue(text.contains("Native library: unavailable"))
        assertTrue(text.contains("Local resource observation: unavailable"))
        assertTrue(text.contains("Mission execution: stopped"))
        assertFalse(text.contains("Battery: 0%"))
    }
    @Test fun ownerLimitsAndUnsafeStateDenyPowerThermal() {
        val sample = AndroidResourceSample(1000, 40, false, true, false, 1024, false)
        assertFalse(sample.permitsPowerThermal(50, false, false, 1))
        assertFalse(sample.permitsPowerThermal(30, true, false, 1))
        assertFalse(sample.copy(thermalSafe = false).permitsPowerThermal(30, false, false, 1))
        assertFalse(sample.copy(lowMemory = true).permitsPowerThermal(30, false, false, 1))
        assertTrue(sample.permitsPowerThermal(30, false, false, 1024))
    }
}
