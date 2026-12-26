package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsInForceTest {
    private val totalRam = 8192L

    @Test fun withoutARunningPolicyTheSavedSettingsAreShown() {
        val saved = OwnerSavedLimits(
            batteryPercent = 41,
            chargingOnly = true,
            memoryMiB = 2048L,
            cpuMinutes = 90,
            allowPowerSaver = true
        )
        val shown = SettingsResolver.inForce(null, null, saved, totalRam)
        assertEquals(41, shown.ownerBatteryChoice())
        assertTrue(shown.chargingOnly)
        assertEquals(2048L, shown.memoryMiB)
        assertEquals(90, shown.ownerCpuChoice())
        assertTrue(shown.allowPowerSaver)
    }

    @Test fun theRunningPolicyWinsOverTheSavedSettings() {
        val saved = OwnerSavedLimits(
            batteryPercent = 41,
            chargingOnly = false,
            memoryMiB = 2048L,
            cpuMinutes = 90,
            allowPowerSaver = false
        )
        val policy = BackgroundPolicy(3L, 55, true, true, 512L * 1048576L)
        val shown = SettingsResolver.inForce(policy, 120, saved, totalRam)
        assertEquals(55, shown.ownerBatteryChoice())
        assertTrue(shown.chargingOnly)
        assertEquals(512L, shown.memoryMiB)
        assertEquals(120, shown.ownerCpuChoice())
        assertTrue(shown.allowPowerSaver)
    }

    @Test fun noOwnerLimitStaysNoOwnerLimit() {
        val policy = BackgroundPolicy(1L, NO_OWNER_BATTERY_LIMIT, false, false, 256L * 1048576L)
        val shown = SettingsResolver.inForce(
            policy,
            ContinuousAllocation.NO_OWNER_CAP,
            OwnerSavedLimits(),
            totalRam
        )
        assertFalse(shown.batteryCap)
        assertEquals(NO_OWNER_BATTERY_LIMIT, shown.ownerBatteryChoice())
        assertFalse(shown.cpuCap)
        assertEquals(ContinuousAllocation.NO_OWNER_CAP, shown.ownerCpuChoice())
    }

    @Test fun theShownLimitIsTheOneThatWouldPermitWork() {
        val now = 1_000L
        val sample = AndroidResourceSample(
            observedAtMs = now,
            batteryPercent = 90,
            charging = false,
            thermalSafe = true,
            powerSaveMode = false,
            availableMemoryBytes = 4096L * 1048576L,
            lowMemory = false
        )
        val policy = BackgroundPolicy(1L, 50, false, false, 2048L * 1048576L)
        val shown = SettingsResolver.inForce(policy, 60, OwnerSavedLimits(), totalRam)
        assertTrue(policy.permits(sample, now + 1L))
        assertTrue(shown.ownerBatteryChoice() <= sample.batteryPercent)
        assertTrue(sample.availableMemoryBytes / 1048576L >= shown.memoryMiB)
        val stricter = policy.copy(minimumBattery = 95)
        assertFalse(stricter.permits(sample, now + 1L))
        assertEquals(95, SettingsResolver.inForce(stricter, 60, OwnerSavedLimits(), totalRam).ownerBatteryChoice())
    }

    @Test fun anUnsavedDraftIsNeverAnInput() {
        // The decision takes only what runs and what is saved; there is no draft parameter.
        // An edited-but-unsaved value therefore cannot be shown as a limit in force.
        val saved = OwnerSavedLimits(batteryPercent = 41, cpuMinutes = 90)
        val policy = BackgroundPolicy(1L, 55, false, false, 512L * 1048576L)
        assertEquals(55, SettingsResolver.inForce(policy, 60, saved, totalRam).ownerBatteryChoice())
        assertEquals(41, SettingsResolver.inForce(null, null, saved, totalRam).ownerBatteryChoice())
    }
}
