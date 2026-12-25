package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StepFlowTest {
    @Test fun notConnectedAlwaysShowsConnect() {
        assertEquals(AppStep.CONNECT, StepRouter.decide(connected = false, hasSavedLimits = false, setupConfirmed = false))
        assertEquals(AppStep.CONNECT, StepRouter.decide(connected = false, hasSavedLimits = true, setupConfirmed = false))
        assertEquals(AppStep.CONNECT, StepRouter.decide(connected = false, hasSavedLimits = false, setupConfirmed = true))
        assertEquals(AppStep.CONNECT, StepRouter.decide(connected = false, hasSavedLimits = true, setupConfirmed = true))
    }

    @Test fun connectedWithoutSavedLimitsOrSetupShowsSettings() {
        assertEquals(AppStep.SETTINGS, StepRouter.decide(connected = true, hasSavedLimits = false, setupConfirmed = false))
    }

    @Test fun connectedPhoneWithSavedLimitsOpensRunning() {
        // The Founder's phone: connected with limits saved, setup not yet confirmed in the new store.
        assertEquals(AppStep.RUNNING, StepRouter.decide(connected = true, hasSavedLimits = true, setupConfirmed = false))
        assertEquals(AppStep.RUNNING, StepRouter.decide(connected = true, hasSavedLimits = true, setupConfirmed = true))
        assertEquals(AppStep.RUNNING, StepRouter.decide(connected = true, hasSavedLimits = false, setupConfirmed = true))
    }

    @Test fun recommendedValuesFillUnsetFields() {
        val totalRam = 8192L
        val draft = SettingsResolver.resolve(OwnerSavedLimits(), totalRam)
        assertEquals(SettingsDraft.recommended(totalRam), draft)
        assertTrue(draft.batteryCap)
        assertEquals(30, draft.batteryPercent)
        assertFalse(draft.chargingOnly)
        assertEquals(8192L / 8L, draft.memoryMiB)
        assertFalse(draft.cpuCap) // a Node works without rest until its owner sets a limit
        assertEquals(ContinuousAllocation.NO_OWNER_CAP, draft.ownerCpuChoice())
        assertFalse(draft.allowPowerSaver)
        // Recommended values are local resource limits only; pairing consent is not part of this model.
        assertTrue(draft.isBatteryRecommended())
        assertTrue(draft.isPowerRecommended())
        assertTrue(draft.isCpuRecommended())
        assertTrue(draft.isMemoryRecommended(totalRam))
        assertTrue(draft.isPowerSaverRecommended())
    }

    @Test fun recommendedMemoryIsAnEighthOfRamAtLeastOne() {
        assertEquals(1024L, SettingsDraft.recommendedMemoryMiB(8192L))
        assertEquals(128L, SettingsDraft.recommendedMemoryMiB(1024L))
        assertEquals(1L, SettingsDraft.recommendedMemoryMiB(4L))
    }

    @Test fun ownerChoicesSurviveRecommendedDefaults() {
        val totalRam = 8192L
        val owner = OwnerSavedLimits(
            batteryPercent = 55,
            chargingOnly = true,
            memoryMiB = 2048L,
            cpuMinutes = 120,
            allowPowerSaver = true
        )
        val draft = SettingsResolver.resolve(owner, totalRam)
        assertEquals(55, draft.batteryPercent)
        assertTrue(draft.batteryCap)
        assertTrue(draft.chargingOnly)
        assertEquals(2048L, draft.memoryMiB)
        assertEquals(120, draft.cpuMinutes)
        assertTrue(draft.cpuCap)
        assertTrue(draft.allowPowerSaver)
        assertFalse(draft.isBatteryRecommended())
        assertFalse(draft.isPowerRecommended())
        assertFalse(draft.isCpuRecommended())
        assertFalse(draft.isMemoryRecommended(totalRam))
        assertFalse(draft.isPowerSaverRecommended())
    }

    @Test fun ownerMayKeepNoLimitChoices() {
        val totalRam = 8192L
        val owner = OwnerSavedLimits(
            batteryPercent = NO_OWNER_BATTERY_LIMIT,
            cpuMinutes = ContinuousAllocation.NO_OWNER_CAP
        )
        val draft = SettingsResolver.resolve(owner, totalRam)
        assertFalse(draft.batteryCap)
        assertEquals(NO_OWNER_BATTERY_LIMIT, draft.ownerBatteryChoice())
        assertEquals(30, draft.batteryPercent)
        assertFalse(draft.isBatteryRecommended())
        assertFalse(draft.cpuCap)
        assertEquals(ContinuousAllocation.NO_OWNER_CAP, draft.ownerCpuChoice())
        assertTrue(draft.isCpuRecommended())
    }

    @Test fun onlyTheOldHourGoesWithTheUpdateAndOnlyOnce() {
        assertTrue(SettingsResolver.isOldCpuAdvice(0, 60))
        for (own in listOf(120, 59, 0, ContinuousAllocation.NO_OWNER_CAP, null)) assertFalse("$own", SettingsResolver.isOldCpuAdvice(0, own))
        assertFalse(SettingsResolver.isOldCpuAdvice(SettingsStore.START_TEXT, 60)) // chosen after the words of version 7
        // Version 12 says that tests run here: whoever read the words of version 11 (number 2) must read them again before any test file is asked for.
        assertTrue(SettingsStore.START_TEXT >= 3)
    }

    @Test fun invalidSavedValuesFallBackToRecommended() {
        val totalRam = 8192L
        val owner = OwnerSavedLimits(
            batteryPercent = 150,
            memoryMiB = 0L,
            cpuMinutes = 2000
        )
        val draft = SettingsResolver.resolve(owner, totalRam)
        assertEquals(30, draft.batteryPercent)
        assertTrue(draft.batteryCap)
        assertEquals(1024L, draft.memoryMiB)
        assertFalse(draft.cpuCap)

        val tooMuchMemory = SettingsResolver.resolve(OwnerSavedLimits(memoryMiB = totalRam + 1L), totalRam)
        assertEquals(1024L, tooMuchMemory.memoryMiB)
    }

    @Test fun recommendedBadgeOnlyWhileValueIsRecommended() {
        val totalRam = 8192L
        val recommended = SettingsDraft.recommended(totalRam)
        val batteryChanged = recommended.copy(batteryPercent = 31)
        assertFalse(batteryChanged.isBatteryRecommended())
        val batteryCapOff = recommended.copy(batteryCap = false)
        assertFalse(batteryCapOff.isBatteryRecommended())
        assertTrue(batteryCapOff.isPowerRecommended()) // the built-in 30 percent still holds
        val chargingOnly = recommended.copy(chargingOnly = true)
        assertFalse(chargingOnly.isPowerRecommended())
        assertFalse(recommended.copy(cpuCap = true).isCpuRecommended())
        val memoryChanged = recommended.copy(memoryMiB = 2048L)
        assertFalse(memoryChanged.isMemoryRecommended(totalRam))
        val saverOn = recommended.copy(allowPowerSaver = true)
        assertFalse(saverOn.isPowerSaverRecommended())
        assertTrue(recommended.isBatteryRecommended())
        assertTrue(recommended.isPowerRecommended())
        assertTrue(recommended.isCpuRecommended())
        assertTrue(recommended.isMemoryRecommended(totalRam))
        assertTrue(recommended.isPowerSaverRecommended())
    }

    @Test fun draftConvertsToOwnerBackgroundChoices() {
        val draft = SettingsDraft(
            batteryCap = true,
            batteryPercent = 45,
            chargingOnly = true,
            memoryMiB = 512L,
            cpuCap = false,
            cpuMinutes = 90,
            allowPowerSaver = true
        )
        assertEquals(45, draft.ownerBatteryChoice())
        assertEquals(ContinuousAllocation.NO_OWNER_CAP, draft.ownerCpuChoice())
        assertEquals(45, draft.effectiveBatteryPercent())
        val noBattery = draft.copy(batteryCap = false)
        assertEquals(NO_OWNER_BATTERY_LIMIT, noBattery.ownerBatteryChoice())
        assertEquals(30, noBattery.effectiveBatteryPercent())
    }
}
