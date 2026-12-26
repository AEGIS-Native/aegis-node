package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StartAgainTest {
    @Test fun onlyAWorkingNodeWhoseOwnerChoseItStartsAgain() {
        assertEquals(StartAgain.Answer.START, StartAgain.decide(chosen = true, wasWorking = true, active = false))
        assertEquals(StartAgain.Answer.NOT_CHOSEN, StartAgain.decide(chosen = false, wasWorking = true, active = false))
        assertEquals(StartAgain.Answer.WAS_NOT_WORKING, StartAgain.decide(chosen = true, wasWorking = false, active = false))
        assertEquals(StartAgain.Answer.WORKS_ALREADY, StartAgain.decide(chosen = true, wasWorking = true, active = true))
    }

    @Test fun onceOnItStaysOnUntilTheOwnerSwitchesItOff() {
        assertTrue(SettingsDraft.recommended(8192L).startAfterRestart)
        assertTrue(SettingsResolver.resolve(OwnerSavedLimits(batteryPercent = 40), 8192L).startAfterRestart)
        assertFalse(SettingsResolver.resolve(OwnerSavedLimits(startAfterRestart = false), 8192L).startAfterRestart)
    }

    @Test fun theCableCountsAsTheCharger() {
        assertTrue(onCharger(charging = false, plugged = 1))
        assertTrue(onCharger(charging = true, plugged = 0))
        assertFalse(onCharger(charging = false, plugged = 0))
    }

    @Test fun watchingAWarmPhoneIsNotCalledHeat() {
        val r = ThermalRecovery()
        assertEquals(ThermalMode.STOP, r.update(0, 400, false, 1_000L)); assertTrue(r.waitMs > 0)
        r.update(3, 460, false, 2_000L); assertEquals(0L, r.waitMs)
        val now = 1_000_000L
        val policy = BackgroundPolicy(1L, 30, false, false, 1L)
        fun sample(settling: Boolean) = AndroidResourceSample(now, 90, true, false, false, 100L, false, thermalWaitMs = if (settling) 9_000L else 0L)
        assertEquals(SETTLING, safetyRestrictionReason(policy, sample(true), now))
        assertEquals("heat", safetyRestrictionReason(policy, sample(false), now))
        assertFalse(policy.permits(sample(true), now))
    }

    @Test fun oneStateHasOneWord() {
    }
}
