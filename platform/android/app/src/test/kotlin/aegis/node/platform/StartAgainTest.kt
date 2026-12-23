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

    @Test fun theChoiceIsOffUntilTheOwnerMakesIt() {
        assertFalse(SettingsDraft.recommended(8192L).startAfterRestart)
        assertFalse(SettingsResolver.resolve(OwnerSavedLimits(batteryPercent = 40), 8192L).startAfterRestart)
        assertTrue(SettingsResolver.resolve(OwnerSavedLimits(startAfterRestart = true), 8192L).startAfterRestart)
    }

    @Test fun theCableCountsAsTheCharger() {
        assertTrue(onCharger(charging = false, plugged = 1))
        assertTrue(onCharger(charging = true, plugged = 0))
        assertFalse(onCharger(charging = false, plugged = 0))
    }

    @Test fun theFirstMinuteIsNotCalledHeat() {
        val r = ThermalRecovery()
        assertEquals(ThermalMode.STOP, r.update(0, 250, false, 1_000L)); assertTrue(r.settling)
        for (t in 2_000L..60_000L step 1_000L) r.update(0, 250, false, t)
        assertEquals(ThermalMode.NORMAL, r.update(0, 250, false, 61_000L)); assertFalse(r.settling)
        r.update(3, 460, false, 62_000L); assertFalse(r.settling)
        val now = 1_000_000L
        val policy = BackgroundPolicy(1L, 30, false, false, 1L)
        fun sample(settling: Boolean) = AndroidResourceSample(now, 90, true, false, false, 100L, false, thermalSettling = settling)
        assertEquals(SETTLING, safetyRestrictionReason(policy, sample(true), now))
        assertEquals("heat", safetyRestrictionReason(policy, sample(false), now))
        assertFalse(policy.permits(sample(true), now))
    }

    @Test fun oneStateHasOneWord() {
        assertEquals("headline_settling", HomeScreen.stagePillKey(NodeUiState.WAITING, SETTLING))
        assertEquals("headline_waiting_more", HomeScreen.stagePillKey(NodeUiState.WAITING, null))
    }
}
